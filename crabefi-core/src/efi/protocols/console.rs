//! EFI Console Protocols
//!
//! This module implements the Simple Text Input and Simple Text Output protocols
//! for console I/O.
//!
//! # Keyboard Input
//!
//! Input is gathered from two sources:
//! - Serial console: ANSI escape sequences are parsed for arrow keys, function keys, etc.
//! - PS/2 keyboard: Scancodes are translated to EFI keys via the i8042 keyboard controller.

use crate::cell::{Local, LocalCell, StaticMut};
use crate::drivers::keyboard_common as keyboard;
use crate::drivers::serial;
use crate::efi::boot_services::KEYBOARD_EVENT_ID;
use crate::framebuffer_console::{CHAR_HEIGHT, CHAR_WIDTH, VGA_FONT_8X16};
use crate::platform::FramebufferConfig;
use core::ffi::c_void;
use r_efi::efi::{Boolean, Event, Guid, Status};
use r_efi::protocols::simple_text_input::{InputKey, Protocol as SimpleTextInputProtocol};
use r_efi::protocols::simple_text_output::{
    Mode as SimpleTextOutputMode, Protocol as SimpleTextOutputProtocol,
};

/// EFI SimpleTextOutput mode block: cursor position, attribute, and mode.
///
/// `Protocol.mode` points at this cell so EFI callers can read it directly.
static OUTPUT_MODE: LocalCell<SimpleTextOutputMode> = LocalCell::new(SimpleTextOutputMode {
    max_mode: 1,
    mode: 0,
    attribute: 0x07, // Light gray on black
    cursor_column: 0,
    cursor_row: 0,
    cursor_visible: Boolean::TRUE,
});

// ============================================================================
// Console State
// ============================================================================

/// Console screen mode (Text or Graphics)
///
/// Used by the ConsoleControl protocol to track the current display mode.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenMode {
    /// Text mode
    Text = 0,
    /// Graphics mode
    Graphics = 1,
    /// Maximum mode value (for bounds checking)
    MaxValue = 2,
}

/// Console and display state
pub struct ConsoleState {
    /// EFI console framebuffer info
    pub efi_framebuffer: Option<FramebufferConfig>,
    /// EFI console cursor position (col, row)
    pub cursor_pos: (u32, u32),
    /// EFI console dimensions (cols, rows)
    pub dimensions: (u32, u32),
    /// Console start row (EFI console uses bottom half of screen)
    pub start_row: u32,

    /// Pixel offset for centering the text region horizontally (EDK2 DeltaX)
    pub delta_x: u32,
    /// Pixel offset for centering the text region vertically (EDK2 DeltaY)
    pub delta_y: u32,

    /// Current foreground color (RGB) set by SetAttribute
    pub fg_color: (u8, u8, u8),
    /// Current background color (RGB) set by SetAttribute
    pub bg_color: (u8, u8, u8),

    /// Input state for escape sequence parsing
    pub input: InputState,

    /// GOP framebuffer for graphics output protocol Blt operations
    pub gop_framebuffer: Option<FramebufferConfig>,

    /// Screen mode (Text or Graphics) for ConsoleControl protocol
    pub screen_mode: ScreenMode,
}

impl ConsoleState {
    pub const fn new() -> Self {
        Self {
            efi_framebuffer: None,
            cursor_pos: (0, 0),
            dimensions: (80, 25),
            start_row: 0,
            delta_x: 0,
            delta_y: 0,
            fg_color: (170, 170, 170), // EFI_LIGHTGRAY (attribute 0x07, index 7)
            bg_color: (0, 0, 0),       // EFI_BLACK default
            input: InputState::new(),
            gop_framebuffer: None,
            screen_mode: ScreenMode::Graphics,
        }
    }
}

impl Default for ConsoleState {
    fn default() -> Self {
        Self::new()
    }
}

/// Maximum size of the escape sequence parameter/final buffer (excluding `ESC`
/// and introducer).
pub const ESCAPE_BUF_SIZE: usize = 16;

/// Inter-byte escape sequence timeout in milliseconds.
///
/// Long enough for slow serial links (e.g. 9600 baud or BMC SOL) to deliver
/// consecutive bytes without splitting arrow/function keys, while still
/// responsive for a standalone `ESC` press.
const ESCAPE_TIMEOUT_MS: u64 = 250;

/// Introducer kind for an in-progress ANSI/VT escape sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SequenceKind {
    /// Control Sequence Introducer (`ESC [`).
    Csi,
    /// Single Shift 3 (`ESC O`).
    Ss3,
}

/// State machine for serial ANSI/VT escape sequence parsing.
enum EscapeState {
    /// Not inside an escape sequence.
    Idle,
    /// A follow-up key deferred when bare `ESC` was followed immediately by a
    /// non-introducer byte (e.g. `ESC` then `q`).
    Queued((u16, u16)),
    /// Received `ESC` (`0x1B`); waiting for `[` / `O` or inter-byte timeout.
    Esc { deadline: crate::time::Timeout },
    /// Collecting bytes after `ESC [` (CSI) or `ESC O` (SS3).
    Sequence {
        kind: SequenceKind,
        buf: [u8; ESCAPE_BUF_SIZE],
        len: usize,
        deadline: crate::time::Timeout,
    },
    /// Discarding the remainder of an overlong CSI/SS3 sequence (exceeding
    /// `ESCAPE_BUF_SIZE`) until its final byte (`0x40..=0x7E`), a fresh `ESC`,
    /// or inter-byte timeout.
    DiscardCsi { deadline: crate::time::Timeout },
}

/// Input state for escape sequence parsing
pub struct InputState {
    /// Escape sequence parser state
    escape: EscapeState,
    /// Key read-ahead by CheckEvent/WaitForEvent to confirm real input
    /// This prevents false "keyboard ready" signals from modifier-only
    /// or mouse data in the PS/2 output buffer.
    pub pending_key: Option<(u16, u16)>,
}

impl Default for InputState {
    fn default() -> Self {
        Self::new()
    }
}

impl InputState {
    pub const fn new() -> Self {
        Self {
            escape: EscapeState::Idle,
            pending_key: None,
        }
    }

    /// Reset all buffered input and escape sequence state.
    pub fn reset(&mut self) {
        self.pending_key = None;
        self.escape = EscapeState::Idle;
    }

    fn has_queued_key(&self) -> bool {
        matches!(self.escape, EscapeState::Queued(_))
    }

    fn take_queued_key(&mut self) -> Option<(u16, u16)> {
        match self.escape {
            EscapeState::Queued(key) => {
                self.escape = EscapeState::Idle;
                Some(key)
            }
            _ => None,
        }
    }
}

/// The EFI console.
static CONSOLE: Local<ConsoleState> = Local::new(ConsoleState::new());

/// Borrow console state.
#[inline]
#[track_caller]
pub fn state() -> crate::cell::Borrowed<'static, ConsoleState> {
    CONSOLE.borrow()
}

/// Mutate console state through a closure.
#[inline]
#[track_caller]
pub fn with_state_mut<R>(f: impl FnOnce(&mut ConsoleState) -> R) -> R {
    CONSOLE.with_mut(f)
}

// ============================================================================
// EFI Framebuffer Console
// ============================================================================

/// Initialize the EFI console with framebuffer support
pub fn init_framebuffer(fb: FramebufferConfig) {
    let cols = fb.width / CHAR_WIDTH;
    let rows = fb.height / CHAR_HEIGHT;

    // Reserve top portion for debug log, use bottom portion for EFI console
    // Use bottom half of screen for EFI console output
    let efi_start_row = rows / 2;

    with_state_mut(|console| {
        console.dimensions = (cols, rows - efi_start_row);
        console.cursor_pos = (0, efi_start_row);
        console.start_row = efi_start_row;
        console.efi_framebuffer = Some(fb);
    });

    log::info!(
        "EFI console initialized: {}x{} chars, starting at row {}",
        cols,
        rows - efi_start_row,
        efi_start_row
    );
}

/// Write a character to the EFI framebuffer console
fn fb_put_char(c: char) {
    with_state_mut(|console| {
        let Some(ref fb) = console.efi_framebuffer else {
            return;
        };

        let (cols, rows) = console.dimensions;
        let start_row = console.start_row;
        let delta_x = console.delta_x;
        let delta_y = console.delta_y;
        let fg_color = console.fg_color;
        let bg_color = console.bg_color;

        let (mut col, mut row) = console.cursor_pos;
        let max_row = start_row + rows;

        match c {
            '\n' => {
                col = 0;
                row += 1;
                if row >= max_row {
                    fb_scroll_up(fb, start_row, max_row, delta_x, delta_y, cols, bg_color);
                    row = max_row - 1;
                }
            }
            '\r' => {
                col = 0;
            }
            _ => {
                fb_draw_char(fb, c, col, row, delta_x, delta_y, fg_color, bg_color);
                col += 1;
                if col >= cols {
                    col = 0;
                    row += 1;
                    if row >= max_row {
                        fb_scroll_up(fb, start_row, max_row, delta_x, delta_y, cols, bg_color);
                        row = max_row - 1;
                    }
                }
            }
        }

        console.cursor_pos = (col, row);
    });
}

/// Draw a character at a specific position, applying centering offsets.
///
/// Uses the current foreground/background colors from ConsoleState.
// Glyph blit coordinates map 1:1 to framebuffer axes; grouping them would
// hide the per-axis arithmetic below.
#[expect(
    clippy::too_many_arguments,
    reason = "existing signature; bundle into a struct if touched further"
)]
fn fb_draw_char(
    fb: &FramebufferConfig,
    c: char,
    col: u32,
    row: u32,
    delta_x: u32,
    delta_y: u32,
    fg_color: (u8, u8, u8),
    bg_color: (u8, u8, u8),
) {
    let x_base = col * CHAR_WIDTH + delta_x;
    let y_base = row * CHAR_HEIGHT + delta_y;

    let glyph = if (c as usize) < 256 {
        &VGA_FONT_8X16[c as usize]
    } else {
        &VGA_FONT_8X16[b'?' as usize]
    };

    let (fg_r, fg_g, fg_b) = fg_color;
    let (bg_r, bg_g, bg_b) = bg_color;

    for glyph_row in 0..CHAR_HEIGHT {
        let bits = glyph[glyph_row as usize];
        for glyph_col in 0..CHAR_WIDTH {
            let pixel_set = (bits >> (7 - glyph_col)) & 1 != 0;
            let (r, g, b) = if pixel_set {
                (fg_r, fg_g, fg_b)
            } else {
                (bg_r, bg_g, bg_b)
            };
            unsafe {
                fb.write_pixel(x_base + glyph_col, y_base + glyph_row, r, g, b);
            }
        }
    }
}

/// Scroll the EFI console area up by one line
///
/// Only scrolls the centered text region (delta_x..delta_x + cols*CHAR_WIDTH)
/// within the row range start_row..max_row.
fn fb_scroll_up(
    fb: &FramebufferConfig,
    start_row: u32,
    max_row: u32,
    delta_x: u32,
    delta_y: u32,
    cols: u32,
    bg_color: (u8, u8, u8),
) {
    let row_stride = fb.bytes_per_line() as usize;
    let bpp = (fb.bits_per_pixel / 8) as usize;
    let text_width_bytes = (cols * CHAR_WIDTH) as usize * bpp;
    let x_offset_bytes = delta_x as usize * bpp;

    // Copy each row up within the text region
    for row in start_row..(max_row - 1) {
        let src_y = (row + 1) * CHAR_HEIGHT + delta_y;
        let dst_y = row * CHAR_HEIGHT + delta_y;

        for line in 0..CHAR_HEIGHT {
            let src_offset = ((src_y + line) as usize) * row_stride + x_offset_bytes;
            let dst_offset = ((dst_y + line) as usize) * row_stride + x_offset_bytes;

            unsafe {
                let src = (fb.physical_address as *const u8).add(src_offset);
                let dst = (fb.physical_address as *mut u8).add(dst_offset);
                core::ptr::copy(src, dst, text_width_bytes);
            }
        }
    }

    // Clear the last row within the text region using the current bg color
    let last_row_y = (max_row - 1) * CHAR_HEIGHT + delta_y;
    let (bg_r, bg_g, bg_b) = bg_color;
    for line in 0..CHAR_HEIGHT {
        let offset = ((last_row_y + line) as usize) * row_stride + x_offset_bytes;
        unsafe {
            let dst = (fb.physical_address as *mut u8).add(offset);
            fb.fill_pixels(dst, (cols * CHAR_WIDTH) as usize, bg_r, bg_g, bg_b);
        }
    }
}

/// Simple Text Input Protocol GUID
pub const SIMPLE_TEXT_INPUT_PROTOCOL_GUID: Guid = Guid::from_fields(
    0x387477c1,
    0x69c7,
    0x11d2,
    0x8e,
    0x39,
    &[0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

/// Simple Text Output Protocol GUID
pub const SIMPLE_TEXT_OUTPUT_PROTOCOL_GUID: Guid = Guid::from_fields(
    0x387477c2,
    0x69c7,
    0x11d2,
    0x8e,
    0x39,
    &[0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
);

// ============================================================================
// EFI Scan Codes
// ============================================================================

/// EFI Scan codes for special keys
mod scan_codes {
    pub const SCAN_UP: u16 = 0x0001;
    pub const SCAN_DOWN: u16 = 0x0002;
    pub const SCAN_RIGHT: u16 = 0x0003;
    pub const SCAN_LEFT: u16 = 0x0004;
    pub const SCAN_HOME: u16 = 0x0005;
    pub const SCAN_END: u16 = 0x0006;
    pub const SCAN_INSERT: u16 = 0x0007;
    pub const SCAN_DELETE: u16 = 0x0008;
    pub const SCAN_PAGE_UP: u16 = 0x0009;
    pub const SCAN_PAGE_DOWN: u16 = 0x000A;
    pub const SCAN_F1: u16 = 0x000B;
    pub const SCAN_F2: u16 = 0x000C;
    pub const SCAN_F3: u16 = 0x000D;
    pub const SCAN_F4: u16 = 0x000E;
    pub const SCAN_F5: u16 = 0x000F;
    pub const SCAN_F6: u16 = 0x0010;
    pub const SCAN_F7: u16 = 0x0011;
    pub const SCAN_F8: u16 = 0x0012;
    pub const SCAN_F9: u16 = 0x0013;
    pub const SCAN_F10: u16 = 0x0014;
    pub const SCAN_F11: u16 = 0x0015;
    pub const SCAN_F12: u16 = 0x0016;
    pub const SCAN_ESC: u16 = 0x0017;
}

// ============================================================================
// Input Buffer for Escape Sequence Parsing (stored in ConsoleState::input)
// ============================================================================

/// Static text input protocol
/// Note: wait_for_key is set to KEYBOARD_EVENT_ID which is the special event
/// used for keyboard input polling
static TEXT_INPUT_PROTOCOL: StaticMut<SimpleTextInputProtocol> =
    StaticMut::new(SimpleTextInputProtocol {
        reset: text_input_reset,
        read_key_stroke: text_input_read_key_stroke,
        wait_for_key: KEYBOARD_EVENT_ID as *mut c_void as Event,
    });

/// Static text output protocol
static TEXT_OUTPUT_PROTOCOL: StaticMut<SimpleTextOutputProtocol> =
    StaticMut::new(SimpleTextOutputProtocol {
        reset: text_output_reset,
        output_string: text_output_string,
        test_string: text_output_test_string,
        query_mode: text_output_query_mode,
        set_mode: text_output_set_mode,
        set_attribute: text_output_set_attribute,
        clear_screen: text_output_clear_screen,
        set_cursor_position: text_output_set_cursor_position,
        enable_cursor: text_output_enable_cursor,
        mode: core::ptr::null_mut(),
    });

/// Get the text input protocol
pub fn get_text_input_protocol() -> *mut SimpleTextInputProtocol {
    TEXT_INPUT_PROTOCOL.get()
}

/// Get the text output protocol
pub fn get_text_output_protocol() -> *mut SimpleTextOutputProtocol {
    // SAFETY: single-hart firmware; the static protocol is only ever handed
    // out through this function, and `mode` is firmware-owned for the
    // protocol's lifetime.
    unsafe {
        (*TEXT_OUTPUT_PROTOCOL.get()).mode = OUTPUT_MODE.as_ptr();
        TEXT_OUTPUT_PROTOCOL.get()
    }
}

// ============================================================================
// Simple Text Input Protocol Implementation
// ============================================================================

extern "efiapi" fn text_input_reset(
    _this: *mut SimpleTextInputProtocol,
    _extended_verification: Boolean,
) -> Status {
    log::debug!("ConIn.Reset()");
    with_state_mut(|console| {
        console.input.reset();
    });
    Status::SUCCESS
}

extern "efiapi" fn text_input_read_key_stroke(
    _this: *mut SimpleTextInputProtocol,
    key: *mut InputKey,
) -> Status {
    if key.is_null() {
        return Status::INVALID_PARAMETER;
    }

    crate::efi::poll_idle();

    with_state_mut(|console| {
        let input_state = &mut console.input;

        match try_read_key(input_state) {
            Some((scan_code, unicode_char)) => {
                unsafe {
                    (*key).scan_code = scan_code;
                    (*key).unicode_char = unicode_char;
                }
                log::trace!(
                    "ConIn.ReadKeyStroke: scan={:#x}, unicode={:#x}",
                    scan_code,
                    unicode_char
                );
                Status::SUCCESS
            }
            None => Status::NOT_READY,
        }
    })
}

/// Try to read a key from all input sources.
///
/// This is the single key-reading function shared by both SimpleTextInput and
/// SimpleTextInputEx, ensuring they consume from the same path and cannot
/// steal keys from each other.
///
/// Returns `Some((scan_code, unicode_char))` if a key is available, `None` otherwise.
pub(crate) fn try_read_key(input_state: &mut InputState) -> Option<(u16, u16)> {
    // Check if WaitForEvent/CheckEvent already read ahead a key for us
    if let Some(key) = input_state.pending_key.take() {
        return Some(key);
    }

    // Check queued key from previous escape sequence parsing
    if let Some((scan_code, unicode_char)) = input_state.take_queued_key() {
        return Some((scan_code, unicode_char));
    }

    // Try PS/2 and USB keyboards
    if let Some((scan_code, unicode_char)) = keyboard::try_read_key() {
        return Some((scan_code, unicode_char));
    }

    // Try serial port with timed escape sequence parsing.
    poll_serial_efi_key(input_state, serial::try_read)
}

/// Poll serial bytes into `input_state`, honoring inter-byte escape deadlines.
///
/// Pending FIFO bytes are always drained BEFORE checking the deadline so busy
/// firmware or slow BMC SOL links never split a buffered escape sequence into
/// bare `ESC` plus literal characters.
fn poll_serial_efi_key(
    input_state: &mut InputState,
    mut next: impl FnMut() -> Option<u8>,
) -> Option<(u16, u16)> {
    if let Some(key) = input_state.take_queued_key() {
        return Some(key);
    }

    // Drain up to 16 bytes per poll to assemble multi-byte escape sequences.
    let mut drained_any = false;
    for _ in 0..16 {
        let Some(byte) = next() else {
            break;
        };
        drained_any = true;
        if let Some(key) = process_serial_byte(input_state, byte) {
            return Some(key);
        }
    }

    // Only expire an incomplete escape sequence when no bytes are pending.
    if !drained_any {
        return expire_escape_if_due(input_state);
    }

    None
}

/// Process a serial byte, advancing the escape sequence state machine.
///
/// Returns `Some((scan_code, unicode_char))` when a key is ready, or `None`
/// while collecting or dropping an escape sequence.
fn process_serial_byte(input_state: &mut InputState, byte: u8) -> Option<(u16, u16)> {
    let fresh_deadline = || crate::time::Timeout::from_ms(ESCAPE_TIMEOUT_MS);

    match core::mem::replace(&mut input_state.escape, EscapeState::Idle) {
        EscapeState::Idle => {
            if byte == 0x1B {
                input_state.escape = EscapeState::Esc {
                    deadline: fresh_deadline(),
                };
                None
            } else {
                convert_byte_to_efi_key(byte)
            }
        }
        EscapeState::Queued(key) => {
            input_state.escape = EscapeState::Queued(key);
            None
        }
        EscapeState::Esc { .. } => match byte {
            // A second ESC delivers the first as bare ESC and starts a fresh ESC.
            0x1B => {
                input_state.escape = EscapeState::Esc {
                    deadline: fresh_deadline(),
                };
                Some((scan_codes::SCAN_ESC, 0))
            }
            b'[' => {
                input_state.escape = EscapeState::Sequence {
                    kind: SequenceKind::Csi,
                    buf: [0; ESCAPE_BUF_SIZE],
                    len: 0,
                    deadline: fresh_deadline(),
                };
                None
            }
            b'O' => {
                input_state.escape = EscapeState::Sequence {
                    kind: SequenceKind::Ss3,
                    buf: [0; ESCAPE_BUF_SIZE],
                    len: 0,
                    deadline: fresh_deadline(),
                };
                None
            }
            // Bare ESC followed by an ordinary key (e.g. ESC then 'q').
            _ => {
                if let Some(key) = convert_byte_to_efi_key(byte) {
                    input_state.escape = EscapeState::Queued(key);
                }
                Some((scan_codes::SCAN_ESC, 0))
            }
        },
        EscapeState::Sequence {
            kind,
            mut buf,
            mut len,
            ..
        } => {
            // A fresh ESC abandons the incomplete sequence and starts a new one.
            if byte == 0x1B {
                input_state.escape = EscapeState::Esc {
                    deadline: fresh_deadline(),
                };
                return None;
            }

            if len < ESCAPE_BUF_SIZE {
                buf[len] = byte;
                len += 1;
            }

            if let Some(key) = match_escape_sequence(kind, &buf[..len]) {
                return Some(key);
            }

            // Final byte of an unknown CSI/SS3 sequence (0x40..=0x7E): consume
            // and drop the unsupported sequence without leaking bytes.
            let is_final = match kind {
                SequenceKind::Ss3 => (0x40..=0x7E).contains(&byte),
                SequenceKind::Csi => (0x40..=0x7E).contains(&byte) && !(len == 1 && byte == b'['),
            };
            if is_final {
                return None;
            }

            // Parameter/intermediate buffer full before a final byte arrived:
            // keep discarding until a final byte (0x40..=0x7E), fresh ESC, or
            // timeout so trailing bytes are not leaked as ordinary keys.
            if len >= ESCAPE_BUF_SIZE {
                input_state.escape = EscapeState::DiscardCsi {
                    deadline: fresh_deadline(),
                };
                return None;
            }

            input_state.escape = EscapeState::Sequence {
                kind,
                buf,
                len,
                deadline: fresh_deadline(),
            };
            None
        }
        EscapeState::DiscardCsi { .. } => {
            if byte == 0x1B {
                input_state.escape = EscapeState::Esc {
                    deadline: fresh_deadline(),
                };
            } else if !(0x40..=0x7E).contains(&byte) {
                input_state.escape = EscapeState::DiscardCsi {
                    deadline: fresh_deadline(),
                };
            }
            None
        }
    }
}

/// Convert a single byte to an EFI key (non-escape sequence).
///
/// Returns `None` for bare NUL (`0x00`) so `ReadKeyStroke` never yields a
/// phantom `(0, 0)` key.
fn convert_byte_to_efi_key(byte: u8) -> Option<(u16, u16)> {
    match byte {
        // Ignore bare NUL
        0x00 => None,

        // Enter key
        b'\r' | b'\n' => Some((0, 0x000D)), // CHAR_CARRIAGE_RETURN

        // Backspace
        0x7F | 0x08 => Some((0, 0x0008)), // CHAR_BACKSPACE

        // Tab
        b'\t' => Some((0, 0x0009)), // CHAR_TAB

        // Regular printable ASCII and other control characters
        _ => Some((0, u16::from(byte))),
    }
}

/// Parse a non-empty ASCII decimal CSI parameter as `u16`.
fn parse_csi_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(bytes).ok()?.parse::<u16>().ok()
}

/// Try to match an escape sequence payload (bytes after `ESC [` or `ESC O`) to
/// an EFI key.
fn match_escape_sequence(kind: SequenceKind, buf: &[u8]) -> Option<(u16, u16)> {
    use scan_codes::*;

    match (kind, buf) {
        // Function keys F1-F4 (VT SS3 style: ESC O P/Q/R/S)
        (SequenceKind::Ss3, [b'P']) => Some((SCAN_F1, 0)),
        (SequenceKind::Ss3, [b'Q']) => Some((SCAN_F2, 0)),
        (SequenceKind::Ss3, [b'R']) => Some((SCAN_F3, 0)),
        (SequenceKind::Ss3, [b'S']) => Some((SCAN_F4, 0)),

        // Arrow keys (CSI: ESC [ A/B/C/D)
        (SequenceKind::Csi, [b'A']) => Some((SCAN_UP, 0)),
        (SequenceKind::Csi, [b'B']) => Some((SCAN_DOWN, 0)),
        (SequenceKind::Csi, [b'C']) => Some((SCAN_RIGHT, 0)),
        (SequenceKind::Csi, [b'D']) => Some((SCAN_LEFT, 0)),

        // Home/End (VT style)
        (SequenceKind::Csi, [b'H']) => Some((SCAN_HOME, 0)),
        (SequenceKind::Csi, [b'F']) => Some((SCAN_END, 0)),

        // Home/End (alternate style)
        (SequenceKind::Csi, [b'1', b'~']) => Some((SCAN_HOME, 0)),
        (SequenceKind::Csi, [b'4', b'~']) => Some((SCAN_END, 0)),

        // Insert/Delete
        (SequenceKind::Csi, [b'2', b'~']) => Some((SCAN_INSERT, 0)),
        (SequenceKind::Csi, [b'3', b'~']) => Some((SCAN_DELETE, 0)),

        // Page Up/Down
        (SequenceKind::Csi, [b'5', b'~']) => Some((SCAN_PAGE_UP, 0)),
        (SequenceKind::Csi, [b'6', b'~']) => Some((SCAN_PAGE_DOWN, 0)),

        // Function keys F1-F5 (alternate Linux console / xterm style: ESC [ [ A..E)
        (SequenceKind::Csi, [b'[', b'A']) => Some((SCAN_F1, 0)),
        (SequenceKind::Csi, [b'[', b'B']) => Some((SCAN_F2, 0)),
        (SequenceKind::Csi, [b'[', b'C']) => Some((SCAN_F3, 0)),
        (SequenceKind::Csi, [b'[', b'D']) => Some((SCAN_F4, 0)),
        (SequenceKind::Csi, [b'[', b'E']) => Some((SCAN_F5, 0)),

        // Function keys F5-F12 (VT style)
        (SequenceKind::Csi, [b'1', b'5', b'~']) => Some((SCAN_F5, 0)),
        (SequenceKind::Csi, [b'1', b'7', b'~']) => Some((SCAN_F6, 0)),
        (SequenceKind::Csi, [b'1', b'8', b'~']) => Some((SCAN_F7, 0)),
        (SequenceKind::Csi, [b'1', b'9', b'~']) => Some((SCAN_F8, 0)),
        (SequenceKind::Csi, [b'2', b'0', b'~']) => Some((SCAN_F9, 0)),
        (SequenceKind::Csi, [b'2', b'1', b'~']) => Some((SCAN_F10, 0)),
        (SequenceKind::Csi, [b'2', b'3', b'~']) => Some((SCAN_F11, 0)),
        (SequenceKind::Csi, [b'2', b'4', b'~']) => Some((SCAN_F12, 0)),

        // Modified CSI sequences in standard xterm form:
        // - `1 ; <mod> <final>` with `<mod>` in `2..=8` (Shift/Alt/Ctrl bitmask + 1)
        // - `<n> ; <mod> ~` with `<mod>` in `2..=8`
        //
        // Arbitrary two-parameter CSI sequences such as cursor position reports
        // (`ESC [ 24 ; 80 R`) are rejected so they are never misread as F3.
        // Note: `ESC [ 1 ; <mod> R` (for `<mod>` in `2..=8`) is structurally
        // identical to a CPR for row 1, col 2..=8; CrabEFI never issues DSR
        // (`CSI 6 n`), so that form is accepted as modified F3.
        (SequenceKind::Csi, rest) if rest.len() >= 2 => {
            let (&final_byte, params) = rest.split_last()?;
            if !(0x40..=0x7E).contains(&final_byte) {
                return None;
            }
            let mut parts = params.split(|&b| b == b';');
            let primary = parse_csi_u16(parts.next()?)?;
            let modifier = parse_csi_u16(parts.next()?)?;
            if parts.next().is_some() || !(2..=8).contains(&modifier) {
                return None;
            }
            match final_byte {
                b'A' if primary == 1 => Some((SCAN_UP, 0)),
                b'B' if primary == 1 => Some((SCAN_DOWN, 0)),
                b'C' if primary == 1 => Some((SCAN_RIGHT, 0)),
                b'D' if primary == 1 => Some((SCAN_LEFT, 0)),
                b'H' if primary == 1 => Some((SCAN_HOME, 0)),
                b'F' if primary == 1 => Some((SCAN_END, 0)),
                b'P' if primary == 1 => Some((SCAN_F1, 0)),
                b'Q' if primary == 1 => Some((SCAN_F2, 0)),
                b'R' if primary == 1 => Some((SCAN_F3, 0)),
                b'S' if primary == 1 => Some((SCAN_F4, 0)),
                b'~' => match primary {
                    1 | 7 => Some((SCAN_HOME, 0)),
                    2 => Some((SCAN_INSERT, 0)),
                    3 => Some((SCAN_DELETE, 0)),
                    4 | 8 => Some((SCAN_END, 0)),
                    5 => Some((SCAN_PAGE_UP, 0)),
                    6 => Some((SCAN_PAGE_DOWN, 0)),
                    15 => Some((SCAN_F5, 0)),
                    17 => Some((SCAN_F6, 0)),
                    18 => Some((SCAN_F7, 0)),
                    19 => Some((SCAN_F8, 0)),
                    20 => Some((SCAN_F9, 0)),
                    21 => Some((SCAN_F10, 0)),
                    23 => Some((SCAN_F11, 0)),
                    24 => Some((SCAN_F12, 0)),
                    _ => None,
                },
                _ => None,
            }
        }

        _ => None,
    }
}

/// Expire an incomplete escape sequence once its inter-byte deadline passes.
///
/// A lone `ESC` yields `SCAN_ESC`. An abandoned CSI/SS3 prefix (including an
/// overlong sequence being discarded) is dropped cleanly so subsequent
/// ordinary input is never wedged or reinterpreted.
fn expire_escape_if_due(input_state: &mut InputState) -> Option<(u16, u16)> {
    match input_state.escape {
        EscapeState::Esc { deadline } if deadline.is_expired() => {
            input_state.escape = EscapeState::Idle;
            Some((scan_codes::SCAN_ESC, 0))
        }
        EscapeState::Sequence { deadline, .. } | EscapeState::DiscardCsi { deadline }
            if deadline.is_expired() =>
        {
            input_state.escape = EscapeState::Idle;
            None
        }
        _ => None,
    }
}

// ============================================================================
// Simple Text Output Protocol Implementation
// ============================================================================

extern "efiapi" fn text_output_reset(
    _this: *mut SimpleTextOutputProtocol,
    _extended_verification: Boolean,
) -> Status {
    OUTPUT_MODE.update(|mode| {
        mode.cursor_column = 0;
        mode.cursor_row = 0;
        mode.attribute = 0x07;
    });

    // Send reset sequence to serial
    serial::write_str("\x1b[2J\x1b[H"); // Clear screen, home cursor

    Status::SUCCESS
}

extern "efiapi" fn text_output_string(
    _this: *mut SimpleTextOutputProtocol,
    string: *mut u16,
) -> Status {
    if string.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // Convert UCS-2 to ASCII and output to both serial and framebuffer.
    let mut ptr = string;
    unsafe {
        while *ptr != 0 {
            let ch = *ptr as u32;

            if ch < 128 {
                // ASCII character
                let byte = ch as u8;
                let c = byte as char;

                match byte {
                    b'\n' => {
                        serial::write_byte(b'\r');
                        serial::write_byte(b'\n');
                        fb_put_char('\n');
                        OUTPUT_MODE.update(|mode| {
                            mode.cursor_column = 0;
                            mode.cursor_row += 1;
                        });
                    }
                    b'\r' => {
                        serial::write_byte(b'\r');
                        fb_put_char('\r');
                        OUTPUT_MODE.update(|mode| mode.cursor_column = 0);
                    }
                    _ => {
                        serial::write_byte(byte);
                        fb_put_char(c);
                        OUTPUT_MODE.update(|mode| mode.cursor_column += 1);
                    }
                }
            } else {
                // Non-ASCII: output '?'
                serial::write_byte(b'?');
                fb_put_char('?');
                OUTPUT_MODE.update(|mode| mode.cursor_column += 1);
            }

            ptr = ptr.add(1);
        }
    }

    Status::SUCCESS
}

extern "efiapi" fn text_output_test_string(
    _this: *mut SimpleTextOutputProtocol,
    string: *mut u16,
) -> Status {
    if string.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // Check if all characters can be displayed
    // For serial output, we support ASCII only
    let mut ptr = string;
    unsafe {
        while *ptr != 0 {
            let ch = *ptr as u32;
            if ch >= 128 {
                return Status::UNSUPPORTED;
            }
            ptr = ptr.add(1);
        }
    }

    Status::SUCCESS
}

extern "efiapi" fn text_output_query_mode(
    _this: *mut SimpleTextOutputProtocol,
    mode_number: usize,
    columns: *mut usize,
    rows: *mut usize,
) -> Status {
    if columns.is_null() || rows.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // We only support one mode (mode 0)
    if mode_number != 0 {
        return Status::UNSUPPORTED;
    }

    // Return the actual text dimensions from the framebuffer
    with_state_mut(|console| {
        let (cols, r) = console.dimensions;
        unsafe {
            *columns = cols as usize;
            *rows = r as usize;
        }
    });

    Status::SUCCESS
}

extern "efiapi" fn text_output_set_mode(
    _this: *mut SimpleTextOutputProtocol,
    mode_number: usize,
) -> Status {
    if mode_number != 0 {
        return Status::UNSUPPORTED;
    }

    OUTPUT_MODE.update(|mode| mode.mode = mode_number as i32);

    Status::SUCCESS
}

/// EFI text color index to RGB mapping (UEFI spec Table 105)
///
/// Index 0-15: EFI_BLACK, EFI_BLUE, EFI_GREEN, EFI_CYAN,
/// EFI_RED, EFI_MAGENTA, EFI_BROWN, EFI_LIGHTGRAY,
/// EFI_DARKGRAY, EFI_LIGHTBLUE, EFI_LIGHTGREEN, EFI_LIGHTCYAN,
/// EFI_LIGHTRED, EFI_LIGHTMAGENTA, EFI_YELLOW, EFI_WHITE
const EFI_COLORS: [(u8, u8, u8); 16] = [
    (0, 0, 0),       // 0  EFI_BLACK
    (0, 0, 170),     // 1  EFI_BLUE
    (0, 170, 0),     // 2  EFI_GREEN
    (0, 170, 170),   // 3  EFI_CYAN
    (170, 0, 0),     // 4  EFI_RED
    (170, 0, 170),   // 5  EFI_MAGENTA
    (170, 85, 0),    // 6  EFI_BROWN
    (170, 170, 170), // 7  EFI_LIGHTGRAY
    (85, 85, 85),    // 8  EFI_DARKGRAY
    (85, 85, 255),   // 9  EFI_LIGHTBLUE
    (85, 255, 85),   // 10 EFI_LIGHTGREEN
    (85, 255, 255),  // 11 EFI_LIGHTCYAN
    (255, 85, 85),   // 12 EFI_LIGHTRED
    (255, 85, 255),  // 13 EFI_LIGHTMAGENTA
    (255, 255, 85),  // 14 EFI_YELLOW
    (255, 255, 255), // 15 EFI_WHITE
];

/// Convert an EFI color attribute index to RGB
fn efi_color_to_rgb(index: usize) -> (u8, u8, u8) {
    if index < EFI_COLORS.len() {
        EFI_COLORS[index]
    } else {
        EFI_COLORS[7] // Default: light gray
    }
}

extern "efiapi" fn text_output_set_attribute(
    _this: *mut SimpleTextOutputProtocol,
    attribute: usize,
) -> Status {
    OUTPUT_MODE.update(|mode| mode.attribute = attribute as i32);

    let fg = attribute & 0x0F;
    let bg = (attribute >> 4) & 0x07; // Background is only 3 bits (0-7)

    // Update framebuffer console colors
    let fg_rgb = efi_color_to_rgb(fg);
    let bg_rgb = efi_color_to_rgb(bg);
    with_state_mut(|console| {
        console.fg_color = fg_rgb;
        console.bg_color = bg_rgb;
    });

    // Also send ANSI escape sequence to serial
    let ansi_fg = match fg {
        0 => 30,  // Black
        1 => 34,  // Blue
        2 => 32,  // Green
        3 => 36,  // Cyan
        4 => 31,  // Red
        5 => 35,  // Magenta
        6 => 33,  // Brown/Yellow
        7 => 37,  // Light Gray
        8 => 90,  // Dark Gray
        9 => 94,  // Light Blue
        10 => 92, // Light Green
        11 => 96, // Light Cyan
        12 => 91, // Light Red
        13 => 95, // Light Magenta
        14 => 93, // Yellow
        15 => 97, // White
        _ => 37,
    };

    let ansi_bg = match bg {
        0 => 40,
        1 => 44,
        2 => 42,
        3 => 46,
        4 => 41,
        5 => 45,
        6 => 43,
        7 => 47,
        _ => 40,
    };

    // Send ANSI escape sequence
    let mut buf = [0u8; 16];
    let len = format_ansi_color(&mut buf, ansi_fg, ansi_bg);
    for &byte in buf.iter().take(len) {
        serial::write_byte(byte);
    }

    Status::SUCCESS
}

extern "efiapi" fn text_output_clear_screen(_this: *mut SimpleTextOutputProtocol) -> Status {
    serial::write_str("\x1b[2J\x1b[H");

    OUTPUT_MODE.update(|mode| {
        mode.cursor_column = 0;
        mode.cursor_row = 0;
    });

    // Clear the ENTIRE framebuffer (bootloader expects full screen)
    with_state_mut(|console| {
        let Some(ref fb) = console.efi_framebuffer else {
            return;
        };

        // Clear entire framebuffer with the current background color
        let (bg_r, bg_g, bg_b) = console.bg_color;
        unsafe {
            fb.fill_solid(bg_r, bg_g, bg_b);
        }

        // Reset console to use full screen with centering
        let (cols, rows, delta_x, delta_y) = compute_centered_text_layout(fb);

        console.start_row = 0;
        console.dimensions = (cols, rows);
        console.cursor_pos = (0, 0);
        console.delta_x = delta_x;
        console.delta_y = delta_y;
    });

    Status::SUCCESS
}

extern "efiapi" fn text_output_set_cursor_position(
    _this: *mut SimpleTextOutputProtocol,
    column: usize,
    row: usize,
) -> Status {
    // Send ANSI cursor position sequence
    // ESC [ row ; column H
    let mut buf = [0u8; 16];
    let len = format_cursor_pos(&mut buf, row + 1, column + 1);
    for &byte in buf.iter().take(len) {
        serial::write_byte(byte);
    }

    OUTPUT_MODE.update(|mode| {
        mode.cursor_column = column as i32;
        mode.cursor_row = row as i32;
    });

    // Update framebuffer cursor position
    // Row is relative to the EFI console area, so add start_row to get absolute row
    with_state_mut(|console| {
        let start_row = console.start_row;
        console.cursor_pos = (column as u32, start_row + row as u32);
    });

    Status::SUCCESS
}

extern "efiapi" fn text_output_enable_cursor(
    _this: *mut SimpleTextOutputProtocol,
    visible: Boolean,
) -> Status {
    let is_visible: bool = visible.into();
    OUTPUT_MODE.update(|mode| mode.cursor_visible = visible);

    if is_visible {
        serial::write_str("\x1b[?25h"); // Show cursor
    } else {
        serial::write_str("\x1b[?25l"); // Hide cursor
    }

    Status::SUCCESS
}

// ============================================================================
// Helper Functions
// ============================================================================

/// Format ANSI color escape sequence
fn format_ansi_color(buf: &mut [u8], fg: u8, bg: u8) -> usize {
    // ESC [ fg ; bg m
    buf[0] = 0x1b;
    buf[1] = b'[';

    let mut pos = 2;

    // Foreground
    if fg >= 100 {
        buf[pos] = b'1';
        pos += 1;
    }
    if fg >= 10 {
        buf[pos] = b'0' + (fg / 10) % 10;
        pos += 1;
    }
    buf[pos] = b'0' + fg % 10;
    pos += 1;

    buf[pos] = b';';
    pos += 1;

    // Background
    if bg >= 10 {
        buf[pos] = b'0' + bg / 10;
        pos += 1;
    }
    buf[pos] = b'0' + bg % 10;
    pos += 1;

    buf[pos] = b'm';
    pos += 1;

    pos
}

/// Format ANSI cursor position escape sequence
fn format_cursor_pos(buf: &mut [u8], row: usize, col: usize) -> usize {
    // ESC [ row ; col H
    buf[0] = 0x1b;
    buf[1] = b'[';

    let mut pos = 2;

    // Row
    if row >= 10 {
        buf[pos] = b'0' + (row / 10) as u8;
        pos += 1;
    }
    buf[pos] = b'0' + (row % 10) as u8;
    pos += 1;

    buf[pos] = b';';
    pos += 1;

    // Column
    if col >= 10 {
        buf[pos] = b'0' + (col / 10) as u8;
        pos += 1;
    }
    buf[pos] = b'0' + (col % 10) as u8;
    pos += 1;

    buf[pos] = b'H';
    pos += 1;

    pos
}

/// Check if keyboard input is truly available.
///
/// This attempts to actually read a key from all input sources. If a key
/// is obtained, it is stashed in `pending_key` so the next `ReadKeyStroke`
/// or `ReadKeyStrokeEx` call will return it immediately. This prevents
/// false positives from modifier-only scancodes or mouse data in the PS/2
/// output buffer that would cause `has_key()` to return true without any
/// actual EFI key being produced.
pub(crate) fn keyboard_check_ready() -> bool {
    with_state_mut(|console| {
        let input = &mut console.input;

        // Already have a pending key from a previous check
        if input.pending_key.is_some() || input.has_queued_key() {
            return true;
        }

        // Attempt to read a real key
        if let Some(key) = try_read_key(input) {
            // Stash it for the next ReadKeyStroke/ReadKeyStrokeEx call
            input.pending_key = Some(key);
            true
        } else {
            false
        }
    })
}

/// Compute the centered text layout for a framebuffer.
///
/// Returns `(cols, rows, delta_x, delta_y)` where `cols`/`rows` are the text
/// grid dimensions and `delta_x`/`delta_y` are the pixel offsets to center
/// the grid within the framebuffer (matching EDK2 GraphicsConsole behavior).
pub(crate) fn compute_centered_text_layout(
    fb: &crate::platform::FramebufferConfig,
) -> (u32, u32, u32, u32) {
    let cols = fb.width / CHAR_WIDTH;
    let rows = fb.height / CHAR_HEIGHT;
    let delta_x = (fb.width - cols * CHAR_WIDTH) / 2;
    let delta_y = (fb.height - rows * CHAR_HEIGHT) / 2;
    (cols, rows, delta_x, delta_y)
}

/// Output a string to the console (helper for internal use)
pub fn console_print(s: &str) {
    for byte in s.bytes() {
        match byte {
            b'\n' => {
                serial::write_byte(b'\r');
                serial::write_byte(b'\n');
            }
            _ => {
                serial::write_byte(byte);
            }
        }
    }
}

#[cfg(test)]
mod escape_tests {
    use super::*;
    use scan_codes::*;

    fn expire_state(state: &mut InputState) {
        let expired = crate::time::Timeout::from_ms(0);
        match &mut state.escape {
            EscapeState::Esc { deadline }
            | EscapeState::Sequence { deadline, .. }
            | EscapeState::DiscardCsi { deadline } => {
                *deadline = expired;
            }
            _ => panic!("expected Esc, Sequence, or DiscardCsi state"),
        }
    }

    #[test]
    fn split_csi_and_ss3_sequences_survive_empty_polls_before_timeout() {
        let mut state = InputState::new();
        let cases: &[(&[u8], u16)] = &[
            (b"\x1b[A", SCAN_UP),
            (b"\x1b[B", SCAN_DOWN),
            (b"\x1b[C", SCAN_RIGHT),
            (b"\x1b[D", SCAN_LEFT),
            (b"\x1b[H", SCAN_HOME),
            (b"\x1b[F", SCAN_END),
            (b"\x1b[3~", SCAN_DELETE),
            (b"\x1bOP", SCAN_F1),
            (b"\x1bOS", SCAN_F4),
            (b"\x1b[[A", SCAN_F1),
            (b"\x1b[15~", SCAN_F5),
            (b"\x1b[24~", SCAN_F12),
            (b"\x1b[1;5C", SCAN_RIGHT),
            (b"\x1b[3;5~", SCAN_DELETE),
        ];

        for &(seq, expected_scan) in cases {
            let mut got = None;
            for (i, &byte) in seq.iter().enumerate() {
                let mut one = Some(byte);
                let res = poll_serial_efi_key(&mut state, || one.take());
                if i + 1 < seq.len() {
                    assert_eq!(res, None, "premature decode on {seq:?}");
                    // An empty poll before the deadline expires must NOT abort the sequence.
                    assert_eq!(poll_serial_efi_key(&mut state, || None), None);
                } else {
                    got = res;
                }
            }
            assert_eq!(got, Some((expected_scan, 0)), "failed on {seq:?}");
            assert!(matches!(state.escape, EscapeState::Idle));
        }
    }

    #[test]
    fn pending_fifo_bytes_complete_sequence_even_after_deadline_passed() {
        let mut state = InputState::new();
        let mut esc = Some(0x1Bu8);
        assert_eq!(poll_serial_efi_key(&mut state, || esc.take()), None);
        assert!(matches!(state.escape, EscapeState::Esc { .. }));

        // Simulate firmware stall past the deadline while `[A` buffered in FIFO.
        expire_state(&mut state);
        let mut rest = b"[A".iter().copied();
        assert_eq!(
            poll_serial_efi_key(&mut state, || rest.next()),
            Some((SCAN_UP, 0))
        );
        assert!(matches!(state.escape, EscapeState::Idle));
    }

    #[test]
    fn inter_byte_deadline_refreshes_on_each_received_byte() {
        let mut state = InputState::new();
        let mut esc = Some(0x1Bu8);
        assert_eq!(poll_serial_efi_key(&mut state, || esc.take()), None);

        // Expire the first deadline, then receive '[' — deadline must refresh.
        expire_state(&mut state);
        let mut bracket = Some(b'[');
        assert_eq!(poll_serial_efi_key(&mut state, || bracket.take()), None);
        assert!(matches!(
            state.escape,
            EscapeState::Sequence {
                kind: SequenceKind::Csi,
                ..
            }
        ));

        // An empty poll right after receiving '[' must NOT expire the sequence.
        assert_eq!(poll_serial_efi_key(&mut state, || None), None);

        let mut tail = b"1;5C".iter().copied();
        assert_eq!(
            poll_serial_efi_key(&mut state, || tail.next()),
            Some((SCAN_RIGHT, 0))
        );
        assert!(matches!(state.escape, EscapeState::Idle));
    }

    #[test]
    fn bare_esc_expires_when_fifo_empty_without_swallowing_next_key() {
        let mut state = InputState::new();
        let mut esc = Some(0x1Bu8);
        assert_eq!(poll_serial_efi_key(&mut state, || esc.take()), None);
        assert!(matches!(state.escape, EscapeState::Esc { .. }));

        expire_state(&mut state);
        assert_eq!(
            poll_serial_efi_key(&mut state, || None),
            Some((SCAN_ESC, 0))
        );
        assert!(matches!(state.escape, EscapeState::Idle));

        let mut next = Some(b's');
        assert_eq!(
            poll_serial_efi_key(&mut state, || next.take()),
            Some((0, u16::from(b's')))
        );
    }

    #[test]
    fn bare_esc_followed_by_ordinary_key_queues_second_key() {
        let mut state = InputState::new();
        let mut bytes = b"\x1bq".iter().copied();
        assert_eq!(
            poll_serial_efi_key(&mut state, || bytes.next()),
            Some((SCAN_ESC, 0))
        );
        assert_eq!(
            poll_serial_efi_key(&mut state, || bytes.next()),
            Some((0, u16::from(b'q')))
        );
        assert!(matches!(state.escape, EscapeState::Idle));
    }

    #[test]
    fn stale_incomplete_csi_expires_cleanly_without_wedging() {
        let mut state = InputState::new();
        let mut prefix = b"\x1b[".iter().copied();
        assert_eq!(poll_serial_efi_key(&mut state, || prefix.next()), None);
        assert!(matches!(state.escape, EscapeState::Sequence { .. }));

        // Empty poll after deadline drops the incomplete CSI cleanly.
        expire_state(&mut state);
        assert_eq!(poll_serial_efi_key(&mut state, || None), None);
        assert!(matches!(state.escape, EscapeState::Idle));

        // Subsequent byte is decoded as ordinary input.
        let mut next = Some(b'A');
        assert_eq!(
            poll_serial_efi_key(&mut state, || next.take()),
            Some((0, u16::from(b'A')))
        );
    }

    #[test]
    fn overlong_csi_discards_until_final_byte_esc_or_timeout() {
        let mut state = InputState::new();
        // 20 parameter bytes (> ESCAPE_BUF_SIZE = 16) followed by final byte 's' and ordinary 'x'.
        let mut bytes = b"\x1b[1;2;3;4;5;6;7;8;9;0s".iter().copied();
        assert_eq!(poll_serial_efi_key(&mut state, || bytes.next()), None);
        // Drain remaining bytes in second poll (first poll drained 16 bytes).
        assert_eq!(poll_serial_efi_key(&mut state, || bytes.next()), None);
        assert!(matches!(state.escape, EscapeState::Idle));

        let mut next = Some(b'x');
        assert_eq!(
            poll_serial_efi_key(&mut state, || next.take()),
            Some((0, u16::from(b'x')))
        );

        // Fresh ESC during DiscardCsi starts a new sequence cleanly.
        let mut overlong_then_up = b"\x1b[012345678901234567\x1b[A".iter().copied();
        assert_eq!(
            poll_serial_efi_key(&mut state, || overlong_then_up.next()),
            None
        );
        assert_eq!(
            poll_serial_efi_key(&mut state, || overlong_then_up.next()),
            Some((SCAN_UP, 0))
        );

        // Timeout during DiscardCsi returns cleanly to Idle.
        let mut stalled = b"\x1b[012345678901234567".iter().copied();
        assert_eq!(poll_serial_efi_key(&mut state, || stalled.next()), None);
        assert_eq!(poll_serial_efi_key(&mut state, || stalled.next()), None);
        assert!(matches!(state.escape, EscapeState::DiscardCsi { .. }));
        expire_state(&mut state);
        assert_eq!(poll_serial_efi_key(&mut state, || None), None);
        assert!(matches!(state.escape, EscapeState::Idle));
    }

    #[test]
    fn bare_nul_and_esc_nul_do_not_yield_phantom_zero_key() {
        let mut state = InputState::new();
        let mut nul = Some(0x00u8);
        assert_eq!(poll_serial_efi_key(&mut state, || nul.take()), None);
        assert!(matches!(state.escape, EscapeState::Idle));

        let mut esc_nul = b"\x1b\x00".iter().copied();
        assert_eq!(
            poll_serial_efi_key(&mut state, || esc_nul.next()),
            Some((SCAN_ESC, 0))
        );
        assert_eq!(poll_serial_efi_key(&mut state, || None), None);
        assert!(matches!(state.escape, EscapeState::Idle));
    }

    #[test]
    fn modified_csi_rejects_cpr_and_invalid_modifiers() {
        let mut state = InputState::new();
        let rejected: &[&[u8]] = &[
            b"\x1b[24;80R", // Cursor Position Report (must not map to F3)
            b"\x1b[1;80R",  // Out-of-range modifier
            b"\x1b[2;5R",   // Primary != 1 for letter final
            b"\x1b[1;1C",   // Modifier < 2
            b"\x1b[1;9C",   // Modifier > 8
            b"\x1b[1;5;2C", // Extra parameter
            b"\x1b[3;9~",   // Out-of-range modifier for tilde form
            b"\x1b[?1;5C",  // Private-mode prefix
        ];
        for &seq in rejected {
            let mut it = seq.iter().copied();
            assert_eq!(
                poll_serial_efi_key(&mut state, || it.next()),
                None,
                "should reject {seq:?}"
            );
            assert!(matches!(state.escape, EscapeState::Idle));
        }

        // Valid standard xterm modified keys still decode.
        let mut f3 = b"\x1b[1;2R".iter().copied();
        assert_eq!(
            poll_serial_efi_key(&mut state, || f3.next()),
            Some((SCAN_F3, 0))
        );
    }
}
