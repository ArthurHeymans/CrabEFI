//! PS/2 Keyboard Driver (i8042 Controller)
//!
//! This module provides a driver for the Intel 8042 keyboard controller,
//! which is the standard PS/2 keyboard interface on x86 systems.
//!
//! # Scancode Translation
//!
//! The keyboard is configured to use scancode set 1 (or set 2 with controller
//! translation enabled), which is the IBM PC/AT compatible format.
//!
//! # References
//!
//! - libpayload: `payloads/libpayload/drivers/i8042/keyboard.c`
//! - OSDev Wiki: https://wiki.osdev.org/PS/2_Keyboard

use spin::Mutex;
use tock_registers::interfaces::{Readable, Writeable};
use tock_registers::register_bitfields;

use super::i8042::Controller;
use crate::arch::x86::port_regs::{PortAliased8, PortReadWrite8};
use crate::time::Timeout;

// ============================================================================
// Register Definitions using tock-registers
// ============================================================================

register_bitfields![u8,
    /// Status register bits (read from port 0x64)
    pub Status [
        /// Output buffer full - data available to read from port 0x60
        OUTPUT_FULL OFFSET(0) NUMBITS(1) [],
        /// Input buffer full - controller busy, don't write yet
        INPUT_FULL OFFSET(1) NUMBITS(1) [],
        /// System flag - set after successful self-test
        SYSTEM_FLAG OFFSET(2) NUMBITS(1) [],
        /// Command/Data - 0 = data written to 0x60, 1 = command written to 0x64
        CMD_DATA OFFSET(3) NUMBITS(1) [],
        /// Keyboard inhibit - 0 = keyboard enabled, 1 = keyboard inhibited
        INHIBIT OFFSET(4) NUMBITS(1) [],
        /// Auxiliary output buffer full - data is from mouse if set
        AUX_DATA OFFSET(5) NUMBITS(1) [],
        /// Timeout error
        TIMEOUT_ERR OFFSET(6) NUMBITS(1) [],
        /// Parity error
        PARITY_ERR OFFSET(7) NUMBITS(1) [],
    ],

    /// Configuration byte bits (read/write via commands 0x20/0x60)
    pub Config [
        /// Enable keyboard interrupt (IRQ1)
        KB_INT OFFSET(0) NUMBITS(1) [],
        /// Enable auxiliary (mouse) interrupt (IRQ12)
        AUX_INT OFFSET(1) NUMBITS(1) [],
        /// System flag (POST passed)
        SYSTEM OFFSET(2) NUMBITS(1) [],
        /// Reserved - should be zero
        RESERVED OFFSET(3) NUMBITS(1) [],
        /// Disable keyboard clock
        KB_DISABLE OFFSET(4) NUMBITS(1) [],
        /// Disable auxiliary (mouse) clock
        AUX_DISABLE OFFSET(5) NUMBITS(1) [],
        /// Enable scancode translation (set 2 -> set 1)
        TRANSLATION OFFSET(6) NUMBITS(1) [],
        /// Reserved - should be zero
        RESERVED2 OFFSET(7) NUMBITS(1) [],
    ],
];

/// PS/2 controller port addresses
pub(crate) mod ports {
    /// Data port address (read/write)
    pub const DATA: u16 = 0x60;
    /// Status register (read) / Command register (write) address
    pub const STATUS_CMD: u16 = 0x64;
}

/// Controller commands (written to port 0x64)
mod cmd {
    /// Read controller configuration byte
    pub const READ_CONFIG: u8 = 0x20;
    /// Write controller configuration byte
    pub const WRITE_CONFIG: u8 = 0x60;
    /// Disable auxiliary (mouse) port
    pub const DISABLE_AUX: u8 = 0xA7;
    /// Enable auxiliary (mouse) port
    pub const ENABLE_AUX: u8 = 0xA8;
    /// Controller self-test
    pub const SELF_TEST: u8 = 0xAA;
    /// Test keyboard port
    pub const TEST_KB: u8 = 0xAB;
    /// Disable keyboard port
    pub const DISABLE_KB: u8 = 0xAD;
    /// Enable keyboard port
    pub const ENABLE_KB: u8 = 0xAE;
}

/// Keyboard commands (written to port 0x60)
mod kb_cmd {
    /// Disable scanning and restore defaults
    pub const DISABLE: u8 = 0xF5;
    /// Select scancode set (followed by the set number)
    pub const SCAN_SET: u8 = 0xF0;
    /// Enable scanning
    pub const ENABLE: u8 = 0xF4;
    /// Reset and self-test
    pub const RESET: u8 = 0xFF;
}

/// Keyboard response codes
mod response {
    /// Command acknowledged
    pub const ACK: u8 = 0xFA;
    /// Resend last command
    pub const RESEND: u8 = 0xFE;
    /// Self-test passed
    pub const SELF_TEST_PASS: u8 = 0xAA;
}

/// Bit masks for raw byte manipulation
///
/// Note: tock-registers Field::mask is unshifted, so we define these
/// pre-shifted constants for use with raw byte operations.
pub(crate) mod masks {
    // Status register bits
    pub const OUTPUT_FULL: u8 = 1 << 0;
    pub const AUX_DATA: u8 = 1 << 5;

    // Config byte bits
    pub const KB_INT: u8 = 1 << 0;
    pub const AUX_INT: u8 = 1 << 1;
    pub const SYSTEM: u8 = 1 << 2;
    pub const KB_DISABLE: u8 = 1 << 4;
    pub const AUX_DISABLE: u8 = 1 << 5;
    pub const TRANSLATION: u8 = 1 << 6;
}

// ============================================================================
// PS/2 Port Registers
// ============================================================================

/// PS/2 controller I/O port registers
struct PS2Ports {
    /// Data port (0x60) - read/write keyboard data
    data: PortReadWrite8<()>,
    /// Status register (read) / Command register (write) at port 0x64
    status_cmd: PortAliased8<Status::Register, ()>,
}

impl PS2Ports {
    /// Create PS/2 port register set
    const fn new() -> Self {
        Self {
            data: PortReadWrite8::new(ports::DATA),
            status_cmd: PortAliased8::new(ports::STATUS_CMD),
        }
    }
}

impl Controller for PS2Ports {
    fn status(&self) -> u8 {
        self.status_cmd.get()
    }

    fn read_data(&self) -> u8 {
        self.data.get()
    }

    fn write_data(&self, byte: u8) {
        self.data.set(byte);
    }

    fn write_command(&self, byte: u8) {
        self.status_cmd.set(byte);
    }
}

// ============================================================================
// Keyboard State
// ============================================================================

/// Maximum time (ms) to wait for the keyboard BAT (Basic Assurance Test)
/// response after sending the RESET command.
///
/// Laptop EC-emulated keyboards (ThinkPad H8 etc.) may need up to a second
/// to respond. Allow the same total reset window as SeaBIOS (1 s ACK + 4 s BAT).
/// If the deadline expires we enable scanning anyway — some firmware payload
/// environments do the same ("just configure and go") because the EC may not
/// be ready to respond at all when we start.
const BAT_SPINUP_TIMEOUT_MS: u64 = 5000;

/// Two-phase initialization state for the PS/2 keyboard.
///
/// Phase 1 (synchronous, in `init()`):
///   Controller detection, self-test, port test, config setup.
///   Fast — takes microseconds.
///
/// Phase 2 (deferred, driven by polling):
///   Keyboard RESET (0xFF) + BAT self-test (expects 0xAA back).
///   Can take seconds on slow keyboards. Checked lazily on each
///   `has_key()` / `try_read_key()` call so boot is not blocked.
#[derive(Clone, Copy)]
enum InitState {
    /// No controller detected or init not yet called.
    NotStarted,
    /// Controller self-test passed. RESET (0xFF) has been sent; waiting
    /// for ACK + BAT result (0xAA). Deadline is an absolute TSC value.
    WaitingForBat { deadline: u64 },
    /// Keyboard fully initialized and ready for scancodes.
    Ready,
    /// Initialization failed (controller absent, self-test failed, or
    /// scanning could not be configured). No further attempts will be made.
    Failed,
}

/// Modifier key state
#[derive(Clone, Copy, Default)]
struct Modifiers {
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps_lock: bool,
}

/// Keyboard driver state
struct KeyboardState {
    /// Two-phase initialization state
    init_state: InitState,
    /// Current modifier key state
    modifiers: Modifiers,
    /// Whether we're in an extended scancode sequence (0xE0 prefix)
    extended: bool,
    /// Remaining payload bytes to skip for an 0xE1 (Pause/Break) sequence
    pause_skip: u8,
    /// PS/2 port registers
    ports: PS2Ports,
}

impl KeyboardState {
    const fn new() -> Self {
        KeyboardState {
            init_state: InitState::NotStarted,
            modifiers: Modifiers {
                shift: false,
                ctrl: false,
                alt: false,
                caps_lock: false,
            },
            extended: false,
            pause_skip: 0,
            ports: PS2Ports::new(),
        }
    }

    /// Whether the keyboard is fully initialized and ready for scancodes.
    fn is_ready(&self) -> bool {
        matches!(self.init_state, InitState::Ready)
    }

    fn wait_input_ready(&self) -> bool {
        self.ports.wait_input_ready()
    }

    fn wait_output_ready(&self) -> bool {
        self.ports.wait_output_ready()
    }

    fn send_controller_cmd(&self, command: u8) -> bool {
        self.ports.send_controller_cmd(command)
    }

    fn send_keyboard_cmd(&self, command: u8) -> bool {
        self.ports.send_device_byte(false, command)
    }

    fn flush_output(&self) -> bool {
        self.ports.flush_output()
    }
}

/// Global keyboard state
static KEYBOARD: Mutex<KeyboardState> = Mutex::new(KeyboardState::new());

// ============================================================================
// Public API
// ============================================================================

/// Initialize the PS/2 keyboard controller (phase 1) and start deferred
/// keyboard reset (phase 2).
///
/// Phase 1 runs synchronously and is fast (microseconds): controller
/// detection, self-test, port test, configuration.
///
/// Phase 2 sends the keyboard RESET command (0xFF) and returns immediately.
/// The BAT (Basic Assurance Test) response is checked lazily on each
/// `has_key()` / `try_read_key()` poll, so boot is never blocked waiting
/// for a slow keyboard. AUX discovery is deferred too, until this transaction
/// releases the shared controller.
pub fn init() {
    let mut kb = KEYBOARD.lock();

    if !matches!(kb.init_state, InitState::NotStarted) {
        return;
    }

    log::debug!("Initializing PS/2 keyboard controller");

    // Check if controller exists (0xFF means no hardware)
    if kb.ports.status_cmd.get() == 0xFF {
        log::warn!("No PS/2 keyboard controller found");
        kb.init_state = InitState::Failed;
        return;
    }

    // ---- Phase 1: controller-side init (synchronous, fast) ----

    // Disable both ports during initialization
    if !kb.send_controller_cmd(cmd::DISABLE_KB)
        || !kb.send_controller_cmd(cmd::DISABLE_AUX)
        || !kb.flush_output()
    {
        log::warn!("Failed to inhibit PS/2 interfaces");
        kb.init_state = InitState::Failed;
        return;
    }

    // Perform controller self-test
    if !kb.send_controller_cmd(cmd::SELF_TEST) {
        log::warn!("PS/2 controller self-test command failed");
        kb.init_state = InitState::Failed;
        return;
    }

    if !kb.wait_output_ready() {
        log::warn!("PS/2 controller self-test timeout");
        kb.init_state = InitState::Failed;
        return;
    }

    let result = kb.ports.data.get();
    if result != 0x55 {
        log::warn!("PS/2 controller self-test failed: {:#x}", result);
        kb.init_state = InitState::Failed;
        return;
    }

    // Self-test can reset the configuration. Inhibit both ports again before
    // reading untagged controller replies.
    if !kb.send_controller_cmd(cmd::DISABLE_KB)
        || !kb.send_controller_cmd(cmd::DISABLE_AUX)
        || !kb.flush_output()
    {
        kb.init_state = InitState::Failed;
        return;
    }

    // Test keyboard port
    if !kb.send_controller_cmd(cmd::TEST_KB) {
        log::warn!("PS/2 keyboard port test command failed");
        kb.init_state = InitState::Failed;
        return;
    }

    if !kb.wait_output_ready() {
        log::warn!("PS/2 keyboard port test timeout");
        kb.init_state = InitState::Failed;
        return;
    }

    let result = kb.ports.data.get();
    if result != 0x00 {
        log::warn!("PS/2 keyboard port test failed: {:#x}", result);
        kb.init_state = InitState::Failed;
        return;
    }

    // Read and modify controller configuration while both ports are inhibited.
    if !kb.send_controller_cmd(cmd::READ_CONFIG) {
        log::warn!("Failed to read PS/2 controller config");
        kb.init_state = InitState::Failed;
        return;
    }

    if !kb.wait_output_ready() {
        log::warn!("PS/2 controller config read timeout");
        kb.init_state = InitState::Failed;
        return;
    }

    let mut config_byte = kb.ports.data.get();

    // Poll translated set 2, enabling only the keyboard. AUX must stay
    // inhibited until RESET/BAT and the keyboard command exchange complete.
    config_byte |= masks::TRANSLATION | masks::SYSTEM | masks::AUX_DISABLE;
    config_byte &= !(masks::KB_INT | masks::AUX_INT | masks::KB_DISABLE);

    if !kb.send_controller_cmd(cmd::WRITE_CONFIG) {
        log::warn!("Failed to write PS/2 controller config");
        kb.init_state = InitState::Failed;
        return;
    }

    if !kb.wait_input_ready() {
        kb.init_state = InitState::Failed;
        return;
    }

    kb.ports.data.set(config_byte);

    // ---- Phase 2: keyboard-side reset (deferred) ----
    //
    // Send RESET (0xFF) to the keyboard. The keyboard will respond with
    // ACK (0xFA) then perform its BAT, eventually sending 0xAA (pass)
    // or 0xFC (fail). On slow keyboards this can take seconds.
    //
    // We don't wait here — poll_bat_completion() checks for the result
    // on every has_key()/try_read_key() call.
    if !kb.wait_input_ready() {
        log::warn!("PS/2 keyboard not ready for RESET command");
        kb.init_state = InitState::Failed;
        return;
    }
    kb.ports.data.set(kb_cmd::RESET);

    let deadline = Timeout::from_ms(BAT_SPINUP_TIMEOUT_MS);
    kb.init_state = InitState::WaitingForBat {
        deadline: deadline.raw_deadline(),
    };
    log::debug!("PS/2 keyboard RESET sent, waiting for BAT (deferred)");
}

/// AUX discovery shares the controller's untagged command replies. Do not
/// start it while the keyboard RESET transaction still owns the data port.
///
/// Returns `Some(keyboard_ready)` when AUX discovery may run: `Some(true)`
/// means the keyboard is active and `init_aux` should re-enable scanning
/// (`0xF4`) after restoring the keyboard clock.
#[cfg(feature = "ui")]
pub(super) fn ready_for_aux_init() -> Option<bool> {
    let mut kb = KEYBOARD.lock();
    poll_bat_completion(&mut kb);
    aux_init_allowed(kb.init_state).then_some(kb.is_ready())
}

#[cfg(any(feature = "ui", test))]
fn aux_init_allowed(state: InitState) -> bool {
    matches!(state, InitState::Ready | InitState::Failed)
}

/// Drive the deferred keyboard BAT state machine forward.
///
/// Called from `has_key()`, `try_read_key()`, and `cleanup()` on every poll.
/// Does not block. Transitions to `Ready` or `Failed` when the BAT completes,
/// fails, or times out.
///
/// # AUX byte routing
/// AUX (mouse/touchpad) bytes that arrive while we wait for BAT are forwarded
/// to the mouse driver rather than discarded. On ThinkPads and other laptops
/// the EC may start sending touchpad data before the keyboard BAT completes —
/// SeaBIOS `ps2_recvbyte` shows the same pattern: check `I8042_STR_AUXDATA`
/// before deciding what to do with a byte.
///
/// # Timeout behaviour
/// On deadline expiry we enable scanning without a successful BAT. This mirrors
/// firmware-payload behaviour that "just configure and go" — if the controller
/// passed self-test the keyboard is most likely functional regardless of whether
/// the EC responded to RESET in time.
fn poll_bat_completion(kb: &mut KeyboardState) {
    let raw_deadline = match kb.init_state {
        InitState::WaitingForBat { deadline } => deadline,
        _ => return,
    };

    let deadline = Timeout::from_raw(raw_deadline);

    // Read status once so OUTPUT_FULL and AUX_DATA are checked atomically.
    let status = kb.ports.status_cmd.get();

    if (status & masks::OUTPUT_FULL) != 0 {
        if (status & masks::AUX_DATA) != 0 {
            // A mouse/touchpad byte arrived while we were waiting for BAT.
            // Route it to the AUX FIFO so the mouse driver can process it;
            // do NOT treat it as a keyboard BAT response.
            let byte = kb.ports.data.get();
            #[cfg(feature = "ui")]
            crate::drivers::mouse::push_aux_byte(byte);
            #[cfg(not(feature = "ui"))]
            let _ = byte;
            return; // keep waiting for BAT
        }

        let byte = kb.ports.data.get();
        match byte {
            response::ACK => {
                // ACK for the RESET command — still waiting for 0xAA.
            }
            response::SELF_TEST_PASS => {
                // BAT passed (0xAA) — keyboard is ready.
                finish_init(kb);
            }
            response::RESEND => {
                // Keyboard requests retransmission of RESET.
                if !deadline.is_expired() && kb.wait_input_ready() {
                    kb.ports.data.set(kb_cmd::RESET);
                    log::debug!("PS/2 keyboard BAT: RESEND, retrying RESET");
                } else {
                    // Deadline expired or controller busy — proceed without BAT.
                    log::debug!("PS/2 keyboard BAT: RESEND past deadline, enabling anyway");
                    finish_init(kb);
                }
            }
            0xFC | 0xFD => {
                // BAT self-test failed.
                log::warn!("PS/2 keyboard BAT failed: {:#x}", byte);
                kb.init_state = InitState::Failed;
            }
            _ => {
                // Spurious byte (e.g. leftover scancode from before RESET).
                log::debug!("PS/2 BAT: ignoring spurious byte {:#x}", byte);
            }
        }
        return;
    }

    // No data yet — check deadline.
    if deadline.is_expired() {
        // The keyboard did not respond in time. Proceed without BAT: the
        // controller passed self-test so the keyboard is most likely functional
        // (EC may simply not have been ready yet).
        log::debug!(
            "PS/2 keyboard BAT timeout ({}ms), enabling scanning without BAT",
            BAT_SPINUP_TIMEOUT_MS,
        );
        finish_init(kb);
    }
}

/// Complete keyboard initialization after BAT (or after BAT timeout
/// fallback). Enables scanning and transitions to `Ready`.
fn finish_init(kb: &mut KeyboardState) {
    // Establish the scan set explicitly; do not rely on an EC's RESET defaults.
    // AUX is still inhibited, so its replies cannot steal these ACKs.
    if !configure_keyboard(|command| kb.send_keyboard_cmd(command)) {
        log::warn!("Failed to configure PS/2 keyboard scanning");
        kb.init_state = InitState::Failed;
        return;
    }

    kb.init_state = InitState::Ready;
    log::info!("PS/2 keyboard initialized");
}

/// Retry the complete scan-set transaction after a missing ACK. AUX must stay
/// inhibited until all four commands succeed or the bounded attempts run out;
/// enabling scanning alone cannot establish the scan set expected by the parser.
fn configure_keyboard(mut send: impl FnMut(u8) -> bool) -> bool {
    for _ in 0..3 {
        if send(kb_cmd::DISABLE) && send(kb_cmd::SCAN_SET) && send(0x02) && send(kb_cmd::ENABLE) {
            return true;
        }
    }
    false
}

/// Cleanup the keyboard controller before ExitBootServices
///
/// This re-enables keyboard interrupts (IRQ1) so Linux can properly
/// initialize the i8042 driver. Without this, the keyboard may not
/// work after booting Linux.
pub fn cleanup() {
    // Capture whether AUX is enabled before taking KEYBOARD.lock() (preserving
    // the MOUSE -> KEYBOARD lock order) and before inhibiting AUX with 0xA7.
    #[cfg(feature = "ui")]
    let restore_aux = super::mouse::is_available();
    #[cfg(not(feature = "ui"))]
    let restore_aux = false;

    let mut kb = KEYBOARD.lock();

    // Drive the BAT state machine one last time before handoff.
    poll_bat_completion(&mut kb);

    // Skip only if init() was never called (no hardware was probed).
    // Even if BAT never completed we must write KB_INT so the OS keyboard
    // driver can receive IRQ1 — both SeaBIOS and GRUB restore the config
    // byte unconditionally before handing off to the OS.
    if matches!(kb.init_state, InitState::NotStarted) {
        return;
    }

    log::debug!("Cleaning up PS/2 keyboard controller for OS handoff");

    if cleanup_controller(&kb.ports, restore_aux) {
        log::debug!("PS/2 keyboard controller ready for OS (IRQ1 enabled)");
    }
}

/// Inhibit both PS/2 ports and drain stale bytes before reading and updating
/// the untagged controller configuration byte, always restoring the keyboard
/// clock and the prior AUX clock state on every exit path.
fn cleanup_controller(io: &impl Controller, restore_aux: bool) -> bool {
    let mut kb_inhibited = false;
    let mut aux_inhibited = false;

    let updated = (|| {
        // Even a timeout after writing DISABLE_KB/DISABLE_AUX can leave that
        // interface inhibited, so mark each port before issuing its command.
        kb_inhibited = true;
        if !io.send_controller_cmd(cmd::DISABLE_KB) {
            log::warn!("Failed to inhibit PS/2 keyboard during cleanup");
            return false;
        }
        aux_inhibited = true;
        if !io.send_controller_cmd(cmd::DISABLE_AUX) {
            log::warn!("Failed to inhibit PS/2 AUX during cleanup");
            return false;
        }
        if !io.flush_output() {
            log::warn!("Failed to flush PS/2 output buffer during cleanup");
            return false;
        }

        // Read current controller configuration
        if !io.send_controller_cmd(cmd::READ_CONFIG) {
            log::warn!("Failed to read PS/2 controller config during cleanup");
            return false;
        }

        if !io.wait_output_ready() {
            log::warn!("PS/2 controller config read timeout during cleanup");
            return false;
        }

        let mut config_byte = io.read_data();

        // Re-enable keyboard interrupt (IRQ1) and keyboard clock for the OS,
        // and restore the prior AUX clock state rather than leaving AUX
        // inhibited by our temporary DISABLE_AUX above.
        // Keep translation enabled as most OSes expect scancode set 1.
        config_byte = (config_byte | masks::KB_INT) & !masks::KB_DISABLE;
        if restore_aux {
            config_byte &= !masks::AUX_DISABLE;
        } else {
            config_byte |= masks::AUX_DISABLE;
        }

        if !io.send_controller_cmd(cmd::WRITE_CONFIG) {
            log::warn!("Failed to write PS/2 controller config during cleanup");
            return false;
        }

        if !io.wait_input_ready() {
            return false;
        }

        io.write_data(config_byte);
        if !io.wait_input_ready() {
            return false;
        }

        kb_inhibited = false;
        aux_inhibited = false;
        true
    })();

    if kb_inhibited {
        let _ = io.send_controller_cmd(cmd::ENABLE_KB);
    }
    if aux_inhibited && restore_aux {
        let _ = io.send_controller_cmd(cmd::ENABLE_AUX);
    }

    updated
}

/// EFI shift state flags (from UEFI spec Table 107)
pub mod efi_shift_state {
    pub const SHIFT_STATE_VALID: u32 = 0x8000_0000;
    pub const RIGHT_SHIFT_PRESSED: u32 = 0x0000_0001;
    pub const LEFT_SHIFT_PRESSED: u32 = 0x0000_0002;
    pub const RIGHT_CONTROL_PRESSED: u32 = 0x0000_0004;
    pub const LEFT_CONTROL_PRESSED: u32 = 0x0000_0008;
    pub const RIGHT_ALT_PRESSED: u32 = 0x0000_0010;
    pub const LEFT_ALT_PRESSED: u32 = 0x0000_0020;
    pub const RIGHT_LOGO_PRESSED: u32 = 0x0000_0040;
    pub const LEFT_LOGO_PRESSED: u32 = 0x0000_0080;
}

/// EFI toggle state flags (from UEFI spec Table 108)
pub mod efi_toggle_state {
    pub const TOGGLE_STATE_VALID: u8 = 0x80;
    pub const KEY_STATE_EXPOSED: u8 = 0x40;
    pub const SCROLL_LOCK_ACTIVE: u8 = 0x01;
    pub const NUM_LOCK_ACTIVE: u8 = 0x02;
    pub const CAPS_LOCK_ACTIVE: u8 = 0x04;
}

/// Modifier and toggle state of the PS/2 keyboard, without VALID bits.
fn key_state() -> crate::platform::KeyState {
    use efi_shift_state::*;
    use efi_toggle_state::*;

    let kb = KEYBOARD.lock();
    if !kb.is_ready() {
        return crate::platform::KeyState::default();
    }
    let flag = |set: bool, bit| if set { bit } else { 0 };
    crate::platform::KeyState {
        shift_state: flag(kb.modifiers.shift, LEFT_SHIFT_PRESSED)
            | flag(kb.modifiers.ctrl, LEFT_CONTROL_PRESSED)
            | flag(kb.modifiers.alt, LEFT_ALT_PRESSED),
        toggle_state: if kb.modifiers.caps_lock {
            CAPS_LOCK_ACTIVE
        } else {
            0
        },
    }
}

/// Try to read a key from the PS/2 keyboard
///
/// Returns Some((scan_code, unicode_char)) if a key is available, None otherwise.
/// The scan_code and unicode_char follow EFI conventions:
/// - For printable characters: scan_code = 0, unicode_char = ASCII code
/// - For special keys: scan_code = EFI scan code, unicode_char = 0
fn try_read_key() -> Option<(u16, u16)> {
    // Drive deferred BAT, then try PS/2 keyboard
    let mut kb = KEYBOARD.lock();
    poll_bat_completion(&mut kb);

    if !kb.is_ready() {
        return None;
    }

    let status = kb.ports.status_cmd.get();

    // Check if keyboard data is available (not mouse data)
    if (status & masks::OUTPUT_FULL) == 0 {
        return None;
    }

    if (status & masks::AUX_DATA) != 0 {
        // Mouse data — forward to PS/2 mouse driver instead of discarding
        let byte = kb.ports.data.get();
        #[cfg(feature = "ui")]
        crate::drivers::mouse::push_aux_byte(byte);
        #[cfg(not(feature = "ui"))]
        let _ = byte;
        return None;
    }

    let scancode = kb.ports.data.get();

    // Handle the scancode
    process_scancode(&mut kb, scancode)
}

// ============================================================================
// Scancode Processing
// ============================================================================

/// Process a scancode and return the corresponding EFI key
fn process_scancode(kb: &mut KeyboardState, scancode: u8) -> Option<(u16, u16)> {
    // Consume the two payload bytes following an 0xE1 (Pause/Break) prefix
    // without letting 0x1D/0x9D corrupt the Ctrl modifier state.
    if kb.pause_skip > 0 {
        kb.pause_skip -= 1;
        return None;
    }
    if scancode == 0xE1 {
        kb.pause_skip = 2;
        kb.extended = false;
        return None;
    }

    // Extended scancode prefix
    if scancode == 0xE0 {
        kb.extended = true;
        return None;
    }

    // Key release (high bit set)
    let is_release = (scancode & 0x80) != 0;
    let code = scancode & 0x7F;

    let extended = kb.extended;
    kb.extended = false;

    // Handle modifier keys
    if !extended {
        match code {
            0x2A | 0x36 => {
                // Left/Right Shift
                kb.modifiers.shift = !is_release;
                return None;
            }
            0x1D => {
                // Left Control
                kb.modifiers.ctrl = !is_release;
                return None;
            }
            0x38 => {
                // Left Alt
                kb.modifiers.alt = !is_release;
                return None;
            }
            0x3A if !is_release => {
                // Caps Lock toggle
                kb.modifiers.caps_lock = !kb.modifiers.caps_lock;
                return None;
            }
            _ => {}
        }
    } else {
        match code {
            0x1D => {
                // Right Control
                kb.modifiers.ctrl = !is_release;
                return None;
            }
            0x38 => {
                // Right Alt
                kb.modifiers.alt = !is_release;
                return None;
            }
            _ => {}
        }
    }

    // Only process key presses, not releases
    if is_release {
        return None;
    }

    // Convert scancode to EFI key
    if extended {
        scancode_to_efi_extended(code)
    } else {
        scancode_to_efi_normal(kb, code)
    }
}

/// Convert extended scancode (after 0xE0 prefix) to EFI key
fn scancode_to_efi_extended(code: u8) -> Option<(u16, u16)> {
    // EFI scan codes
    const SCAN_UP: u16 = 0x01;
    const SCAN_DOWN: u16 = 0x02;
    const SCAN_RIGHT: u16 = 0x03;
    const SCAN_LEFT: u16 = 0x04;
    const SCAN_HOME: u16 = 0x05;
    const SCAN_END: u16 = 0x06;
    const SCAN_INSERT: u16 = 0x07;
    const SCAN_DELETE: u16 = 0x08;
    const SCAN_PAGE_UP: u16 = 0x09;
    const SCAN_PAGE_DOWN: u16 = 0x0A;

    let scan_code = match code {
        0x48 => SCAN_UP,
        0x50 => SCAN_DOWN,
        0x4D => SCAN_RIGHT,
        0x4B => SCAN_LEFT,
        0x47 => SCAN_HOME,
        0x4F => SCAN_END,
        0x52 => SCAN_INSERT,
        0x53 => SCAN_DELETE,
        0x49 => SCAN_PAGE_UP,
        0x51 => SCAN_PAGE_DOWN,
        _ => return None,
    };

    Some((scan_code, 0))
}

/// Convert normal scancode to EFI key
fn scancode_to_efi_normal(kb: &KeyboardState, code: u8) -> Option<(u16, u16)> {
    // EFI scan codes for function keys
    const SCAN_F1: u16 = 0x0B;
    const SCAN_F2: u16 = 0x0C;
    const SCAN_F3: u16 = 0x0D;
    const SCAN_F4: u16 = 0x0E;
    const SCAN_F5: u16 = 0x0F;
    const SCAN_F6: u16 = 0x10;
    const SCAN_F7: u16 = 0x11;
    const SCAN_F8: u16 = 0x12;
    const SCAN_F9: u16 = 0x13;
    const SCAN_F10: u16 = 0x14;
    const SCAN_F11: u16 = 0x15;
    const SCAN_F12: u16 = 0x16;
    const SCAN_ESC: u16 = 0x17;

    // Function keys and Escape
    let scan_code = match code {
        0x01 => SCAN_ESC,
        0x3B => SCAN_F1,
        0x3C => SCAN_F2,
        0x3D => SCAN_F3,
        0x3E => SCAN_F4,
        0x3F => SCAN_F5,
        0x40 => SCAN_F6,
        0x41 => SCAN_F7,
        0x42 => SCAN_F8,
        0x43 => SCAN_F9,
        0x44 => SCAN_F10,
        0x57 => SCAN_F11,
        0x58 => SCAN_F12,
        _ => 0,
    };

    if scan_code != 0 {
        return Some((scan_code, 0));
    }

    // Regular character keys
    let shift = kb.modifiers.shift;
    let caps = kb.modifiers.caps_lock;
    let ctrl = kb.modifiers.ctrl;

    // US keyboard layout - unshifted characters
    #[rustfmt::skip]
    static UNSHIFTED: [u8; 89] = [
        0,    0x1B, b'1', b'2', b'3', b'4', b'5', b'6',     // 0x00-0x07
        b'7', b'8', b'9', b'0', b'-', b'=', 0x08, b'\t',    // 0x08-0x0F
        b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i',     // 0x10-0x17
        b'o', b'p', b'[', b']', 0x0D, 0,    b'a', b's',     // 0x18-0x1F
        b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';',     // 0x20-0x27
        b'\'', b'`', 0,   b'\\', b'z', b'x', b'c', b'v',    // 0x28-0x2F
        b'b', b'n', b'm', b',', b'.', b'/', 0,    b'*',     // 0x30-0x37
        0,    b' ', 0,    0,    0,    0,    0,    0,        // 0x38-0x3F
        0,    0,    0,    0,    0,    0,    0,    b'7',     // 0x40-0x47
        b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1',     // 0x48-0x4F
        b'2', b'3', b'0', b'.', 0,    0,    0,    0,        // 0x50-0x57
        0,                                                  // 0x58
    ];

    // US keyboard layout - shifted characters
    #[rustfmt::skip]
    static SHIFTED: [u8; 89] = [
        0,    0x1B, b'!', b'@', b'#', b'$', b'%', b'^',     // 0x00-0x07
        b'&', b'*', b'(', b')', b'_', b'+', 0x08, b'\t',    // 0x08-0x0F
        b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I',     // 0x10-0x17
        b'O', b'P', b'{', b'}', 0x0D, 0,    b'A', b'S',     // 0x18-0x1F
        b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':',     // 0x20-0x27
        b'"', b'~', 0,    b'|', b'Z', b'X', b'C', b'V',     // 0x28-0x2F
        b'B', b'N', b'M', b'<', b'>', b'?', 0,    b'*',     // 0x30-0x37
        0,    b' ', 0,    0,    0,    0,    0,    0,        // 0x38-0x3F
        0,    0,    0,    0,    0,    0,    0,    b'7',     // 0x40-0x47
        b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1',     // 0x48-0x4F
        b'2', b'3', b'0', b'.', 0,    0,    0,    0,        // 0x50-0x57
        0,                                                  // 0x58
    ];

    if code as usize >= UNSHIFTED.len() {
        return None;
    }

    let mut ch = if shift {
        SHIFTED[code as usize]
    } else {
        UNSHIFTED[code as usize]
    };

    if ch == 0 {
        return None;
    }

    // Apply caps lock to letters
    if caps && ch.is_ascii_alphabetic() {
        if shift {
            ch = ch.to_ascii_lowercase();
        } else {
            ch = ch.to_ascii_uppercase();
        }
    }

    // Apply control modifier
    if ctrl && ch.is_ascii_alphabetic() {
        ch = ch.to_ascii_lowercase() - b'a' + 1;
    }

    Some((0, ch as u16))
}

/// The i8042 keyboard port as a keyboard.
pub(crate) struct Ps2Keyboard;

impl super::keyboard_common::KeyboardDevice for Ps2Keyboard {
    fn is_available(&mut self) -> bool {
        let mut kb = KEYBOARD.lock();
        // RESET can leave both ACK and BAT queued. Advance initialization
        // without consuming scancodes or waiting for an absent keyboard.
        for _ in 0..2 {
            poll_bat_completion(&mut kb);
        }
        matches!(kb.init_state, InitState::Ready)
    }

    fn is_pending(&mut self) -> bool {
        let mut kb = KEYBOARD.lock();
        for _ in 0..2 {
            poll_bat_completion(&mut kb);
        }
        matches!(kb.init_state, InitState::WaitingForBat { .. })
    }

    fn wait_until_settled(&mut self) {
        loop {
            {
                let mut kb = KEYBOARD.lock();
                poll_bat_completion(&mut kb);
                if !matches!(kb.init_state, InitState::WaitingForBat { .. }) {
                    return;
                }
            }
            crate::time::delay_ms(1);
        }
    }

    fn read_key(&mut self) -> Option<crate::platform::Key> {
        try_read_key().map(|(scancode, unicode_char)| crate::platform::Key {
            scancode,
            unicode_char,
        })
    }

    fn key_state(&mut self) -> crate::platform::KeyState {
        key_state()
    }

    fn stop(&mut self) {
        cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG_COMMANDS: [u8; 4] = [kb_cmd::DISABLE, kb_cmd::SCAN_SET, 0x02, kb_cmd::ENABLE];

    #[test]
    fn keyboard_configuration_succeeds_without_unnecessary_retries() {
        let mut commands = alloc::vec::Vec::new();
        assert!(configure_keyboard(|command| {
            commands.push(command);
            true
        }));
        assert_eq!(commands, CONFIG_COMMANDS);
    }

    #[test]
    fn missing_ack_restarts_the_complete_configuration_at_every_stage() {
        for failed_stage in 0..CONFIG_COMMANDS.len() {
            let mut commands = alloc::vec::Vec::new();
            assert!(configure_keyboard(|command| {
                commands.push(command);
                commands.len() != failed_stage + 1
            }));
            let mut expected = CONFIG_COMMANDS[..=failed_stage].to_vec();
            expected.extend(CONFIG_COMMANDS);
            assert_eq!(commands, expected);
        }
    }

    #[test]
    fn persistent_failure_at_any_stage_exhausts_bounded_full_attempts() {
        for (failed_stage, &failed_command) in CONFIG_COMMANDS.iter().enumerate() {
            let mut commands = alloc::vec::Vec::new();
            assert!(!configure_keyboard(|command| {
                commands.push(command);
                command != failed_command
            }));
            assert_eq!(commands, CONFIG_COMMANDS[..=failed_stage].repeat(3));
        }
    }

    #[test]
    fn aux_discovery_must_not_consume_pending_reset_replies() {
        assert!(!aux_init_allowed(InitState::NotStarted));
        assert!(!aux_init_allowed(InitState::WaitingForBat { deadline: 0 }));
        assert!(aux_init_allowed(InitState::Ready));
        // A missing keyboard must not prevent an AUX-only device from probing.
        assert!(aux_init_allowed(InitState::Failed));
    }

    #[test]
    fn pause_break_e1_sequence_does_not_corrupt_ctrl_modifier() {
        let mut kb = KeyboardState::new();
        // Pause/Break with Ctrl unpressed must not toggle Ctrl on.
        for b in [0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5] {
            assert_eq!(process_scancode(&mut kb, b), None);
            assert!(!kb.modifiers.ctrl);
        }
        // Pause/Break while Left Ctrl is held must not release Ctrl.
        assert_eq!(process_scancode(&mut kb, 0x1D), None);
        assert!(kb.modifiers.ctrl);
        for b in [0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5] {
            assert_eq!(process_scancode(&mut kb, b), None);
            assert!(kb.modifiers.ctrl);
        }
        assert_eq!(process_scancode(&mut kb, 0x9D), None);
        assert!(!kb.modifiers.ctrl);
    }

    struct CleanupController {
        now: core::cell::Cell<u64>,
        config: core::cell::Cell<u8>,
        writing_config: core::cell::Cell<bool>,
        reply_to_config: bool,
        always_output_full: bool,
        output: core::cell::RefCell<alloc::collections::VecDeque<u8>>,
        commands: core::cell::RefCell<alloc::vec::Vec<u8>>,
    }

    impl CleanupController {
        fn new(initial_config: u8) -> Self {
            Self {
                now: core::cell::Cell::new(0),
                config: core::cell::Cell::new(initial_config),
                writing_config: core::cell::Cell::new(false),
                reply_to_config: true,
                always_output_full: false,
                output: core::cell::RefCell::new(alloc::collections::VecDeque::new()),
                commands: core::cell::RefCell::new(alloc::vec::Vec::new()),
            }
        }
    }

    impl Controller for CleanupController {
        fn status(&self) -> u8 {
            if self.always_output_full || !self.output.borrow().is_empty() {
                masks::OUTPUT_FULL
            } else {
                0
            }
        }

        fn read_data(&self) -> u8 {
            self.output.borrow_mut().pop_front().unwrap_or(0xFF)
        }

        fn write_data(&self, byte: u8) {
            if self.writing_config.replace(false) {
                self.config.set(byte);
            }
        }

        fn write_command(&self, byte: u8) {
            self.commands.borrow_mut().push(byte);
            match byte {
                cmd::DISABLE_KB => self.config.set(self.config.get() | masks::KB_DISABLE),
                cmd::ENABLE_KB => self.config.set(self.config.get() & !masks::KB_DISABLE),
                cmd::DISABLE_AUX => self.config.set(self.config.get() | masks::AUX_DISABLE),
                cmd::ENABLE_AUX => self.config.set(self.config.get() & !masks::AUX_DISABLE),
                cmd::READ_CONFIG if self.reply_to_config => {
                    self.output.borrow_mut().push_back(self.config.get());
                }
                cmd::WRITE_CONFIG => self.writing_config.set(true),
                _ => {}
            }
        }

        fn now_us(&self) -> u64 {
            self.now.get()
        }

        fn delay(&self) {
            self.now.set(self.now.get() + 50);
        }
    }

    #[test]
    fn cleanup_restores_kb_and_original_aux_state() {
        // AUX initially enabled (AUX_DISABLE clear), with a stale scancode queued.
        let io = CleanupController::new(masks::TRANSLATION | masks::SYSTEM);
        io.output.borrow_mut().push_back(0x1E);
        assert!(cleanup_controller(&io, true));
        assert_eq!(
            io.config.get(),
            masks::TRANSLATION | masks::SYSTEM | masks::KB_INT
        );

        // AUX initially disabled (AUX_DISABLE set) must remain disabled.
        let io = CleanupController::new(masks::TRANSLATION | masks::SYSTEM | masks::AUX_DISABLE);
        assert!(cleanup_controller(&io, false));
        assert_eq!(
            io.config.get(),
            masks::TRANSLATION | masks::SYSTEM | masks::AUX_DISABLE | masks::KB_INT
        );
    }

    #[test]
    fn cleanup_restores_ports_on_flush_or_read_config_failure() {
        // Stuck output buffer causes flush_output() to fail; both KB and AUX must be restored.
        let mut io = CleanupController::new(masks::TRANSLATION | masks::SYSTEM);
        io.always_output_full = true;
        assert!(!cleanup_controller(&io, true));
        assert_eq!(
            io.config.get() & (masks::KB_DISABLE | masks::AUX_DISABLE),
            0
        );
        assert_eq!(
            *io.commands.borrow(),
            alloc::vec![
                cmd::DISABLE_KB,
                cmd::DISABLE_AUX,
                cmd::ENABLE_KB,
                cmd::ENABLE_AUX
            ]
        );

        // READ_CONFIG timeout with AUX originally disabled restores KB only.
        let mut io =
            CleanupController::new(masks::TRANSLATION | masks::SYSTEM | masks::AUX_DISABLE);
        io.reply_to_config = false;
        assert!(!cleanup_controller(&io, false));
        assert_eq!(io.config.get() & masks::KB_DISABLE, 0);
        assert_ne!(io.config.get() & masks::AUX_DISABLE, 0);
        assert_eq!(
            *io.commands.borrow(),
            alloc::vec![
                cmd::DISABLE_KB,
                cmd::DISABLE_AUX,
                cmd::READ_CONFIG,
                cmd::ENABLE_KB
            ]
        );
    }
}
