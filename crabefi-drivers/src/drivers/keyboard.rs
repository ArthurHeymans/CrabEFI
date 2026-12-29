use spin::Mutex;
use tock_registers::interfaces::{Readable, Writeable};

use super::i8042::{Config, ConfigByte, Controller, Status, StatusByte, ports};
use crate::arch::x86::port_regs::{PortAliased8, PortReadWrite8};
use crate::time::Timeout;

/// Controller commands (written to port 0x64)
mod cmd {
    pub const READ_CONFIG: u8 = 0x20;
    pub const WRITE_CONFIG: u8 = 0x60;
    pub const DISABLE_AUX: u8 = 0xA7;
    pub const SELF_TEST: u8 = 0xAA;
    pub const TEST_KB: u8 = 0xAB;
    pub const DISABLE_KB: u8 = 0xAD;
}

/// Keyboard commands (written to port 0x60)
mod kb_cmd {
    pub const DISABLE: u8 = 0xF5;
    pub const SCAN_SET: u8 = 0xF0;
    pub const ENABLE: u8 = 0xF4;
    pub const RESET: u8 = 0xFF;
}

mod response {
    pub const ACK: u8 = 0xFA;
    pub const RESEND: u8 = 0xFE;
    pub const SELF_TEST_PASS: u8 = 0xAA;
}

struct PS2Ports {
    /// Data port (0x60) - read/write keyboard data
    data: PortReadWrite8<()>,
    /// Status register (read) / Command register (write) at port 0x64
    status_cmd: PortAliased8<Status::Register, ()>,
}

impl PS2Ports {
    const fn new() -> Self {
        Self {
            data: PortReadWrite8::new(ports::DATA),
            status_cmd: PortAliased8::new(ports::STATUS_CMD),
        }
    }
}

impl Controller for PS2Ports {
    fn status(&self) -> StatusByte {
        self.status_cmd.extract()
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

/// Maximum time (ms) to wait for the keyboard BAT (Basic Assurance Test)
/// response after sending the RESET command.
///
/// Laptop EC-emulated keyboards (ThinkPad H8 etc.) may need up to a second
/// to respond. Allow the same total reset window as SeaBIOS (1 s ACK + 4 s BAT).
const BAT_SPINUP_TIMEOUT_MS: u64 = 5000;

/// Maximum number of `RESET` retries after `RESEND` (0xFE) before giving up.
///
/// An i8042 controller with no PS/2 keyboard attached synthesizes `0xFE` with
/// `TIMEOUT_ERR` set on every `RESET`; bounding retries avoids spamming `RESET`
/// for the entire `BAT_SPINUP_TIMEOUT_MS` window.
const MAX_BAT_RESET_RETRIES: u8 = 3;

#[derive(Clone, Copy)]
enum InitState {
    NotStarted,
    WaitingForBat { deadline: u64, resends: u8 },
    Ready,
    Failed,
}

#[derive(Clone, Copy, Default)]
struct Modifiers {
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps_lock: bool,
}

struct KeyboardState {
    init_state: InitState,
    modifiers: Modifiers,
    extended: bool,
    pause_skip: u8,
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

static KEYBOARD: Mutex<KeyboardState> = Mutex::new(KeyboardState::new());

pub fn init() {
    let mut kb = KEYBOARD.lock();

    if !matches!(kb.init_state, InitState::NotStarted) {
        return;
    }

    log::debug!("Initializing PS/2 keyboard controller");

    // 0xFF means no hardware
    if kb.ports.status_cmd.get() == 0xFF {
        log::warn!("No PS/2 keyboard controller found");
        kb.init_state = InitState::Failed;
        return;
    }

    if !kb.send_controller_cmd(cmd::DISABLE_KB)
        || !kb.send_controller_cmd(cmd::DISABLE_AUX)
        || !kb.flush_output()
    {
        log::warn!("Failed to inhibit PS/2 interfaces");
        kb.init_state = InitState::Failed;
        return;
    }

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

    let mut config = ConfigByte::new(kb.ports.data.get());

    // Poll translated set 2, enabling only the keyboard. AUX must stay
    // inhibited until RESET/BAT and the keyboard command exchange complete.
    config.modify(
        Config::TRANSLATION::SET
            + Config::SYSTEM::SET
            + Config::AUX_DISABLE::SET
            + Config::KB_DISABLE::CLEAR
            + Config::KB_INT::CLEAR
            + Config::AUX_INT::CLEAR,
    );

    if !kb.send_controller_cmd(cmd::WRITE_CONFIG) {
        log::warn!("Failed to write PS/2 controller config");
        kb.init_state = InitState::Failed;
        return;
    }

    if !kb.wait_input_ready() {
        kb.init_state = InitState::Failed;
        return;
    }

    kb.ports.data.set(config.get());

    if !kb.wait_input_ready() {
        log::warn!("PS/2 keyboard not ready for RESET command");
        kb.init_state = InitState::Failed;
        return;
    }
    kb.ports.data.set(kb_cmd::RESET);

    let deadline = Timeout::from_ms(BAT_SPINUP_TIMEOUT_MS);
    kb.init_state = InitState::WaitingForBat {
        deadline: deadline.raw_deadline(),
        resends: 0,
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

#[cfg(feature = "ui")]
fn aux_init_allowed(state: InitState) -> bool {
    matches!(state, InitState::Ready | InitState::Failed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatDecision {
    KeepWaiting,
    Passed,
    RetryReset { next_resends: u8 },
    EnableWithoutBat,
    Failed,
}

fn classify_bat_response(status: StatusByte, byte: u8, resends: u8, expired: bool) -> BatDecision {
    match byte {
        response::SELF_TEST_PASS => BatDecision::Passed,
        response::RESEND => {
            let next_resends = resends.saturating_add(1);
            if !expired && next_resends <= MAX_BAT_RESET_RETRIES {
                BatDecision::RetryReset { next_resends }
            } else if status.is_set(Status::TIMEOUT_ERR) {
                // Controller timed out waiting for a device on the PS/2 lines.
                BatDecision::Failed
            } else {
                BatDecision::EnableWithoutBat
            }
        }
        0xFC | 0xFD => BatDecision::Failed,
        _ if expired => BatDecision::EnableWithoutBat,
        _ => BatDecision::KeepWaiting,
    }
}

fn poll_bat_completion(kb: &mut KeyboardState) {
    let (raw_deadline, resends) = match kb.init_state {
        InitState::WaitingForBat { deadline, resends } => (deadline, resends),
        _ => return,
    };

    let deadline = Timeout::from_raw(raw_deadline);

    // Read status once so OUTPUT_FULL and AUX_DATA are checked atomically.
    let status = kb.ports.status();

    if status.is_set(Status::OUTPUT_FULL) {
        if status.is_set(Status::AUX_DATA) {
            // A mouse/touchpad byte arrived while we were waiting for BAT.
            // Route it to the AUX FIFO so the mouse driver can process it;
            // do NOT treat it as a keyboard BAT response.
            let byte = kb.ports.data.get();
            #[cfg(feature = "ui")]
            crate::drivers::mouse::push_aux_byte(byte);
            #[cfg(not(feature = "ui"))]
            let _ = byte;
            // Keep waiting for BAT, but not for as long as these bytes come.
            if deadline.is_expired() {
                log::debug!("PS/2 keyboard BAT timeout with AUX data, enabling anyway");
                finish_init(kb);
            }
            return;
        }

        let byte = kb.ports.data.get();
        match classify_bat_response(status, byte, resends, deadline.is_expired()) {
            BatDecision::KeepWaiting => {
                if byte != response::ACK {
                    log::debug!("PS/2 BAT: ignoring spurious byte {:#x}", byte);
                }
            }
            BatDecision::Passed => {
                finish_init(kb);
            }
            BatDecision::RetryReset { next_resends } => {
                if kb.wait_input_ready() {
                    kb.init_state = InitState::WaitingForBat {
                        deadline: raw_deadline,
                        resends: next_resends,
                    };
                    kb.ports.data.set(kb_cmd::RESET);
                    log::debug!(
                        "PS/2 keyboard BAT: RESEND ({}/{}), retrying RESET",
                        next_resends,
                        MAX_BAT_RESET_RETRIES
                    );
                } else {
                    log::debug!("PS/2 keyboard BAT: controller busy on RESEND, enabling anyway");
                    finish_init(kb);
                }
            }
            BatDecision::EnableWithoutBat => {
                log::debug!("PS/2 keyboard BAT: RESEND limit/deadline reached, enabling anyway");
                finish_init(kb);
            }
            BatDecision::Failed => {
                if byte == response::RESEND {
                    log::debug!("PS/2 keyboard BAT: no device responded (RESEND + timeout)");
                } else {
                    log::warn!("PS/2 keyboard BAT failed: {:#x}", byte);
                }
                kb.init_state = InitState::Failed;
            }
        }
        return;
    }

    if deadline.is_expired() {
        log::debug!(
            "PS/2 keyboard BAT timeout ({}ms), enabling scanning without BAT",
            BAT_SPINUP_TIMEOUT_MS,
        );
        finish_init(kb);
    }
}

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
    let mut kb = KEYBOARD.lock();

    poll_bat_completion(&mut kb);

    // Skip only if init() was never called (no hardware was probed).
    // Even if BAT never completed we must write KB_INT so the OS keyboard
    // driver can receive IRQ1 — both SeaBIOS and GRUB restore the config
    // byte unconditionally before handing off to the OS.
    if matches!(kb.init_state, InitState::NotStarted) {
        return;
    }

    log::debug!("Cleaning up PS/2 keyboard controller for OS handoff");

    let Some(mut config) = read_config_byte_stable(&kb).map(ConfigByte::new) else {
        log::warn!("Failed to read PS/2 controller config during cleanup");
        return;
    };

    // Re-enable keyboard interrupt (IRQ1) and keyboard clock for the OS,
    // preserving the real hardware AUX_DISABLE bit and scancode translation.
    config.modify(Config::KB_INT::SET + Config::KB_DISABLE::CLEAR);

    if !kb.send_controller_cmd(cmd::WRITE_CONFIG) || !kb.wait_input_ready() {
        log::warn!("Failed to write PS/2 controller config during cleanup");
        return;
    }

    kb.ports.data.set(config.get());
    let _ = kb.wait_input_ready();

    log::debug!("PS/2 keyboard controller ready for OS (IRQ1 enabled)");
}

/// Read the controller configuration byte using Linux's two-agreeing-reads
/// pattern (`i8042_controller_init`) without inhibiting either PS/2 port.
///
/// Avoiding `DISABLE_KB` (`0xAD`) / `DISABLE_AUX` (`0xA7`) preserves the real
/// hardware `AUX_DISABLE` bit and avoids clearing Peppy ChromeEC's internal
/// `keystroke_enabled` flag at OS handoff.
fn read_config_byte_stable(kb: &KeyboardState) -> Option<u8> {
    let mut prev: Option<u8> = None;
    for _ in 0..10 {
        if !kb.flush_output() || !kb.send_controller_cmd(cmd::READ_CONFIG) {
            return None;
        }
        // Controller replies have AUX_DATA clear; skip concurrent AUX bytes.
        let mut reply = None;
        for _ in 0..128 {
            if !kb.wait_output_ready() {
                return None;
            }
            let status = kb.ports.status();
            let byte = kb.ports.data.get();
            if !status.is_set(Status::AUX_DATA) {
                reply = Some(byte);
                break;
            }
        }
        let byte = reply?;
        if prev == Some(byte) {
            return Some(byte);
        }
        prev = Some(byte);
    }
    None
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

fn try_read_key() -> Option<(u16, u16)> {
    let mut kb = KEYBOARD.lock();
    poll_bat_completion(&mut kb);

    if !kb.is_ready() {
        return None;
    }

    let status = kb.ports.status();

    if !status.is_set(Status::OUTPUT_FULL) {
        return None;
    }

    if status.is_set(Status::AUX_DATA) {
        let byte = kb.ports.data.get();
        #[cfg(feature = "ui")]
        crate::drivers::mouse::push_aux_byte(byte);
        #[cfg(not(feature = "ui"))]
        let _ = byte;
        return None;
    }

    let scancode = kb.ports.data.get();

    process_scancode(&mut kb, scancode)
}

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

    if scancode == 0xE0 {
        kb.extended = true;
        return None;
    }

    let is_release = (scancode & 0x80) != 0;
    let code = scancode & 0x7F;

    let extended = kb.extended;
    kb.extended = false;

    if !extended {
        match code {
            0x2A | 0x36 => {
                kb.modifiers.shift = !is_release;
                return None;
            }
            0x1D => {
                kb.modifiers.ctrl = !is_release;
                return None;
            }
            0x38 => {
                kb.modifiers.alt = !is_release;
                return None;
            }
            0x3A if !is_release => {
                kb.modifiers.caps_lock = !kb.modifiers.caps_lock;
                return None;
            }
            _ => {}
        }
    } else {
        match code {
            0x1D => {
                kb.modifiers.ctrl = !is_release;
                return None;
            }
            0x38 => {
                kb.modifiers.alt = !is_release;
                return None;
            }
            _ => {}
        }
    }

    if is_release {
        return None;
    }

    if extended {
        scancode_to_efi_extended(code)
    } else {
        scancode_to_efi_normal(kb, code)
    }
}

fn scancode_to_efi_extended(code: u8) -> Option<(u16, u16)> {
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

fn scancode_to_efi_normal(kb: &KeyboardState, code: u8) -> Option<(u16, u16)> {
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

    let shift = kb.modifiers.shift;
    let caps = kb.modifiers.caps_lock;
    let ctrl = kb.modifiers.ctrl;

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

    if caps && ch.is_ascii_alphabetic() {
        if shift {
            ch = ch.to_ascii_lowercase();
        } else {
            ch = ch.to_ascii_uppercase();
        }
    }

    if ctrl && ch.is_ascii_alphabetic() {
        ch = ch.to_ascii_lowercase() - b'a' + 1;
    }

    Some((0, ch as u16))
}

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
    fn pause_break_e1_sequence_does_not_corrupt_ctrl_modifier() {
        let mut kb = KeyboardState::new();
        for b in [0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5] {
            assert_eq!(process_scancode(&mut kb, b), None);
            assert!(!kb.modifiers.ctrl);
        }
        assert_eq!(process_scancode(&mut kb, 0x1D), None);
        assert!(kb.modifiers.ctrl);
        for b in [0xE1, 0x1D, 0x45, 0xE1, 0x9D, 0xC5] {
            assert_eq!(process_scancode(&mut kb, b), None);
            assert!(kb.modifiers.ctrl);
        }
        assert_eq!(process_scancode(&mut kb, 0x9D), None);
        assert!(!kb.modifiers.ctrl);
    }

    #[test]
    fn bat_resend_retries_are_bounded_and_timeout_fails_absent_keyboard() {
        let output = Status::OUTPUT_FULL::SET;
        let timeout_status = StatusByte::new((output + Status::TIMEOUT_ERR::SET).value);
        for attempt in 0..MAX_BAT_RESET_RETRIES {
            assert_eq!(
                classify_bat_response(timeout_status, response::RESEND, attempt, false),
                BatDecision::RetryReset {
                    next_resends: attempt + 1,
                }
            );
        }
        // Once retries are exhausted with TIMEOUT_ERR, treat the port as empty.
        assert_eq!(
            classify_bat_response(
                timeout_status,
                response::RESEND,
                MAX_BAT_RESET_RETRIES,
                false
            ),
            BatDecision::Failed
        );
        // Without TIMEOUT_ERR, keep the fallback that tries to enable scanning.
        assert_eq!(
            classify_bat_response(
                StatusByte::new(output.value),
                response::RESEND,
                MAX_BAT_RESET_RETRIES,
                false
            ),
            BatDecision::EnableWithoutBat
        );
    }

    #[test]
    fn bytes_that_are_no_bat_result_do_not_extend_the_wait() {
        let status = StatusByte::new(Status::OUTPUT_FULL::SET.value);
        for byte in [response::ACK, 0x55] {
            assert_eq!(
                classify_bat_response(status, byte, 0, false),
                BatDecision::KeepWaiting
            );
            assert_eq!(
                classify_bat_response(status, byte, 0, true),
                BatDecision::EnableWithoutBat
            );
        }
    }
}
