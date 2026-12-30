//! Shared i8042 command transport. Device commands must run with the other
//! interface disabled: controller replies have no keyboard/AUX source tag.

use tock_registers::fields::FieldValue;
use tock_registers::{LocalRegisterCopy, Read, Write, register_bitfields, register_map};

use crate::arch::x86::port_regs::PortIo;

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

register_map! {
    #![bus(PortIo)]
    /// The PS/2 controller, from port 0x60.
    pub(super) i8042 {
        0 => data: u8 { Read, Write },
        1 => _,
        4 => status: Status::Register { Read },
        #[aliased]
        4 => command: u8 { Write },
    }
}

pub(super) fn registers() -> i8042::Real {
    // SAFETY: the i8042 is at a fixed address on x86; without one, reads
    // float high, which drivers check for.
    unsafe { i8042::Real::new(PortIo::new(0x60)) }
}

use i8042::Interface as _;

pub(super) type StatusByte = LocalRegisterCopy<u8, Status::Register>;
pub(super) type ConfigByte = LocalRegisterCopy<u8, Config::Register>;

const POLL_US: u64 = 50;
const CONTROLLER_TIMEOUT_US: u64 = 500_000;
const ACK_TIMEOUT_US: u64 = 200_000;

pub(super) trait Controller {
    fn status(&self) -> StatusByte {
        registers().status().extract()
    }

    fn read_data(&self) -> u8 {
        registers().data().get()
    }

    fn write_data(&self, byte: u8) {
        registers().data().set(byte);
    }

    fn write_command(&self, byte: u8) {
        registers().command().set(byte);
    }

    /// Retain an AUX byte read while waiting for a keyboard command reply
    /// after AUX reporting has already been enabled.
    #[cfg(feature = "ui")]
    fn on_aux_byte(&self, _byte: u8) {}

    fn now_us(&self) -> u64 {
        ((crate::time::read_counter() as u128 * 1_000_000)
            / crate::time::counter_frequency().max(1) as u128) as u64
    }

    fn delay(&self) {
        crate::time::delay_us(POLL_US);
    }

    fn wait_status(&self, expected: FieldValue<u8, Status::Register>) -> bool {
        let start = self.now_us();
        loop {
            if self.status().matches_all(expected) {
                return true;
            }
            if self.now_us().wrapping_sub(start) >= CONTROLLER_TIMEOUT_US {
                return false;
            }
            self.delay();
        }
    }

    fn wait_input_ready(&self) -> bool {
        self.wait_status(Status::INPUT_FULL::CLEAR)
    }

    fn wait_output_ready(&self) -> bool {
        self.wait_status(Status::OUTPUT_FULL::SET)
    }

    /// Wait before and after sending a controller command. A timeout after
    /// the write does not imply the command had no effect; callers must still
    /// restore any interface they may have inhibited.
    fn send_controller_cmd(&self, command: u8) -> bool {
        if !self.wait_input_ready() {
            return false;
        }
        self.write_command(command);
        self.wait_input_ready()
    }

    /// Drain stale replies only while the interfaces are inhibited.
    fn flush_output(&self) -> bool {
        for _ in 0..128 {
            if !self.status().is_set(Status::OUTPUT_FULL) {
                return true;
            }
            self.read_data();
            self.delay();
        }
        false
    }

    /// Ignore unrelated bytes rather than mistaking the first byte for an ACK.
    /// The caller must inhibit the other interface for the whole transaction.
    fn send_device_byte(&self, aux: bool, byte: u8) -> bool {
        self.send_device_byte_with(aux, byte, |_| {})
    }

    fn send_device_byte_with(
        &self,
        aux: bool,
        byte: u8,
        mut on_unrelated_aux: impl FnMut(u8),
    ) -> bool {
        for _ in 0..3 {
            if aux && !self.send_controller_cmd(0xD4) {
                return false;
            }
            if !self.wait_input_ready() {
                return false;
            }
            self.write_data(byte);
            let start = self.now_us();
            loop {
                let status = self.status();
                if status.is_set(Status::OUTPUT_FULL) {
                    let response = self.read_data();
                    let from_aux = status.is_set(Status::AUX_DATA);
                    if from_aux == aux {
                        match response {
                            0xFA => return true,
                            0xFE => break,
                            _ => {}
                        }
                    } else if from_aux {
                        on_unrelated_aux(response);
                    }
                }
                if self.now_us().wrapping_sub(start) >= ACK_TIMEOUT_US {
                    return false;
                }
                self.delay();
            }
        }
        false
    }
}

/// Run AUX discovery without letting keyboard replies or scancodes masquerade
/// as controller configuration/test replies. The keyboard reset must already
/// have completed (or timed out) before calling this.
///
/// When `restore_keyboard_scanning` is true, re-sends `ENABLE` (`0xF4`) after
/// re-enabling the keyboard clock (`0xAE`). Older ChromeEC firmware (such as
/// Peppy `firmware-falco_peppy-4389.B`) clears its internal `keystroke_enabled`
/// flag when the keyboard interface is inhibited (`0xAD` / `KB_DISABLE`), and
/// `0xAE` alone does not re-enable keystroke reporting.
#[cfg(feature = "ui")]
pub(super) fn init_aux<C: Controller>(
    io: &mut C,
    restore_keyboard_scanning: bool,
    init: impl FnOnce(&mut C) -> bool,
) -> bool {
    let mut aux_enabled = false;
    let result = (|| {
        // Even a failed wait after writing DISABLE_KB can leave the keyboard
        // inhibited. Keep this command inside the keyboard-restoration path.
        if !io.send_controller_cmd(0xAD) || !io.send_controller_cmd(0xA7) || !io.flush_output() {
            return false;
        }
        // The AUX port-test reply is untagged too. Read it with both clocks
        // inhibited, before the configuration write enables AUX traffic.
        if !io.send_controller_cmd(0xA9) || !io.wait_output_ready() || io.read_data() != 0 {
            return false;
        }
        if !io.send_controller_cmd(0x20) || !io.wait_output_ready() {
            return false;
        }
        // Keep the keyboard inhibited while enabling the AUX clock. We poll
        // both devices, so do not inherit IRQ enables from an earlier firmware.
        let mut config = ConfigByte::new(io.read_data());
        config.modify(
            Config::KB_DISABLE::SET
                + Config::AUX_DISABLE::CLEAR
                + Config::KB_INT::CLEAR
                + Config::AUX_INT::CLEAR,
        );
        if !io.send_controller_cmd(0x60) || !io.wait_input_ready() {
            return false;
        }
        aux_enabled = true;
        io.write_data(config.get());
        if !io.wait_input_ready() {
            return false;
        }
        init(io)
    })();
    if !result && aux_enabled {
        let _ = io.send_controller_cmd(0xA7);
    }
    let restored = io.send_controller_cmd(0xAE);
    if restored && restore_keyboard_scanning {
        let _ = io.send_device_byte_with(false, 0xF4, |byte| {
            if result {
                io.on_aux_byte(byte);
            }
        });
    }
    result && restored
}
