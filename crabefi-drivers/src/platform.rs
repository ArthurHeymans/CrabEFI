pub const MAX_ECAM_REGIONS: usize = 16;

pub trait Timer {
    fn current_ticks(&self) -> u64;

    /// For x86 TSC at 2 GHz, return `2_000_000_000`.
    /// For ARM Generic Timer at 62.5 MHz, return `62_500_000`.
    fn ticks_per_second(&self) -> u64;

    fn stall(&self, microseconds: u64) {
        let start = self.current_ticks();
        let freq = self.ticks_per_second();
        if freq == 0 {
            return;
        }
        let target = crate::time::ticks(microseconds, freq, 1_000_000);
        while self.current_ticks().wrapping_sub(start) < target {
            core::hint::spin_loop();
        }
    }
}

pub trait DebugOutput: core::fmt::Write + Send {
    fn write_byte(&mut self, byte: u8);

    fn try_read_byte(&self) -> Option<u8> {
        None
    }

    fn has_input(&self) -> bool {
        false
    }
}

/// Maps to `EFI_INPUT_KEY` from the UEFI specification.
#[derive(Debug, Clone, Copy)]
pub struct Key {
    /// EFI scan code (0 = no scan code, use `unicode_char`).
    /// Non-zero for special keys: Up=0x01, Down=0x02, Right=0x03, Left=0x04,
    /// Home=0x05, End=0x06, Insert=0x07, Delete=0x08, PgUp=0x09, PgDn=0x0A,
    /// F1..F10=0x0B..0x14, Esc=0x17.
    pub scancode: u16,
    /// Unicode character (0 = no character, use `scancode`).
    pub unicode_char: u16,
}

/// Maps to `EFI_KEY_STATE` from `EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyState {
    /// Shift key state flags (`EFI_SHIFT_STATE_VALID | LEFT_SHIFT_PRESSED | ...`).
    pub shift_state: u32,
    /// Toggle state flags (`TOGGLE_STATE_VALID | NUM_LOCK_ACTIVE | ...`).
    pub toggle_state: u8,
}

pub trait ConsoleInput {
    fn read_key(&mut self) -> Option<Key>;

    fn read_key_with_state(&mut self) -> Option<(Key, KeyState)> {
        let key = self.read_key()?;
        Some((key, self.key_state()))
    }

    fn has_key(&self) -> bool;

    fn key_state(&self) -> KeyState {
        KeyState::default()
    }

    fn poll(&mut self) {}
}

/// Read widths an ECAM allocation supports. Writes always use their own
/// width: widening one would clear neighbouring write-one-to-clear bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcamReadWidth {
    /// 8, 16 and 32 bits, as the PCIe specification requires.
    Native,
    /// 32 bits only, as on the Ampere Altra. Narrower reads take their
    /// bytes from the dword around them.
    Dword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciEcamRegion {
    pub base: u64,
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
    pub read_width: EcamReadWidth,
}

impl PciEcamRegion {
    pub const fn byte_len(self) -> Option<u64> {
        if self.base == 0 || self.bus_start > self.bus_end || !self.base.is_multiple_of(1 << 20) {
            return None;
        }
        let buses = self.bus_end as u64 - self.bus_start as u64 + 1;
        buses.checked_mul(1 << 20)
    }

    pub const fn is_valid(self) -> bool {
        match self.byte_len() {
            Some(size) => self.base.checked_add(size).is_some(),
            None => false,
        }
    }
}

pub struct MmioPeripheral {
    pub ids: alloc::vec::Vec<alloc::string::String>,
    pub base: u64,
    pub size: u64,
}
