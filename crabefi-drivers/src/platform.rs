//! Platform abstraction traits and types shared by hardware drivers.

/// Maximum number of PCIe ECAM regions tracked by the PCI subsystem.
pub const MAX_ECAM_REGIONS: usize = 16;

/// Monotonic timer / clock source.
///
/// Provides time measurement for delays, timeouts, async sleeps, and
/// boot-time timer events.
///
/// # Implementation Notes
///
/// - The counter must be monotonically increasing and not wrap during a single
///   boot (64-bit counters at GHz frequencies won't wrap for centuries).
/// - `stall()` must busy-wait for at least the requested duration.
/// - The timer does not need to survive OS handoff (`ExitBootServices`).
pub trait Timer {
    /// Read the hardware directly, never through `time::read_counter`, which
    /// dispatches here. CPU-backed timers can use `time::native_counter`.
    fn current_ticks(&self) -> u64;

    /// Counter frequency in Hz.
    ///
    /// For x86 TSC at 2 GHz, return `2_000_000_000`.
    /// For ARM Generic Timer at 62.5 MHz, return `62_500_000`.
    fn ticks_per_second(&self) -> u64;

    /// Busy-wait for at least the given number of microseconds.
    ///
    /// Works correctly for any timer frequency >= 1 Hz.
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

/// Debug/log output channel (serial port or equivalent).
///
/// Used for `log` crate output and serial console I/O. The implementation
/// should be safe to call from any context (including panic handlers), so it
/// must not allocate or take locks that could deadlock.
///
/// For coreboot targets, the implementation typically multiplexes output to a
/// UART and the CBMEM console.
pub trait DebugOutput: core::fmt::Write + Send {
    /// Write a single byte. Must not block indefinitely.
    fn write_byte(&mut self, byte: u8);

    /// Try to read a byte (for serial console input on the debug channel).
    /// Returns `None` if no data is available.
    fn try_read_byte(&self) -> Option<u8> {
        None
    }

    /// Check if input data is available on the debug channel.
    fn has_input(&self) -> bool {
        false
    }
}

/// Key event from a console input device.
///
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

/// Key state for extended keyboard protocols.
///
/// Maps to `EFI_KEY_STATE` from `EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyState {
    /// Shift key state flags (`EFI_SHIFT_STATE_VALID | LEFT_SHIFT_PRESSED | ...`).
    pub shift_state: u32,
    /// Toggle state flags (`TOGGLE_STATE_VALID | NUM_LOCK_ACTIVE | ...`).
    pub toggle_state: u8,
}

/// Console input device (keyboard or equivalent).
///
/// The platform provides this to handle keyboard input for console protocols
/// (`SimpleTextInput`, `SimpleTextInputEx`) and the boot menu.
///
/// A typical implementation polls all available input sources (PS/2, USB HID,
/// serial console) and returns the first available key.
pub trait ConsoleInput {
    /// Try to read a key press. Returns `None` if no key is available.
    fn read_key(&mut self) -> Option<Key>;

    /// A key with its modifier snapshot. Buffered providers should override
    /// this; providers using the default must implement `key_state` for
    /// Shift+Tab navigation. Existing unmodified input remains supported.
    fn read_key_with_state(&mut self) -> Option<(Key, KeyState)> {
        let key = self.read_key()?;
        Some((key, self.key_state()))
    }

    /// Check if a key press is available without consuming it.
    fn has_key(&self) -> bool;

    /// Get the current key state (modifier keys, toggle state).
    /// Returns default (all zeros) if not supported.
    fn key_state(&self) -> KeyState {
        KeyState::default()
    }

    /// Perform any necessary polling (e.g., USB controller polling).
    /// Called periodically by the boot manager and console protocols.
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

/// One PCIe ECAM allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciEcamRegion {
    /// Physical base corresponding to `bus_start`.
    pub base: u64,
    /// PCI segment group number.
    pub segment: u16,
    /// First bus represented by this allocation.
    pub bus_start: u8,
    /// Last bus represented by this allocation (inclusive).
    pub bus_end: u8,
    /// Read widths the host bridge supports.
    pub read_width: EcamReadWidth,
}

impl PciEcamRegion {
    /// Return the required ECAM window size.
    pub const fn byte_len(self) -> Option<u64> {
        if self.base == 0 || self.bus_start > self.bus_end || !self.base.is_multiple_of(1 << 20) {
            return None;
        }
        let buses = self.bus_end as u64 - self.bus_start as u64 + 1;
        buses.checked_mul(1 << 20)
    }

    /// Return whether the allocation is aligned, ordered, and non-wrapping.
    pub const fn is_valid(self) -> bool {
        match self.byte_len() {
            Some(size) => self.base.checked_add(size).is_some(),
            None => false,
        }
    }
}

/// A memory-mapped device, such as an ACPI-enumerated SoC controller.
pub struct MmioPeripheral {
    /// Identifiers in order of preference, such as an ACPI `_HID` followed by
    /// its `_CID`s.
    pub ids: alloc::vec::Vec<alloc::string::String>,
    /// Register window, identity mapped and owned by no other driver.
    pub base: u64,
    pub size: u64,
}
