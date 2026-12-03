//! Platform abstraction traits and types shared by hardware drivers.

/// Maximum number of PCIe ECAM regions tracked by the PCI subsystem.
pub const MAX_ECAM_REGIONS: usize = 16;

/// Monotonic timer used for delays, timeouts, and async sleeps.
pub trait Timer {
    /// Read the current monotonic counter value.
    fn current_ticks(&self) -> u64;

    /// Counter frequency in Hz.
    fn ticks_per_second(&self) -> u64;

    /// Busy-wait for at least the given number of microseconds.
    fn stall(&self, microseconds: u64) {
        let start = self.current_ticks();
        let freq = self.ticks_per_second();
        if freq == 0 {
            return;
        }
        let target = ((microseconds as u128 * freq as u128) / 1_000_000) as u64;
        if target == 0 {
            return;
        }
        while self.current_ticks().wrapping_sub(start) < target {
            core::hint::spin_loop();
        }
    }
}

/// Debug serial/console output sink.
pub trait DebugOutput: core::fmt::Write + Send {
    /// Write a single byte. Must not block indefinitely.
    fn write_byte(&mut self, byte: u8);

    /// Try to read a byte (for serial console input on the debug channel).
    fn try_read_byte(&self) -> Option<u8> {
        None
    }

    /// Check if input data is available on the debug channel.
    fn has_input(&self) -> bool {
        false
    }
}

/// Key event from a console input device.
#[derive(Debug, Clone, Copy)]
pub struct Key {
    /// EFI scan code (0 = no scan code, use `unicode_char`).
    pub scancode: u16,
    /// Unicode character (0 = no character, use `scancode`).
    pub unicode_char: u16,
}

/// Key state for extended keyboard protocols.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyState {
    /// Shift key state flags.
    pub shift_state: u32,
    /// Toggle state flags.
    pub toggle_state: u8,
}

/// Console input device (keyboard or equivalent).
pub trait ConsoleInput {
    /// Try to read a key press. Returns `None` if no key is available.
    fn read_key(&mut self) -> Option<Key>;

    /// A key with its modifier snapshot.
    fn read_key_with_state(&mut self) -> Option<(Key, KeyState)> {
        let key = self.read_key()?;
        Some((key, self.key_state()))
    }

    /// Check if a key press is available without consuming it.
    fn has_key(&self) -> bool;

    /// Get the current key state (modifier keys, toggle state).
    fn key_state(&self) -> KeyState {
        KeyState::default()
    }

    /// Perform any necessary polling (e.g., USB controller polling).
    fn poll(&mut self) {}
}

/// One standards-compliant PCIe ECAM allocation.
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
