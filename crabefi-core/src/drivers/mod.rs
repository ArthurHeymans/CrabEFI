//! Hardware Drivers for CrabEFI
//!
//! Core drivers (PCI, NVMe, AHCI, SDHCI, USB, PS/2, serial, storage) live in
//! the shared `crabefi-drivers` crate and are re-exported here alongside
//! CrabEFI-specific peripheral drivers.

pub use crabefi_drivers::drivers::{
    ControllerRegistry, RegisterError, ahci, block, hid_descriptor, hid_report, keyboard_common,
    mmio, nvme, pci, sdhci, serial, serial_regs, storage, usb,
};

#[cfg(target_arch = "x86_64")]
pub use crabefi_drivers::drivers::keyboard;
#[cfg(all(feature = "ui", target_arch = "x86_64"))]
pub use crabefi_drivers::drivers::mouse;
#[cfg(feature = "ui")]
pub use crabefi_drivers::drivers::pointer;

#[cfg(feature = "elan-i2c")]
pub(crate) mod elan;
#[cfg(feature = "hid-i2c")]
pub(crate) mod hid_i2c;
#[cfg(feature = "ui")]
pub mod mouse_cursor;
#[cfg(feature = "spi-flash")]
pub mod spi;

/// Stop DMA from devices owned by the embedding platform, not the shared drivers.
pub(crate) fn quiesce_platform_dma() {
    if let Some(hooks) = crate::handoff::callbacks().hooks {
        hooks.quiesce_dma();
    }
}

/// Stop firmware-owned DMA before transferring control to an operating system.
pub fn quiesce_dma_for_os_handoff() {
    quiesce_platform_dma();
    pci::shutdown_drivers();
    // Stop MMIO-bound USB controllers too (no-op if PCI shutdown already ran).
    if usb::controller_count() > 0 {
        usb::shutdown();
    }
    pci::disable_all_bus_mastering_for_handoff();
}

#[cfg(test)]
mod registry_tests;
