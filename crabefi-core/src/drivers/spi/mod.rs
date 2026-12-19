//! SPI Flash Controller Drivers
//!
//! Intel ICH/PCH and AMD SPI100 internal programming is provided by the
//! sibling `rflasher-internal` crate. CrabEFI keeps only the firmware-facing
//! adapter and the QEMU pflash backend here.

pub mod qemu;

use rflasher_internal::{
    HostAccess, MmioAccess, PciAddress as RflasherPciAddress, PciConfigAccess,
};
use spin::Mutex;

use crate::drivers::{mmio::MmioRegion, pci};
use crate::platform::{FirmwareStorage, FirmwareStorageRegion, StorageError};

/// Verified erase geometry for the connected SPI flash chip.
///
/// Platforms such as coreboot (`CB_TAG_SPI_FLASH`) already probe the flash
/// device and report the erase opcode and block size. Supplying this enables
/// Intel software-sequencing erases (`swseq_erase_blocks`) on ICH7–PCH9
/// chipsets without requiring `LVSCC`/`UVSCC` to be programmed for hardware
/// sequencing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlashEraseGeometry {
    pub erase_opcode: u8,
    pub block_size: u32,
}

static FLASH_ERASE_GEOMETRY: Mutex<Option<FlashEraseGeometry>> = Mutex::new(None);

/// Record platform-verified SPI flash erase geometry before SPI initialization.
pub fn configure_erase_geometry(erase_opcode: u8, block_size: u32) {
    let geometry =
        (erase_opcode != 0 && block_size.is_power_of_two()).then_some(FlashEraseGeometry {
            erase_opcode,
            block_size,
        });
    *FLASH_ERASE_GEOMETRY.lock() = geometry;
}

/// Return the configured platform SPI flash erase geometry, if any.
pub fn configured_erase_geometry() -> Option<FlashEraseGeometry> {
    *FLASH_ERASE_GEOMETRY.lock()
}

/// PCI access adapter backed by CrabEFI's selected PCI config-space backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct CrabEfiPciAccess;

impl CrabEfiPciAccess {
    fn addr(address: RflasherPciAddress) -> pci::PciAddress {
        pci::PciAddress::new(
            address.segment(),
            address.bus(),
            address.device(),
            address.function(),
        )
    }

    fn access_error(
        address: RflasherPciAddress,
        offset: u16,
        write: bool,
    ) -> rflasher_internal::InternalError {
        let error = if write {
            rflasher_internal::PciAccessError::ConfigWrite {
                bus: address.bus(),
                device: address.device(),
                function: address.function(),
                register: offset,
            }
        } else {
            rflasher_internal::PciAccessError::ConfigRead {
                bus: address.bus(),
                device: address.device(),
                function: address.function(),
                register: offset,
            }
        };
        rflasher_internal::InternalError::PciAccess(error)
    }
}

impl PciConfigAccess for CrabEfiPciAccess {
    type Error = rflasher_internal::InternalError;

    fn read8(&self, address: RflasherPciAddress, offset: u16) -> rflasher_internal::Result<u8> {
        pci::try_read_config_u8(Self::addr(address), offset)
            .map_err(|_| Self::access_error(address, offset, false))
    }

    fn read16(&self, address: RflasherPciAddress, offset: u16) -> rflasher_internal::Result<u16> {
        pci::try_read_config_u16(Self::addr(address), offset)
            .map_err(|_| Self::access_error(address, offset, false))
    }

    fn read32(&self, address: RflasherPciAddress, offset: u16) -> rflasher_internal::Result<u32> {
        pci::try_read_config_u32(Self::addr(address), offset)
            .map_err(|_| Self::access_error(address, offset, false))
    }

    fn write8(
        &self,
        address: RflasherPciAddress,
        offset: u16,
        value: u8,
    ) -> rflasher_internal::Result<()> {
        pci::try_write_config_u8(Self::addr(address), offset, value)
            .map_err(|_| Self::access_error(address, offset, true))
    }

    fn write16(
        &self,
        address: RflasherPciAddress,
        offset: u16,
        value: u16,
    ) -> rflasher_internal::Result<()> {
        pci::try_write_config_u16(Self::addr(address), offset, value)
            .map_err(|_| Self::access_error(address, offset, true))
    }

    fn write32(
        &self,
        address: RflasherPciAddress,
        offset: u16,
        value: u32,
    ) -> rflasher_internal::Result<()> {
        pci::try_write_config_u32(Self::addr(address), offset, value)
            .map_err(|_| Self::access_error(address, offset, true))
    }
}

pub struct SpiMmioRegion(MmioRegion);

impl MmioAccess for SpiMmioRegion {
    fn read8(&self, offset: usize) -> u8 {
        MmioRegion::read8(&self.0, offset as u64)
    }

    fn read16(&self, offset: usize) -> u16 {
        MmioRegion::read16(&self.0, offset as u64)
    }

    fn read32(&self, offset: usize) -> u32 {
        MmioRegion::read32(&self.0, offset as u64)
    }

    fn write8(&self, offset: usize, value: u8) {
        MmioRegion::write8(&self.0, offset as u64, value);
    }

    fn write16(&self, offset: usize, value: u16) {
        MmioRegion::write16(&self.0, offset as u64, value);
    }

    fn write32(&self, offset: usize, value: u32) {
        MmioRegion::write32(&self.0, offset as u64, value);
    }
}

impl HostAccess for CrabEfiPciAccess {
    type MmioRegion = SpiMmioRegion;

    unsafe fn map_mmio(
        &self,
        phys_addr: u64,
        size: usize,
    ) -> rflasher_internal::Result<Self::MmioRegion> {
        // SAFETY: rflasher only requests controller register windows discovered
        // from chipset PCI configuration. CrabEFI runs with identity-mapped MMIO.
        Ok(SpiMmioRegion(unsafe { MmioRegion::new(phys_addr, size) }))
    }

    fn delay_us(&self, us: u32) {
        crate::time::delay_us(us as u64);
    }
}

/// SPI flash error types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpiError {
    /// No supported chipset found
    NoChipset,
    /// Chipset found but not supported
    UnsupportedChipset,
    /// SPI controller initialization failed
    InitFailed,
    /// SPI flash is write-protected
    WriteProtected,
    /// Access denied by hardware (locked region)
    AccessDenied,
    /// Hardware sequencing cycle error
    CycleError,
    /// Operation timed out
    Timeout,
    /// Invalid address or length
    InvalidArgument,
    /// Address out of range for flash size
    AddressOutOfRange,
    /// Flash descriptor not valid (Intel)
    InvalidDescriptor,
    /// Operation not supported by this controller
    NotSupported,
}

/// Result type for SPI operations
pub type Result<T> = core::result::Result<T, SpiError>;

/// SPI controller operating mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpiMode {
    /// Automatic mode selection
    #[default]
    Auto,
    /// Force hardware sequencing
    HardwareSequencing,
    /// Force software sequencing
    SoftwareSequencing,
}

/// Unified SPI controller trait used by CrabEFI's variable-store backend.
pub trait SpiController {
    /// Get the controller name
    fn name(&self) -> &'static str;

    /// Check if the controller is locked
    fn is_locked(&self) -> bool;

    /// Check if BIOS writes are enabled
    fn writes_enabled(&self) -> bool;

    /// Enable BIOS writes if possible
    fn enable_writes(&mut self) -> Result<()>;

    /// Read data from flash
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()>;

    /// Write data to flash (must be erased first)
    fn write(&mut self, addr: u32, data: &[u8]) -> Result<()>;

    /// Erase a region of flash
    fn erase(&mut self, addr: u32, len: u32) -> Result<()>;

    /// Get the operating mode
    fn mode(&self) -> SpiMode;

    /// Get the BIOS region from flash descriptor (Intel IFD)
    ///
    /// Returns (base, limit) in flash offsets, or None if not available.
    fn get_bios_region(&self) -> Option<(u32, u32)>;
}

/// Enum containing an rflasher Intel/AMD controller or CrabEFI QEMU pflash.
#[expect(
    clippy::large_enum_variant,
    reason = "the boot-lifetime controller is stored statically; avoid a heap allocation"
)]
pub enum AnySpiController {
    Intel(rflasher_internal::IchSpiController<CrabEfiPciAccess>),
    Amd(rflasher_internal::Spi100Controller<CrabEfiPciAccess>),
    Qemu(qemu::QemuPflashController),
}

impl AnySpiController {
    pub fn erase_granularity(&self) -> u32 {
        match self {
            Self::Intel(c) if c.mode() == rflasher_internal::SpiMode::SoftwareSequencing => {
                configured_erase_geometry().map_or(4096, |g| g.block_size)
            }
            _ => 4096,
        }
    }
}

impl FirmwareStorage for AnySpiController {
    fn name(&self) -> &str {
        SpiController::name(self)
    }

    fn capacity(&self) -> Option<u64> {
        match self {
            Self::Qemu(c) => Some(c.flash_size() as u64),
            Self::Intel(_) | Self::Amd(_) => None,
        }
    }

    fn validate_region(&self, region: FirmwareStorageRegion) -> Option<FirmwareStorageRegion> {
        if region.size == 0 {
            return None;
        }

        let end = region.offset.checked_add(region.size)?;
        if end > u32::MAX as u64 + 1 {
            return None;
        }

        if let Some(capacity) = self.capacity()
            && end > capacity
        {
            return None;
        }

        Some(region)
    }

    fn enable_writes(&mut self) -> core::result::Result<(), StorageError> {
        SpiController::enable_writes(self).map_err(spi_error_to_storage_error)
    }

    fn read(&mut self, offset: u64, buffer: &mut [u8]) -> core::result::Result<(), StorageError> {
        let offset = u32::try_from(offset).map_err(|_| StorageError::InvalidArgument)?;
        SpiController::read(self, offset, buffer).map_err(spi_error_to_storage_error)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> core::result::Result<(), StorageError> {
        let offset = u32::try_from(offset).map_err(|_| StorageError::InvalidArgument)?;
        SpiController::write(self, offset, data).map_err(spi_error_to_storage_error)
    }

    fn erase(&mut self, offset: u64, size: u64) -> core::result::Result<(), StorageError> {
        let offset = u32::try_from(offset).map_err(|_| StorageError::InvalidArgument)?;
        let size = u32::try_from(size).map_err(|_| StorageError::InvalidArgument)?;
        SpiController::erase(self, offset, size).map_err(spi_error_to_storage_error)
    }
}

fn spi_error_to_storage_error(e: SpiError) -> StorageError {
    match e {
        SpiError::WriteProtected => StorageError::WriteProtected,
        SpiError::AccessDenied => StorageError::AccessDenied,
        SpiError::Timeout => StorageError::Timeout,
        SpiError::InvalidArgument | SpiError::AddressOutOfRange => StorageError::InvalidArgument,
        SpiError::NotSupported => StorageError::NotSupported,
        _ => StorageError::IoError,
    }
}

impl SpiController for AnySpiController {
    fn name(&self) -> &'static str {
        match self {
            Self::Intel(_) => "Intel ICH/PCH SPI",
            Self::Amd(_) => "AMD SPI100",
            Self::Qemu(c) => c.name(),
        }
    }

    fn is_locked(&self) -> bool {
        use rflasher_internal::controller::Controller;

        match self {
            Self::Intel(c) => c.is_locked(),
            Self::Amd(c) => c.is_locked(),
            Self::Qemu(c) => c.is_locked(),
        }
    }

    fn writes_enabled(&self) -> bool {
        use rflasher_internal::controller::Controller;

        match self {
            Self::Intel(c) => c.writes_enabled(),
            Self::Amd(c) => c.writes_enabled(),
            Self::Qemu(c) => c.writes_enabled(),
        }
    }

    fn enable_writes(&mut self) -> Result<()> {
        use rflasher_internal::controller::Controller;

        match self {
            Self::Intel(c) => c.enable_bios_write().map_err(map_internal_error),
            Self::Amd(c) => c.enable_bios_write().map_err(map_internal_error),
            Self::Qemu(c) => c.enable_writes(),
        }
    }

    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<()> {
        use rflasher_internal::controller::Controller;

        match self {
            Self::Intel(c) => c.controller_read(addr, buf, 0).map_err(map_core_error),
            Self::Amd(c) => c.controller_read(addr, buf, 0).map_err(map_core_error),
            Self::Qemu(c) => c.read(addr, buf),
        }
    }

    fn write(&mut self, addr: u32, data: &[u8]) -> Result<()> {
        use rflasher_internal::controller::Controller;

        match self {
            Self::Intel(c) => c.controller_write(addr, data).map_err(map_core_error),
            Self::Amd(c) => c.controller_write(addr, data).map_err(map_core_error),
            Self::Qemu(c) => c.write(addr, data),
        }
    }

    fn erase(&mut self, addr: u32, len: u32) -> Result<()> {
        use rflasher_internal::controller::Controller;

        match self {
            Self::Intel(c) => {
                if c.mode() == rflasher_internal::SpiMode::SoftwareSequencing
                    && let Some(geom) = configured_erase_geometry()
                {
                    c.swseq_erase_blocks(geom.erase_opcode, geom.block_size, addr, len)
                        .map_err(map_internal_error)
                } else {
                    c.controller_erase(addr, len).map_err(map_core_error)
                }
            }
            Self::Amd(c) => c.controller_erase(addr, len).map_err(map_core_error),
            Self::Qemu(c) => c.erase(addr, len),
        }
    }

    fn mode(&self) -> SpiMode {
        match self {
            Self::Intel(c) => match c.mode() {
                rflasher_internal::SpiMode::Auto => SpiMode::Auto,
                rflasher_internal::SpiMode::HardwareSequencing => SpiMode::HardwareSequencing,
                rflasher_internal::SpiMode::SoftwareSequencing => SpiMode::SoftwareSequencing,
            },
            Self::Amd(_) => SpiMode::SoftwareSequencing,
            Self::Qemu(c) => c.mode(),
        }
    }

    fn get_bios_region(&self) -> Option<(u32, u32)> {
        match self {
            Self::Intel(c) => c.get_bios_region(),
            Self::Amd(_) => None,
            Self::Qemu(c) => c.get_bios_region(),
        }
    }
}

fn map_internal_error(error: rflasher_internal::InternalError) -> SpiError {
    match error {
        rflasher_internal::InternalError::NoChipset => SpiError::NoChipset,
        rflasher_internal::InternalError::UnsupportedChipset { .. } => SpiError::UnsupportedChipset,
        rflasher_internal::InternalError::MultipleChipsets => SpiError::UnsupportedChipset,
        rflasher_internal::InternalError::PciAccess(_) => SpiError::InitFailed,
        rflasher_internal::InternalError::MemoryMap { .. } => SpiError::InitFailed,
        rflasher_internal::InternalError::ChipsetEnable(_) => SpiError::InitFailed,
        rflasher_internal::InternalError::SpiInit(_) => SpiError::InitFailed,
        rflasher_internal::InternalError::AccessDenied { .. }
        | rflasher_internal::InternalError::PermissionDenied { .. } => SpiError::AccessDenied,
        rflasher_internal::InternalError::InvalidDescriptor => SpiError::InvalidDescriptor,
        rflasher_internal::InternalError::NotSupported(_) => SpiError::NotSupported,
        rflasher_internal::InternalError::Io(_) => SpiError::CycleError,
    }
}

fn map_core_error(error: rflasher_core::error::Error) -> SpiError {
    use rflasher_core::error::Error;

    match error {
        Error::SpiTimeout | Error::Timeout => SpiError::Timeout,
        Error::AddressOutOfBounds => SpiError::AddressOutOfRange,
        Error::InvalidAlignment | Error::BufferTooSmall => SpiError::InvalidArgument,
        Error::WriteProtected => SpiError::WriteProtected,
        Error::RegionProtected => SpiError::AccessDenied,
        Error::OpcodeNotSupported | Error::IoModeNotSupported => SpiError::NotSupported,
        Error::EraseError(_) | Error::WriteError { .. } | Error::ReadError { .. } => {
            SpiError::CycleError
        }
        _ => SpiError::CycleError,
    }
}

pub fn to_rflasher_pci(dev: &pci::PciDevice) -> rflasher_internal::PciDevice {
    let class =
        ((dev.class_code as u32) << 16) | ((dev.subclass as u32) << 8) | (dev.prog_if as u32);

    rflasher_internal::PciDevice {
        address: RflasherPciAddress::new(
            dev.address.segment(),
            dev.address.bus(),
            dev.address.device(),
            dev.address.function(),
        ),
        vendor_id: dev.vendor_id,
        device_id: dev.device_id,
        revision_id: dev.revision,
        class,
    }
}

/// Detect and initialize the SPI controller.
///
/// Detection order:
/// 1. Check if running in QEMU - if so, prefer pflash backend.
/// 2. Try rflasher's Intel/AMD internal programmer support for real hardware.
/// 3. Fall back to QEMU pflash if nothing else works.
pub fn detect_and_init() -> Option<AnySpiController> {
    if cfg!(target_arch = "aarch64") || cfg!(target_arch = "riscv64") {
        log::debug!("SPI flash detection skipped on non-x86 (no memory-mapped SPI flash)");
        return None;
    }

    log::debug!("Checking for QEMU environment...");
    let is_qemu = qemu::detect_qemu_pflash();
    log::debug!("QEMU detection result: {}", is_qemu);

    if is_qemu {
        log::info!("QEMU environment detected, trying pflash backend...");
        match qemu::QemuPflashController::new() {
            Ok(controller) => {
                log::info!("QEMU pflash controller initialized");
                return Some(AnySpiController::Qemu(controller));
            }
            Err(e) => log::warn!("QEMU pflash not available: {:?}", e),
        }
    }

    // Return only the detection result, releasing the PCI borrow before any
    // controller initialization. Neither matcher needs an owned device list.
    let intel = pci::with_devices(|devices| {
        rflasher_internal::find_intel_chipset_in_iter(devices.iter().map(to_rflasher_pci))
    });
    match intel {
        Ok(Some(chipset)) => {
            log::info!(
                "Found Intel chipset: {} {}",
                chipset.vendor(),
                chipset.name()
            );
            chipset.log_warnings();
            match rflasher_internal::IchSpiController::new_with_host(
                CrabEfiPciAccess,
                &chipset,
                rflasher_internal::SpiMode::Auto,
            ) {
                Ok(controller) => {
                    log::info!(
                        "Intel SPI controller initialized in {} mode",
                        controller.mode()
                    );
                    return Some(AnySpiController::Intel(controller));
                }
                Err(e) => log::error!("Failed to initialize Intel SPI controller: {}", e),
            }
        }
        Ok(None) => {}
        Err(e) => log::warn!("Intel SPI chipset detection failed: {}", e),
    }

    let amd = pci::with_devices(|devices| {
        rflasher_internal::find_amd_chipset_in_iter(devices.iter().map(to_rflasher_pci))
    });
    match amd {
        Ok(Some(chipset)) => {
            log::info!("Found AMD chipset: {} {}", chipset.vendor(), chipset.name());
            chipset.log_warnings();
            match rflasher_internal::enable_amd_spi100_with_host(
                &CrabEfiPciAccess,
                chipset.enable,
                RflasherPciAddress::new(chipset.domain, chipset.bus, chipset.device, 0),
                chipset.revision_id,
            )
            .and_then(|info| info.create_controller_with_host(CrabEfiPciAccess))
            {
                Ok(controller) => {
                    log::info!("AMD SPI100 controller initialized");
                    return Some(AnySpiController::Amd(controller));
                }
                Err(e) => log::error!("Failed to initialize AMD SPI100 controller: {}", e),
            }
        }
        Ok(None) => {}
        Err(e) => log::warn!("AMD SPI chipset detection failed: {}", e),
    }

    log::warn!("No SPI controller found");
    None
}

// Re-export delay functions from the calibrated time module for the QEMU backend.
pub use crate::time::{delay_ms, delay_us};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_erase_geometry_validates_opcode_and_power_of_two_block_size() {
        configure_erase_geometry(0x20, 4096);
        assert_eq!(
            configured_erase_geometry(),
            Some(FlashEraseGeometry {
                erase_opcode: 0x20,
                block_size: 4096,
            })
        );

        configure_erase_geometry(0xD8, 65536);
        assert_eq!(
            configured_erase_geometry(),
            Some(FlashEraseGeometry {
                erase_opcode: 0xD8,
                block_size: 65536,
            })
        );

        // Zero opcode or non-power-of-two block size clears invalid geometry.
        configure_erase_geometry(0, 4096);
        assert_eq!(configured_erase_geometry(), None);

        configure_erase_geometry(0x20, 0);
        assert_eq!(configured_erase_geometry(), None);

        configure_erase_geometry(0x20, 3000);
        assert_eq!(configured_erase_geometry(), None);
    }
}
