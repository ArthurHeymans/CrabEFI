use spin::Mutex;

use super::{Result, SpiError};
use crate::drivers::mmio::MmioRegion;
use crate::drivers::pci;

pub const QEMU_ISA_VID: u16 = 0x8086;
pub const QEMU_ISA_PIIX3: u16 = 0x7000;
pub const QEMU_ISA_PIIX4: u16 = 0x7110;
pub const QEMU_ISA_ICH9: u16 = 0x2918;

pub const QEMU_RH_VID: u16 = 0x1b36;
pub const QEMU_FW_CFG_DID: u16 = 0x0005;
pub const QEMU_NVME_DID: u16 = 0x0010;
pub const QEMU_XHCI_DID: u16 = 0x000d;
pub const QEMU_VGA_VID: u16 = 0x1234;
pub const QEMU_VGA_DID: u16 = 0x1111;

const ERASE_BLOCK_SIZE: u32 = 4096;

const CMD_READ_ARRAY: u8 = 0xFF;
/// QEMU pflash uses 0x10, not 0x40.
const CMD_WRITE_BYTE: u8 = 0x10;
const CMD_ERASE_SETUP: u8 = 0x20;
const CMD_ERASE_CONFIRM: u8 = 0xD0;
const CMD_READ_STATUS: u8 = 0x70;
const CMD_CLEAR_STATUS: u8 = 0x50;

const CLEARED_ARRAY_STATUS: u8 = 0x00;
const STATUS_PROGRAM_ERROR: u8 = 0x10;

#[derive(Clone, Copy, Debug)]
pub struct QemuPflashConfig {
    pub host_base: u64,
    pub flash_size: u32,
}

static PFLASH_CONFIG: Mutex<Option<QemuPflashConfig>> = Mutex::new(None);

pub fn configure_pflash(host_base: u64, flash_size: u32) {
    *PFLASH_CONFIG.lock() = Some(QemuPflashConfig {
        host_base,
        flash_size,
    });
}

pub struct QemuPflashController {
    pflash: MmioRegion,
    host_base: u64,
    flash_size: u32,
    cfi_detected: bool,
}

impl QemuPflashController {
    pub fn new() -> Result<Self> {
        if !Self::is_qemu_environment() {
            log::debug!("Not running in QEMU environment");
            return Err(SpiError::NoChipset);
        }

        if let Some(config) = *PFLASH_CONFIG.lock() {
            log::info!(
                "QEMU pflash: using platform config: host={:#x}, size={} MB",
                config.host_base,
                config.flash_size / (1024 * 1024)
            );
            return Self::init_with_config(config.host_base, config.flash_size);
        }

        log::info!("QEMU pflash: no platform config, probing...");
        Self::probe_and_init()
    }

    pub fn flash_size(&self) -> u32 {
        self.flash_size
    }

    fn init_with_config(host_base: u64, flash_size: u32) -> Result<Self> {
        // SAFETY: host_base is a platform-provided or known QEMU pflash MMIO
        // base address, valid for the flash region.
        let pflash = unsafe {
            MmioRegion::try_new(host_base, flash_size as usize).map_err(|e| {
                log::error!("QEMU pflash MMIO region invalid at {host_base:#x}: {e}");
                SpiError::InvalidArgument
            })?
        };

        let mut controller = Self {
            pflash,
            host_base,
            flash_size,
            cfi_detected: false,
        };

        controller.detect_flash_mode()?;

        Ok(controller)
    }

    fn probe_and_init() -> Result<Self> {
        // QEMU maps pflash from top of 4GB downward.
        let configs_to_try: &[(u64, u32)] = &[
            (0xFF000000, 16 * 1024 * 1024),
            (0xFE000000, 32 * 1024 * 1024),
            (0xFF800000, 8 * 1024 * 1024),
            (0xFFC00000, 4 * 1024 * 1024),
        ];

        for &(host_base, flash_size) in configs_to_try {
            log::info!(
                "QEMU pflash: probing {} MB at {:#x}...",
                flash_size / (1024 * 1024),
                host_base
            );

            if let Ok(controller) = Self::try_init_at(host_base, flash_size) {
                return Ok(controller);
            }
        }

        log::error!("QEMU pflash: no writable flash found at any address");
        Err(SpiError::WriteProtected)
    }

    fn try_init_at(host_base: u64, flash_size: u32) -> Result<Self> {
        // SAFETY: host_base is a candidate pflash MMIO address from a known
        // QEMU configuration, validated by subsequent read probes below.
        let pflash = unsafe {
            MmioRegion::try_new(host_base, flash_size as usize).map_err(|e| {
                log::debug!("QEMU pflash probe at {host_base:#x} rejected: {e}");
                SpiError::InvalidArgument
            })?
        };

        let mut test_offset = 0u64;
        let mut found_suitable = false;

        while test_offset < 0x1000 {
            let byte = pflash.read8(test_offset);
            if byte != 0xFF && (byte & 0x0F) != 0 {
                found_suitable = true;
                break;
            }
            test_offset += 1;
        }

        if !found_suitable {
            test_offset = 0;
            pflash.write8(test_offset, CMD_CLEAR_STATUS);
            pflash.write8(test_offset, CMD_READ_STATUS);
            let status = pflash.read8(test_offset);

            if status != CLEARED_ARRAY_STATUS {
                pflash.write8(test_offset, CMD_READ_ARRAY);
                return Err(SpiError::NoChipset);
            }
        }

        let original = pflash.read8(test_offset);

        pflash.write8(test_offset, CMD_CLEAR_STATUS);
        let readback = pflash.read8(test_offset);

        if readback == CMD_CLEAR_STATUS {
            pflash.write8(test_offset, original);
            log::info!("QEMU pflash at {:#x}: RAM mode (direct writes)", host_base);

            return Ok(Self {
                pflash,
                host_base,
                flash_size,
                cfi_detected: false,
            });
        }

        pflash.write8(test_offset, CMD_READ_STATUS);
        let status = pflash.read8(test_offset);

        if status == original {
            return Err(SpiError::WriteProtected);
        }

        if status == CLEARED_ARRAY_STATUS {
            pflash.write8(test_offset, CMD_WRITE_BYTE);
            pflash.write8(test_offset, original);

            pflash.write8(test_offset, CMD_READ_STATUS);
            let write_status = pflash.read8(test_offset);

            pflash.write8(test_offset, CMD_READ_ARRAY);

            if (write_status & STATUS_PROGRAM_ERROR) != 0 {
                return Err(SpiError::WriteProtected);
            }

            log::info!(
                "QEMU pflash at {:#x}: {} MB writable flash",
                host_base,
                flash_size / (1024 * 1024)
            );

            return Ok(Self {
                pflash,
                host_base,
                flash_size,
                cfi_detected: true,
            });
        }

        Err(SpiError::NoChipset)
    }

    fn detect_flash_mode(&mut self) -> Result<()> {
        let mut test_offset = 0u64;

        while test_offset < 0x1000 {
            let byte = self.pflash.read8(test_offset);
            if byte != 0xFF && (byte & 0x0F) != 0 {
                break;
            }
            test_offset += 1;
        }

        let original = self.pflash.read8(test_offset);

        self.pflash.write8(test_offset, CMD_CLEAR_STATUS);
        let readback = self.pflash.read8(test_offset);

        if readback == CMD_CLEAR_STATUS {
            self.pflash.write8(test_offset, original);
            self.cfi_detected = false;
            log::info!(
                "QEMU pflash: RAM mode at {:#x}, {} MB",
                self.host_base,
                self.flash_size / (1024 * 1024)
            );
            return Ok(());
        }

        self.pflash.write8(test_offset, CMD_READ_STATUS);
        let status = self.pflash.read8(test_offset);
        self.pflash.write8(test_offset, CMD_READ_ARRAY);

        if status == CLEARED_ARRAY_STATUS {
            self.cfi_detected = true;
            log::info!(
                "QEMU pflash: CFI mode at {:#x}, {} MB",
                self.host_base,
                self.flash_size / (1024 * 1024)
            );
            return Ok(());
        }

        self.cfi_detected = false;
        log::warn!(
            "QEMU pflash: unknown mode at {:#x}, trying direct writes",
            self.host_base
        );
        Ok(())
    }

    fn is_qemu_environment() -> bool {
        pci::with_devices(|devices| {
            log::debug!("QEMU detection: checking {} PCI devices", devices.len());

            for dev in devices.iter() {
                if dev.vendor_id == QEMU_RH_VID && dev.device_id == QEMU_FW_CFG_DID {
                    log::info!("Found QEMU fw_cfg device - running in QEMU");
                    return true;
                }

                if dev.vendor_id == QEMU_RH_VID && dev.device_id == QEMU_NVME_DID {
                    log::info!("Found QEMU NVMe controller - running in QEMU");
                    return true;
                }

                if dev.vendor_id == QEMU_RH_VID && dev.device_id == QEMU_XHCI_DID {
                    log::info!("Found QEMU XHCI controller - running in QEMU");
                    return true;
                }

                if dev.vendor_id == QEMU_VGA_VID && dev.device_id == QEMU_VGA_DID {
                    log::info!("Found QEMU VGA (bochs-display) - running in QEMU");
                    return true;
                }
            }

            log::debug!(
                "No QEMU-specific devices found in {} devices",
                devices.len()
            );
            false
        })
    }

    #[inline]
    fn flash_to_host(&self, flash_offset: u32) -> u64 {
        self.host_base + flash_offset as u64
    }

    pub fn read(&self, flash_offset: u32, buf: &mut [u8]) -> Result<()> {
        if flash_offset as u64 + buf.len() as u64 > self.flash_size as u64 {
            log::error!(
                "pflash read out of bounds: offset={:#x}, len={}, flash_size={:#x}",
                flash_offset,
                buf.len(),
                self.flash_size
            );
            return Err(SpiError::InvalidArgument);
        }

        let host_addr = self.flash_to_host(flash_offset);

        log::trace!(
            "pflash read: flash_offset={:#x} -> host={:#x}, len={}",
            flash_offset,
            host_addr,
            buf.len()
        );

        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = self.pflash.read8(flash_offset as u64 + i as u64);
        }

        Ok(())
    }

    pub fn write(&mut self, flash_offset: u32, data: &[u8]) -> Result<()> {
        if flash_offset as u64 + data.len() as u64 > self.flash_size as u64 {
            log::error!(
                "pflash write out of bounds: offset={:#x}, len={}, flash_size={:#x}",
                flash_offset,
                data.len(),
                self.flash_size
            );
            return Err(SpiError::InvalidArgument);
        }

        log::trace!(
            "pflash write: flash_offset={:#x}, len={}",
            flash_offset,
            data.len()
        );

        if self.cfi_detected {
            self.cfi_write(flash_offset as u64, data)
        } else {
            self.direct_write(flash_offset as u64, data)
        }
    }

    fn cfi_write(&self, offset: u64, data: &[u8]) -> Result<()> {
        for (i, &byte) in data.iter().enumerate() {
            let addr = offset + i as u64;

            self.pflash.write8(addr, CMD_WRITE_BYTE);
            self.pflash.write8(addr, byte);
        }

        if !data.is_empty() {
            self.pflash.write8(offset, CMD_READ_ARRAY);
        }

        Ok(())
    }

    fn direct_write(&self, offset: u64, data: &[u8]) -> Result<()> {
        for (i, &byte) in data.iter().enumerate() {
            self.pflash.write8(offset + i as u64, byte);
        }

        for (i, &byte) in data.iter().enumerate() {
            let read_back = self.pflash.read8(offset + i as u64);
            if read_back != byte {
                log::warn!(
                    "pflash write verify failed at {:#x}: wrote {:#x}, read {:#x}",
                    offset + i as u64,
                    byte,
                    read_back
                );
                return Err(SpiError::CycleError);
            }
        }

        Ok(())
    }

    pub fn erase(&mut self, flash_offset: u32, len: u32) -> Result<()> {
        let end = flash_offset
            .checked_add(len)
            .ok_or(SpiError::AddressOutOfRange)?;
        if end > self.flash_size {
            log::warn!(
                "pflash erase out of bounds: offset={:#x}, len={:#x}, flash_size={:#x}",
                flash_offset,
                len,
                self.flash_size
            );
            return Err(SpiError::AddressOutOfRange);
        }

        let aligned_offset = flash_offset & !(ERASE_BLOCK_SIZE - 1);
        let aligned_len = len
            .div_ceil(ERASE_BLOCK_SIZE)
            .checked_mul(ERASE_BLOCK_SIZE)
            .ok_or(SpiError::AddressOutOfRange)?;
        let aligned_end = aligned_offset
            .checked_add(aligned_len)
            .ok_or(SpiError::AddressOutOfRange)?;
        if aligned_end > self.flash_size {
            log::warn!(
                "pflash erase alignment out of bounds: offset={:#x}, len={:#x}, aligned_offset={:#x}, aligned_len={:#x}, flash_size={:#x}",
                flash_offset,
                len,
                aligned_offset,
                aligned_len,
                self.flash_size
            );
            return Err(SpiError::AddressOutOfRange);
        }

        log::debug!(
            "pflash erase: offset={:#x}, len={:#x} (aligned: offset={:#x}, len={:#x})",
            flash_offset,
            len,
            aligned_offset,
            aligned_len
        );

        if self.cfi_detected {
            self.cfi_erase(aligned_offset as u64, aligned_len)
        } else {
            self.direct_erase(aligned_offset as u64, aligned_len)
        }
    }

    fn cfi_erase(&self, offset: u64, len: u32) -> Result<()> {
        log::info!(
            "pflash erase: offset={:#x}, len={:#x} ({} KB)",
            offset,
            len,
            len / 1024
        );

        let mut current = offset;
        let end = offset + len as u64;

        while current < end {
            self.pflash.write8(current, CMD_ERASE_SETUP);
            self.pflash.write8(current, CMD_ERASE_CONFIRM);
            current += ERASE_BLOCK_SIZE as u64;
        }

        self.pflash.write8(offset, CMD_READ_ARRAY);

        log::info!("pflash erase complete");
        Ok(())
    }

    fn direct_erase(&self, offset: u64, len: u32) -> Result<()> {
        log::info!(
            "pflash direct erase: offset={:#x}, len={:#x} ({} KB)",
            offset,
            len,
            len / 1024
        );

        let mut current = 0u64;
        let end = len as u64;

        while current + 8 <= end {
            self.pflash.write64(offset + current, 0xFFFFFFFFFFFFFFFF);
            current += 8;
        }

        while current < end {
            self.pflash.write8(offset + current, 0xFF);
            current += 1;
        }

        log::info!("pflash erase complete");
        Ok(())
    }
}

pub fn detect_qemu_pflash() -> bool {
    QemuPflashController::is_qemu_environment()
}
