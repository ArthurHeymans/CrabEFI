#[cfg(feature = "spi-flash")]
use crabefi_efi_types::varstore::VARIABLE_DATA_OFFSET;

#[cfg(feature = "spi-flash")]
use crate::drivers::spi::{AnySpiController, SpiError};

pub use crate::platform::StorageError;
pub type Result<T> = core::result::Result<T, StorageError>;

pub trait StorageBackend: Send {
    fn name(&self) -> &str;
    fn size(&self) -> u32;
    fn program_granularity(&self) -> u32;
    fn erase_granularity(&self) -> u32;
    fn is_write_protected(&self) -> bool;
    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<()>;
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<()>;
    fn erase(&mut self, offset: u32, size: u32) -> Result<()>;
}

#[cfg(feature = "variable-store")]
pub(crate) fn validate_range(size: u32, offset: u32, len: usize, alignment: u32) -> Result<()> {
    if alignment == 0
        || !offset.is_multiple_of(alignment)
        || !len.is_multiple_of(alignment as usize)
        || (offset as u64)
            .checked_add(len as u64)
            .is_none_or(|end| end > size as u64)
    {
        return Err(StorageError::InvalidArgument);
    }
    Ok(())
}

#[cfg(feature = "spi-flash")]
pub struct SpiStorageBackend {
    controller: AnySpiController,
    storage_size: u32,
    base_offset: u32,
    /// Dropped at the first change: the CPU may have cached what it read there.
    mapped_read_base: Option<u64>,
}

#[cfg(feature = "spi-flash")]
impl SpiStorageBackend {
    pub(crate) fn prepare_writes(&mut self) -> Result<()> {
        self.controller.enable_bios_writes().map_err(|e| {
            log::warn!("SPI enable_writes failed: {:?}", e);
            match e {
                SpiError::WriteProtected => StorageError::WriteProtected,
                SpiError::AccessDenied => StorageError::AccessDenied,
                SpiError::Timeout => StorageError::Timeout,
                _ => StorageError::IoError,
            }
        })
    }

    pub fn new(controller: AnySpiController, base_offset: u32, storage_size: u32) -> Self {
        Self {
            controller,
            storage_size,
            base_offset,
            mapped_read_base: None,
        }
    }

    pub fn controller(&self) -> &AnySpiController {
        &self.controller
    }

    pub fn controller_mut(&mut self) -> &mut AnySpiController {
        &mut self.controller
    }

    pub fn base_offset(&self) -> u32 {
        self.base_offset
    }

    pub fn set_base_offset(&mut self, offset: u32) {
        self.base_offset = offset;
    }

    pub fn set_storage_size(&mut self, size: u32) {
        self.storage_size = size;
    }

    pub fn set_mapped_read_base(&mut self, phys_base: u64) {
        self.mapped_read_base = Some(phys_base);
    }

    fn leave_mapping(&mut self, offset: u32, len: usize) -> Result<()> {
        let Some(phys_base) = self.mapped_read_base else {
            return Ok(());
        };
        let headers = 0..(VARIABLE_DATA_OFFSET as usize).min(self.storage_size as usize);
        let changed = offset as usize..offset as usize + len;
        let (mut mapped, mut actual) = ([0u8; 256], [0u8; 256]);
        for range in [headers, changed] {
            for at in range.clone().step_by(actual.len()) {
                let len = actual.len().min(range.end - at);
                let (mapped, actual) = (&mut mapped[..len], &mut actual[..len]);
                read_mapped_flash(phys_base, at as u32, mapped)?;
                self.read_controller(at as u32, actual)?;
                if mapped != actual {
                    log::error!("Variable store at {at:#x} is not what its memory mapping shows");
                    return Err(StorageError::IoError);
                }
            }
        }
        self.mapped_read_base = None;
        Ok(())
    }

    fn read_controller(&mut self, offset: u32, buffer: &mut [u8]) -> Result<()> {
        let flash_addr = self
            .base_offset
            .checked_add(offset)
            .ok_or(StorageError::InvalidArgument)?;
        self.controller
            .read_flash(flash_addr, buffer)
            .map_err(|e| read_error("read", flash_addr, e))
    }
}

#[cfg(feature = "spi-flash")]
fn read_error(operation: &str, flash_addr: u32, error: SpiError) -> StorageError {
    log::warn!("SPI {operation} failed at {flash_addr:#x}: {error:?}");
    match error {
        SpiError::InvalidArgument => StorageError::InvalidArgument,
        SpiError::Timeout => StorageError::Timeout,
        _ => StorageError::IoError,
    }
}

#[cfg(feature = "spi-flash")]
fn write_error(operation: &str, flash_addr: u32, error: SpiError) -> StorageError {
    log::warn!("SPI {operation} failed at {flash_addr:#x}: {error:?}");
    match error {
        SpiError::WriteProtected => StorageError::WriteProtected,
        SpiError::AccessDenied => StorageError::AccessDenied,
        SpiError::InvalidArgument => StorageError::InvalidArgument,
        SpiError::Timeout => StorageError::Timeout,
        _ => StorageError::IoError,
    }
}

#[cfg(feature = "spi-flash")]
fn read_mapped_flash(phys_base: u64, offset: u32, buffer: &mut [u8]) -> Result<()> {
    if buffer.is_empty() {
        return Ok(());
    }
    let start = phys_base
        .checked_add(offset as u64)
        .ok_or(StorageError::InvalidArgument)?;
    // SAFETY: `phys_base` is provided by the platform as a valid CPU-visible
    // read mapping for this firmware-storage region.
    let flash = unsafe { crate::drivers::mmio::MmioRegion::try_new(start, buffer.len()) }
        .map_err(|_| StorageError::InvalidArgument)?;
    flash.read_bytes(0, buffer);
    Ok(())
}

#[cfg(feature = "spi-flash")]
impl StorageBackend for SpiStorageBackend {
    fn program_granularity(&self) -> u32 {
        1
    }
    fn erase_granularity(&self) -> u32 {
        self.controller.erase_granularity()
    }

    fn name(&self) -> &str {
        self.controller.name()
    }

    fn size(&self) -> u32 {
        self.storage_size
    }

    fn is_write_protected(&self) -> bool {
        !self.controller.writes_enabled()
    }

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<()> {
        if offset as u64 + buffer.len() as u64 > self.storage_size as u64 {
            return Err(StorageError::InvalidArgument);
        }

        if let Some(mapped_read_base) = self.mapped_read_base {
            return read_mapped_flash(mapped_read_base, offset, buffer);
        }
        self.read_controller(offset, buffer)
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<()> {
        if offset as u64 + data.len() as u64 > self.storage_size as u64 {
            return Err(StorageError::InvalidArgument);
        }

        let flash_addr = self
            .base_offset
            .checked_add(offset)
            .ok_or(StorageError::InvalidArgument)?;
        self.leave_mapping(offset, data.len())?;

        self.controller
            .write_flash(flash_addr, data)
            .map_err(|e| write_error("write", flash_addr, e))
    }

    fn erase(&mut self, offset: u32, size: u32) -> Result<()> {
        if offset as u64 + size as u64 > self.storage_size as u64 {
            return Err(StorageError::InvalidArgument);
        }

        validate_range(
            self.storage_size,
            offset,
            size as usize,
            self.erase_granularity(),
        )?;
        if !self.base_offset.is_multiple_of(self.erase_granularity()) {
            return Err(StorageError::InvalidArgument);
        }

        self.leave_mapping(offset, size as usize)?;
        let flash_addr = self
            .base_offset
            .checked_add(offset)
            .ok_or(StorageError::InvalidArgument)?;

        self.controller
            .erase_flash(flash_addr, size)
            .map_err(|e| write_error("erase", flash_addr, e))
    }
}
