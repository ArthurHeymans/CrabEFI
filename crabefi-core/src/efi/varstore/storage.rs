//! Storage Backend Abstraction
//!
//! This module provides a trait for abstracting storage backends,
//! allowing the variable store to work with different storage types:
//! - SPI flash (Intel, AMD, QEMU pflash)
//! - Future backends (NVMe namespaces, etc.)
//!
//! # Architecture
//!
//! The `StorageBackend` trait provides a minimal interface for block storage:
//! - Read/write/erase operations
//! - Write-protection reporting (no unlock control)
//! - Basic device info
//!
//! This abstracts away the details of how storage is accessed, allowing
//! the variable store persistence layer to be storage-agnostic.

#[cfg(feature = "spi-flash")]
use crabefi_efi_types::varstore::VARIABLE_DATA_OFFSET;

#[cfg(feature = "spi-flash")]
use crate::drivers::spi::{AnySpiController, SpiError};

/// Shared storage errors used by both platform and region adapters.
pub use crate::platform::StorageError;
/// Region operation result.
pub type Result<T> = core::result::Result<T, StorageError>;

/// Exclusive access to one platform-selected variable region, never a whole chip.
///
/// Offsets are relative to trusted region bounds. Implementations must reject
/// overflow/out-of-range operations and must not round erase/program requests
/// outside that region. Program operations complete before returning success;
/// reads after programming must observe completed media contents. No method
/// may unlock unrelated firmware ranges. Errors may leave partially programmed
/// bytes; this interface does not promise atomicity or power-fail recovery.
pub trait StorageBackend: Send {
    /// Backend name for diagnostics.
    fn name(&self) -> &str;
    /// Exact region size in bytes, from trusted platform metadata.
    fn size(&self) -> u32;
    /// Minimum program offset/length granularity; EDK2 state updates require 1.
    fn program_granularity(&self) -> u32;
    /// Minimum erase offset/length granularity (never rounded by the consumer).
    fn erase_granularity(&self) -> u32;
    /// Whether this region currently disallows writes. This API cannot unlock it.
    /// Unknown protection status must conservatively return true.
    fn is_write_protected(&self) -> bool;
    /// Read bytes within the region.
    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<()>;
    /// Program bytes, respecting erase-before-program and 1-to-0 media semantics.
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<()>;
    /// Erase an exactly aligned range to 0xff without affecting its neighbours.
    fn erase(&mut self, offset: u32, size: u32) -> Result<()>;
}

/// Check a region-relative byte range and alignment without narrowing lengths.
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

/// Wrapper to adapt SPI controllers to the StorageBackend trait
///
/// This wrapper allows existing SPI controller implementations to be used
/// as storage backends without modifying them.
#[cfg(feature = "spi-flash")]
pub struct SpiStorageBackend {
    /// The underlying SPI controller
    controller: AnySpiController,
    /// Storage size (typically SMMSTORE size)
    storage_size: u32,
    /// Base offset within the flash for this storage region
    base_offset: u32,
    /// Optional CPU-visible read mapping for `base_offset..base_offset + storage_size`.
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

    /// Create a new SPI storage backend
    ///
    /// # Arguments
    /// - `controller`: The SPI controller to use
    /// - `base_offset`: Base offset within SPI flash for storage region
    /// - `storage_size`: Size of the storage region in bytes
    pub fn new(controller: AnySpiController, base_offset: u32, storage_size: u32) -> Self {
        Self {
            controller,
            storage_size,
            base_offset,
            mapped_read_base: None,
        }
    }

    /// Get a reference to the underlying SPI controller
    pub fn controller(&self) -> &AnySpiController {
        &self.controller
    }

    /// Get a mutable reference to the underlying SPI controller
    pub fn controller_mut(&mut self) -> &mut AnySpiController {
        &mut self.controller
    }

    /// Get the base offset
    pub fn base_offset(&self) -> u32 {
        self.base_offset
    }

    /// Update the base offset (e.g., after detecting SMMSTORE location)
    pub fn set_base_offset(&mut self, offset: u32) {
        self.base_offset = offset;
    }

    /// Update the storage size
    pub fn set_storage_size(&mut self, size: u32) {
        self.storage_size = size;
    }

    /// Configure a CPU-visible read mapping for this storage region.
    pub fn set_mapped_read_base(&mut self, phys_base: u64) {
        self.mapped_read_base = Some(phys_base);
    }

    /// Read through the controller from now on, if it finds the same.
    ///
    /// The caller chose what to change from what the mapping showed. If that is
    /// another part of the flash, the change would damage something else, so
    /// every one is refused. Blank space looks alike, so compare the headers, too.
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
                let at = u32::try_from(at).map_err(|_| StorageError::InvalidArgument)?;
                read_mapped_flash(phys_base, at, mapped)?;
                self.read_controller(at, actual)?;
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
    // Byte-wise reads, as a NOR flash mapping may only decode byte cycles.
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
        // Check bounds
        if offset as u64 + buffer.len() as u64 > self.storage_size as u64 {
            return Err(StorageError::InvalidArgument);
        }

        if let Some(mapped_read_base) = self.mapped_read_base {
            return read_mapped_flash(mapped_read_base, offset, buffer);
        }
        self.read_controller(offset, buffer)
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<()> {
        // Check bounds
        if offset as u64 + data.len() as u64 > self.storage_size as u64 {
            return Err(StorageError::InvalidArgument);
        }

        // Write to flash at base_offset + offset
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
        // Check bounds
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
        // Erase flash at base_offset + offset
        let flash_addr = self
            .base_offset
            .checked_add(offset)
            .ok_or(StorageError::InvalidArgument)?;

        self.controller
            .erase_flash(flash_addr, size)
            .map_err(|e| write_error("erase", flash_addr, e))
    }
}
