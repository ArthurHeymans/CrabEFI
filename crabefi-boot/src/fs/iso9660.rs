//! ISO9660 / El Torito Boot Support
//!
//! This module provides parsing of ISO9660 images to find the EFI boot image
//! via the El Torito boot specification. This enables booting from Windows/Linux
//! installation ISOs that use El Torito for UEFI boot support.
//!
//! # El Torito Structure
//!
//! - Boot Record Volume Descriptor at sector 17 (byte offset 34816)
//! - Boot Catalog at a sector specified in the BRVD
//! - EFI boot image referenced in the boot catalog (platform ID 0xEF)

use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

use super::fat::BiosParameterBlock;
use crabefi_drivers::drivers::block::{BlockDevice, BlockError};

/// ISO9660 sector size (always 2048 bytes)
pub const ISO_SECTOR_SIZE: usize = 2048;

/// The boot catalog gives image sizes in 512-byte sectors, on any medium.
const CATALOG_SECTOR_SIZE: u64 = 512;

/// El Torito boot record volume descriptor sector
const BOOT_RECORD_SECTOR: u64 = 17;

/// El Torito signature
const EL_TORITO_SIGNATURE: &[u8] = b"EL TORITO SPECIFICATION";

/// CD001 signature for volume descriptors
const CD001_SIGNATURE: &[u8; 5] = b"CD001";

/// EFI platform ID in El Torito
const PLATFORM_EFI: u8 = 0xEF;

/// ISO9660 boot record volume descriptor, as El Torito fills it in
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, FromBytes, Immutable, KnownLayout, Unaligned)]
struct BootRecord {
    descriptor_type: u8, // Must be 0
    identifier: [u8; 5], // Must be "CD001"
    version: u8,
    system_id: [u8; 32], // Starts with the El Torito signature
    unused: [u8; 32],
    catalog_sector: u32, // Boot catalog (in 2048-byte sectors)
}

/// El Torito boot catalog entry - Validation Entry
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, FromBytes, Immutable, KnownLayout, Unaligned)]
struct ValidationEntry {
    header_id: u8,   // Must be 0x01
    platform_id: u8, // 0 = x86, 1 = PowerPC, 2 = Mac, 0xEF = EFI
    reserved: u16,
    manufacturer: [u8; 24],
    checksum: u16,
    key55: u8, // Must be 0x55
    keyaa: u8, // Must be 0xAA
}

/// El Torito boot catalog entry - Initial/Default or Section Entry
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, FromBytes, Immutable, KnownLayout, Unaligned)]
struct BootEntry {
    boot_indicator: u8,  // 0x88 = bootable, 0x00 = not bootable
    boot_media_type: u8, // 0 = no emulation, 1 = 1.2M floppy, etc.
    load_segment: u16,
    system_type: u8,
    reserved: u8,
    sector_count: u16,
    load_rba: u32, // LBA of boot image (in 2048-byte sectors)
    reserved2: [u8; 20],
}

/// El Torito section header
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, FromBytes, Immutable, KnownLayout, Unaligned)]
struct SectionHeader {
    header_indicator: u8, // 0x90 = more sections, 0x91 = final section
    platform_id: u8,
    section_entries: u16,
    section_id: [u8; 28],
}

/// Information about an El Torito EFI boot image
#[derive(Debug, Clone, Copy)]
pub struct EfiBootImage {
    /// Starting sector of the EFI boot image (in device blocks)
    pub start_sector: u64,
    /// Size in sectors (in device blocks) - may be 0 if not specified
    pub sector_count: u32,
    /// Size in bytes of the boot image
    pub size_bytes: u64,
}

/// Error type for ISO9660/El Torito operations
#[derive(Debug)]
pub enum IsoError {
    /// Read error from storage device
    ReadError,
    /// Not an ISO9660 image
    NotIso9660,
    /// No El Torito boot record found
    NoElTorito,
    /// No EFI boot entry found
    NoEfiEntry,
    /// Invalid boot catalog
    InvalidCatalog,
}

impl From<BlockError> for IsoError {
    fn from(_: BlockError) -> Self {
        IsoError::ReadError
    }
}

/// Read one 2048-byte ISO sector from a block device.
fn read_iso_sector(
    device: &mut dyn BlockDevice,
    iso_sector: u64,
    block_size: usize,
    buffer: &mut [u8; ISO_SECTOR_SIZE],
) -> Result<(), IsoError> {
    if block_size == 0 || block_size > 4096 {
        return Err(IsoError::NotIso9660);
    }

    if block_size <= ISO_SECTOR_SIZE {
        if !ISO_SECTOR_SIZE.is_multiple_of(block_size) {
            return Err(IsoError::NotIso9660);
        }
        let blocks_per_iso_sector = ISO_SECTOR_SIZE / block_size;
        let first_block = iso_sector
            .checked_mul(blocks_per_iso_sector as u64)
            .ok_or(IsoError::ReadError)?;
        for i in 0..blocks_per_iso_sector {
            let offset = i * block_size;
            device.read_block(
                first_block + i as u64,
                &mut buffer[offset..offset + block_size],
            )?;
        }
        return Ok(());
    }

    if !block_size.is_multiple_of(ISO_SECTOR_SIZE) {
        return Err(IsoError::NotIso9660);
    }

    let iso_per_block = block_size / ISO_SECTOR_SIZE;
    let device_block = iso_sector / iso_per_block as u64;
    let offset = (iso_sector as usize % iso_per_block) * ISO_SECTOR_SIZE;
    let mut block = [0u8; 4096];
    device.read_block(device_block, &mut block[..block_size])?;
    buffer.copy_from_slice(&block[offset..offset + ISO_SECTOR_SIZE]);
    Ok(())
}

/// Read the FAT BPB from the start of a boot image to determine its actual size.
///
/// El Torito `sector_count` is often 0 or 1 for EFI images (meaning "entire image").
/// The real size must be determined from the embedded FAT filesystem's BPB.
///
/// # Arguments
/// * `device` - Block device to read from
/// * `image_start_device_block` - Start of the boot image in device blocks
///
/// # Returns
/// The image size in bytes, or `None` if the BPB couldn't be read/parsed.
fn probe_fat_image_size(
    device: &mut dyn BlockDevice,
    image_start_device_block: u64,
) -> Option<u64> {
    let block_size = device.info().block_size as usize;
    if block_size == 0 || block_size > 4096 {
        return None;
    }
    let mut buf = [0u8; ISO_SECTOR_SIZE];

    // Read enough to cover the BPB (first 512 bytes minimum)
    if block_size <= ISO_SECTOR_SIZE {
        if !ISO_SECTOR_SIZE.is_multiple_of(block_size) {
            return None;
        }
        let blocks_needed = ISO_SECTOR_SIZE / block_size;
        for i in 0..blocks_needed {
            let offset = i * block_size;
            if device
                .read_block(
                    image_start_device_block + i as u64,
                    &mut buf[offset..offset + block_size],
                )
                .is_err()
            {
                return None;
            }
        }
    } else {
        let mut big_buf = [0u8; 4096];
        if device
            .read_block(image_start_device_block, &mut big_buf[..block_size])
            .is_err()
        {
            return None;
        }
        buf.copy_from_slice(&big_buf[..ISO_SECTOR_SIZE]);
    }

    let (bpb, _) = BiosParameterBlock::read_from_prefix(&buf).ok()?;
    let bytes_per_sector = u64::from(bpb.bytes_per_sector);

    // Sanity check
    if bytes_per_sector == 0 || (bytes_per_sector & (bytes_per_sector - 1)) != 0 {
        return None;
    }

    let total_sectors = if bpb.total_sectors_16 != 0 {
        u64::from(bpb.total_sectors_16)
    } else {
        u64::from(bpb.total_sectors_32)
    };

    if total_sectors == 0 {
        return None;
    }

    let size = total_sectors.checked_mul(bytes_per_sector)?;
    log::debug!(
        "El Torito: FAT BPB probe: {} sectors x {} bytes = {} bytes",
        total_sectors,
        bytes_per_sector,
        size
    );
    Some(size)
}

/// Check if a device contains an ISO9660 image with El Torito EFI boot support
///
/// Returns the EFI boot image location if found.
pub fn find_efi_boot_image(device: &mut dyn BlockDevice) -> Result<EfiBootImage, IsoError> {
    let info = device.info();
    let block_size = info.block_size as usize;

    let mut buffer = [0u8; ISO_SECTOR_SIZE];

    // Read the Boot Record Volume Descriptor (sector 17 in ISO terms)
    read_iso_sector(device, BOOT_RECORD_SECTOR, block_size, &mut buffer)?;

    let (record, _) = BootRecord::read_from_prefix(&buffer).map_err(|_| IsoError::NotIso9660)?;
    if record.identifier != *CD001_SIGNATURE {
        log::debug!("ISO9660: No CD001 signature at sector 17");
        return Err(IsoError::NotIso9660);
    }

    // Check boot record type (0) and El Torito signature
    if record.descriptor_type != 0 {
        log::debug!("ISO9660: Not a boot record volume descriptor");
        return Err(IsoError::NoElTorito);
    }

    if !record.system_id.starts_with(EL_TORITO_SIGNATURE) {
        log::debug!("ISO9660: No El Torito signature");
        return Err(IsoError::NoElTorito);
    }

    let catalog_sector = record.catalog_sector;
    log::debug!("El Torito: Boot catalog at ISO sector {}", catalog_sector);

    // Read the boot catalog
    read_iso_sector(device, catalog_sector as u64, block_size, &mut buffer)?;

    // Parse validation entry (first 32 bytes)
    let (validation, _) =
        ValidationEntry::read_from_prefix(&buffer[..]).map_err(|_| IsoError::InvalidCatalog)?;

    if validation.header_id != 0x01 || validation.key55 != 0x55 || validation.keyaa != 0xAA {
        log::debug!("El Torito: Invalid validation entry");
        return Err(IsoError::InvalidCatalog);
    }

    log::debug!(
        "El Torito: Validation entry OK, platform={:#x}",
        validation.platform_id
    );

    // Check if the initial/default entry is EFI
    let (default_entry, _) =
        BootEntry::read_from_prefix(&buffer[32..]).map_err(|_| IsoError::InvalidCatalog)?;

    if validation.platform_id == PLATFORM_EFI && default_entry.boot_indicator == 0x88 {
        let load_rba = default_entry.load_rba;
        let sector_count = default_entry.sector_count as u32;

        log::info!(
            "El Torito: Found EFI boot image at ISO sector {}, count={}",
            load_rba,
            sector_count
        );

        return Ok(build_efi_boot_image(
            device,
            load_rba,
            sector_count,
            block_size,
        ));
    }

    // Scan section entries for EFI platform
    let mut offset = 64usize; // Start after validation + default entry

    while offset + 32 <= ISO_SECTOR_SIZE {
        let (header, _) = match SectionHeader::read_from_prefix(&buffer[offset..]) {
            Ok(h) => h,
            Err(_) => break,
        };

        // Check if this is a section header
        let indicator = header.header_indicator;
        if indicator != 0x90 && indicator != 0x91 {
            // Not a section header, might be end of catalog
            break;
        }

        let platform = header.platform_id;
        let num_entries = header.section_entries;

        log::debug!(
            "El Torito: Section header at offset {}: platform={:#x}, entries={}",
            offset,
            platform,
            num_entries
        );

        offset += 32;

        // Check entries in this section
        for _ in 0..num_entries {
            if offset + 32 > ISO_SECTOR_SIZE {
                break;
            }

            let (entry, _) = match BootEntry::read_from_prefix(&buffer[offset..]) {
                Ok(e) => e,
                Err(_) => break,
            };

            if platform == PLATFORM_EFI && entry.boot_indicator == 0x88 {
                let load_rba = entry.load_rba;
                let sector_count = entry.sector_count as u32;

                log::info!(
                    "El Torito: Found EFI boot image at ISO sector {}, count={}",
                    load_rba,
                    sector_count
                );

                return Ok(build_efi_boot_image(
                    device,
                    load_rba,
                    sector_count,
                    block_size,
                ));
            }

            offset += 32;
        }

        // If this was the last section, stop
        if indicator == 0x91 {
            break;
        }
    }

    log::debug!("El Torito: No EFI boot entry found");
    Err(IsoError::NoEfiEntry)
}

/// Build an [`EfiBootImage`] from El Torito catalog fields.
///
/// `sector_count` is in units of [`CATALOG_SECTOR_SIZE`]. When it is 0 or 1,
/// the El Torito spec says the entry covers "the entire image" — the actual
/// size must be determined by probing the FAT BPB at the start of the image.
fn build_efi_boot_image(
    device: &mut dyn BlockDevice,
    load_rba: u32,
    sector_count: u32,
    block_size: usize,
) -> EfiBootImage {
    let start_byte = load_rba as u64 * ISO_SECTOR_SIZE as u64;
    let block_size_u64 = block_size as u64;
    let start_device_block = start_byte / block_size_u64;
    if !start_byte.is_multiple_of(block_size_u64) {
        log::warn!(
            "El Torito: EFI image at byte offset {} is not aligned to {}-byte device blocks",
            start_byte,
            block_size
        );
        return EfiBootImage {
            start_sector: start_device_block,
            sector_count: 0,
            size_bytes: 0,
        };
    }

    if sector_count > 1 {
        let size_bytes = u64::from(sector_count) * CATALOG_SECTOR_SIZE;
        // Catalog gives a trustworthy size
        return EfiBootImage {
            start_sector: start_device_block,
            sector_count: size_bytes.div_ceil(block_size as u64) as u32,
            size_bytes,
        };
    }

    // sector_count is 0 or 1 — probe the embedded FAT image for its real size
    if let Some(size_bytes) = probe_fat_image_size(device, start_device_block) {
        // Round up to whole device blocks
        let device_blocks = size_bytes.div_ceil(block_size as u64);
        log::info!(
            "El Torito: probed FAT image size = {} bytes ({} device blocks)",
            size_bytes,
            device_blocks
        );
        return EfiBootImage {
            start_sector: start_device_block,
            sector_count: device_blocks as u32,
            size_bytes,
        };
    }

    // Couldn't probe — fall back to the catalog value (best effort)
    log::warn!(
        "El Torito: could not probe FAT image size, using catalog sector_count={}",
        sector_count
    );
    let size_bytes = u64::from(sector_count) * CATALOG_SECTOR_SIZE;
    EfiBootImage {
        start_sector: start_device_block,
        sector_count: if sector_count > 0 {
            size_bytes.div_ceil(block_size as u64) as u32
        } else {
            0
        },
        size_bytes,
    }
}

/// Check if a device looks like an ISO9660 image
pub fn is_iso9660(device: &mut dyn BlockDevice) -> bool {
    let info = device.info();
    let block_size = info.block_size as usize;

    // Check for Primary Volume Descriptor at sector 16
    let mut buffer = [0u8; ISO_SECTOR_SIZE];
    if read_iso_sector(device, 16, block_size, &mut buffer).is_err() {
        return false;
    }

    // Check for CD001 signature at offset 1
    &buffer[1..6] == CD001_SIGNATURE
}

#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;
    use crate::fs::test_disk::{Disk, SECTOR};
    use std::process::Command;

    #[test]
    fn the_boot_image_has_the_size_that_xorriso_gave_it() {
        const IMAGE_SIZE: usize = 256 * 1024;
        let dir = std::env::temp_dir().join(std::format!("crabefi-iso-{}", std::process::id()));
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("efi.img"), [0xa5; IMAGE_SIZE]).unwrap();
        let status = Command::new("xorriso")
            .args(["-as", "mkisofs", "-quiet", "-e", "efi.img", "-no-emul-boot"])
            .arg("-o")
            .args([dir.join("test.iso"), root])
            .status()
            .expect("xorriso makes the test image");
        assert!(status.success());
        let mut disk = Disk(std::fs::read(dir.join("test.iso")).unwrap());
        std::fs::remove_dir_all(dir).unwrap();

        let image = find_efi_boot_image(&mut disk).unwrap();
        assert_eq!(image.size_bytes, IMAGE_SIZE as u64);
        let start = image.start_sector as usize * SECTOR;
        let bytes = &disk.0[start..][..image.sector_count as usize * SECTOR];
        assert_eq!(bytes, [0xa5; IMAGE_SIZE]);
    }
}
