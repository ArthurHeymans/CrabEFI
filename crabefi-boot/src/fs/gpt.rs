//! GPT (GUID Partition Table) parser
//!
//! This module provides parsing of GPT partitioned disks to find the EFI
//! System Partition (ESP).

use alloc::vec::Vec;
use crabefi_drivers::drivers::block::{BlockDevice, BlockError};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

// Allocation-budget GPT tests remain in crabefi-core.

/// Maximum supported block size (4KB - handles most devices including CD-ROMs)
const MAX_BLOCK_SIZE: usize = 4096;

/// Minimum block size for GPT calculations
const MIN_BLOCK_SIZE: usize = 512;

/// Sane upper bound for GPT entries to avoid unbounded allocation or I/O from
/// malicious on-disk headers. 4096 entries is already much larger than normal
/// firmware use and caps raw entry data to 512 KiB for 128-byte entries.
const MAX_GPT_PARTITION_ENTRIES: usize = 4096;
const MAX_GPT_ENTRY_ARRAY_BYTES: usize = 512 * 1024;

/// Primary partition entries in an MBR (UEFI spec, Legacy MBR layout).
///
/// The MBR has room for exactly four 16-byte entries at offset 446.
const MBR_PRIMARY_ENTRIES: usize = 4;

/// GPT header signature "EFI PART"
const GPT_SIGNATURE: u64 = 0x5452415020494645;

/// EFI System Partition type GUID (C12A7328-F81F-11D2-BA4B-00A0C93EC93B)
/// Stored in mixed-endian format
pub const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, // LE: C12A7328
    0x1f, 0xf8, // LE: F81F
    0xd2, 0x11, // LE: 11D2
    0xba, 0x4b, // BE: BA4B
    0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b, // BE: 00A0C93EC93B
];

/// GPT Header structure
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
pub struct GptHeader {
    /// Signature ("EFI PART")
    pub signature: u64,
    /// Revision (usually 0x00010000)
    pub revision: u32,
    /// Header size (usually 92 bytes)
    pub header_size: u32,
    /// CRC32 of header
    pub header_crc32: u32,
    /// Reserved (must be zero)
    pub reserved: u32,
    /// Current LBA (location of this header)
    pub current_lba: u64,
    /// Backup LBA (location of the backup header)
    pub backup_lba: u64,
    /// First usable LBA for partitions
    pub first_usable_lba: u64,
    /// Last usable LBA for partitions
    pub last_usable_lba: u64,
    /// Disk GUID
    pub disk_guid: [u8; 16],
    /// Starting LBA of partition entry array
    pub partition_entry_lba: u64,
    /// Number of partition entries
    pub num_partition_entries: u32,
    /// Size of each partition entry (usually 128 bytes)
    pub partition_entry_size: u32,
    /// CRC32 of partition entry array
    pub partition_entry_crc32: u32,
}

impl GptHeader {
    /// Validate the GPT header
    pub fn is_valid(&self) -> bool {
        self.signature == GPT_SIGNATURE
    }
}

fn gpt_entry_array_bounds(
    info: crabefi_drivers::drivers::block::BlockDeviceInfo,
    header: &GptHeader,
    block_size: usize,
    is_hybrid: bool,
) -> Result<(usize, usize, usize), GptError> {
    let entry_size = header.partition_entry_size as usize;
    if entry_size < core::mem::size_of::<GptPartitionEntry>() || entry_size > MAX_BLOCK_SIZE {
        return Err(GptError::InvalidHeader);
    }

    let total_entries = header.num_partition_entries as usize;
    if total_entries == 0 || total_entries > MAX_GPT_PARTITION_ENTRIES {
        return Err(GptError::InvalidHeader);
    }

    let lba_size = if is_hybrid {
        MIN_BLOCK_SIZE
    } else {
        block_size
    };
    let entries_byte_offset = (header.partition_entry_lba as usize)
        .checked_mul(lba_size)
        .ok_or(GptError::InvalidHeader)?;
    let total_bytes_needed = total_entries
        .checked_mul(entry_size)
        .ok_or(GptError::InvalidHeader)?;
    if total_bytes_needed > MAX_GPT_ENTRY_ARRAY_BYTES {
        return Err(GptError::InvalidHeader);
    }
    let entries_end = entries_byte_offset
        .checked_add(total_bytes_needed)
        .ok_or(GptError::InvalidHeader)?;
    let device_size = (info.num_blocks as usize)
        .checked_mul(block_size)
        .ok_or(GptError::InvalidHeader)?;
    if entries_end > device_size {
        return Err(GptError::InvalidHeader);
    }

    Ok((entries_byte_offset, total_entries, total_bytes_needed))
}

/// GPT Partition Entry
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
pub struct GptPartitionEntry {
    /// Partition type GUID
    pub type_guid: [u8; 16],
    /// Unique partition GUID
    pub partition_guid: [u8; 16],
    /// First LBA
    pub first_lba: u64,
    /// Last LBA (inclusive)
    pub last_lba: u64,
    /// Attribute flags
    pub attributes: u64,
    /// Partition name (UTF-16LE, 36 characters)
    pub name: [u16; 36],
}

impl Default for GptPartitionEntry {
    fn default() -> Self {
        Self {
            type_guid: [0u8; 16],
            partition_guid: [0u8; 16],
            first_lba: 0,
            last_lba: 0,
            attributes: 0,
            name: [0u16; 36],
        }
    }
}

impl GptPartitionEntry {
    /// Check if this is an empty entry
    pub fn is_empty(&self) -> bool {
        self.type_guid == [0u8; 16]
    }

    /// Check if this is an EFI System Partition
    pub fn is_esp(&self) -> bool {
        self.type_guid == ESP_TYPE_GUID
    }

    /// Get partition size in sectors
    pub fn size_sectors(&self) -> u64 {
        if self.last_lba >= self.first_lba {
            self.last_lba - self.first_lba + 1
        } else {
            0
        }
    }

    /// Get partition size in bytes (assumes 512-byte sectors)
    ///
    /// Note: For devices with larger block sizes (e.g., CD-ROMs with 2048-byte blocks),
    /// this will underestimate the actual size. The LBA values are relative to the
    /// device's native block size.
    pub fn size_bytes(&self) -> u64 {
        self.size_sectors() * MIN_BLOCK_SIZE as u64
    }

    /// Get partition name as ASCII (for display)
    pub fn name_ascii(&self) -> heapless::String<72> {
        let mut s = heapless::String::new();
        // Copy name array to avoid reference to packed struct field
        let name = self.name;
        for &c in name.iter().take_while(|&&c| c != 0) {
            let _ = s.push(if c < 128 { c as u8 as char } else { '?' });
        }
        s
    }
}

/// What a HardDrive device path node identifies a partition by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionSignature {
    /// No signature, for example a synthetic El Torito partition.
    None,
    /// An MBR partition: the disk signature at offset 440 of LBA 0.
    Mbr(u32),
    /// A GPT partition: its unique partition GUID.
    Gpt([u8; 16]),
}

/// Parsed partition information
#[derive(Debug, Clone)]
pub struct Partition {
    /// Partition type GUID
    pub type_guid: [u8; 16],
    /// Unique partition GUID
    pub partition_guid: [u8; 16],
    /// First LBA (in device block terms)
    pub first_lba: u64,
    /// Last LBA (inclusive, in device block terms)
    pub last_lba: u64,
    /// Attributes
    pub attributes: u64,
    /// Is this the EFI System Partition?
    pub is_esp: bool,
    /// Block size of the device (for size calculations)
    pub block_size: u32,
    /// Disk signature of the MBR this partition comes from, if any.
    pub mbr_disk_signature: Option<u32>,
    /// 1-based number in its partition table (the GPT entry or MBR slot),
    /// as HardDrive device path nodes name it; unused entries count too.
    pub number: u32,
}

impl Partition {
    /// The signature a HardDrive device path node names this partition by.
    pub fn signature(&self) -> PartitionSignature {
        match self.mbr_disk_signature {
            Some(signature) => PartitionSignature::Mbr(signature),
            None if self.partition_guid != [0; 16] => PartitionSignature::Gpt(self.partition_guid),
            None => PartitionSignature::None,
        }
    }

    /// Get partition size in blocks
    pub fn size_sectors(&self) -> u64 {
        if self.last_lba >= self.first_lba {
            self.last_lba - self.first_lba + 1
        } else {
            0
        }
    }

    /// Get partition size in bytes
    pub fn size_bytes(&self) -> u64 {
        self.size_sectors() * self.block_size as u64
    }
}

/// MBR partition entry structure
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct MbrPartitionEntry {
    /// Boot indicator (0x80 = active)
    boot_indicator: u8,
    /// Starting CHS address (ignored; legacy field)
    starting_chs: [u8; 3],
    /// Partition type byte
    partition_type: u8,
    /// Ending CHS address (ignored; legacy field)
    ending_chs: [u8; 3],
    /// First LBA, little-endian
    first_lba: u32,
    /// Number of sectors, little-endian
    sector_count: u32,
}

/// Master boot record
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct MasterBootRecord {
    boot_code: [u8; 440],
    /// Disk signature, little-endian
    disk_signature: u32,
    reserved: u16,
    partitions: [MbrPartitionEntry; MBR_PRIMARY_ENTRIES],
    /// Must be 0x55, 0xaa
    boot_signature: [u8; 2],
}

impl MbrPartitionEntry {
    /// Check whether this entry describes an allocated partition.
    fn is_used(&self) -> bool {
        self.partition_type != 0 && self.sector_count != 0
    }

    /// Check whether this entry is the UEFI MBR ESP partition type.
    fn is_esp(&self) -> bool {
        self.partition_type == 0xef
    }

    /// Check whether this entry is a legacy FAT partition type.
    fn is_fat(&self) -> bool {
        matches!(self.partition_type, 0x01 | 0x04 | 0x06 | 0x0b | 0x0c | 0x0e)
    }
}

/// Error type for GPT/MBR partition table operations
#[derive(Debug)]
pub enum GptError {
    /// Read error from storage device
    ReadError,
    /// Invalid GPT header
    InvalidHeader,
    /// Invalid MBR sector
    InvalidMbr,
    /// No partitions found
    NoPartitions,
    /// No EFI System Partition found
    NoEsp,
    /// Buffer too small
    BufferTooSmall,
    /// The heap could not hold the partition list or scan scratch buffer
    OutOfMemory,
}

impl core::fmt::Display for GptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GptError::ReadError => write!(f, "read error"),
            GptError::InvalidHeader => write!(f, "invalid GPT header"),
            GptError::InvalidMbr => write!(f, "invalid MBR sector"),
            GptError::NoPartitions => write!(f, "no partitions found"),
            GptError::NoEsp => write!(f, "no EFI System Partition found"),
            GptError::BufferTooSmall => write!(f, "buffer too small"),
            GptError::OutOfMemory => write!(f, "out of memory scanning partitions"),
        }
    }
}

impl From<BlockError> for GptError {
    fn from(e: BlockError) -> Self {
        match e {
            BlockError::InvalidParameter => GptError::BufferTooSmall,
            _ => GptError::ReadError,
        }
    }
}

/// Read and parse the GPT header
///
/// Handles native logical sectors (including 4Kn) and hybrid ISO images.
pub fn read_gpt_header(device: &mut dyn BlockDevice) -> Result<GptHeader, GptError> {
    read_gpt_layout(device).map(|(header, _)| header)
}

/// Prefer native GPT at device LBA 1. Only use 512-byte ISO addressing when
/// a header is actually found at byte 512; block size alone cannot identify it.
/// Keep this decision shared by discovery and measured boot. Callers that read
/// partitions and the measurement event pass the result to the `_with` helpers
/// so one probe covers the whole boot scan.
pub fn read_gpt_layout(device: &mut dyn BlockDevice) -> Result<(GptHeader, bool), GptError> {
    let block_size = device.info().block_size as usize;
    if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(GptError::InvalidHeader);
    }
    let mut buffer = [0u8; MAX_BLOCK_SIZE];
    device.read_block(1, &mut buffer[..block_size])?;
    let header = GptHeader::read_from_prefix(&buffer[..block_size])
        .map_err(|_| GptError::InvalidHeader)?
        .0;
    if header.is_valid() {
        return Ok((header, false));
    }
    if block_size > MIN_BLOCK_SIZE {
        device.read_block(0, &mut buffer[..block_size])?;
        let header = GptHeader::read_from_prefix(&buffer[MIN_BLOCK_SIZE..block_size])
            .map_err(|_| GptError::InvalidHeader)?
            .0;
        if header.is_valid() {
            return Ok((header, true));
        }
    }
    Err(GptError::InvalidHeader)
}

/// Validate and translate a partition without rounding away a byte offset.
/// The block-device partition abstraction can expose only whole native blocks.
fn partition_lba_range(
    info: crabefi_drivers::drivers::block::BlockDeviceInfo,
    entry: &GptPartitionEntry,
    is_hybrid: bool,
) -> Result<(u64, u64), GptError> {
    let block_size = u64::from(info.block_size);
    let unit = if is_hybrid {
        MIN_BLOCK_SIZE as u64
    } else {
        block_size
    };
    if block_size == 0 || entry.first_lba > entry.last_lba {
        return Err(GptError::InvalidHeader);
    }
    let start = entry
        .first_lba
        .checked_mul(unit)
        .ok_or(GptError::InvalidHeader)?;
    let end = entry
        .last_lba
        .checked_add(1)
        .and_then(|end| end.checked_mul(unit))
        .ok_or(GptError::InvalidHeader)?;
    if !start.is_multiple_of(block_size) || !end.is_multiple_of(block_size) {
        return Err(GptError::InvalidHeader);
    }
    let first_lba = start / block_size;
    let last_lba = end / block_size - 1;
    if last_lba >= info.num_blocks {
        return Err(GptError::InvalidHeader);
    }
    Ok((first_lba, last_lba))
}

/// Build an `EFI_GPT_DATA` event payload for TCG measured boot.
///
/// The payload layout matches the TCG PC Client PFP `EFI_GPT_DATA` structure:
/// fixed-size GPT header, `u64 NumberOfPartitions`, then all non-empty raw GPT
/// partition entries in disk order. The event is measured into PCR 5 by the
/// caller with event type `EV_EFI_GPT_EVENT`.
pub fn build_gpt_measurement_event(
    device: &mut dyn BlockDevice,
    header: &GptHeader,
) -> Result<Vec<u8>, GptError> {
    let (_, is_hybrid) = read_gpt_layout(device)?;
    build_gpt_measurement_event_with(device, header, is_hybrid)
}

/// Build the `EFI_GPT_DATA` payload for an already-detected layout.
pub fn build_gpt_measurement_event_with(
    device: &mut dyn BlockDevice,
    header: &GptHeader,
    is_hybrid: bool,
) -> Result<Vec<u8>, GptError> {
    let info = device.info();
    let block_size = (info.block_size as usize).clamp(MIN_BLOCK_SIZE, MAX_BLOCK_SIZE);

    let entry_size = header.partition_entry_size as usize;
    let (entries_byte_offset, total_entries, total_bytes_needed) =
        gpt_entry_array_bounds(info, header, block_size, is_hybrid)?;

    let header_size = core::mem::size_of::<GptHeader>();
    let entries_start = header_size + core::mem::size_of::<u64>();
    let mut event = Vec::new();
    event
        .try_reserve_exact(entries_start)
        .map_err(|_| GptError::OutOfMemory)?;
    // SAFETY: the packed header contains only integer/byte fields and can
    // be copied as bytes without reading padding.
    let header_bytes = unsafe {
        core::slice::from_raw_parts(header as *const GptHeader as *const u8, header_size)
    };
    event.extend_from_slice(header_bytes);
    event.resize(entries_start, 0);

    let mut buffer = [0u8; MAX_BLOCK_SIZE];
    let mut entry_buf = Vec::new();
    entry_buf
        .try_reserve_exact(entry_size)
        .map_err(|_| GptError::OutOfMemory)?;
    entry_buf.resize(entry_size, 0);

    for entry_index in 0..total_entries {
        let entry_offset = entries_byte_offset
            .checked_add(
                entry_index
                    .checked_mul(entry_size)
                    .ok_or(GptError::InvalidHeader)?,
            )
            .ok_or(GptError::InvalidHeader)?;
        if entry_offset - entries_byte_offset >= total_bytes_needed {
            break;
        }

        let mut copied = 0usize;
        while copied < entry_size {
            let current = entry_offset
                .checked_add(copied)
                .ok_or(GptError::InvalidHeader)?;
            let lba = (current / block_size) as u64;
            let offset_in_block = current % block_size;
            device.read_block(lba, &mut buffer[..block_size])?;
            let chunk = (entry_size - copied).min(block_size - offset_in_block);
            entry_buf[copied..copied + chunk]
                .copy_from_slice(&buffer[offset_in_block..offset_in_block + chunk]);
            copied += chunk;
        }

        let entry = GptPartitionEntry::read_from_prefix(&entry_buf)
            .map_err(|_| GptError::InvalidHeader)?
            .0;
        if !entry.is_empty() {
            partition_lba_range(info, &entry, is_hybrid)?;
            event
                .try_reserve(entry_size)
                .map_err(|_| GptError::OutOfMemory)?;
            event.extend_from_slice(&entry_buf);
        }
    }

    let valid_partition_count = (event.len() - entries_start) / entry_size;
    event[header_size..entries_start]
        .copy_from_slice(&(valid_partition_count as u64).to_le_bytes());

    Ok(event)
}

/// Read partition entries from GPT
///
/// Handles both standard disks (512-byte sectors) and hybrid ISOs on CD-ROMs
/// (2048-byte sectors with GPT written assuming 512-byte blocks).
pub fn read_partitions(
    device: &mut dyn BlockDevice,
    header: &GptHeader,
) -> Result<Vec<Partition>, GptError> {
    // Detect the on-disk layout rather than treating all large sectors as ISO media.
    let (_, is_hybrid) = read_gpt_layout(device)?;
    read_partitions_with(device, header, is_hybrid)
}

/// Read partition entries for an already-detected layout.
pub fn read_partitions_with(
    device: &mut dyn BlockDevice,
    header: &GptHeader,
    is_hybrid: bool,
) -> Result<Vec<Partition>, GptError> {
    let mut partitions = Vec::new();

    // Use device's actual block size, capped at MAX_BLOCK_SIZE
    let info = device.info();
    let block_size = (info.block_size as usize).clamp(MIN_BLOCK_SIZE, MAX_BLOCK_SIZE);

    let entry_size = header.partition_entry_size as usize;
    if entry_size < core::mem::size_of::<GptPartitionEntry>() || entry_size > MAX_BLOCK_SIZE {
        log::warn!(
            "Invalid GPT partition entry size: {} bytes (need {}..={})",
            entry_size,
            core::mem::size_of::<GptPartitionEntry>(),
            MAX_BLOCK_SIZE
        );
        return Err(GptError::InvalidHeader);
    }

    let (entries_byte_offset, total_entries, _total_bytes_needed) =
        gpt_entry_array_bounds(info, header, block_size, is_hybrid)?;
    let mut block_buf = [0u8; MAX_BLOCK_SIZE];
    let mut entry_buf = Vec::new();
    entry_buf
        .try_reserve_exact(entry_size)
        .map_err(|_| GptError::OutOfMemory)?;
    entry_buf.resize(entry_size, 0);

    'entries: for entry_index in 0..total_entries {
        let entry_offset = entries_byte_offset
            .checked_add(
                entry_index
                    .checked_mul(entry_size)
                    .ok_or(GptError::InvalidHeader)?,
            )
            .ok_or(GptError::InvalidHeader)?;

        // A GPT entry may straddle device blocks, or be larger than one block.
        // Copy it into a contiguous buffer before parsing.
        let mut copied = 0usize;
        while copied < entry_size {
            let current = entry_offset
                .checked_add(copied)
                .ok_or(GptError::InvalidHeader)?;
            let lba = (current / block_size) as u64;
            let offset_in_block = current % block_size;

            if let Err(e) = device.read_block(lba, &mut block_buf[..block_size]) {
                if !partitions.is_empty() {
                    log::debug!(
                        "Stopping partition scan at LBA {} (read error after finding {} partitions): {:?}",
                        lba,
                        partitions.len(),
                        e
                    );
                    break 'entries;
                }
                return Err(e.into());
            }

            let chunk = (entry_size - copied).min(block_size - offset_in_block);
            entry_buf[copied..copied + chunk]
                .copy_from_slice(&block_buf[offset_in_block..offset_in_block + chunk]);
            copied += chunk;
        }

        let entry = GptPartitionEntry::read_from_prefix(&entry_buf)
            .map_err(|_| GptError::InvalidHeader)?
            .0;

        if !entry.is_empty() {
            let (first_lba, last_lba) = partition_lba_range(info, &entry, is_hybrid)?;

            let partition = Partition {
                type_guid: entry.type_guid,
                partition_guid: entry.partition_guid,
                first_lba,
                last_lba,
                attributes: entry.attributes,
                is_esp: entry.is_esp(),
                block_size: block_size as u32,
                mbr_disk_signature: None,
                number: entry_index as u32 + 1,
            };

            log::debug!(
                "Partition {}: LBA {}-{} ({} MB) ESP={}{}",
                entry_index,
                partition.first_lba,
                partition.last_lba,
                partition.size_bytes() / (1024 * 1024),
                partition.is_esp,
                if is_hybrid { " [hybrid]" } else { "" }
            );

            partitions
                .try_reserve(1)
                .map_err(|_| GptError::OutOfMemory)?;
            partitions.push(partition);
        }
    }

    if partitions.is_empty() {
        return Err(GptError::NoPartitions);
    }

    Ok(partitions)
}

/// Read partitions from a legacy MBR partition table.
///
/// This supports removable media formatted with an MBR ESP (partition type
/// 0xEF), which is common for USB flash drives created by firmware update and
/// OS installer tools.
pub fn read_mbr_partitions(device: &mut dyn BlockDevice) -> Result<Vec<Partition>, GptError> {
    let info = device.info();
    let block_size = (info.block_size as usize).clamp(MIN_BLOCK_SIZE, MAX_BLOCK_SIZE);
    let mut buffer = [0u8; MAX_BLOCK_SIZE];

    device.read_block(0, &mut buffer[..block_size])?;

    let (mbr, _) = MasterBootRecord::ref_from_prefix(&buffer).map_err(|_| GptError::InvalidMbr)?;
    if mbr.boot_signature != [0x55, 0xaa] {
        log::debug!("Invalid MBR signature: {:02x?}", mbr.boot_signature);
        return Err(GptError::InvalidMbr);
    }
    let disk_signature = u32::from_le(mbr.disk_signature);

    let mut partitions = Vec::new();
    for (index, entry) in mbr.partitions.iter().enumerate() {
        if !entry.is_used() || entry.partition_type == 0xee {
            continue;
        }

        let first_lba = u32::from_le(entry.first_lba) as u64;
        let sector_count = u32::from_le(entry.sector_count) as u64;
        let Some(last_lba) = first_lba.checked_add(sector_count.saturating_sub(1)) else {
            return Err(GptError::InvalidMbr);
        };

        let partition_type = entry.partition_type;
        let is_boot_candidate = entry.is_esp() || entry.is_fat();
        let partition = Partition {
            type_guid: if entry.is_esp() {
                ESP_TYPE_GUID
            } else {
                [0u8; 16]
            },
            partition_guid: [0u8; 16],
            first_lba,
            last_lba,
            attributes: 0,
            // Removable-media USB sticks often use normal FAT MBR partition
            // types instead of the UEFI-specific 0xEF type. Treat them as
            // boot candidates and verify by mounting FAT and checking paths.
            is_esp: is_boot_candidate,
            block_size: block_size as u32,
            mbr_disk_signature: Some(disk_signature),
            number: index as u32 + 1,
        };

        log::debug!(
            "MBR partition {}: type={:#04x} LBA {}-{} ({} MB) boot_candidate={}",
            index + 1,
            partition_type,
            partition.first_lba,
            partition.last_lba,
            partition.size_bytes() / (1024 * 1024),
            partition.is_esp
        );

        partitions
            .try_reserve(1)
            .map_err(|_| GptError::OutOfMemory)?;
        partitions.push(partition);
    }

    if partitions.is_empty() {
        return Err(GptError::NoPartitions);
    }

    Ok(partitions)
}

/// Read partitions from GPT, falling back to MBR when no GPT is present.
pub fn read_partitions_auto(device: &mut dyn BlockDevice) -> Result<Vec<Partition>, GptError> {
    match read_gpt_layout(device)
        .and_then(|(header, is_hybrid)| read_partitions_with(device, &header, is_hybrid))
    {
        Ok(partitions) => Ok(partitions),
        Err(GptError::OutOfMemory) => Err(GptError::OutOfMemory),
        Err(gpt_error) => {
            log::debug!("GPT partition scan failed: {:?}; trying MBR", gpt_error);
            read_mbr_partitions(device)
        }
    }
}

/// Find the EFI System Partition
pub fn find_esp(device: &mut dyn BlockDevice) -> Result<Partition, GptError> {
    let partitions = read_partitions_auto(device)?;

    partitions
        .into_iter()
        .find(|partition| partition.is_esp)
        .inspect(|partition| {
            log::info!(
                "Found EFI System Partition: LBA {}-{} ({} MB)",
                partition.first_lba,
                partition.last_lba,
                partition.size_bytes() / (1024 * 1024)
            );
        })
        .ok_or(GptError::NoEsp)
}
