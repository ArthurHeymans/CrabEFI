//! GPT (GUID Partition Table) parser
//!
//! This module provides parsing of GPT partitioned disks to find the EFI
//! System Partition (ESP).

use alloc::vec::Vec;
use crabefi_drivers::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};
use crabefi_efi_types::crc32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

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

/// Partition type of the MBR entry that covers a GPT disk.
const PROTECTIVE_MBR: u8 = 0xee;

const MBR_SIGNATURE: [u8; 2] = [0x55, 0xaa];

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

/// Basic data partition type GUID (EBD0A0A2-B9E5-4433-87C0-68B6B72699C7)
pub const BASIC_DATA_TYPE_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

/// GPT Header structure
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct GptHeader {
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
    /// Parse the header at the start of `sector`, which is at `lba`.
    fn parse(sector: &[u8], lba: u64) -> Result<Self, GptError> {
        let (header, _) = Self::read_from_prefix(sector).map_err(|_| GptError::InvalidHeader)?;
        if header.signature != GPT_SIGNATURE {
            return Err(GptError::InvalidHeader);
        }
        // The checksum covers HeaderSize bytes, with its own field as zero.
        let size = header.header_size as usize;
        if !(size_of::<Self>()..=sector.len()).contains(&size) {
            return Err(GptError::InvalidHeader);
        }
        let field = core::mem::offset_of!(Self, header_crc32);
        let checksum = crc32::calculate_with(size, |at| {
            if (field..field + 4).contains(&at) {
                0
            } else {
                sector[at]
            }
        });
        check_crc(checksum, header.header_crc32)?;
        if header.current_lba != lba {
            return Err(GptError::InvalidHeader);
        }
        Ok(header)
    }

    /// Offset and size in bytes of the entry array, in units of `lba_size`.
    fn entry_array(&self, device_size: u64, lba_size: u64) -> Result<(u64, usize), GptError> {
        let entry_size = self.partition_entry_size as usize;
        let count = self.num_partition_entries as usize;
        if !(size_of::<GptPartitionEntry>()..=MAX_BLOCK_SIZE).contains(&entry_size)
            || !(1..=MAX_GPT_PARTITION_ENTRIES).contains(&count)
            || entry_size * count > MAX_GPT_ENTRY_ARRAY_BYTES
        {
            return Err(GptError::InvalidHeader);
        }
        let size = entry_size * count;
        let offset = self
            .partition_entry_lba
            .checked_mul(lba_size)
            .filter(|offset| {
                offset
                    .checked_add(size as u64)
                    .is_some_and(|end| end <= device_size)
            })
            .ok_or(GptError::InvalidHeader)?;
        Ok((offset, size))
    }
}

/// Compare a checksum. Fuzzing ignores it to reach the code behind it.
fn check_crc(calculated: u32, stored: u32) -> Result<(), GptError> {
    (calculated == stored || cfg!(fuzzing))
        .then_some(())
        .ok_or(GptError::InvalidChecksum)
}

/// GPT Partition Entry
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct GptPartitionEntry {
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

impl GptPartitionEntry {
    /// Check if this is an empty entry
    pub fn is_empty(&self) -> bool {
        self.type_guid == [0u8; 16]
    }

    /// Check if this is an EFI System Partition
    pub fn is_esp(&self) -> bool {
        self.type_guid == ESP_TYPE_GUID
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
    /// The GPT header or its entries do not match their checksum
    InvalidChecksum,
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
            GptError::InvalidChecksum => write!(f, "GPT checksum mismatch"),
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

/// Translate a partition from units of `lba_size` to device blocks, without
/// rounding away a byte offset. The block-device partition abstraction can
/// expose only whole native blocks.
fn partition_lba_range(
    info: BlockDeviceInfo,
    entry: &GptPartitionEntry,
    lba_size: u64,
) -> Result<(u64, u64), GptError> {
    let block_size = u64::from(info.block_size);
    if entry.first_lba > entry.last_lba {
        return Err(GptError::InvalidHeader);
    }
    let start = entry
        .first_lba
        .checked_mul(lba_size)
        .ok_or(GptError::InvalidHeader)?;
    let end = entry
        .last_lba
        .checked_add(1)
        .and_then(|end| end.checked_mul(lba_size))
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

/// A GUID partition table, read once from the disk. Its checksums match and
/// its partitions fit the disk.
pub struct Gpt {
    header: GptHeader,
    /// All entries, unused ones included.
    entries: Vec<u8>,
    partitions: Vec<Partition>,
}

impl Gpt {
    /// Read the table at the start of the disk or, if that one is damaged,
    /// the backup in the last block.
    pub fn read(device: &mut dyn BlockDevice) -> Result<Self, GptError> {
        let info = device.info();
        let block_size = info.block_size as usize;
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two()
        {
            return Err(GptError::InvalidHeader);
        }
        let mut buffer = [0u8; MAX_BLOCK_SIZE];
        let block = &mut buffer[..block_size];

        let native = Self::read_at(device, info, block, 1);
        let error = match native {
            Ok(_) | Err(GptError::OutOfMemory) => return native,
            Err(error) => error,
        };
        device.read_block(0, block)?;
        // A hybrid ISO image counts 512-byte sectors, also on a disk with
        // larger blocks. The block size cannot identify it: look for a header.
        if block_size > MIN_BLOCK_SIZE
            && let Ok(header) = GptHeader::parse(&block[MIN_BLOCK_SIZE..2 * MIN_BLOCK_SIZE], 1)
        {
            return Self::with_entries(device, info, header, MIN_BLOCK_SIZE as u64);
        }
        // Do not send a disk without a GPT to its last block, which some
        // optical media cannot read.
        // The MBR, two headers and two entry arrays need five blocks.
        if !has_protective_mbr(block) || info.num_blocks < 5 {
            return Err(error);
        }
        let last = info.num_blocks - 1;
        match Self::read_at(device, info, block, last) {
            Ok(backup) => {
                log::warn!("The primary GPT is damaged ({error}); using the backup at LBA {last}");
                Ok(backup)
            }
            Err(GptError::OutOfMemory) => Err(GptError::OutOfMemory),
            Err(_) => Err(error),
        }
    }

    fn read_at(
        device: &mut dyn BlockDevice,
        info: BlockDeviceInfo,
        block: &mut [u8],
        lba: u64,
    ) -> Result<Self, GptError> {
        device.read_block(lba, block)?;
        let header = GptHeader::parse(block, lba)?;
        Self::with_entries(device, info, header, u64::from(info.block_size))
    }

    fn with_entries(
        device: &mut dyn BlockDevice,
        info: BlockDeviceInfo,
        header: GptHeader,
        lba_size: u64,
    ) -> Result<Self, GptError> {
        let block_size = u64::from(info.block_size);
        let device_size = info.num_blocks.saturating_mul(block_size);
        let (offset, size) = header.entry_array(device_size, lba_size)?;

        // The array of a hybrid image may start inside a block.
        let first = offset / block_size;
        let skip = (offset % block_size) as usize;
        let count = (skip + size).div_ceil(block_size as usize);
        let bytes = count * block_size as usize;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(bytes)
            .map_err(|_| GptError::OutOfMemory)?;
        entries.resize(bytes, 0);
        device.read_blocks(first, count as u32, &mut entries)?;
        entries.drain(..skip);
        entries.truncate(size);

        check_crc(crc32::calculate(&entries), header.partition_entry_crc32)?;
        let mut gpt = Self {
            header,
            entries,
            partitions: Vec::new(),
        };
        gpt.partitions = gpt.parse_partitions(info, lba_size)?;
        Ok(gpt)
    }

    /// The used entries with their 1-based numbers and raw bytes.
    fn used_entries(&self) -> impl Iterator<Item = (u32, GptPartitionEntry, &[u8])> {
        self.entries
            .chunks_exact(self.header.partition_entry_size as usize)
            .zip(1..)
            .filter_map(|(bytes, number)| {
                let (entry, _) = GptPartitionEntry::read_from_prefix(bytes).ok()?;
                (!entry.is_empty()).then_some((number, entry, bytes))
            })
    }

    /// One partition that does not fit the disk makes the whole table invalid.
    fn parse_partitions(
        &self,
        info: BlockDeviceInfo,
        lba_size: u64,
    ) -> Result<Vec<Partition>, GptError> {
        let mut partitions = Vec::new();
        for (number, entry, _) in self.used_entries() {
            let (first_lba, last_lba) = partition_lba_range(info, &entry, lba_size)?;
            let partition = Partition {
                type_guid: entry.type_guid,
                partition_guid: entry.partition_guid,
                first_lba,
                last_lba,
                attributes: entry.attributes,
                is_esp: entry.is_esp(),
                block_size: info.block_size,
                mbr_disk_signature: None,
                number,
            };
            log::debug!(
                "Partition {}: LBA {}-{} ({} MB) ESP={}{}",
                number,
                partition.first_lba,
                partition.last_lba,
                partition.size_bytes() / (1024 * 1024),
                partition.is_esp,
                if lba_size == u64::from(info.block_size) {
                    ""
                } else {
                    " [hybrid]"
                }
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

    pub fn into_partitions(self) -> Vec<Partition> {
        self.partitions
    }

    /// The `EFI_GPT_DATA` of the TCG PC Client Platform Firmware Profile: the
    /// header, the number of used entries as a `u64`, and those entries. The
    /// caller measures it into PCR 5 as `EV_EFI_GPT_EVENT`.
    ///
    /// This is the table in use. EDK2 always measures the primary one, because
    /// it first repairs it on the disk.
    pub fn measurement_event(&self) -> Result<Vec<u8>, GptError> {
        let mut event = Vec::new();
        event
            .try_reserve_exact(
                size_of::<GptHeader>()
                    + size_of::<u64>()
                    + self.partitions.len() * self.header.partition_entry_size as usize,
            )
            .map_err(|_| GptError::OutOfMemory)?;
        event.extend_from_slice(self.header.as_bytes());
        event.extend_from_slice(&(self.partitions.len() as u64).to_le_bytes());
        for (_, _, bytes) in self.used_entries() {
            event.extend_from_slice(bytes);
        }
        Ok(event)
    }
}

/// Whether LBA 0 says that the disk has a GPT.
fn has_protective_mbr(block: &[u8]) -> bool {
    MasterBootRecord::ref_from_prefix(block).is_ok_and(|(mbr, _)| {
        mbr.boot_signature == MBR_SIGNATURE
            && mbr
                .partitions
                .iter()
                .any(|entry| entry.partition_type == PROTECTIVE_MBR)
    })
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
    if mbr.boot_signature != MBR_SIGNATURE {
        log::debug!("Invalid MBR signature: {:02x?}", mbr.boot_signature);
        return Err(GptError::InvalidMbr);
    }
    let disk_signature = u32::from_le(mbr.disk_signature);

    let mut partitions = Vec::new();
    for (index, entry) in mbr.partitions.iter().enumerate() {
        if !entry.is_used() || entry.partition_type == PROTECTIVE_MBR {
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
    match Gpt::read(device) {
        Ok(gpt) => Ok(gpt.into_partitions()),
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

#[cfg(test)]
#[cfg(not(miri))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    const SECTOR: usize = 512;

    struct Disk(Vec<u8>);

    impl BlockDevice for Disk {
        fn info(&self) -> BlockDeviceInfo {
            BlockDeviceInfo {
                num_blocks: (self.0.len() / SECTOR) as u64,
                block_size: SECTOR as u32,
                media_id: 0,
                removable: false,
                read_only: true,
            }
        }

        fn read_blocks(&mut self, lba: u64, count: u32, out: &mut [u8]) -> Result<(), BlockError> {
            self.validate_read(lba, count, out)?;
            let bytes = count as usize * SECTOR;
            out[..bytes].copy_from_slice(&self.0[lba as usize * SECTOR..][..bytes]);
            Ok(())
        }
    }

    /// An ESP and a second partition, made by sfdisk.
    fn disk() -> Disk {
        let path = std::env::temp_dir().join(std::format!("crabefi-gpt-{}", std::process::id()));
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(8 << 20))
            .unwrap();
        let mut sfdisk = Command::new("sfdisk")
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .expect("sfdisk (util-linux) makes the test disk");
        let mut table = sfdisk.stdin.take().unwrap();
        table
            .write_all(b"label: gpt\nsize=2MiB, type=uefi\ntype=linux\n")
            .unwrap();
        drop(table);
        assert!(sfdisk.wait().unwrap().success());
        let image = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        Disk(image)
    }

    /// First block, last block and ESP flag of each partition, and the event.
    type Table = (Vec<(u64, u64, bool)>, Vec<u8>);

    fn table(disk: &mut Disk) -> Result<Table, GptError> {
        let gpt = Gpt::read(disk)?;
        let event = gpt.measurement_event()?;
        let ranges = gpt
            .into_partitions()
            .into_iter()
            .map(|partition| (partition.first_lba, partition.last_lba, partition.is_esp));
        Ok((ranges.collect(), event))
    }

    #[test]
    fn a_damaged_table_is_replaced_by_the_backup() {
        let mut disk = disk();
        let (partitions, event) = table(&mut disk).unwrap();
        assert_eq!(partitions[0], (2048, 6143, true));
        assert_eq!(partitions.len(), 2);
        let entries = 2 * size_of::<GptPartitionEntry>();
        assert_eq!(event.len(), size_of::<GptHeader>() + 8 + entries);

        // The first entry's start, and in the backup the header's disk GUID.
        disk.0[2 * SECTOR + 32] ^= 8;
        let (backup, _) = table(&mut disk).unwrap();
        assert_eq!(backup, partitions);
        let last = disk.0.len() - SECTOR;
        disk.0[last + 56] ^= 1;
        assert!(matches!(table(&mut disk), Err(GptError::InvalidChecksum)));
    }
}
