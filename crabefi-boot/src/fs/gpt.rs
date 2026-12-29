use alloc::vec::Vec;
use crabefi_drivers::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};
use crabefi_efi_types::crc32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const MAX_BLOCK_SIZE: usize = 4096;

const MIN_BLOCK_SIZE: usize = 512;

const MAX_GPT_PARTITION_ENTRIES: usize = 4096;
const MAX_GPT_ENTRY_ARRAY_BYTES: usize = 512 * 1024;

/// Primary partition entries in an MBR (UEFI spec, Legacy MBR layout).
///
/// The MBR has room for exactly four 16-byte entries at offset 446.
const MBR_PRIMARY_ENTRIES: usize = 4;

const PROTECTIVE_MBR: u8 = 0xee;

const MBR_SIGNATURE: [u8; 2] = [0x55, 0xaa];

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

pub const BASIC_DATA_TYPE_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];

#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct GptHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub header_crc32: u32,
    pub reserved: u32,
    pub current_lba: u64,
    pub backup_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: [u8; 16],
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub partition_entry_size: u32,
    pub partition_entry_crc32: u32,
}

impl GptHeader {
    fn parse(sector: &[u8], lba: u64) -> Result<Self, GptError> {
        let (header, _) = Self::read_from_prefix(sector).map_err(|_| GptError::InvalidHeader)?;
        if header.signature != GPT_SIGNATURE {
            return Err(GptError::InvalidHeader);
        }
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

fn check_crc(calculated: u32, stored: u32) -> Result<(), GptError> {
    (calculated == stored || cfg!(fuzzing))
        .then_some(())
        .ok_or(GptError::InvalidChecksum)
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct GptPartitionEntry {
    pub type_guid: [u8; 16],
    pub partition_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: [u16; 36],
}

impl GptPartitionEntry {
    pub fn is_empty(&self) -> bool {
        self.type_guid == [0u8; 16]
    }

    pub fn is_esp(&self) -> bool {
        self.type_guid == ESP_TYPE_GUID
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionSignature {
    None,
    /// An MBR partition: the disk signature at offset 440 of LBA 0.
    Mbr(u32),
    Gpt([u8; 16]),
}

#[derive(Debug, Clone)]
pub struct Partition {
    pub type_guid: [u8; 16],
    pub partition_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub is_esp: bool,
    pub block_size: u32,
    pub mbr_disk_signature: Option<u32>,
    pub number: u32,
}

impl Partition {
    pub fn signature(&self) -> PartitionSignature {
        match self.mbr_disk_signature {
            Some(signature) => PartitionSignature::Mbr(signature),
            None if self.partition_guid != [0; 16] => PartitionSignature::Gpt(self.partition_guid),
            None => PartitionSignature::None,
        }
    }

    pub fn size_sectors(&self) -> u64 {
        if self.last_lba >= self.first_lba {
            self.last_lba - self.first_lba + 1
        } else {
            0
        }
    }

    pub fn size_bytes(&self) -> u64 {
        self.size_sectors() * self.block_size as u64
    }
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct MbrPartitionEntry {
    boot_indicator: u8,
    starting_chs: [u8; 3],
    partition_type: u8,
    ending_chs: [u8; 3],
    first_lba: u32,
    sector_count: u32,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct MasterBootRecord {
    boot_code: [u8; 440],
    disk_signature: u32,
    reserved: u16,
    partitions: [MbrPartitionEntry; MBR_PRIMARY_ENTRIES],
    boot_signature: [u8; 2],
}

impl MbrPartitionEntry {
    fn is_used(&self) -> bool {
        self.partition_type != 0 && self.sector_count != 0
    }

    fn is_esp(&self) -> bool {
        self.partition_type == 0xef
    }

    fn is_fat(&self) -> bool {
        matches!(self.partition_type, 0x01 | 0x04 | 0x06 | 0x0b | 0x0c | 0x0e)
    }
}

#[derive(Debug)]
pub enum GptError {
    ReadError,
    InvalidHeader,
    InvalidChecksum,
    InvalidMbr,
    NoPartitions,
    NoEsp,
    BufferTooSmall,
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

pub struct Gpt {
    header: GptHeader,
    entries: Vec<u8>,
    partitions: Vec<Partition>,
}

impl Gpt {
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

    fn used_entries(&self) -> impl Iterator<Item = (u32, GptPartitionEntry, &[u8])> {
        self.entries
            .chunks_exact(self.header.partition_entry_size as usize)
            .zip(1..)
            .filter_map(|(bytes, number)| {
                let (entry, _) = GptPartitionEntry::read_from_prefix(bytes).ok()?;
                (!entry.is_empty()).then_some((number, entry, bytes))
            })
    }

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

fn has_protective_mbr(block: &[u8]) -> bool {
    MasterBootRecord::ref_from_prefix(block).is_ok_and(|(mbr, _)| {
        mbr.boot_signature == MBR_SIGNATURE
            && mbr
                .partitions
                .iter()
                .any(|entry| entry.partition_type == PROTECTIVE_MBR)
    })
}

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
    use crate::fs::test_disk::{Disk, SECTOR};
    use std::io::Write;
    use std::process::{Command, Stdio};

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

        disk.0[2 * SECTOR + 32] ^= 8;
        let (backup, _) = table(&mut disk).unwrap();
        assert_eq!(backup, partitions);
        let last = disk.0.len() - SECTOR;
        disk.0[last + 56] ^= 1;
        assert!(matches!(table(&mut disk), Err(GptError::InvalidChecksum)));
    }
}
