//! FAT filesystem driver
//!
//! This module provides read support for FAT12/16/32 filesystems and, for
//! FAT32, file and directory mutation (see [`mutate`]).
//! Used to access files on the EFI System Partition.
//!
//! [`FatFilesystem`] is a temporary device view. [`FatGeometry`] describes the
//! validated layout; [`FatVolumeState`] retains live allocator and recovery state
//! across device borrows. Lookup and mutation share decoded directory records
//! and logical slot traversal. [`FatFile`] holds a record snapshot, not a cursor
//! or access mode; handle ownership belongs to the filesystem's caller.

use alloc::vec::Vec;

use crabefi_drivers::drivers::block::{BlockDevice, BlockRange};
use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned};

mod mutate;
pub use mutate::{FatFile, FatFileId, FatWriteError};

/// Standard sector size (512 bytes) - used for FAT calculations
pub const SECTOR_SIZE: usize = 512;

/// Maximum block size we support (4KB - handles CD-ROMs with 2048-byte blocks)
const MAX_BLOCK_BYTES: u16 = 4096;
const MAX_BLOCK_SIZE: usize = MAX_BLOCK_BYTES as usize;
const FAT32_ENTRIES_PER_CHUNK: u32 = MAX_BLOCK_BYTES as u32 / 4;

/// Largest directory FAT allows: 65536 records of 32 bytes. The limit also
/// ends the walk of a directory whose cluster chain loops.
const MAX_DIRECTORY_SIZE: usize = 65536 * 32;

/// FAT Boot Parameter Block (BPB) - common fields
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
pub(super) struct BiosParameterBlock {
    /// Jump instruction (3 bytes)
    jmp: [u8; 3],
    /// OEM name (8 bytes)
    oem_name: [u8; 8],
    /// Bytes per sector
    pub(super) bytes_per_sector: u16,
    /// Sectors per cluster
    sectors_per_cluster: u8,
    /// Reserved sectors (before first FAT)
    reserved_sectors: u16,
    /// Number of FATs
    num_fats: u8,
    /// Root entry count (0 for FAT32)
    root_entry_count: u16,
    /// Total sectors (16-bit, 0 if over 65535)
    pub(super) total_sectors_16: u16,
    /// Media type
    media_type: u8,
    /// Sectors per FAT (FAT12/16, 0 for FAT32)
    sectors_per_fat_16: u16,
    /// Sectors per track
    sectors_per_track: u16,
    /// Number of heads
    num_heads: u16,
    /// Hidden sectors
    hidden_sectors: u32,
    /// Total sectors (32-bit)
    pub(super) total_sectors_32: u32,
}

/// FAT32 Extended Boot Record
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct Fat32Ebr {
    /// Sectors per FAT (32-bit)
    sectors_per_fat_32: u32,
    /// Extended flags
    ext_flags: u16,
    /// Filesystem version
    fs_version: u16,
    /// Root directory cluster
    root_cluster: u32,
    /// FSInfo sector
    fs_info: u16,
    /// Backup boot sector
    backup_boot_sector: u16,
    /// Reserved
    reserved: [u8; 12],
    /// Volume ID and label
    volume: VolumeRecord,
}

/// Volume ID and label. Follows the BPB on FAT12/16 and [`Fat32Ebr`] on FAT32.
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
struct VolumeRecord {
    /// Drive number
    drive_number: u8,
    /// Reserved
    reserved: u8,
    /// Extended boot signature
    boot_sig: u8,
    /// Volume serial number
    serial: u32,
    /// Volume label
    label: [u8; 11],
    /// Filesystem type string
    fs_type: [u8; 8],
}

impl VolumeRecord {
    /// Serial number and label, if the volume has them.
    fn serial_and_label(&self) -> (Option<u32>, [u8; 11]) {
        if self.boot_sig == 0x29 {
            (Some(self.serial), self.label)
        } else {
            (None, [b' '; 11])
        }
    }
}

/// FAT directory entry
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
pub struct DirectoryEntry {
    /// Short name (8 characters)
    name: [u8; 8],
    /// Extension (3 characters)
    ext: [u8; 3],
    /// Attributes
    attr: u8,
    /// Reserved for Windows NT
    nt_reserved: u8,
    /// Creation time tenths
    creation_time_tenths: u8,
    /// Creation time
    creation_time: u16,
    /// Creation date
    creation_date: u16,
    /// Last access date
    last_access_date: u16,
    /// First cluster high (FAT32)
    first_cluster_hi: u16,
    /// Last modification time
    modification_time: u16,
    /// Last modification date
    modification_date: u16,
    /// First cluster low
    first_cluster_lo: u16,
    /// File size
    file_size: u32,
}

impl DirectoryEntry {
    /// Build a record from its 8.3 name (name and extension, space padded).
    fn new(short_name: [u8; 11], attr: u8, first_cluster: u32, file_size: u32) -> Self {
        let mut entry = Self::new_zeroed();
        entry.name.copy_from_slice(&short_name[..8]);
        entry.ext.copy_from_slice(&short_name[8..]);
        entry.attr = attr;
        entry.set_first_cluster(first_cluster);
        entry.file_size = file_size;
        entry
    }

    fn set_first_cluster(&mut self, cluster: u32) {
        let [b0, b1, b2, b3] = cluster.to_le_bytes();
        self.first_cluster_lo = u16::from_le_bytes([b0, b1]);
        self.first_cluster_hi = u16::from_le_bytes([b2, b3]);
    }

    /// Raw 8.3 name: 8 name bytes followed by 3 extension bytes.
    fn short_name_bytes(&self) -> [u8; 11] {
        let mut short = [0; 11];
        short[..8].copy_from_slice(&self.name);
        short[8..].copy_from_slice(&self.ext);
        short
    }

    /// Get the first cluster number
    pub fn first_cluster(&self) -> u32 {
        ((self.first_cluster_hi as u32) << 16) | (self.first_cluster_lo as u32)
    }

    /// Check if this is a directory
    pub fn is_directory(&self) -> bool {
        (self.attr & ATTR_DIRECTORY) != 0
    }

    /// Check if this is a file
    pub fn is_file(&self) -> bool {
        !self.is_directory() && !self.is_volume_id() && !self.is_lfn()
    }

    /// Check if this is a volume ID
    pub fn is_volume_id(&self) -> bool {
        (self.attr & ATTR_VOLUME_ID) != 0
    }

    /// Check if this is a long filename entry
    pub fn is_lfn(&self) -> bool {
        (self.attr & ATTR_LFN) == ATTR_LFN
    }

    /// Check if this is a free entry
    pub fn is_free(&self) -> bool {
        self.name[0] == 0x00 || self.name[0] == 0xE5
    }

    /// Check if this is the end of directory marker
    pub fn is_end(&self) -> bool {
        self.name[0] == 0x00
    }

    /// Get the short name as a string
    pub fn short_name(&self) -> heapless::String<12> {
        let mut s = heapless::String::new();

        // Add name part
        self.name.iter().take_while(|&&c| c != 0x20).for_each(|&c| {
            let _ = s.push(c as char);
        });

        // Check if there's an extension
        if self.ext[0] != 0x20 {
            let _ = s.push('.');
            self.ext.iter().take_while(|&&c| c != 0x20).for_each(|&c| {
                let _ = s.push(c as char);
            });
        }

        s
    }

    /// Check if this entry matches a short name (case-insensitive)
    pub fn matches_name(&self, name: &str) -> bool {
        let entry_name = self.short_name();
        entry_name.len() == name.len()
            && entry_name
                .bytes()
                .zip(name.bytes())
                .all(|(a, b)| a.eq_ignore_ascii_case(&b))
    }

    /// On-media FAT attributes (including read-only, hidden and archive).
    pub fn attributes(&self) -> u8 {
        self.attr
    }

    /// Get the file size in bytes
    pub fn file_size(&self) -> u32 {
        self.file_size
    }
}

/// Directory entry attributes
const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_HIDDEN: u8 = 0x02;
const ATTR_SYSTEM: u8 = 0x04;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID;

/// Maximum length of a long filename we support (255 chars as per VFAT spec)
const MAX_LFN_LENGTH: usize = 255;

/// A decoded directory record and the logical run that owns its long name.
/// Shared by lookup, enumeration and mutation; offsets are partition-relative.
#[derive(Clone, Copy)]
struct DirectoryRecord {
    entry: DirectoryEntry,
    short_offset: u64,
    first_offset: u64,
}

impl DirectoryRecord {
    fn new(entry: DirectoryEntry, lfn: &LfnBuffer, position: u64, lfn_start: u64) -> Self {
        Self {
            entry,
            short_offset: position,
            first_offset: if lfn.belongs_to(&entry) {
                lfn_start
            } else {
                position
            },
        }
    }
}

/// Long File Name (LFN) entry structure
///
/// LFN entries store up to 13 UTF-16 characters each and precede the 8.3 entry.
/// They are stored in reverse order (last part first).
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C, packed)]
struct LfnEntry {
    /// Sequence number (0x40 | n for last, n for others)
    seq: u8,
    /// Characters 1-5 (UTF-16LE)
    name1: [u8; 10],
    /// Attributes (always 0x0F)
    attr: u8,
    /// Type (always 0x00)
    entry_type: u8,
    /// Checksum of 8.3 name
    checksum: u8,
    /// Characters 6-11 (UTF-16LE)
    name2: [u8; 12],
    /// First cluster (always 0)
    first_cluster: u16,
    /// Characters 12-13 (UTF-16LE)
    name3: [u8; 4],
}

impl LfnEntry {
    /// Checksum binding long-name records to their short directory entry.
    fn short_name_checksum(short: &[u8; 11]) -> u8 {
        short
            .iter()
            .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
    }

    /// Build a record holding up to 13 UTF-16 units. `last` marks the record
    /// stored first on disk (the one carrying the end of the name).
    fn new(sequence: u8, last: bool, checksum: u8, units: &[u16; 13]) -> Self {
        let mut entry = Self::new_zeroed();
        entry.seq = sequence | if last { 0x40 } else { 0 };
        entry.attr = ATTR_LFN;
        entry.checksum = checksum;
        let mut bytes = units.iter().flat_map(|unit| unit.to_le_bytes());
        for slot in entry
            .name1
            .iter_mut()
            .chain(&mut entry.name2)
            .chain(&mut entry.name3)
        {
            *slot = bytes.next().unwrap_or(0xff);
        }
        entry
    }

    /// Check if this is the last (first encountered) LFN entry
    fn is_last(&self) -> bool {
        (self.seq & 0x40) != 0
    }

    /// Get the sequence number (1-based, without the last flag)
    fn sequence_number(&self) -> u8 {
        self.seq & 0x1F
    }

    /// Extract the 13 UTF-16 characters from this entry into a buffer
    /// Returns the number of valid characters (may be less than 13 if null-terminated)
    fn extract_chars(&self, out: &mut [u16; 13]) -> usize {
        self.name1
            .as_chunks::<2>()
            .0
            .iter()
            .chain(self.name2.as_chunks::<2>().0.iter())
            .chain(self.name3.as_chunks::<2>().0.iter())
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|&ch| ch != 0x0000 && ch != 0xFFFF)
            .zip(out.iter_mut())
            .map(|(ch, slot)| *slot = ch)
            .count()
    }
}

/// Buffer for accumulating Long File Name characters
struct LfnBuffer {
    /// UTF-16 characters (stored in correct order after reconstruction)
    chars: [u16; MAX_LFN_LENGTH],
    /// Number of valid characters
    len: usize,
    /// Whether we're currently collecting an LFN
    active: bool,
    /// Expected next sequence number
    expected_seq: u8,
    checksum: u8,
}

impl LfnBuffer {
    const fn new() -> Self {
        Self {
            chars: [0; MAX_LFN_LENGTH],
            len: 0,
            active: false,
            expected_seq: 0,
            checksum: 0,
        }
    }

    /// Reset the buffer
    fn reset(&mut self) {
        self.len = 0;
        self.active = false;
        self.expected_seq = 0;
    }

    /// Process an LFN entry
    fn process_lfn(&mut self, entry: &LfnEntry) {
        let seq = entry.sequence_number();
        if seq == 0 || seq as usize > MAX_LFN_LENGTH.div_ceil(13) {
            self.reset();
            return;
        }

        if entry.is_last() {
            // Start of a new LFN sequence (entries are in reverse order)
            self.reset();
            self.active = true;
            self.expected_seq = seq;
            self.checksum = entry.checksum;
        } else if !self.active || seq + 1 != self.expected_seq || entry.checksum != self.checksum {
            // Sequence broken, reset
            self.reset();
            return;
        }

        self.expected_seq = seq;

        // Extract characters from this entry
        let mut chars = [0u16; 13];
        let char_count = entry.extract_chars(&mut chars);

        // Calculate position in final string (seq is 1-based)
        let start_pos = (seq as usize - 1) * 13;
        let end_pos = start_pos + char_count;

        if end_pos <= MAX_LFN_LENGTH {
            self.chars[start_pos..end_pos].copy_from_slice(&chars[..char_count]);
            if end_pos > self.len {
                self.len = end_pos;
            }
        }
    }

    fn belongs_to(&self, entry: &DirectoryEntry) -> bool {
        self.active
            && self.expected_seq == 1
            && self.len > 0
            && self.checksum == LfnEntry::short_name_checksum(&entry.short_name_bytes())
    }

    /// Check if the accumulated LFN matches a name (case-insensitive)
    fn matches(&self, name: &str) -> bool {
        if !self.active || self.len == 0 {
            return false;
        }

        // Compare UTF-16 LFN with UTF-8 name (case-insensitive)
        let mut lfn_idx = 0;
        for ch in name.chars() {
            if lfn_idx >= self.len {
                return false;
            }

            // Only BMP LFNs are supported: do not alias supplementary
            // characters to the low 16 bits of an unrelated name.
            if ch.len_utf16() != 1 {
                return false;
            }
            let lfn_ch = self.chars[lfn_idx];
            // Simple ASCII case-insensitive comparison
            // For full Unicode support, we'd need more complex normalization
            let matches = match char::from_u32(u32::from(lfn_ch)) {
                Some(unit) if unit.is_ascii() && ch.is_ascii() => unit.eq_ignore_ascii_case(&ch),
                Some(unit) => unit == ch,
                None => false,
            };

            if !matches {
                return false;
            }
            lfn_idx += 1;
        }

        // Check that we consumed the entire LFN
        lfn_idx == self.len
    }
}

/// FAT filesystem type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatType {
    Fat12,
    Fat16,
    Fat32,
}

/// FAT filesystem error
#[derive(Debug)]
pub enum FatError {
    /// Invalid BPB
    InvalidBpb,
    /// Read error
    ReadError,
    /// Not a FAT filesystem
    NotFat,
    /// File not found
    NotFound,
    /// Not a file
    NotAFile,
    /// Not a directory
    NotADirectory,
    /// End of file
    EndOfFile,
    /// Invalid cluster
    InvalidCluster,
    /// Buffer too small
    BufferTooSmall,
    /// Device block size exceeds the internal read buffer
    UnsupportedBlockSize,
    /// Mutation is only implemented for FAT32
    ReadOnly,
    /// Block-device write failed
    WriteError,
    /// Entry already exists
    AlreadyExists,
    /// Directory is not empty
    DirectoryNotEmpty,
    /// Invalid filename
    InvalidName,
    /// No free clusters or directory slots
    NoSpace,
    /// The heap could not hold the result
    OutOfMemory,
}

impl core::fmt::Display for FatError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FatError::InvalidBpb => write!(f, "invalid BPB"),
            FatError::ReadError => write!(f, "read error"),
            FatError::NotFat => write!(f, "not a FAT filesystem"),
            FatError::NotFound => write!(f, "file not found"),
            FatError::NotAFile => write!(f, "not a file"),
            FatError::NotADirectory => write!(f, "not a directory"),
            FatError::EndOfFile => write!(f, "end of file"),
            FatError::InvalidCluster => write!(f, "invalid cluster"),
            FatError::BufferTooSmall => write!(f, "buffer too small"),
            FatError::UnsupportedBlockSize => {
                write!(f, "device block size exceeds the FAT read buffer")
            }
            FatError::ReadOnly => write!(f, "read-only FAT filesystem"),
            FatError::WriteError => write!(f, "write error"),
            FatError::AlreadyExists => write!(f, "entry already exists"),
            FatError::DirectoryNotEmpty => write!(f, "directory not empty"),
            FatError::InvalidName => write!(f, "invalid filename"),
            FatError::NoSpace => write!(f, "filesystem full"),
            FatError::OutOfMemory => write!(f, "out of memory"),
        }
    }
}

/// Validated FAT filesystem geometry that can be reused across operations.
///
/// This describes on-media layout only. Host properties such as the device
/// block size are deliberately excluded so that a controller quirk cannot
/// masquerade as a media change (or hide one).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FatGeometry {
    fat_type: FatType,
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    fat_start: u32,
    num_fats: u8,
    sectors_per_fat: u32,
    data_start: u32,
    root_cluster: u32,
    root_dir_start: u32,
    root_dir_sectors: u32,
    data_clusters: u32,
    total_sectors: u32,
    active_fat: u8,
    mirrored: bool,
    fs_info_sector: Option<u32>,
    volume_serial: Option<u32>,
    volume_label: [u8; 11],
}

/// Mutable volume state retained across temporary device borrows.
///
/// Chain generations invalidate cursors after mutation. A failed recovery
/// disables further access; an unclean fresh mount remains read-only until
/// repaired externally.
#[derive(Clone, Copy)]
pub struct FatVolumeState {
    alloc_hint: u32,
    generation: u64,
    dirty: bool,
    fs_info_invalidated: bool,
    needs_repair: bool,
    failed: bool,
    free_clusters: Option<u32>,
}

impl FatVolumeState {
    pub const fn failed(&self) -> bool {
        self.failed
    }

    // Only fresh mount constructors initialize state, then check on-media
    // status. Cached reborrows must receive state from that same mount.
    const fn new() -> Self {
        Self {
            alloc_hint: 2,
            generation: 0,
            dirty: false,
            fs_info_invalidated: false,
            needs_repair: false,
            failed: false,
            free_clusters: None,
        }
    }
}

/// Cached location in a file's cluster chain.
#[derive(Clone, Copy)]
pub struct FileClusterHint {
    file_cluster: u32,
    disk_cluster: u32,
    generation: u64,
}

impl FileClusterHint {
    /// Start a cluster-chain lookup at the beginning of a file.
    pub const fn new(first_cluster: u32) -> Self {
        Self {
            file_cluster: 0,
            disk_cluster: first_cluster,
            generation: u64::MAX,
        }
    }
}

/// FAT32 advisory free-space information (always the first 512 bytes).
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Fat32FsInfo {
    lead_signature: zerocopy::byteorder::little_endian::U32,
    reserved: [u8; 480],
    structure_signature: zerocopy::byteorder::little_endian::U32,
    free_count: zerocopy::byteorder::little_endian::U32,
    next_free: zerocopy::byteorder::little_endian::U32,
    reserved_tail: [u8; 12],
    trail_signature: zerocopy::byteorder::little_endian::U32,
}

impl Fat32FsInfo {
    fn valid(&self) -> bool {
        self.lead_signature.get() == 0x4161_5252
            && self.structure_signature.get() == 0x6141_7272
            && self.trail_signature.get() == 0xaa55_0000
    }
}

/// FAT filesystem instance
pub struct FatFilesystem<'a> {
    /// Block device
    device: &'a mut dyn BlockDevice,
    /// First sector of partition
    partition_start: u64,
    /// FAT type
    fat_type: FatType,
    /// Bytes per sector (from FAT BPB)
    bytes_per_sector: u16,
    /// Device block size (for buffer allocation)
    device_block_size: u32,
    /// Sectors per cluster
    sectors_per_cluster: u8,
    /// First FAT sector (relative to partition start)
    fat_start: u32,
    /// Number of FAT copies
    num_fats: u8,
    /// Sectors occupied by one FAT copy
    sectors_per_fat: u32,
    /// First data sector (relative to partition start)
    data_start: u32,
    /// Root directory first cluster (FAT32) or sector count (FAT12/16)
    root_cluster: u32,
    /// Root directory sector start (FAT12/16 only)
    root_dir_start: u32,
    /// Root directory sector count (FAT12/16 only)
    root_dir_sectors: u32,
    /// Total data clusters
    data_clusters: u32,
    /// Cached FAT block for faster chain traversal
    fat_block_cache: [u8; MAX_BLOCK_SIZE],
    /// Block number currently in cache (u64::MAX = invalid)
    fat_block_cached: u64,
    /// Validated physical partition range, independent of the BPB extent.
    range: BlockRange,
    total_sectors: u32,
    active_fat: u8,
    mirrored: bool,
    fs_info_sector: Option<u32>,
    volume_serial: Option<u32>,
    volume_label: [u8; 11],
    state: FatVolumeState,
}

impl<'a> FatFilesystem<'a> {
    fn cluster_size_bytes(&self) -> u32 {
        u32::from(self.sectors_per_cluster) * u32::from(self.bytes_per_sector)
    }

    fn cluster_size(&self) -> usize {
        self.cluster_size_bytes() as usize
    }

    /// Fresh mounts must not clear evidence of interrupted/failed mutation.
    fn check_mount_status(&mut self) -> Result<(), FatError> {
        if self.fat_type == FatType::Fat32 {
            let mut status = U32::ZERO;
            self.partition_read(
                self.fat32_entry_offset(self.active_fat as u32, 1)?,
                status.as_mut_bytes(),
            )?;
            self.state.needs_repair = status.get() & 0x0c00_0000 != 0x0c00_0000;
        }
        Ok(())
    }

    fn check_volume_range(&self, offset: u64, len: usize) -> Result<(), FatError> {
        if offset
            .checked_add(len as u64)
            .is_none_or(|end| end > self.volume_size())
        {
            return Err(FatError::InvalidCluster);
        }
        Ok(())
    }

    fn partition_read(&mut self, offset: u64, output: &mut [u8]) -> Result<(), FatError> {
        self.check_volume_range(offset, output.len())?;
        self.range
            .read(self.device, offset, output)
            .map_err(|_| FatError::ReadError)
    }

    fn cluster_byte_offset(&self, cluster: u32) -> Result<u64, FatError> {
        if cluster < 2 || cluster - 2 >= self.data_clusters {
            return Err(FatError::InvalidCluster);
        }
        Ok(self.data_start as u64 * self.bytes_per_sector as u64
            + (cluster - 2) as u64 * self.cluster_size() as u64)
    }

    /// Partition byte offset of a cluster's entry in FAT copy `copy`.
    fn fat32_entry_offset(&self, copy: u32, cluster: u32) -> Result<u64, FatError> {
        if copy >= self.num_fats as u32
            || cluster >= self.data_clusters + 2
            || cluster as u64 * 4 + 4 > self.sectors_per_fat as u64 * self.bytes_per_sector as u64
        {
            return Err(FatError::InvalidCluster);
        }
        Ok(
            (self.fat_start as u64 + copy as u64 * self.sectors_per_fat as u64)
                * self.bytes_per_sector as u64
                + cluster as u64 * 4,
        )
    }

    /// Create a new FAT filesystem instance
    pub fn new(device: &'a mut dyn BlockDevice, partition_start: u64) -> Result<Self, FatError> {
        let blocks = device
            .info()
            .num_blocks
            .checked_sub(partition_start)
            .ok_or(FatError::InvalidBpb)?;
        Self::new_partition(device, partition_start, blocks)
    }

    /// Mount inside an independently known partition extent. Writable callers
    /// should use this rather than trusting the BPB to bound a whole disk.
    pub fn new_partition(
        device: &'a mut dyn BlockDevice,
        partition_start: u64,
        blocks: u64,
    ) -> Result<Self, FatError> {
        let range =
            BlockRange::new(device, partition_start, blocks).map_err(|_| FatError::InvalidBpb)?;
        // Use device's actual block size for reading. The FAT read buffer holds
        // one device block, so a larger block cannot be read correctly.
        let info = device.info();
        let block_size =
            usize::try_from(info.block_size).map_err(|_| FatError::UnsupportedBlockSize)?;
        if !(512..=MAX_BLOCK_SIZE).contains(&block_size) || !block_size.is_power_of_two() {
            log::debug!("Unsupported device block size: {block_size}");
            return Err(FatError::UnsupportedBlockSize);
        }
        let mut buffer = [0u8; MAX_BLOCK_SIZE];

        // Read the boot sector
        device
            .read_block(partition_start, &mut buffer[..block_size])
            .map_err(|_| FatError::ReadError)?;

        // Parse BPB using zerocopy
        let bpb = BiosParameterBlock::read_from_prefix(&buffer)
            .map_err(|_| FatError::InvalidBpb)?
            .0;

        // With zerocopy's Unaligned derive, we can safely access packed fields
        let bpb_bytes_per_sector = bpb.bytes_per_sector;
        let bpb_sectors_per_cluster = bpb.sectors_per_cluster;
        let bpb_num_fats = bpb.num_fats;
        let bpb_reserved_sectors = bpb.reserved_sectors;

        // Validate BPB with strict checks
        // bytes_per_sector must be 512, 1024, 2048, or 4096
        let valid_sector_sizes = [512u16, 1024, 2048, 4096];
        if !valid_sector_sizes.contains(&bpb_bytes_per_sector) {
            log::debug!(
                "Invalid bytes_per_sector: {} (expected 512/1024/2048/4096)",
                bpb_bytes_per_sector
            );
            return Err(FatError::InvalidBpb);
        }

        // sectors_per_cluster must be a power of 2 between 1 and 128
        if bpb_sectors_per_cluster == 0
            || bpb_sectors_per_cluster > 128
            || !bpb_sectors_per_cluster.is_power_of_two()
        {
            log::debug!(
                "Invalid sectors_per_cluster: {} (expected power of 2, 1-128)",
                bpb_sectors_per_cluster
            );
            return Err(FatError::InvalidBpb);
        }

        // num_fats must be 1 or 2
        if bpb_num_fats == 0 || bpb_num_fats > 2 {
            log::debug!("Invalid num_fats: {} (expected 1 or 2)", bpb_num_fats);
            return Err(FatError::InvalidBpb);
        }

        // reserved_sectors must be at least 1 (boot sector)
        if bpb_reserved_sectors == 0 {
            log::debug!("Invalid reserved_sectors: 0 (expected >= 1)");
            return Err(FatError::InvalidBpb);
        }

        // Calculate key values
        let bytes_per_sector = bpb.bytes_per_sector;
        let sectors_per_cluster = bpb.sectors_per_cluster;
        let reserved_sectors = bpb.reserved_sectors as u32;
        let num_fats = bpb.num_fats as u32;
        let root_entry_count = bpb.root_entry_count as u32;

        // Root directory sectors (FAT12/16)
        let root_dir_sectors = (root_entry_count * 32).div_ceil(bytes_per_sector as u32);

        // Sectors per FAT
        let sectors_per_fat = if bpb.sectors_per_fat_16 != 0 {
            bpb.sectors_per_fat_16 as u32
        } else {
            // FAT32: read extended BPB using zerocopy
            let ebr = Fat32Ebr::read_from_prefix(&buffer[36..])
                .map_err(|_| FatError::InvalidBpb)?
                .0;
            ebr.sectors_per_fat_32
        };

        // Total sectors
        let total_sectors = if bpb.total_sectors_16 != 0 {
            bpb.total_sectors_16 as u32
        } else {
            bpb.total_sectors_32
        };

        // Calculate first data sector
        let fat_start = reserved_sectors;
        let root_dir_start = num_fats
            .checked_mul(sectors_per_fat)
            .and_then(|sectors| fat_start.checked_add(sectors))
            .ok_or(FatError::InvalidBpb)?;
        let data_start = root_dir_start
            .checked_add(root_dir_sectors)
            .ok_or(FatError::InvalidBpb)?;
        if sectors_per_fat == 0
            || total_sectors as u64 * bytes_per_sector as u64
                > range.byte_len(device).map_err(|_| FatError::InvalidBpb)?
            || bytes_per_sector as usize * sectors_per_cluster as usize > 65536
        {
            return Err(FatError::InvalidBpb);
        }

        // Calculate total data clusters (with underflow protection for malformed BPBs)
        let data_sectors = total_sectors
            .checked_sub(data_start)
            .ok_or(FatError::InvalidBpb)?;
        let data_clusters = data_sectors / sectors_per_cluster as u32;

        // Determine FAT type
        let fat_type = if data_clusters < 4085 {
            FatType::Fat12
        } else if data_clusters < 65525 {
            FatType::Fat16
        } else {
            FatType::Fat32
        };

        // Root cluster (FAT32 only)
        let root_cluster = if fat_type == FatType::Fat32 {
            // Already parsed ebr above, but re-read for clarity
            let ebr = Fat32Ebr::read_from_prefix(&buffer[36..])
                .map_err(|_| FatError::InvalidBpb)?
                .0;
            ebr.root_cluster
        } else {
            0
        };

        let entries = data_clusters as u64 + 2;
        let needed = match fat_type {
            FatType::Fat12 => (entries * 3).div_ceil(2),
            FatType::Fat16 => entries * 2,
            FatType::Fat32 => entries * 4,
        };
        if needed > sectors_per_fat as u64 * bytes_per_sector as u64 {
            return Err(FatError::InvalidBpb);
        }
        let (active_fat, mirrored, fs_info_sector, volume_serial, volume_label) =
            if fat_type == FatType::Fat32 {
                let ebr = Fat32Ebr::read_from_prefix(&buffer[36..])
                    .map_err(|_| FatError::InvalidBpb)?
                    .0;
                let mirrored = ebr.ext_flags & 0x80 == 0;
                let active = if mirrored {
                    0
                } else {
                    (ebr.ext_flags & 0xf) as u8
                };
                if active >= bpb_num_fats
                    || ebr.fs_version != 0
                    || root_dir_sectors != 0
                    || root_cluster < 2
                    || root_cluster - 2 >= data_clusters
                    || data_clusters + 1 >= 0x0fff_fff0
                {
                    return Err(FatError::InvalidBpb);
                }
                let fs_info = (ebr.fs_info > 0 && (ebr.fs_info as u32) < reserved_sectors)
                    .then_some(ebr.fs_info as u32);
                let (serial, label) = ebr.volume.serial_and_label();
                (active, mirrored, fs_info, serial, label)
            } else {
                let (serial, label) = VolumeRecord::read_from_prefix(&buffer[36..])
                    .map_err(|_| FatError::InvalidBpb)?
                    .0
                    .serial_and_label();
                (0, true, None, serial, label)
            };

        log::info!(
            "FAT filesystem: {:?}, {} clusters, {} bytes/cluster",
            fat_type,
            data_clusters,
            sectors_per_cluster as u32 * bytes_per_sector as u32
        );
        log::debug!(
            "FAT layout: bytes_per_sector={}, sectors_per_cluster={}, device_block_size={}",
            bytes_per_sector,
            sectors_per_cluster,
            block_size
        );
        log::debug!(
            "FAT layout: fat_start={}, root_dir_start={}, root_dir_sectors={}, data_start={}",
            fat_start,
            root_dir_start,
            root_dir_sectors,
            data_start
        );

        let mut filesystem = Self {
            device,
            partition_start,
            fat_type,
            bytes_per_sector,
            device_block_size: info.block_size,
            sectors_per_cluster,
            fat_start,
            num_fats: bpb_num_fats,
            sectors_per_fat,
            data_start,
            root_cluster,
            root_dir_start,
            root_dir_sectors,
            data_clusters,
            fat_block_cache: [0u8; MAX_BLOCK_SIZE],
            fat_block_cached: u64::MAX, // Invalid, forces first read
            range,
            total_sectors,
            active_fat,
            mirrored,
            fs_info_sector,
            volume_serial,
            volume_label,
            state: FatVolumeState::new(),
        };
        filesystem.check_mount_status()?;
        Ok(filesystem)
    }

    /// Reopen a previously validated filesystem without rereading its BPB.
    ///
    /// The host block size is always taken from the live device, never from
    /// the cache, so a controller quirk cannot silently change the access path.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::UnsupportedBlockSize`] when the live device reports
    /// a block size the internal read buffer cannot hold. [`Self::new`]
    /// enforces the same bound, so this only fails if the device changed
    /// between mounting and this call.
    pub fn from_geometry(
        device: &'a mut dyn BlockDevice,
        partition_start: u64,
        geometry: FatGeometry,
    ) -> Result<Self, FatError> {
        let blocks = device
            .info()
            .num_blocks
            .checked_sub(partition_start)
            .ok_or(FatError::InvalidBpb)?;
        let mut filesystem = Self::from_geometry_in_partition(
            device,
            partition_start,
            blocks,
            geometry,
            FatVolumeState::new(),
        )?;
        filesystem.check_mount_status()?;
        Ok(filesystem)
    }

    /// Reborrow a mounted volume while preserving allocator and mutation state.
    ///
    /// Pass the state returned by [`Self::volume_state`] from the same mount,
    /// and retain its updated value after every operation, including failures.
    /// This is not a fresh mount; it deliberately preserves live dirty status.
    pub fn from_geometry_in_partition(
        device: &'a mut dyn BlockDevice,
        partition_start: u64,
        blocks: u64,
        geometry: FatGeometry,
        state: FatVolumeState,
    ) -> Result<Self, FatError> {
        let range =
            BlockRange::new(device, partition_start, blocks).map_err(|_| FatError::InvalidBpb)?;
        if geometry.total_sectors as u64 * geometry.bytes_per_sector as u64
            > range.byte_len(device).map_err(|_| FatError::InvalidBpb)?
        {
            return Err(FatError::InvalidBpb);
        }
        let device_block_size = device.info().block_size;
        if !(512..=u32::from(MAX_BLOCK_BYTES)).contains(&device_block_size) {
            log::debug!("Unsupported device block size: {device_block_size}");
            return Err(FatError::UnsupportedBlockSize);
        }
        Ok(Self {
            device,
            partition_start,
            fat_type: geometry.fat_type,
            bytes_per_sector: geometry.bytes_per_sector,
            device_block_size,
            sectors_per_cluster: geometry.sectors_per_cluster,
            fat_start: geometry.fat_start,
            num_fats: geometry.num_fats,
            sectors_per_fat: geometry.sectors_per_fat,
            data_start: geometry.data_start,
            root_cluster: geometry.root_cluster,
            root_dir_start: geometry.root_dir_start,
            root_dir_sectors: geometry.root_dir_sectors,
            data_clusters: geometry.data_clusters,
            fat_block_cache: [0u8; MAX_BLOCK_SIZE],
            fat_block_cached: u64::MAX,
            range,
            total_sectors: geometry.total_sectors,
            active_fat: geometry.active_fat,
            mirrored: geometry.mirrored,
            fs_info_sector: geometry.fs_info_sector,
            volume_serial: geometry.volume_serial,
            volume_label: geometry.volume_label,
            state,
        })
    }

    pub const fn volume_state(&self) -> FatVolumeState {
        self.state
    }

    /// Unclean/error-marked volumes must be repaired externally before writing.
    pub fn is_read_only(&self) -> bool {
        self.device.info().read_only
            || self.fat_type != FatType::Fat32
            || self.state.needs_repair
            || self.state.failed
    }

    pub fn volume_size(&self) -> u64 {
        self.total_sectors as u64 * self.bytes_per_sector as u64
    }

    /// Count free clusters from the authoritative FAT, never from FSInfo hints.
    pub fn free_space(&mut self) -> Result<u64, FatError> {
        if self.state.failed {
            return Err(FatError::InvalidCluster);
        }
        if let Some(count) = self.state.free_clusters {
            return Ok(count as u64 * self.cluster_size() as u64);
        }
        let mut free = 0;
        let base = (self.fat_start as u64 + self.active_fat as u64 * self.sectors_per_fat as u64)
            * self.bytes_per_sector as u64;
        if self.fat_type == FatType::Fat32 {
            let mut chunk = [0u8; MAX_BLOCK_SIZE];
            for first in (2..self.data_clusters + 2).step_by(FAT32_ENTRIES_PER_CHUNK as usize) {
                let entries = (self.data_clusters + 2 - first).min(FAT32_ENTRIES_PER_CHUNK);
                let bytes = &mut chunk[..entries as usize * 4];
                self.partition_read(base + u64::from(first) * 4, bytes)?;
                let table = <[U32]>::ref_from_bytes(bytes).map_err(|_| FatError::ReadError)?;
                free += u32::try_from(
                    table
                        .iter()
                        .filter(|value| value.get() & 0x0fff_ffff == 0)
                        .count(),
                )
                .map_err(|_| FatError::ReadError)?;
            }
        } else {
            let entries = self.data_clusters as u64 + 2;
            let fat_bytes = if self.fat_type == FatType::Fat12 {
                (entries * 3).div_ceil(2)
            } else {
                entries * 2
            };
            // Include one lookahead byte for packed FAT12 entries that cross
            // the chunk boundary. Read only the capacity validated at mount.
            let mut table = [0u8; MAX_BLOCK_SIZE + 1];
            let mut loaded_start = 0;
            let mut loaded_len = 0;
            for cluster in 2..self.data_clusters + 2 {
                let offset = if self.fat_type == FatType::Fat12 {
                    cluster as u64 * 3 / 2
                } else {
                    cluster as u64 * 2
                };
                if offset + 2 > loaded_start + loaded_len as u64 {
                    loaded_start = offset / MAX_BLOCK_SIZE as u64 * MAX_BLOCK_SIZE as u64;
                    loaded_len = usize::try_from(fat_bytes - loaded_start)
                        .unwrap_or(usize::MAX)
                        .min(table.len());
                    self.partition_read(base + loaded_start, &mut table[..loaded_len])?;
                }
                let within =
                    usize::try_from(offset - loaded_start).map_err(|_| FatError::ReadError)?;
                let entry = u16::from_le_bytes([table[within], table[within + 1]]);
                let entry = if self.fat_type == FatType::Fat12 {
                    if cluster & 1 == 0 {
                        entry & 0xfff
                    } else {
                        entry >> 4
                    }
                } else {
                    entry
                };
                free += u32::from(entry == 0);
            }
        }
        self.state.free_clusters = Some(free);
        Ok(free as u64 * self.cluster_size() as u64)
    }

    /// Return the validated geometry needed to reopen this filesystem.
    pub const fn geometry(&self) -> FatGeometry {
        FatGeometry {
            fat_type: self.fat_type,
            bytes_per_sector: self.bytes_per_sector,
            sectors_per_cluster: self.sectors_per_cluster,
            fat_start: self.fat_start,
            num_fats: self.num_fats,
            sectors_per_fat: self.sectors_per_fat,
            data_start: self.data_start,
            root_cluster: self.root_cluster,
            root_dir_start: self.root_dir_start,
            root_dir_sectors: self.root_dir_sectors,
            data_clusters: self.data_clusters,
            total_sectors: self.total_sectors,
            active_fat: self.active_fat,
            mirrored: self.mirrored,
            fs_info_sector: self.fs_info_sector,
            volume_serial: self.volume_serial,
            volume_label: self.volume_label,
        }
    }

    /// Return the FAT volume serial number if present in the EBR.
    pub const fn volume_serial(&self) -> Option<u32> {
        self.volume_serial
    }

    /// Return the trimmed ASCII volume label if non-empty and not `"NO NAME"`.
    pub fn volume_label(&self) -> Option<&str> {
        let s = core::str::from_utf8(&self.volume_label).ok()?.trim_end();
        if s.is_empty() || s.eq_ignore_ascii_case("NO NAME") {
            None
        } else {
            Some(s)
        }
    }

    /// Get the device block and byte offset for a cluster
    ///
    /// # Returns
    /// Returns `None` if the cluster number is invalid (< 2 or beyond data region)
    /// Otherwise returns `Some((device_block, offset_in_block))`
    fn cluster_to_device_block(&self, cluster: u32) -> Option<(u64, usize)> {
        // Clusters 0 and 1 are reserved in FAT
        if cluster < 2 {
            return None;
        }
        // Check cluster is within valid range
        if cluster - 2 >= self.data_clusters {
            return None;
        }
        // Calculate FAT sector with overflow check
        let cluster_offset = (cluster - 2).checked_mul(self.sectors_per_cluster as u32)?;
        let fat_sector = self.data_start.checked_add(cluster_offset)?;
        // Translate to device block and offset
        let (device_block, offset) = self.fat_sector_to_device_block(u64::from(fat_sector))?;
        Some((self.partition_start.checked_add(device_block)?, offset))
    }

    /// Read the next cluster from the FAT (with single-block caching)
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, FatError> {
        // Validate cluster number is in valid range (clusters 0 and 1 are reserved)
        if self.state.failed || cluster < 2 || cluster - 2 >= self.data_clusters {
            return Err(FatError::InvalidCluster);
        }

        // Use device block size for buffer to avoid overflow
        let device_block_size = self.device_block_size as usize;
        let bytes_per_sector = self.bytes_per_sector as u64;

        // Calculate byte offset of FAT entry from partition start
        let entry_byte_offset = match self.fat_type {
            FatType::Fat12 => {
                // offset = cluster * 1.5
                let fat_byte_offset = (cluster as u64 * 3) / 2;
                (self.fat_start as u64 * bytes_per_sector) + fat_byte_offset
            }
            FatType::Fat16 => {
                let fat_byte_offset = cluster as u64 * 2;
                (self.fat_start as u64 * bytes_per_sector) + fat_byte_offset
            }
            FatType::Fat32 => {
                let fat_byte_offset = cluster as u64 * 4;
                ((self.fat_start as u64 + self.active_fat as u64 * self.sectors_per_fat as u64)
                    * bytes_per_sector)
                    + fat_byte_offset
            }
        };

        // Translate byte offset to device block
        let device_block = entry_byte_offset / device_block_size as u64;
        let offset_in_block = usize::try_from(entry_byte_offset % device_block_size as u64)
            .map_err(|_| FatError::ReadError)?;

        // Check if we need to read this block (cache miss)
        let abs_block = self.partition_start + device_block;
        if self.fat_block_cached != abs_block {
            self.device
                .read_block(abs_block, &mut self.fat_block_cache[..device_block_size])
                .map_err(|_| FatError::ReadError)?;
            self.fat_block_cached = abs_block;
        }

        let next = match self.fat_type {
            FatType::Fat12 => {
                let entry = if offset_in_block + 1 < device_block_size {
                    self.fat_block_cache[offset_in_block] as u16
                        | ((self.fat_block_cache[offset_in_block + 1] as u16) << 8)
                } else {
                    // Entry spans device blocks - need to read next block
                    let low = self.fat_block_cache[offset_in_block] as u16;
                    // Read next block (invalidates cache for current block)
                    self.device
                        .read_block(
                            self.partition_start + device_block + 1,
                            &mut self.fat_block_cache[..device_block_size],
                        )
                        .map_err(|_| FatError::ReadError)?;
                    self.fat_block_cached = self.partition_start + device_block + 1;
                    low | ((self.fat_block_cache[0] as u16) << 8)
                };

                let val = if cluster & 1 != 0 {
                    entry >> 4
                } else {
                    entry & 0x0FFF
                };

                if val >= 0x0FF8 {
                    None
                } else if val >= 0x0FF0 {
                    return Err(FatError::InvalidCluster);
                } else {
                    Some(val as u32)
                }
            }
            FatType::Fat16 => {
                let entry = if offset_in_block + 1 < device_block_size {
                    u16::from_le_bytes([
                        self.fat_block_cache[offset_in_block],
                        self.fat_block_cache[offset_in_block + 1],
                    ])
                } else {
                    // Entry spans device blocks - need to read next block
                    let low = self.fat_block_cache[offset_in_block];
                    self.device
                        .read_block(
                            self.partition_start + device_block + 1,
                            &mut self.fat_block_cache[..device_block_size],
                        )
                        .map_err(|_| FatError::ReadError)?;
                    self.fat_block_cached = self.partition_start + device_block + 1;
                    u16::from_le_bytes([low, self.fat_block_cache[0]])
                };

                if entry >= 0xFFF8 {
                    None
                } else if entry >= 0xFFF0 {
                    return Err(FatError::InvalidCluster);
                } else {
                    Some(entry as u32)
                }
            }
            FatType::Fat32 => {
                let entry = if offset_in_block + 3 < device_block_size {
                    u32::from_le_bytes([
                        self.fat_block_cache[offset_in_block],
                        self.fat_block_cache[offset_in_block + 1],
                        self.fat_block_cache[offset_in_block + 2],
                        self.fat_block_cache[offset_in_block + 3],
                    ])
                } else {
                    // Entry spans device blocks - read bytes from current and next block
                    let bytes_in_current = device_block_size - offset_in_block;
                    let mut entry_bytes = [0u8; 4];
                    entry_bytes[..bytes_in_current].copy_from_slice(
                        &self.fat_block_cache[offset_in_block..offset_in_block + bytes_in_current],
                    );
                    self.device
                        .read_block(
                            self.partition_start + device_block + 1,
                            &mut self.fat_block_cache[..device_block_size],
                        )
                        .map_err(|_| FatError::ReadError)?;
                    self.fat_block_cached = self.partition_start + device_block + 1;
                    entry_bytes[bytes_in_current..4]
                        .copy_from_slice(&self.fat_block_cache[..4 - bytes_in_current]);
                    u32::from_le_bytes(entry_bytes)
                } & 0x0FFFFFFF;

                if entry >= 0x0FFFFFF8 {
                    None
                } else if entry >= 0x0FFFFFF0 {
                    return Err(FatError::InvalidCluster);
                } else {
                    Some(entry)
                }
            }
        };

        if next.is_some_and(|cluster| cluster < 2 || cluster - 2 >= self.data_clusters) {
            return Err(FatError::InvalidCluster);
        }
        Ok(next)
    }

    /// Read a cluster into a buffer
    fn read_cluster(&mut self, cluster: u32, buffer: &mut [u8]) -> Result<(), FatError> {
        let cluster_size = self.sectors_per_cluster as usize * self.bytes_per_sector as usize;
        if buffer.len() < cluster_size {
            return Err(FatError::BufferTooSmall);
        }

        let (start_device_block, start_offset) = self
            .cluster_to_device_block(cluster)
            .ok_or(FatError::InvalidCluster)?;

        let device_block_size = self.device_block_size as usize;

        // Clusters smaller than a device block, or not block-aligned, are copied
        // block by block so the bytes preceding the cluster are skipped.
        if cluster_size <= device_block_size || start_offset != 0 {
            // Cluster fits within one or more device blocks
            let mut temp_buffer = [0u8; MAX_BLOCK_SIZE];
            let mut bytes_copied = 0usize;
            let mut current_block = start_device_block;
            let mut current_offset = start_offset;

            while bytes_copied < cluster_size {
                self.device
                    .read_block(current_block, &mut temp_buffer[..device_block_size])
                    .map_err(|_| FatError::ReadError)?;

                let bytes_available = device_block_size - current_offset;
                let bytes_to_copy = bytes_available.min(cluster_size - bytes_copied);
                buffer[bytes_copied..bytes_copied + bytes_to_copy]
                    .copy_from_slice(&temp_buffer[current_offset..current_offset + bytes_to_copy]);

                bytes_copied += bytes_to_copy;
                current_block += 1;
                current_offset = 0; // Subsequent blocks start at offset 0
            }
        } else {
            // Cluster spans multiple device blocks (cluster_size > device_block_size)
            // Read all blocks in a single call for performance — avoids per-block
            // USB BOT overhead (CBW + data + CSW per 512-byte sector).
            let device_blocks_per_cluster = u32::try_from(cluster_size.div_ceil(device_block_size))
                .map_err(|_| FatError::ReadError)?;

            self.device
                .read_blocks(
                    start_device_block,
                    device_blocks_per_cluster,
                    &mut buffer[..cluster_size],
                )
                .map_err(|_| FatError::ReadError)?;
        }
        Ok(())
    }

    /// Read a contiguous run of clusters directly into a buffer
    ///
    /// Given a starting cluster and a count of physically-contiguous clusters,
    /// issues a single multi-block read to the device. This amortizes USB BOT
    /// overhead (CBW + CSW) across many clusters instead of paying it per-cluster.
    fn read_contiguous_clusters(
        &mut self,
        start_cluster: u32,
        count: u32,
        buffer: &mut [u8],
    ) -> Result<(), FatError> {
        let sectors_per_cluster = self.sectors_per_cluster as u32;
        let device_block_size = self.device_block_size as usize;
        let cluster_size = sectors_per_cluster as usize * self.bytes_per_sector as usize;
        let total_bytes = count as usize * cluster_size;

        if buffer.len() < total_bytes {
            return Err(FatError::BufferTooSmall);
        }

        let (start_device_block, start_offset) = self
            .cluster_to_device_block(start_cluster)
            .ok_or(FatError::InvalidCluster)?;

        if start_offset != 0 {
            // Cluster not aligned to device block — fall back to per-cluster reads
            for i in 0..count {
                let offset = i as usize * cluster_size;
                self.read_cluster(
                    start_cluster + i,
                    &mut buffer[offset..offset + cluster_size],
                )?;
            }
            return Ok(());
        }

        // Read the device-block-aligned portion in a single multi-block read.
        // When cluster_size < device_block_size, the total bytes may not fill
        // a whole number of device blocks. We can only pass a buffer that is
        // at least `device_blocks * device_block_size` bytes to read_blocks,
        // so read the aligned prefix in bulk and the trailing clusters one by
        // one (read_cluster handles sub-block reads via a temp buffer).
        let aligned_bytes = (total_bytes / device_block_size) * device_block_size;
        let aligned_device_blocks =
            u32::try_from(aligned_bytes / device_block_size).map_err(|_| FatError::ReadError)?;

        if aligned_device_blocks > 0 {
            self.device
                .read_blocks(
                    start_device_block,
                    aligned_device_blocks,
                    &mut buffer[..aligned_bytes],
                )
                .map_err(|_| FatError::ReadError)?;
        }

        // Read remaining clusters that don't fill a complete device block
        if aligned_bytes < total_bytes {
            let first_tail_cluster = u32::try_from(aligned_bytes / cluster_size)
                .map_err(|_| FatError::InvalidCluster)?;
            for i in first_tail_cluster..count {
                let offset = i as usize * cluster_size;
                self.read_cluster(
                    start_cluster + i,
                    &mut buffer[offset..offset + cluster_size],
                )?;
            }
        }

        Ok(())
    }

    /// Find a file by path
    pub fn find_file(&mut self, path: &str) -> Result<DirectoryEntry, FatError> {
        let path = path.trim_start_matches('/').trim_start_matches('\\');
        log::debug!("FAT: looking for path '{}'", path);

        let mut current_dir_cluster = if self.fat_type == FatType::Fat32 {
            self.root_cluster
        } else {
            0 // Special case for FAT12/16 root directory
        };

        let mut parts = path.split(['/', '\\']).filter(|s| !s.is_empty()).peekable();
        while let Some(part) = parts.next() {
            let entry = self.find_in_directory(current_dir_cluster, part)?;
            if parts.peek().is_none() {
                return Ok(entry);
            }

            if !entry.is_directory() {
                return Err(FatError::NotADirectory);
            }

            current_dir_cluster = entry.first_cluster();
        }

        Err(FatError::NotFound)
    }

    /// Translate a FAT sector offset to a device block and byte offset within that block
    ///
    /// When the device block size differs from FAT's bytes_per_sector,
    /// we need to translate FAT sector numbers to device block numbers and
    /// calculate the byte offset within the device block.
    ///
    /// # Returns
    /// (device_block, offset_in_block) tuple
    fn fat_sector_to_device_block(&self, fat_sector: u64) -> Option<(u64, usize)> {
        let bytes_per_sector = self.bytes_per_sector as u64;
        let device_block_size = self.device_block_size as u64;

        if bytes_per_sector == device_block_size {
            Some((fat_sector, 0))
        } else {
            // Convert FAT sector to byte offset, then to device block and offset
            let byte_offset = fat_sector * bytes_per_sector;
            let device_block = byte_offset / device_block_size;
            let offset_in_block = usize::try_from(byte_offset % device_block_size).ok()?;
            Some((device_block, offset_in_block))
        }
    }

    /// Visit directory records in logical order, including fragmented chains.
    /// Reads and mutations share this traversal and its partition-relative offsets.
    /// `Continue` carries the directory's last cluster.
    fn for_each_slot<T>(
        &mut self,
        directory: u32,
        mut visit: impl FnMut(u64, &DirectoryEntry) -> core::ops::ControlFlow<T>,
    ) -> Result<core::ops::ControlFlow<T, u32>, FatError> {
        use core::ops::ControlFlow;

        let cluster_size = self.cluster_size();
        let chunk_size = MAX_BLOCK_SIZE.min(cluster_size);
        let mut data = [0u8; MAX_BLOCK_SIZE];
        let mut cluster = directory;
        for _ in 0..MAX_DIRECTORY_SIZE.div_ceil(cluster_size) {
            let base = self.cluster_byte_offset(cluster)?;
            for chunk_start in (0..cluster_size).step_by(chunk_size) {
                self.partition_read(base + chunk_start as u64, &mut data[..chunk_size])?;
                let records = <[DirectoryEntry]>::ref_from_bytes(&data[..chunk_size])
                    .map_err(|_| FatError::ReadError)?;
                for (index, record) in records.iter().enumerate() {
                    let position = base
                        + (chunk_start + index * core::mem::size_of::<DirectoryEntry>()) as u64;
                    if let ControlFlow::Break(value) = visit(position, record) {
                        return Ok(ControlFlow::Break(value));
                    }
                }
            }
            match self.next_cluster(cluster)? {
                Some(next) => cluster = next,
                None => return Ok(ControlFlow::Continue(cluster)),
            }
        }
        Err(FatError::InvalidCluster)
    }

    /// Iterate over all directory entries in a directory, calling `visitor` for each
    /// non-free, non-LFN, non-volume-label entry.
    ///
    /// The visitor receives `(&DirectoryRecord, &LfnBuffer)` and returns
    /// `ControlFlow::Continue(())` to keep iterating or `ControlFlow::Break(value)`
    /// to stop early with a result.
    ///
    /// Handles both FAT12/16 fixed root directories and cluster-chain directories.
    fn for_each_dir_record<T>(
        &mut self,
        cluster: u32,
        mut visitor: impl FnMut(&DirectoryRecord, &LfnBuffer) -> core::ops::ControlFlow<T>,
    ) -> Result<core::ops::ControlFlow<T>, FatError> {
        if self.state.failed {
            return Err(FatError::InvalidCluster);
        }
        let mut buffer = [0u8; MAX_BLOCK_SIZE];
        let mut lfn_buffer = LfnBuffer::new();
        let mut lfn_start = 0;

        if cluster == 0 && self.fat_type != FatType::Fat32 {
            // FAT12/16 root directory (fixed location)
            let root_dir_bytes = self.root_dir_sectors as usize * self.bytes_per_sector as usize;
            let device_block_size = self.device_block_size as usize;
            let root_dir_byte_start = self.root_dir_start as usize * self.bytes_per_sector as usize;
            let mut bytes_processed = 0usize;

            while bytes_processed < root_dir_bytes {
                let current_byte_pos = root_dir_byte_start + bytes_processed;
                let device_block = current_byte_pos / device_block_size;
                let offset_in_block = current_byte_pos % device_block_size;

                self.device
                    .read_block(
                        self.partition_start + device_block as u64,
                        &mut buffer[..device_block_size],
                    )
                    .map_err(|_| FatError::ReadError)?;

                let mut pos = offset_in_block;
                while pos + 32 <= device_block_size && bytes_processed < root_dir_bytes {
                    let entry = match DirectoryEntry::read_from_prefix(&buffer[pos..]) {
                        Ok((e, _)) => e,
                        Err(_) => break,
                    };

                    if entry.is_end() {
                        return Ok(core::ops::ControlFlow::Continue(()));
                    }
                    if entry.is_free() {
                        lfn_buffer.reset();
                        pos += 32;
                        bytes_processed += 32;
                        continue;
                    }
                    if entry.is_lfn() {
                        if let Ok((lfn_entry, _)) = LfnEntry::read_from_prefix(&buffer[pos..]) {
                            if lfn_entry.is_last() {
                                lfn_start = (device_block * device_block_size + pos) as u64;
                            }
                            lfn_buffer.process_lfn(&lfn_entry);
                        }
                        pos += 32;
                        bytes_processed += 32;
                        continue;
                    }
                    if entry.is_volume_id() {
                        lfn_buffer.reset();
                        pos += 32;
                        bytes_processed += 32;
                        continue;
                    }

                    let record = DirectoryRecord::new(
                        entry,
                        &lfn_buffer,
                        (device_block * device_block_size + pos) as u64,
                        lfn_start,
                    );
                    if let core::ops::ControlFlow::Break(val) = visitor(&record, &lfn_buffer) {
                        return Ok(core::ops::ControlFlow::Break(val));
                    }

                    lfn_buffer.reset();
                    pos += 32;
                    bytes_processed += 32;
                }

                if pos == offset_in_block {
                    bytes_processed = (device_block + 1) * device_block_size - root_dir_byte_start;
                }
            }
        } else {
            // Reads and mutations use the same logical record iterator. It
            // bounds chain traversal and needs only one small scratch chunk.
            use core::ops::ControlFlow;
            let result = self.for_each_slot(cluster, |position, entry| {
                if entry.is_end() {
                    return ControlFlow::Break(None);
                }
                if entry.is_free() || entry.is_volume_id() && !entry.is_lfn() {
                    lfn_buffer.reset();
                    return ControlFlow::Continue(());
                }
                if entry.is_lfn() {
                    if let Ok(lfn) = LfnEntry::read_from_bytes(entry.as_bytes()) {
                        if lfn.is_last() {
                            lfn_start = position;
                        }
                        lfn_buffer.process_lfn(&lfn);
                    }
                    return ControlFlow::Continue(());
                }
                let record = DirectoryRecord::new(*entry, &lfn_buffer, position, lfn_start);
                let result = visitor(&record, &lfn_buffer);
                lfn_buffer.reset();
                match result {
                    ControlFlow::Break(value) => ControlFlow::Break(Some(value)),
                    ControlFlow::Continue(()) => ControlFlow::Continue(()),
                }
            })?;
            return Ok(match result {
                ControlFlow::Break(Some(value)) => ControlFlow::Break(value),
                _ => ControlFlow::Continue(()),
            });
        }

        Ok(core::ops::ControlFlow::Continue(()))
    }

    /// Resolve a directory path to its starting cluster number.
    ///
    /// Returns 0 for FAT12/16 root directories, `root_cluster` for FAT32 root,
    /// or the first cluster of the named directory.
    fn resolve_dir_cluster(&mut self, dir_path: &str) -> Result<u32, FatError> {
        if dir_path.is_empty() || dir_path == "\\" || dir_path == "/" {
            if self.fat_type == FatType::Fat32 {
                Ok(self.root_cluster)
            } else {
                Ok(0)
            }
        } else {
            let dir_entry = self.find_file(dir_path)?;
            if !dir_entry.is_directory() {
                return Err(FatError::NotADirectory);
            }
            Ok(dir_entry.first_cluster())
        }
    }

    /// Find an entry in a directory
    fn find_in_directory(&mut self, cluster: u32, name: &str) -> Result<DirectoryEntry, FatError> {
        self.find_record_in_directory(cluster, name)
            .map(|record| record.entry)
    }

    fn find_record_in_directory(
        &mut self,
        cluster: u32,
        name: &str,
    ) -> Result<DirectoryRecord, FatError> {
        use core::ops::ControlFlow;

        match self.for_each_dir_record(cluster, |record, lfn_buf| {
            let entry = &record.entry;
            if (lfn_buf.belongs_to(entry) && lfn_buf.matches(name)) || entry.matches_name(name) {
                ControlFlow::Break(*record)
            } else {
                ControlFlow::Continue(())
            }
        })? {
            ControlFlow::Break(record) => Ok(record),
            ControlFlow::Continue(()) => Err(FatError::NotFound),
        }
    }

    /// Read a file into a buffer
    pub fn read_file(
        &mut self,
        entry: &DirectoryEntry,
        offset: u32,
        buffer: &mut [u8],
    ) -> Result<usize, FatError> {
        let mut hint = FileClusterHint::new(entry.first_cluster());
        self.read_file_with_hint(entry, offset, buffer, &mut hint)
    }

    /// Read a file while reusing a previously resolved cluster-chain location.
    pub fn read_file_with_hint(
        &mut self,
        entry: &DirectoryEntry,
        offset: u32,
        buffer: &mut [u8],
        hint: &mut FileClusterHint,
    ) -> Result<usize, FatError> {
        if self.state.failed {
            return Err(FatError::InvalidCluster);
        }
        if entry.is_directory() {
            return Err(FatError::NotAFile);
        }

        let file_size = entry.file_size;
        if offset >= file_size {
            return Ok(0);
        }

        let bytes_to_read = buffer.len().min((file_size - offset) as usize);
        let cluster_size = self.cluster_size_bytes();

        let skip_clusters = offset / cluster_size;
        let cluster_offset = (offset % cluster_size) as usize;
        let (mut cluster_index, mut cluster) = if hint.generation == self.state.generation
            && hint.disk_cluster >= 2
            && hint.file_cluster <= skip_clusters
        {
            (hint.file_cluster, hint.disk_cluster)
        } else {
            (0, entry.first_cluster())
        };

        // Skip to starting cluster
        while cluster_index < skip_clusters {
            match self.next_cluster(cluster)? {
                Some(next) => {
                    cluster = next;
                    cluster_index += 1;
                }
                None => return Ok(0),
            }
        }

        hint.file_cluster = cluster_index;
        hint.disk_cluster = cluster;
        hint.generation = self.state.generation;

        let mut cluster_buffer = [0u8; 65536]; // Max cluster size (128 sectors * 512 bytes)
        let mut bytes_read = 0;

        // Read first (potentially partial) cluster
        if cluster_offset > 0 || bytes_to_read < cluster_size as usize {
            self.read_cluster(cluster, &mut cluster_buffer[..cluster_size as usize])?;

            let copy_len = core::cmp::min(bytes_to_read, cluster_size as usize - cluster_offset);
            buffer[..copy_len]
                .copy_from_slice(&cluster_buffer[cluster_offset..cluster_offset + copy_len]);
            bytes_read += copy_len;

            if cluster_offset + copy_len < cluster_size as usize {
                return Ok(bytes_read);
            }

            match self.next_cluster(cluster)? {
                Some(next) => {
                    cluster = next;
                    cluster_index += 1;
                    hint.file_cluster = cluster_index;
                    hint.disk_cluster = cluster;
                }
                None => return Ok(bytes_read),
            }
        }

        // Read full clusters — coalesce contiguous runs for performance.
        // Instead of reading one cluster at a time (each requiring a separate USB
        // BOT transaction), detect runs of physically-contiguous clusters and read
        // them in a single multi-block device call.
        while bytes_read + cluster_size as usize <= bytes_to_read {
            let run_start = cluster;
            let mut run_len: u32 = 1;

            // Follow cluster chain, counting contiguous clusters
            let mut current = cluster;
            loop {
                // Check if we have enough remaining data for another cluster in this run
                if bytes_read + (run_len as usize + 1) * cluster_size as usize > bytes_to_read {
                    break;
                }
                match self.next_cluster(current)? {
                    Some(next) if next == current + 1 => {
                        run_len += 1;
                        current = next;
                    }
                    _ => break,
                }
            }

            // Read entire contiguous run in one call
            let run_bytes = run_len as usize * cluster_size as usize;
            self.read_contiguous_clusters(
                run_start,
                run_len,
                &mut buffer[bytes_read..bytes_read + run_bytes],
            )?;
            bytes_read += run_bytes;

            // Advance to the next cluster after the run
            match self.next_cluster(current)? {
                Some(next) => {
                    cluster = next;
                    cluster_index += run_len;
                    hint.file_cluster = cluster_index;
                    hint.disk_cluster = cluster;
                }
                None => return Ok(bytes_read),
            }
        }

        // Read last partial cluster
        if bytes_read < bytes_to_read {
            self.read_cluster(cluster, &mut cluster_buffer[..cluster_size as usize])?;
            let remaining = bytes_to_read - bytes_read;
            buffer[bytes_read..bytes_read + remaining]
                .copy_from_slice(&cluster_buffer[..remaining]);
            bytes_read += remaining;
            hint.file_cluster = cluster_index;
            hint.disk_cluster = cluster;
        }

        Ok(bytes_read)
    }

    /// Read entire file into a buffer (convenience method)
    pub fn read_file_all(&mut self, path: &str, buffer: &mut [u8]) -> Result<usize, FatError> {
        let entry = self.find_file(path)?;

        if entry.file_size as usize > buffer.len() {
            return Err(FatError::BufferTooSmall);
        }

        self.read_file(&entry, 0, buffer)
    }

    /// Get file size
    pub fn file_size(&mut self, path: &str) -> Result<u32, FatError> {
        let entry = self.find_file(path)?;
        Ok(entry.file_size)
    }

    /// Unlike `chain_end`, this walks no further than the size of the file.
    fn check_file_chain(&mut self, file: &DirectoryEntry) -> Result<(), FatError> {
        let mut cluster = file.first_cluster();
        if cluster == 0 && file.file_size() == 0 {
            return Ok(());
        }
        for _ in 1..file.file_size().div_ceil(self.cluster_size_bytes()) {
            cluster = self
                .next_cluster(cluster)?
                .ok_or(FatError::InvalidCluster)?;
        }
        match self.next_cluster(cluster)? {
            None => Ok(()),
            Some(_) => Err(FatError::InvalidCluster),
        }
    }

    /// Get root directory cluster
    pub fn root_cluster(&self) -> u32 {
        self.root_cluster
    }

    /// Get the FAT type (12, 16, or 32)
    pub fn fat_type(&self) -> FatType {
        self.fat_type
    }

    /// List filenames in a directory that match a suffix filter
    ///
    /// Enumerates all entries in the specified directory and returns the names
    /// of files (not subdirectories) whose names end with the given suffix.
    /// Uses Long File Names when available, falling back to 8.3 short names.
    ///
    /// # Arguments
    /// * `dir_path` - Path to the directory (e.g., "loader\\entries")
    /// * `suffix` - File name suffix filter (e.g., ".conf"), case-insensitive
    ///
    /// # Returns
    /// A vector of matching filenames (just the name, not the full path)
    pub fn list_directory_files(
        &mut self,
        dir_path: &str,
        suffix: &str,
    ) -> Result<Vec<heapless::String<256>>, FatError> {
        let dir_cluster = self.resolve_dir_cluster(dir_path)?;
        self.collect_dir_names(dir_cluster, |entry, name| {
            !entry.is_directory() && suffix_matches(name, suffix)
        })
        .inspect_err(|error| log_dir_listing_error(dir_path, error))
    }

    /// The first `limit` files in a directory, with their directory entries.
    pub fn list_directory_entries(
        &mut self,
        dir_path: &str,
        limit: usize,
    ) -> Result<Vec<(heapless::String<256>, DirectoryEntry)>, FatError> {
        use core::ops::ControlFlow;

        let directory = self.resolve_dir_cluster(dir_path)?;
        let mut files = Vec::new();
        files
            .try_reserve_exact(limit)
            .map_err(|_| FatError::OutOfMemory)?;
        let _ = self.for_each_dir_record(directory, |record, lfn_buf| {
            if files.len() == limit {
                return ControlFlow::Break(());
            }
            if !record.entry.is_directory() {
                files.push((
                    Self::entry_display_name(&record.entry, lfn_buf),
                    record.entry,
                ));
            }
            ControlFlow::Continue(())
        })?;
        Ok(files)
    }

    /// Whether [`delete_path`](Self::delete_path) can delete `file`: the volume
    /// and the file take writes, and the cluster chain ends where the size
    /// says. A longer chain may loop.
    pub fn is_deletable(&mut self, file: &DirectoryEntry) -> bool {
        !self.is_read_only()
            && file.attributes() & ATTR_READ_ONLY == 0
            && self.check_file_chain(file).is_ok()
    }

    /// Extract the display name from a directory entry, preferring LFN over short name
    fn entry_display_name<const N: usize>(
        entry: &DirectoryEntry,
        lfn: &LfnBuffer,
    ) -> heapless::String<N> {
        let mut name = heapless::String::<N>::new();

        if lfn.belongs_to(entry) {
            // Use LFN - convert UTF-16 to UTF-8
            for &ch in lfn.chars.iter().take(lfn.len) {
                if ch == 0 {
                    break;
                }
                // Simple BMP-only conversion (sufficient for filenames)
                if let Some(c) = char::from_u32(ch as u32)
                    && name.push(c).is_err()
                {
                    break; // Name too long
                }
            }
        }

        if name.is_empty() {
            // Fall back to short name
            let short = entry.short_name();
            let _ = name.push_str(&short);
        }

        name
    }

    /// List subdirectory names in a directory
    ///
    /// Enumerates all entries in the specified directory and returns the names
    /// of subdirectories (not files). Uses Long File Names when available.
    ///
    /// # Arguments
    /// * `dir_path` - Path to the directory (e.g., "EFI")
    ///
    /// # Returns
    /// A vector of subdirectory names
    pub fn list_subdirectories(
        &mut self,
        dir_path: &str,
    ) -> Result<Vec<heapless::String<256>>, FatError> {
        let dir_cluster = self.resolve_dir_cluster(dir_path)?;
        self.collect_dir_names(dir_cluster, |entry, name| {
            entry.is_directory() && name != "." && name != ".."
        })
        .inspect_err(|error| log_dir_listing_error(dir_path, error))
    }

    /// Display names of every record in a directory that `keep` accepts.
    fn collect_dir_names(
        &mut self,
        dir_cluster: u32,
        mut keep: impl FnMut(&DirectoryEntry, &str) -> bool,
    ) -> Result<Vec<heapless::String<256>>, FatError> {
        use core::ops::ControlFlow;

        let mut results = Vec::new();
        let walk = self.for_each_dir_record(dir_cluster, |record, lfn_buf| {
            let name: heapless::String<256> = Self::entry_display_name(&record.entry, lfn_buf);
            if !keep(&record.entry, &name) {
                return ControlFlow::Continue(());
            }
            if results.try_reserve(1).is_err() {
                return ControlFlow::Break(FatError::OutOfMemory);
            }
            results.push(name);
            ControlFlow::Continue(())
        })?;
        match walk {
            ControlFlow::Break(error) => Err(error),
            ControlFlow::Continue(()) => Ok(results),
        }
    }

    /// Get a directory entry at a specific position (for directory enumeration)
    ///
    /// Returns both the entry and its display name (preferring LFN over 8.3).
    ///
    /// # Arguments
    /// * `cluster` - First cluster of directory (0 for FAT12/16 root directory)
    /// * `position` - Entry index (skipping deleted/LFN/volume entries)
    ///
    /// # Returns
    /// * `Ok(Some((entry, name)))` - The entry and display name at the given position
    /// * `Ok(None)` - End of directory reached
    /// * `Err(e)` - Read error
    pub fn get_directory_entry_at_position(
        &mut self,
        cluster: u32,
        position: usize,
    ) -> Result<Option<(DirectoryEntry, heapless::String<768>)>, FatError> {
        use core::ops::ControlFlow;

        let mut current_position = 0usize;

        match self.for_each_dir_record(cluster, |record, lfn_buf| {
            let entry = &record.entry;
            if current_position == position {
                let name = Self::entry_display_name(entry, lfn_buf);
                ControlFlow::Break((*entry, name))
            } else {
                current_position += 1;
                ControlFlow::Continue(())
            }
        })? {
            ControlFlow::Break(result) => Ok(Some(result)),
            ControlFlow::Continue(()) => Ok(None),
        }
    }
}

fn log_dir_listing_error(dir_path: &str, error: &FatError) {
    if matches!(error, FatError::OutOfMemory) {
        log::error!("FAT: out of heap listing {}", dir_path);
    }
}

/// Check if a filename ends with a given suffix (ASCII case-insensitive).
fn suffix_matches(name: &str, suffix: &str) -> bool {
    let Some(start) = name.len().checked_sub(suffix.len()) else {
        return false;
    };
    name.as_bytes()[start..].eq_ignore_ascii_case(suffix.as_bytes())
}
