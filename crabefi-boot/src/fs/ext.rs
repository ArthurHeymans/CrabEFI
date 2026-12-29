//! Read-only ext2/3/4 adapter. The parser never sees the rest of the disk.

use alloc::boxed::Box;
use ext4_view::{Ext4, Ext4Read};
use heapless::String;
use zerocopy::{
    FromBytes, Immutable, KnownLayout, Unaligned,
    little_endian::{U16, U32},
};

use super::boot::{BootFilesystem, Names, ReadError, check_path};
use super::gpt::Partition;
use crabefi_drivers::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError, BlockRange};
use crabefi_drivers::drivers::storage::{self, StorageId};

pub(super) struct ExtFilesystem {
    volume: Ext4,
    uuid: Option<[u8; 16]>,
    label: [u8; 16],
}

const SUPERBLOCK_OFFSET: u64 = 1024;
const MAX_BLOCK_GROUPS: u64 = 8192;
const MAX_DISCOVERY_READS: usize = 16_384;
const MAX_DIRENTS: usize = 1024;

fn same_fixed_media(expected: BlockDeviceInfo, live: BlockDeviceInfo) -> bool {
    !expected.removable
        && !live.removable
        && expected.media_id == live.media_id
        && expected.block_size == live.block_size
        && expected.num_blocks == live.num_blocks
}

/// The ext2/3/4 superblock fields this adapter checks itself.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct Superblock {
    inodes: U32,
    blocks_low: U32,
    reserved_blocks: U32,
    free_blocks: U32,
    free_inodes: U32,
    first_data_block: U32,
    /// Block size as a power of two, less ten.
    log_block_size: U32,
    log_cluster_size: U32,
    blocks_per_group: U32,
    _unused_24: [u8; 0x14],
    magic: U16,
    _unused_3a: [u8; 0x26],
    incompatible: U32,
    read_only_compatible: U32,
    uuid: [u8; 16],
    label: [u8; 16],
    _unused_88: [u8; 0xc8],
    blocks_high: U32,
    _unused_154: [u8; 0x2ac],
}
const _: () = assert!(size_of::<Superblock>() == 1024);

// ext4-view allocates its cache and group descriptors from these fields before
// it visits any files. Refuse oversized layouts and journal replay up front.
// This isn't a hard allocator limit for the rest of the parser.
fn supported_superblock(superblock: &Superblock, partition_bytes: u64) -> bool {
    const NEEDS_RECOVERY: u32 = 0x0004;
    if superblock.magic.get() != 0xef53 || superblock.incompatible.get() & NEEDS_RECOVERY != 0 {
        return false;
    }
    let block_shift = superblock.log_block_size.get();
    if block_shift > 2 {
        return false;
    }
    let block_size = 1024u64 << block_shift;
    let blocks =
        u64::from(superblock.blocks_low.get()) | (u64::from(superblock.blocks_high.get()) << 32);
    let first = u64::from(superblock.first_data_block.get());
    let per_group = u64::from(superblock.blocks_per_group.get());
    blocks > first
        && per_group != 0
        && blocks <= partition_bytes / block_size
        && (blocks - first).div_ceil(per_group) <= MAX_BLOCK_GROUPS
}

// Ext4Read owns its input, so keep a device identity and reborrow the device
// per read instead of storing a borrowed controller in the parser.
struct PartitionReader {
    storage: StorageId,
    range: BlockRange,
    media: BlockDeviceInfo,
    reads_left: Option<usize>,
}

impl PartitionReader {
    fn read_from(
        &mut self,
        disk: &mut dyn BlockDevice,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), BlockError> {
        if !same_fixed_media(self.media, disk.info()) {
            return Err(BlockError::MediaChanged);
        }
        if let Some(left) = self.reads_left.as_mut() {
            *left = left.checked_sub(1).ok_or(BlockError::DeviceError)?;
        }
        self.range.read(disk, offset, out)
    }
}

impl Ext4Read for PartitionReader {
    fn read(
        &mut self,
        offset: u64,
        out: &mut [u8],
    ) -> Result<(), Box<dyn core::error::Error + Send + Sync>> {
        storage::with_disk(self.storage, |disk| self.read_from(disk, offset, out))
            .and_then(core::convert::identity)
            .map_err(|err| Box::new(err) as _)
    }
}

impl ExtFilesystem {
    pub(super) fn mount(
        storage: StorageId,
        partition: &Partition,
        media: BlockDeviceInfo,
        discovery: bool,
    ) -> Option<Self> {
        let probe = storage::with_disk(storage, |disk| {
            if !same_fixed_media(media, disk.info()) {
                return Err(BlockError::MediaChanged);
            }
            let range = BlockRange::new(disk, partition.first_lba, partition.size_sectors())?;
            let mut bytes = [0; size_of::<Superblock>()];
            range.read(disk, SUPERBLOCK_OFFSET, &mut bytes)?;
            let Ok(superblock) = Superblock::ref_from_bytes(&bytes) else {
                return Ok(None);
            };
            if !supported_superblock(superblock, range.byte_len(disk)?) {
                return Ok(None);
            }
            let uuid = Some(superblock.uuid).filter(|uuid| *uuid != [0; 16]);
            Ok(Some((
                PartitionReader {
                    storage,
                    range,
                    media,
                    reads_left: discovery.then_some(MAX_DISCOVERY_READS),
                },
                uuid,
                superblock.label,
            )))
        });
        let (reader, uuid, label) = match probe.and_then(core::convert::identity) {
            Ok(probe) => probe?,
            Err(err) => {
                log::debug!(
                    "Cannot probe ext filesystem at LBA {}: {err}",
                    partition.first_lba
                );
                return None;
            }
        };
        match Ext4::load(Box::new(reader)) {
            Ok(volume) => Some(Self {
                volume,
                uuid,
                label,
            }),
            Err(err) => {
                log::debug!(
                    "Cannot mount ext filesystem at LBA {}: {err}",
                    partition.first_lba
                );
                None
            }
        }
    }

    fn list(
        &self,
        directory: &str,
        matches: impl Fn(&str, ext4_view::FileType) -> bool,
    ) -> Result<Names, ReadError> {
        let path = ext_path(directory)?;
        let mut names = Names::new();
        let entries = self
            .volume
            .read_dir(path.as_str())
            .map_err(ReadError::Ext)?;
        for entry in entries.take(MAX_DIRENTS) {
            let entry = entry.map_err(ReadError::Ext)?;
            let Ok(name) = entry.file_name().as_str() else {
                continue;
            };
            if name != "."
                && name != ".."
                && matches(name, entry.file_type().map_err(ReadError::Ext)?)
            {
                // ext limits a name to 255 bytes.
                if let Ok(name) = String::try_from(name) {
                    names.try_reserve(1).map_err(|_| {
                        log::error!("ext: out of heap listing {directory}");
                        ReadError::OutOfMemory
                    })?;
                    names.push(name);
                }
            }
        }
        Ok(names)
    }
}

fn ext_path(path: &str) -> Result<String<512>, ReadError> {
    check_path(path)?;
    let mut absolute = String::new();
    absolute.push('/').map_err(|_| ReadError::InvalidPath)?;
    absolute
        .push_str(path.trim_start_matches('/'))
        .map_err(|_| ReadError::InvalidPath)?;
    Ok(absolute)
}

impl BootFilesystem for ExtFilesystem {
    fn file_size(&mut self, path: &str) -> Result<u64, ReadError> {
        let path = ext_path(path)?;
        let metadata = self
            .volume
            .metadata(path.as_str())
            .map_err(ReadError::Ext)?;
        if !metadata.file_type().is_regular_file() {
            return Err(ReadError::NotAFile);
        }
        Ok(metadata.len())
    }

    fn read_file_at(
        &mut self,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ReadError> {
        let path = ext_path(path)?;
        let mut file = self.volume.open(path.as_str()).map_err(ReadError::Ext)?;
        if offset >= file.metadata().len() || out.is_empty() {
            return Ok(0);
        }
        file.seek_to(offset).map_err(ReadError::Ext)?;
        let mut read = 0;
        while read < out.len() {
            let n = file.read_bytes(&mut out[read..]).map_err(ReadError::Ext)?;
            if n == 0 {
                break;
            }
            read += n;
        }
        Ok(read)
    }

    fn list_files(&mut self, directory: &str, suffix: &str) -> Result<Names, ReadError> {
        self.list(directory, |name, kind| {
            name.ends_with(suffix) && (kind.is_regular_file() || kind.is_symlink())
        })
    }

    fn list_subdirectories(&mut self, directory: &str) -> Result<Names, ReadError> {
        self.list(directory, |_, kind| kind.is_dir())
    }

    fn fs_uuid(&self) -> Option<alloc::string::String> {
        let u = self.uuid?;
        Some(alloc::format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0],
            u[1],
            u[2],
            u[3],
            u[4],
            u[5],
            u[6],
            u[7],
            u[8],
            u[9],
            u[10],
            u[11],
            u[12],
            u[13],
            u[14],
            u[15],
        ))
    }

    fn fs_label(&self) -> Option<alloc::string::String> {
        let end = self
            .label
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.label.len());
        let s = core::str::from_utf8(&self.label[..end]).ok()?.trim();
        (!s.is_empty()).then(|| alloc::string::String::from(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ReadOnlyDisk {
        media: BlockDeviceInfo,
        reads: usize,
    }

    impl BlockDevice for ReadOnlyDisk {
        fn info(&self) -> BlockDeviceInfo {
            self.media
        }

        fn read_blocks(&mut self, lba: u64, count: u32, out: &mut [u8]) -> Result<(), BlockError> {
            self.validate_read(lba, count, out)?;
            self.reads += 1;
            // Fill each block with its absolute LBA so the test can verify translation.
            for (i, block) in out
                .chunks_exact_mut(self.media.block_size as usize)
                .enumerate()
            {
                block.fill((lba + i as u64) as u8);
            }
            Ok(())
        }
    }

    #[test]
    fn byte_reads_use_partition_bounds_and_reject_changed_media() {
        for block_size in [512, 4096] {
            let mut disk = ReadOnlyDisk {
                media: BlockDeviceInfo {
                    num_blocks: 16,
                    block_size,
                    media_id: 1,
                    removable: false,
                    read_only: true,
                },
                reads: 0,
            };
            let mut reader = PartitionReader {
                storage: StorageId::Platform { index: 0 },
                range: BlockRange::new(&disk, 5, 2).unwrap(),
                media: disk.info(),
                reads_left: Some(3),
            };
            let mut bytes = [0; 3];
            reader
                .read_from(&mut disk, u64::from(block_size) - 1, &mut bytes)
                .unwrap();
            assert_eq!(bytes, [5, 6, 6]);
            let reads = disk.reads;
            assert_eq!(
                reader.read_from(&mut disk, 2 * u64::from(block_size) - 1, &mut bytes),
                Err(BlockError::OutOfRange),
            );
            disk.media.removable = true;
            assert_eq!(
                reader.read_from(&mut disk, 0, &mut bytes),
                Err(BlockError::MediaChanged)
            );
            disk.media.removable = false;
            disk.media.media_id += 1;
            assert_eq!(
                reader.read_from(&mut disk, 0, &mut bytes),
                Err(BlockError::MediaChanged)
            );
            assert_eq!(disk.reads, reads);
            disk.media.media_id -= 1;
            reader.read_from(&mut disk, 0, &mut bytes).unwrap();
            assert_eq!(
                reader.read_from(&mut disk, 0, &mut bytes),
                Err(BlockError::DeviceError)
            );
        }
    }
}
