//! Sparse FAT test fixture shared by the filesystem and EFI protocol tests.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use crabefi_drivers::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};

/// Clusters in the test volume: just above the FAT32 detection threshold.
pub(super) const DATA_CLUSTERS: u32 = 65_600;
/// First LBA of the partition, so partition-relative arithmetic is exercised.
pub(super) const PARTITION_START: u64 = 8;

/// Sparse disk: blocks that were never written read as zero.
#[derive(Clone)]
pub(super) struct RamDisk {
    pub(super) block_size: usize,
    pub(super) blocks: BTreeMap<u64, Vec<u8>>,
}

impl RamDisk {
    fn block(&self, lba: u64) -> Vec<u8> {
        self.blocks
            .get(&lba)
            .cloned()
            .unwrap_or_else(|| alloc::vec![0; self.block_size])
    }

    pub(super) fn poke(&mut self, byte_offset: u64, bytes: &[u8]) {
        for (index, &byte) in bytes.iter().enumerate() {
            let position = byte_offset + index as u64;
            let lba = position / self.block_size as u64;
            let mut block = self.block(lba);
            block[position as usize % self.block_size] = byte;
            self.blocks.insert(lba, block);
        }
    }

    pub(super) fn peek(&self, byte_offset: u64, len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|index| {
                let position = byte_offset + index;
                self.block(position / self.block_size as u64)[position as usize % self.block_size]
            })
            .collect()
    }
}

impl BlockDevice for RamDisk {
    fn info(&self) -> BlockDeviceInfo {
        BlockDeviceInfo {
            num_blocks: 1 << 32,
            block_size: self.block_size as u32,
            media_id: 0,
            removable: false,
            read_only: false,
        }
    }

    fn read_blocks(&mut self, lba: u64, count: u32, buffer: &mut [u8]) -> Result<(), BlockError> {
        self.validate_io(lba, count, buffer)?;
        for index in 0..count as usize {
            // Reads need no host allocation, so EFI allocation-failure tests
            // can inspect existing files without failing inside the fixture.
            let output = &mut buffer[index * self.block_size..][..self.block_size];
            match self.blocks.get(&(lba + index as u64)) {
                Some(block) => output.copy_from_slice(block),
                None => output.fill(0),
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, lba: u64, count: u32, buffer: &[u8]) -> Result<(), BlockError> {
        self.validate_io(lba, count, buffer)?;
        for index in 0..count as usize {
            let block = buffer[index * self.block_size..][..self.block_size].to_vec();
            self.blocks.insert(lba + index as u64, block);
        }
        Ok(())
    }
}

/// Volume layout knobs for [`format`].
#[derive(Clone, Copy)]
pub(super) struct Layout {
    pub(super) block_size: usize,
    pub(super) sectors_per_cluster: u8,
    pub(super) reserved_sectors: u16,
}

pub(super) const LAYOUTS: [Layout; 4] = [
    Layout {
        block_size: 512,
        sectors_per_cluster: 1,
        reserved_sectors: 32,
    },
    // Data area starts half-way into a 1 KiB block and clusters span blocks.
    Layout {
        block_size: 1024,
        sectors_per_cluster: 4,
        reserved_sectors: 33,
    },
    Layout {
        block_size: 2048,
        sectors_per_cluster: 2,
        reserved_sectors: 32,
    },
    Layout {
        block_size: 4096,
        sectors_per_cluster: 1,
        reserved_sectors: 35,
    },
];

/// Build an empty FAT32 volume with two FAT copies.
pub(super) fn format(layout: Layout) -> RamDisk {
    let mut disk = RamDisk {
        block_size: layout.block_size,
        blocks: BTreeMap::new(),
    };
    let sectors_per_fat = (DATA_CLUSTERS + 2).div_ceil(128);
    let total_sectors = layout.reserved_sectors as u32
        + 2 * sectors_per_fat
        + DATA_CLUSTERS * layout.sectors_per_cluster as u32;
    let base = PARTITION_START * layout.block_size as u64;

    let mut boot = [0u8; 64];
    boot[..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = layout.sectors_per_cluster;
    boot[14..16].copy_from_slice(&layout.reserved_sectors.to_le_bytes());
    boot[16] = 2;
    boot[32..36].copy_from_slice(&total_sectors.to_le_bytes());
    boot[36..40].copy_from_slice(&sectors_per_fat.to_le_bytes());
    boot[44..48].copy_from_slice(&2u32.to_le_bytes());
    disk.poke(base, &boot);

    let reserved_entries = [0x0fff_fff8u32, 0x0fff_ffff, 0x0fff_ffff];
    for copy in 0..2 {
        let fat = base + (layout.reserved_sectors as u32 + copy * sectors_per_fat) as u64 * 512;
        disk.poke(fat, &reserved_entries.map(u32::to_le_bytes).concat());
    }
    disk
}
