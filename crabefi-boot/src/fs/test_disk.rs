//! A disk in memory for tests.

use alloc::vec::Vec;

use crabefi_drivers::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError};

pub(super) const SECTOR: usize = 512;

pub(super) struct Disk(pub(super) Vec<u8>);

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
