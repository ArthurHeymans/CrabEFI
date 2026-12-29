use crabefi_efi_types::varstore::log::Media;
use crabefi_runtime_abi::mm::MIN_STORE_SIZE;

use super::flash::{ERASE_BLOCK, Flash};
use crate::{efi, flash_store::FlashStore};

pub type Store = FlashStore<StoreFlash>;

const MAX_STORE_SIZE: u64 = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlashError;

pub struct StoreFlash {
    flash: Flash,
    region: u64,
}

fn done(succeeded: bool) -> Result<(), FlashError> {
    if succeeded { Ok(()) } else { Err(FlashError) }
}

impl Media for StoreFlash {
    type Error = FlashError;

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), FlashError> {
        done(self.flash.read(self.region + u64::from(offset), buffer))
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), FlashError> {
        done(self.flash.program(self.region + u64::from(offset), data))
    }

    fn clear_bits(&mut self, offset: u32, value: u8) -> Result<(), FlashError> {
        done(
            self.flash
                .program_bits(self.region + u64::from(offset), value),
        )
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), FlashError> {
        done(
            self.flash
                .erase(self.region + u64::from(offset), u64::from(len)),
        )
    }
}

pub fn open(flash: Flash, region: u64, size: u64) -> Result<Store, efi::Status> {
    if !(MIN_STORE_SIZE..=MAX_STORE_SIZE).contains(&size) || !size.is_multiple_of(ERASE_BLOCK) {
        return Err(efi::Status::INVALID_PARAMETER);
    }
    FlashStore::open(
        StoreFlash { flash, region },
        size as u32,
        ERASE_BLOCK as u32,
    )
}
