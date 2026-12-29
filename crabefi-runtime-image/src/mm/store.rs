use crabefi_efi_types::varstore::log::{self, Media, NewRecord, Overflow, VariableLog};
use crabefi_runtime_abi::VariableTimestamp;
use crabefi_runtime_abi::mm::MIN_STORE_SIZE;

use super::flash::{ERASE_BLOCK, Flash};
use crate::auth::efi_time_from_timestamp;

pub type Store = VariableLog<StoreFlash>;
pub type Error = log::Error<FlashError>;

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

pub fn open(flash: Flash, region: u64, size: u64) -> Result<Store, Error> {
    if !(MIN_STORE_SIZE..=MAX_STORE_SIZE).contains(&size) || !size.is_multiple_of(ERASE_BLOCK) {
        return Err(Error::Invalid);
    }
    let media = StoreFlash { flash, region };
    let mut store = VariableLog::open(media, size as u32, ERASE_BLOCK as u32)?;
    store.check()?;
    Ok(store)
}

pub fn write(
    store: &mut Store,
    guid: &[u8; 16],
    name: &[u16],
    attributes: u32,
    data: &[u8],
    timestamp: Option<VariableTimestamp>,
) -> Result<(), Error> {
    let new = NewRecord {
        guid,
        name,
        attributes,
        data,
        timestamp: efi_time_from_timestamp(timestamp.unwrap_or_default()),
    };
    store.append(&new, Overflow::Refuse)
}
