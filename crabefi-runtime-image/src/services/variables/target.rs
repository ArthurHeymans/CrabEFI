use super::{
    DeferredSink, VariableRequest, bridge::persist_through_bridge, journal::queue_deferred,
};
use crate::{
    efi,
    flash::{self, FlashError, Linked, Range},
    flash_store::FlashStore,
    state::{Lease, Phase, RangeRecord, RuntimeStore, collect_bounded},
    store::PreparedWrite,
};
use crabefi_runtime_abi::{MAX_EXTERNAL_RANGES, VariableTimestamp};
use heapless::Vec;

/// The boot firmware is zero, so that the store around this needs no room in
/// the image file.
#[repr(u8)]
pub enum Keeper {
    Firmware = 0,
    /// The image, in the platform's flash.
    Image(FlashStore<Linked>),
    /// The platform's flash does not work, and nobody else may take over: the
    /// next boot would not look there.
    Nobody,
}

/// `ranges` as the platform's flash sees them, now at `addresses`.
pub fn flash_ranges(
    ranges: &[RangeRecord],
    addresses: impl Iterator<Item = u64>,
) -> Result<Vec<Range, MAX_EXTERNAL_RANGES>, efi::Status> {
    collect_bounded(ranges.iter().zip(addresses).map(|(range, address)| {
        Ok(Range {
            physical: range.physical_base,
            address,
            len: range.byte_len,
        })
    }))
}

/// Take over the variables if the platform linked flash for them into the
/// image: open the store there and import what is in it.
///
/// `NOT_FOUND` if it linked none. After any other error no variable is
/// imported, and none can last.
pub fn open_store(lease: &mut Lease) -> Result<(), efi::Status> {
    if !flash::exists() {
        return Err(efi::Status::NOT_FOUND);
    }
    let (runtime, variables) = lease.parts_mut();
    if !matches!(variables.keeper, Keeper::Firmware) {
        return Err(efi::Status::ALREADY_STARTED);
    }
    variables.keeper = Keeper::Nobody;
    let physical = runtime.ranges.iter().map(|range| range.physical_base);
    let ranges = flash_ranges(&runtime.ranges, physical)?;
    // SAFETY: the keeper holds the only `Linked`, and the lease the keeper.
    let (flash, geometry) =
        unsafe { Linked::open(&ranges) }.map_err(|FlashError| efi::Status::DEVICE_ERROR)?;
    let mut store = FlashStore::open(flash, geometry.size, geometry.erase_block)?;
    store
        .load(&mut variables.store, &mut variables.transaction)
        .inspect_err(|_| variables.store.clear())?;
    variables.keeper = Keeper::Image(store);
    Ok(())
}

pub fn write_firmware_variable(
    lease: &mut Lease,
    guid: &[u8; 16],
    name: &[u16],
    attributes: u32,
    data: &[u8],
) -> Result<(), efi::Status> {
    let RuntimeStore {
        store,
        transaction,
        keeper,
        ..
    } = lease.parts_mut().1;
    keeper
        .image()
        .ok_or(efi::Status::UNSUPPORTED)?
        .write_firmware_variable(store, transaction, guid, name, attributes, data)
}

impl Keeper {
    fn image(&mut self) -> Option<&mut FlashStore<Linked>> {
        match self {
            // Without flash this is `None` at link time.
            Self::Image(store) if flash::exists() => Some(store),
            _ => None,
        }
    }

    /// The OS maps the ranges elsewhere.
    pub fn relocate(&mut self, ranges: &[Range]) {
        if let Some(store) = self.image() {
            store.media().relocate(ranges);
        }
    }
}

pub(super) enum Target<'a> {
    /// The boot firmware, called at this address.
    Firmware(u64),
    /// Memory that the next boot replays into flash.
    Journal(DeferredSink<'a>),
    Flash(&'a mut FlashStore<Linked>),
    /// No write can last.
    Nothing,
}

/// Timestamps of an authenticated write.
#[derive(Clone, Copy, Default)]
pub(super) struct Timestamps {
    /// Of the request.
    pub sent: Option<VariableTimestamp>,
    /// The one to store with the variable.
    pub recorded: Option<VariableTimestamp>,
}

impl<'a> Target<'a> {
    pub fn new(
        keeper: &'a mut Keeper,
        phase: Phase,
        bridge: u64,
        journal: Option<DeferredSink<'a>>,
    ) -> Self {
        match (keeper, journal) {
            (Keeper::Image(store), _) if flash::exists() => Self::Flash(store),
            (Keeper::Image(_) | Keeper::Nobody, _) => Self::Nothing,
            (Keeper::Firmware, _) if phase.boot_services() => Self::Firmware(bridge),
            (Keeper::Firmware, Some(journal)) => Self::Journal(journal),
            (Keeper::Firmware, None) => Self::Nothing,
        }
    }

    pub fn check(&self) -> Result<(), efi::Status> {
        match self {
            Self::Firmware(_) | Self::Flash(_) => Ok(()),
            Self::Journal(journal) => journal.region.validate_profile(),
            Self::Nothing => Err(efi::Status::UNSUPPORTED),
        }
    }

    pub fn persist(
        &mut self,
        request: &VariableRequest<'_>,
        prepared: &PreparedWrite,
        staged: &[u8],
        timestamps: Timestamps,
    ) -> Result<(), efi::Status> {
        match self {
            Self::Firmware(bridge) => {
                persist_through_bridge(*bridge, request, prepared, staged, timestamps.recorded)
            }
            Self::Journal(journal) => {
                queue_deferred(journal, request, prepared, staged, timestamps.sent)
            }
            // For the linker, which cannot tell that no such target exists.
            Self::Flash(_) if !flash::exists() => Err(efi::Status::UNSUPPORTED),
            Self::Flash(store) => {
                let attributes = prepared.attributes.bits();
                if prepared.delete {
                    store.delete(&request.guid, request.name, attributes, timestamps.recorded)
                } else {
                    store.write(
                        &request.guid,
                        request.name,
                        attributes,
                        staged,
                        timestamps.recorded,
                    )
                }
            }
            Self::Nothing => Err(efi::Status::UNSUPPORTED),
        }
    }

    /// Whether what the image derives from a write is stored with it. The
    /// journal has the write itself, from which its replay derives it again.
    #[cfg(feature = "secure-boot")]
    pub fn stores_derived(&self) -> bool {
        matches!(self, Self::Firmware(_) | Self::Flash(_))
    }
}
