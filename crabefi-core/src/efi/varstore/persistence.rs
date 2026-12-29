//! Boot-only EDK2 variable persistence and runtime-image import.
//!
//! Persistent storage is never a Runtime Services authority. Existing records
//! and firmware-created boot values are copied directly into the separate
//! runtime image store; the boot image retains neither a variable copy nor an
//! ExitBootServices snapshot.
//!
//! # Storage Format
//!
//! Variables are stored in EDK2-compatible Firmware Volume (FV) format,
//! matching what coreboot's `get_uint_option()` and `set_uint_option()` expect.
//! This replaces the previous CRAB/postcard format which was incompatible
//! with coreboot's SMMSTORE reader.
//!
//! # Storage Strategy
//!
//! - **BootActive**: the audited runtime-image bridge updates the bounded backend
//!   before the image store commits a non-volatile variable.
//! - **After ExitBootServices**: the bridge is erased and the runtime image
//!   commits nonvolatile writes to its retained deferred journal. The next boot
//!   replays those records through the bridge before completing variable import.
//!
//! # Persistent Config Region
//!
//! The location of the variable store region is determined by a
//! platform-provided bounded [`crate::platform::StorageBackend`], or an explicit
//! standalone [`crate::platform::VariableStoreLocator`] SPI adapter. This keeps
//! coreboot-specific concepts such as SMMSTORE table records and FMAP out of
//! the library persistence path.

use alloc::vec::Vec;
use core::mem::ManuallyDrop;
#[cfg(feature = "spi-flash")]
use core::ops::DerefMut;

use crabefi_efi_types::varstore;
use crabefi_efi_types::varstore::log::{self as varlog, Media, NewRecord, Overflow, VariableLog};
use crabefi_runtime_abi::VariableTimestamp;

use crate::cell::Local;
#[cfg(feature = "spi-flash")]
use crate::drivers::spi;
use crate::efi::utils::{TerminatedName, ucs2_len};
#[cfg(feature = "spi-flash")]
use crate::platform::{
    FirmwareStorage, FirmwareStorageLocation, FirmwareStorageRegion, VariableStoreLocator,
};
use crate::platform::{StorageError, VariableStorage};

use super::VarStoreError;
use super::edk2;
#[cfg(feature = "spi-flash")]
use super::storage::SpiStorageBackend;
use super::storage::{StorageBackend, validate_range};

/// An open variable store.
enum VarStore {
    Log(VariableLog<Medium>),
    /// Records with the older headers, which have no timestamps. They stay
    /// readable but are never written.
    Unauthenticated {
        medium: Medium,
        data_size: u32,
    },
    /// Rewriting the only copy failed: what is in flash is not complete.
    Lost(Option<Medium>),
}

/// The store's flash region.
///
/// Dropped only when [`init`] replaces a store, not when opening one fails: SPI
/// controller destructors write chipset registers, and after ExitBootServices
/// the boot allocator is sealed.
struct Medium(ManuallyDrop<Storage>);

impl Medium {
    /// Read back what was written and check each byte.
    fn verify(
        &mut self,
        offset: u32,
        written: &[u8],
        matches: impl Fn(u8, u8) -> bool,
    ) -> Result<(), StorageError> {
        let mut buffer = [0u8; 256];
        let mut cursor = u64::from(offset);
        for expected in written.chunks(buffer.len()) {
            let at = u32::try_from(cursor).map_err(|_| StorageError::InvalidArgument)?;
            let actual = &mut buffer[..expected.len()];
            self.0.read(at, actual)?;
            for (index, (&actual, &expected)) in actual.iter().zip(expected).enumerate() {
                if !matches(actual, expected) {
                    log::error!(
                        "Variable store readback mismatch at offset {:#x}: expected {:#04x}, got {:#04x}",
                        at as usize + index,
                        expected,
                        actual
                    );
                    return Err(StorageError::IoError);
                }
            }
            cursor += expected.len() as u64;
        }
        Ok(())
    }
}

impl Media for Medium {
    type Error = StorageError;

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), StorageError> {
        self.0.read(offset, buffer)
    }

    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        self.0.program(offset, data)?;
        self.verify(offset, data, |actual, expected| actual == expected)
    }

    fn clear_bits(&mut self, offset: u32, value: u8) -> Result<(), StorageError> {
        self.0.program(offset, &[value])?;
        self.verify(offset, &[value], |actual, value| actual & !value == 0)
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), StorageError> {
        self.0.erase(offset, len)
    }
}

impl From<varlog::Error<StorageError>> for VarStoreError {
    fn from(error: varlog::Error<StorageError>) -> Self {
        match error {
            varlog::Error::Media(error) => error.into(),
            varlog::Error::Full => Self::StoreFull,
            varlog::Error::Invalid => Self::InvalidArgument,
            varlog::Error::Corrupt | varlog::Error::Unauthenticated => Self::InvalidHeader,
        }
    }
}

/// Boot-lifetime backend, never callable from the sealed runtime image.
#[cfg_attr(
    feature = "spi-flash",
    expect(
        clippy::large_enum_variant,
        reason = "the backend lives in static STORE; initialization stack usage is bounded"
    )
)]
enum Storage {
    Platform(&'static mut dyn StorageBackend),
    #[cfg(feature = "spi-flash")]
    Spi(SpiStorageBackend),
}

impl core::ops::Deref for Storage {
    type Target = dyn StorageBackend;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Platform(backend) => &**backend,
            #[cfg(feature = "spi-flash")]
            Self::Spi(backend) => backend,
        }
    }
}
impl core::ops::DerefMut for Storage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Platform(backend) => &mut **backend,
            #[cfg(feature = "spi-flash")]
            Self::Spi(backend) => backend,
        }
    }
}
impl Storage {
    fn read(&mut self, offset: u32, data: &mut [u8]) -> Result<(), StorageError> {
        validate_range(self.size(), offset, data.len(), 1)?;
        core::ops::DerefMut::deref_mut(self).read(offset, data)
    }
    fn program(&mut self, offset: u32, data: &[u8]) -> Result<(), StorageError> {
        validate_range(self.size(), offset, data.len(), self.program_granularity())?;
        if self.is_write_protected() {
            return Err(StorageError::WriteProtected);
        }
        core::ops::DerefMut::deref_mut(self).program(offset, data)
    }
    fn erase(&mut self, offset: u32, size: u32) -> Result<(), StorageError> {
        validate_range(self.size(), offset, size as usize, self.erase_granularity())?;
        if self.is_write_protected() {
            return Err(StorageError::WriteProtected);
        }
        core::ops::DerefMut::deref_mut(self).erase(offset, size)
    }
}

// Dropping a store must not run a backend destructor; see [`Medium`].
const _: () = assert!(!core::mem::needs_drop::<VarStore>());

/// The open store. `None` before [`init`] and after ExitBootServices.
static STORE: Local<Option<VarStore>> = Local::new(None);

/// Run `f` on the open store.
///
/// The store stays borrowed meanwhile, also while it logs and while its
/// backend runs. None of these may call back into this module.
fn with_store<R>(f: impl FnOnce(&mut VarStore) -> R) -> Result<R, VarStoreError> {
    STORE
        .borrow_mut()
        .as_mut()
        .map(f)
        .ok_or(VarStoreError::NotInitialized)
}

/// Standalone capsule code may explicitly use its SPI adapter, never a platform backend.
#[cfg(feature = "spi-flash")]
pub fn with_spi_storage_mut<R>(f: impl FnOnce(&mut SpiStorageBackend) -> R) -> Option<R> {
    with_store(|store| match store.medium()?.0.deref_mut() {
        Storage::Spi(backend) => Some(f(backend)),
        Storage::Platform(_) => None,
    })
    .ok()
    .flatten()
}

/// Forget the boot-owned reference before its memory can be reclaimed by the OS.
pub(crate) fn detach_backend() {
    // Reclaiming the boot memory is the OS's job; this only erases access.
    *STORE.borrow_mut() = None;
}

fn validate_backend(backend: &dyn StorageBackend) -> Result<(), VarStoreError> {
    let minimum = u32::try_from(edk2::FV_HEADER_LENGTH + edk2::VS_HEADER_LENGTH)
        .expect("fixed variable-store headers fit in u32");
    if backend.size() < minimum
        || backend.program_granularity() != 1
        || backend.erase_granularity() == 0
    {
        return Err(VarStoreError::InvalidArgument);
    }
    Ok(())
}

/// Default variable store base address in SPI flash
/// This is typically at the end of the flash region
/// Used only as fallback if coreboot tables don't provide config info
#[cfg(feature = "spi-flash")]
pub const DEFAULT_VARSTORE_BASE: u32 = 0x00F00000; // 15MB offset (for 16MB flash)

/// Default variable store size (256KB)
/// Used only as fallback if coreboot tables don't provide config info
#[cfg(feature = "spi-flash")]
pub const DEFAULT_VARSTORE_SIZE: u32 = 256 * 1024;

/// Initialize the variable store persistence layer
///
/// Validates a host-owned bounded region (or the explicitly selected standalone
/// SPI adapter), reads EDK2 records, and imports them into the runtime image.
/// The supplied backend is used only until ExitBootServices seals the bridge.
pub fn init(source: VariableStorage<'static>) -> Result<(), VarStoreError> {
    let storage = match source {
        VariableStorage::None => return Err(VarStoreError::NotInitialized),
        VariableStorage::Platform(backend) => {
            validate_backend(backend)?;
            Storage::Platform(backend)
        }
        #[cfg(feature = "spi-flash")]
        VariableStorage::Spi(locator) => Storage::Spi(probe_spi(locator)?),
    };
    // The new backend replaces an earlier one, even if it cannot be opened.
    // Only here may a controller restore its registers.
    if let Some(replaced) = STORE.borrow_mut().take() {
        let medium = match replaced {
            VarStore::Log(log) => Some(log.into_media()),
            VarStore::Unauthenticated { medium, .. } => Some(medium),
            VarStore::Lost(medium) => medium,
        };
        if let Some(medium) = medium {
            let _dropped = ManuallyDrop::into_inner(medium.0);
        }
    }
    let mut store = VarStore::open(storage)?;
    let (variables, complete) = store.walk();
    if !complete {
        // Without its keys Secure Boot would stop enforcing altogether, so use
        // what is readable. Compaction and authenticated writes still refuse.
        log::error!("Variable store is damaged: some variables could not be read");
    }
    // The store is in place before the runtime image learns of its variables.
    *STORE.borrow_mut() = Some(store);
    import_variables(&variables).inspect_err(|_| detach_backend())
}

#[cfg(feature = "spi-flash")]
fn probe_spi(locator: &dyn VariableStoreLocator) -> Result<SpiStorageBackend, VarStoreError> {
    // Detect SPI controller after confirming the platform wants direct-flash
    // variable persistence.  Library integrations without a locator should not
    // probe platform-specific SPI hardware as a side effect.
    let controller = match spi::detect_and_init() {
        Some(c) => c,
        None => {
            log::warn!("No SPI controller found - variables will not be persistent");
            return Err(VarStoreError::NotInitialized);
        }
    };

    log::info!("Storage backend: {}", controller.name());

    // Create storage backend with default values (will be updated after config detection)
    let mut backend =
        SpiStorageBackend::new(controller, DEFAULT_VARSTORE_BASE, DEFAULT_VARSTORE_SIZE);

    // Ask the platform to locate the persistent variable store.  We keep the
    // default offset/size disabled unless the platform explicitly identifies a
    // safe region; using a guessed address could overwrite boot code on small
    // flash devices.
    configure_from_locator(&mut backend, locator)?;
    validate_backend(&backend)?;
    if !backend
        .base_offset()
        .is_multiple_of(backend.erase_granularity())
    {
        return Err(VarStoreError::InvalidArgument);
    }
    // Only this explicit standalone SPI adapter can change controller protection.
    if let Err(error) = backend.prepare_writes() {
        log::warn!("SPI variable region remains write-protected: {:?}", error);
    }

    Ok(backend)
}

/// Configure the variable store from the platform-provided locator.
#[cfg(feature = "spi-flash")]
fn configure_from_locator(
    backend: &mut SpiStorageBackend,
    locator: &dyn VariableStoreLocator,
) -> Result<(), VarStoreError> {
    let located = locator
        .locate_variable_store(backend.controller_mut())
        .ok_or(VarStoreError::NotInitialized)?;
    let region = backend
        .controller()
        .resolve_location(located.location)
        .ok_or(VarStoreError::NotInitialized)?;
    let (offset, size) = validate_variable_store_region(region, backend.controller().capacity())?;

    backend.set_base_offset(offset);
    backend.set_storage_size(size);

    if let FirmwareStorageLocation::OffsetWithMappedRead { phys_base, .. } = located.location {
        backend.set_mapped_read_base(phys_base);
        log::info!(
            "Variable store reads mapped at {:#x} (writes use SPI offset {:#x})",
            phys_base,
            offset
        );
    }

    log::info!(
        "Variable store configured from platform locator: '{}' base={:#x}, size={} KB",
        located.name.as_str(),
        offset,
        size / 1024
    );

    Ok(())
}

/// Validate and narrow a located variable-store region for the current storage backend.
#[cfg(feature = "spi-flash")]
fn validate_variable_store_region(
    region: FirmwareStorageRegion,
    storage_capacity: Option<u64>,
) -> Result<(u32, u32), VarStoreError> {
    let header_size = (edk2::FV_HEADER_LENGTH + edk2::VS_HEADER_LENGTH) as u64;
    if region.size < header_size {
        log::warn!(
            "Ignoring variable-store region smaller than FV headers: offset={:#x}, size={:#x}",
            region.offset,
            region.size
        );
        return Err(VarStoreError::NotInitialized);
    }

    let (Ok(offset), Ok(size)) = (u32::try_from(region.offset), u32::try_from(region.size)) else {
        log::warn!(
            "Ignoring variable-store region outside 32-bit storage backend limits: offset={:#x}, size={:#x}",
            region.offset,
            region.size
        );
        return Err(VarStoreError::NotInitialized);
    };

    let end = u64::from(offset) + u64::from(size);

    if end > u32::MAX as u64 + 1 {
        log::warn!(
            "Ignoring variable-store region past 32-bit storage backend limits: offset={:#x}, size={:#x}",
            region.offset,
            region.size
        );
        return Err(VarStoreError::NotInitialized);
    }

    if let Some(capacity) = storage_capacity
        && end > capacity
    {
        log::warn!(
            "Ignoring variable-store region outside firmware storage capacity: offset={:#x}, size={:#x}, capacity={:#x}",
            region.offset,
            region.size,
            capacity
        );
        return Err(VarStoreError::NotInitialized);
    }

    Ok((offset, size))
}

impl VarStore {
    /// Open the store in the region, or format the region if it is erased.
    ///
    /// Other contents are preserved: selecting SPI never authorizes a reset.
    fn open(storage: Storage) -> Result<Self, VarStoreError> {
        let mut medium = Medium(ManuallyDrop::new(storage));
        let size = medium.0.size();
        let mut headers = [0u8; edk2::VARIABLE_DATA_OFFSET as usize];
        medium.0.read(0, &mut headers)?;
        if let Some(store) = varstore::validate(&headers, size)
            && !store.auth_format
        {
            let mut store = Self::Unauthenticated {
                medium,
                data_size: store.data_size,
            };
            store.report_non_auth_migration(size)?;
            return Ok(store);
        }

        let block = medium.0.erase_granularity();
        let log = VariableLog::open(medium, size, block)?;
        let source = if log.is_spare() {
            ", from the spare copy"
        } else {
            ""
        };
        log::info!("Variable store open: {} KB{source}", size / 1024);
        Ok(Self::Log(log))
    }

    #[cfg(feature = "spi-flash")]
    fn medium(&mut self) -> Option<&mut Medium> {
        match self {
            Self::Log(log) => Some(log.media()),
            Self::Unauthenticated { medium, .. } => Some(medium),
            Self::Lost(medium) => medium.as_mut(),
        }
    }

    fn is_writable(&mut self) -> bool {
        match self {
            Self::Log(log) => !log.media().0.is_write_protected(),
            Self::Unauthenticated { .. } | Self::Lost(_) => false,
        }
    }

    /// A store with unauthenticated headers stays readable but is never written:
    /// report whether its records would fit the authenticated format.
    fn report_non_auth_migration(&mut self, storage_size: u32) -> Result<(), VarStoreError> {
        let records = self.records();
        // Bounds-check every expanded authenticated record before any write could
        // be enabled. This catches deterministic legacy->authenticated growth
        // without risking the source generation.
        match preflight_non_auth_migration(storage_size, &live_records(&records)) {
            Ok(final_offset) => log::warn!(
                "Legacy variable store requires authenticated migration ({:#x} bytes); preserving it read-only",
                final_offset
            ),
            Err(VarStoreError::StoreFull) => log::warn!(
                "Legacy variable store cannot fit authenticated headers; preserving it read-only"
            ),
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Walk the records, and tell whether all of the store could be read.
    fn walk(&mut self) -> (Vec<edk2::FvVariable>, bool) {
        let log = match self {
            Self::Log(log) => log,
            Self::Unauthenticated { medium, data_size } => {
                let mut read = |offset, buffer: &mut [u8]| medium.0.read(offset, buffer).is_ok();
                return edk2::walk_unauthenticated(&mut read, *data_size);
            }
            Self::Lost(_) => return (Vec::new(), false),
        };
        let (mut records, mut complete) = (Vec::new(), true);
        let mut next = log.next_record(None);
        while let Ok(Some(record)) = next {
            if record.is_added {
                match read_record(log, &record) {
                    Some(variable) => records.push(variable),
                    // The header says where the next record starts, so only this
                    // one is lost.
                    None => complete = false,
                }
            }
            next = log.next_record(Some(&record));
        }
        (records, complete && next.is_ok())
    }

    /// Every record in the store, as far as it can be read.
    fn records(&mut self) -> Vec<edk2::FvVariable> {
        self.walk().0
    }

    /// Every record in the store, or `None` if any part of it is unreadable or
    /// malformed.
    fn records_checked(&mut self) -> Option<Vec<edk2::FvVariable>> {
        let (records, complete) = self.walk();
        complete.then_some(records)
    }

    /// The log, unless this store takes no writes.
    fn log(&mut self) -> Result<&mut VariableLog<Medium>, VarStoreError> {
        match self {
            Self::Log(log) => Ok(log),
            Self::Unauthenticated { .. } => Err(VarStoreError::NotInitialized),
            Self::Lost(_) => Err(VarStoreError::StorageFailure),
        }
    }

    /// Commit a new value.
    ///
    /// Losing power at any point leaves the old or the new value, with one
    /// exception: [`Overflow::Allow`] on a store too full for its spare copy.
    fn write(
        &mut self,
        guid: &r_efi::efi::Guid,
        name: &[u16],
        attributes: u32,
        data: &[u8],
        timestamp: Option<VariableTimestamp>,
        overflow: Overflow,
    ) -> Result<(), VarStoreError> {
        let guid = edk2::guid_to_bytes(guid);
        let new = NewRecord {
            guid: &guid,
            name,
            attributes,
            data,
            timestamp: edk2::timestamp_to_wire(timestamp.unwrap_or_default()),
        };
        match self.log()?.append(&new, overflow) {
            Err(varlog::Error::Full) if overflow == Overflow::Allow => {
                self.rewrite(&new)?;
                self.log()?.append(&new, overflow)?;
            }
            result => result?,
        }
        log::debug!(
            "Variable persisted: {}",
            variable_name_for_log(name).as_str()
        );
        Ok(())
    }

    /// Erase the store and write its live records back, so that `new` fits behind
    /// them. Only for a store that cannot be compacted through a spare copy:
    /// losing power meanwhile loses it.
    fn rewrite(&mut self, new: &NewRecord) -> Result<(), VarStoreError> {
        // This erases the only copy, so it needs the complete inventory: a read
        // failure partway through must not drop every record after it.
        let records = self.records_checked().ok_or_else(|| {
            log::error!("Variable store inventory incomplete; refusing to rewrite it");
            VarStoreError::StorageFailure
        })?;
        let live: Vec<NewRecord> = live_records(&records)
            .into_iter()
            .map(|record| NewRecord {
                guid: &record.guid,
                name: &record.name,
                attributes: record.attributes,
                data: &record.data,
                timestamp: edk2::timestamp_to_wire(record.timestamp.unwrap_or_default()),
            })
            .collect();

        // Nor may it find out halfway that a record cannot be written back.
        let log = self.log()?;
        let storage = &log.media().0;
        if storage.is_write_protected() {
            return Err(StorageError::WriteProtected.into());
        }
        let size = storage.size();
        if !size.is_multiple_of(storage.erase_granularity()) {
            return Err(VarStoreError::StoreFull);
        }
        live.iter()
            .chain([new])
            .try_fold(edk2::VARIABLE_DATA_OFFSET, |offset, record| {
                let len = record
                    .size()
                    .filter(|_| !log.passes_for_spare(record, offset));
                let len = len.ok_or(VarStoreError::InvalidArgument)?;
                let end = offset.checked_add(len).filter(|&end| end <= size);
                end.ok_or(VarStoreError::StoreFull)
            })
            .inspect_err(|_| {
                log::error!("The variables cannot be written back; refusing to rewrite the store")
            })?;

        log::warn!("No room for a spare copy of the variable store; rewriting it in place");
        let result = log.clear().and_then(|()| {
            live.iter()
                .try_for_each(|record| log.append(record, Overflow::Allow))
        });
        if result.is_err() {
            log::error!("Rewriting the variable store failed; it takes no more writes");
            if let Self::Log(log) = core::mem::replace(self, Self::Lost(None)) {
                *self = Self::Lost(Some(log.into_media()));
            }
        }
        Ok(result?)
    }

    /// Delete a variable from storage.
    fn delete(
        &mut self,
        guid: &r_efi::efi::Guid,
        name: &[u16],
        attributes: u32,
        timestamp: Option<VariableTimestamp>,
    ) -> Result<(), VarStoreError> {
        if timestamp.is_some() {
            // An active zero-length authenticated record is invisible to coreboot's
            // variable reader but retains the verified deletion replay floor.
            return self.write(guid, name, attributes, &[], timestamp, Overflow::Allow);
        }
        Ok(self.log()?.retire(&edk2::guid_to_bytes(guid), name)?)
    }
}

/// Read the name and data of a record, unless it is damaged.
fn read_record(log: &mut VariableLog<Medium>, record: &varlog::Record) -> Option<edk2::FvVariable> {
    if record.attributes == u32::MAX {
        return None;
    }
    let mut name = alloc::vec![0; record.name_size as usize];
    let mut data = alloc::vec![0; record.data_size as usize];
    log.read(record.name_offset(), &mut name).ok()?;
    // Some flash backends reject even an empty read at the end of their mapping.
    if !data.is_empty() {
        log.read(record.data_offset(), &mut data).ok()?;
    }
    Some(edk2::FvVariable {
        guid: record.guid,
        name: edk2::name_from_bytes(&name),
        attributes: record.attributes,
        data,
        timestamp: Some(edk2::timestamp_from_wire(record.timestamp)),
    })
}

fn preflight_non_auth_migration(
    storage_size: u32,
    live: &[&edk2::FvVariable],
) -> Result<u32, VarStoreError> {
    live.iter()
        .try_fold(edk2::VARIABLE_DATA_OFFSET, |offset, variable| {
            offset.checked_add(varlog::record_size(&variable.name, &variable.data)?)
        })
        .filter(|&end| end <= storage_size)
        .ok_or(VarStoreError::StoreFull)
}

/// Import the live variables of an opened store into the runtime image.
fn import_variables(records: &[edk2::FvVariable]) -> Result<(), VarStoreError> {
    let active_vars = live_records(records);

    let client = crate::efi::runtime_image::installed().ok_or(VarStoreError::NotInitialized)?;
    for variable in &active_vars {
        let name_len = ucs2_len(&variable.name);
        if name_len == 0
            || name_len > crabefi_runtime_abi::MAX_VARIABLE_NAME_LEN
            || variable.data.len() > crabefi_runtime_abi::MAX_VARIABLE_DATA_SIZE
        {
            return Err(VarStoreError::DataTooLarge);
        }
        let timestamp = variable.timestamp.unwrap_or_default();
        client
            .import_variable(&crabefi_runtime_abi::VariableImport {
                name_address: variable.name.as_ptr() as u64,
                name_len: u32::try_from(name_len).map_err(|_| VarStoreError::DataTooLarge)?,
                attributes: variable.attributes,
                guid: variable.guid,
                data_address: variable.data.as_ptr() as u64,
                data_len: u32::try_from(variable.data.len())
                    .map_err(|_| VarStoreError::DataTooLarge)?,
                timestamp_valid: u32::from(variable.timestamp.is_some()),
                timestamp,
            })
            .map_err(|_| VarStoreError::StoreFull)?;
    }

    log::info!(
        "Imported {} variables into runtime image",
        active_vars.len()
    );
    Ok(())
}

/// The visible value of each variable: the last VAR_ADDED record for each
/// GUID and name. A write commits its new record before retiring the old one,
/// so after a power loss between the two the newer record wins.
fn live_records(records: &[edk2::FvVariable]) -> Vec<&edk2::FvVariable> {
    let mut live: Vec<&edk2::FvVariable> = Vec::new();
    for record in records {
        live.retain(|existing| {
            !(existing.guid == record.guid && edk2::name_matches(&existing.name, &record.name))
        });
        live.push(record);
    }
    live
}

/// Get the latest durable authenticated timestamp, including deletion floors.
pub fn get_variable_timestamp(guid: &r_efi::efi::Guid, name: &[u16]) -> Option<VariableTimestamp> {
    try_get_variable_timestamp(guid, name).ok().flatten()
}

/// Unlike the compatibility accessor, distinguish absent authentication
/// history from an unreadable store. Consent preflight must fail closed.
/// Without an open store, as after ExitBootServices, this is an error.
pub fn try_get_variable_timestamp(
    guid: &r_efi::efi::Guid,
    name: &[u16],
) -> Result<Option<VariableTimestamp>, VarStoreError> {
    with_store(|store| {
        if matches!(store, VarStore::Unauthenticated { .. }) {
            return Ok(None);
        }
        // The checked walk covers read failures and malformed records alike:
        // a truncated history is a storage failure, never "no history".
        let variables = store
            .records_checked()
            .ok_or(VarStoreError::StorageFailure)?;
        let guid = edk2::guid_to_bytes(guid);
        Ok(latest_matching_timestamp(&variables, &guid, name))
    })?
}

fn latest_matching_timestamp(
    variables: &[edk2::FvVariable],
    guid: &[u8; 16],
    name: &[u16],
) -> Option<VariableTimestamp> {
    // The floor is the maximum, not the last record: append order is only
    // chronological while every writer behaved, and an out-of-order record
    // must never lower the replay floor.
    variables
        .iter()
        .filter(|variable| variable.guid == *guid && edk2::name_matches(&variable.name, name))
        .filter_map(|variable| variable.timestamp)
        .reduce(|latest, candidate| {
            if edk2::timestamp_to_wire(candidate).is_after(&edk2::timestamp_to_wire(latest)) {
                candidate
            } else {
                latest
            }
        })
}

fn variable_name_for_log(name: &[u16]) -> alloc::string::String {
    name[..ucs2_len(name)]
        .iter()
        .map(|&ch| char::from_u32(ch as u32).unwrap_or('?'))
        .collect()
}

/// Write a variable. See [`VarStore::write`].
pub(crate) fn write_variable_to_storage_internal(
    guid: &r_efi::efi::Guid,
    name: &[u16],
    attributes: u32,
    data: &[u8],
    timestamp: Option<VariableTimestamp>,
) -> Result<(), VarStoreError> {
    with_store(|store| store.write(guid, name, attributes, data, timestamp, Overflow::Allow))?
}

/// Delete a variable. See [`VarStore::delete`].
pub(crate) fn write_variable_deletion_internal(
    guid: &r_efi::efi::Guid,
    name: &[u16],
    attributes: u32,
    timestamp: Option<VariableTimestamp>,
) -> Result<(), VarStoreError> {
    with_store(|store| store.delete(guid, name, attributes, timestamp))?
}

/// Check whether the initialized store accepts durable authenticated writes.
pub fn is_varstore_writable() -> bool {
    with_store(|store| store.is_writable()).unwrap_or(false)
}

/// Durably write a firmware-private value, then import it through the
/// privileged pre-boot runtime-image interface.
///
/// Pass [`Overflow::Refuse`] for data that may be dropped: the write then fails
/// with `StoreFull` rather than fill the store so far that it has no room for
/// its spare copy.
pub(crate) fn persist_firmware_variable(
    guid: &r_efi::efi::Guid,
    name: &[u16],
    attributes: u32,
    data: &[u8],
    overflow: Overflow,
) -> Result<(), VarStoreError> {
    #[cfg(target_arch = "x86_64")]
    if crate::efi::payload_mm::active() {
        return match crate::efi::payload_mm::set_firmware_variable(guid, name, attributes, data) {
            r_efi::efi::Status::SUCCESS => Ok(()),
            r_efi::efi::Status::OUT_OF_RESOURCES => Err(VarStoreError::StoreFull),
            r_efi::efi::Status::ACCESS_DENIED => Err(VarStoreError::WriteProtected),
            _ => Err(VarStoreError::StorageFailure),
        };
    }
    let name = TerminatedName::new(name).ok_or(VarStoreError::InvalidArgument)?;
    if data.len() > crabefi_runtime_abi::MAX_VARIABLE_DATA_SIZE {
        return Err(VarStoreError::DataTooLarge);
    }
    let data_len = u32::try_from(data.len()).map_err(|_| VarStoreError::DataTooLarge)?;
    let name_len =
        u32::try_from(name.as_units().len()).map_err(|_| VarStoreError::InvalidArgument)?;
    with_store(|store| store.write(guid, name.with_nul(), attributes, data, None, overflow))??;

    let client = crate::efi::runtime_image::installed().ok_or(VarStoreError::NotInitialized)?;
    client
        .import_variable(&crabefi_runtime_abi::VariableImport {
            name_address: name.as_units().as_ptr() as u64,
            name_len,
            attributes,
            guid: edk2::guid_to_bytes(guid),
            data_address: data.as_ptr() as u64,
            data_len,
            timestamp_valid: 0,
            timestamp: VariableTimestamp::default(),
        })
        .map_err(|status| match status {
            r_efi::efi::Status::OUT_OF_RESOURCES => VarStoreError::StoreFull,
            _ => VarStoreError::InvalidArgument,
        })
}

#[cfg(test)]
#[path = "power_loss_tests.rs"]
mod power_loss_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn variable(timestamp: u16, data: Vec<u8>) -> edk2::FvVariable {
        edk2::FvVariable {
            guid: [0x5a; 16],
            name: vec![b'T' as u16, 0],
            attributes: 7,
            data,
            timestamp: Some(VariableTimestamp {
                year: timestamp,
                month: 1,
                day: 1,
                ..VariableTimestamp::default()
            }),
        }
    }

    #[test]
    fn timestamp_floor_is_the_maximum_not_the_last_record() {
        // An out-of-order append (e.g. a write issued while the floor was
        // misread) must not lower the floor for later preflight checks.
        let variables = vec![variable(2030, vec![1]), variable(2025, vec![])];
        assert_eq!(
            latest_matching_timestamp(&variables, &[0x5a; 16], &[b'T' as u16]).map(|t| t.year),
            Some(2030)
        );
    }

    #[test]
    fn timestamp_keeps_active_authenticated_deletion_floor() {
        let variables = vec![variable(2024, vec![1]), variable(2027, Vec::new())];
        assert_eq!(
            latest_matching_timestamp(&variables, &[0x5a; 16], &[b'T' as u16])
                .map(|timestamp| timestamp.year),
            Some(2027)
        );
    }

    #[test]
    fn expanded_legacy_migration_is_preflighted_without_flash_mutation() {
        let storage_size = 256;
        let data_size = storage_size - edk2::VARIABLE_DATA_OFFSET;
        let variable = variable(0, vec![0xa5; 100]);
        // The legacy 32-byte header fits, while the 60-byte authenticated
        // record does not. Preflight fails before migration has any write path.
        let legacy_size = 32 + variable.name.len() * 2 + variable.data.len();
        assert!(legacy_size <= data_size as usize);
        assert_eq!(
            preflight_non_auth_migration(storage_size, &[&variable]),
            Err(VarStoreError::StoreFull)
        );
    }
}
