//! The variables in flash, for whoever owns them: the runtime image with the
//! platform's flash, or payload MM.

use crabefi_efi_types::varstore::log::{self, Media, NewRecord, Overflow, VariableLog};
use crabefi_runtime_abi::{
    MAX_VARIABLE_NAME_LEN, TerminatedName, VariableTimestamp, capsule, event_log,
};
use zerocopy::IntoBytes;

use crate::{
    efi, services,
    store::{VariableStore, VariableTransaction},
};

pub struct FlashStore<M>(VariableLog<M>);

pub fn status<E>(error: log::Error<E>) -> efi::Status {
    match error {
        log::Error::Full => efi::Status::OUT_OF_RESOURCES,
        log::Error::Invalid => efi::Status::INVALID_PARAMETER,
        log::Error::Media(_) => efi::Status::DEVICE_ERROR,
        log::Error::Corrupt | log::Error::Unauthenticated => efi::Status::VOLUME_CORRUPTED,
    }
}

impl<M: Media> FlashStore<M> {
    /// Open the store, or format blank flash.
    ///
    /// Its owner is the only authority for the variables, so this refuses a
    /// store that may lack some.
    pub fn open(media: M, size: u32, erase_block: u32) -> Result<Self, efi::Status> {
        let mut log = VariableLog::open(media, size, erase_block).map_err(status)?;
        log.check().map_err(status)?;
        Ok(Self(log))
    }

    pub fn media(&mut self) -> &mut M {
        self.0.media()
    }

    pub fn load(
        &mut self,
        store: &mut VariableStore,
        transaction: &mut VariableTransaction,
    ) -> Result<(), efi::Status> {
        let mut next = self.0.next_live(None).map_err(status)?;
        while let Some(record) = next {
            let mut name = [0; MAX_VARIABLE_NAME_LEN + 1];
            let name = name
                .get_mut(..record.name_size as usize / size_of::<u16>())
                .filter(|name| size_of_val(*name) == record.name_size as usize)
                .ok_or(efi::Status::VOLUME_CORRUPTED)?;
            self.read(record.name_offset(), name.as_mut_bytes())?;
            // The log finds a variable by all of its name: with another NUL,
            // this one could never be replaced.
            let name = match name.split_last() {
                Some((0, name)) if !name.is_empty() && !name.contains(&0) => name,
                _ => return Err(efi::Status::VOLUME_CORRUPTED),
            };
            let data = transaction
                .data_mut(record.data_size as usize)
                .ok_or(efi::Status::VOLUME_CORRUPTED)?;
            self.read(record.data_offset(), data)?;
            store
                .import_staged(
                    transaction,
                    record.guid,
                    name,
                    efi::VariableAttributes::from_bits_retain(record.attributes),
                    record.data_size as usize,
                    Some(efi::timestamp_from_efi_time(record.timestamp)),
                )
                .map_err(|status| match status {
                    efi::Status::OUT_OF_RESOURCES => status,
                    // A record that no write leaves behind. The reason would
                    // read as if there were no store.
                    _ => efi::Status::VOLUME_CORRUPTED,
                })?;
            next = self.0.next_live(Some(&record)).map_err(status)?;
        }
        store.refresh_policy();
        Ok(())
    }

    fn read(&mut self, offset: u32, buffer: &mut [u8]) -> Result<(), efi::Status> {
        if buffer.is_empty() {
            return Ok(());
        }
        self.0
            .read(offset, buffer)
            .map_err(|_| efi::Status::DEVICE_ERROR)
    }

    /// Commit a value. `name` has no NUL.
    ///
    /// The OS may lose power at any time, so this never fills the store so far
    /// that it could not be compacted safely.
    pub fn write(
        &mut self,
        guid: &[u8; 16],
        name: &[u16],
        attributes: u32,
        data: &[u8],
        timestamp: Option<VariableTimestamp>,
    ) -> Result<(), efi::Status> {
        let name = TerminatedName::new(name).ok_or(efi::Status::INVALID_PARAMETER)?;
        let record = NewRecord {
            guid,
            name: name.with_nul(),
            attributes,
            data,
            timestamp: efi::efi_time_from_timestamp(timestamp.unwrap_or_default()),
        };
        self.0.append(&record, Overflow::Refuse).map_err(status)
    }

    /// Commit and publish a variable that belongs to the firmware, which
    /// SetVariable protects from everyone.
    pub fn write_firmware_variable(
        &mut self,
        store: &mut VariableStore,
        transaction: &mut VariableTransaction,
        guid: &[u8; 16],
        name: &[u16],
        attributes: u32,
        data: &[u8],
    ) -> Result<(), efi::Status> {
        const SPECIAL: u32 =
            efi::VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS | efi::VARIABLE_APPEND_WRITE;
        if !firmware_owned(guid, name) || attributes & SPECIAL != 0 {
            return Err(efi::Status::ACCESS_DENIED);
        }
        // `store` takes that for a deletion, the flash for a value.
        if data.is_empty() {
            return Err(efi::Status::INVALID_PARAMETER);
        }
        // First make sure that `store` can hold it: a record in flash that does
        // not fit keeps the next boot from loading any.
        let flags = efi::VariableAttributes::from_bits_retain(attributes);
        let mut prepared = store.prepare(*guid, name, flags, data.len())?;
        store.stage(transaction, &mut prepared, data, false)?;
        self.write(guid, name, attributes, data, None)?;
        store.commit(transaction, prepared, name)
    }

    /// Commit a deletion. With a timestamp it leaves an empty record, which
    /// keeps older authenticated writes from being replayed.
    pub fn delete(
        &mut self,
        guid: &[u8; 16],
        name: &[u16],
        attributes: u32,
        timestamp: Option<VariableTimestamp>,
    ) -> Result<(), efi::Status> {
        if timestamp.is_some() {
            return self.write(guid, name, attributes, &[], timestamp);
        }
        let name = TerminatedName::new(name).ok_or(efi::Status::INVALID_PARAMETER)?;
        self.0.retire(guid, name.with_nul()).map_err(status)
    }
}

/// The variables that only the firmware writes: its ESRT status, its event log,
/// and its capsule staging reservation. Everything else, Secure Boot keys and
/// signer bindings included, only changes through the verified services.
fn firmware_owned(guid: &[u8; 16], name: &[u16]) -> bool {
    capsule::is_esrt_last_attempt_variable(guid, name)
        || event_log::is_event_log_variable(guid, name)
        || services::is_capsule_staging_variable(guid, name)
}
