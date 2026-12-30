//! Who owns the variables that outlast a reset.
//!
//! One owner has them from the first import until the machine is off. Writes
//! reach it through SetVariable of the runtime image, as whole requests: an
//! owner on the other side of a privilege boundary checks them itself.
//!
//! [`VariableOwner`] is the rest, what only the boot firmware may ask of it.

use crabefi_efi_types::varstore::log::Overflow;
#[cfg(feature = "secure-boot")]
use crabefi_runtime_abi::VariableTimestamp;
use r_efi::efi::Guid;
#[cfg(target_arch = "x86_64")]
use r_efi::efi::Status;

use super::{VarStoreError, persistence};
use crate::cell::LocalCell;

pub(crate) trait VariableOwner: Sync {
    /// Durably write and publish a variable of the firmware, which SetVariable
    /// protects from everyone.
    ///
    /// `overflow` is for a store that only the boot firmware writes. One that is
    /// also written while an OS runs always refuses.
    fn write_firmware_variable(
        &self,
        guid: &Guid,
        name: &[u16],
        attributes: u32,
        data: &[u8],
        overflow: Overflow,
    ) -> Result<(), VarStoreError>;

    /// The timestamp that a newer authenticated write of the variable has to
    /// exceed. A deleted variable has one, too.
    #[cfg(feature = "secure-boot")]
    fn timestamp(
        &self,
        guid: &Guid,
        name: &[u16],
    ) -> Result<Option<VariableTimestamp>, VarStoreError>;

    /// Whether the OS can write lasting variables without the retained journal.
    fn serves_os(&self) -> bool;
}

static OWNER: LocalCell<&'static dyn VariableOwner> = LocalCell::new(&BootFirmware);

pub(crate) fn owner() -> &'static dyn VariableOwner {
    OWNER.get()
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn set_owner(owner: &'static dyn VariableOwner) {
    OWNER.set(owner);
}

/// This firmware, until ExitBootServices, with the backend of the platform. A
/// journal bridges the time until the next boot.
pub(crate) struct BootFirmware;

impl VariableOwner for BootFirmware {
    fn write_firmware_variable(
        &self,
        guid: &Guid,
        name: &[u16],
        attributes: u32,
        data: &[u8],
        overflow: Overflow,
    ) -> Result<(), VarStoreError> {
        persistence::persist_firmware_variable(guid, name, attributes, data, overflow)
    }

    #[cfg(feature = "secure-boot")]
    fn timestamp(
        &self,
        guid: &Guid,
        name: &[u16],
    ) -> Result<Option<VariableTimestamp>, VarStoreError> {
        persistence::try_get_variable_timestamp(guid, name)
    }

    fn serves_os(&self) -> bool {
        false
    }
}

#[cfg(target_arch = "x86_64")]
fn write_error(status: Status) -> VarStoreError {
    match status {
        Status::OUT_OF_RESOURCES => VarStoreError::StoreFull,
        Status::ACCESS_DENIED => VarStoreError::WriteProtected,
        Status::INVALID_PARAMETER => VarStoreError::InvalidArgument,
        _ => VarStoreError::StorageFailure,
    }
}

/// The payload MM image in SMM, which checks every request itself.
#[cfg(target_arch = "x86_64")]
pub(crate) struct PayloadMm;

#[cfg(target_arch = "x86_64")]
impl VariableOwner for PayloadMm {
    fn write_firmware_variable(
        &self,
        guid: &Guid,
        name: &[u16],
        attributes: u32,
        data: &[u8],
        _overflow: Overflow,
    ) -> Result<(), VarStoreError> {
        match crate::efi::payload_mm::set_firmware_variable(guid, name, attributes, data) {
            Status::SUCCESS => Ok(()),
            status => Err(write_error(status)),
        }
    }

    #[cfg(feature = "secure-boot")]
    fn timestamp(
        &self,
        guid: &Guid,
        name: &[u16],
    ) -> Result<Option<VariableTimestamp>, VarStoreError> {
        crate::efi::payload_mm::auth_timestamp(guid, name)
            .map(|found| {
                found.map(|bytes| super::edk2::timestamp_from_wire(zerocopy::transmute!(bytes)))
            })
            .map_err(|_| VarStoreError::StorageFailure)
    }

    fn serves_os(&self) -> bool {
        true
    }
}
