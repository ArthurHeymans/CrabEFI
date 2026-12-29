use crabefi_efi_types::varstore::log::Overflow;
use crabefi_runtime_abi::VariableTimestamp;
use r_efi::efi::Guid;

use super::VarStoreError;
use crate::platform::VariableStorage;

pub fn init(_source: VariableStorage<'_>) -> Result<(), VarStoreError> {
    Err(VarStoreError::NotInitialized)
}

pub fn is_varstore_writable() -> bool {
    false
}

pub fn get_variable_timestamp(_guid: &Guid, _name: &[u16]) -> Option<VariableTimestamp> {
    None
}

pub fn try_get_variable_timestamp(
    _guid: &Guid,
    _name: &[u16],
) -> Result<Option<VariableTimestamp>, VarStoreError> {
    Err(VarStoreError::NotInitialized)
}

pub(crate) fn persist_firmware_variable(
    _guid: &Guid,
    _name: &[u16],
    _attributes: u32,
    _data: &[u8],
    _overflow: Overflow,
) -> Result<(), VarStoreError> {
    Err(VarStoreError::NotInitialized)
}
