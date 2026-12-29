#[cfg(feature = "secure-boot")]
use crabefi_efi_types::authentication::EfiTime;
#[cfg(feature = "secure-boot")]
use crabefi_runtime_abi::VariableTimestamp;
pub use r_efi::efi::*;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VariableAttributes: u32 {
        const NON_VOLATILE = VARIABLE_NON_VOLATILE;
        const BOOTSERVICE_ACCESS = VARIABLE_BOOTSERVICE_ACCESS;
        const RUNTIME_ACCESS = VARIABLE_RUNTIME_ACCESS;
        const HARDWARE_ERROR_RECORD = VARIABLE_HARDWARE_ERROR_RECORD;
        const AUTHENTICATED_WRITE_ACCESS = VARIABLE_AUTHENTICATED_WRITE_ACCESS;
        const TIME_BASED_AUTHENTICATED_WRITE_ACCESS =
            VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
        const APPEND_WRITE = VARIABLE_APPEND_WRITE;
    }
}

pub fn status(result: Result<(), Status>) -> Status {
    match result {
        Ok(()) => Status::SUCCESS,
        Err(status) => status,
    }
}

#[cfg(feature = "secure-boot")]
pub fn efi_time_from_timestamp(value: VariableTimestamp) -> EfiTime {
    EfiTime {
        year: value.year,
        month: value.month,
        day: value.day,
        hour: value.hour,
        minute: value.minute,
        second: value.second,
        pad1: value.pad1,
        nanosecond: value.nanosecond,
        timezone: value.timezone,
        daylight: value.daylight,
        pad2: value.pad2,
    }
}

#[cfg(feature = "secure-boot")]
pub fn timestamp_from_efi_time(value: EfiTime) -> VariableTimestamp {
    VariableTimestamp {
        year: value.year,
        month: value.month,
        day: value.day,
        hour: value.hour,
        minute: value.minute,
        second: value.second,
        pad1: value.pad1,
        nanosecond: value.nanosecond,
        timezone: value.timezone,
        daylight: value.daylight,
        pad2: value.pad2,
    }
}
