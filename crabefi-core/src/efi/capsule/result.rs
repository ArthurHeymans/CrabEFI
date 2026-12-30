use crabefi_efi_types::varstore::log::Overflow;
use crabefi_runtime_abi::capsule::ESRT_LAST_ATTEMPT_VARIABLE_NAME;
use r_efi::efi::Guid;
use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawCapsuleResultVariableHeader {
    variable_total_size: U32,
    reserved: U32,
    capsule_guid: [u8; 16],
    capsule_processed: [u8; 16],
    capsule_status: U32,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawLastAttemptRecord {
    record_version: U32,
    capsule_version: U32,
    status: U32,
}

pub const EFI_CAPSULE_REPORT_GUID: Guid =
    Guid::from_bytes(&crabefi_runtime_abi::capsule::CAPSULE_REPORT_VARIABLE_GUID);

const LAST_ATTEMPT_RECORD_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CapsuleResultStatus {
    Success = 0,
    Error = 1,
    ErrorAuthFailed = 2,
    ErrorInvalidImage = 3,
    ErrorUnsupported = 4,
    ErrorFlashWriteFailed = 5,
    ErrorVersionTooLow = 6,
}

#[derive(Debug, Clone)]
pub struct CapsuleResult {
    pub status: CapsuleResultStatus,
    pub capsule_version: u32,
    pub(crate) updates_esrt: bool,
}

impl CapsuleResult {
    pub fn success(version: u32) -> Self {
        Self {
            status: CapsuleResultStatus::Success,
            capsule_version: version,
            updates_esrt: true,
        }
    }

    pub fn failure(status: CapsuleResultStatus, version: u32) -> Self {
        Self {
            status,
            capsule_version: version,
            updates_esrt: true,
        }
    }

    #[cfg(feature = "capsule-update")]
    pub(crate) fn report_only(status: CapsuleResultStatus) -> Self {
        Self {
            status,
            capsule_version: 0,
            updates_esrt: false,
        }
    }
}

pub fn record_capsule_result(index: usize, result: &CapsuleResult) {
    use crate::efi::runtime_image::client::variables;

    let name_str = alloc::format!("Capsule{:04X}", index);
    let mut name_u16: alloc::vec::Vec<u16> = name_str.encode_utf16().collect();
    name_u16.push(0);

    let header = RawCapsuleResultVariableHeader {
        variable_total_size: U32::new(core::mem::size_of::<RawCapsuleResultVariableHeader>() as u32),
        reserved: U32::new(0),
        capsule_guid: [0; 16],
        capsule_processed: [0; 16],
        capsule_status: U32::new(result.status as u32),
    };

    let attributes = 0x07u32;

    let status = variables::set(
        &EFI_CAPSULE_REPORT_GUID,
        &name_u16,
        attributes,
        header.as_bytes(),
    );
    if status == r_efi::efi::Status::SUCCESS {
        log::info!(
            "Recorded capsule result: {} -> {:?}",
            name_str,
            result.status
        );
    } else {
        log::warn!(
            "Failed to record capsule result for index {}: {:?}",
            index,
            status
        );
    }

    if result.updates_esrt {
        let attempt = encode_last_attempt(result);
        if let Err(error) = crate::efi::varstore::owner::owner().write_firmware_variable(
            &EFI_CAPSULE_REPORT_GUID,
            ESRT_LAST_ATTEMPT_VARIABLE_NAME,
            attributes,
            &attempt,
            Overflow::Allow,
        ) {
            log::warn!("Failed to persist ESRT last-attempt state: {:?}", error);
        }
    }
}

#[cfg(feature = "capsule-update")]
pub(crate) fn record_last_attempt(version: u32, status: CapsuleResultStatus) {
    let attempt = encode_last_attempt(&CapsuleResult::failure(status, version));
    if let Err(error) = crate::efi::varstore::owner::owner().write_firmware_variable(
        &EFI_CAPSULE_REPORT_GUID,
        ESRT_LAST_ATTEMPT_VARIABLE_NAME,
        0x07,
        &attempt,
        Overflow::Allow,
    ) {
        log::warn!("Failed to persist ESRT last-attempt state: {:?}", error);
    }
}

fn encode_last_attempt(result: &CapsuleResult) -> [u8; 12] {
    let raw = RawLastAttemptRecord {
        record_version: U32::new(LAST_ATTEMPT_RECORD_VERSION),
        capsule_version: U32::new(result.capsule_version),
        status: U32::new(result.status as u32),
    };
    raw.as_bytes().try_into().unwrap()
}

fn decode_last_attempt(record: &[u8]) -> Option<(u32, CapsuleResultStatus)> {
    let raw = RawLastAttemptRecord::ref_from_bytes(record).ok()?;
    if raw.record_version.get() != LAST_ATTEMPT_RECORD_VERSION {
        return None;
    }
    let version = raw.capsule_version.get();
    let status = match raw.status.get() {
        0 => CapsuleResultStatus::Success,
        1 => CapsuleResultStatus::Error,
        2 => CapsuleResultStatus::ErrorAuthFailed,
        3 => CapsuleResultStatus::ErrorInvalidImage,
        4 => CapsuleResultStatus::ErrorUnsupported,
        5 => CapsuleResultStatus::ErrorFlashWriteFailed,
        6 => CapsuleResultStatus::ErrorVersionTooLow,
        _ => return None,
    };
    Some((version, status))
}

pub(crate) fn load_last_attempt() -> Option<(u32, CapsuleResultStatus)> {
    let (_, record) = crate::efi::runtime_image::client::variables::get(
        &EFI_CAPSULE_REPORT_GUID,
        ESRT_LAST_ATTEMPT_VARIABLE_NAME,
    )?;
    decode_last_attempt(&record)
}
