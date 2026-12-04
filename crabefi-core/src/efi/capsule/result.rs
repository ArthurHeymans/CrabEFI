//! Capsule Result Variable Generation
//!
//! After capsule application, the firmware records the result in EFI variables
//! so the OS can query what happened.
//!
//! # Variable Format
//!
//! Result variables are named `Capsule####` (where #### is a hex index) under
//! the `EFI_CAPSULE_REPORT_GUID` namespace.
//!
//! # References
//!
//! - UEFI Specification 2.10, Section 8.5.5 — Capsule Result Variable

use crabefi_runtime_abi::capsule::ESRT_LAST_ATTEMPT_VARIABLE_NAME;
use r_efi::efi::Guid;
use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// On-wire `EFI_CAPSULE_RESULT_VARIABLE_HEADER` layout (44 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawCapsuleResultVariableHeader {
    variable_total_size: U32,
    reserved: U32,
    capsule_guid: [u8; 16],
    capsule_processed: [u8; 16],
    capsule_status: U32,
}

/// On-wire ESRT last-attempt persistence record (12 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawLastAttemptRecord {
    record_version: U32,
    capsule_version: U32,
    status: U32,
}

/// EFI Capsule Report GUID (vendor GUID for Capsule#### variables).
pub const EFI_CAPSULE_REPORT_GUID: Guid = Guid::from_fields(
    0x39B68C46,
    0xF7FB,
    0x441B,
    0xB6,
    0xEC,
    &[0x16, 0xB0, 0xF6, 0x98, 0x21, 0xF3],
);

const LAST_ATTEMPT_RECORD_VERSION: u32 = 1;

/// Capsule application result status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CapsuleResultStatus {
    /// Capsule was applied successfully.
    Success = 0,
    /// Generic error.
    Error = 1,
    /// Authentication / signature verification failed.
    ErrorAuthFailed = 2,
    /// Invalid capsule image.
    ErrorInvalidImage = 3,
    /// Capsule type not supported.
    ErrorUnsupported = 4,
    /// Flash write operation failed.
    ErrorFlashWriteFailed = 5,
    /// Firmware version is below the lowest supported version.
    ErrorVersionTooLow = 6,
}

/// Result of a capsule application attempt.
#[derive(Debug, Clone)]
pub struct CapsuleResult {
    /// Overall status.
    pub status: CapsuleResultStatus,
    /// Firmware version that was attempted (from the capsule).
    pub capsule_version: u32,
    /// Whether this attempt targeted the firmware resource advertised by ESRT.
    pub(crate) updates_esrt: bool,
}

impl CapsuleResult {
    /// Create a success result.
    pub fn success(version: u32) -> Self {
        Self {
            status: CapsuleResultStatus::Success,
            capsule_version: version,
            updates_esrt: true,
        }
    }

    /// Create a failure result for the ESRT firmware resource.
    pub fn failure(status: CapsuleResultStatus, version: u32) -> Self {
        Self {
            status,
            capsule_version: version,
            updates_esrt: true,
        }
    }

    /// Create a capsule report that must not change firmware-resource state.
    #[cfg(any(feature = "capsule-update", test))]
    pub(crate) fn report_only(status: CapsuleResultStatus) -> Self {
        Self {
            status,
            capsule_version: 0,
            updates_esrt: false,
        }
    }
}

/// Record a capsule result as an EFI variable.
///
/// Creates or updates a `Capsule####` variable in the capsule report
/// namespace. The variable contains a serialized result header.
///
/// # Arguments
///
/// - `index`: The capsule index (0, 1, 2, ...).
/// - `result`: The capsule application result.
pub fn record_capsule_result(index: usize, result: &CapsuleResult) {
    use crate::efi::runtime_image::client::variables;

    // Build variable name: "Capsule####" in UTF-16
    let name_str = alloc::format!("Capsule{:04X}", index);
    let mut name_u16: alloc::vec::Vec<u16> = name_str.encode_utf16().collect();
    name_u16.push(0); // null terminator

    // Build the result variable data (EFI_CAPSULE_RESULT_VARIABLE_HEADER).
    let header = RawCapsuleResultVariableHeader {
        variable_total_size: U32::new(core::mem::size_of::<RawCapsuleResultVariableHeader>() as u32),
        reserved: U32::new(0),
        capsule_guid: [0; 16],
        capsule_processed: [0; 16],
        capsule_status: U32::new(result.status as u32),
    };

    // Attributes: NV + BS + RT
    let attributes = 0x07u32; // NV | BS | RT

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
        if let Err(error) = crate::efi::varstore::persistence::persist_firmware_variable(
            &EFI_CAPSULE_REPORT_GUID,
            ESRT_LAST_ATTEMPT_VARIABLE_NAME,
            attributes,
            &attempt,
        ) {
            log::warn!("Failed to persist ESRT last-attempt state: {:?}", error);
        }
    }
}

/// Record a failed or rolled back update in the ESRT last-attempt state.
#[cfg(feature = "capsule-update")]
pub(crate) fn record_last_attempt(version: u32, status: CapsuleResultStatus) {
    let attempt = encode_last_attempt(&CapsuleResult::failure(status, version));
    if let Err(error) = crate::efi::varstore::persistence::persist_firmware_variable(
        &EFI_CAPSULE_REPORT_GUID,
        ESRT_LAST_ATTEMPT_VARIABLE_NAME,
        0x07, // NV | BS | RT
        &attempt,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsule_report_guid_matches_runtime_protection_policy() {
        assert_eq!(
            EFI_CAPSULE_REPORT_GUID.as_bytes(),
            &crabefi_runtime_abi::capsule::CAPSULE_REPORT_VARIABLE_GUID
        );
    }

    #[test]
    fn non_firmware_capsule_reports_do_not_update_esrt() {
        let result = CapsuleResult::report_only(CapsuleResultStatus::Success);
        assert!(!result.updates_esrt);
        assert_eq!(result.capsule_version, 0);
    }

    #[test]
    fn last_attempt_record_matches_persisted_bytes_and_rejects_invalid_records() {
        // CrabEFI record v1: LE format version, attempted version, status.
        let golden = [1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 5, 0, 0, 0];
        assert_eq!(
            encode_last_attempt(&CapsuleResult::failure(
                CapsuleResultStatus::ErrorFlashWriteFailed,
                0x1234_5678,
            )),
            golden
        );
        assert_eq!(
            decode_last_attempt(&golden),
            Some((0x1234_5678, CapsuleResultStatus::ErrorFlashWriteFailed))
        );
        let mut unknown_status = golden;
        unknown_status[8] = 7;
        assert_eq!(decode_last_attempt(&unknown_status), None);
        let mut unknown_version = golden;
        unknown_version[0] = 2;
        assert_eq!(decode_last_attempt(&unknown_version), None);
        for status in [
            CapsuleResultStatus::Success,
            CapsuleResultStatus::Error,
            CapsuleResultStatus::ErrorAuthFailed,
            CapsuleResultStatus::ErrorInvalidImage,
            CapsuleResultStatus::ErrorUnsupported,
            CapsuleResultStatus::ErrorFlashWriteFailed,
            CapsuleResultStatus::ErrorVersionTooLow,
        ] {
            let result = CapsuleResult::failure(status, 0x1234_5678);
            assert_eq!(
                decode_last_attempt(&encode_last_attempt(&result)),
                Some((0x1234_5678, status))
            );
        }
        assert_eq!(decode_last_attempt(&[0; 12]), None);
        assert_eq!(decode_last_attempt(&[0; 11]), None);
    }
}
