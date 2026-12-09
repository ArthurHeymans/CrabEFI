//! UEFI Secure Boot Authentication
//!
//! This module implements UEFI Authenticated Variable support as defined in the
//! UEFI Specification Chapter 8 (Secure Boot and Driver Signing).
//!
//! # Overview
//!
//! UEFI Secure Boot uses time-based authenticated writes to protect critical
//! security variables:
//!
//! - **PK** (Platform Key): Single certificate that controls who can modify KEK
//! - **KEK** (Key Exchange Key): Certificates that can modify db/dbx
//! - **db** (Signature Database): Allowed signatures for boot images
//! - **dbx** (Forbidden Signature Database): Revoked signatures
//!
//! # Authentication Flow
//!
//! 1. SetVariable is called with `EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS`
//! 2. The variable data is prefixed with `EFI_VARIABLE_AUTHENTICATION_2` header
//! 3. The header contains a PKCS#7 signature and timestamp
//! 4. The signature is verified against the appropriate key database
//! 5. The timestamp must be monotonically increasing
//!
//! # Setup Mode vs User Mode
//!
//! - **Setup Mode**: When PK is empty, authenticated writes skip signature verification
//! - **User Mode**: When PK is enrolled, all authenticated variable writes require valid signatures

#[cfg(any(feature = "secure-boot", feature = "tpm"))]
pub mod authenticode;
#[cfg(feature = "secure-boot")]
pub mod boot;
#[cfg(feature = "pkcs7")]
mod crypto;
#[cfg(feature = "secure-boot")]
pub mod dbx_update;
#[cfg(feature = "secure-boot")]
pub mod enrollment;
#[cfg(feature = "secure-boot")]
pub mod key_files;
#[cfg(feature = "pkcs7")]
pub mod revocation;
#[cfg(feature = "secure-boot")]
mod signature;
#[cfg(feature = "pkcs7")]
pub(crate) mod time;
#[cfg(feature = "secure-boot")]
mod variables;

#[cfg(feature = "pkcs7")]
pub use crypto::*;
#[cfg(feature = "secure-boot")]
pub use signature::*;
#[cfg(feature = "secure-boot")]
pub use variables::*;

#[cfg(feature = "secure-boot")]
use crabefi_efi_types::secure_boot::{
    EFI_GLOBAL_VARIABLE_GUID, SECURE_BOOT_ENABLE_NAME, SECURE_BOOT_NAME, SETUP_MODE_NAME,
};
#[cfg(feature = "secure-boot")]
use r_efi::efi::Guid;

// ============================================================================
// Disk Search Helpers
// ============================================================================

/// Call `f` on every storage device until it returns `Some`.
///
/// `f` receives the disk and a short description of its type.
pub(crate) fn search_all_disks<T>(
    mut f: impl FnMut(&mut dyn crate::drivers::block::BlockDevice, &'static str) -> Option<T>,
) -> Option<T> {
    use crate::drivers::storage;

    storage::devices().iter().find_map(|device| {
        storage::with_disk(device.id, |disk| f(disk, device.id.description()))
            .ok()
            .flatten()
    })
}

// ============================================================================
// Variable Attributes
// ============================================================================

/// Variable attribute flags (UEFI Specification Table 8-1)
pub mod attributes {
    /// Variable is non-volatile (persists across resets)
    pub const NON_VOLATILE: u32 = 0x00000001;

    /// Variable is accessible during Boot Services
    pub const BOOTSERVICE_ACCESS: u32 = 0x00000002;

    /// Variable is accessible at Runtime (after ExitBootServices)
    pub const RUNTIME_ACCESS: u32 = 0x00000004;

    /// Variable contains hardware error record
    pub const HARDWARE_ERROR_RECORD: u32 = 0x00000008;

    /// Variable uses time-based authenticated write access
    /// When set, data must be prefixed with EFI_VARIABLE_AUTHENTICATION_2
    pub const TIME_BASED_AUTHENTICATED_WRITE_ACCESS: u32 = 0x00000020;

    /// Append data to existing variable (for signature databases)
    /// When set with authenticated write, appends signatures instead of replacing
    pub const APPEND_WRITE: u32 = 0x00000040;

    /// Variable is authenticated with a monotonic count (deprecated)
    /// This is the legacy authentication method, superseded by time-based auth
    pub const AUTHENTICATED_WRITE_ACCESS: u32 = 0x00000010;

    /// Combined attributes for typical Secure Boot variables
    pub const SECURE_BOOT_ATTRS: u32 =
        NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS | TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
}

/// WIN_CERTIFICATE revision
pub const WIN_CERT_REVISION: u16 = 0x0200;

/// WIN_CERTIFICATE type for PKCS#7 signed data
pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

/// WIN_CERTIFICATE type for EFI GUID
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

// ============================================================================
// Secure Boot State
// ============================================================================

/// Read the image-owned standard SetupMode variable.
#[cfg(feature = "secure-boot")]
pub fn is_setup_mode() -> bool {
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        SETUP_MODE_NAME,
    )
    .and_then(|(_, data)| data.first().copied())
        != Some(0)
}

/// Read the image-owned standard SecureBoot variable. A read that fails (for
/// example because payload MM did not answer) counts as enforcing: callers
/// must not boot unverified code because the policy could not be read.
#[cfg(feature = "secure-boot")]
pub fn is_secure_boot_enabled() -> bool {
    match crate::efi::runtime_image::client::variables::try_get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        SECURE_BOOT_NAME,
    ) {
        Ok(value) => value.and_then(|(_, data)| data.first().copied()) == Some(1),
        Err(status) => {
            log::error!("Cannot read SecureBoot ({:?}); enforcing", status);
            true
        }
    }
}

/// Whether SecureBoot reads back as 1. Unlike [`is_secure_boot_enabled`], a
/// failed read counts as not enforcing: for checks that must see enforcement
/// confirmed before they let anything run.
#[cfg(feature = "secure-boot")]
pub fn is_secure_boot_enforcing_confirmed() -> bool {
    matches!(
        crate::efi::runtime_image::client::variables::try_get(
            &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
            SECURE_BOOT_NAME,
        ),
        Ok(Some((_, data))) if data.first() == Some(&1)
    )
}

/// Saved user preference, independent of whether a PK is enrolled.
#[cfg(feature = "secure-boot")]
pub fn is_secure_boot_requested() -> bool {
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        SECURE_BOOT_ENABLE_NAME,
    )
    .and_then(|(_, data)| data.first().copied())
        == Some(1)
}

/// Setup UI state: the requested policy is not the effective UEFI status.
///
/// Only the four legal combinations of Setup/User mode and policy are
/// representable: Setup Mode cannot enforce, and User Mode enforces iff
/// Secure Boot is enabled.
#[cfg(feature = "secure-boot")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBootState {
    /// No Platform Key is enrolled; enforcement is always inactive.
    SetupMode { requested: bool },
    /// A Platform Key is enrolled; enforcement follows the UEFI status.
    UserMode { enforcing: bool },
}

#[cfg(feature = "secure-boot")]
impl SecureBootState {
    /// Whether the saved preference requests Secure Boot.
    pub const fn is_requested(self) -> bool {
        match self {
            Self::SetupMode { requested } => requested,
            Self::UserMode { enforcing } => enforcing,
        }
    }

    /// Whether the platform is in Setup Mode (no PK enrolled).
    pub const fn is_setup_mode(self) -> bool {
        matches!(self, Self::SetupMode { .. })
    }

    /// Whether Secure Boot is actively enforcing image verification.
    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::UserMode { enforcing: true })
    }
}

#[cfg(feature = "secure-boot")]
pub fn secure_boot_state() -> SecureBootState {
    // Check enforcement first so variable-read failures (where both
    // `is_secure_boot_enabled()` and `is_setup_mode()` fail closed to `true`)
    // report active enforcement rather than Setup Mode.
    if is_secure_boot_enabled() {
        SecureBootState::UserMode { enforcing: true }
    } else if is_setup_mode() {
        SecureBootState::SetupMode {
            requested: is_secure_boot_requested(),
        }
    } else {
        SecureBootState::UserMode { enforcing: false }
    }
}

/// Toggle the saved preference, including while waiting for PK enrollment.
/// Both setup interfaces use this action rather than toggling enforcement.
#[cfg(feature = "secure-boot")]
pub fn toggle_secure_boot() -> Result<SecureBootState, r_efi::efi::Status> {
    if is_secure_boot_requested() {
        disable_secure_boot()?;
    } else {
        enable_secure_boot()?;
    }
    Ok(secure_boot_state())
}

/// Verify a PE image after refreshing disposable boot-only key caches through
/// the standard Runtime Services GetVariable entry point.
#[cfg(feature = "secure-boot")]
pub fn verify_pe_image_secure_boot(pe_data: &[u8]) -> Result<bool, AuthError> {
    // db and dbx that could not be read must not pass for empty ones: an
    // empty dbx revokes nothing.
    if !boot::refresh_key_databases() {
        return Err(AuthError::AccessDenied);
    }
    authenticode::verify_pe_image_secure_boot(pe_data)
}

/// Log the transition requested by key enrollment.
///
/// The authoritative mode is synthesized by the runtime variable store from
/// the PK variable; there is deliberately no second local state copy.
#[cfg(feature = "secure-boot")]
pub fn enter_user_mode() {
    log::info!("Secure Boot: Entering User Mode");
}

/// Log the transition requested by PK deletion.
#[cfg(feature = "secure-boot")]
pub fn enter_setup_mode() {
    log::info!("Secure Boot: Entering Setup Mode");
}

/// Request Secure Boot. In Setup Mode enforcement stays off until PK enrollment.
#[cfg(feature = "secure-boot")]
pub fn enable_secure_boot() -> Result<(), r_efi::efi::Status> {
    let status = persist_secure_boot_enable_preference(true);
    if status != r_efi::efi::Status::SUCCESS {
        return Err(status);
    }
    if is_secure_boot_enabled() {
        log::info!("Secure Boot: Enabled");
    } else {
        log::info!("Secure Boot: Enabled preference, awaiting PK enrollment");
    }
    Ok(())
}

/// Disable the saved preference and enforcement.
#[cfg(feature = "secure-boot")]
pub fn disable_secure_boot() -> Result<(), r_efi::efi::Status> {
    let status = persist_secure_boot_enable_preference(false);
    if status != r_efi::efi::Status::SUCCESS {
        return Err(status);
    }
    log::info!("Secure Boot: Disabled");
    Ok(())
}

/// Persist the SecureBootEnable preference to non-volatile storage. Only
/// CrabEFI's own setup actions call this; outside Setup Mode the runtime
/// image accepts the write only through the setup authorization scope.
#[cfg(feature = "secure-boot")]
fn persist_secure_boot_enable_preference(enabled: bool) -> r_efi::efi::Status {
    let status = crate::efi::runtime_image::bridge::set_secure_boot_enable_from_setup(enabled);
    if status == r_efi::efi::Status::SUCCESS {
        log::debug!("SecureBootEnable preference persisted: {}", enabled);
    } else {
        log::warn!(
            "Failed to persist SecureBootEnable preference: {:?}",
            status
        );
    }
    status
}

// ============================================================================
// Authentication Error Types
// ============================================================================

/// Errors that can occur during authentication
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// Invalid authentication header
    InvalidHeader,
    /// Invalid timestamp (not monotonically increasing)
    InvalidTimestamp,
    /// The current time is needed but unavailable
    TimeUnavailable,
    /// Signature verification failed
    SignatureVerificationFailed,
    /// No suitable key found in key database
    NoSuitableKey,
    /// Certificate parsing error
    CertificateParseError,
    /// Certificate is not yet valid (current time < notBefore)
    CertificateNotYetValid,
    /// Certificate has expired (current time > notAfter)
    CertificateExpired,
    /// Certificate is not a CA (missing basicConstraints CA:TRUE)
    CertificateNotCA,
    /// Certificate has invalid key usage for the operation
    InvalidKeyUsage,
    /// Invalid variable name for authenticated variable
    InvalidVariableName,
    /// Access denied (wrong key database used)
    AccessDenied,
    /// Secure Boot is disabled, cannot perform authenticated write
    SecureBootDisabled,
    /// Variable is write-protected
    WriteProtected,
    /// Invalid signature list format
    InvalidSignatureList,
    /// Cryptographic operation failed
    CryptoError,
    /// Buffer too small or variable storage exhausted
    BufferTooSmall,
    /// Input exceeds the runtime authentication or variable payload limit
    InputTooLarge,
    /// Certificate has been revoked
    CertificateRevoked,
    /// Certificate chain too deep (exceeded maximum allowed depth)
    ChainTooDeep,
    /// Could not build a valid certificate chain to a trusted root
    ChainBuildingFailed,
    /// Enrollment failed after some key databases were already persisted;
    /// the stored keys no longer match either the old or the reviewed set.
    PartialEnrollment,
    /// Clear-all was interrupted after entering Setup Mode; repair storage
    /// and retry the idempotent physical-presence clear operation.
    PartialKeyClear,
}

/// DER decode failures are certificate-structure errors. Boundaries that
/// need `InvalidHeader` (PKCS#7/SPC framing) map explicitly at their call
/// sites instead of using this impl.
#[cfg(feature = "pkcs7")]
impl From<crabefi_pkcs7::der::DecodeError> for AuthError {
    fn from(_: crabefi_pkcs7::der::DecodeError) -> Self {
        AuthError::CertificateParseError
    }
}

impl From<AuthError> for r_efi::efi::Status {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::InvalidHeader => r_efi::efi::Status::INVALID_PARAMETER,
            AuthError::InvalidTimestamp => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::TimeUnavailable => r_efi::efi::Status::DEVICE_ERROR,
            AuthError::SignatureVerificationFailed => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::NoSuitableKey => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::CertificateParseError => r_efi::efi::Status::INVALID_PARAMETER,
            AuthError::PartialEnrollment | AuthError::PartialKeyClear => {
                r_efi::efi::Status::DEVICE_ERROR
            }
            AuthError::CertificateNotYetValid => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::CertificateExpired => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::CertificateNotCA => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::InvalidKeyUsage => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::InvalidVariableName => r_efi::efi::Status::INVALID_PARAMETER,
            AuthError::AccessDenied => r_efi::efi::Status::ACCESS_DENIED,
            AuthError::SecureBootDisabled => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::WriteProtected => r_efi::efi::Status::WRITE_PROTECTED,
            AuthError::InvalidSignatureList => r_efi::efi::Status::INVALID_PARAMETER,
            AuthError::CryptoError => r_efi::efi::Status::DEVICE_ERROR,
            AuthError::BufferTooSmall => r_efi::efi::Status::BUFFER_TOO_SMALL,
            AuthError::InputTooLarge => r_efi::efi::Status::BAD_BUFFER_SIZE,
            AuthError::CertificateRevoked => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::ChainTooDeep => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::ChainBuildingFailed => r_efi::efi::Status::SECURITY_VIOLATION,
        }
    }
}

/// Secure Boot cannot be enabled when image authentication is omitted.
#[cfg(not(feature = "secure-boot"))]
pub fn is_secure_boot_enabled() -> bool {
    false
}
