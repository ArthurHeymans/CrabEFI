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
#[cfg(feature = "secure-boot")]
mod signature;
#[cfg(feature = "pkcs7")]
pub(crate) mod time;
#[cfg(feature = "secure-boot")]
mod variables;

#[cfg(feature = "pkcs7")]
pub use crypto::*;
#[cfg(feature = "secure-boot")]
#[cfg(feature = "secure-boot")]
pub use variables::*;

#[cfg(feature = "secure-boot")]
use crabefi_efi_types::secure_boot::{
    EFI_GLOBAL_VARIABLE_GUID, SECURE_BOOT_ENABLE_NAME, SECURE_BOOT_NAME, SETUP_MODE_NAME,
};
#[cfg(feature = "secure-boot")]
use r_efi::efi::Guid;

#[cfg(feature = "secure-boot")]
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

/// Variable attribute flags (UEFI Specification Table 8-1)
pub mod attributes {
    pub const NON_VOLATILE: u32 = 0x00000001;

    pub const BOOTSERVICE_ACCESS: u32 = 0x00000002;

    pub const RUNTIME_ACCESS: u32 = 0x00000004;

    pub const HARDWARE_ERROR_RECORD: u32 = 0x00000008;

    /// When set, data must be prefixed with EFI_VARIABLE_AUTHENTICATION_2
    pub const TIME_BASED_AUTHENTICATED_WRITE_ACCESS: u32 = 0x00000020;

    /// When set with authenticated write, appends signatures instead of replacing
    pub const APPEND_WRITE: u32 = 0x00000040;

    pub const AUTHENTICATED_WRITE_ACCESS: u32 = 0x00000010;

    pub const SECURE_BOOT_ATTRS: u32 =
        NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS | TIME_BASED_AUTHENTICATED_WRITE_ACCESS;
}

pub const WIN_CERT_REVISION: u16 = 0x0200;

pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;

pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0EF1;

#[cfg(feature = "secure-boot")]
pub fn is_setup_mode() -> bool {
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        SETUP_MODE_NAME,
    )
    .and_then(|(_, data)| data.first().copied())
        != Some(0)
}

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

#[cfg(feature = "secure-boot")]
pub fn is_secure_boot_requested() -> bool {
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        SECURE_BOOT_ENABLE_NAME,
    )
    .and_then(|(_, data)| data.first().copied())
        == Some(1)
}

#[cfg(feature = "secure-boot")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBootState {
    SetupMode { requested: bool },
    UserMode { enforcing: bool },
}

#[cfg(feature = "secure-boot")]
impl SecureBootState {
    pub const fn is_requested(self) -> bool {
        match self {
            Self::SetupMode { requested } => requested,
            Self::UserMode { enforcing } => enforcing,
        }
    }

    pub const fn is_setup_mode(self) -> bool {
        matches!(self, Self::SetupMode { .. })
    }

    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::UserMode { enforcing: true })
    }
}

#[cfg(feature = "secure-boot")]
pub fn secure_boot_state() -> SecureBootState {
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

#[cfg(feature = "secure-boot")]
pub fn toggle_secure_boot() -> Result<SecureBootState, r_efi::efi::Status> {
    if is_secure_boot_requested() {
        disable_secure_boot()?;
    } else {
        enable_secure_boot()?;
    }
    Ok(secure_boot_state())
}

#[cfg(feature = "secure-boot")]
pub fn verify_pe_image_secure_boot(pe_data: &[u8]) -> Result<bool, AuthError> {
    if !boot::refresh_key_databases() {
        return Err(AuthError::AccessDenied);
    }
    authenticode::verify_pe_image_secure_boot(pe_data)
}

#[cfg(feature = "secure-boot")]
pub fn enter_user_mode() {
    log::info!("Secure Boot: Entering User Mode");
}

#[cfg(feature = "secure-boot")]
pub fn enter_setup_mode() {
    log::info!("Secure Boot: Entering Setup Mode");
}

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

#[cfg(feature = "secure-boot")]
pub fn disable_secure_boot() -> Result<(), r_efi::efi::Status> {
    let status = persist_secure_boot_enable_preference(false);
    if status != r_efi::efi::Status::SUCCESS {
        return Err(status);
    }
    log::info!("Secure Boot: Disabled");
    Ok(())
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidHeader,
    InvalidTimestamp,
    TimeUnavailable,
    SignatureVerificationFailed,
    NoSuitableKey,
    CertificateParseError,
    CertificateNotYetValid,
    CertificateExpired,
    CertificateNotCA,
    InvalidKeyUsage,
    InvalidVariableName,
    AccessDenied,
    SecureBootDisabled,
    WriteProtected,
    InvalidSignatureList,
    CryptoError,
    BufferTooSmall,
    InputTooLarge,
    ChainTooDeep,
    ChainBuildingFailed,
    PartialEnrollment,
    PartialKeyClear,
}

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
            AuthError::ChainTooDeep => r_efi::efi::Status::SECURITY_VIOLATION,
            AuthError::ChainBuildingFailed => r_efi::efi::Status::SECURITY_VIOLATION,
        }
    }
}

#[cfg(not(feature = "secure-boot"))]
pub fn is_secure_boot_enabled() -> bool {
    false
}
