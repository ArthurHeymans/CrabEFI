pub mod cert_db;
mod crypto;
mod limits;
mod signature;

pub use limits::MAX_AUTHENTICATED_ENVELOPE_SIZE;
pub use signature::verify_authenticated_variable;

use crate::efi;

pub const WIN_CERT_REVISION: u16 = 0x0200;
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0ef1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidHeader,
    InvalidTimestamp,
    SignatureVerificationFailed,
    NoSuitableKey,
    CertificateParseError,
    InvalidVariableName,
    InvalidSignatureList,
    CryptoError,
    ChainTooDeep,
    OutOfResources,
}

impl From<AuthError> for efi::Status {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::InvalidVariableName | AuthError::InvalidSignatureList => {
                efi::Status::INVALID_PARAMETER
            }
            AuthError::InvalidHeader
            | AuthError::CertificateParseError
            | AuthError::CryptoError
            | AuthError::InvalidTimestamp
            | AuthError::SignatureVerificationFailed
            | AuthError::NoSuitableKey
            | AuthError::ChainTooDeep => efi::Status::SECURITY_VIOLATION,
            AuthError::OutOfResources => efi::Status::OUT_OF_RESOURCES,
        }
    }
}
