//! Authentication-envelope parsing and Secure Boot authorization selection.

use crabefi_efi_types::{
    authentication::{
        EfiTime, EfiVariableAuthentication2, SignatureIterator, SignatureListIterator,
        WinCertificateUefiGuid,
    },
    constant_time_eq,
    secure_boot::{
        EFI_CERT_TYPE_PKCS7_GUID, EFI_CERT_X509_GUID, SecureBootVariable, identify_key_database,
    },
};
use sha2::{Digest, Sha256};
use zerocopy::IntoBytes;

use super::{
    AuthError, MAX_AUTHENTICATED_ENVELOPE_SIZE, WIN_CERT_REVISION, WIN_CERT_TYPE_EFI_GUID, cert_db,
};
use crate::{efi, store::VariableStore};

const MAX_DATABASE_CERTIFICATES: usize = 32;

#[derive(Debug)]
pub struct VerifiedVariable<'a> {
    pub payload: &'a [u8],
    pub timestamp: EfiTime,
    pub secure_variable: Option<SecureBootVariable>,
    /// Signer binding of a private authenticated variable.
    pub private_signer: Option<[u8; cert_db::DIGEST_SIZE]>,
}

pub fn verify_authenticated_variable<'a>(
    store: &VariableStore,
    variable_name: &[u16],
    vendor_guid: &[u8; 16],
    attributes: u32,
    data: &'a [u8],
) -> Result<VerifiedVariable<'a>, AuthError> {
    if data.len() > MAX_AUTHENTICATED_ENVELOPE_SIZE {
        return Err(AuthError::OutOfResources);
    }
    let authentication =
        EfiVariableAuthentication2::from_bytes(data).ok_or(AuthError::InvalidHeader)?;
    // UEFI 2.10 8.2: only the date and time of the TimeStamp may be set;
    // EDK2 also answers EFI_SECURITY_VIOLATION.
    if !authentication.time_stamp.has_zero_authentication_fields() {
        return Err(AuthError::InvalidTimestamp);
    }
    if (authentication.auth_info.hdr.dw_length as usize) < WinCertificateUefiGuid::HEADER_SIZE
        || authentication.auth_info.hdr.w_revision != WIN_CERT_REVISION
        || authentication.auth_info.hdr.w_certificate_type != WIN_CERT_TYPE_EFI_GUID
        || authentication.auth_info.cert_type != EFI_CERT_TYPE_PKCS7_GUID
        || authentication
            .total_size()
            .is_none_or(|size| size > data.len())
        || !authentication.time_stamp.is_valid()
    {
        return Err(AuthError::InvalidHeader);
    }
    let signature = authentication
        .cert_data(data)
        .ok_or(AuthError::InvalidHeader)?;
    let payload = authentication
        .variable_data(data)
        .ok_or(AuthError::InvalidHeader)?;
    let secure_variable = identify_key_database(vendor_guid, variable_name);

    // UEFI 2.10 8.2 exempts appends from the timestamp check. Microsoft
    // relies on it: every dbx update it publishes carries the same 2010
    // timestamp.
    if attributes & efi::VARIABLE_APPEND_WRITE == 0 {
        if let Some(variable) = secure_variable {
            let previous = super::efi_time_from_timestamp(store.auth_timestamp(variable));
            if !authentication.time_stamp.is_after(&previous) {
                return Err(AuthError::InvalidTimestamp);
            }
        }
        // Every authenticated variable carries its last accepted timestamp —
        // live or as a deletion tombstone — so replaying an older signed
        // envelope fails even for variables outside the secure-boot databases.
        if let Some(previous) = store.auth_history_timestamp(vendor_guid, variable_name) {
            let previous = super::efi_time_from_timestamp(previous);
            if !authentication.time_stamp.is_after(&previous) {
                return Err(AuthError::InvalidTimestamp);
            }
        }
    }

    let mut private_signer = None;
    if !store.setup_mode() || secure_variable.is_none() {
        if signature.is_empty() {
            return Err(AuthError::InvalidHeader);
        }
        let signed_hash = signed_data_hash(
            variable_name,
            vendor_guid,
            attributes,
            &authentication.time_stamp,
            payload,
        );
        let authorized = if let Some(variable) = secure_variable {
            let database = variable.authorizing_database();
            verify_database(store, database, signature, &signed_hash)?
                || (database == SecureBootVariable::Kek
                    && verify_database(store, SecureBootVariable::PK, signature, &signed_hash)?)
        } else {
            let signer = super::crypto::private_signer(signature)?;
            if !bound_to(store, vendor_guid, variable_name, &signer.digest) {
                return Err(AuthError::SignatureVerificationFailed);
            }
            private_signer = Some(signer.digest);
            super::crypto::verify_pkcs7_signature_hash(signature, &signed_hash, signer.top_level)?
        };
        if !authorized {
            return Err(AuthError::SignatureVerificationFailed);
        }
    }

    Ok(VerifiedVariable {
        payload,
        timestamp: authentication.time_stamp,
        secure_variable,
        private_signer,
    })
}

/// Whether a private authenticated variable may be written by `signer`
/// (UEFI 2.10 8.2, SetVariable): any signer creates it, after that only the
/// one bound on creation, as in EDK2's certdb.
fn bound_to(
    store: &VariableStore,
    guid: &[u8; 16],
    name: &[u16],
    signer: &[u8; cert_db::DIGEST_SIZE],
) -> bool {
    let Some(variable) = store.find(guid, name, false) else {
        return true;
    };
    let nonvolatile = variable
        .attributes
        .contains(efi::VariableAttributes::NON_VOLATILE);
    store
        .find(&cert_db::GUID, cert_db::name(nonvolatile), false)
        .and_then(|db| store.data(db))
        .and_then(|db| cert_db::find(db, guid, name))
        .is_some_and(|bound| constant_time_eq(bound, signer))
}

fn verify_database(
    store: &VariableStore,
    database: SecureBootVariable,
    signature: &[u8],
    signed_hash: &[u8; 32],
) -> Result<bool, AuthError> {
    let Some(data) = store.key_database_data(database) else {
        return Ok(false);
    };
    let x509 = EFI_CERT_X509_GUID;
    let mut count = 0usize;
    for (list, list_data) in SignatureListIterator::new(data) {
        if list.signature_type != x509 {
            continue;
        }
        for (_, certificate) in SignatureIterator::new(list, list_data) {
            count += 1;
            if count > MAX_DATABASE_CERTIFICATES {
                return Err(AuthError::OutOfResources);
            }
            match super::crypto::verify_pkcs7_signature_hash(signature, signed_hash, certificate) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(AuthError::InvalidHeader | AuthError::CertificateParseError) => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(false)
}

fn signed_data_hash(
    name: &[u16],
    guid: &[u8; 16],
    attributes: u32,
    timestamp: &EfiTime,
    data: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    for unit in name.iter().take_while(|unit| **unit != 0) {
        hash.update(unit.to_le_bytes());
    }
    hash.update(guid);
    hash.update(attributes.to_le_bytes());
    hash.update(timestamp.as_bytes());
    hash.update(data);
    hash.finalize().into()
}

const _: () = assert!(core::mem::size_of::<efi::Time>() == core::mem::size_of::<EfiTime>());
