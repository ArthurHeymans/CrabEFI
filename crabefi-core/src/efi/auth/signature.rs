//! Secure Boot signature-database lookup helpers.
//!
//! Authenticated variable mutation is not exposed by the separate runtime
//! image: accepting a time-based authentication attribute without an
//! image-local verifier would weaken Secure Boot. The boot image retains these
//! allocation-backed lookups solely for Authenticode verification.

use sha2::{Digest, Sha256};

use super::variables::{KeyDatabase, db_database, dbx_database};

/// Return whether a binary image hash is revoked by dbx. An incomplete dbx
/// revokes everything.
pub fn is_hash_forbidden(hash: &[u8; 32]) -> bool {
    let dbx = dbx_database();
    !dbx.is_complete() || dbx.contains_sha256_hash(hash)
}

/// Return whether a binary image hash is allowed by db.
pub fn is_hash_allowed(hash: &[u8; 32]) -> bool {
    db_database().contains_sha256_hash(hash)
}

/// Return whether a certificate is revoked by dbx, either as an X.509 entry
/// with the same TBSCertificate or as an EFI_CERT_X509_SHA256 hash of it.
pub fn is_certificate_forbidden(cert_der: &[u8]) -> bool {
    certificate_forbidden(&dbx_database(), cert_der)
}

/// [`is_certificate_forbidden`] against the given dbx; an incomplete dbx
/// revokes everything.
pub(crate) fn certificate_forbidden(dbx: &KeyDatabase, cert_der: &[u8]) -> bool {
    !dbx.is_complete()
        || dbx.find_x509_certificate(cert_der).is_some()
        || crabefi_pkcs7::x509::Certificate::parse(cert_der).is_ok_and(|cert| {
            dbx.contains_x509_tbs(cert.tbs)
                || dbx.contains_x509_tbs_sha256(&Sha256::digest(cert.tbs).into())
        })
}
