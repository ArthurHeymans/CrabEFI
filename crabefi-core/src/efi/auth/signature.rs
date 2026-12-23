//! Secure Boot signature-database lookup helpers.
//!
//! Authenticated variable mutation is not exposed by the separate runtime
//! image: accepting a time-based authentication attribute without an
//! image-local verifier would weaken Secure Boot. The boot image retains these
//! allocation-backed lookups solely for Authenticode verification.

use sha2::{Digest, Sha256};

use super::variables::KeyDatabase;

/// Return whether `dbx` revokes a certificate, either as an X.509 entry with
/// the same TBSCertificate or as an EFI_CERT_X509_SHA256 hash of it. An
/// incomplete dbx revokes everything.
pub(crate) fn certificate_forbidden(dbx: &KeyDatabase, cert_der: &[u8]) -> bool {
    !dbx.is_complete()
        || dbx.find_x509_certificate(cert_der).is_some()
        || crabefi_pkcs7::x509::Certificate::parse(cert_der).is_ok_and(|cert| {
            dbx.contains_x509_tbs(cert.tbs)
                || dbx.contains_x509_tbs_sha256(&Sha256::digest(cert.tbs).into())
        })
}
