use sha2::{Digest, Sha256};

use super::variables::KeyDatabase;

pub(crate) fn certificate_forbidden(dbx: &KeyDatabase, cert_der: &[u8]) -> bool {
    !dbx.is_complete()
        || dbx.find_x509_certificate(cert_der).is_some()
        || crabefi_pkcs7::x509::Certificate::parse(cert_der).is_ok_and(|cert| {
            dbx.contains_x509_tbs(cert.tbs)
                || dbx.contains_x509_tbs_sha256(&Sha256::digest(cert.tbs).into())
        })
}
