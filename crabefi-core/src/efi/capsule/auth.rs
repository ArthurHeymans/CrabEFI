use super::fmp::{EFI_CERT_TYPE_PKCS7_GUID, FirmwareImageAuth};
use super::header::CapsuleError;

const MAX_PKCS7_SIZE: usize = 64 * 1024;

pub fn verify_capsule_signature(
    auth: &FirmwareImageAuth<'_>,
    image_data: &[u8],
    trust_store: &[&[u8]],
) -> Result<(), CapsuleError> {
    if auth.cert_type.as_bytes() != EFI_CERT_TYPE_PKCS7_GUID.as_bytes() {
        log::error!("Capsule auth header CertType is not PKCS#7");
        return Err(CapsuleError::AuthenticationFailed);
    }

    if trust_store.is_empty() {
        log::error!("Capsule trust store is empty — cannot verify signature");
        return Err(CapsuleError::AuthenticationFailed);
    }

    if auth.cert_data.is_empty() {
        log::error!("Capsule has no PKCS#7 signature data");
        return Err(CapsuleError::AuthenticationFailed);
    }

    if auth.cert_data.len() > MAX_PKCS7_SIZE {
        log::error!("Capsule PKCS#7 signature is larger than {MAX_PKCS7_SIZE} bytes");
        return Err(CapsuleError::AuthenticationFailed);
    }

    log::info!(
        "Verifying capsule PKCS#7 signature ({} bytes) over {} bytes of image data",
        auth.cert_data.len(),
        image_data.len()
    );

    for (i, cert_der) in trust_store.iter().enumerate() {
        match crate::efi::auth::verify_pkcs7_signature_chain_parts(
            auth.cert_data,
            &[image_data, &auth.monotonic_count.to_le_bytes()],
            cert_der,
            true,
        )
        .map(|chain| chain.is_some())
        {
            Ok(true) => {
                log::info!("Capsule signature verified against trust store cert #{}", i);
                return Ok(());
            }
            Ok(false) => {
                log::debug!("Trust store cert #{} did not match", i);
            }
            Err(e) => {
                log::debug!("Verification error with trust store cert #{}: {:?}", i, e);
            }
        }
    }

    log::error!(
        "Capsule signature did not chain to any of {} trusted certificate(s)",
        trust_store.len()
    );
    Err(CapsuleError::AuthenticationFailed)
}
