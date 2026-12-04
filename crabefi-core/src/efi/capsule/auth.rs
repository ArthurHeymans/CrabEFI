//! Capsule Signature Verification
//!
//! Verifies PKCS#7 signatures on FMP capsule update images with the
//! `efi::auth` chain-building verifier.
//!
//! # Trust Model
//!
//! Capsule signing certificates are separate from Secure Boot keys.
//! The platform provides trusted root certificates via
//! `CapsuleBackend::capsule_trust_store()`.
//!
//! # References
//!
//! - UEFI Specification 2.10, Section 23.1 — Firmware Image Authentication
//! - RFC 5652 — Cryptographic Message Syntax (PKCS#7/CMS)

use super::fmp::{EFI_CERT_TYPE_PKCS7_GUID, FirmwareImageAuth};
use super::header::CapsuleError;

/// Verify the PKCS#7 signature on a firmware update image.
///
/// # Arguments
///
/// - `auth`: The parsed authentication header containing the PKCS#7 data.
/// - `image_data`: The raw firmware image bytes that were signed.
/// - `trust_store`: DER-encoded X.509 certificates trusted for capsule signing.
///
/// # Returns
///
/// `Ok(())` if the signature is valid and chains to a trusted root,
/// `Err(CapsuleError::AuthenticationFailed)` otherwise.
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

    log::info!(
        "Verifying capsule PKCS#7 signature ({} bytes) over {} bytes of image data",
        auth.cert_data.len(),
        image_data.len()
    );

    // Try each trusted certificate in the trust store.
    // The signature is valid if it chains to any of them.
    for (i, cert_der) in trust_store.iter().enumerate() {
        // UEFI 23.1: the signature covers the image followed by MonotonicCount.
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
