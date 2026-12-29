use super::AuthError;
use super::time;
use alloc::vec;
use alloc::vec::Vec;

use crabefi_efi_types::constant_time_eq;
use crabefi_pkcs7::cms::{SignedData, SignerIdentifier};
use crabefi_pkcs7::der::{DecodeError, tag};
use crabefi_pkcs7::oid;
use crabefi_pkcs7::rsa::RsaPublicKey;
use crabefi_pkcs7::x509::{BasicConstraints, Certificate, KeyUsage};
use sha2::{Digest, Sha256};

const RSA_LIMBS: usize = 128;
const MAX_RSA_MODULUS_BITS: usize = RSA_LIMBS * 64;
const MAX_RSA_EXPONENT: u64 = (1 << 33) - 1;

const DEFAULT_MAX_CHAIN_DEPTH: usize = 5;

#[derive(Debug, Clone)]
pub struct ChainBuildingConfig {
    pub max_depth: usize,
    pub current_time: Option<i64>,
    pub require_basic_constraints: bool,
    pub require_key_usage: bool,
    pub check_validity_period: bool,
}

impl Default for ChainBuildingConfig {
    fn default() -> Self {
        ChainBuildingConfig {
            max_depth: DEFAULT_MAX_CHAIN_DEPTH,
            current_time: time::current_unix_timestamp().ok(),
            require_basic_constraints: true,
            require_key_usage: true,
            check_validity_period: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CertificateChain {
    pub certificates: Vec<Vec<u8>>,
}

impl CertificateChain {
    pub fn end_entity(&self) -> Option<&[u8]> {
        self.certificates.first().map(|v| v.as_slice())
    }

    pub fn trust_anchor(&self) -> Option<&[u8]> {
        self.certificates.last().map(|v| v.as_slice())
    }

    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_parts(&[data])
}

pub fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn verify_pkcs7_signature(
    pkcs7_data: &[u8],
    signed_data: &[u8],
    trusted_cert: &[u8],
    require_detached: bool,
) -> Result<bool, AuthError> {
    Ok(
        verify_pkcs7_signature_chain(pkcs7_data, signed_data, trusted_cert, require_detached)?
            .is_some(),
    )
}

pub fn verify_pkcs7_signature_chain(
    pkcs7_data: &[u8],
    signed_data: &[u8],
    trusted_cert: &[u8],
    require_detached: bool,
) -> Result<Option<CertificateChain>, AuthError> {
    verify_pkcs7_signature_chain_parts(pkcs7_data, &[signed_data], trusted_cert, require_detached)
}

pub fn verify_pkcs7_signature_chain_parts(
    pkcs7_data: &[u8],
    signed_parts: &[&[u8]],
    trusted_cert: &[u8],
    require_detached: bool,
) -> Result<Option<CertificateChain>, AuthError> {
    // WIN_CERTIFICATE is 8-byte aligned, so the parser ignores alignment
    // padding after the ContentInfo.
    let pkcs7 = SignedData::parse(pkcs7_data).map_err(|e| {
        log::debug!("Failed to parse PKCS#7 SignedData: {:?}", e);
        AuthError::InvalidHeader
    })?;
    let signers = pkcs7
        .signers()
        .map(|signer| {
            let signer = signer?;
            // RFC 5652 5.3: messageDigest is mandatory when signedAttrs is
            // present; without it the signature would not bind the content.
            let message_digest = signer
                .signed_attributes
                .map(|attributes| attributes.message_digest())
                .transpose()?;
            Ok((signer, message_digest))
        })
        .collect::<Result<Vec<_>, DecodeError>>()
        .map_err(|e| {
            log::debug!("Failed to parse PKCS#7 SignerInfo: {:?}", e);
            AuthError::InvalidHeader
        })?;

    parse_cert_view(trusted_cert)?;

    let embedded_certs: Vec<&[u8]> = pkcs7
        .certificates()
        .filter(|certificate| certificate.tag == tag::SEQUENCE)
        .map(|certificate| certificate.encoded)
        .collect();
    log::debug!(
        "PKCS#7 contains {} embedded certificates",
        embedded_certs.len()
    );

    // Per RFC 5652 Section 5.4, the messageDigest attribute value must match
    // the digest of the encapContentInfo eContent value.
    //
    // Both edk2 and u-boot hash the VALUE (V) portion of the ASN.1 element
    // inside the [0] EXPLICIT tag -- i.e., the bytes after stripping the outer
    // tag and length. For Authenticode (SEQUENCE), this is the inner content
    // of the SpcIndirectDataContent. For standard CMS (OCTET STRING), this is
    // the raw content bytes.
    let computed_hash = match pkcs7.encapsulated_content.content {
        Some(_) if require_detached => return Err(AuthError::InvalidHeader),
        Some(econtent) => sha256(econtent.value),
        None => sha256_parts(signed_parts),
    };

    if signers.is_empty() {
        log::warn!("PKCS#7 contains no SignerInfo");
        return Err(AuthError::InvalidHeader);
    }

    for (signer_info, message_digest) in &signers {
        if let Some(md) = message_digest {
            if !constant_time_eq(md, &computed_hash) {
                log::warn!("messageDigest does not match computed hash - possible tampering");
                log::debug!(
                    "messageDigest: {:02x?}, computed: {:02x?}",
                    &md[..core::cmp::min(8, md.len())],
                    &computed_hash[..8]
                );
                continue;
            }
            log::debug!("messageDigest matches computed hash");
        }

        let Some(signer_der) = find_signer_certificate(signer_info.identifier, &embedded_certs)
        else {
            continue;
        };
        let signer_cert = parse_cert_view(signer_der)?;
        let Ok(signer_rsa_key) = rsa_public_key(&signer_cert) else {
            continue;
        };

        let data_to_verify = signer_info
            .signed_attributes
            .map_or(computed_hash, |attributes| attributes.digest());

        if !verify_rsa_signature(&signer_rsa_key, signer_info.signature, &data_to_verify) {
            log::debug!("RSA signature verification failed");
            continue;
        }
        log::debug!("RSA signature verification succeeded");

        let config = ChainBuildingConfig {
            check_validity_period: false,
            ..ChainBuildingConfig::default()
        };

        match build_and_verify_chain(signer_der, trusted_cert, &embedded_certs, &config) {
            Ok(chain) => {
                log::info!(
                    "Certificate chain verified successfully (depth: {})",
                    chain.len()
                );
                return Ok(Some(chain));
            }
            Err(e) => {
                log::debug!("Chain building failed: {:?}", e);
            }
        }
    }

    log::debug!("No valid signature chain found to trusted db certificate");
    Ok(None)
}

fn find_signer_certificate<'a>(
    identifier: SignerIdentifier<'_>,
    embedded_certs: &[&'a [u8]],
) -> Option<&'a [u8]> {
    embedded_certs.iter().copied().find(|cert_der| {
        let Ok(cert) = parse_cert_view(cert_der) else {
            return false;
        };
        match identifier {
            SignerIdentifier::IssuerAndSerialNumber { issuer, serial } => {
                cert.issuer == issuer && cert.serial == serial
            }
            SignerIdentifier::SubjectKeyIdentifier(identifier) => {
                subject_key_identifier(&cert) == Some(identifier)
            }
        }
    })
}

fn subject_key_identifier<'a>(cert: &Certificate<'a>) -> Option<&'a [u8]> {
    cert.subject_key_identifier().unwrap_or_else(|_| {
        cert.extensions
            .find(oid::SUBJECT_KEY_IDENTIFIER)
            .map(|extension| extension.value)
    })
}

pub fn build_and_verify_chain(
    end_entity_der: &[u8],
    trust_anchor_der: &[u8],
    intermediates: &[&[u8]],
    config: &ChainBuildingConfig,
) -> Result<CertificateChain, AuthError> {
    log::debug!(
        "Building certificate chain (max depth: {}, intermediates available: {})",
        config.max_depth,
        intermediates.len()
    );

    let end_entity = parse_cert_view(end_entity_der)?;
    let trust_anchor = parse_cert_view(trust_anchor_der)?;

    if end_entity.tbs == trust_anchor.tbs {
        if config.check_validity_period
            && let Err(e) = validate_certificate_time(end_entity_der, config.current_time)
        {
            log::debug!("Trust anchor validity check failed: {:?}", e);
            return Err(AuthError::ChainBuildingFailed);
        }
        return Ok(CertificateChain {
            certificates: vec![end_entity_der.to_vec()],
        });
    }

    if end_entity.issuer == trust_anchor.subject
        && verify_single_cert(end_entity_der, trust_anchor_der, config)?
    {
        return Ok(CertificateChain {
            certificates: vec![end_entity_der.to_vec(), trust_anchor_der.to_vec()],
        });
    }

    let mut chain = vec![end_entity_der.to_vec()];

    let mut visited: Vec<Vec<u8>> = vec![end_entity.subject.to_vec()];

    match build_chain_recursive(
        &end_entity,
        end_entity_der,
        &trust_anchor,
        trust_anchor_der,
        intermediates,
        &mut chain,
        &mut visited,
        1,
        config,
    ) {
        Ok(()) => {
            log::info!(
                "Successfully built certificate chain with {} certificates",
                chain.len()
            );
            Ok(CertificateChain {
                certificates: chain,
            })
        }
        Err(e) => {
            log::debug!("Chain building failed: {:?}", e);
            Err(e)
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "existing signature; bundle into a struct if touched further"
)]
fn build_chain_recursive(
    current_cert: &Certificate<'_>,
    current_cert_der: &[u8],
    trust_anchor: &Certificate<'_>,
    trust_anchor_der: &[u8],
    intermediates: &[&[u8]],
    chain: &mut Vec<Vec<u8>>,
    visited: &mut Vec<Vec<u8>>,
    depth: usize,
    config: &ChainBuildingConfig,
) -> Result<(), AuthError> {
    if depth >= config.max_depth {
        log::warn!(
            "Certificate chain depth {} exceeds maximum {}",
            depth,
            config.max_depth
        );
        return Err(AuthError::ChainTooDeep);
    }

    if current_cert.issuer == trust_anchor.subject
        && verify_chain_link(current_cert_der, trust_anchor_der, chain.len() - 1, config)?
    {
        chain.push(trust_anchor_der.to_vec());
        return Ok(());
    }

    for intermediate_der in intermediates {
        if let Ok(intermediate) = parse_cert_view(intermediate_der) {
            if current_cert.issuer != intermediate.subject {
                continue;
            }

            let intermediate_subject_der = intermediate.subject.to_vec();
            if visited.contains(&intermediate_subject_der) {
                log::debug!("Cycle detected in certificate chain");
                continue;
            }

            if !verify_chain_link(current_cert_der, intermediate_der, chain.len() - 1, config)? {
                continue;
            }

            chain.push(intermediate_der.to_vec());
            visited.push(intermediate_subject_der);

            match build_chain_recursive(
                &intermediate,
                intermediate_der,
                trust_anchor,
                trust_anchor_der,
                intermediates,
                chain,
                visited,
                depth + 1,
                config,
            ) {
                Ok(()) => return Ok(()),
                Err(_) => {
                    chain.pop();
                    visited.pop();
                    continue;
                }
            }
        }
    }

    Err(AuthError::ChainBuildingFailed)
}

fn verify_chain_link(
    cert_der: &[u8],
    issuer_der: &[u8],
    intermediates: usize,
    config: &ChainBuildingConfig,
) -> Result<bool, AuthError> {
    let cert = parse_cert_view(cert_der)?;
    let issuer = parse_cert_view(issuer_der)?;

    if cert.issuer != issuer.subject {
        return Ok(false);
    }

    if config.check_validity_period
        && let Err(e) = validate_certificate_time(cert_der, config.current_time)
    {
        log::debug!("Certificate validity check failed: {:?}", e);
        return Ok(false);
    }

    if cert.has_unknown_critical_extension() {
        log::warn!("Certificate has a critical extension this verifier does not know");
        return Ok(false);
    }

    if config.require_basic_constraints
        && let Err(e) = validate_basic_constraints_for_ca(issuer_der, intermediates)
    {
        log::debug!("Issuer basicConstraints check failed: {:?}", e);
        return Ok(false);
    }

    if config.require_key_usage
        && let Err(e) = validate_key_usage_for_ca(issuer_der)
    {
        log::debug!("Issuer keyUsage check failed: {:?}", e);
        return Ok(false);
    }

    let Ok(issuer_rsa_key) = rsa_public_key(&issuer) else {
        return Ok(false);
    };
    let tbs_hash = sha256(cert.tbs);
    Ok(verify_rsa_signature(
        &issuer_rsa_key,
        cert.signature,
        &tbs_hash,
    ))
}

fn verify_single_cert(
    cert_der: &[u8],
    trust_anchor_der: &[u8],
    config: &ChainBuildingConfig,
) -> Result<bool, AuthError> {
    let cert = parse_cert_view(cert_der)?;
    let trust_anchor = parse_cert_view(trust_anchor_der)?;
    if cert.issuer != trust_anchor.subject {
        return Ok(false);
    }

    let relaxed_config = ChainBuildingConfig {
        max_depth: config.max_depth,
        current_time: config.current_time,
        require_basic_constraints: false,
        require_key_usage: false,
        check_validity_period: config.check_validity_period,
    };

    verify_chain_link(cert_der, trust_anchor_der, 0, &relaxed_config)
}

fn validate_certificate_time(cert_der: &[u8], current_time: Option<i64>) -> Result<(), AuthError> {
    let validity = parse_cert_view(cert_der)?
        .validity()
        .map_err(|_| AuthError::CertificateParseError)?;

    let Some(current_time) = current_time else {
        log::warn!("Certificate validity period cannot be checked: current time unavailable");
        return Err(AuthError::TimeUnavailable);
    };

    if current_time < validity.not_before {
        log::warn!(
            "Certificate not yet valid: notBefore={}, current={}",
            validity.not_before,
            current_time
        );
        return Err(AuthError::CertificateNotYetValid);
    }

    if current_time > validity.not_after {
        log::warn!(
            "Certificate expired: notAfter={}, current={}",
            validity.not_after,
            current_time
        );
        return Err(AuthError::CertificateExpired);
    }

    log::debug!("Certificate validity period OK");
    Ok(())
}

/// Per RFC 5280 Section 4.2.1.9:
/// - If basicConstraints is present, cA must be TRUE
/// - For PKIX-compliant CAs, basicConstraints MUST be present with cA=TRUE
/// - pathLenConstraint limits the CA certificates below this one
pub fn validate_basic_constraints_for_ca(
    cert_der: &[u8],
    intermediates: usize,
) -> Result<(), AuthError> {
    match extract_basic_constraints(cert_der) {
        Ok(Some(bc)) => {
            if bc.ca && !bc.permits_intermediates(intermediates) {
                log::warn!("Certificate chain exceeds a CA's path length");
                Err(AuthError::ChainTooDeep)
            } else if bc.ca {
                log::debug!("Certificate has basicConstraints CA:TRUE");
                Ok(())
            } else {
                log::warn!("Certificate has basicConstraints but CA:FALSE");
                Err(AuthError::CertificateNotCA)
            }
        }
        Ok(None) => {
            log::warn!("Certificate missing basicConstraints extension - cannot be used as CA");
            Err(AuthError::CertificateNotCA)
        }
        Err(e) => Err(e),
    }
}

/// Per RFC 5280 Section 4.2.1.3:
/// - The keyCertSign bit MUST be asserted when the certificate is used to verify
///   a signature on a certificate
pub fn validate_key_usage_for_ca(cert_der: &[u8]) -> Result<(), AuthError> {
    match extract_key_usage(cert_der) {
        Ok(Some(ku)) => {
            if ku.key_cert_sign() {
                log::debug!("Certificate has keyUsage with keyCertSign");
                Ok(())
            } else {
                log::warn!(
                    "Certificate has keyUsage but keyCertSign not set (bits: {:04x})",
                    ku.0
                );
                Err(AuthError::InvalidKeyUsage)
            }
        }
        Ok(None) => {
            // Per RFC 5280, if the extension is absent, all key usages are allowed
            log::debug!("Certificate has no keyUsage extension - allowing for compatibility");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub fn validate_key_usage_for_code_signing(cert_der: &[u8]) -> Result<(), AuthError> {
    match extract_key_usage(cert_der) {
        Ok(Some(ku)) => {
            if ku.digital_signature() {
                log::debug!("Certificate has keyUsage with digitalSignature");
                Ok(())
            } else {
                log::warn!(
                    "Certificate has keyUsage but digitalSignature not set (bits: {:04x})",
                    ku.0
                );
                Err(AuthError::InvalidKeyUsage)
            }
        }
        Ok(None) => {
            log::debug!("Certificate has no keyUsage extension - allowing for compatibility");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn extract_basic_constraints(cert_der: &[u8]) -> Result<Option<BasicConstraints>, AuthError> {
    Ok(parse_cert_view(cert_der)?.basic_constraints()?)
}

fn extract_key_usage(cert_der: &[u8]) -> Result<Option<KeyUsage>, AuthError> {
    Ok(parse_cert_view(cert_der)?.key_usage()?)
}

pub(super) fn parse_cert_view(cert_der: &[u8]) -> Result<Certificate<'_>, AuthError> {
    Certificate::parse(cert_der)
        .and_then(|cert| cert.validity().map(|_| cert))
        .map_err(|e| {
            log::debug!("Failed to parse X.509 certificate: {:?}", e);
            AuthError::CertificateParseError
        })
}

fn rsa_public_key<'a>(cert: &Certificate<'a>) -> Result<RsaPublicKey<'a>, AuthError> {
    let key = cert.rsa_public_key().map_err(|e| {
        log::debug!("Failed to extract RSA public key from SPKI: {:?}", e);
        AuthError::CertificateParseError
    })?;
    if !key.is_well_formed()
        || key.modulus_bits() > MAX_RSA_MODULUS_BITS
        || key
            .exponent()
            .is_none_or(|exponent| exponent > MAX_RSA_EXPONENT)
    {
        log::debug!("Unsupported RSA public key parameters");
        return Err(AuthError::CertificateParseError);
    }
    Ok(key)
}

pub fn validate_x509_certificate(cert_der: &[u8]) -> Result<(), AuthError> {
    parse_cert_view(cert_der)?;
    Ok(())
}

fn verify_rsa_signature(
    public_key: &RsaPublicKey<'_>,
    signature: &[u8],
    message_hash: &[u8; 32],
) -> bool {
    public_key.verify_pkcs1v15_sha256::<RSA_LIMBS>(signature, message_hash)
}

#[cfg(test)]
mod fixture_tests {
    use super::*;

    const CA: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/ca.der");
    const LEAF: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/leaf.der");
    const DATA: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/data.bin");
    const CMS_ATTRS: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/cms_attrs.der");
    const CMS_NOATTR: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/cms_noattr.der");
    const CMS_KEYID: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/cms_keyid.der");
    const FORGED_CA: &[u8] = include_bytes!("../../../../crabefi-pkcs7/testdata/forged_ca.der");
    const ECDSA: &[u8] = include_bytes!("testdata/ecdsa-p384.der");
    const CMS_ECDSA_RSA: &[u8] = include_bytes!("testdata/cms-ecdsa-rsa.der");
    const DB_CA: &[u8] = include_bytes!("testdata/authenticode-db-ca.der");
    const DB_CA_CROSS: &[u8] = include_bytes!("testdata/db-ca-cross.der");
    const DB_SIGNER: &[u8] = include_bytes!("testdata/authenticode-db-signer.der");
    const PK: &[u8] = include_bytes!("testdata/pk.der");
    const LIMITED_0: &[u8] = include_bytes!("testdata/constraint-path0.der");
    const LIMITED_1: &[u8] = include_bytes!("testdata/constraint-path1.der");
    const SUB_CA: &[u8] = include_bytes!("testdata/constraint-sub.der");
    const SUB_CA_UNKNOWN: &[u8] = include_bytes!("testdata/constraint-unknown.der");
    const SUB_LEAF: &[u8] = include_bytes!("testdata/constraint-leaf.der");

    #[test]
    fn pkcs7_variants_verify() {
        for cms in [CMS_ATTRS, CMS_NOATTR, CMS_KEYID] {
            assert_eq!(
                verify_pkcs7_signature(cms, DATA, CA, true),
                Ok(true),
                "variant of {} bytes failed",
                cms.len()
            );
        }
    }

    #[test]
    fn pkcs7_chain_surfaces_signer_and_anchor() {
        let chain = verify_pkcs7_signature_chain(CMS_ATTRS, DATA, CA, true)
            .unwrap()
            .expect("fixture signature must chain to the CA");
        assert_eq!(chain.certificates, [LEAF.to_vec(), CA.to_vec()]);
    }

    #[test]
    fn an_ecdsa_signer_does_not_hide_a_valid_rsa_signer() {
        let signed = SignedData::parse(CMS_ECDSA_RSA).unwrap();
        let first = signed.signers().next().unwrap().unwrap();
        assert_eq!(
            find_signer_certificate(first.identifier, &[ECDSA, DB_SIGNER]),
            Some(ECDSA)
        );
        let chain = verify_pkcs7_signature_chain(CMS_ECDSA_RSA, DATA, DB_CA, true)
            .unwrap()
            .expect("the db-signer SignerInfo verifies");
        assert_eq!(chain.certificates, [DB_SIGNER.to_vec(), DB_CA.to_vec()]);
    }

    #[test]
    fn an_ecdsa_issuer_candidate_does_not_stop_chain_building() {
        assert_eq!(
            parse_cert_view(ECDSA).unwrap().subject,
            parse_cert_view(DB_CA).unwrap().subject
        );
        let config = ChainBuildingConfig {
            check_validity_period: false,
            ..ChainBuildingConfig::default()
        };
        let chain = build_and_verify_chain(DB_SIGNER, PK, &[ECDSA, DB_CA_CROSS], &config).unwrap();
        assert_eq!(
            chain.certificates,
            [DB_SIGNER.to_vec(), DB_CA_CROSS.to_vec(), PK.to_vec()]
        );
        assert_eq!(
            verify_pkcs7_signature_chain(CMS_ECDSA_RSA, DATA, ECDSA, true).map(|c| c.is_some()),
            Ok(false)
        );
    }

    #[test]
    fn chain_constraints_of_intermediates_are_enforced() {
        let config = ChainBuildingConfig {
            check_validity_period: false,
            ..ChainBuildingConfig::default()
        };
        let verify = |trusted: &[u8], intermediates: &[&[u8]]| {
            build_and_verify_chain(SUB_LEAF, trusted, intermediates, &config).is_ok()
        };
        assert!(verify(PK, &[SUB_CA, LIMITED_1]));
        assert!(!verify(PK, &[SUB_CA, LIMITED_0]));
        assert!(!verify(PK, &[SUB_CA_UNKNOWN, LIMITED_1]));
        assert!(verify(LIMITED_1, &[SUB_CA]));
        assert!(!verify(LIMITED_0, &[SUB_CA]));
    }

    #[test]
    fn pkcs7_tampered_data_rejects() {
        let mut bad = DATA.to_vec();
        bad[0] ^= 0xff;
        assert_eq!(verify_pkcs7_signature(CMS_ATTRS, &bad, CA, true), Ok(false));
        assert_eq!(
            verify_pkcs7_signature(CMS_NOATTR, &bad, CA, true),
            Ok(false)
        );
    }

    #[test]
    fn pkcs7_garbage_inputs_error() {
        assert!(verify_pkcs7_signature(b"junk", DATA, CA, true).is_err());
        assert!(verify_pkcs7_signature(CMS_ATTRS, DATA, b"junk", true).is_err());
        assert!(verify_pkcs7_signature(&[], DATA, CA, true).is_err());
    }

    #[test]
    fn chain_validity_check_fails_closed_without_time() {
        let mut config = ChainBuildingConfig {
            check_validity_period: true,
            current_time: None,
            ..ChainBuildingConfig::default()
        };
        assert!(build_and_verify_chain(LEAF, CA, &[], &config).is_err());
        assert!(build_and_verify_chain(CA, CA, &[], &config).is_err());
        config.current_time = Some(1_798_761_600);
        let chain = build_and_verify_chain(LEAF, CA, &[], &config).unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain.end_entity(), Some(LEAF));
        assert_eq!(chain.trust_anchor(), Some(CA));
        for now in [1_735_689_600, 1_861_920_000] {
            config.current_time = Some(now);
            assert!(build_and_verify_chain(LEAF, CA, &[], &config).is_err());
        }
    }

    #[test]
    fn forged_self_signed_anchor_lookalike_rejected() {
        let ca = parse_cert_view(CA).unwrap();
        let forged = parse_cert_view(FORGED_CA).unwrap();
        assert_eq!(forged.subject, ca.subject);
        assert_eq!(forged.serial, ca.serial);
        assert_ne!(
            forged.rsa_public_key().unwrap().modulus,
            ca.rsa_public_key().unwrap().modulus
        );
        let config = ChainBuildingConfig {
            check_validity_period: false,
            ..ChainBuildingConfig::default()
        };
        assert!(build_and_verify_chain(FORGED_CA, CA, &[], &config).is_err());
        assert!(build_and_verify_chain(FORGED_CA, CA, &[FORGED_CA], &config).is_err());
        let chain = build_and_verify_chain(CA, CA, &[], &config).unwrap();
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn ca_constraints_enforced() {
        assert!(validate_basic_constraints_for_ca(CA, 0).is_ok());
        assert_eq!(
            validate_basic_constraints_for_ca(LEAF, 0),
            Err(AuthError::CertificateNotCA)
        );
        assert!(validate_key_usage_for_ca(CA).is_ok());
        assert!(validate_key_usage_for_code_signing(LEAF).is_ok());
    }
}
