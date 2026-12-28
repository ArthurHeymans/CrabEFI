//! Authenticated-variable CMS policy over the shared `crabefi-pkcs7` views.
//!
//! # Accepted limitations
//!
//! This verifier is deliberately minimal and every gap below fails closed
//! (unparsable or unverifiable input is rejected):
//! - No certificate validity-period or revocation checking.
//! - Issuer/subject chaining compares the DER name bytes exactly instead of
//!   normalizing alternative encodings; a differently-encoded name simply
//!   fails to chain.
//! - The direct-issuance path does not require the trusted (db/PK)
//!   certificate to be a CA. With intermediates below it, it must be one.
//!   This grants no escalation: a trusted certificate's key can always sign
//!   the PKCS#7 directly anyway.
//! - The SignerInfo `signatureAlgorithm` OID is accepted but ignored;
//!   verification treats every signature as RSA-SHA256 regardless of the
//!   declared algorithm.
//! - A certificate not signed with sha256WithRSAEncryption or without a
//!   supported RSA key is unusable: it neither anchors, signs nor issues,
//!   but does not void an envelope that verifies through other certificates.

use crabefi_efi_types::constant_time_eq;
use crabefi_pkcs7::cms::{SignedAttributes, SignedData, SignerIdentifier};
use crabefi_pkcs7::der::{DecodeError, Tlv, tag};
use crabefi_pkcs7::oid;
use crabefi_pkcs7::rsa::RsaPublicKey;
use crabefi_pkcs7::x509::{AlgorithmIdentifier, BasicConstraints, Certificate};
use sha2::{Digest, Sha256};

use super::AuthError;

const MAX_CERTIFICATES: usize = 16;
const MAX_SIGNERS: usize = 8;
const MAX_CERTIFICATE_SIZE: usize = 16 * 1024;
const MAX_CHAIN_DEPTH: usize = 5;
/// 4096-bit RSA arithmetic width.
const RSA_LIMBS: usize = 64;
const MAX_RSA_BYTES: usize = RSA_LIMBS * 8;
// Match the 32-bit publicExponent accepted by Windows certificate tooling and
// cap attacker-controlled exponentiation work during runtime verification.
const MAX_RSA_EXPONENT: u64 = u32::MAX as u64;

impl From<DecodeError> for AuthError {
    fn from(_: DecodeError) -> Self {
        AuthError::InvalidHeader
    }
}

/// A certificate accepted by the runtime algorithm and size policy.
#[derive(Clone, Copy)]
struct PolicyCertificate<'a> {
    certificate: Certificate<'a>,
    key: RsaPublicKey<'a>,
    subject_key_identifier: Option<&'a [u8]>,
    /// The constraints of a certificate that may sign others.
    ca: Option<BasicConstraints>,
}

impl PolicyCertificate<'_> {
    /// Whether it is a CA that may have `intermediates` CA certificates
    /// between itself and the signer.
    fn permits_intermediates(&self, intermediates: usize) -> bool {
        self.ca
            .is_some_and(|constraints| constraints.permits_intermediates(intermediates))
    }
}

pub fn verify_pkcs7_signature_hash(
    pkcs7_data: &[u8],
    content_hash: &[u8; 32],
    trusted_cert: &[u8],
) -> Result<bool, AuthError> {
    if pkcs7_data.len() > super::MAX_AUTHENTICATED_ENVELOPE_SIZE
        || trusted_cert.len() > MAX_CERTIFICATE_SIZE
    {
        return Err(AuthError::OutOfResources);
    }
    let signed = SignedData::parse(pkcs7_data)?;
    validate_digest_algorithms(signed.digest_algorithms)?;
    // UEFI authenticated-variable updates use detached CMS. Accepting eContent
    // would authenticate attacker-selected attached bytes instead of the
    // variable name/GUID/attributes/timestamp/payload assembled by the caller.
    if signed.encapsulated_content.content_type != oid::DATA
        || signed.encapsulated_content.content.is_some()
    {
        return Err(AuthError::InvalidHeader);
    }

    let mut slots = [&[][..]; MAX_CERTIFICATES];
    let certificates = collect_certificates(&signed, &mut slots)?;
    if certificates.is_empty() {
        return Err(AuthError::NoSuitableKey);
    }
    let Some(trusted) = parse_certificate(trusted_cert)? else {
        return Ok(false);
    };

    let mut signer_count = 0usize;
    for signer in signed.signers() {
        signer_count += 1;
        if signer_count > MAX_SIGNERS {
            return Err(AuthError::OutOfResources);
        }
        let signer = signer?;
        validate_sha256_algorithm(signer.digest_algorithm)?;
        let Some(signer_certificate) = find_signer(signer.identifier, certificates)? else {
            continue;
        };
        let content_digest = signed_attributes_digest(signer.signed_attributes, content_hash)?;
        if verify_rsa_signature(&signer_certificate, signer.signature, &content_digest)
            && certificate_authorized(
                signer_certificate.certificate.encoded,
                trusted.certificate.encoded,
                certificates,
            )?
        {
            return Ok(true);
        }
    }
    if signer_count == 0 {
        return Err(AuthError::InvalidHeader);
    }
    Ok(false)
}

/// The certificates of `signed`, at most [`MAX_CERTIFICATES`].
fn collect_certificates<'a, 'b>(
    signed: &SignedData<'a>,
    slots: &'b mut [&'a [u8]; MAX_CERTIFICATES],
) -> Result<&'b [&'a [u8]], AuthError> {
    let mut count = 0usize;
    for certificate in signed.certificates() {
        if certificate.tag != tag::SEQUENCE || certificate.encoded.len() > MAX_CERTIFICATE_SIZE {
            return Err(AuthError::InvalidHeader);
        }
        let slot = slots.get_mut(count).ok_or(AuthError::OutOfResources)?;
        *slot = certificate.encoded;
        count += 1;
    }
    slots.get(..count).ok_or(AuthError::CertificateParseError)
}

/// Signer identity a private authenticated variable is bound to (UEFI 2.10
/// 8.2, SetVariable): the CN of the signing certificate and the tbsCertificate
/// of the top-level issuer certificate in SignedData.certificates (the signer
/// itself without one). `digest` hashes both like EDK2's certdb.
pub struct PrivateSigner<'a> {
    /// SHA-256 over the CN as EDK2's X509GetCommonName returns it and the
    /// complete top-level TBSCertificate.
    pub digest: [u8; 32],
    /// The top-level certificate the signature has to verify up to.
    pub top_level: &'a [u8],
}

/// Find the [`PrivateSigner`] of a detached CMS signature. Only finds it; the
/// caller still verifies the signature up to `top_level`.
pub fn private_signer(pkcs7_data: &[u8]) -> Result<PrivateSigner<'_>, AuthError> {
    if pkcs7_data.len() > super::MAX_AUTHENTICATED_ENVELOPE_SIZE {
        return Err(AuthError::OutOfResources);
    }
    let signed = SignedData::parse(pkcs7_data)?;
    let mut slots = [&[][..]; MAX_CERTIFICATES];
    let certificates = collect_certificates(&signed, &mut slots)?;
    // One SignerInfo, so the binding names a single identity.
    let mut signers = signed.signers();
    let signer = signers.next().ok_or(AuthError::InvalidHeader)??;
    if signers.next().is_some() {
        return Err(AuthError::NoSuitableKey);
    }
    let signer = find_signer(signer.identifier, certificates)?.ok_or(AuthError::NoSuitableKey)?;
    // UEFI 2.10 8.2.2 binds the signer's CN and the top-level issuer of the
    // chain in the envelope. OpenSSL-backed EDK2 (Pkcs7GetSigners) picks the
    // top certificate from the signer certificates it is given, so for a
    // chain the two digests can differ: a certdb written by EDK2 is not
    // interchangeable with this one for such variables.
    let mut top = signer;
    let mut depth = 0usize;
    while top.certificate.issuer != top.certificate.subject {
        let Some(issuer) = find_issuer(&top, certificates)? else {
            break;
        };
        depth += 1;
        if depth > MAX_CHAIN_DEPTH {
            return Err(AuthError::ChainTooDeep);
        }
        top = issuer;
    }
    let mut name = [0u8; MAX_COMMON_NAME];
    let mut digest = Sha256::new();
    digest.update(common_name(signer.certificate.subject, &mut name)?);
    digest.update(top.certificate.tbs);
    Ok(PrivateSigner {
        digest: digest.finalize().into(),
        top_level: top.certificate.encoded,
    })
}

/// A certificate in `certificates` that issued and signed `certificate`.
fn find_issuer<'a>(
    certificate: &PolicyCertificate<'_>,
    certificates: &[&'a [u8]],
) -> Result<Option<PolicyCertificate<'a>>, AuthError> {
    for raw in certificates {
        let Some(candidate) = parse_certificate(raw)? else {
            continue;
        };
        if candidate.certificate.encoded != certificate.certificate.encoded
            && candidate.certificate.subject == certificate.certificate.issuer
            && verify_certificate(certificate, &candidate)
        {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// EDK2's CN buffer holds 127 bytes and a terminator.
const MAX_COMMON_NAME: usize = 127;
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// The first commonName of the DER `name` as EDK2's X509GetCommonName returns
/// it: converted to UTF-8, cut to 127 bytes, then at the first NUL.
fn common_name<'b>(
    name: &[u8],
    buffer: &'b mut [u8; MAX_COMMON_NAME],
) -> Result<&'b [u8], AuthError> {
    let mut names = Tlv::parse(name)?.contents(tag::SEQUENCE)?;
    while !names.is_empty() {
        let mut attributes = names.read()?.contents(tag::SET)?;
        while !attributes.is_empty() {
            let mut attribute = attributes.read()?.contents(tag::SEQUENCE)?;
            if attribute.read()?.oid()? != OID_COMMON_NAME {
                continue;
            }
            let length = utf8(attribute.read()?, buffer)?;
            let text = buffer
                .get(..length)
                .ok_or(AuthError::CertificateParseError)?;
            let end = text.iter().position(|byte| *byte == 0).unwrap_or(length);
            return text.get(..end).ok_or(AuthError::CertificateParseError);
        }
    }
    Err(AuthError::NoSuitableKey)
}

/// Convert a directory string to UTF-8 like OpenSSL's ASN1_STRING_to_UTF8
/// (one-byte strings as Latin-1), keeping the bytes that fit in `buffer`.
fn utf8(value: Tlv<'_>, buffer: &mut [u8; MAX_COMMON_NAME]) -> Result<usize, AuthError> {
    const UTF8_STRING: u8 = 0x0c;
    const NUMERIC_STRING: u8 = 0x12;
    const PRINTABLE_STRING: u8 = 0x13;
    const T61_STRING: u8 = 0x14;
    const IA5_STRING: u8 = 0x16;
    const VISIBLE_STRING: u8 = 0x1a;
    const UNIVERSAL_STRING: u8 = 0x1c;
    const BMP_STRING: u8 = 0x1e;

    let mut length = 0usize;
    let mut push = |byte: u8| {
        if let Some(slot) = buffer.get_mut(length) {
            *slot = byte;
            length += 1;
        }
    };
    let mut push_char = |code: u32| -> Result<(), AuthError> {
        let character = char::from_u32(code).ok_or(AuthError::CertificateParseError)?;
        let mut encoded = [0u8; 4];
        let code = u32::from(character);
        let used = if code < 0x80 {
            encoded[0] = code as u8;
            1
        } else if code < 0x800 {
            encoded[0] = 0xc0 | (code >> 6) as u8;
            encoded[1] = 0x80 | (code & 0x3f) as u8;
            2
        } else if code < 0x1_0000 {
            encoded[0] = 0xe0 | (code >> 12) as u8;
            encoded[1] = 0x80 | ((code >> 6) & 0x3f) as u8;
            encoded[2] = 0x80 | (code & 0x3f) as u8;
            3
        } else {
            encoded[0] = 0xf0 | (code >> 18) as u8;
            encoded[1] = 0x80 | ((code >> 12) & 0x3f) as u8;
            encoded[2] = 0x80 | ((code >> 6) & 0x3f) as u8;
            encoded[3] = 0x80 | (code & 0x3f) as u8;
            4
        };
        encoded.iter().take(used).for_each(|byte| push(*byte));
        Ok(())
    };
    match value.tag {
        UTF8_STRING => {
            let text =
                core::str::from_utf8(value.value).map_err(|_| AuthError::CertificateParseError)?;
            text.chars()
                .try_for_each(|character| push_char(u32::from(character)))?;
        }
        NUMERIC_STRING | PRINTABLE_STRING | T61_STRING | IA5_STRING | VISIBLE_STRING => value
            .value
            .iter()
            .try_for_each(|byte| push_char(u32::from(*byte)))?,
        BMP_STRING | UNIVERSAL_STRING => {
            let width = if value.tag == BMP_STRING { 2 } else { 4 };
            let units = value.value.chunks_exact(width);
            if !units.remainder().is_empty() {
                return Err(AuthError::CertificateParseError);
            }
            units
                .map(|unit| {
                    unit.iter()
                        .fold(0u32, |code, byte| code << 8 | u32::from(*byte))
                })
                .try_for_each(&mut push_char)?;
        }
        _ => return Err(AuthError::NoSuitableKey),
    }
    Ok(length)
}

/// `digestAlgorithms` must be exactly SHA-256.
fn validate_digest_algorithms(set: Tlv<'_>) -> Result<(), AuthError> {
    validate_sha256_algorithm(set.inner()?)
}

fn validate_sha256_algorithm(algorithm: Tlv<'_>) -> Result<(), AuthError> {
    let algorithm = AlgorithmIdentifier::parse(algorithm)?;
    if algorithm.oid != oid::SHA256 {
        return Err(AuthError::CryptoError);
    }
    if !algorithm.is(oid::SHA256) {
        return Err(AuthError::InvalidHeader);
    }
    Ok(())
}

#[inline(never)]
fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[inline(never)]
fn signed_attributes_digest(
    attributes: Option<SignedAttributes<'_>>,
    content_hash: &[u8; 32],
) -> Result<[u8; 32], AuthError> {
    let Some(attributes) = attributes else {
        return Ok(*content_hash);
    };
    if attributes.content_type()? != oid::DATA {
        return Err(AuthError::InvalidHeader);
    }
    if !constant_time_eq(attributes.message_digest()?, content_hash) {
        return Err(AuthError::SignatureVerificationFailed);
    }
    Ok(attributes.digest())
}

/// `None` for a well-formed certificate this policy cannot use.
fn parse_certificate(der: &[u8]) -> Result<Option<PolicyCertificate<'_>>, AuthError> {
    let certificate = Certificate::parse(der).map_err(|_| AuthError::CertificateParseError)?;
    let signature_algorithm = AlgorithmIdentifier::parse(certificate.signature_algorithm)
        .map_err(|_| AuthError::CertificateParseError)?;
    if signature_algorithm.oid != oid::SHA256_WITH_RSA_ENCRYPTION {
        return Ok(None);
    }
    if !signature_algorithm.is(oid::SHA256_WITH_RSA_ENCRYPTION) {
        return Err(AuthError::CertificateParseError);
    }
    // The parser keeps no SPKI algorithm: a non-RSA key fails to decode.
    let Ok(key) = certificate.rsa_public_key() else {
        return Ok(None);
    };
    if key.modulus.len() > MAX_RSA_BYTES || key.exponent().is_none() {
        return Ok(None);
    }
    let decode_error = |_: DecodeError| AuthError::CertificateParseError;
    let basic_constraints = certificate.basic_constraints().map_err(decode_error)?;
    let key_usage = certificate.key_usage().map_err(decode_error)?;
    Ok(Some(PolicyCertificate {
        certificate,
        key,
        subject_key_identifier: certificate.subject_key_identifier().map_err(decode_error)?,
        ca: basic_constraints.filter(|constraints| {
            constraints.ca && key_usage.is_none_or(|usage| usage.key_cert_sign())
        }),
    }))
}

fn find_signer<'a>(
    identifier: SignerIdentifier<'_>,
    certificates: &[&'a [u8]],
) -> Result<Option<PolicyCertificate<'a>>, AuthError> {
    for raw in certificates {
        let Some(candidate) = parse_certificate(raw)? else {
            continue;
        };
        let matches = match identifier {
            SignerIdentifier::IssuerAndSerialNumber { issuer, serial } => {
                candidate.certificate.issuer == issuer && candidate.certificate.serial == serial
            }
            SignerIdentifier::SubjectKeyIdentifier(identifier) => candidate
                .subject_key_identifier
                .is_some_and(|candidate| constant_time_eq(candidate, identifier)),
        };
        if matches {
            return Ok(Some(candidate));
        }
    }
    Ok(None)
}

/// Accept `cert_raw` if it equals or is directly signed by `trusted_raw`,
/// reject an over-deep chain, or return `None` to search for its issuers.
/// `depth` CA certificates lie below `trusted_raw`; without any, it need not
/// be a CA itself.
#[inline(never)]
fn decide_direct_trust(
    cert_raw: &[u8],
    trusted_raw: &[u8],
    depth: usize,
) -> Result<Option<bool>, AuthError> {
    if cert_raw == trusted_raw {
        return Ok(Some(true));
    }
    if depth >= MAX_CHAIN_DEPTH {
        return Err(AuthError::ChainTooDeep);
    }
    let (Some(certificate), Some(trusted)) = (
        parse_certificate(cert_raw)?,
        parse_certificate(trusted_raw)?,
    ) else {
        return Ok(None);
    };
    if certificate.certificate.issuer == trusted.certificate.subject
        && (depth == 0 || trusted.permits_intermediates(depth))
        && verify_certificate(&certificate, &trusted)
    {
        return Ok(Some(true));
    }
    Ok(None)
}

/// Validate `issuer_raw` as a CA certificate that issued and signed `cert_raw`
/// and may have `intermediates` CA certificates below it.
#[inline(never)]
fn verify_issuer_link(
    cert_raw: &[u8],
    issuer_raw: &[u8],
    intermediates: usize,
) -> Result<bool, AuthError> {
    let Some(issuer) = parse_certificate(issuer_raw)? else {
        return Ok(false);
    };
    if issuer.certificate.encoded == cert_raw || !issuer.permits_intermediates(intermediates) {
        return Ok(false);
    }
    let Some(certificate) = parse_certificate(cert_raw)? else {
        return Ok(false);
    };
    Ok(certificate.certificate.issuer == issuer.certificate.subject
        && verify_certificate(&certificate, &issuer))
}

#[inline(never)]
fn certificate_authorized(
    signer_raw: &[u8],
    trusted_raw: &[u8],
    certificates: &[&[u8]],
) -> Result<bool, AuthError> {
    /// One certificate on the current issuer path (`None` = `signer_raw`,
    /// `Some(index)` = `certificates[index]`) and the next candidate issuer
    /// index to try for it. Keeping only indices here and parsing inside the
    /// non-nested leaf helpers keeps `SetVariable` well within the 8 KiB
    /// AArch64/RISC-V UEFI caller stack floor.
    #[derive(Clone, Copy)]
    struct Step {
        certificate: Option<usize>,
        next: usize,
    }

    // Depth-first search over issuer links, in the order a recursive search
    // would try them. The explicit path keeps the stack depth static, so the
    // link-time audit can bound SetVariable.
    let mut path = heapless::Vec::<Step, MAX_CHAIN_DEPTH>::new();
    if let Some(accepted) = decide_direct_trust(signer_raw, trusted_raw, 0)? {
        return Ok(accepted);
    }
    path.push(Step {
        certificate: None,
        next: 0,
    })
    .map_err(|_| AuthError::ChainTooDeep)?;
    while let Some((step, below)) = path.split_last_mut() {
        let intermediates = below.len();
        let current_index = step.certificate;
        let candidate_index = step.next;
        let Some(&issuer_raw) = certificates.get(candidate_index) else {
            path.pop();
            continue;
        };
        step.next += 1;
        let cert_raw = match current_index {
            None => signer_raw,
            Some(index) => *certificates
                .get(index)
                .ok_or(AuthError::CertificateParseError)?,
        };
        if !verify_issuer_link(cert_raw, issuer_raw, intermediates)? {
            continue;
        }
        match decide_direct_trust(issuer_raw, trusted_raw, path.len())? {
            Some(accepted) => return Ok(accepted),
            None => path
                .push(Step {
                    certificate: Some(candidate_index),
                    next: 0,
                })
                .map_err(|_| AuthError::ChainTooDeep)?,
        }
    }
    Ok(false)
}

#[inline(never)]
fn verify_certificate(certificate: &PolicyCertificate<'_>, issuer: &PolicyCertificate<'_>) -> bool {
    if certificate.certificate.has_unknown_critical_extension() {
        return false;
    }
    let digest = sha256(certificate.certificate.tbs);
    verify_rsa_signature(issuer, certificate.certificate.signature, &digest)
}

fn verify_rsa_signature(
    certificate: &PolicyCertificate<'_>,
    signature: &[u8],
    digest: &[u8; 32],
) -> bool {
    certificate
        .key
        .exponent()
        .is_some_and(|exponent| exponent <= MAX_RSA_EXPONENT)
        && certificate
            .key
            .verify_pkcs1v15_sha256::<RSA_LIMBS>(signature, digest)
}

#[cfg(test)]
mod tests {
    use super::certificate_authorized;

    #[test]
    fn chain_constraints_of_intermediates_are_enforced() {
        // From gen_constraints.sh next to them.
        macro_rules! certificate {
            ($name:literal) => {
                include_bytes!(concat!(
                    "../../../crabefi-core/src/efi/auth/testdata/",
                    $name
                ))
                .as_slice()
            };
        }
        let sub = certificate!("constraint-sub.der");
        let limited_1 = certificate!("constraint-path1.der");
        let limited_0 = certificate!("constraint-path0.der");
        let pk = certificate!("pk.der");
        let verify = |trusted: &[u8], intermediates: &[&[u8]]| {
            certificate_authorized(certificate!("constraint-leaf.der"), trusted, intermediates)
        };
        assert_eq!(verify(pk, &[sub, limited_1]), Ok(true));
        assert_eq!(verify(pk, &[sub, limited_0]), Ok(false));
        assert_eq!(
            verify(pk, &[certificate!("constraint-unknown.der"), limited_1]),
            Ok(false)
        );
        // The limit also holds for an enrolled CA.
        assert_eq!(verify(limited_1, &[sub]), Ok(true));
        assert_eq!(verify(limited_0, &[sub]), Ok(false));
    }
}
