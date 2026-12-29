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
const RSA_LIMBS: usize = 64;
const MAX_RSA_BYTES: usize = RSA_LIMBS * 8;
const MAX_RSA_EXPONENT: u64 = u32::MAX as u64;

impl From<DecodeError> for AuthError {
    fn from(_: DecodeError) -> Self {
        AuthError::InvalidHeader
    }
}

#[derive(Clone, Copy)]
struct PolicyCertificate<'a> {
    certificate: Certificate<'a>,
    key: RsaPublicKey<'a>,
    subject_key_identifier: Option<&'a [u8]>,
    ca: Option<BasicConstraints>,
}

impl PolicyCertificate<'_> {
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

pub struct PrivateSigner<'a> {
    pub digest: [u8; 32],
    pub top_level: &'a [u8],
}

pub fn private_signer(pkcs7_data: &[u8]) -> Result<PrivateSigner<'_>, AuthError> {
    if pkcs7_data.len() > super::MAX_AUTHENTICATED_ENVELOPE_SIZE {
        return Err(AuthError::OutOfResources);
    }
    let signed = SignedData::parse(pkcs7_data)?;
    let mut slots = [&[][..]; MAX_CERTIFICATES];
    let certificates = collect_certificates(&signed, &mut slots)?;
    let mut signers = signed.signers();
    let signer = signers.next().ok_or(AuthError::InvalidHeader)??;
    if signers.next().is_some() {
        return Err(AuthError::NoSuitableKey);
    }
    let signer = find_signer(signer.identifier, certificates)?.ok_or(AuthError::NoSuitableKey)?;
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

const MAX_COMMON_NAME: usize = 127;
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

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
    #[derive(Clone, Copy)]
    struct Step {
        certificate: Option<usize>,
        next: usize,
    }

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
        assert_eq!(verify(limited_1, &[sub]), Ok(true));
        assert_eq!(verify(limited_0, &[sub]), Ok(false));
    }
}
