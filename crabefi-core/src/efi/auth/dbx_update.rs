use crabefi_efi_types::{
    authentication::{
        EfiTime, EfiVariableAuthentication2, SignatureIterator, SignatureListIterator,
        validate_signature_database,
    },
    secure_boot::{
        DBX_NAME, EFI_CERT_SHA256_GUID, EFI_CERT_TYPE_PKCS7_GUID, EFI_CERT_X509_GUID,
        EFI_CERT_X509_SHA256_GUID, EFI_IMAGE_SECURITY_DATABASE_GUID,
    },
};

use super::crypto::{sha256, verify_pkcs7_signature_chain};
use super::variables::{kek_database, pk_database};
use super::{AuthError, is_setup_mode};
use crate::drivers::block::BlockDevice;
use crate::fs::fat::FatFilesystem;
use crate::fs::gpt;
use alloc::vec::Vec;

const MAX_DBX_SIZE: usize = 1024 * 1024;

const DBX_AUTH_PATHS: &[&str] = &[
    "EFI\\keys\\dbxupdate.auth",
    "EFI\\keys\\DBXUPDATE.auth",
    "EFI\\keys\\dbx.auth",
    "EFI\\keys\\DBX.auth",
    "EFI\\updatedbx\\dbxupdate.auth",
    "EFI\\updatedbx\\DBXUPDATE.auth",
    "EFI\\Microsoft\\Boot\\dbxupdate.auth",
    "EFI\\MICROSOFT\\BOOT\\DBXUPDATE.auth",
];

const DBX_RAW_PATHS: &[&str] = &[
    "EFI\\keys\\dbx.bin",
    "EFI\\keys\\DBX.bin",
    "EFI\\keys\\dbx.esl",
    "EFI\\keys\\DBX.esl",
    "EFI\\updatedbx\\dbx.bin",
    "EFI\\updatedbx\\DBX.bin",
    "EFI\\Microsoft\\Boot\\dbx.bin",
    "EFI\\MICROSOFT\\BOOT\\DBX.bin",
];

#[derive(Debug, Clone, Copy)]
pub enum DbxSource {
    Authenticated(&'static str),
    Raw(&'static str),
}

impl DbxSource {
    fn as_str(&self) -> &'static str {
        match self {
            DbxSource::Authenticated(s) => s,
            DbxSource::Raw(s) => s,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DbxEnrollmentResult {
    pub sha256_count: usize,
    pub x509_count: usize,
    pub source: &'static str,
}

#[cfg_attr(
    not(feature = "ui"),
    expect(dead_code, reason = "only used when the ui feature is enabled")
)]
pub(crate) struct DbxPreview {
    pub entries: DbxEnrollmentResult,
    pub timestamp: Option<EfiTime>,
    pub signer_sha256: Option<[u8; 32]>,
    pub append: bool,
}

#[cfg(feature = "ui")]
pub(crate) fn preview_dbx_update(data: &[u8], source: DbxSource) -> Result<DbxPreview, AuthError> {
    match source {
        DbxSource::Authenticated(src) => inspect_authenticated_dbx_update(data, src),
        DbxSource::Raw(src) if is_setup_mode() => Ok(DbxPreview {
            entries: apply_raw_dbx_update(data, src)?,
            timestamp: None,
            signer_sha256: None,
            append: false,
        }),
        DbxSource::Raw(_) => Err(AuthError::SignatureVerificationFailed),
    }
}

pub fn find_dbx_file() -> Option<(Vec<u8>, DbxSource)> {
    if let Some((data, source)) = search_all_disks_for_dbx(DBX_AUTH_PATHS) {
        return Some((data, DbxSource::Authenticated(source)));
    }

    if is_setup_mode() {
        if let Some((data, source)) = search_all_disks_for_dbx(DBX_RAW_PATHS) {
            log::warn!("Using raw dbx file in Setup Mode - this is less secure");
            return Some((data, DbxSource::Raw(source)));
        }
    } else {
        log::debug!("Not in Setup Mode - skipping raw dbx files (require signature)");
    }

    None
}

fn search_all_disks_for_dbx(paths: &[&str]) -> Option<(Vec<u8>, &'static str)> {
    super::search_all_disks(|disk, label| search_disk_for_dbx(disk, label, paths))
}

fn search_disk_for_dbx(
    disk: &mut dyn BlockDevice,
    source: &'static str,
    paths: &[&str],
) -> Option<(Vec<u8>, &'static str)> {
    let partitions = gpt::Gpt::read(disk).ok()?.into_partitions();

    for partition in &partitions {
        if !partition.is_esp {
            continue;
        }

        let mut fat = match FatFilesystem::new(disk, partition.first_lba) {
            Ok(fs) => fs,
            Err(_) => continue,
        };

        if let Some(data) = try_load_dbx_file(&mut fat, paths) {
            return Some((data, source));
        }
    }

    None
}

fn try_load_dbx_file(fat: &mut FatFilesystem<'_>, paths: &[&str]) -> Option<Vec<u8>> {
    for path in paths {
        if let Ok(size) = fat.file_size(path)
            && size > 0
            && size <= MAX_DBX_SIZE as u32
        {
            let mut buffer = alloc::vec![0u8; size as usize];
            if let Ok(bytes_read) = fat.read_file_all(path, &mut buffer)
                && bytes_read == size as usize
            {
                log::info!("Loaded dbx update file: {} ({} bytes)", path, bytes_read);
                return Some(buffer);
            }
        }
    }
    None
}

pub fn enroll_dbx_from_file() -> Result<DbxEnrollmentResult, AuthError> {
    log::info!("Searching for dbx update file on ESP...");

    let (data, source) = find_dbx_file().ok_or_else(|| {
        log::warn!("No dbx update file found on any ESP");
        AuthError::NoSuitableKey
    })?;

    enroll_dbx_data(data, source)
}

pub(crate) fn enroll_dbx_data(
    data: Vec<u8>,
    source: DbxSource,
) -> Result<DbxEnrollmentResult, AuthError> {
    let source_str = source.as_str();
    log::info!("Found dbx update ({} bytes) on {}", data.len(), source_str);

    let (result, append) = match source {
        DbxSource::Authenticated(src) => {
            let preview = inspect_authenticated_dbx_update(&data, src)?;
            (preview.entries, preview.append)
        }
        DbxSource::Raw(src) => {
            if !is_setup_mode() {
                log::error!("Raw dbx files require Setup Mode");
                return Err(AuthError::SignatureVerificationFailed);
            }
            let result = apply_raw_dbx_update(&data, src)?;
            super::boot::persist_key_variable(
                crabefi_efi_types::secure_boot::SecureBootVariable::Dbx,
                &data,
            )?;
            super::boot::refresh_key_databases();
            return Ok(result);
        }
    };

    submit_dbx_update(&data, append, |attributes, bytes| {
        crate::efi::runtime_image::client::variables::set(
            &r_efi::efi::Guid::from_bytes(&EFI_IMAGE_SECURITY_DATABASE_GUID),
            DBX_NAME,
            attributes,
            bytes,
        )
    })?;
    super::boot::refresh_key_databases();

    log::info!(
        "dbx updated: {} SHA-256 hashes, {} certificates from {}",
        result.sha256_count,
        result.x509_count,
        result.source
    );

    Ok(result)
}

fn submit_dbx_update(
    data: &[u8],
    append: bool,
    set: impl FnOnce(u32, &[u8]) -> r_efi::efi::Status,
) -> Result<(), AuthError> {
    let status = set(dbx_attributes(append), data);
    if status == r_efi::efi::Status::SUCCESS {
        Ok(())
    } else {
        log::error!("Runtime Services rejected dbx update: {status:?}");
        Err(if status == r_efi::efi::Status::OUT_OF_RESOURCES {
            AuthError::BufferTooSmall
        } else {
            AuthError::AccessDenied
        })
    }
}

fn dbx_attributes(append: bool) -> u32 {
    super::attributes::SECURE_BOOT_ATTRS
        | if append {
            super::attributes::APPEND_WRITE
        } else {
            0
        }
}

fn inspect_authenticated_dbx_update(
    data: &[u8],
    source: &'static str,
) -> Result<DbxPreview, AuthError> {
    if data.len() > 48 * 1024 {
        return Err(AuthError::InputTooLarge);
    }
    let auth_header = EfiVariableAuthentication2::from_bytes(data).ok_or_else(|| {
        log::error!("Failed to parse EFI_VARIABLE_AUTHENTICATION_2 header");
        AuthError::InvalidHeader
    })?;

    if auth_header.auth_info.cert_type != EFI_CERT_TYPE_PKCS7_GUID
        || auth_header.auth_info.hdr.w_revision != super::WIN_CERT_REVISION
        || auth_header.auth_info.hdr.w_certificate_type != super::WIN_CERT_TYPE_EFI_GUID
    {
        log::error!("dbx update certificate type is not PKCS#7");
        return Err(AuthError::InvalidHeader);
    }

    let sig_list_data = auth_header
        .variable_data(data)
        .ok_or(AuthError::InvalidHeader)?;
    validate_payload_size(sig_list_data)?;

    let update_timestamp = auth_header.time_stamp;

    if !update_timestamp.is_valid() || !update_timestamp.has_zero_authentication_fields() {
        log::error!("dbx update timestamp is malformed");
        return Err(AuthError::InvalidTimestamp);
    }

    let pkcs7_data = auth_header.cert_data(data).ok_or_else(|| {
        log::error!("Failed to extract PKCS#7 data from dbx update");
        AuthError::InvalidHeader
    })?;

    let (signer_sha256, append) = verify_dbx_signer(pkcs7_data, &update_timestamp, sig_list_data)?
        .ok_or_else(|| {
            log::error!("dbx update signature verification failed");
            AuthError::SignatureVerificationFailed
        })?;

    log::info!("dbx update signature verified successfully");

    let replay_floor = super::boot::dbx_replay_floor()?;
    if !append && !update_timestamp.is_after(&replay_floor) {
        log::error!("dbx update timestamp is not newer than current (possible downgrade attack)");
        return Err(AuthError::InvalidTimestamp);
    }

    Ok(DbxPreview {
        entries: apply_signature_list_entries(sig_list_data, source)?,
        timestamp: Some(update_timestamp),
        signer_sha256: Some(signer_sha256),
        append,
    })
}

fn apply_raw_dbx_update(
    data: &[u8],
    source: &'static str,
) -> Result<DbxEnrollmentResult, AuthError> {
    validate_payload_size(data)?;
    apply_signature_list_entries(data, source)
}

fn validate_payload_size(data: &[u8]) -> Result<(), AuthError> {
    if data.len() > crabefi_runtime_abi::MAX_VARIABLE_DATA_SIZE {
        Err(AuthError::InputTooLarge)
    } else {
        Ok(())
    }
}

/// Per UEFI spec, authenticated variables sign:
/// - VariableName (UCS-2, null-terminated)
/// - VendorGuid
/// - Attributes
/// - Timestamp
/// - Variable content
fn build_dbx_signed_data(timestamp: &EfiTime, content: &[u8], attributes: u32) -> Vec<u8> {
    let mut data = Vec::new();

    // Variable name "dbx" in UCS-2 (without null terminator for signing)
    data.extend_from_slice(&[0x64, 0x00, 0x62, 0x00, 0x78, 0x00]); // "dbx"

    // Vendor GUID
    data.extend_from_slice(&EFI_IMAGE_SECURITY_DATABASE_GUID);

    // Attributes (4 bytes, little-endian)
    data.extend_from_slice(&attributes.to_le_bytes());

    // Timestamp (16 bytes)
    // Copy the EfiTime fields directly
    data.extend_from_slice(&timestamp.year.to_le_bytes());
    data.push(timestamp.month);
    data.push(timestamp.day);
    data.push(timestamp.hour);
    data.push(timestamp.minute);
    data.push(timestamp.second);
    data.push(timestamp.pad1);
    data.extend_from_slice(&timestamp.nanosecond.to_le_bytes());
    data.extend_from_slice(&timestamp.timezone.to_le_bytes());
    data.push(timestamp.daylight);
    data.push(timestamp.pad2);

    // Variable content (signature lists)
    data.extend_from_slice(content);

    data
}

fn verify_dbx_signer(
    pkcs7_data: &[u8],
    timestamp: &EfiTime,
    content: &[u8],
) -> Result<Option<([u8; 32], bool)>, AuthError> {
    let signed =
        crabefi_pkcs7::cms::SignedData::parse(pkcs7_data).map_err(|_| AuthError::InvalidHeader)?;
    validate_cms_certificates(&signed)?;

    {
        let kek = kek_database();
        let trusted: Vec<&[u8]> = kek.x509_certificates().collect();
        if let Some(verified) = verify_signer_variants(pkcs7_data, timestamp, content, &trusted)? {
            log::info!("dbx update verified with KEK certificate");
            return Ok(Some(verified));
        }
    }
    {
        let pk = pk_database();
        let trusted: Vec<&[u8]> = pk.x509_certificates().collect();
        if let Some(verified) = verify_signer_variants(pkcs7_data, timestamp, content, &trusted)? {
            log::info!("dbx update verified with PK certificate");
            return Ok(Some(verified));
        }
    }

    log::warn!("dbx update signature did not verify against any KEK or PK certificate");
    Ok(None)
}

fn verify_signer_variants(
    pkcs7_data: &[u8],
    timestamp: &EfiTime,
    content: &[u8],
    trusted: &[&[u8]],
) -> Result<Option<([u8; 32], bool)>, AuthError> {
    for append in [true, false] {
        let signed_data = build_dbx_signed_data(timestamp, content, dbx_attributes(append));
        if let Some(signer) =
            verify_with_trusted(pkcs7_data, &signed_data, trusted.iter().copied())?
        {
            return Ok(Some((signer, append)));
        }
    }
    Ok(None)
}

fn validate_cms_certificates(signed: &crabefi_pkcs7::cms::SignedData) -> Result<(), AuthError> {
    validate_digest_algorithm(signed.digest_algorithms.inner()?)?;
    if signed.encapsulated_content.content_type != crabefi_pkcs7::oid::DATA
        || signed.encapsulated_content.content.is_some()
    {
        return Err(AuthError::InvalidHeader);
    }
    for signer in signed.signers() {
        let signer = signer?;
        validate_digest_algorithm(signer.digest_algorithm)?;
        if let Some(attributes) = signer.signed_attributes
            && attributes.content_type()? != crabefi_pkcs7::oid::DATA
        {
            return Err(AuthError::InvalidHeader);
        }
    }
    for (i, certificate) in signed.certificates().enumerate() {
        if i >= 16 || certificate.tag != crabefi_pkcs7::der::tag::SEQUENCE {
            return Err(AuthError::InvalidHeader);
        }
        if certificate.encoded.len() > 16 * 1024 {
            return Err(AuthError::InputTooLarge);
        }
    }
    if signed.signers().count() > 8 {
        return Err(AuthError::InvalidHeader);
    }
    Ok(())
}

fn validate_digest_algorithm(algorithm: crabefi_pkcs7::der::Tlv<'_>) -> Result<(), AuthError> {
    let algorithm = crabefi_pkcs7::x509::AlgorithmIdentifier::parse(algorithm)?;
    if !algorithm.is(crabefi_pkcs7::oid::SHA256) {
        return Err(AuthError::CryptoError);
    }
    Ok(())
}

fn verify_with_trusted<'a>(
    pkcs7_data: &[u8],
    signed_data: &[u8],
    trusted: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Option<[u8; 32]>, AuthError> {
    for cert_data in trusted {
        if validate_dbx_certificate(cert_data).is_err() {
            continue;
        }
        match verify_pkcs7_signature_chain(pkcs7_data, signed_data, cert_data, true) {
            Ok(Some(chain))
                if chain
                    .certificates
                    .iter()
                    .all(|certificate| validate_dbx_certificate(certificate).is_ok()) =>
            {
                return Ok(chain.end_entity().map(sha256));
            }
            Ok(_) => continue,
            Err(e) => {
                log::debug!("dbx verification error: {e:?}");
                continue;
            }
        }
    }
    Ok(None)
}

fn validate_dbx_certificate(der: &[u8]) -> Result<(), AuthError> {
    use crabefi_pkcs7::x509::{AlgorithmIdentifier, Certificate};
    if der.len() > 16 * 1024 {
        return Err(AuthError::InputTooLarge);
    }
    let cert = Certificate::parse(der).map_err(|_| AuthError::CertificateParseError)?;
    let algorithm = AlgorithmIdentifier::parse(cert.signature_algorithm)
        .map_err(|_| AuthError::CertificateParseError)?;
    if !algorithm.is(crabefi_pkcs7::oid::SHA256_WITH_RSA_ENCRYPTION) {
        return Err(AuthError::CryptoError);
    }
    let key = cert
        .rsa_public_key()
        .map_err(|_| AuthError::CertificateParseError)?;
    if !runtime_rsa_supported(key.modulus.len(), key.exponent()) {
        return Err(AuthError::CryptoError);
    }
    Ok(())
}

fn runtime_rsa_supported(bytes: usize, exponent: Option<u64>) -> bool {
    bytes <= 512 && exponent.is_some_and(|exponent| exponent <= u32::MAX as u64)
}

fn apply_signature_list_entries(
    data: &[u8],
    source: &'static str,
) -> Result<DbxEnrollmentResult, AuthError> {
    if !validate_signature_database(data) {
        return Err(AuthError::InvalidHeader);
    }
    let mut sha256_count = 0usize;
    let mut x509_count = 0usize;

    for (list, list_data) in SignatureListIterator::new(data) {
        let signature_type = list.signature_type;
        for (_, signature_data) in SignatureIterator::new(list, list_data) {
            let (count, valid) = match signature_type {
                EFI_CERT_SHA256_GUID => (&mut sha256_count, signature_data.len() == 32),
                EFI_CERT_X509_GUID => (&mut x509_count, !signature_data.is_empty()),
                // The TBSCertificate hash and the time of revocation.
                EFI_CERT_X509_SHA256_GUID => (&mut x509_count, signature_data.len() == 48),
                _ => continue,
            };
            if !valid {
                return Err(AuthError::InvalidHeader);
            }
            *count += 1;
        }
    }

    if sha256_count == 0 && x509_count == 0 {
        log::warn!("No valid entries found in dbx update");
        return Err(AuthError::InvalidHeader);
    }

    Ok(DbxEnrollmentResult {
        sha256_count,
        x509_count,
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microsoft_dbxupdate_cms_policy_and_signature_verify() {
        let data = include_bytes!("testdata/microsoft_dbxupdate_x64.bin");
        assert!(data.len() <= 48 * 1024, "fits the runtime envelope bound");
        let header = EfiVariableAuthentication2::from_bytes(data).expect("auth header parses");
        assert!(header.time_stamp.is_valid());
        let pkcs7 = header.cert_data(data).expect("pkcs7 present");
        let sig_lists = header.variable_data(data).expect("signature lists present");
        assert_eq!(sig_lists.len(), 21_292);
        validate_payload_size(sig_lists).expect("fits the runtime variable limit");

        let entries =
            apply_signature_list_entries(sig_lists, "fixture").expect("signature lists parse");
        assert_eq!((entries.sha256_count, entries.x509_count), (443, 0));

        let signed = crabefi_pkcs7::cms::SignedData::parse(pkcs7).expect("CMS parses");
        validate_cms_certificates(&signed).expect("CMS passes the runtime envelope limits");
        let certs: Vec<&[u8]> = signed
            .certificates()
            .map(|certificate| certificate.encoded)
            .collect();
        assert_eq!(certs.len(), 2);

        let (signer, append) =
            verify_signer_variants(pkcs7, &header.time_stamp, sig_lists, &[certs[1]])
                .expect("verification runs")
                .expect("verifies through the KEK CA chain");
        assert_eq!(signer, sha256(certs[0]));
        assert!(append, "Microsoft's update is signed for append writes");
        submit_dbx_update(data, append, |attributes, submitted| {
            assert_eq!(
                attributes,
                super::super::attributes::SECURE_BOOT_ATTRS
                    | super::super::attributes::APPEND_WRITE
            );
            assert_eq!(submitted, data);
            r_efi::efi::Status::SUCCESS
        })
        .unwrap();
        let replace_signed_data =
            build_dbx_signed_data(&header.time_stamp, sig_lists, dbx_attributes(false));
        assert_eq!(
            verify_with_trusted(pkcs7, &replace_signed_data, [certs[1]]).unwrap(),
            None
        );

        let unrelated = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crabefi-pkcs7/testdata/ca.der"
        ));
        assert_eq!(
            verify_signer_variants(
                pkcs7,
                &header.time_stamp,
                sig_lists,
                &[unrelated.as_slice()]
            )
            .unwrap(),
            None,
            "must not verify against an unrelated trust anchor"
        );
    }

    #[test]
    fn replace_submission_and_storage_errors_are_not_confused_with_append_or_bad_signatures() {
        assert_eq!(
            submit_dbx_update(&[1, 2], false, |attributes, bytes| {
                assert_eq!(attributes, super::super::attributes::SECURE_BOOT_ATTRS);
                assert_eq!(bytes, [1, 2]);
                r_efi::efi::Status::OUT_OF_RESOURCES
            }),
            Err(AuthError::BufferTooSmall)
        );
        assert_eq!(
            submit_dbx_update(&[], true, |_, _| r_efi::efi::Status::ACCESS_DENIED),
            Err(AuthError::AccessDenied)
        );
    }

    #[test]
    fn preview_rejects_oversized_inputs_before_review() {
        let data = alloc::vec![0; crabefi_runtime_abi::MAX_VARIABLE_DATA_SIZE + 1];
        assert!(matches!(
            apply_raw_dbx_update(&data, "test"),
            Err(AuthError::InputTooLarge)
        ));
        assert!(matches!(
            inspect_authenticated_dbx_update(&alloc::vec![0; 48 * 1024 + 1], "test"),
            Err(AuthError::InputTooLarge)
        ));
        assert_eq!(
            validate_dbx_certificate(&alloc::vec![0; 16 * 1024 + 1]),
            Err(AuthError::InputTooLarge)
        );
    }

    #[test]
    fn cms_preflight_rejects_unsupported_digest_declarations() {
        let data = include_bytes!("testdata/microsoft_dbxupdate_x64.bin");
        let header = EfiVariableAuthentication2::from_bytes(data).unwrap();
        let cms = header.cert_data(data).unwrap();
        let signed = crabefi_pkcs7::cms::SignedData::parse(cms).unwrap();
        for algorithm in [
            signed.digest_algorithms.inner().unwrap(),
            signed.signers().next().unwrap().unwrap().digest_algorithm,
        ] {
            let oid = algorithm
                .contents(crabefi_pkcs7::der::tag::SEQUENCE)
                .unwrap()
                .read()
                .unwrap();
            let last = oid.value.as_ptr() as usize - cms.as_ptr() as usize + oid.value.len() - 1;
            let mut changed = cms.to_vec();
            changed[last] ^= 1;
            let signed = crabefi_pkcs7::cms::SignedData::parse(&changed).unwrap();
            assert!(validate_cms_certificates(&signed).is_err());
        }
    }

    #[test]
    fn an_update_of_certificate_hashes_alone_is_accepted() {
        let data = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../test-apps/secure-boot-auth-test/fixtures/esp/sbtest/dbx-x509sha256.esl"
        ));
        let entries = apply_signature_list_entries(data, "fixture").expect("one revocation");
        assert_eq!((entries.sha256_count, entries.x509_count), (0, 1));
    }

    #[test]
    fn preview_skips_certificates_the_runtime_cannot_use() {
        let cms = include_bytes!("testdata/cms-ecdsa-rsa.der");
        let content = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crabefi-pkcs7/testdata/data.bin"
        ));
        let signed = crabefi_pkcs7::cms::SignedData::parse(cms).unwrap();
        assert_eq!(validate_cms_certificates(&signed), Ok(()));
        let ecdsa = include_bytes!("testdata/ecdsa-p384.der");
        let db_ca = include_bytes!("testdata/authenticode-db-ca.der");
        assert_eq!(
            verify_with_trusted(cms, content, [ecdsa.as_slice(), db_ca.as_slice()]),
            Ok(Some(sha256(include_bytes!(
                "testdata/authenticode-db-signer.der"
            ))))
        );
        assert_eq!(
            verify_with_trusted(cms, content, [ecdsa.as_slice()]),
            Ok(None)
        );
    }
}
