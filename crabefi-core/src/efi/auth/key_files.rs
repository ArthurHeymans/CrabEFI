use super::enrollment::{self, CRABEFI_OWNER_GUID};
use super::{AuthError, enter_user_mode};
use crate::drivers::block::BlockDevice;
use crate::fs::fat::FatFilesystem;
use crate::fs::gpt;
use alloc::vec::Vec;

const MAX_CERT_SIZE: usize = 64 * 1024;

const USER_OWNER_GUID: [u8; 16] = CRABEFI_OWNER_GUID;

const PK_PATHS: &[&str] = &[
    "EFI\\keys\\PK.cer",
    "EFI\\keys\\PK.der",
    "EFI\\keys\\pk.cer",
    "EFI\\keys\\pk.der",
    "EFI\\KEYS\\PK.CER",
    "EFI\\KEYS\\PK.DER",
];

const KEK_PATHS: &[&str] = &[
    "EFI\\keys\\KEK.cer",
    "EFI\\keys\\KEK.der",
    "EFI\\keys\\kek.cer",
    "EFI\\keys\\kek.der",
];

const DB_PATHS: &[&str] = &[
    "EFI\\keys\\db.cer",
    "EFI\\keys\\db.der",
    "EFI\\keys\\DB.cer",
    "EFI\\keys\\DB.der",
];

pub struct KeyFileSearchResult {
    pub pk: Option<Vec<u8>>,
    pub kek: Option<Vec<u8>>,
    pub db: Option<Vec<u8>>,
    pub source: &'static str,
}

pub fn find_key_files() -> Option<KeyFileSearchResult> {
    super::search_all_disks(|disk, label| search_disk_for_keys(disk, label))
}

fn search_disk_for_keys(
    disk: &mut dyn BlockDevice,
    source: &'static str,
) -> Option<KeyFileSearchResult> {
    let partitions = gpt::Gpt::read(disk).ok()?.into_partitions();

    for partition in &partitions {
        if !partition.is_esp {
            continue;
        }

        let mut fat = match FatFilesystem::new(disk, partition.first_lba) {
            Ok(fs) => fs,
            Err(_) => continue,
        };

        let pk = try_load_file(&mut fat, PK_PATHS);
        let kek = try_load_file(&mut fat, KEK_PATHS);
        let db = try_load_file(&mut fat, DB_PATHS);

        if pk.is_some() || kek.is_some() || db.is_some() {
            return Some(KeyFileSearchResult {
                pk,
                kek,
                db,
                source,
            });
        }
    }

    None
}

fn try_load_file(fat: &mut FatFilesystem<'_>, paths: &[&str]) -> Option<Vec<u8>> {
    for path in paths {
        if let Ok(size) = fat.file_size(path)
            && size > 0
            && size <= MAX_CERT_SIZE as u32
        {
            let mut buffer = alloc::vec![0u8; size as usize];
            if let Ok(bytes_read) = fat.read_file_all(path, &mut buffer)
                && bytes_read == size as usize
            {
                log::info!("Loaded key file: {} ({} bytes)", path, bytes_read);
                return Some(buffer);
            }
        }
    }
    None
}

pub fn enroll_pk_from_file() -> Result<&'static str, AuthError> {
    log::info!("Searching for custom PK certificate on ESP...");

    let result = find_key_files().ok_or_else(|| {
        log::warn!("No key files found on any ESP");
        AuthError::NoSuitableKey
    })?;

    enroll_key_files(result)
}

pub(crate) fn validate_key_files(result: &KeyFileSearchResult) -> Result<(), AuthError> {
    validate_certificate(result.pk.as_deref().ok_or(AuthError::NoSuitableKey)?)?;
    if let Some(kek) = &result.kek {
        validate_certificate(kek)?;
    }
    if let Some(db) = &result.db {
        validate_certificate(db)?;
    }
    Ok(())
}

pub(crate) fn enroll_key_files(result: KeyFileSearchResult) -> Result<&'static str, AuthError> {
    if !super::is_setup_mode() {
        return Err(AuthError::AccessDenied);
    }
    validate_key_files(&result)?;
    let pk_data = result.pk.ok_or_else(|| {
        log::warn!("No PK certificate found (looked for EFI\\keys\\PK.cer)");
        AuthError::NoSuitableKey
    })?;

    log::info!(
        "Found PK certificate ({} bytes) on {}",
        pk_data.len(),
        result.source
    );

    let stored_before = key_database_bytes();

    let enrollment = (|| {
        {
            let mut pk_db = super::variables::pk_database();
            pk_db.clear();
        }
        {
            let mut kek_db = super::variables::kek_database();
            kek_db.clear();
        }
        {
            let mut db_db = super::variables::db_database();
            db_db.clear();
        }

        enrollment::enroll_microsoft_uefi_ca_db()?;
        log::info!("Enrolled Microsoft UEFI CA for shim/GRUB compatibility");

        if let Some(kek_data) = result.kek {
            log::info!("Found custom KEK certificate ({} bytes)", kek_data.len());
            enrollment::enroll_kek(&kek_data, &USER_OWNER_GUID)?;
        } else {
            enrollment::enroll_kek(&pk_data, &USER_OWNER_GUID)?;
            log::info!("Using custom PK as KEK");
        }

        if let Some(db_data) = result.db {
            log::info!("Found custom db certificate ({} bytes)", db_data.len());
            enrollment::enroll_db_certificate(&db_data, &USER_OWNER_GUID)?;
        }

        enrollment::enroll_pk(&pk_data, &USER_OWNER_GUID)?;

        enter_user_mode();

        super::boot::persist_key_databases()?;
        Ok::<(), AuthError>(())
    })();
    super::boot::force_refresh_key_databases();
    if let Err(error) = enrollment {
        let changed = changed_databases(&stored_before, &key_database_bytes());
        if changed.is_empty() {
            return Err(error);
        }
        log::error!(
            "Enrollment failed after durable changes to {}; stored keys match neither the previous nor the reviewed set",
            changed.join(", ")
        );
        return Err(AuthError::PartialEnrollment);
    }

    log::info!("Custom PK enrolled successfully from {}", result.source);
    Ok(result.source)
}

fn key_database_bytes() -> [alloc::vec::Vec<u8>; 4] {
    use crabefi_efi_types::secure_boot::SecureBootVariable;
    [
        SecureBootVariable::PK,
        SecureBootVariable::Kek,
        SecureBootVariable::Db,
        SecureBootVariable::Dbx,
    ]
    .map(|variable| {
        super::boot::get_variable_data(
            &r_efi::efi::Guid::from_bytes(variable.guid()),
            variable.name(),
        )
        .unwrap_or_default()
    })
}

fn changed_databases(
    before: &[alloc::vec::Vec<u8>; 4],
    after: &[alloc::vec::Vec<u8>; 4],
) -> alloc::vec::Vec<&'static str> {
    ["PK", "KEK", "db", "dbx"]
        .into_iter()
        .zip(before.iter().zip(after))
        .filter(|(_, (before, after))| before != after)
        .map(|(name, _)| name)
        .collect()
}

fn validate_certificate(data: &[u8]) -> Result<(), AuthError> {
    // Basic check: X.509 certificates start with SEQUENCE tag (0x30)
    if data.is_empty() || data[0] != 0x30 {
        log::error!("Invalid certificate format: not a DER-encoded X.509");
        return Err(AuthError::CertificateParseError);
    }

    match super::crypto::validate_x509_certificate(data) {
        Ok(()) => {
            log::debug!("Certificate validated successfully");
            Ok(())
        }
        Err(e) => {
            log::error!("Certificate validation failed: {:?}", e);
            Err(AuthError::CertificateParseError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_all_previewed_certificates_before_enrollment() {
        let cert = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../crabefi-pkcs7/testdata/ca.der"
        ));
        let mut files = KeyFileSearchResult {
            pk: Some(cert.to_vec()),
            kek: None,
            db: None,
            source: "test",
        };
        assert!(validate_key_files(&files).is_ok());
        files.kek = Some(alloc::vec![0, 1, 2]);
        assert!(matches!(
            validate_key_files(&files),
            Err(AuthError::CertificateParseError)
        ));
        files.kek = Some(cert.to_vec());
        files.db = Some(alloc::vec![0]);
        assert!(matches!(
            validate_key_files(&files),
            Err(AuthError::CertificateParseError)
        ));
        files.db = Some(cert.to_vec());
        assert!(validate_key_files(&files).is_ok());
        files.pk = None;
        assert!(matches!(
            validate_key_files(&files),
            Err(AuthError::NoSuitableKey)
        ));
    }

    #[test]
    fn changed_databases_reports_only_databases_that_differ() {
        let before = [
            alloc::vec![1],
            alloc::vec![2],
            alloc::vec![3],
            alloc::vec![4],
        ];
        assert!(changed_databases(&before, &before.clone()).is_empty());
        let after = [
            alloc::vec![1],
            alloc::vec![9],
            alloc::vec![8],
            alloc::vec![4],
        ];
        assert_eq!(changed_databases(&before, &after), ["KEK", "db"]);
        let mut dbx_only = before.clone();
        dbx_only[3].push(5);
        assert_eq!(changed_databases(&before, &dbx_only), ["dbx"]);
    }
}
