use super::variables::{KeyDatabase, KeyDatabaseEntry, db_database, kek_database, pk_database};
use crabefi_efi_types::secure_boot::EFI_CERT_X509_GUID;

use super::{AuthError, enter_user_mode};

pub use crabefi_efi_types::secure_boot::defaults::CRABEFI_OWNER_GUID;
use crabefi_efi_types::secure_boot::defaults::{
    MICROSOFT_KEK_CA_2011, MICROSOFT_OWNER_GUID, MICROSOFT_UEFI_CA_2011,
    MICROSOFT_WINDOWS_PRODUCTION_PCA_2011,
};

fn x509_cert_type() -> [u8; 16] {
    EFI_CERT_X509_GUID
}

fn add_certificate_entry(
    db: &mut KeyDatabase,
    cert_data: &[u8],
    owner: &[u8; 16],
) -> Result<(), AuthError> {
    let entry = KeyDatabaseEntry {
        cert_type: x509_cert_type(),
        data: cert_data.to_vec(),
        owner: *owner,
    };
    db.add_entry(entry)
}

pub fn enroll_microsoft_kek() -> Result<(), AuthError> {
    log::info!("Enrolling Microsoft Corporation KEK CA 2011");
    let mut db = kek_database();
    add_certificate_entry(&mut db, MICROSOFT_KEK_CA_2011, &MICROSOFT_OWNER_GUID)?;
    log::info!(
        "Microsoft KEK CA 2011 enrolled ({} bytes)",
        MICROSOFT_KEK_CA_2011.len()
    );
    Ok(())
}

pub fn enroll_microsoft_windows_production_db() -> Result<(), AuthError> {
    log::info!("Enrolling Microsoft Windows Production PCA 2011");
    let mut db = db_database();
    add_certificate_entry(
        &mut db,
        MICROSOFT_WINDOWS_PRODUCTION_PCA_2011,
        &MICROSOFT_OWNER_GUID,
    )?;
    log::info!(
        "Microsoft Windows Production PCA 2011 enrolled ({} bytes)",
        MICROSOFT_WINDOWS_PRODUCTION_PCA_2011.len()
    );
    Ok(())
}

pub fn microsoft_uefi_ca_db_certificate() -> &'static [u8] {
    MICROSOFT_UEFI_CA_2011
}

pub fn enroll_microsoft_uefi_ca_db() -> Result<(), AuthError> {
    log::info!("Enrolling Microsoft Corporation UEFI CA 2011");
    let mut db = db_database();
    add_certificate_entry(&mut db, MICROSOFT_UEFI_CA_2011, &MICROSOFT_OWNER_GUID)?;
    log::info!(
        "Microsoft Corporation UEFI CA 2011 enrolled ({} bytes)",
        MICROSOFT_UEFI_CA_2011.len()
    );
    Ok(())
}

pub fn enroll_default_pk() -> Result<(), AuthError> {
    let mut db = pk_database();
    if let Some(cert) = SB_PK {
        log::info!("Enrolling the build's Platform Key ({} bytes)", cert.len());
        return add_certificate_entry(&mut db, cert, &CRABEFI_OWNER_GUID);
    }
    log::info!("Enrolling default Platform Key (using Microsoft KEK CA 2011)");

    add_certificate_entry(&mut db, MICROSOFT_KEK_CA_2011, &CRABEFI_OWNER_GUID)?;

    log::info!("Default PK enrolled");
    Ok(())
}

include!(concat!(env!("OUT_DIR"), "/secure_boot_keys.rs"));

fn enroll_build_certificates(
    db: &mut KeyDatabase,
    microsoft: &[&[u8]],
    owner: &[&[u8]],
) -> Result<(), AuthError> {
    for cert in microsoft {
        add_certificate_entry(db, cert, &MICROSOFT_OWNER_GUID)?;
    }
    for cert in owner {
        add_certificate_entry(db, cert, &CRABEFI_OWNER_GUID)?;
    }
    Ok(())
}

pub fn enroll_pk(cert_der: &[u8], owner: &[u8; 16]) -> Result<(), AuthError> {
    log::info!("Enrolling custom Platform Key ({} bytes)", cert_der.len());
    let mut db = pk_database();
    add_certificate_entry(&mut db, cert_der, owner)?;
    log::info!("Custom PK enrolled");
    Ok(())
}

pub fn enroll_kek(cert_der: &[u8], owner: &[u8; 16]) -> Result<(), AuthError> {
    log::info!(
        "Enrolling custom KEK certificate ({} bytes)",
        cert_der.len()
    );
    let mut db = kek_database();
    add_certificate_entry(&mut db, cert_der, owner)?;
    log::info!("Custom KEK enrolled");
    Ok(())
}

pub fn enroll_db_certificate(cert_der: &[u8], owner: &[u8; 16]) -> Result<(), AuthError> {
    log::info!("Enrolling custom db certificate ({} bytes)", cert_der.len());
    let mut db = db_database();
    add_certificate_entry(&mut db, cert_der, owner)?;
    log::info!("Custom db certificate enrolled");
    Ok(())
}

pub fn enroll_default_keys() -> Result<(), AuthError> {
    log::info!("Enrolling Microsoft default Secure Boot keys");

    enroll_microsoft_kek()?;
    enroll_build_certificates(&mut kek_database(), SB_MS_KEK, SB_KEK)?;

    enroll_microsoft_windows_production_db()?;
    enroll_microsoft_uefi_ca_db()?;
    enroll_build_certificates(&mut db_database(), SB_MS_DB, SB_DB)?;

    enroll_default_pk()?;

    enter_user_mode();

    log::info!("Default keys enrolled - system in User Mode");
    log::info!(
        "  KEK: {} certificate(s)",
        1 + SB_MS_KEK.len() + SB_KEK.len()
    );
    log::info!("  db:  {} certificate(s)", 2 + SB_MS_DB.len() + SB_DB.len());
    log::info!(
        "  PK:  1 certificate{}",
        if SB_PK.is_some() { " (build)" } else { "" }
    );

    Ok(())
}

pub fn get_enrollment_status() -> EnrollmentStatus {
    let pk_count = pk_database().len();
    let kek_count = kek_database().len();
    let db_count = db_database().len();
    let dbx_count = super::variables::dbx_database().len();

    EnrollmentStatus {
        pk_enrolled: pk_count > 0,
        pk_count,
        kek_count,
        db_count,
        dbx_count,
        setup_mode: super::is_setup_mode(),
        secure_boot_enabled: super::is_secure_boot_enabled(),
    }
}

#[derive(Debug, Clone)]
pub struct EnrollmentStatus {
    pub pk_enrolled: bool,
    pub pk_count: usize,
    pub kek_count: usize,
    pub db_count: usize,
    pub dbx_count: usize,
    pub setup_mode: bool,
    pub secure_boot_enabled: bool,
}
