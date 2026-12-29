use alloc::vec::Vec;

use crabefi_efi_types::{
    authentication::EfiTime,
    secure_boot::{
        DBX_NAME, EFI_CERT_TYPE_PKCS7_GUID, EFI_GLOBAL_VARIABLE_GUID,
        EFI_IMAGE_SECURITY_DATABASE_GUID, SECURE_BOOT_ENABLE_NAME, SecureBootVariable,
    },
};
use crabefi_pkcs7::time::DateTime;
use crabefi_runtime_abi::VariableTimestamp;
use r_efi::efi::Guid;

use super::enrollment::{self, EnrollmentStatus};
use super::variables::{KeyDatabase, db_database, dbx_database, kek_database, pk_database};
use super::{AuthError, enter_setup_mode, enter_user_mode, is_setup_mode};
use crate::efi::varstore::get_variable_timestamp;

const SECURE_BOOT_KEY_ATTRS: u32 = super::attributes::NON_VOLATILE
    | super::attributes::BOOTSERVICE_ACCESS
    | super::attributes::RUNTIME_ACCESS
    | super::attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS;

struct DatabaseSnapshot {
    initialized: bool,
    data: Option<Vec<u8>>,
}

impl DatabaseSnapshot {
    const fn new() -> Self {
        Self {
            initialized: false,
            data: None,
        }
    }

    fn matches(&self, data: Option<&[u8]>) -> bool {
        self.initialized && self.data.as_deref() == data
    }
}

static KEY_DATABASE_SNAPSHOTS: spin::Mutex<[DatabaseSnapshot; 4]> =
    spin::Mutex::new([const { DatabaseSnapshot::new() }; 4]);

#[derive(Debug, Clone)]
pub struct SecureBootConfig {
    pub auto_enroll_defaults: bool,
    pub enable_secure_boot: bool,
}

impl Default for SecureBootConfig {
    fn default() -> Self {
        Self {
            auto_enroll_defaults: true,
            enable_secure_boot: cfg!(feature = "secure-boot-enforced"),
        }
    }
}

pub fn init_secure_boot(config: &SecureBootConfig) -> Result<EnrollmentStatus, AuthError> {
    log::info!("Initializing Secure Boot...");

    let keys_loaded = load_keys_from_variables();
    log::info!(
        "Loaded Secure Boot keys: PK={}, KEK={}, db={}, dbx={}",
        keys_loaded.pk_count,
        keys_loaded.kek_count,
        keys_loaded.db_count,
        keys_loaded.dbx_count
    );

    if keys_loaded.pk_enrolled {
        enter_user_mode();
        log::info!("Secure Boot: Entered User Mode (PK enrolled)");
    } else {
        enter_setup_mode();
        log::info!("Secure Boot: In Setup Mode (no PK enrolled)");

        if config.auto_enroll_defaults
            && (cfg!(feature = "secure-boot-enforced")
                || get_variable_data(
                    &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
                    SECURE_BOOT_ENABLE_NAME,
                )
                .is_none())
        {
            log::info!("Auto-enrolling Microsoft default keys...");
            match enroll_and_persist_default_keys() {
                Ok(()) => {
                    log::info!("Default keys enrolled and persisted successfully");
                }
                Err(e) => {
                    log::warn!("Failed to enroll default keys: {:?}", e);
                }
            }
        }
    }

    if config.enable_secure_boot && !load_secure_boot_enable_preference() {
        super::enable_secure_boot().map_err(|_| AuthError::CryptoError)?;
    }
    if super::is_secure_boot_enabled() {
        log::info!("Secure Boot: Enabled (from persisted preference)");
    } else if super::is_secure_boot_requested() {
        log::info!("Secure Boot: Preference enabled, awaiting PK enrollment");
    }

    Ok(enrollment::get_enrollment_status())
}

pub fn load_secure_boot_enable_preference() -> bool {
    if super::is_secure_boot_requested() {
        log::debug!("Loaded SecureBootEnable preference: enabled");
        return true;
    }
    log::debug!("SecureBootEnable preference not set or disabled");
    false
}

pub fn init_secure_boot_default() -> Result<EnrollmentStatus, AuthError> {
    init_secure_boot(&SecureBootConfig::default())
}

fn load_keys_from_variables() -> EnrollmentStatus {
    for variable in [
        SecureBootVariable::PK,
        SecureBootVariable::Kek,
        SecureBootVariable::Db,
        SecureBootVariable::Dbx,
    ] {
        refresh_key_database(variable, true, true);
    }
    enrollment::get_enrollment_status()
}

fn key_database(variable: SecureBootVariable) -> spin::MutexGuard<'static, KeyDatabase> {
    match variable {
        SecureBootVariable::PK => pk_database(),
        SecureBootVariable::Kek => kek_database(),
        SecureBootVariable::Db => db_database(),
        SecureBootVariable::Dbx => dbx_database(),
    }
}

fn refresh_key_database(
    variable: SecureBootVariable,
    restore_persistent_timestamp: bool,
    force: bool,
) -> bool {
    let guid = Guid::from_bytes(variable.guid());
    let data = match crate::efi::runtime_image::client::variables::try_get(&guid, variable.name()) {
        Ok(value) => value.map(|(_, data)| data),
        Err(status) => {
            log::error!("Cannot read {:?} ({:?})", variable, status);
            let mut database = key_database(variable);
            database.clear();
            database.set_incomplete();
            drop(database);
            KEY_DATABASE_SNAPSHOTS.lock()[variable.index()] = DatabaseSnapshot::new();
            return false;
        }
    };
    if !force && KEY_DATABASE_SNAPSHOTS.lock()[variable.index()].matches(data.as_deref()) {
        return true;
    }

    let mut database = key_database(variable);
    database.clear();
    if let Some(value) = data.as_deref()
        && !value.is_empty()
    {
        if let Err(error) = database.load_from_signature_lists(value) {
            log::warn!("Failed to parse {:?} variable: {:?}", variable, error);
        } else {
            log::debug!("Loaded {} {:?} entries", database.len(), variable);
            if restore_persistent_timestamp
                && let Some(timestamp) = get_variable_timestamp(&guid, variable.name())
            {
                database.set_timestamp(efi_time_from_timestamp(timestamp));
                log::debug!(
                    "Restored {:?} timestamp: {}-{:02}-{:02}",
                    variable,
                    timestamp.year,
                    timestamp.month,
                    timestamp.day
                );
            }
        }
    }
    drop(database);

    let mut snapshots = KEY_DATABASE_SNAPSHOTS.lock();
    snapshots[variable.index()] = DatabaseSnapshot {
        initialized: true,
        data,
    };
    true
}

pub(crate) fn refresh_key_databases() -> bool {
    refresh_key_databases_with_force(false)
}

pub(crate) fn force_refresh_key_databases() -> bool {
    refresh_key_databases_with_force(true)
}

fn refresh_key_databases_with_force(force: bool) -> bool {
    let mut read = true;
    for variable in [
        SecureBootVariable::PK,
        SecureBootVariable::Kek,
        SecureBootVariable::Db,
        SecureBootVariable::Dbx,
    ] {
        read &= refresh_key_database(variable, false, force);
    }
    read
}

#[cfg(feature = "ui")]
pub(crate) fn key_inventory_complete() -> bool {
    refresh_key_databases();
    [
        SecureBootVariable::PK,
        SecureBootVariable::Kek,
        SecureBootVariable::Db,
        SecureBootVariable::Dbx,
    ]
    .into_iter()
    .all(|variable| key_database(variable).is_complete())
}

pub(crate) fn get_variable_data(guid: &Guid, name: &[u16]) -> Option<Vec<u8>> {
    crate::efi::runtime_image::client::variables::get(guid, name).map(|(_, data)| data)
}

pub(crate) fn dbx_replay_floor() -> Result<EfiTime, AuthError> {
    let cached = *dbx_database().timestamp();
    let persisted = crate::efi::varstore::persistence::try_get_variable_timestamp(
        &Guid::from_bytes(&EFI_IMAGE_SECURITY_DATABASE_GUID),
        DBX_NAME,
    )
    .map_err(|_| {
        log::error!("Cannot determine the persisted dbx replay floor");
        AuthError::AccessDenied
    })?;
    Ok(replay_floor(cached, persisted))
}

fn replay_floor(cached: EfiTime, persisted: Option<VariableTimestamp>) -> EfiTime {
    match persisted.map(efi_time_from_timestamp) {
        Some(timestamp) if timestamp.is_after(&cached) => timestamp,
        _ => cached,
    }
}

fn efi_time_from_timestamp(timestamp: VariableTimestamp) -> EfiTime {
    EfiTime {
        year: timestamp.year,
        month: timestamp.month,
        day: timestamp.day,
        hour: timestamp.hour,
        minute: timestamp.minute,
        second: timestamp.second,
        pad1: timestamp.pad1,
        nanosecond: timestamp.nanosecond,
        timezone: timestamp.timezone,
        daylight: timestamp.daylight,
        pad2: timestamp.pad2,
    }
}

pub fn enroll_and_persist_default_keys() -> Result<(), AuthError> {
    if !is_setup_mode() {
        return Err(AuthError::AccessDenied);
    }

    for variable in [
        SecureBootVariable::PK,
        SecureBootVariable::Kek,
        SecureBootVariable::Db,
        SecureBootVariable::Dbx,
    ] {
        key_database(variable).clear();
    }

    if let Err(error) = enrollment::enroll_default_keys().and_then(|()| persist_key_databases()) {
        force_refresh_key_databases();
        return Err(error);
    }

    force_refresh_key_databases();
    Ok(())
}

pub fn persist_key_databases() -> Result<(), AuthError> {
    {
        let kek = kek_database();
        if !kek.is_empty() {
            let data = kek.to_signature_lists();
            if !data.is_empty() {
                persist_key_variable(SecureBootVariable::Kek, &data)?;
                log::debug!("Persisted KEK ({} bytes)", data.len());
            }
        }
    }

    {
        let db = db_database();
        if !db.is_empty() {
            let data = db.to_signature_lists();
            if !data.is_empty() {
                persist_key_variable(SecureBootVariable::Db, &data)?;
                log::debug!("Persisted db ({} bytes)", data.len());
            }
        }
    }

    {
        let dbx = dbx_database();
        if !dbx.is_empty() {
            let data = dbx.to_signature_lists();
            if !data.is_empty() {
                persist_key_variable(SecureBootVariable::Dbx, &data)?;
                log::debug!("Persisted dbx ({} bytes)", data.len());
            }
        }
    }

    {
        let pk = pk_database();
        if !pk.is_empty() {
            let data = pk.to_signature_lists();
            if !data.is_empty() {
                persist_key_variable(SecureBootVariable::PK, &data)?;
                log::debug!("Persisted PK ({} bytes)", data.len());
            }
        }
    }

    force_refresh_key_databases();
    log::info!("Secure Boot key databases persisted to SMMSTORE");
    Ok(())
}

include!(concat!(env!("OUT_DIR"), "/source_date_epoch.rs"));

const FIRMWARE_TIMESTAMP_FLOOR: i64 = 1_735_689_600;

static ISSUED_TIMESTAMPS: spin::Mutex<[i64; 4]> = spin::Mutex::new([i64::MIN; 4]);

fn next_firmware_timestamp(
    variable: SecureBootVariable,
    guid: &Guid,
    name: &[u16],
) -> Result<EfiTime, AuthError> {
    #[cfg(target_arch = "x86_64")]
    let mm_floor = crate::efi::payload_mm::active().then(|| {
        crate::efi::payload_mm::auth_timestamp(guid, name).map_err(|status| {
            log::error!(
                "Cannot read the MM timestamp floor ({status:?}); refusing authenticated write"
            );
            AuthError::AccessDenied
        })
    });
    #[cfg(not(target_arch = "x86_64"))]
    let mm_floor: Option<Result<Option<[u8; 16]>, AuthError>> = None;
    let persisted = if let Some(floor) = mm_floor {
        floor?.map(|bytes| utc_seconds(&zerocopy::transmute!(bytes)))
    } else {
        match crate::efi::varstore::persistence::try_get_variable_timestamp(guid, name) {
            Ok(timestamp) => timestamp.map(|t| utc_seconds(&efi_time_from_timestamp(t))),
            Err(crate::efi::varstore::VarStoreError::NotInitialized) => None,
            Err(_) => {
                log::error!(
                    "Cannot read persisted timestamp history; refusing authenticated write"
                );
                return Err(AuthError::AccessDenied);
            }
        }
    };
    let mut issued = ISSUED_TIMESTAMPS.lock();
    let previous = persisted
        .into_iter()
        .fold(issued[variable.index()], i64::max);
    let next = next_timestamp_after(previous);
    issued[variable.index()] = next;
    Ok(efi_time_from_unix(next))
}

fn next_timestamp_after(previous: i64) -> i64 {
    let build_date = i64::try_from(SOURCE_DATE_EPOCH).unwrap_or(i64::MAX);
    previous
        .saturating_add(1)
        .max(build_date)
        .max(FIRMWARE_TIMESTAMP_FLOOR)
}

const EFI_UNSPECIFIED_TIMEZONE: i16 = 0x7FF;

fn utc_seconds(time: &EfiTime) -> i64 {
    let local = DateTime {
        year: time.year,
        month: time.month,
        day: time.day,
        hour: time.hour,
        minute: time.minute,
        second: time.second,
    }
    .unix_timestamp();
    match time.timezone {
        EFI_UNSPECIFIED_TIMEZONE => local,
        timezone => local - i64::from(timezone) * 60,
    }
}

fn efi_time_from_unix(seconds: i64) -> EfiTime {
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = era * 400 + year_of_era + i64::from(month <= 2);
    EfiTime {
        year: year as u16,
        month: month as u8,
        day: day as u8,
        hour: (second_of_day / 3_600) as u8,
        minute: (second_of_day / 60 % 60) as u8,
        second: (second_of_day % 60) as u8,
        ..EfiTime::zero()
    }
}

pub(crate) fn persist_key_variable(
    var_type: SecureBootVariable,
    data: &[u8],
) -> Result<(), AuthError> {
    let envelope = prepare_key_variable(var_type, data)?;
    submit_key_variable(var_type, &envelope, data.is_empty())
}

fn prepare_key_variable(var_type: SecureBootVariable, data: &[u8]) -> Result<Vec<u8>, AuthError> {
    let guid = Guid::from_bytes(var_type.guid());
    let name = var_type.name();
    use zerocopy::IntoBytes;

    let timestamp = next_firmware_timestamp(var_type, &guid, name)?;
    let mut envelope = Vec::new();
    envelope
        .try_reserve_exact(40usize.saturating_add(data.len()))
        .map_err(|_| AuthError::BufferTooSmall)?;
    envelope.extend_from_slice(timestamp.as_bytes());
    envelope.extend_from_slice(&24u32.to_le_bytes());
    envelope.extend_from_slice(&super::WIN_CERT_REVISION.to_le_bytes());
    envelope.extend_from_slice(&super::WIN_CERT_TYPE_EFI_GUID.to_le_bytes());
    envelope.extend_from_slice(&EFI_CERT_TYPE_PKCS7_GUID);
    envelope.extend_from_slice(data);
    Ok(envelope)
}

fn submit_key_variable(
    var_type: SecureBootVariable,
    envelope: &[u8],
    deletion: bool,
) -> Result<(), AuthError> {
    let status = crate::efi::runtime_image::client::variables::set(
        &Guid::from_bytes(var_type.guid()),
        var_type.name(),
        SECURE_BOOT_KEY_ATTRS,
        envelope,
    );
    if status == r_efi::efi::Status::SUCCESS
        || (deletion && status == r_efi::efi::Status::NOT_FOUND)
    {
        Ok(())
    } else if status == r_efi::efi::Status::OUT_OF_RESOURCES {
        Err(AuthError::BufferTooSmall)
    } else {
        log::error!(
            "SetVariable rejected {:?} enrollment: {:?}",
            var_type,
            status
        );
        Err(AuthError::CryptoError)
    }
}

pub fn get_enrollment_summary() -> (usize, usize, usize, usize) {
    let pk_count = pk_database().len();
    let kek_count = kek_database().len();
    let db_count = db_database().len();
    let dbx_count = dbx_database().len();
    (pk_count, kek_count, db_count, dbx_count)
}

#[cfg(feature = "ui")]
pub(crate) fn has_stored_keys() -> bool {
    [
        SecureBootVariable::PK,
        SecureBootVariable::Kek,
        SecureBootVariable::Db,
        SecureBootVariable::Dbx,
    ]
    .iter()
    .any(|variable| {
        get_variable_data(&Guid::from_bytes(variable.guid()), variable.name())
            .is_some_and(|data| !data.is_empty())
    })
}

pub fn clear_all_keys() -> Result<(), AuthError> {
    log::warn!("Clearing all Secure Boot keys by physical-presence setup action!");

    let deletions = [
        SecureBootVariable::Dbx,
        SecureBootVariable::Db,
        SecureBootVariable::Kek,
    ]
    .into_iter()
    .map(|variable| prepare_key_variable(variable, &[]).map(|envelope| (variable, envelope)))
    .collect::<Result<Vec<_>, _>>()?;

    if super::persist_secure_boot_enable_preference(false) != r_efi::efi::Status::SUCCESS {
        return Err(AuthError::CryptoError);
    }

    if !is_setup_mode() {
        let status = crate::efi::runtime_image::bridge::delete_pk_from_setup();
        if status != r_efi::efi::Status::SUCCESS {
            log::error!("Setup PK deletion failed: {:?}", status);
            force_refresh_key_databases();
            return Err(AuthError::CryptoError);
        }
        force_refresh_key_databases();
        if !is_setup_mode() {
            return Err(AuthError::AccessDenied);
        }
    }

    for (variable, envelope) in deletions {
        if let Err(error) = submit_key_variable(variable, &envelope, true) {
            force_refresh_key_databases();
            log::error!("Key clearing interrupted: {error:?}; repair storage and retry clear-all");
            return Err(AuthError::PartialKeyClear);
        }
    }

    force_refresh_key_databases();
    log::info!("All Secure Boot keys cleared - system in Setup Mode");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        EFI_UNSPECIFIED_TIMEZONE, efi_time_from_timestamp, efi_time_from_unix,
        next_timestamp_after, replay_floor, utc_seconds,
    };
    use crabefi_efi_types::authentication::EfiTime;

    #[test]
    fn replay_floor_survives_same_session_refresh_and_authenticated_deletion() {
        let accepted = crabefi_runtime_abi::VariableTimestamp {
            year: 2028,
            month: 1,
            day: 1,
            ..Default::default()
        };
        let older = efi_time_from_timestamp(crabefi_runtime_abi::VariableTimestamp {
            year: 2027,
            month: 1,
            day: 1,
            ..Default::default()
        });
        let cleared_cache = EfiTime {
            year: 0,
            month: 0,
            day: 0,
            ..older
        };
        let same_update = efi_time_from_timestamp(accepted);
        assert!(!same_update.is_after(&replay_floor(older, Some(accepted))));
        assert!(!same_update.is_after(&replay_floor(cleared_cache, Some(accepted))));
        assert!(replay_floor(cleared_cache, Some(accepted)).is_after(&older));
        let newer = EfiTime {
            year: 2029,
            ..same_update
        };
        assert!(newer.is_after(&replay_floor(cleared_cache, Some(accepted))));
        assert!(!older.is_after(&replay_floor(older, None)));
    }

    fn date(time: &EfiTime) -> (u16, u8, u8, u8, u8, u8) {
        (
            time.year,
            time.month,
            time.day,
            time.hour,
            time.minute,
            time.second,
        )
    }

    #[test]
    fn efi_time_from_unix_matches_known_dates() {
        for (seconds, expected) in [
            (0, (1970, 1, 1, 0, 0, 0)),
            (951_782_400, (2000, 2, 29, 0, 0, 0)),
            (1_790_368_857, (2026, 9, 25, 20, 40, 57)),
            (253_402_300_799, (9999, 12, 31, 23, 59, 59)),
        ] {
            let time = efi_time_from_unix(seconds);
            assert_eq!(date(&time), expected);
            assert!(time.is_valid());
            assert!(time.has_zero_authentication_fields());
            assert_eq!(utc_seconds(&time), seconds);
        }
    }

    #[test]
    fn firmware_timestamps_follow_any_previous_timezone() {
        for timezone in [-1440, -60, 0, 60, 1440, EFI_UNSPECIFIED_TIMEZONE] {
            let previous = EfiTime {
                timezone,
                nanosecond: 999_999_999,
                ..efi_time_from_unix(4_102_444_800)
            };
            let next = efi_time_from_unix(next_timestamp_after(utc_seconds(&previous)));
            assert!(next.is_valid());
            assert!(next.is_after(&previous), "timezone {timezone}");
        }
    }
}
