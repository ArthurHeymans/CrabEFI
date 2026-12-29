use alloc::vec::Vec;
use r_efi::efi::Status;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned, little_endian::U32};

use super::disk;
use super::result::{self, CapsuleResultStatus};
use crate::efi::runtime_image::client::variables;
use crate::logger::CRABEFI_SETTINGS_GUID;
use crate::platform::{CapsuleBackend, FmapRegion, StorageError};

pub const MAX_ATTEMPTS: u8 = 3;

const TRIAL: &str = "CrabEFIFirmwareTrial";
const CONFIRM: &str = "CrabEFIFirmwareConfirm";
const PENDING: &str = "CrabEFIFirmwareTrialPending";
const NON_VOLATILE: u32 = 0x1;
const BOOT_SERVICE_ACCESS: u32 = 0x2;
const RUNTIME_ACCESS: u32 = 0x4;
const TRIAL_ATTRIBUTES: u32 = NON_VOLATILE | BOOT_SERVICE_ACCESS;
const FORMAT: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Trial {
    attempts: u8,
    version: u32,
    slot: heapless::String<32>,
}

fn name(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(core::iter::once(0)).collect()
}

#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct TrialHeader {
    format: u8,
    attempts: u8,
    reserved: u8,
    slot_len: u8,
    version: U32,
}

fn encode(trial: &Trial) -> Vec<u8> {
    let header = TrialHeader {
        format: FORMAT,
        attempts: trial.attempts,
        reserved: 0,
        slot_len: trial.slot.len() as u8,
        version: U32::new(trial.version),
    };
    [header.as_bytes(), trial.slot.as_bytes()].concat()
}

fn decode(data: &[u8]) -> Option<Trial> {
    let (header, slot) = TrialHeader::ref_from_prefix(data).ok()?;
    if header.format != FORMAT {
        return None;
    }
    let slot = core::str::from_utf8(slot.get(..usize::from(header.slot_len))?).ok()?;
    let mut name = heapless::String::new();
    name.push_str(slot).ok()?;
    Some(Trial {
        attempts: header.attempts,
        version: header.version.get(),
        slot: name,
    })
}

fn load() -> Option<Trial> {
    variables::get(&CRABEFI_SETTINGS_GUID, &name(TRIAL))
        .filter(|(attributes, _)| *attributes == TRIAL_ATTRIBUTES)
        .and_then(|(_, data)| decode(&data))
}

fn store(trial: &Trial) -> bool {
    variables::set(
        &CRABEFI_SETTINGS_GUID,
        &name(TRIAL),
        TRIAL_ATTRIBUTES,
        &encode(trial),
    ) == Status::SUCCESS
}

fn finish() {
    let _ = variables::delete(&CRABEFI_SETTINGS_GUID, &name(TRIAL));
    let _ = variables::delete(&CRABEFI_SETTINGS_GUID, &name(CONFIRM));
}

fn failed(trial: &Trial) {
    result::record_last_attempt(trial.version, CapsuleResultStatus::Error);
    finish();
}

pub fn pending() -> bool {
    load().is_some()
}

pub fn start(slot: &FmapRegion, version: u32) -> bool {
    let _ = variables::delete(&CRABEFI_SETTINGS_GUID, &name(CONFIRM));
    let mut name = heapless::String::new();
    name.push_str(&slot.name).is_ok()
        && store(&Trial {
            attempts: 0,
            version,
            slot: name,
        })
}

pub fn check(backend: &mut dyn CapsuleBackend) -> bool {
    if backend.platform_owns_trial() {
        return false;
    }
    let Some(mut trial) = load() else {
        return false;
    };
    let Some(slots) = backend.firmware_slots() else {
        log::warn!("Dropping the firmware trial: no A/B slots");
        finish();
        return false;
    };
    if variables::get(&CRABEFI_SETTINGS_GUID, &name(CONFIRM)).is_some() {
        log::info!(
            "Firmware {} in slot '{}' confirmed",
            trial.version,
            trial.slot
        );
        finish();
        return false;
    }
    if slots.running.name != trial.slot {
        log::error!(
            "Firmware {} in slot '{}' did not boot; running '{}'",
            trial.version,
            trial.slot,
            slots.running.name
        );
        failed(&trial);
        return false;
    }
    if trial.attempts >= MAX_ATTEMPTS {
        return match backend.activate_slot(&slots.inactive) {
            Ok(()) => {
                log::warn!(
                    "Firmware {} not confirmed after {} boots: slot '{}' boots again",
                    trial.version,
                    trial.attempts,
                    slots.inactive.name
                );
                failed(&trial);
                disk::clear_os_indications_capsule_bits();
                true
            }
            Err(StorageError::WriteProtected) if !super::update_boot() => {
                if disk::request_file_capsule_delivery() {
                    log::warn!(
                        "Firmware {} not confirmed after {} boots: rolling back",
                        trial.version,
                        trial.attempts
                    );
                    true
                } else {
                    log::error!("Cannot request the rollback boot");
                    false
                }
            }
            Err(error) => {
                log::error!(
                    "Rolling back to slot '{}' failed: {:?}",
                    slots.inactive.name,
                    error
                );
                failed(&trial);
                disk::clear_os_indications_capsule_bits();
                false
            }
        };
    }
    trial.attempts += 1;
    if store(&trial) {
        log::info!(
            "Trial boot {} of {} of firmware {} in slot '{}'",
            trial.attempts,
            MAX_ATTEMPTS,
            trial.version,
            trial.slot
        );
    }
    crate::efi::varstore::import_variable_into_runtime(
        &CRABEFI_SETTINGS_GUID,
        &name(PENDING),
        BOOT_SERVICE_ACCESS | RUNTIME_ACCESS,
        &[1],
    );
    false
}
