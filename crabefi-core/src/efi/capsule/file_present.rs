//! Updates that a capsule file starts without `OsIndications`
//! ([`CapsuleFileTrigger::FilePresent`](crate::platform::CapsuleFileTrigger)).
//!
//! The file is the request, and it is consumed before the first erase, as the
//! bit in `OsIndications` is. A power cut after that loses the update, never
//! the running firmware, and no file can start the same update twice.
//!
//! Nobody asked for these files to be read: nothing is written before a file
//! passed every check.

use alloc::vec::Vec;

use super::apply::{self, Release};
use super::disk::{self, PageBuffer, ReadBudget};
use super::result::{self, CapsuleResult, CapsuleResultStatus};
use crate::boot_policy;
use crate::drivers::storage::StorageDevice;
use crate::platform::CapsuleBackend;

/// Install the newest release among the capsule files. Returns whether one was
/// installed; `result_index` is the number of its `Capsule####` variable.
pub(super) fn process(backend: &mut dyn CapsuleBackend, result_index: usize) -> bool {
    let requested = disk::is_file_capsule_delivery_requested();
    if requested && !disk::clear_os_indications_capsule_bits() {
        log::error!("Not applying ESP capsules: the request could not be cleared");
        return false;
    }
    let result = match take_newest(backend, requested) {
        // This repeats the checks. A backend may keep only the image it
        // verified last, and writes no other.
        Ok(data) => apply::apply_capsule(&data, backend),
        // An OS that asked reads the result.
        Err(refusal) if requested => refusal,
        Err(_) => return false,
    };
    result::record_capsule_result(result_index, &result);
    result.status == CapsuleResultStatus::Success && result.updates_esrt
}

/// A stick that may not boot on its own may not start an update either.
pub(super) fn may_start_update(disk: &StorageDevice) -> bool {
    boot_policy::automatic_external_allowed() || !boot_policy::device_is_external(disk)
}

/// Load the newest release and delete its file. Only a release newer than the
/// running one counts, unless the OS `requested` the update.
fn take_newest(
    backend: &mut dyn CapsuleBackend,
    requested: bool,
) -> Result<PageBuffer, CapsuleResult> {
    let mut refusal = CapsuleResult::report_only(CapsuleResultStatus::Error);
    let Some(running) = backend.firmware_info().map(|info| info.version) else {
        return Err(refusal);
    };
    let budget = ReadBudget::default();
    let files = disk::find_capsule_files(&budget, may_start_update);
    let mut passed = Vec::new();
    let mut newest: Option<(Release, PageBuffer)> = None;
    for file in files.unwrap_or_default() {
        if !file.is_deletable(&budget) && !budget.is_spent() {
            log::warn!(
                "Ignoring capsule file {file}: it cannot be deleted (a read-only file or \
                 medium, FAT12, FAT16, or not cleanly unmounted)"
            );
            continue;
        }
        let Some(data) = file.read(&budget) else {
            if budget.is_spent() {
                log::error!("Ignoring all capsule files: too much to read, last {file}");
                return Err(refusal);
            }
            // If this is a copy of the chosen file, it stays. After a rollback
            // it can cause one more attempt, which deletes it.
            continue;
        };
        let release = match apply::check_capsule(&data, backend) {
            Ok(release) => release,
            Err(result) => {
                log::warn!("Ignoring capsule file {file}: {:?}", result.status);
                // Junk does not hide why a firmware image was refused.
                if !refusal.updates_esrt {
                    refusal = result;
                }
                continue;
            }
        };
        if !requested && release.version <= running {
            log::info!(
                "Ignoring capsule file {file}: release {:#x} is not newer than {running:#x}",
                release.version
            );
            continue;
        }
        passed.push((file, release.digest));
        if newest
            .as_ref()
            .is_none_or(|(newest, _)| release.version > newest.version)
        {
            newest = Some((release, data));
        }
    }
    let (release, data) = newest.ok_or(refusal)?;

    // Copies on other ESPs, such as a mirrored one, are the same request.
    for (file, digest) in passed {
        if digest != release.digest {
            continue;
        }
        log::info!("Deleting capsule file {file} before installing it");
        if let Err(error) = file.delete() {
            log::error!(
                "Not installing release {:#x}: cannot delete its file {file}: {error:?}",
                release.version
            );
            return Err(CapsuleResult::failure(
                CapsuleResultStatus::Error,
                release.version,
            ));
        }
    }
    Ok(data)
}

#[cfg(test)]
#[path = "file_present_tests.rs"]
mod tests;
