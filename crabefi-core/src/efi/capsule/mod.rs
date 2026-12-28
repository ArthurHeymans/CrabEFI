//! EFI Capsule Update Support
//!
//! This module implements boot-time capsule processing as a platform-agnostic
//! library. It handles capsules supplied in platform-reserved memory and files
//! discovered on the EFI System Partition. The separate runtime image stages
//! standard post-EBS `UpdateCapsule()` requests in its retained deferred
//! variable journal; this module remains boot-only and consumes the resulting
//! platform capsule handoff on a later boot.
//!
//! # Usage
//!
//! Call [`process_pending_capsules()`] during boot initialization, after
//! the variable store is initialized but before launching the OS.

#[cfg(feature = "capsule-update")]
pub mod apply;
#[cfg(feature = "capsule-update")]
pub mod auth;
pub mod disk;
#[cfg(feature = "capsule-update")]
mod file_present;
pub mod fmp;
pub mod header;
pub mod result;
pub mod rmap;
#[cfg(feature = "capsule-update")]
pub mod trial;

#[cfg(feature = "capsule-update")]
use crabefi_runtime_abi::capsule::{
    CAPSULE_HEADER_SIZE, RETAINED_RESERVATION_CAPSULE_GUID, RETAINED_RESERVATION_MARKER,
    RETAINED_RESERVATION_WRAPPER_GUID,
};

#[cfg(feature = "capsule-update")]
use crate::platform::{CapsuleBackend, CapsuleDelivery, CapsuleFileTrigger};

pub use header::{CapsuleError, CapsuleType};
pub use result::{CapsuleResult, CapsuleResultStatus};

/// Whether this boot may update the firmware: it started with a capsule-on-disk
/// request, before capsule processing cleared it, or it needs none
/// ([`FilePresent`](crate::platform::CapsuleFileTrigger::FilePresent)). Backends
/// whose slots may only change in a capsule-update boot can ask this. Set by
/// [`latch_update_boot`].
static UPDATE_BOOT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Record whether this is a capsule-update boot; call once before
/// [`trial::check`] and [`process_pending_capsules`].
#[cfg(feature = "capsule-update")]
pub fn latch_update_boot(trigger: CapsuleFileTrigger) {
    UPDATE_BOOT.store(
        trigger == CapsuleFileTrigger::FilePresent || disk::is_file_capsule_delivery_requested(),
        core::sync::atomic::Ordering::Release,
    );
}

/// See [`latch_update_boot`].
pub fn update_boot() -> bool {
    UPDATE_BOOT.load(core::sync::atomic::Ordering::Acquire)
}

/// Apply platform-coalesced capsules and the ESP files `trigger` allows. The
/// caller must reset before booting an OS if any update succeeded.
#[cfg(feature = "capsule-update")]
pub fn process_pending_capsules(
    backend: &mut dyn CapsuleBackend,
    delivery: CapsuleDelivery<'_>,
    trigger: CapsuleFileTrigger,
) -> usize {
    let mut applied_count = 0;
    let platform_capsules = match delivery {
        CapsuleDelivery::RuntimeAndDisk(regions) => regions,
        CapsuleDelivery::DiskOnly => &[],
    };
    let platform_capsule_count = platform_capsules.len();
    if platform_capsule_count > 0 {
        log::info!("Processing {} platform capsule(s)", platform_capsule_count);

        for (i, region) in platform_capsules.iter().enumerate() {
            log::info!(
                "Processing platform capsule {}: base={:#x}, size={}",
                i,
                region.base,
                region.size
            );

            // Safety: Platform code validated and coalesced this capsule data
            // into a contiguous reserved memory region.
            let capsule_data = unsafe {
                core::slice::from_raw_parts(region.base as *const u8, region.size as usize)
            };

            if is_retained_reservation_capsule(capsule_data) {
                log::info!("Recognized retained-journal reservation capsule; skipping application");
                continue;
            }

            let result = apply::apply_capsule(capsule_data, backend);
            result::record_capsule_result(i, &result);

            if result.status == CapsuleResultStatus::Success && result.updates_esrt {
                applied_count += 1;
            }
        }
    }

    // Source 2: ESP capsule files (capsule-on-disk)
    // Without slots a power cut would destroy the running firmware.
    if trigger == CapsuleFileTrigger::FilePresent && backend.firmware_slots().is_some() {
        // One update per boot: the files wait for the next one.
        let installed =
            applied_count == 0 && file_present::process(backend, platform_capsule_count);
        return applied_count + usize::from(installed);
    }
    let mut disk_capsule_count = 0;
    let file_capsule_delivery_requested = disk::is_file_capsule_delivery_requested();
    if file_capsule_delivery_requested {
        log::info!("File-based capsule delivery requested via OsIndications");

        let budget = match trigger {
            CapsuleFileTrigger::OsIndications => disk::ReadBudget::unlimited(),
            CapsuleFileTrigger::FilePresent => disk::ReadBudget::default(),
        };
        let files = disk::find_capsule_files(&budget, |disk| {
            trigger == CapsuleFileTrigger::OsIndications || file_present::may_start_update(disk)
        });

        // Clear the OsIndications bits *before* applying anything: if
        // processing crashes or power is lost part-way, the next boot must
        // not re-enter capsule processing for the same request. The OS
        // re-requests delivery if no capsule result reports success. If the
        // request cannot be cleared, applying would repeat on every boot,
        // since a successful update resets: apply nothing.
        if !disk::clear_os_indications_capsule_bits() {
            log::error!("Not applying ESP capsules: the request could not be cleared");
            return applied_count;
        }
        let too_much = CapsuleResult::report_only(CapsuleResultStatus::Error);
        if files.is_none() {
            result::record_capsule_result(platform_capsule_count, &too_much);
        }

        for file in files.unwrap_or_default() {
            let result_index = platform_capsule_count + disk_capsule_count;
            let result = match file.read(&budget) {
                Some(data) => {
                    log::info!("Processing ESP capsule {} ({} bytes)", file, data.len());
                    apply::apply_capsule(&data, backend)
                }
                None if budget.is_spent() => {
                    log::error!("Ignoring the remaining capsule files: too much to read");
                    result::record_capsule_result(result_index, &too_much);
                    break;
                }
                None => continue,
            };
            disk_capsule_count += 1;
            result::record_capsule_result(result_index, &result);

            if result.status == CapsuleResultStatus::Success && result.updates_esrt {
                applied_count += 1;
            }
        }
    }

    if applied_count > 0 {
        log::info!(
            "Capsule processing complete: {}/{} capsule(s) applied successfully",
            applied_count,
            platform_capsule_count + disk_capsule_count
        );
    }

    applied_count
}

/// `EFI_CAPSULE_VENDOR_GUID`, the GUID of the `CapsuleUpdateData*` variables.
const CAPSULE_VENDOR_GUID: r_efi::efi::Guid = r_efi::efi::Guid::from_fields(
    0x711c703f,
    0xc285,
    0x4b10,
    0xa3,
    0xb0,
    &[0x36, 0xec, 0xbd, 0x3c, 0x8b, 0xe2],
);

/// Delete `CapsuleUpdateData`, `CapsuleUpdateData1`, ... up to the first
/// missing one, where coreboot stops collecting capsules to coalesce.
pub fn delete_capsule_update_data() {
    use crate::efi::runtime_image::client::variables;

    for index in 0u32.. {
        let name = if index == 0 {
            alloc::string::String::from("CapsuleUpdateData")
        } else {
            alloc::format!("CapsuleUpdateData{index}")
        };
        let name16: alloc::vec::Vec<u16> = name.encode_utf16().chain([0]).collect();
        if variables::get(&CAPSULE_VENDOR_GUID, &name16).is_none() {
            return;
        }
        let status = variables::delete(&CAPSULE_VENDOR_GUID, &name16);
        if status != r_efi::efi::Status::SUCCESS {
            log::warn!("Failed to delete stale {}: {:?}", name, status);
            return;
        }
        log::info!("Deleted stale {}", name);
    }
}

#[cfg(feature = "capsule-update")]
fn is_retained_reservation_capsule(data: &[u8]) -> bool {
    let Ok(wrapper) = header::parse_capsule_header(data) else {
        return false;
    };
    if wrapper.capsule_guid.as_bytes() != &RETAINED_RESERVATION_WRAPPER_GUID
        || wrapper.header_size as usize != CAPSULE_HEADER_SIZE
        || wrapper.flags != header::CAPSULE_FLAGS_PERSIST_ACROSS_RESET
        || header::validate_capsule(&wrapper, data.len()).is_err()
    {
        return false;
    }
    let Some(private_data) =
        data.get(wrapper.header_size as usize..wrapper.capsule_image_size as usize)
    else {
        return false;
    };
    let Ok(private) = header::parse_capsule_header(private_data) else {
        return false;
    };
    private.capsule_guid.as_bytes() == &RETAINED_RESERVATION_CAPSULE_GUID
        && private.header_size as usize == CAPSULE_HEADER_SIZE
        && private.flags == header::CAPSULE_FLAGS_PERSIST_ACROSS_RESET
        && private.capsule_image_size as usize == private_data.len()
        && header::validate_capsule(&private, private_data.len()).is_ok()
        && private_data
            .get(CAPSULE_HEADER_SIZE..CAPSULE_HEADER_SIZE + RETAINED_RESERVATION_MARKER.len())
            == Some(RETAINED_RESERVATION_MARKER.as_slice())
}
