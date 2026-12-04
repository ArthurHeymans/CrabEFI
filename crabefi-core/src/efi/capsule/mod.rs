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
pub mod fmp;
pub mod header;
pub mod result;
pub mod rmap;
#[cfg(feature = "capsule-update")]
pub mod trial;

#[cfg(any(feature = "capsule-update", test))]
use crabefi_runtime_abi::capsule::{
    CAPSULE_HEADER_SIZE, RETAINED_RESERVATION_CAPSULE_GUID, RETAINED_RESERVATION_MARKER,
    RETAINED_RESERVATION_WRAPPER_GUID,
};

#[cfg(feature = "capsule-update")]
use crate::platform::CapsuleBackend;

pub use header::{CapsuleError, CapsuleType};
pub use result::{CapsuleResult, CapsuleResultStatus};

/// Process all pending capsules from both delivery paths.
///
/// This is the main entry point called during boot initialization.
///
/// # Capsule Sources
///
/// 1. **Coreboot table capsules** (`LB_TAG_CAPSULE`): Capsules that were
///    delivered via `UpdateCapsule()` on the previous boot, stored in
///    `CapsuleUpdateData*` variables, and coalesced by coreboot.
///
/// 2. **ESP capsule files**: Capsule files placed in `\EFI\UpdateCapsule\`
///    on the EFI System Partition by the OS.
///
/// # Arguments
///
/// - `backend`: Platform-specific capsule operations (flash writes, trust store, etc.)
///
/// # Returns
///
/// The number of capsules successfully applied. If any capsule was applied,
/// the caller should trigger a system reset.
/// Whether this boot started with a capsule-on-disk request, before capsule
/// processing cleared it. Backends whose slots may only change in a
/// capsule-update boot can ask this. Set by [`latch_update_boot`].
static UPDATE_BOOT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Record whether this is a capsule-update boot; call once before
/// [`trial::check`] and [`process_pending_capsules`].
#[cfg(feature = "capsule-update")]
pub fn latch_update_boot() {
    UPDATE_BOOT.store(
        disk::is_file_capsule_delivery_requested(),
        core::sync::atomic::Ordering::Release,
    );
}

/// See [`latch_update_boot`].
pub fn update_boot() -> bool {
    UPDATE_BOOT.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(feature = "capsule-update")]
pub fn process_pending_capsules(backend: &mut dyn CapsuleBackend) -> usize {
    let mut applied_count = 0;

    // Source 1: Capsules from platform-provided reserved memory regions.
    let platform_capsules = crate::handoff::get().capsule_regions.clone();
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
    let mut disk_capsule_count = 0;
    let file_capsule_delivery_requested = disk::is_file_capsule_delivery_requested();
    if file_capsule_delivery_requested {
        log::info!("File-based capsule delivery requested via OsIndications");

        let disk_capsules = disk::scan_esp_for_capsules();
        disk_capsule_count = disk_capsules.len();

        // Clear the OsIndications bits *before* applying anything: if
        // processing crashes or power is lost part-way, the next boot must
        // not re-enter capsule processing for the same request. The OS
        // re-requests delivery if no capsule result reports success. If the
        // request cannot be cleared, applying would repeat on every boot,
        // since a successful update resets: apply nothing.
        let disk_capsules = if disk::clear_os_indications_capsule_bits() {
            disk_capsules
        } else {
            log::error!("Not applying ESP capsules: the request could not be cleared");
            alloc::vec::Vec::new()
        };

        for (i, capsule) in disk_capsules.iter().enumerate() {
            log::info!(
                "Processing ESP capsule '{}' ({} bytes)",
                capsule.filename,
                capsule.data.len()
            );

            let result_index = platform_capsule_count + i;
            let result = apply::apply_capsule(&capsule.data, backend);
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

#[cfg(any(feature = "capsule-update", test))]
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

#[cfg(test)]
mod tests {
    use super::*;
    use zerocopy::IntoBytes as _;
    use zerocopy::little_endian::U32;

    fn reservation(inner_guid: &[u8; 16], marker: &[u8; 4]) -> [u8; 64] {
        let mut data = [0u8; 64];
        let wrapper_hdr = header::RawCapsuleHeader {
            capsule_guid: RETAINED_RESERVATION_WRAPPER_GUID,
            header_size: U32::new(CAPSULE_HEADER_SIZE as u32),
            flags: U32::new(header::CAPSULE_FLAGS_PERSIST_ACROSS_RESET),
            capsule_image_size: U32::new(data.len() as u32),
        };
        data[..CAPSULE_HEADER_SIZE].copy_from_slice(wrapper_hdr.as_bytes());
        let private = &mut data[CAPSULE_HEADER_SIZE..];
        let private_hdr = header::RawCapsuleHeader {
            capsule_guid: *inner_guid,
            header_size: U32::new(CAPSULE_HEADER_SIZE as u32),
            flags: U32::new(header::CAPSULE_FLAGS_PERSIST_ACROSS_RESET),
            capsule_image_size: U32::new(private.len() as u32),
        };
        private[..CAPSULE_HEADER_SIZE].copy_from_slice(private_hdr.as_bytes());
        private[CAPSULE_HEADER_SIZE..CAPSULE_HEADER_SIZE + marker.len()].copy_from_slice(marker);
        data
    }

    #[test]
    fn retained_reservation_requires_wrapper_private_guid_and_marker() {
        assert_eq!(
            &RETAINED_RESERVATION_WRAPPER_GUID,
            header::EDK2_CAPSULE_ON_DISK_GUID.as_bytes()
        );
        assert!(is_retained_reservation_capsule(&reservation(
            &RETAINED_RESERVATION_CAPSULE_GUID,
            &RETAINED_RESERVATION_MARKER,
        )));
        assert!(!is_retained_reservation_capsule(&reservation(
            header::WINDOWS_UX_CAPSULE_GUID.as_bytes(),
            &RETAINED_RESERVATION_MARKER,
        )));
        assert!(!is_retained_reservation_capsule(&reservation(
            &RETAINED_RESERVATION_CAPSULE_GUID,
            b"NOPE",
        )));
        let mut wrong_wrapper = reservation(
            &RETAINED_RESERVATION_CAPSULE_GUID,
            &RETAINED_RESERVATION_MARKER,
        );
        wrong_wrapper[..16].copy_from_slice(header::WINDOWS_UX_CAPSULE_GUID.as_bytes());
        assert!(!is_retained_reservation_capsule(&wrong_wrapper));
        let mut truncated_private = reservation(
            &RETAINED_RESERVATION_CAPSULE_GUID,
            &RETAINED_RESERVATION_MARKER,
        );
        let private_image_size = CAPSULE_HEADER_SIZE + 24;
        truncated_private[private_image_size..private_image_size + 4]
            .copy_from_slice(U32::new(32).as_bytes());
        assert!(!is_retained_reservation_capsule(&truncated_private));
    }
}
