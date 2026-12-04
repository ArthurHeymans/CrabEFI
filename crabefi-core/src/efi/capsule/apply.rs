//! Capsule Application (Flash Write Orchestration)
//!
//! This module handles the actual application of validated capsule images
//! to SPI flash, using the platform's `CapsuleBackend`.
//!
//! # Application Flow
//!
//! 1. Parse outer `EFI_CAPSULE_HEADER` and identify type
//! 2. For FMP capsules: parse `FMP_CAPSULE_HEADER`, iterate payload items
//! 3. For each payload item:
//!    a. Parse `FMP_CAPSULE_IMAGE_HEADER`
//!    b. Verify firmware GUID matches expected
//!    c. Parse and verify PKCS#7 authentication header
//!    d. Check firmware version >= LSV
//!    e. Parse RMAP manifest, validate against FMAP
//!    f. Write firmware image to approved flash regions
//! 4. Record result

use crate::platform::{CapsuleBackend, FirmwareSlots, FmapRegion, StorageError};

use super::auth;
use super::fmp;
use super::header::{self, CapsuleHeader, CapsuleType};
use super::result::{CapsuleResult, CapsuleResultStatus};
use super::rmap;

/// Maximum number of nested capsule-on-disk wrappers to unwrap.
///
/// Real delivery nests at most once (EDK2 wraps the on-disk file) or twice
/// (the retained-reservation capsule). Anything deeper is malformed. The
/// bound matters because unwrapping happens before any authentication: an
/// unbounded walk over nested 28-byte headers from an ESP file would
/// exhaust the boot stack.
const MAX_CAPSULE_WRAPPERS: usize = 8;

/// Apply a single capsule from a raw byte buffer.
///
/// `data` must contain the entire capsule image starting from the
/// `EFI_CAPSULE_HEADER`.
///
/// Returns a `CapsuleResult` describing the outcome (success or failure).
pub fn apply_capsule(mut data: &[u8], backend: &mut dyn CapsuleBackend) -> CapsuleResult {
    let mut wrappers = 0;
    loop {
        let hdr = match header::parse_capsule_header(data) {
            Ok(h) => h,
            Err(e) => {
                log::error!("Failed to parse capsule header: {:?}", e);
                return CapsuleResult::report_only(CapsuleResultStatus::ErrorInvalidImage);
            }
        };
        let capsule_type = header::identify_capsule_type(&hdr.capsule_guid);

        if let Err(e) = header::validate_capsule(&hdr, data.len()) {
            log::error!("Capsule validation failed: {:?}", e);
            return if capsule_type == CapsuleType::Fmp {
                CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0)
            } else {
                CapsuleResult::report_only(CapsuleResultStatus::ErrorInvalidImage)
            };
        }

        log::info!(
            "Processing capsule: type={:?}, size={}, flags={:#x}",
            capsule_type,
            hdr.capsule_image_size,
            hdr.flags
        );

        match capsule_type {
            CapsuleType::Fmp => return apply_fmp_capsule(&hdr, data, backend),
            CapsuleType::WindowsUx => {
                log::info!("Skipping Windows UX capsule (informational only)");
                return CapsuleResult::report_only(CapsuleResultStatus::Success);
            }
            CapsuleType::CapsuleOnDisk => {
                // Capsule-on-disk wrapper: the inner payload starts after the
                // outer capsule header.
                wrappers += 1;
                if wrappers > MAX_CAPSULE_WRAPPERS {
                    log::error!(
                        "Capsule-on-disk wrapper nested more than {MAX_CAPSULE_WRAPPERS} times"
                    );
                    return CapsuleResult::report_only(CapsuleResultStatus::ErrorInvalidImage);
                }
                log::info!("Unwrapping capsule-on-disk wrapper");
                let inner_offset = hdr.header_size as usize;
                if inner_offset >= data.len() {
                    log::error!("Capsule-on-disk wrapper has no inner payload");
                    return CapsuleResult::report_only(CapsuleResultStatus::ErrorInvalidImage);
                }
                data = &data[inner_offset..];
            }
            CapsuleType::Unknown => {
                log::warn!("Unknown capsule GUID — skipping");
                return CapsuleResult::report_only(CapsuleResultStatus::ErrorUnsupported);
            }
        }
    }
}

/// Apply an FMP capsule.
fn apply_fmp_capsule(
    outer_hdr: &CapsuleHeader,
    data: &[u8],
    backend: &mut dyn CapsuleBackend,
) -> CapsuleResult {
    let fmp_payload_offset = outer_hdr.header_size as usize;
    let fmp_data = &data[fmp_payload_offset..outer_hdr.capsule_image_size as usize];

    let fmp_hdr = match fmp::parse_fmp_capsule_header(fmp_data) {
        Ok(h) => h,
        Err(e) => {
            log::error!("Failed to parse FMP capsule header: {:?}", e);
            return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
        }
    };

    if fmp_hdr.embedded_driver_count > 0 {
        log::warn!(
            "Capsule contains {} embedded drivers — skipping (not supported)",
            fmp_hdr.embedded_driver_count
        );
    }
    if fmp_hdr.payload_item_count == 0 {
        log::error!("FMP capsule contains no firmware payload items");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }

    // An A/B update activates the new slot from its payload item, so a later
    // item failing would leave a switched slot reported as a failure.
    if fmp_hdr.payload_item_count > 1 && backend.firmware_slots().is_some() {
        log::error!("A/B firmware update capsules must hold one payload item");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }

    // Process each payload item
    let driver_count = fmp_hdr.embedded_driver_count as usize;
    let mut last_result = CapsuleResult::success(0);

    for i in 0..fmp_hdr.payload_item_count as usize {
        let item_index = driver_count + i;
        if item_index >= fmp_hdr.item_offsets.len() {
            log::error!("Payload index {} out of bounds", item_index);
            return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
        }

        let item_offset = fmp_hdr.item_offsets[item_index] as usize;
        if item_offset >= fmp_data.len() {
            log::error!("Payload offset {:#x} out of bounds", item_offset);
            return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
        }

        let item_data = &fmp_data[item_offset..];
        last_result = apply_fmp_payload_item(item_data, i, backend);

        if last_result.status != CapsuleResultStatus::Success {
            log::error!("FMP payload item {} failed", i);
            return last_result;
        }
    }

    last_result
}

/// Apply a single FMP payload item (one firmware image).
fn apply_fmp_payload_item(
    data: &[u8],
    item_index: usize,
    backend: &mut dyn CapsuleBackend,
) -> CapsuleResult {
    // Parse the FMP image header
    let img_hdr = match fmp::parse_fmp_image_header(data) {
        Ok(h) => h,
        Err(e) => {
            log::error!(
                "Failed to parse FMP image header for item {}: {:?}",
                item_index,
                e
            );
            return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
        }
    };

    // Verify firmware GUID matches
    // Copy firmware info to avoid holding an immutable borrow on backend
    // while we later need it mutably for write_firmware_region().
    let fw_info = match backend.firmware_info() {
        Some(info) => *info,
        None => {
            log::error!("No firmware info available — cannot validate capsule");
            return CapsuleResult::failure(CapsuleResultStatus::ErrorUnsupported, 0);
        }
    };

    if !guid_matches(&img_hdr.update_image_type_id, &fw_info.guid) {
        log::error!("Capsule firmware GUID does not match installed firmware");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }

    // Locate the update image payload (after FMP image header)
    let hdr_size = fmp::fmp_image_header_size(img_hdr.version);
    if hdr_size + img_hdr.update_image_size as usize > data.len() {
        log::error!("FMP image payload extends beyond buffer");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }
    let update_image = &data[hdr_size..hdr_size + img_hdr.update_image_size as usize];

    // Parse authentication header and verify signature
    let (auth_hdr, image_payload_offset) = match fmp::parse_firmware_image_auth(update_image) {
        Ok(result) => result,
        Err(e) => {
            log::error!("Failed to parse auth header: {:?}", e);
            return CapsuleResult::failure(CapsuleResultStatus::ErrorAuthFailed, 0);
        }
    };

    let signed_firmware_image = &update_image[image_payload_offset..];
    let (payload_header, firmware_image) =
        match fmp::parse_fmp_payload_header(signed_firmware_image) {
            Ok(payload) => payload,
            Err(error) => {
                log::error!("Failed to parse signed FMP payload header: {:?}", error);
                return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
            }
        };
    let attempted_version = payload_header.firmware_version;

    // Authenticate the version metadata together with the firmware bytes before
    // using it for rollback policy. It is still useful for failure reporting if
    // signature verification fails.
    // Standard PKCS#7 always uses CrabEFI's built-in verifier; vendor CertType
    // GUIDs are authenticated exclusively by the backend.
    let auth_result = if auth_hdr.cert_type.as_bytes() == fmp::EFI_CERT_TYPE_PKCS7_GUID.as_bytes() {
        let trust_store = backend.capsule_trust_store();
        auth::verify_capsule_signature(&auth_hdr, signed_firmware_image, trust_store)
    } else {
        if backend.verify_vendor_capsule_auth(
            auth_hdr.cert_type.as_bytes(),
            auth_hdr.cert_data,
            auth_hdr.monotonic_count,
            signed_firmware_image,
        ) {
            Ok(())
        } else {
            Err(header::CapsuleError::AuthenticationFailed)
        }
    };
    if let Err(e) = auth_result {
        log::error!("Capsule signature verification failed: {:?}", e);
        return CapsuleResult::failure(CapsuleResultStatus::ErrorAuthFailed, attempted_version);
    }

    log::info!(
        "Firmware version check: attempted={:#x}, current={:#x}, LSV={:#x}, incoming LSV={:#x}",
        attempted_version,
        fw_info.version,
        fw_info.lowest_supported_version,
        payload_header.lowest_supported_version,
    );
    if let Some(failure) = version_failure(attempted_version, fw_info.lowest_supported_version) {
        return failure;
    }

    // Parse RMAP manifest and validate against FMAP
    let fmap_regions = backend.fmap_regions();
    let approved_regions = match rmap::parse_and_validate_rmap(firmware_image, fmap_regions) {
        Ok(regions) => regions,
        Err(e) => {
            log::error!("RMAP validation failed: {:?}", e);
            return CapsuleResult::failure(
                CapsuleResultStatus::ErrorInvalidImage,
                attempted_version,
            );
        }
    };

    // Strip the RMAP manifest to get the pure firmware image data
    let clean_image = rmap::strip_rmap_manifest(firmware_image);

    let required_size = match approved_regions.iter().try_fold(0usize, |total, region| {
        total.checked_add(region.size as usize)
    }) {
        Some(size) => size,
        None => {
            log::error!("Approved RMAP regions exceed addressable image size");
            return CapsuleResult::failure(
                CapsuleResultStatus::ErrorInvalidImage,
                attempted_version,
            );
        }
    };

    if clean_image.len() < required_size {
        log::error!(
            "Image data too small for approved regions: need {} bytes, have {}",
            required_size,
            clean_image.len()
        );
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, attempted_version);
    }

    if let Some(slots) = backend.firmware_slots() {
        return apply_to_inactive_slot(
            backend,
            &slots,
            &approved_regions,
            clean_image,
            attempted_version,
        );
    }
    if backend.firmware_slots_expected() {
        log::error!("A/B flash layout without resolvable slots; refusing the update");
        return CapsuleResult::failure(
            CapsuleResultStatus::ErrorFlashWriteFailed,
            attempted_version,
        );
    }

    // Write firmware image to approved flash regions.
    // The signed image is laid out as the concatenation of the approved regions
    // in manifest order; never truncate a region silently.
    let mut total_written = 0usize;
    let mut regions_written = 0usize;
    for (index, write_start) in write_order(&approved_regions, backend.running_firmware_offset()) {
        let region = &approved_regions[index];
        if region.offset.checked_add(region.size).is_none() {
            log::error!(
                "RMAP region '{}' overflows flash address space: offset={:#x}, size={:#x}",
                region.name,
                region.offset,
                region.size
            );
            return CapsuleResult::failure(
                CapsuleResultStatus::ErrorInvalidImage,
                attempted_version,
            );
        }

        let write_size = region.size as usize;
        let region_data = &clean_image[write_start..write_start + write_size];

        log::info!(
            "Writing {} bytes to region '{}' at flash offset {:#x}",
            region_data.len(),
            region.name,
            region.offset
        );

        if let Err(e) = backend.write_firmware_region(region.name.as_str(), 0, region_data) {
            log::error!("Flash write failed for region '{}': {:?}", region.name, e);
            return CapsuleResult::failure(
                CapsuleResultStatus::ErrorFlashWriteFailed,
                attempted_version,
            );
        }

        total_written += write_size;
        regions_written += 1;
    }

    log::info!(
        "Capsule applied successfully: {} bytes written to {} region(s)",
        total_written,
        regions_written
    );

    CapsuleResult::success(attempted_version)
}

/// Whether `region` lies entirely inside `slot`.
fn inside(slot: &FmapRegion, region: &rmap::ApprovedRegion) -> bool {
    let end = |offset: u32, size: u32| u64::from(offset) + u64::from(size);
    region.offset >= slot.offset && end(region.offset, region.size) <= end(slot.offset, slot.size)
}

/// Install the image into the inactive slot of an A/B platform.
///
/// Every approved region must lie inside one slot: those inside the running
/// slot are skipped, those inside the inactive slot are written, and anything
/// else (a shared region, or one spanning both slots) rejects the capsule
/// before flash is touched. The written regions are read back and compared
/// with the authenticated image, then the trial record is stored, and only
/// then is the slot activated. A trial record that cannot be stored leaves
/// the old slot active; a failed activation keeps the record, so the next
/// boot finds out which slot actually runs.
fn apply_to_inactive_slot(
    backend: &mut dyn CapsuleBackend,
    slots: &FirmwareSlots,
    regions: &[rmap::ApprovedRegion],
    image: &[u8],
    version: u32,
) -> CapsuleResult {
    let fail = |status| CapsuleResult::failure(status, version);
    if !backend.platform_owns_trial() && super::trial::pending() {
        log::error!("The last firmware update is not confirmed yet; refusing another one");
        return fail(CapsuleResultStatus::Error);
    }
    let mut writes = alloc::vec::Vec::new();
    for (region, start) in regions.iter().zip(image_offsets(regions)) {
        if inside(&slots.inactive, region) {
            writes.push((region, start));
        } else if inside(&slots.running, region) {
            log::info!("Keeping region '{}' of the running slot", region.name);
        } else {
            log::error!(
                "RMAP region '{}' is not inside one firmware slot",
                region.name
            );
            return fail(CapsuleResultStatus::ErrorInvalidImage);
        }
    }
    if writes.is_empty() {
        log::error!(
            "Capsule has no image for the inactive slot '{}'",
            slots.inactive.name
        );
        return fail(CapsuleResultStatus::ErrorInvalidImage);
    }

    for &(region, start) in &writes {
        let data = &image[start..start + region.size as usize];
        log::info!(
            "Writing {} bytes to region '{}' at flash offset {:#x}",
            data.len(),
            region.name,
            region.offset
        );
        if let Err(error) = backend.write_firmware_region(region.name.as_str(), 0, data) {
            log::error!(
                "Flash write failed for region '{}': {:?}",
                region.name,
                error
            );
            return fail(CapsuleResultStatus::ErrorFlashWriteFailed);
        }
    }
    for &(region, start) in &writes {
        let data = &image[start..start + region.size as usize];
        if let Err(error) = verify_region(backend, region, data) {
            log::error!(
                "Region '{}' does not read back as written: {:?}",
                region.name,
                error
            );
            return fail(CapsuleResultStatus::ErrorFlashWriteFailed);
        }
    }

    if !backend.platform_owns_trial() && !super::trial::start(&slots.inactive, version) {
        log::error!(
            "Cannot store the trial record; slot '{}' stays inactive",
            slots.inactive.name
        );
        return fail(CapsuleResultStatus::Error);
    }
    if let Err(error) = backend.activate_slot(&slots.inactive) {
        log::error!(
            "Activating slot '{}' failed: {:?}; the next boot checks which slot runs",
            slots.inactive.name,
            error
        );
        return fail(CapsuleResultStatus::ErrorFlashWriteFailed);
    }
    log::info!("Slot '{}' boots from the next reset", slots.inactive.name);
    log::info!(
        "Capsule applied successfully: {} region(s) written to slot '{}'",
        writes.len(),
        slots.inactive.name
    );
    CapsuleResult::success(version)
}

/// Compare a written region with `expected`, in chunks.
fn verify_region(
    backend: &mut dyn CapsuleBackend,
    region: &rmap::ApprovedRegion,
    expected: &[u8],
) -> Result<(), StorageError> {
    let mut buffer = [0u8; 4096];
    for (index, chunk) in expected.chunks(buffer.len()).enumerate() {
        let read = &mut buffer[..chunk.len()];
        backend.read_firmware_region(region.name.as_str(), (index * 4096) as u32, read)?;
        if read != chunk {
            return Err(StorageError::IoError);
        }
    }
    Ok(())
}

/// Image offset of each region: the image is their concatenation in
/// manifest order.
fn image_offsets(regions: &[rmap::ApprovedRegion]) -> impl Iterator<Item = usize> + '_ {
    regions.iter().scan(0usize, |start, region| {
        let offset = *start;
        *start += region.size as usize;
        Some(offset)
    })
}

/// Region indices with their image offsets (manifest order), the regions that
/// hold `running` moved to the end.
fn write_order(
    regions: &[rmap::ApprovedRegion],
    running: Option<u32>,
) -> alloc::vec::Vec<(usize, usize)> {
    let holds_running = |region: &rmap::ApprovedRegion| {
        running.is_some_and(|at| at >= region.offset && at - region.offset < region.size)
    };
    let mut order: alloc::vec::Vec<_> = image_offsets(regions).enumerate().collect();
    crate::sort::sort_by_key(&mut order, |&(index, _)| holds_running(&regions[index]));
    order
}

fn version_failure(attempted_version: u32, lowest_supported_version: u32) -> Option<CapsuleResult> {
    (attempted_version < lowest_supported_version).then(|| {
        log::error!(
            "Capsule firmware version {:#x} is below LSV {:#x}",
            attempted_version,
            lowest_supported_version
        );
        CapsuleResult::failure(CapsuleResultStatus::ErrorVersionTooLow, attempted_version)
    })
}

/// Check if a GUID matches a 16-byte array.
fn guid_matches(guid: &r_efi::efi::Guid, bytes: &[u8; 16]) -> bool {
    guid.as_bytes() == bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{FirmwareInfo, FirmwareSlots, FmapRegion, StorageError};
    use alloc::vec::Vec;
    use r_efi::efi::Guid;

    /// Backend for capsule types that must never reach the flash path.
    struct UnusedBackend;

    impl CapsuleBackend for UnusedBackend {
        fn firmware_info(&self) -> Option<&FirmwareInfo> {
            None
        }

        fn capsule_trust_store(&self) -> &[&[u8]] {
            &[]
        }

        fn write_firmware_region(
            &mut self,
            _region_name: &str,
            _offset: u32,
            _data: &[u8],
        ) -> Result<(), StorageError> {
            unreachable!("wrapper-only capsules must not reach the backend")
        }

        fn fmap_regions(&mut self) -> &[FmapRegion] {
            &[]
        }
    }

    fn region(name: &str, offset: u32, size: u32) -> rmap::ApprovedRegion {
        let mut region_name = heapless::String::new();
        region_name.push_str(name).unwrap();
        rmap::ApprovedRegion {
            name: region_name,
            offset,
            size,
        }
    }

    #[test]
    fn running_region_is_written_last() {
        let regions = [
            region("RECOVERY_B", 0x100_0000, 0x10_0000),
            region("RECOVERY_A", 0x4_0000, 0x20_0000),
        ];
        assert_eq!(write_order(&regions, None), [(0, 0), (1, 0x10_0000)]);
        assert_eq!(
            write_order(&regions, Some(0x7_4000)),
            [(0, 0), (1, 0x10_0000)]
        );
        assert_eq!(
            write_order(&regions, Some(0x101_0000)),
            [(1, 0x10_0000), (0, 0)]
        );
    }

    /// An A/B backend over a RAM "flash" that records what it is asked to do.
    struct SlotBackend {
        flash: Vec<u8>,
        regions: Vec<FmapRegion>,
        slots: FirmwareSlots,
        /// Corrupt this flash offset after each write (a bad read-back).
        corrupt: Option<usize>,
        activated: Vec<heapless::String<32>>,
    }

    fn fmap(name: &str, offset: u32, size: u32) -> FmapRegion {
        let mut region_name = heapless::String::new();
        region_name.push_str(name).unwrap();
        FmapRegion {
            name: region_name,
            offset,
            size,
        }
    }

    impl SlotBackend {
        fn new() -> Self {
            let regions = alloc::vec![
                fmap("A", 0x1000, 0x1000),
                fmap("B", 0x2000, 0x1000),
                fmap("SHARED", 0x3000, 0x1000),
                fmap("BOTH", 0x1000, 0x2000),
            ];
            Self {
                flash: alloc::vec![0xff; 0x4000],
                slots: FirmwareSlots {
                    running: regions[0].clone(),
                    inactive: regions[1].clone(),
                },
                regions,
                corrupt: None,
                activated: Vec::new(),
            }
        }

        fn region(&self, name: &str) -> Result<&FmapRegion, StorageError> {
            self.regions
                .iter()
                .find(|region| region.name == name)
                .ok_or(StorageError::InvalidArgument)
        }
    }

    impl CapsuleBackend for SlotBackend {
        fn firmware_info(&self) -> Option<&FirmwareInfo> {
            None
        }

        fn capsule_trust_store(&self) -> &[&[u8]] {
            &[]
        }

        fn write_firmware_region(
            &mut self,
            region_name: &str,
            offset: u32,
            data: &[u8],
        ) -> Result<(), StorageError> {
            let at = (self.region(region_name)?.offset + offset) as usize;
            self.flash[at..at + data.len()].copy_from_slice(data);
            if let Some(corrupt) = self.corrupt {
                self.flash[corrupt] ^= 0xff;
            }
            Ok(())
        }

        fn read_firmware_region(
            &mut self,
            region_name: &str,
            offset: u32,
            buffer: &mut [u8],
        ) -> Result<(), StorageError> {
            let at = (self.region(region_name)?.offset + offset) as usize;
            buffer.copy_from_slice(&self.flash[at..at + buffer.len()]);
            Ok(())
        }

        fn fmap_regions(&mut self) -> &[FmapRegion] {
            &self.regions
        }

        fn firmware_slots(&mut self) -> Option<FirmwareSlots> {
            Some(self.slots.clone())
        }

        fn activate_slot(&mut self, slot: &FmapRegion) -> Result<(), StorageError> {
            self.activated.push(slot.name.clone());
            Ok(())
        }
    }

    fn approved(backend: &SlotBackend, names: &[&str]) -> Vec<rmap::ApprovedRegion> {
        names
            .iter()
            .map(|name| {
                let fmap = backend.region(name).unwrap();
                region(name, fmap.offset, fmap.size)
            })
            .collect()
    }

    #[test]
    fn a_b_updates_write_only_regions_inside_the_inactive_slot() {
        for outside in ["SHARED", "BOTH"] {
            let mut backend = SlotBackend::new();
            let slots = backend.slots.clone();
            let regions = approved(&backend, &["B", outside]);
            let image = alloc::vec![0x5a; 0x1000 + regions[1].size as usize];
            let result = apply_to_inactive_slot(&mut backend, &slots, &regions, &image, 7);
            assert_eq!(
                result.status,
                CapsuleResultStatus::ErrorInvalidImage,
                "{outside}"
            );
            assert!(backend.flash.iter().all(|&byte| byte == 0xff), "{outside}");
            assert!(backend.activated.is_empty());
        }
    }

    #[test]
    fn a_b_updates_skip_the_running_slot_and_need_an_inactive_image() {
        let mut backend = SlotBackend::new();
        let slots = backend.slots.clone();
        let regions = approved(&backend, &["A"]);
        let result = apply_to_inactive_slot(&mut backend, &slots, &regions, &[0x11; 0x1000], 7);
        assert_eq!(result.status, CapsuleResultStatus::ErrorInvalidImage);
        assert!(backend.flash.iter().all(|&byte| byte == 0xff));
    }

    #[test]
    fn a_slot_is_activated_only_after_read_back_and_a_stored_trial() {
        // A bad read-back stops before the trial record and the activation.
        let mut backend = SlotBackend::new();
        backend.corrupt = Some(0x2010);
        let slots = backend.slots.clone();
        let regions = approved(&backend, &["A", "B"]);
        let mut image = alloc::vec![0x11; 0x1000];
        image.extend_from_slice(&[0x22; 0x1000]);
        let result = apply_to_inactive_slot(&mut backend, &slots, &regions, &image, 7);
        assert_eq!(result.status, CapsuleResultStatus::ErrorFlashWriteFailed);
        assert!(backend.activated.is_empty());
        // The running slot was never written.
        assert!(
            backend.flash[0x1000..0x2000]
                .iter()
                .all(|&byte| byte == 0xff)
        );

        // Without a variable store the trial record cannot be stored, so the
        // written slot stays inactive.
        backend.corrupt = None;
        let result = apply_to_inactive_slot(&mut backend, &slots, &regions, &image, 7);
        assert_eq!(result.status, CapsuleResultStatus::Error);
        assert!(
            backend.flash[0x2000..0x3000]
                .iter()
                .all(|&byte| byte == 0x22)
        );
        assert!(backend.activated.is_empty());
    }

    /// A capsule of `wrappers` nested capsule-on-disk headers around an
    /// innermost header with `innermost_guid`. Every header is well-formed:
    /// 28-byte header, image size covering the rest of the buffer.
    fn wrapped_capsule(wrappers: usize, innermost_guid: &Guid) -> Vec<u8> {
        const HEADER_SIZE: usize = 28;
        let total = HEADER_SIZE * (wrappers + 1);
        let mut data = alloc::vec![0u8; total];
        for i in 0..=wrappers {
            let offset = i * HEADER_SIZE;
            let guid = if i == wrappers {
                innermost_guid
            } else {
                &header::EDK2_CAPSULE_ON_DISK_GUID
            };
            data[offset..offset + 16].copy_from_slice(guid.as_bytes());
            data[offset + 16..offset + 20].copy_from_slice(&(HEADER_SIZE as u32).to_le_bytes());
            data[offset + 24..offset + 28]
                .copy_from_slice(&((total - offset) as u32).to_le_bytes());
        }
        data
    }

    #[test]
    fn capsule_on_disk_unwrap_is_bounded() {
        // Nesting the maximum number of wrappers still reaches the payload.
        let at_limit = wrapped_capsule(MAX_CAPSULE_WRAPPERS, &header::WINDOWS_UX_CAPSULE_GUID);
        let result = apply_capsule(&at_limit, &mut UnusedBackend);
        assert_eq!(result.status, CapsuleResultStatus::Success);

        // One more wrapper is rejected rather than walked.
        let over_limit =
            wrapped_capsule(MAX_CAPSULE_WRAPPERS + 1, &header::WINDOWS_UX_CAPSULE_GUID);
        let result = apply_capsule(&over_limit, &mut UnusedBackend);
        assert_eq!(result.status, CapsuleResultStatus::ErrorInvalidImage);

        // The pre-fix crash primitive: hundreds of nested 28-byte headers.
        let hostile = wrapped_capsule(512, &header::WINDOWS_UX_CAPSULE_GUID);
        let result = apply_capsule(&hostile, &mut UnusedBackend);
        assert_eq!(result.status, CapsuleResultStatus::ErrorInvalidImage);
    }

    #[test]
    fn rollback_failure_reports_the_attempted_capsule_version() {
        let failure = version_failure(0x0001_0001, 0x0002_0000).unwrap();
        assert_eq!(failure.status, CapsuleResultStatus::ErrorVersionTooLow);
        assert_eq!(failure.capsule_version, 0x0001_0001);
        assert!(version_failure(0x0002_0000, 0x0002_0000).is_none());
        assert!(version_failure(0x0002_0001, 0x0002_0000).is_none());
    }

    #[derive(
        zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout, zerocopy::Unaligned,
    )]
    #[repr(C)]
    struct EfiCapsuleHeaderWire {
        capsule_guid: [u8; 16],
        header_size: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        flags: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        capsule_image_size: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
    }

    #[derive(
        zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout, zerocopy::Unaligned,
    )]
    #[repr(C)]
    struct FmpCapsuleHeaderWire {
        version: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        embedded_driver_count: zerocopy::byteorder::U16<zerocopy::byteorder::LE>,
        payload_item_count: zerocopy::byteorder::U16<zerocopy::byteorder::LE>,
        item_offset_0: zerocopy::byteorder::U64<zerocopy::byteorder::LE>,
    }

    #[derive(
        zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout, zerocopy::Unaligned,
    )]
    #[repr(C)]
    struct FmpImageHeaderV3Wire {
        version: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        update_image_type_id: [u8; 16],
        update_image_index: u8,
        reserved: [u8; 3],
        update_image_size: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        update_vendor_code_size: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        update_hardware_instance: zerocopy::byteorder::U64<zerocopy::byteorder::LE>,
        image_capsule_support: zerocopy::byteorder::U64<zerocopy::byteorder::LE>,
    }

    #[derive(
        zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout, zerocopy::Unaligned,
    )]
    #[repr(C)]
    struct FmpAuthHeaderWire {
        monotonic_count: zerocopy::byteorder::U64<zerocopy::byteorder::LE>,
        dw_length: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        w_revision: zerocopy::byteorder::U16<zerocopy::byteorder::LE>,
        w_certificate_type: zerocopy::byteorder::U16<zerocopy::byteorder::LE>,
        cert_type: [u8; 16],
    }

    #[derive(
        zerocopy::IntoBytes, zerocopy::Immutable, zerocopy::KnownLayout, zerocopy::Unaligned,
    )]
    #[repr(C)]
    struct FmpPayloadHeaderWire {
        signature: [u8; 4],
        header_size: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        fw_version: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
        lowest_supported_version: zerocopy::byteorder::U32<zerocopy::byteorder::LE>,
    }

    fn fmp_capsule_with_auth(
        fw_guid: &[u8; 16],
        cert_type: &[u8; 16],
        cert_data: &[u8],
        monotonic_count: u64,
        fw_version: u32,
        region_name: &str,
        image_bytes: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        use zerocopy::IntoBytes as _;
        use zerocopy::byteorder::{LE, U16, U32, U64};

        let payload_hdr = FmpPayloadHeaderWire {
            signature: *b"MSS1",
            header_size: U32::new(core::mem::size_of::<FmpPayloadHeaderWire>() as u32),
            fw_version: U32::new(fw_version),
            lowest_supported_version: U32::new(1),
        };
        let mut signed_payload = Vec::new();
        signed_payload.extend_from_slice(payload_hdr.as_bytes());
        signed_payload.extend_from_slice(image_bytes);
        signed_payload.extend_from_slice(region_name.as_bytes());
        signed_payload.extend_from_slice(U32::<LE>::new(region_name.len() as u32).as_bytes());

        let auth_hdr = FmpAuthHeaderWire {
            monotonic_count: U64::new(monotonic_count),
            dw_length: U32::new((8 + 16 + cert_data.len()) as u32),
            w_revision: U16::new(0x0200),
            w_certificate_type: U16::new(0x0EF1),
            cert_type: *cert_type,
        };
        let update_image_size =
            (core::mem::size_of_val(&auth_hdr) + cert_data.len() + signed_payload.len()) as u32;
        let img_hdr = FmpImageHeaderV3Wire {
            version: U32::new(3),
            update_image_type_id: *fw_guid,
            update_image_index: 1,
            reserved: [0; 3],
            update_image_size: U32::new(update_image_size),
            update_vendor_code_size: U32::new(0),
            update_hardware_instance: U64::new(0),
            image_capsule_support: U64::new(1),
        };
        let fmp_hdr = FmpCapsuleHeaderWire {
            version: U32::new(1),
            embedded_driver_count: U16::new(0),
            payload_item_count: U16::new(1),
            item_offset_0: U64::new(core::mem::size_of::<FmpCapsuleHeaderWire>() as u64),
        };
        let cap_hdr_size = core::mem::size_of::<EfiCapsuleHeaderWire>() as u32;
        let total = cap_hdr_size
            + core::mem::size_of_val(&fmp_hdr) as u32
            + core::mem::size_of_val(&img_hdr) as u32
            + update_image_size;
        let cap_hdr = EfiCapsuleHeaderWire {
            capsule_guid: *header::EFI_FIRMWARE_MANAGEMENT_CAPSULE_ID_GUID.as_bytes(),
            header_size: U32::new(cap_hdr_size),
            flags: U32::new(0),
            capsule_image_size: U32::new(total),
        };

        let mut cap = Vec::with_capacity(total as usize);
        cap.extend_from_slice(cap_hdr.as_bytes());
        cap.extend_from_slice(fmp_hdr.as_bytes());
        cap.extend_from_slice(img_hdr.as_bytes());
        cap.extend_from_slice(auth_hdr.as_bytes());
        cap.extend_from_slice(cert_data);
        cap.extend_from_slice(&signed_payload);

        (cap, signed_payload)
    }

    struct VendorAuthBackend {
        info: FirmwareInfo,
        regions: Vec<FmapRegion>,
        expected_cert_type: [u8; 16],
        expected_cert_data: Vec<u8>,
        expected_monotonic: u64,
        expected_payload: Vec<u8>,
        vendor_auth_enabled: bool,
        vendor_auth_calls: core::cell::Cell<usize>,
        written: Vec<u8>,
    }

    impl CapsuleBackend for VendorAuthBackend {
        fn firmware_info(&self) -> Option<&FirmwareInfo> {
            Some(&self.info)
        }

        fn verify_vendor_capsule_auth(
            &self,
            cert_type: &[u8; 16],
            cert_data: &[u8],
            monotonic_count: u64,
            signed_image: &[u8],
        ) -> bool {
            self.vendor_auth_calls.set(self.vendor_auth_calls.get() + 1);
            self.vendor_auth_enabled
                && cert_type == &self.expected_cert_type
                && cert_data == self.expected_cert_data.as_slice()
                && monotonic_count == self.expected_monotonic
                && signed_image == self.expected_payload.as_slice()
        }

        fn write_firmware_region(
            &mut self,
            _region_name: &str,
            _offset: u32,
            data: &[u8],
        ) -> Result<(), StorageError> {
            self.written = data.to_vec();
            Ok(())
        }

        fn fmap_regions(&mut self) -> &[FmapRegion] {
            &self.regions
        }
    }

    #[test]
    fn backend_capsule_auth_accepts_and_rejects_vendor_cert_type() {
        let fw_guid = [0x42u8; 16];
        // Asymmetric on-wire EFI_GUID bytes so any endianness mixup fails.
        let vendor_cert_type: [u8; 16] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ];
        let sig = alloc::vec![0xABu8; 64];
        let image = alloc::vec![0x5Au8; 256];
        let (cap, expected_payload) =
            fmp_capsule_with_auth(&fw_guid, &vendor_cert_type, &sig, 7, 2, "RW_SLOT", &image);

        let make_backend =
            |vendor_auth_enabled: bool, expected_sig: Vec<u8>, monotonic: u64| VendorAuthBackend {
                info: FirmwareInfo {
                    guid: fw_guid,
                    version: 1,
                    lowest_supported_version: 1,
                    fw_size: 256,
                },
                regions: alloc::vec![fmap("RW_SLOT", 0x1000, 256)],
                expected_cert_type: vendor_cert_type,
                expected_cert_data: expected_sig,
                expected_monotonic: monotonic,
                expected_payload: expected_payload.clone(),
                vendor_auth_enabled,
                vendor_auth_calls: core::cell::Cell::new(0),
                written: Vec::new(),
            };

        // Backend accepts vendor CertType with empty PKCS#7 trust store.
        let mut ok_backend = make_backend(true, sig.clone(), 7);
        let res = apply_capsule(&cap, &mut ok_backend);
        assert_eq!(res.status, CapsuleResultStatus::Success);
        assert_eq!(ok_backend.vendor_auth_calls.get(), 1);
        assert_eq!(ok_backend.written, image);

        // Backend rejects bad signature without writing flash.
        let mut bad_sig_backend = make_backend(true, alloc::vec![0xCDu8; 64], 7);
        let res = apply_capsule(&cap, &mut bad_sig_backend);
        assert_eq!(res.status, CapsuleResultStatus::ErrorAuthFailed);
        assert_eq!(bad_sig_backend.vendor_auth_calls.get(), 1);
        assert!(bad_sig_backend.written.is_empty());

        // MonotonicCount is passed through and bound.
        let mut bad_mono_backend = make_backend(true, sig.clone(), 8);
        let res = apply_capsule(&cap, &mut bad_mono_backend);
        assert_eq!(res.status, CapsuleResultStatus::ErrorAuthFailed);
        assert_eq!(bad_mono_backend.vendor_auth_calls.get(), 1);
        assert!(bad_mono_backend.written.is_empty());

        // Default vendor auth rejects non-PKCS#7 CertType GUID.
        let mut default_backend = make_backend(false, sig.clone(), 7);
        let res = apply_capsule(&cap, &mut default_backend);
        assert_eq!(res.status, CapsuleResultStatus::ErrorAuthFailed);
        assert!(default_backend.written.is_empty());

        // Standard PKCS#7 CertType must never invoke verify_vendor_capsule_auth.
        let (pkcs7_cap, _) = fmp_capsule_with_auth(
            &fw_guid,
            fmp::EFI_CERT_TYPE_PKCS7_GUID.as_bytes(),
            &sig,
            7,
            2,
            "RW_SLOT",
            &image,
        );
        let mut pkcs7_backend = make_backend(true, sig, 7);
        let res = apply_capsule(&pkcs7_cap, &mut pkcs7_backend);
        assert_eq!(res.status, CapsuleResultStatus::ErrorAuthFailed);
        assert_eq!(pkcs7_backend.vendor_auth_calls.get(), 0);
        assert!(pkcs7_backend.written.is_empty());
    }
}
