use crate::platform::{CapsuleBackend, FirmwareSlots, FmapRegion, StorageError};

use super::auth;
use super::fmp;
use super::header::{self, CapsuleHeader, CapsuleType};
use super::result::{CapsuleResult, CapsuleResultStatus};
use super::rmap;

const MAX_CAPSULE_WRAPPERS: usize = 8;

pub(super) struct Release {
    pub(super) version: u32,
    pub(super) digest: [u8; 32],
}

enum Mode {
    Apply,
    Check(Option<Release>),
}

pub(super) fn check_capsule(
    data: &[u8],
    backend: &mut dyn CapsuleBackend,
) -> Result<Release, CapsuleResult> {
    let mut mode = Mode::Check(None);
    let result = process_capsule(data, backend, &mut mode);
    match mode {
        Mode::Check(Some(release)) if result.status == CapsuleResultStatus::Success => Ok(release),
        _ => Err(result),
    }
}

pub fn apply_capsule(data: &[u8], backend: &mut dyn CapsuleBackend) -> CapsuleResult {
    process_capsule(data, backend, &mut Mode::Apply)
}

fn process_capsule(
    mut data: &[u8],
    backend: &mut dyn CapsuleBackend,
    mode: &mut Mode,
) -> CapsuleResult {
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
            CapsuleType::Fmp => return apply_fmp_capsule(&hdr, data, backend, mode),
            CapsuleType::WindowsUx => {
                log::info!("Skipping Windows UX capsule (informational only)");
                return CapsuleResult::report_only(CapsuleResultStatus::Success);
            }
            CapsuleType::CapsuleOnDisk => {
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

fn apply_fmp_capsule(
    outer_hdr: &CapsuleHeader,
    data: &[u8],
    backend: &mut dyn CapsuleBackend,
    mode: &mut Mode,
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

    if fmp_hdr.payload_item_count > 1 && backend.firmware_slots().is_some() {
        log::error!("A/B firmware update capsules must hold one payload item");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }

    let checking = matches!(mode, Mode::Check(_));
    if checking && fmp_hdr.item_offsets.len() != 1 {
        log::error!("The capsule must hold one payload item and no drivers");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }
    if !items_ascend(&fmp_hdr, fmp_data) {
        log::error!("FMP payload items repeat, overlap or start outside the capsule");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }

    let driver_count = fmp_hdr.embedded_driver_count as usize;
    let mut last_result = CapsuleResult::success(0);

    for i in 0..fmp_hdr.payload_item_count as usize {
        let item_offset = fmp_hdr.item_offsets[driver_count + i].get() as usize;
        let item_data = &fmp_data[item_offset..];
        last_result = apply_fmp_payload_item(item_data, i, backend, mode);

        if last_result.status != CapsuleResultStatus::Success {
            log::error!("FMP payload item {} failed", i);
            return last_result;
        }
    }

    last_result
}

fn items_ascend(header: &fmp::FmpCapsuleHeader<'_>, data: &[u8]) -> bool {
    let payloads = &header.item_offsets[usize::from(header.embedded_driver_count)..];
    let mut end = 0;
    payloads.iter().all(|offset| {
        let offset = offset.get();
        let item = usize::try_from(offset).ok().and_then(|at| data.get(at..));
        let Some(Ok(image)) = item.map(fmp::parse_fmp_image_header) else {
            return false;
        };
        let ascends = offset >= end;
        end = offset
            + fmp::fmp_image_header_size(image.version) as u64
            + u64::from(image.update_image_size)
            + u64::from(image.update_vendor_code_size);
        ascends
    })
}

fn apply_fmp_payload_item(
    data: &[u8],
    item_index: usize,
    backend: &mut dyn CapsuleBackend,
    mode: &mut Mode,
) -> CapsuleResult {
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

    let hdr_size = fmp::fmp_image_header_size(img_hdr.version);
    if hdr_size + img_hdr.update_image_size as usize > data.len() {
        log::error!("FMP image payload extends beyond buffer");
        return CapsuleResult::failure(CapsuleResultStatus::ErrorInvalidImage, 0);
    }
    let update_image = &data[hdr_size..hdr_size + img_hdr.update_image_size as usize];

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

    if let Mode::Check(release) = mode {
        *release = Some(Release {
            version: attempted_version,
            digest: crate::efi::auth::sha256(signed_firmware_image),
        });
    }
    if let Some(slots) = backend.firmware_slots() {
        return apply_to_inactive_slot(
            backend,
            &slots,
            &approved_regions,
            clean_image,
            attempted_version,
            mode,
        );
    }
    if backend.firmware_slots_expected() {
        log::error!("A/B flash layout without resolvable slots; refusing the update");
        return CapsuleResult::failure(
            CapsuleResultStatus::ErrorFlashWriteFailed,
            attempted_version,
        );
    }

    for region in &approved_regions {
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
    }
    if matches!(mode, Mode::Check(_)) {
        return CapsuleResult::success(attempted_version);
    }

    let mut total_written = 0usize;
    let mut regions_written = 0usize;
    for (index, write_start) in write_order(&approved_regions, backend.running_firmware_offset()) {
        let region = &approved_regions[index];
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
        if let Err(e) = verify_region(backend, region, region_data) {
            log::error!(
                "Region '{}' does not read back as written: {:?}",
                region.name,
                e
            );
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

fn inside(slot: &FmapRegion, region: &rmap::ApprovedRegion) -> bool {
    let end = |offset: u32, size: u32| u64::from(offset) + u64::from(size);
    region.offset >= slot.offset && end(region.offset, region.size) <= end(slot.offset, slot.size)
}

fn apply_to_inactive_slot(
    backend: &mut dyn CapsuleBackend,
    slots: &FirmwareSlots,
    regions: &[rmap::ApprovedRegion],
    image: &[u8],
    version: u32,
    mode: &Mode,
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
    if matches!(mode, Mode::Check(_)) {
        return CapsuleResult::success(version);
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

fn image_offsets(regions: &[rmap::ApprovedRegion]) -> impl Iterator<Item = usize> + '_ {
    regions.iter().scan(0usize, |start, region| {
        let offset = *start;
        *start += region.size as usize;
        Some(offset)
    })
}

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

fn guid_matches(guid: &r_efi::efi::Guid, bytes: &[u8; 16]) -> bool {
    guid.as_bytes() == bytes
}

#[cfg(test)]
mod tests {
    use super::*;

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
    #[test]
    fn rollback_failure_reports_the_attempted_capsule_version() {
        let failure = version_failure(0x0001_0001, 0x0002_0000).unwrap();
        assert_eq!(failure.status, CapsuleResultStatus::ErrorVersionTooLow);
        assert_eq!(failure.capsule_version, 0x0001_0001);
        assert!(version_failure(0x0002_0000, 0x0002_0000).is_none());
        assert!(version_failure(0x0002_0001, 0x0002_0000).is_none());
    }
}
