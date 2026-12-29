use alloc::vec::Vec;

use crate::platform::FmapRegion;

use super::header::CapsuleError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedRegion {
    pub name: heapless::String<32>,
    pub offset: u32,
    pub size: u32,
}

fn split_manifest(image_data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (rest, length) = image_data.split_last_chunk()?;
    let length = u32::from_le_bytes(*length) as usize;
    if length == 0 {
        return None;
    }
    rest.split_at_checked(rest.len().checked_sub(length)?)
}

pub fn parse_and_validate_rmap(
    image_data: &[u8],
    fmap_regions: &[FmapRegion],
) -> Result<Vec<ApprovedRegion>, CapsuleError> {
    let Some((_, manifest_bytes)) = split_manifest(image_data) else {
        log::warn!(
            "No valid RMAP manifest at the end of the {} byte image",
            image_data.len()
        );
        return Err(CapsuleError::InvalidRmap);
    };

    let manifest_str = core::str::from_utf8(manifest_bytes).map_err(|_| {
        log::warn!("RMAP manifest is not valid UTF-8");
        CapsuleError::InvalidRmap
    })?;

    let mut approved = Vec::new();

    for line in manifest_str.lines() {
        let region_name = line.trim();
        if region_name.is_empty() {
            continue;
        }

        if let Some(fmap_region) = fmap_regions.iter().find(|r| r.name.as_str() == region_name) {
            log::info!(
                "RMAP: approved region '{}' at offset {:#x}, size {} KB",
                region_name,
                fmap_region.offset,
                fmap_region.size / 1024
            );

            let mut name = heapless::String::new();
            for c in region_name.chars() {
                if name.push(c).is_err() {
                    break;
                }
            }

            approved.push(ApprovedRegion {
                name,
                offset: fmap_region.offset,
                size: fmap_region.size,
            });
        } else {
            log::error!("RMAP: region '{}' not found in FMAP", region_name);
            return Err(CapsuleError::InvalidRmap);
        }
    }

    if approved.is_empty() {
        log::error!("RMAP: no approved regions found");
        return Err(CapsuleError::InvalidRmap);
    }

    let mut by_offset: Vec<&ApprovedRegion> = approved.iter().collect();
    crate::sort::sort_by_key(&mut by_offset, |region| (region.offset, region.size));
    for pair in by_offset.windows(2) {
        if pair[1].offset - pair[0].offset < pair[0].size {
            log::error!(
                "RMAP: regions '{}' and '{}' overlap",
                pair[0].name,
                pair[1].name
            );
            return Err(CapsuleError::InvalidRmap);
        }
    }

    log::info!("RMAP: {} region(s) approved for writing", approved.len());
    Ok(approved)
}

pub fn strip_rmap_manifest(image_data: &[u8]) -> &[u8] {
    split_manifest(image_data).map_or(image_data, |(image, _)| image)
}
