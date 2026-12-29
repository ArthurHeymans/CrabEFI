use heapless::{String, Vec};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

use crabefi::platform::FirmwareStorage;

pub const FMAP_SIGNATURE: &[u8; 8] = b"__FMAP__";

pub const MAX_FMAP_AREAS: usize = 64;

pub const FMAP_NAME_LEN: usize = 32;

pub const FMAP_VER_MAJOR: u8 = 1;

/// Reference: coreboot/src/commonlib/bsd/include/commonlib/bsd/fmap_serialized.h
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Debug, Clone)]
pub struct FmapHeader {
    pub signature: [u8; 8],
    pub ver_major: u8,
    pub ver_minor: u8,
    pub base: u64,
    pub size: u32,
    pub name: [u8; FMAP_NAME_LEN],
    pub nareas: u16,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Debug, Clone)]
pub struct FmapArea {
    pub offset: u32,
    pub size: u32,
    pub name: [u8; FMAP_NAME_LEN],
    pub flags: u16,
}

pub const FMAP_HEADER_SIZE: usize = core::mem::size_of::<FmapHeader>();

pub const FMAP_AREA_SIZE: usize = core::mem::size_of::<FmapArea>();

#[derive(Debug, Clone)]
#[expect(
    dead_code,
    reason = "retained for protocol/hardware completeness or other features"
)]
pub struct FmapInfo {
    pub base: u64,
    pub size: u32,
    pub name: String<FMAP_NAME_LEN>,
    pub areas: Vec<FmapAreaInfo, MAX_FMAP_AREAS>,
}

#[derive(Debug, Clone)]
#[expect(
    dead_code,
    reason = "retained for protocol/hardware completeness or other features"
)]
pub struct FmapAreaInfo {
    pub offset: u32,
    pub size: u32,
    pub name: String<FMAP_NAME_LEN>,
    pub flags: u16,
}

impl FmapHeader {
    pub fn is_valid(&self) -> bool {
        &self.signature == FMAP_SIGNATURE && self.ver_major == FMAP_VER_MAJOR
    }
}

fn bytes_to_string(bytes: &[u8]) -> String<FMAP_NAME_LEN> {
    let len = bytes
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(bytes.len())
        .min(FMAP_NAME_LEN);

    let mut s = String::new();
    if let Ok(str_slice) = core::str::from_utf8(&bytes[..len]) {
        let _ = s.push_str(str_slice);
    }
    s
}

pub fn read_fmap(storage: &mut dyn FirmwareStorage, known_offset: Option<u64>) -> Option<FmapInfo> {
    if let Some(fmap_offset) = known_offset {
        log::debug!("Reading FMAP from platform offset {:#x}", fmap_offset);
        if let Some(fmap) = parse_fmap_at(storage, fmap_offset) {
            return Some(fmap);
        }
    }

    const FMAP_PROBE_OFFSETS: &[u64] = &[0x0, 0x20000, 0x1000];

    log::debug!("No valid platform FMAP offset, probing common offsets...");

    for &offset in FMAP_PROBE_OFFSETS {
        log::trace!("Probing for FMAP at offset {:#x}", offset);
        if let Some(fmap) = parse_fmap_at(storage, offset) {
            log::info!("Found FMAP by probing at offset {:#x}", offset);
            return Some(fmap);
        }
    }

    log::warn!("FMAP not found at any probed offset");
    None
}

fn parse_fmap_at(storage: &mut dyn FirmwareStorage, offset: u64) -> Option<FmapInfo> {
    let mut header_bytes = [0u8; FMAP_HEADER_SIZE];
    if storage.read(offset, &mut header_bytes).is_err() {
        log::warn!("Failed to read FMAP header at {:#x}", offset);
        return None;
    }

    let Ok((header, _)) = FmapHeader::read_from_prefix(&header_bytes) else {
        log::warn!("Failed to parse FMAP header");
        return None;
    };

    if !header.is_valid() {
        log::warn!("Invalid FMAP signature or version at {:#x}", offset);
        return None;
    }

    let nareas = header.nareas as usize;
    if nareas > MAX_FMAP_AREAS {
        log::warn!("FMAP has too many areas: {}", nareas);
        return None;
    }

    let header_base = header.base;
    let header_size = header.size;

    log::info!(
        "FMAP found at {:#x}: {} areas, base={:#x}, size={} MB",
        offset,
        nareas,
        header_base,
        header_size / (1024 * 1024)
    );

    let Some(areas_size) = nareas.checked_mul(FMAP_AREA_SIZE) else {
        log::warn!("FMAP areas size overflow");
        return None;
    };
    let mut areas_bytes = alloc::vec![0u8; areas_size];

    let Some(areas_offset) = offset.checked_add(FMAP_HEADER_SIZE as u64) else {
        log::warn!("FMAP areas offset overflow");
        return None;
    };
    if storage.read(areas_offset, &mut areas_bytes).is_err() {
        log::warn!("Failed to read FMAP areas");
        return None;
    }

    let mut areas: Vec<FmapAreaInfo, MAX_FMAP_AREAS> = Vec::new();
    let mut remaining = areas_bytes.as_slice();

    for _ in 0..nareas {
        let Ok((area, rest)) = FmapArea::read_from_prefix(remaining) else {
            break;
        };

        let area_offset = area.offset;
        let area_size = area.size;
        let area_flags = area.flags;
        let name = bytes_to_string(&area.name);

        log::trace!(
            "  FMAP area: {} at {:#x}, size {} KB",
            name.as_str(),
            area_offset,
            area_size / 1024
        );

        let area_info = FmapAreaInfo {
            offset: area_offset,
            size: area_size,
            name,
            flags: area_flags,
        };

        if areas.push(area_info).is_err() {
            log::warn!("Too many FMAP areas, truncating");
            break;
        }

        remaining = rest;
    }

    let name = bytes_to_string(&header.name);

    Some(FmapInfo {
        base: header_base,
        size: header_size,
        name,
        areas,
    })
}

pub fn find_region<'a>(fmap: &'a FmapInfo, name: &str) -> Option<&'a FmapAreaInfo> {
    fmap.areas
        .iter()
        .find(|area| area.name.as_str().eq_ignore_ascii_case(name))
}

pub fn find_smmstore_region(fmap: &FmapInfo) -> Option<&FmapAreaInfo> {
    // Note: RW_ELOG is the event log region and must NOT be used as variable storage
    const SMMSTORE_NAMES: &[&str] = &["SMMSTORE", "RW_NVRAM", "NVRAM"];

    for name in SMMSTORE_NAMES {
        if let Some(area) = find_region(fmap, name) {
            log::info!(
                "Found SMMSTORE region '{}' at {:#x}, size {} KB",
                area.name.as_str(),
                area.offset,
                area.size / 1024
            );
            return Some(area);
        }
    }

    log::warn!(
        "No SMMSTORE/RW_NVRAM/NVRAM region in FMAP; UEFI/CFR variable persistence is unavailable"
    );
    for area in fmap.areas.iter() {
        log::warn!(
            "  FMAP area '{}' at {:#x}, size {} KB",
            area.name.as_str(),
            area.offset,
            area.size / 1024
        );
    }
    None
}

#[derive(Debug, Clone)]
pub struct FmapSmmstoreInfo {
    pub offset: u64,
    pub size: u32,
    pub name: String<FMAP_NAME_LEN>,
}

pub fn get_smmstore_from_fmap(
    storage: &mut dyn FirmwareStorage,
    known_offset: Option<u64>,
) -> Option<FmapSmmstoreInfo> {
    let fmap = read_fmap(storage, known_offset)?;

    let region = find_smmstore_region(&fmap)?;

    Some(FmapSmmstoreInfo {
        offset: region.offset as u64,
        size: region.size,
        name: region.name.clone(),
    })
}
