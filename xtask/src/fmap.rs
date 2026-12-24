//! Read coreboot FMAP tables from flash images.

use anyhow::{Context, Result, bail};
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, KnownLayout, Unaligned};

const FMAP_SIGNATURE: &[u8; 8] = b"__FMAP__";
const FMAP_VER_MAJOR: u8 = 1;
pub(crate) const FMAP_AREA_SIZE: usize = 42;

#[derive(Debug, Clone, Copy, FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawFmapHeader {
    signature: [u8; 8],
    ver_major: u8,
    ver_minor: u8,
    base: U64,
    size: U32,
    name: [u8; 32],
    nareas: U16,
}

#[derive(Debug, Clone, Copy, FromBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawFmapArea {
    offset: U32,
    size: U32,
    name: [u8; 32],
    flags: U16,
}

pub(crate) struct Fmap<'a> {
    count_offset: usize,
    areas_offset: usize,
    areas: &'a [RawFmapArea],
}

impl<'a> Fmap<'a> {
    /// Locate and validate the FMAP header and area table in `bytes`.
    ///
    /// Scans every `__FMAP__` occurrence so string literals inside CBFS code
    /// placed ahead of the real table do not hide it.
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self> {
        let mut start = 0;
        while let Some(rel) = bytes.get(start..).and_then(|rest| {
            rest.windows(FMAP_SIGNATURE.len())
                .position(|w| w == FMAP_SIGNATURE)
        }) {
            let fmap_offset = start + rel;
            start = fmap_offset + 1;
            let Some((header, rest)) = bytes
                .get(fmap_offset..)
                .and_then(|s| RawFmapHeader::ref_from_prefix(s).ok())
            else {
                continue;
            };
            let count = usize::from(header.nareas.get());
            let declared_size = usize::try_from(header.size.get()).ok();
            if header.ver_major != FMAP_VER_MAJOR
                || count == 0
                || !declared_size.is_some_and(|s| s > 0 && s <= bytes.len())
            {
                continue;
            }
            let Ok((areas, _)) = <[RawFmapArea]>::ref_from_prefix_with_elems(rest, count) else {
                continue;
            };
            let areas_valid = areas.iter().all(|area| {
                let offset = usize::try_from(area.offset.get()).ok();
                let size = usize::try_from(area.size.get()).ok();
                matches!((offset, size), (Some(o), Some(s)) if o.checked_add(s).is_some_and(|end| end <= bytes.len()))
            });
            if !areas_valid {
                continue;
            }
            let areas_offset = fmap_offset + std::mem::size_of::<RawFmapHeader>();
            return Ok(Self {
                count_offset: fmap_offset + std::mem::offset_of!(RawFmapHeader, nareas),
                areas_offset,
                areas,
            });
        }
        bail!("flash image has no valid FMAP")
    }

    pub(crate) fn count_offset(&self) -> usize {
        self.count_offset
    }

    pub(crate) fn count(&self) -> u16 {
        u16::try_from(self.areas.len()).expect("validated FMAP area count fits in u16")
    }

    pub(crate) fn areas_offset(&self) -> usize {
        self.areas_offset
    }

    /// Return `(offset, size)` for FMAP area `name`.
    pub(crate) fn area(&self, name: &str) -> Option<(usize, usize)> {
        self.areas.iter().find_map(|area| {
            let len = area
                .name
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(area.name.len());
            (area.name.get(..len)? == name.as_bytes())
                .then(|| (area.offset.get() as usize, area.size.get() as usize))
        })
    }

    /// Return `(offset, size)` for FMAP area `name`, failing if absent.
    pub(crate) fn require_area(&self, name: &str) -> Result<(usize, usize)> {
        self.area(name)
            .with_context(|| format!("flash image has no FMAP area {name}"))
    }
}
