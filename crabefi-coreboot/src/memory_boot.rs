//! The versioned CEFI CBMEM record used by LinuxBoot's kexec handoff.

use crate::{
    boot_memory,
    tables::{CorebootInfo, EfiImageRecord},
};
use crabefi::{StagedImage, StagedImageError};
use zerocopy::{
    FromBytes, Immutable, KnownLayout, Unaligned,
    little_endian::{U32, U64},
};

/// The ABI places the record below 64 GiB (`docs/X86_ENTRY_ABI.md`).
const RECORD_LIMIT: u64 = 64 << 30;
const MAX_IMAGE_SIZE: usize = 512 << 20;
const MAX_OPTIONS_SIZE: usize = 64 << 10;
const MAX_RECORD_SIZE: usize = size_of::<Header>() + MAX_OPTIONS_SIZE + MAX_IMAGE_SIZE;

/// Version 1 record header, followed by the load options and then the image.
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct Header {
    version: U32,
    header_size: U32,
    image_size: U64,
    options_size: U32,
    reserved: U32,
}

/// Why the LinuxBoot handoff names no startable image.
pub(crate) enum CefiError {
    Missing,
    Duplicate,
    /// Not a page-aligned reserved allocation below the record limit.
    Placement,
    Truncated,
    UnsupportedHeader,
    /// Image or options length out of bounds, or not the record length.
    Extent,
    Image(StagedImageError),
}

impl core::fmt::Display for CefiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing => f.write_str("missing CEFI record"),
            Self::Duplicate => f.write_str("duplicate CEFI records"),
            Self::Placement => f.write_str("CEFI record is not a reserved allocation below 64 GiB"),
            Self::Truncated => f.write_str("truncated CEFI header"),
            Self::UnsupportedHeader => f.write_str("unsupported CEFI header"),
            Self::Extent => f.write_str("invalid CEFI image or options length"),
            Self::Image(error) => write!(f, "staged image rejected: {error:?}"),
        }
    }
}

/// The staged application named by the single CEFI record.
///
/// # Safety
/// The caller (the LinuxBoot loader) must have written the record to RAM it
/// reserved for this boot, as `CorebootInfo` describes, and nothing may write
/// it until the application has been started. The record is identity mapped.
pub(crate) unsafe fn image(info: &CorebootInfo) -> Result<StagedImage<'_>, CefiError> {
    let (base, size) = match info.efi_image {
        EfiImageRecord::Found { address, size } => (address, size),
        EfiImageRecord::Missing => return Err(CefiError::Missing),
        EfiImageRecord::Duplicate => return Err(CefiError::Duplicate),
    };
    let size = size as usize;
    if size > MAX_RECORD_SIZE {
        return Err(CefiError::Extent);
    }
    if base == 0
        || !base.is_multiple_of(4096)
        || base
            .checked_add(size as u64)
            .is_none_or(|end| end > RECORD_LIMIT)
        || !boot_memory::in_table_memory(&info.memory_map, base, size as u64)
    {
        return Err(CefiError::Placement);
    }
    // SAFETY: the caller's contract; the allocation is below the identity
    // map limit and reserved in the memory map.
    parse(unsafe { core::slice::from_raw_parts(base as *const u8, size) })
}

fn parse(data: &[u8]) -> Result<StagedImage<'_>, CefiError> {
    let (header, payload) = Header::ref_from_prefix(data).map_err(|_| CefiError::Truncated)?;
    if header.version.get() != 1
        || header.header_size.get() as usize != size_of::<Header>()
        || header.reserved.get() != 0
    {
        return Err(CefiError::UnsupportedHeader);
    }
    let image_size = usize::try_from(header.image_size.get()).map_err(|_| CefiError::Extent)?;
    let options_size = header.options_size.get() as usize;
    if image_size == 0
        || image_size > MAX_IMAGE_SIZE
        || options_size > MAX_OPTIONS_SIZE
        || image_size.checked_add(options_size) != Some(payload.len())
    {
        return Err(CefiError::Extent);
    }
    let (load_options, image) = payload.split_at(options_size);
    StagedImage::new(image, load_options).map_err(CefiError::Image)
}
