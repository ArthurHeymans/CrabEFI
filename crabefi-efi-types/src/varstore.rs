//! The EDK2 variable store without a heap. [`log`] writes it. The rest is
//! read-only: header validation and variable lookup in a memory-mapped
//! region, for early firmware that reads options before a UEFI
//! implementation runs. The layout is coreboot's and EDK2's
//! (`get_uint_option()` reads the same).
//!
//! ```text
//! +--------------------------------------------+ offset 0x0000
//! |  EFI_FIRMWARE_VOLUME_HEADER  (72 bytes)    |
//! +--------------------------------------------+ offset 0x0048
//! |  VARIABLE_STORE_HEADER       (28 bytes)    |
//! +--------------------------------------------+ offset 0x0064
//! |  Variable records, 4-byte aligned          |
//! +--------------------------------------------+
//! |  Free space (0xFF)                         |
//! +--------------------------------------------+
//! ```

pub mod log;

use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::authentication::EfiTime;

/// CFR options: coreboot's `EficorebootNvDataGuid`
/// {ceae4c1d-335b-4685-a4a0-fc4a94eea085}, mixed-endian.
pub const COREBOOT_CFR_GUID: [u8; 16] = [
    0x1d, 0x4c, 0xae, 0xce, 0x5b, 0x33, 0x85, 0x46, 0xa4, 0xa0, 0xfc, 0x4a, 0x94, 0xee, 0xa0, 0x85,
];

/// EFI Firmware Volume Header signature: "_FVH"
pub const FV_SIGNATURE: u32 = 0x4856_465F;

/// FV header revision
pub const FV_REVISION: u8 = 0x02;

const FV_HEADER_BYTES: u16 = 0x48;
const VS_HEADER_BYTES: u16 = 0x1C;

/// Firmware Volume header length (including one block map entry + terminator)
pub const FV_HEADER_LENGTH: usize = FV_HEADER_BYTES as usize;

/// Variable Store header length
pub const VS_HEADER_LENGTH: usize = VS_HEADER_BYTES as usize;

/// Offset where variable records begin (FV header + VS header)
pub const VARIABLE_DATA_OFFSET: u32 = FV_HEADER_BYTES as u32 + VS_HEADER_BYTES as u32;

/// Variable record start marker
pub const VARIABLE_DATA: u16 = 0x55AA;

/// Variable record alignment
pub const HEADER_ALIGNMENT: u32 = 4;

/// Variable store format byte: formatted
pub const VARIABLE_STORE_FORMATTED: u8 = 0x5A;

/// Variable store state byte: healthy
pub const VARIABLE_STORE_HEALTHY: u8 = 0xFE;

// Variable states (bits cleared in 0xFF flash):
/// Variable is fully valid (bits 7 and 6 cleared)
pub const VAR_ADDED: u8 = 0x3F;
/// Header written, data may not be complete (bit 7 cleared)
pub const VAR_HEADER_VALID_ONLY: u8 = 0x7F;
/// Variable is being deleted (bit 0 cleared from VAR_ADDED)
pub const VAR_IN_DELETED_TRANSITION: u8 = 0xFE;
/// Variable is deleted
pub const VAR_DELETED: u8 = 0xFD;

/// Whether a record with this state holds a value that was written completely and
/// not deleted. Each of the states above clears one bit. A stray change of any
/// other bit must not make the variable disappear.
pub fn is_added(state: u8) -> bool {
    const USED: u8 = !(VAR_HEADER_VALID_ONLY & VAR_ADDED & VAR_IN_DELETED_TRANSITION & VAR_DELETED);
    state & USED == VAR_ADDED & USED
}

const VAR_HEADER_BYTES: u32 = 32;
const AUTH_VAR_HEADER_BYTES: u32 = 60;

/// Non-authenticated variable header size
pub const VAR_HEADER_SIZE: usize = VAR_HEADER_BYTES as usize;

/// Authenticated variable header size used for all newly written records.
pub const AUTH_VAR_HEADER_SIZE: usize = AUTH_VAR_HEADER_BYTES as usize;

/// EFI System NV Data FV GUID: {fff12b8d-7696-4c8b-a985-2747075b4f50}
/// Used in the Firmware Volume header's FileSystemGuid field.
pub const EFI_SYSTEM_NV_DATA_FV_GUID: [u8; 16] = [
    0x8d, 0x2b, 0xf1, 0xff, 0x96, 0x76, 0x8b, 0x4c, 0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50,
];

/// EFI Variable GUID (non-authenticated format): {ddcf3616-3275-4164-98b6-fe85707ffe7d}
/// Used in the Variable Store header's Signature field.
pub const EFI_VARIABLE_GUID: [u8; 16] = [
    0x16, 0x36, 0xcf, 0xdd, 0x75, 0x32, 0x64, 0x41, 0x98, 0xb6, 0xfe, 0x85, 0x70, 0x7f, 0xfe, 0x7d,
];

/// EFI Authenticated Variable GUID: {aaf32c78-947b-439a-a180-2e144ec37792}
/// Indicates the variable store uses authenticated variable headers.
pub const EFI_AUTH_VARIABLE_GUID: [u8; 16] = [
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
];

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct FirmwareVolumeBlockMapEntry {
    pub num_blocks: U32,
    pub length: U32,
}

/// On-wire `EFI_FIRMWARE_VOLUME_HEADER` with 2-entry block map (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct FirmwareVolumeHeader {
    pub zero_vector: [u8; 16],
    pub file_system_guid: [u8; 16],
    pub fv_length: U64,
    pub signature: U32,
    pub attributes: U32,
    pub header_length: U16,
    pub checksum: U16,
    pub ext_header_offset: U16,
    pub reserved: u8,
    pub revision: u8,
    pub block_map: [FirmwareVolumeBlockMapEntry; 2],
}

/// On-wire `VARIABLE_STORE_HEADER` (28 bytes).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct VariableStoreHeader {
    pub signature: [u8; 16],
    pub size: U32,
    pub format: u8,
    pub state: u8,
    pub reserved: [u8; 2],
    pub reserved1: U32,
}

/// Combined FV + variable store header prefix (100 bytes).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct FvStoreHeaders {
    pub fv: FirmwareVolumeHeader,
    pub vs: VariableStoreHeader,
}

/// Fixed-width EDK2 standard (non-authenticated) variable record header.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct StandardVariableHeader {
    pub start_id: U16,
    pub state: u8,
    pub reserved: u8,
    pub attributes: U32,
    pub name_size: U32,
    pub data_size: U32,
    pub vendor_guid: [u8; 16],
}

/// Fixed-width EDK2 authenticated-variable record header.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
pub struct AuthenticatedVariableHeader {
    pub start_id: U16,
    pub state: u8,
    pub reserved: u8,
    pub attributes: U32,
    pub monotonic_count: U64,
    pub timestamp: EfiTime,
    pub pub_key_index: U32,
    pub name_size: U32,
    pub data_size: U32,
    pub vendor_guid: [u8; 16],
}

const _: () = assert!(size_of::<FirmwareVolumeHeader>() == FV_HEADER_LENGTH);
const _: () = assert!(size_of::<VariableStoreHeader>() == VS_HEADER_LENGTH);
const _: () = assert!(size_of::<FvStoreHeaders>() == FV_HEADER_LENGTH + VS_HEADER_LENGTH);
const _: () = assert!(core::mem::offset_of!(FirmwareVolumeHeader, checksum) == 0x32);
const _: () = assert!(size_of::<StandardVariableHeader>() == VAR_HEADER_SIZE);
const _: () = assert!(core::mem::offset_of!(StandardVariableHeader, vendor_guid) == 0x10);
const _: () = assert!(size_of::<AuthenticatedVariableHeader>() == AUTH_VAR_HEADER_SIZE);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, start_id) == 0x00);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, attributes) == 0x04);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, timestamp) == 0x10);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, name_size) == 0x24);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, data_size) == 0x28);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, vendor_guid) == 0x2c);

impl FirmwareVolumeHeader {
    /// Sum of the header's 16-bit words, zero in a valid header.
    fn checksum_total(&self) -> u16 {
        self.as_bytes()
            .as_chunks()
            .0
            .iter()
            .fold(0, |sum: u16, word| {
                sum.wrapping_add(u16::from_le_bytes(*word))
            })
    }
}

impl FvStoreHeaders {
    /// Headers of an empty authenticated store that fills `region_size` bytes.
    pub fn new(region_size: u32) -> Self {
        let mut fv = FirmwareVolumeHeader {
            zero_vector: [0; 16],
            file_system_guid: EFI_SYSTEM_NV_DATA_FV_GUID,
            fv_length: U64::new(region_size.into()),
            signature: U32::new(FV_SIGNATURE),
            // Standard NV variable store attributes.
            attributes: U32::new(0x0004_FEFF),
            header_length: U16::new(FV_HEADER_BYTES),
            checksum: U16::new(0),
            ext_header_offset: U16::new(0),
            reserved: 0,
            revision: FV_REVISION,
            block_map: [
                FirmwareVolumeBlockMapEntry {
                    num_blocks: U32::new(1),
                    length: U32::new(region_size),
                },
                FirmwareVolumeBlockMapEntry {
                    num_blocks: U32::new(0),
                    length: U32::new(0),
                },
            ],
        };
        fv.checksum.set(0u16.wrapping_sub(fv.checksum_total()));

        // Coreboot's efivars.c:199 does:
        //   rdev_chain(rdev, rdev, HeaderLength + sizeof(VS_HEADER), hdr.Size)
        // For this to fit within the region: HeaderLength + sizeof(VS_HEADER) + Size <= region_size
        // Therefore Size must be region_size - FV_HEADER - VS_HEADER.
        let vs = VariableStoreHeader {
            signature: EFI_AUTH_VARIABLE_GUID,
            size: U32::new(region_size - VARIABLE_DATA_OFFSET),
            format: VARIABLE_STORE_FORMATTED,
            state: VARIABLE_STORE_HEALTHY,
            reserved: [0; 2],
            reserved1: U32::new(0),
        };
        Self { fv, vs }
    }
}

/// Validation result for an existing FV region
pub struct FvValidation {
    /// Whether the region has a valid FV + VS header
    pub valid: bool,
    /// Whether the variable store uses authenticated headers
    pub auth_format: bool,
    /// Size of the variable store data area (after VS header)
    pub data_size: u32,
}

/// The data-area size of a store whose header says `vs_size`.
///
/// PI/EDK2 includes the variable-store header in Size. Older CrabEFI images
/// instead wrote the full FV data capacity, excluding that header. Recognize
/// that exact legacy value only; smaller stores use the PI convention. A
/// partial legacy data-only store cannot be distinguished from a PI store.
pub fn variable_data_size(vs_size: u32, region_size: u32) -> Option<u32> {
    let data_capacity = region_size.checked_sub(VARIABLE_DATA_OFFSET)?;
    if vs_size == data_capacity {
        return Some(data_capacity);
    }

    // Select the PI convention before calculating the data bound. In
    // particular, a partial store must not gain 28 bytes of readable data.
    let store_capacity = region_size.checked_sub(u32::from(FV_HEADER_BYTES))?;
    (vs_size <= store_capacity)
        .then(|| vs_size.checked_sub(u32::from(VS_HEADER_BYTES)))
        .flatten()
        .filter(|size| *size <= data_capacity)
}

/// Read one variable's data from an EDK2-compatible variable-store region.
///
/// This helper is intentionally allocation-free and silent so platforms can use
/// it during early boot before the heap and normal logging policy are ready.
/// If multiple active records match, the last one wins.
///
/// # Arguments
/// * `region` - Full EDK2 FV variable-store region bytes.
/// * `guid_bytes` - EFI variable GUID in mixed-endian UEFI byte order.
/// * `name` - UTF-16 variable name, with or without a trailing NUL. Stored
///   EDK2 names are matched with their required trailing NUL.
/// * `data_out` - Buffer that receives the variable data.
///
/// # Returns
/// The number of bytes copied into `data_out`, or `None` if the store is
/// invalid, the variable was not found, or the output buffer is too small.
pub fn read_variable_data_from_region(
    region: &[u8],
    guid_bytes: &[u8; 16],
    name: &[u16],
    data_out: &mut [u8],
) -> Option<usize> {
    let validation = validate(region, u32::try_from(region.len()).ok()?)?;
    let mut read_fn = |offset: u32, buf: &mut [u8]| -> bool {
        let offset = offset as usize;
        let Some(end) = offset.checked_add(buf.len()) else {
            return false;
        };
        let Some(src) = region.get(offset..end) else {
            return false;
        };
        buf.copy_from_slice(src);
        true
    };

    read_variable_data(
        &mut read_fn,
        validation.auth_format,
        validation.data_size,
        guid_bytes,
        name,
        data_out,
    )
}

/// Validate the FV and variable-store headers at the start of a region of
/// `region_size` bytes; `None` if they are not a healthy store.
pub fn validate(header_bytes: &[u8], region_size: u32) -> Option<FvValidation> {
    let (FvStoreHeaders { fv, vs }, _) = FvStoreHeaders::ref_from_prefix(header_bytes).ok()?;
    if fv.signature.get() != FV_SIGNATURE
        || fv.revision != FV_REVISION
        || fv.file_system_guid != EFI_SYSTEM_NV_DATA_FV_GUID
    {
        return None;
    }

    // The record reader below expects this 72-byte FV layout. Do not accept
    // another HeaderLength and then read its VS at offset 72.
    if usize::from(fv.header_length.get()) != FV_HEADER_LENGTH || fv.checksum_total() != 0 {
        return None;
    }

    let fv_length = u32::try_from(fv.fv_length.get()).ok()?;
    if fv_length > region_size || fv_length < VARIABLE_DATA_OFFSET {
        return None;
    }

    let auth_format = match vs.signature {
        EFI_VARIABLE_GUID => false,
        EFI_AUTH_VARIABLE_GUID => true,
        _ => return None,
    };
    if vs.format != VARIABLE_STORE_FORMATTED || vs.state != VARIABLE_STORE_HEALTHY {
        return None;
    }
    let data_size = variable_data_size(vs.size.get(), fv_length)?;

    Some(FvValidation {
        valid: true,
        auth_format,
        data_size,
    })
}

/// Find the last added record of `name` under `guid_bytes` through
/// `read_fn` and copy its data into `data_out`.
pub fn read_variable_data<F>(
    read_fn: &mut F,
    auth_format: bool,
    data_area_size: u32,
    guid_bytes: &[u8; 16],
    name: &[u16],
    data_out: &mut [u8],
) -> Option<usize>
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let hdr_size = if auth_format {
        AUTH_VAR_HEADER_BYTES
    } else {
        VAR_HEADER_BYTES
    };

    let target_name_chars = name.iter().position(|&ch| ch == 0).unwrap_or(name.len());
    if target_name_chars == 0 {
        return None;
    }
    let stored_name_size = target_name_chars
        .checked_add(1)?
        .checked_mul(2)
        .and_then(|len| u32::try_from(len).ok())?;

    let mut found = None;
    let mut offset = VARIABLE_DATA_OFFSET;
    let end = VARIABLE_DATA_OFFSET.checked_add(data_area_size)?;
    let end_with_header = end.checked_add(hdr_size)?;
    let mut hdr_buf = [0u8; AUTH_VAR_HEADER_SIZE];

    while offset
        .checked_add(hdr_size)
        .is_some_and(|header_end| header_end <= end)
    {
        let hdr = &mut hdr_buf[..hdr_size as usize];
        if !read_fn(offset, hdr) {
            break;
        }

        let (start_id, state, attributes, name_size, data_size, vendor_guid) = if auth_format {
            let hdr = AuthenticatedVariableHeader::ref_from_bytes(hdr).ok()?;
            (
                hdr.start_id,
                hdr.state,
                hdr.attributes,
                hdr.name_size,
                hdr.data_size,
                hdr.vendor_guid,
            )
        } else {
            let hdr = StandardVariableHeader::ref_from_bytes(hdr).ok()?;
            (
                hdr.start_id,
                hdr.state,
                hdr.attributes,
                hdr.name_size,
                hdr.data_size,
                hdr.vendor_guid,
            )
        };
        let (name_size, data_size) = (name_size.get(), data_size.get());
        if start_id.get() != VARIABLE_DATA
            || state == 0xFF
            || attributes.get() == 0xFFFF_FFFF
            || name_size == 0xFFFF_FFFF
            || data_size == 0xFFFF_FFFF
        {
            break;
        }

        let name_offset = offset.checked_add(hdr_size)?;
        let data_offset = name_offset.checked_add(name_size)?;
        let record_size = hdr_size.checked_add(name_size)?.checked_add(data_size)?;
        let next_offset = offset.checked_add(checked_align_up(record_size, HEADER_ALIGNMENT)?)?;
        if data_offset.checked_add(data_size)? > end || next_offset > end_with_header {
            break;
        }

        if is_added(state)
            && vendor_guid == *guid_bytes
            && name_size == stored_name_size
            && variable_name_matches(read_fn, name_offset, name, target_name_chars)
        {
            found = Some((data_offset, data_size as usize));
        }

        offset = next_offset;
    }

    let (data_offset, data_len) = found?;
    let output = data_out.get_mut(..data_len)?;
    read_fn(data_offset, output).then_some(data_len)
}

fn variable_name_matches<F>(
    read_fn: &mut F,
    name_offset: u32,
    name: &[u16],
    target_name_chars: usize,
) -> bool
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let mut buf = [0u8; 2];
    for (idx, &expected) in name.iter().take(target_name_chars).enumerate() {
        let Some(offset) = idx
            .checked_mul(2)
            .and_then(|offset| u32::try_from(offset).ok())
            .and_then(|offset| name_offset.checked_add(offset))
        else {
            return false;
        };

        if !read_fn(offset, &mut buf) {
            return false;
        }
        if u16::from_le_bytes(buf) != expected {
            return false;
        }
    }

    let Some(terminator_offset) = target_name_chars
        .checked_mul(2)
        .and_then(|offset| u32::try_from(offset).ok())
        .and_then(|offset| name_offset.checked_add(offset))
    else {
        return false;
    };

    if !read_fn(terminator_offset, &mut buf) {
        return false;
    }
    u16::from_le_bytes(buf) == 0
}

/// Align a value up to the given alignment (must be a power of 2).
pub fn align_up(value: u32, alignment: u32) -> u32 {
    (value + alignment - 1) & !(alignment - 1)
}

/// Checked variant of [`align_up`] for parsing untrusted variable records.
pub fn checked_align_up(value: u32, alignment: u32) -> Option<u32> {
    value
        .checked_add(alignment.checked_sub(1)?)
        .map(|value| value & !(alignment - 1))
}
