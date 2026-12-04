//! EDK2-compatible UEFI Firmware Volume variable store format
//!
//! This module implements the on-disk format used by UEFI firmware (EDK2/TianoCore)
//! for storing UEFI variables, matching what coreboot's `get_uint_option()` reads.
//!
//! # On-disk layout
//!
//! ```text
//! +--------------------------------------------+ offset 0x0000
//! |  EFI_FIRMWARE_VOLUME_HEADER  (72 bytes)    |
//! +--------------------------------------------+ offset 0x0048
//! |  VARIABLE_STORE_HEADER       (28 bytes)    |
//! +--------------------------------------------+ offset 0x0064
//! |  Variable Record #1 (header + name + data) |
//! |  (padded to 4-byte alignment)              |
//! +--------------------------------------------+
//! |  Variable Record #2                        |
//! +--------------------------------------------+
//! |  ...                                       |
//! +--------------------------------------------+
//! |  Free space (0xFF)                         |
//! +--------------------------------------------+
//! ```

use alloc::vec;
use alloc::vec::Vec;

use crabefi_efi_types::varstore::{
    self, EFI_AUTH_VARIABLE_GUID, EFI_SYSTEM_NV_DATA_FV_GUID, FV_REVISION, FV_SIGNATURE,
    HEADER_ALIGNMENT, VAR_DELETED, VAR_HEADER_VALID_ONLY, VARIABLE_DATA, VARIABLE_STORE_FORMATTED,
    VARIABLE_STORE_HEALTHY, align_up, checked_align_up,
};
pub use crabefi_efi_types::varstore::{
    AUTH_VAR_HEADER_SIZE, FV_HEADER_LENGTH, FvValidation, VAR_ADDED, VAR_HEADER_SIZE,
    VARIABLE_DATA_OFFSET, VS_HEADER_LENGTH, read_variable_data_from_region,
};
use crabefi_runtime_abi::VariableTimestamp;
use zerocopy::byteorder::{I16, LittleEndian, U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct FirmwareVolumeBlockMapEntry {
    num_blocks: U32<LittleEndian>,
    length: U32<LittleEndian>,
}

/// On-wire `EFI_FIRMWARE_VOLUME_HEADER` with 2-entry block map (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct FirmwareVolumeHeader {
    zero_vector: [u8; 16],
    file_system_guid: [u8; 16],
    fv_length: U64<LittleEndian>,
    signature: U32<LittleEndian>,
    attributes: U32<LittleEndian>,
    header_length: U16<LittleEndian>,
    checksum: U16<LittleEndian>,
    ext_header_offset: U16<LittleEndian>,
    reserved: u8,
    revision: u8,
    block_map: [FirmwareVolumeBlockMapEntry; 2],
}

/// On-wire `VARIABLE_STORE_HEADER` (28 bytes).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct VariableStoreHeader {
    signature: [u8; 16],
    size: U32<LittleEndian>,
    format: u8,
    state: u8,
    reserved: [u8; 2],
    reserved1: U32<LittleEndian>,
}

/// Combined FV + variable store header prefix (100 bytes).
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct FvStoreHeaders {
    fv: FirmwareVolumeHeader,
    vs: VariableStoreHeader,
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct EfiTimeLe {
    year: U16<LittleEndian>,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad1: u8,
    nanosecond: U32<LittleEndian>,
    timezone: I16<LittleEndian>,
    daylight: u8,
    pad2: u8,
}

impl From<EfiTimeLe> for VariableTimestamp {
    fn from(raw: EfiTimeLe) -> Self {
        Self {
            year: raw.year.get(),
            month: raw.month,
            day: raw.day,
            hour: raw.hour,
            minute: raw.minute,
            second: raw.second,
            pad1: raw.pad1,
            nanosecond: raw.nanosecond.get(),
            timezone: raw.timezone.get(),
            daylight: raw.daylight,
            pad2: raw.pad2,
        }
    }
}

impl From<VariableTimestamp> for EfiTimeLe {
    fn from(ts: VariableTimestamp) -> Self {
        Self {
            year: U16::new(ts.year),
            month: ts.month,
            day: ts.day,
            hour: ts.hour,
            minute: ts.minute,
            second: ts.second,
            pad1: 0,
            nanosecond: U32::new(ts.nanosecond),
            timezone: I16::new(ts.timezone),
            daylight: ts.daylight,
            pad2: 0,
        }
    }
}

/// Fixed-width EDK2 standard (non-authenticated) variable record header.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct StandardVariableHeader {
    start_id: U16<LittleEndian>,
    state: u8,
    reserved: u8,
    attributes: U32<LittleEndian>,
    name_size: U32<LittleEndian>,
    data_size: U32<LittleEndian>,
    vendor_guid: [u8; 16],
}

/// Fixed-width EDK2 authenticated-variable record header.
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct AuthenticatedVariableHeader {
    start_id: U16<LittleEndian>,
    state: u8,
    reserved: u8,
    attributes: U32<LittleEndian>,
    monotonic_count: U64<LittleEndian>,
    timestamp: EfiTimeLe,
    pub_key_index: U32<LittleEndian>,
    name_size: U32<LittleEndian>,
    data_size: U32<LittleEndian>,
    vendor_guid: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<FirmwareVolumeHeader>() == FV_HEADER_LENGTH);
const _: () = assert!(core::mem::size_of::<VariableStoreHeader>() == VS_HEADER_LENGTH);
const _: () =
    assert!(core::mem::size_of::<FvStoreHeaders>() == FV_HEADER_LENGTH + VS_HEADER_LENGTH);
const _: () = assert!(core::mem::offset_of!(FirmwareVolumeHeader, checksum) == 0x32);
const _: () = assert!(core::mem::size_of::<EfiTimeLe>() == 16);
const _: () = assert!(core::mem::size_of::<StandardVariableHeader>() == VAR_HEADER_SIZE);
const _: () = assert!(core::mem::offset_of!(StandardVariableHeader, vendor_guid) == 0x10);
const _: () = assert!(core::mem::size_of::<AuthenticatedVariableHeader>() == AUTH_VAR_HEADER_SIZE);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, start_id) == 0x00);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, attributes) == 0x04);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, timestamp) == 0x10);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, name_size) == 0x24);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, data_size) == 0x28);
const _: () = assert!(core::mem::offset_of!(AuthenticatedVariableHeader, vendor_guid) == 0x2c);

// ============================================================================
// FV header construction / validation
// ============================================================================

/// Build a complete EDK2 Firmware Volume header + Variable Store header.
///
/// `region_size` is the total SMMSTORE region size in bytes.
/// Returns the header bytes (FV_HEADER_LENGTH + VS_HEADER_LENGTH).
pub fn build_fv_headers(region_size: u32) -> [u8; FV_HEADER_LENGTH + VS_HEADER_LENGTH] {
    let mut fv = FirmwareVolumeHeader {
        zero_vector: [0; 16],
        file_system_guid: EFI_SYSTEM_NV_DATA_FV_GUID,
        fv_length: U64::new(region_size as u64),
        signature: U32::new(FV_SIGNATURE),
        // Standard NV variable store attributes.
        attributes: U32::new(0x0004_FEFF),
        header_length: U16::new(FV_HEADER_LENGTH as u16),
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

    // Compute FV header checksum (sum of all u16 words over HeaderLength must be 0).
    fv.checksum = U16::new(compute_fv_checksum(fv.as_bytes()));

    // Coreboot's efivars.c:199 does:
    //   rdev_chain(rdev, rdev, HeaderLength + sizeof(VS_HEADER), hdr.Size)
    // For this to fit within the region: HeaderLength + sizeof(VS_HEADER) + Size <= region_size
    // Therefore Size must be region_size - FV_HEADER - VS_HEADER.
    let vs_size = region_size - FV_HEADER_LENGTH as u32 - VS_HEADER_LENGTH as u32;
    let vs = VariableStoreHeader {
        signature: EFI_AUTH_VARIABLE_GUID,
        size: U32::new(vs_size),
        format: VARIABLE_STORE_FORMATTED,
        state: VARIABLE_STORE_HEALTHY,
        reserved: [0; 2],
        reserved1: U32::new(0),
    };

    let headers = FvStoreHeaders { fv, vs };
    headers.as_bytes().try_into().unwrap()
}

/// Compute the 16-bit checksum for the FV header.
///
/// Returns the value to store at the Checksum field such that the sum of
/// all u16 words across the header equals 0.
fn compute_fv_checksum(header: &[u8]) -> u16 {
    let checksum_word_index = core::mem::offset_of!(FirmwareVolumeHeader, checksum) / 2;
    let words = <[U16<LittleEndian>]>::ref_from_bytes(header)
        .expect("FV header length is an even number of bytes");
    let sum = words
        .iter()
        .enumerate()
        .filter(|&(index, _)| index != checksum_word_index)
        .fold(0u16, |acc, (_, word)| acc.wrapping_add(word.get()));
    0u16.wrapping_sub(sum)
}

/// Validate an existing Firmware Volume in a flash region.
///
/// `header_bytes` must be at least `FV_HEADER_LENGTH + VS_HEADER_LENGTH` bytes,
/// read from offset 0 of the SMMSTORE region.
///
/// Returns validation result with format details needed for reading.
pub fn validate_fv(header_bytes: &[u8], region_size: u32) -> FvValidation {
    varstore::validate(header_bytes, region_size).unwrap_or_else(|| {
        log::debug!("FV or variable store header invalid");
        FvValidation {
            valid: false,
            auth_format: false,
            data_size: 0,
        }
    })
}

// ============================================================================
// Variable record reading
// ============================================================================

/// A parsed variable from the FV store
pub struct FvVariable {
    /// EFI_GUID as raw 16-byte LE (mixed-endian)
    pub guid: [u8; 16],
    /// Variable name (UTF-16LE, with null terminator)
    pub name: Vec<u16>,
    /// Variable attributes
    pub attributes: u32,
    /// Variable data
    pub data: Vec<u8>,
    /// Timestamp from an authenticated-format record header, when present.
    pub timestamp: Option<VariableTimestamp>,
    /// Variable state
    pub state: u8,
    /// Offset of this record's State byte in the storage region
    /// (relative to storage base, i.e., absolute within the region)
    pub state_offset: u32,
}

/// Walk all variable records in the FV data area.
///
/// `read_fn` reads bytes from the storage region at the given offset.
/// `auth_format` indicates whether to use authenticated variable headers.
/// `data_size` is the size of the variable data area (from `FvValidation`).
///
/// Returns all parsed variables (including deleted ones — caller filters).
/// The walk is tolerant: it stops at the first record it cannot parse.
pub fn walk_variables<F>(read_fn: &mut F, auth_format: bool, data_size: u32) -> Vec<FvVariable>
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    walk_variables_inner(read_fn, auth_format, data_size).0
}

/// Checked variant of [`walk_variables`] for callers that must fail closed:
/// returns `None` when the walk stopped at a malformed or truncated record
/// (unreadable bytes, out-of-bounds sizes, non-blank garbage) rather than at
/// the clean end of the record area. A truncated list must never be mistaken
/// for the complete authentication history.
pub fn walk_variables_checked<F>(
    read_fn: &mut F,
    auth_format: bool,
    data_size: u32,
) -> Option<Vec<FvVariable>>
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let (vars, complete) = walk_variables_inner(read_fn, auth_format, data_size);
    complete.then_some(vars)
}

struct ParsedVarHeader {
    start_id: u16,
    state: u8,
    attributes: u32,
    name_size: u32,
    data_size: u32,
    guid: [u8; 16],
    timestamp: Option<VariableTimestamp>,
}

fn parse_var_header(hdr_buf: &[u8], auth_format: bool) -> Option<ParsedVarHeader> {
    if auth_format {
        let raw = AuthenticatedVariableHeader::ref_from_bytes(hdr_buf).ok()?;
        Some(ParsedVarHeader {
            start_id: raw.start_id.get(),
            state: raw.state,
            attributes: raw.attributes.get(),
            name_size: raw.name_size.get(),
            data_size: raw.data_size.get(),
            guid: raw.vendor_guid,
            timestamp: Some(raw.timestamp.into()),
        })
    } else {
        let raw = StandardVariableHeader::ref_from_bytes(hdr_buf).ok()?;
        Some(ParsedVarHeader {
            start_id: raw.start_id.get(),
            state: raw.state,
            attributes: raw.attributes.get(),
            name_size: raw.name_size.get(),
            data_size: raw.data_size.get(),
            guid: raw.vendor_guid,
            timestamp: None,
        })
    }
}

fn walk_variables_inner<F>(
    read_fn: &mut F,
    auth_format: bool,
    data_size: u32,
) -> (Vec<FvVariable>, bool)
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let mut vars = Vec::new();
    let mut malformed = false;
    let hdr_size = if auth_format {
        AUTH_VAR_HEADER_SIZE
    } else {
        VAR_HEADER_SIZE
    } as u32;

    let mut offset = VARIABLE_DATA_OFFSET;
    let Some(end) = VARIABLE_DATA_OFFSET.checked_add(data_size) else {
        return (vars, false);
    };

    while offset + hdr_size <= end {
        // Read the variable header
        let mut hdr_buf = vec![0u8; hdr_size as usize];
        if !read_fn(offset, &mut hdr_buf) {
            return (vars, false);
        }

        let Some(hdr) = parse_var_header(&hdr_buf, auth_format) else {
            return (vars, false);
        };

        // Check StartId. Records are append-only, so the walk ends cleanly
        // only on blank (uniformly erased or zeroed) space; any other
        // non-record bytes are corruption, not free space.
        if hdr.start_id != VARIABLE_DATA {
            let blank = hdr_buf.iter().all(|&b| b == 0xFF) || hdr_buf.iter().all(|&b| b == 0);
            return (vars, blank && !malformed);
        }

        // A record torn before its state byte was committed sits at the
        // append point and is reused by the next write, so nothing valid
        // can follow it: this is a clean end, not corruption.
        if hdr.state == 0xFF {
            return (vars, !malformed);
        }

        let ParsedVarHeader {
            state,
            attributes,
            name_size,
            data_size: data_size_field,
            guid,
            timestamp,
            ..
        } = hdr;

        // Sanity check sizes — 0xFFFFFFFF means uninitialized
        if name_size == 0xFFFFFFFF || data_size_field == 0xFFFFFFFF || attributes == 0xFFFFFFFF {
            // Corrupt/uninitialized — skip with zero sizes, but the walk is
            // no longer known-complete for checked callers.
            malformed = true;
            let var_size = align_up(hdr_size, HEADER_ALIGNMENT);
            offset += var_size;
            continue;
        }

        // Read name (UTF-16LE). Every size comes from the untrusted flash
        // image, so each addition is checked: a wrapping comparison would
        // pass the bounds check and go on to allocate and read out of the
        // variable region.
        let Some(name_offset) = offset.checked_add(hdr_size) else {
            return (vars, false);
        };
        let Some(name_end) = name_offset.checked_add(name_size) else {
            return (vars, false);
        };
        if name_end > end {
            return (vars, false);
        }
        let mut name_bytes = vec![0u8; name_size as usize];
        if !read_fn(name_offset, &mut name_bytes) {
            return (vars, false);
        }
        // Convert to Vec<u16>
        let (name_units, _) =
            <[U16<LittleEndian>]>::ref_from_prefix_with_elems(&name_bytes, name_bytes.len() / 2)
                .expect("prefix length is within name_bytes");
        let name: Vec<u16> = name_units.iter().copied().map(U16::get).collect();

        // Read data
        let data_offset = name_end;
        let Some(data_end) = data_offset.checked_add(data_size_field) else {
            return (vars, false);
        };
        if data_end > end {
            return (vars, false);
        }
        let mut data = vec![0u8; data_size_field as usize];
        // Authenticated deletion records have no payload. Some flash backends
        // reject even an empty read at the exclusive end of their mapping.
        if !data.is_empty() && !read_fn(data_offset, &mut data) {
            return (vars, false);
        }

        // State byte offset (relative to storage region base)
        let state_offset = offset + 2; // State is at offset 2 within the header

        vars.push(FvVariable {
            guid,
            name,
            attributes,
            data,
            timestamp,
            state,
            state_offset,
        });

        // Advance to next record (aligned)
        let Some(total_size) = hdr_size
            .checked_add(name_size)
            .and_then(|size| size.checked_add(data_size_field))
        else {
            return (vars, false);
        };
        let Some(aligned) = checked_align_up(total_size, HEADER_ALIGNMENT) else {
            return (vars, false);
        };
        let Some(next) = offset.checked_add(aligned) else {
            return (vars, false);
        };
        offset = next;
    }

    // A short tail cannot hold a header, but may hold a torn/corrupt record
    // or unreadable flash. It is absent history only when it is blank.
    if offset < end {
        let mut tail = vec![0; (end - offset) as usize];
        if !read_fn(offset, &mut tail)
            || !(tail.iter().all(|&b| b == 0xff) || tail.iter().all(|&b| b == 0))
        {
            return (vars, false);
        }
    }
    (vars, !malformed)
}

/// Find the write offset (first free byte) in the variable data area.
pub fn find_write_offset<F>(read_fn: &mut F, auth_format: bool, data_size: u32) -> u32
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let hdr_size = if auth_format {
        AUTH_VAR_HEADER_SIZE
    } else {
        VAR_HEADER_SIZE
    } as u32;

    let mut offset = VARIABLE_DATA_OFFSET;
    let Some(end) = VARIABLE_DATA_OFFSET.checked_add(data_size) else {
        return offset;
    };

    while offset + hdr_size <= end {
        let mut start_id_buf = [0u8; 2];
        if !read_fn(offset, &mut start_id_buf) {
            break;
        }
        let start_id = U16::<LittleEndian>::from_bytes(start_id_buf).get();
        if start_id != VARIABLE_DATA {
            break;
        }

        // Read header to get sizes
        let mut hdr_buf = vec![0u8; hdr_size as usize];
        if !read_fn(offset, &mut hdr_buf) {
            break;
        }

        let Some(hdr) = parse_var_header(&hdr_buf, auth_format) else {
            break;
        };

        if hdr.state == 0xFF {
            break;
        }

        let (name_size, data_size_field) = (hdr.name_size, hdr.data_size);

        if name_size == 0xFFFFFFFF || data_size_field == 0xFFFFFFFF {
            let var_size = align_up(hdr_size, HEADER_ALIGNMENT);
            offset += var_size;
            continue;
        }

        let Some(total_size) = hdr_size
            .checked_add(name_size)
            .and_then(|size| size.checked_add(data_size_field))
        else {
            break;
        };
        let Some(aligned) = checked_align_up(total_size, HEADER_ALIGNMENT) else {
            break;
        };
        let Some(next) = offset.checked_add(aligned) else {
            break;
        };
        offset = next;
    }

    offset
}

// ============================================================================
// Variable record writing
// ============================================================================

/// Build an authenticated-header variable record (header + name + data).
///
/// `name` must be a non-empty UTF-16 variable name followed by exactly one NUL
/// terminator. `NameSize` includes that required terminator. A zero timestamp
/// is used for ordinary variables; Secure Boot database writes carry the
/// verified timestamp in the same staged record as their value.
pub fn build_variable_record(
    guid_bytes: &[u8; 16],
    name: &[u16],
    attributes: u32,
    data: &[u8],
    timestamp: Option<VariableTimestamp>,
) -> Option<Vec<u8>> {
    let (terminator, characters) = name.split_last()?;
    if *terminator != 0 || characters.is_empty() || characters.contains(&0) {
        return None;
    }
    let name_bytes_len = name.len().checked_mul(2)?;
    let total_raw = AUTH_VAR_HEADER_SIZE
        .checked_add(name_bytes_len)?
        .checked_add(data.len())?;
    let total_raw = u32::try_from(total_raw).ok()?;
    let total_aligned = usize::try_from(checked_align_up(total_raw, HEADER_ALIGNMENT)?).ok()?;
    let mut buf = vec![0xFF; total_aligned];

    let timestamp = timestamp.unwrap_or_default();
    let header = AuthenticatedVariableHeader {
        start_id: U16::new(VARIABLE_DATA),
        state: 0xff,
        reserved: 0,
        attributes: U32::new(attributes),
        monotonic_count: U64::new(0),
        timestamp: timestamp.into(),
        pub_key_index: U32::new(0),
        name_size: U32::new(u32::try_from(name_bytes_len).ok()?),
        data_size: U32::new(u32::try_from(data.len()).ok()?),
        vendor_guid: *guid_bytes,
    };
    buf[..AUTH_VAR_HEADER_SIZE].copy_from_slice(header.as_bytes());

    let name_offset = AUTH_VAR_HEADER_SIZE;
    let name_dest =
        <[U16<LittleEndian>]>::mut_from_bytes(&mut buf[name_offset..name_offset + name_bytes_len])
            .expect("name slice has exact u16 length");
    for (dest, &unit) in name_dest.iter_mut().zip(name) {
        *dest = U16::new(unit);
    }
    let data_offset = name_offset + name_bytes_len;
    buf[data_offset..data_offset + data.len()].copy_from_slice(data);
    Some(buf)
}

/// Write a new variable record to the FV store using the multi-stage protocol.
///
/// `write_fn` writes bytes at the given offset in the storage region.
/// `write_offset` is where the new record will be written.
///
/// The protocol:
/// 1. Write full header + name + data (State byte = 0xFF)
/// 2. Write State = VAR_HEADER_VALID_ONLY (0x7F)
/// 3. (Name + data already written in step 1)
/// 4. Write State = VAR_ADDED (0x3F)
///
/// Returns the new write_offset after the record, or None on failure.
pub fn write_variable<F>(
    write_fn: &mut F,
    write_offset: u32,
    guid_bytes: &[u8; 16],
    name: &[u16],
    attributes: u32,
    data: &[u8],
    timestamp: Option<VariableTimestamp>,
) -> Option<u32>
where
    F: FnMut(u32, &[u8]) -> bool,
{
    let record = build_variable_record(guid_bytes, name, attributes, data, timestamp)?;
    let record_len = record.len() as u32;

    // Step 1: Write entire record (State = 0xFF from build)
    if !write_fn(write_offset, &record) {
        return None;
    }

    // Step 2: Write State = VAR_HEADER_VALID_ONLY
    let state_offset = write_offset + 2;
    if !write_fn(state_offset, &[VAR_HEADER_VALID_ONLY]) {
        return None;
    }

    // Step 3: Name + data already written in step 1

    // Step 4: Write State = VAR_ADDED
    if !write_fn(state_offset, &[VAR_ADDED]) {
        return None;
    }

    Some(write_offset + record_len)
}

/// Mark an existing variable as deleted by writing to its State byte.
///
/// On NOR flash, writes can only clear bits (1→0). The current state is
/// `VAR_ADDED` (0x3F). Writing `VAR_DELETED` (0xFD) results in the flash
/// performing `0x3F & 0xFD = 0x3D`, which clears bit 1. The result (0x3D)
/// is neither `VAR_ADDED` (0x3F) nor `VAR_IN_DELETED_TRANSITION & VAR_ADDED`
/// (0x3E), so coreboot's `match()` correctly skips it.
///
/// Note: coreboot's own `efi_fv_set_option()` uses a two-step deletion
/// (first 0xFE → 0x3E, then 0xFD → 0x3C) for power-failure robustness.
/// Our single-step approach is functionally equivalent for the reader.
pub fn mark_deleted<F>(write_fn: &mut F, state_offset: u32) -> bool
where
    F: FnMut(u32, &[u8]) -> bool,
{
    write_fn(state_offset, &[VAR_DELETED])
}

/// Check if a variable is in the "added" (valid) state.
pub fn is_var_added(state: u8) -> bool {
    state == VAR_ADDED
}

/// Convert an `r_efi::efi::Guid` to the 16-byte mixed-endian representation
/// used in EDK2 on-disk format.
pub fn guid_to_bytes(guid: &r_efi::efi::Guid) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(guid.as_bytes());
    bytes
}

/// Compare a 16-byte GUID from a variable record against an `r_efi::efi::Guid`.
pub fn guid_matches(on_disk: &[u8; 16], guid: &r_efi::efi::Guid) -> bool {
    *on_disk == guid_to_bytes(guid)
}

/// Compare variable names case-sensitively with an optional UTF-16 NUL terminator.
pub fn name_matches(on_disk: &[u16], name: &[u16]) -> bool {
    crabefi_efi_types::secure_boot::name_matches(on_disk, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crabefi_efi_types::varstore::EFI_VARIABLE_GUID;

    fn timestamp() -> VariableTimestamp {
        VariableTimestamp {
            year: 2025,
            month: 12,
            day: 31,
            hour: 23,
            minute: 58,
            second: 57,
            pad1: 0,
            nanosecond: 0x1234_5678,
            timezone: -60,
            daylight: 3,
            pad2: 0,
        }
    }

    /// A data area holding one non-auth header with attacker-chosen
    /// name/data sizes at the variable-data offset.
    fn region_with_sizes(name_size: u32, data_size: u32) -> alloc::vec::Vec<u8> {
        let mut region = alloc::vec![0u8; VARIABLE_DATA_OFFSET as usize + 0x100];
        let base = VARIABLE_DATA_OFFSET as usize;
        let hdr = StandardVariableHeader {
            start_id: U16::new(VARIABLE_DATA),
            state: 0x3F,
            reserved: 0,
            attributes: U32::new(7),
            name_size: U32::new(name_size),
            data_size: U32::new(data_size),
            vendor_guid: [0; 16],
        };
        region[base..base + VAR_HEADER_SIZE].copy_from_slice(hdr.as_bytes());
        region
    }

    #[test]
    fn walk_rejects_wrapping_record_sizes() {
        // name_size near u32::MAX used to wrap the bounds comparison and
        // reach an infallible multi-GiB allocation.
        let region = region_with_sizes(0xFFFF_FFF0, 0x40);
        let mut read = |offset: u32, buf: &mut [u8]| {
            let start = offset as usize;
            let Some(end) = start.checked_add(buf.len()) else {
                return false;
            };
            if end > region.len() {
                return false;
            }
            buf.copy_from_slice(&region[start..end]);
            true
        };
        assert!(walk_variables(&mut read, false, 0x100).is_empty());
        // The same wrap in find_write_offset must not move the offset.
        assert_eq!(
            find_write_offset(&mut read, false, 0x100),
            VARIABLE_DATA_OFFSET
        );
    }

    #[test]
    fn authenticated_header_has_golden_layout_and_terminated_name_size() {
        let guid = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let record = build_variable_record(
            &guid,
            &[b'A' as u16, 0],
            0x1122_3344,
            &[0xde, 0xad],
            Some(timestamp()),
        )
        .unwrap();
        assert_eq!(record.len(), 68);
        assert_eq!(&record[0x00..0x04], &[0xaa, 0x55, 0xff, 0x00]);
        assert_eq!(&record[0x04..0x08], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&record[0x08..0x10], &[0; 8]);
        assert_eq!(&record[0x10..0x12], &2025u16.to_le_bytes());
        assert_eq!(&record[0x12..0x18], &[12, 31, 23, 58, 57, 0]);
        assert_eq!(&record[0x18..0x1c], &0x1234_5678u32.to_le_bytes());
        assert_eq!(&record[0x1c..0x1e], &(-60i16).to_le_bytes());
        assert_eq!(&record[0x1e..0x20], &[3, 0]);
        assert_eq!(&record[0x24..0x28], &4u32.to_le_bytes());
        assert_eq!(&record[0x28..0x2c], &2u32.to_le_bytes());
        assert_eq!(&record[0x2c..0x3c], &guid);
        assert_eq!(&record[0x3c..0x40], &[b'A', 0, 0, 0]);
        assert_eq!(&record[0x40..0x42], &[0xde, 0xad]);
    }

    #[test]
    fn record_builder_rejects_unterminated_or_embedded_nul_names() {
        assert!(build_variable_record(&[0; 16], &[b'A' as u16], 7, &[], None).is_none());
        assert!(
            build_variable_record(&[0; 16], &[b'A' as u16, 0, b'B' as u16, 0], 7, &[], None)
                .is_none()
        );
    }

    #[test]
    fn standard_edk2_store_size_reopens_legacy_records_without_mutation() {
        let region_size = 4096u32;
        let headers = build_fv_headers(region_size);
        let mut region = vec![0xff; region_size as usize];
        region[..headers.len()].copy_from_slice(&headers);

        // Legacy EDK2 stores use non-authenticated records and define Size as
        // including the variable-store header.
        let vs_offset = FV_HEADER_LENGTH;
        region[vs_offset..vs_offset + 16].copy_from_slice(&EFI_VARIABLE_GUID);
        let standard_size = region_size - FV_HEADER_LENGTH as u32;
        region[vs_offset + 0x10..vs_offset + 0x14].copy_from_slice(&standard_size.to_le_bytes());

        let validation = validate_fv(&region[..VARIABLE_DATA_OFFSET as usize], region_size);
        assert!(validation.valid);
        assert!(!validation.auth_format);
        assert_eq!(validation.data_size, region_size - VARIABLE_DATA_OFFSET);

        let guid = [0x3c; 16];
        let name = [b'L' as u16, b'e' as u16, b'g' as u16, 0];
        let mut record = [0xffu8; 48];
        let hdr = StandardVariableHeader {
            start_id: U16::new(VARIABLE_DATA),
            state: VAR_ADDED,
            reserved: 0,
            attributes: U32::new(7),
            name_size: U32::new(8),
            data_size: U32::new(6),
            vendor_guid: guid,
        };
        record[..VAR_HEADER_SIZE].copy_from_slice(hdr.as_bytes());
        let name_dest = <[U16<LittleEndian>]>::mut_from_bytes(&mut record[32..40]).unwrap();
        for (dest, &unit) in name_dest.iter_mut().zip(&name) {
            *dest = U16::new(unit);
        }
        record[40..46].copy_from_slice(b"policy");
        let start = VARIABLE_DATA_OFFSET as usize;
        for (target, value) in region[start..start + record.len()].iter_mut().zip(record) {
            *target &= value;
        }

        let preserved = region.clone();
        let variables = {
            let mut read_fn = |offset: u32, output: &mut [u8]| {
                let start = offset as usize;
                let Some(source) = region.get(start..start + output.len()) else {
                    return false;
                };
                output.copy_from_slice(source);
                true
            };
            walk_variables(&mut read_fn, validation.auth_format, validation.data_size)
        };
        assert_eq!(region, preserved);
        assert_eq!(variables.len(), 1);
        assert_eq!(variables[0].guid, guid);
        assert_eq!(variables[0].name, name);
        assert_eq!(variables[0].data, b"policy");
    }

    #[test]
    fn deletion_at_region_end_keeps_its_timestamp_without_an_empty_read() {
        let guid = [0x5a; 16];
        let name = [b'd' as u16, b'b' as u16, b'x' as u16, 0];
        let mut record = build_variable_record(&guid, &name, 0x27, &[], Some(timestamp())).unwrap();
        record[2] = VAR_ADDED;
        let data_size = record.len() as u32;
        let mut region = vec![0xff; VARIABLE_DATA_OFFSET as usize];
        region.extend_from_slice(&record);
        let mut read = |offset: u32, output: &mut [u8]| {
            assert!(!output.is_empty(), "never read an empty tombstone payload");
            let start = offset as usize;
            let Some(source) = region.get(start..start + output.len()) else {
                return false;
            };
            output.copy_from_slice(source);
            true
        };
        let variables = walk_variables(&mut read, true, data_size);
        assert_eq!(variables.len(), 1);
        assert!(variables[0].data.is_empty());
        assert_eq!(variables[0].timestamp, Some(timestamp()));
    }

    #[test]
    fn checked_walk_fails_closed_on_corruption_before_a_tombstone() {
        fn checked(region: &[u8], data_size: u32) -> Option<Vec<FvVariable>> {
            let mut read = |offset: u32, output: &mut [u8]| {
                let start = offset as usize;
                let Some(source) = region.get(start..start + output.len()) else {
                    return false;
                };
                output.copy_from_slice(source);
                true
            };
            walk_variables_checked(&mut read, true, data_size)
        }

        let guid = [0x5a; 16];
        let name = [b'd' as u16, b'b' as u16, b'x' as u16, 0];
        let mut tombstone =
            build_variable_record(&guid, &name, 0x27, &[], Some(timestamp())).unwrap();
        tombstone[2] = VAR_ADDED;

        // Blank space and a walk ending in blank space are complete.
        let blank = vec![0xff; VARIABLE_DATA_OFFSET as usize + 256];
        assert!(matches!(checked(&blank, 256), Some(found) if found.is_empty()));
        let mut region = vec![0xff; VARIABLE_DATA_OFFSET as usize];
        region.extend_from_slice(&tombstone);
        region.extend_from_slice(&[0xff; 256]);
        let found = checked(&region, (tombstone.len() + 256) as u32).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].timestamp, Some(timestamp()));

        // A record with an out-of-bounds payload size truncates the walk:
        // the tombstone after it must not be reported as absent history.
        let mut corrupt =
            build_variable_record(&guid, &name, 0x27, b"x", Some(timestamp())).unwrap();
        corrupt[2] = VAR_ADDED;
        corrupt[0x28..0x2c].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        let mut region = vec![0xff; VARIABLE_DATA_OFFSET as usize];
        region.extend_from_slice(&corrupt);
        region.extend_from_slice(&tombstone);
        assert!(checked(&region, (corrupt.len() + tombstone.len()) as u32).is_none());

        // Non-blank garbage where free space is expected is corruption too.
        let garbage = vec![0xab; VARIABLE_DATA_OFFSET as usize + 256];
        assert!(checked(&garbage, 256).is_none());
    }

    #[test]
    fn checked_walk_inspects_short_tails_even_after_a_valid_record() {
        let mut record =
            build_variable_record(&[0; 16], &[b'x' as u16, 0], 0x27, &[], Some(timestamp()))
                .unwrap();
        record[2] = VAR_ADDED;
        for prefix in [&[][..], record.as_slice()] {
            for length in 1..AUTH_VAR_HEADER_SIZE {
                for byte in [0, 0xff, 0xab] {
                    let mut region = vec![0xff; VARIABLE_DATA_OFFSET as usize];
                    region.extend_from_slice(prefix);
                    region.extend(core::iter::repeat_n(byte, length));
                    let size = (prefix.len() + length) as u32;
                    let mut read = |offset: u32, output: &mut [u8]| {
                        output.copy_from_slice(
                            &region[offset as usize..offset as usize + output.len()],
                        );
                        true
                    };
                    assert_eq!(
                        walk_variables_checked(&mut read, true, size).is_some(),
                        byte != 0xab
                    );
                    let mut unreadable = |offset: u32, output: &mut [u8]| {
                        if offset >= VARIABLE_DATA_OFFSET + prefix.len() as u32 {
                            return false;
                        }
                        output.copy_from_slice(
                            &region[offset as usize..offset as usize + output.len()],
                        );
                        true
                    };
                    assert!(walk_variables_checked(&mut unreadable, true, size).is_none());
                }
            }
        }
    }

    #[test]
    fn built_record_walks_back_with_exact_timestamp() {
        let region_size = 4096u32;
        let headers = build_fv_headers(region_size);
        let guid = [0x5a; 16];
        let mut record = build_variable_record(
            &guid,
            &[b'R' as u16, b'T' as u16, 0],
            7,
            b"data",
            Some(timestamp()),
        )
        .unwrap();
        record[2] = VAR_ADDED;
        let mut region = vec![0xff; region_size as usize];
        region[..headers.len()].copy_from_slice(&headers);
        let start = VARIABLE_DATA_OFFSET as usize;
        region[start..start + record.len()].copy_from_slice(&record);
        let mut read_fn = |offset: u32, output: &mut [u8]| {
            let offset = offset as usize;
            let Some(source) = region.get(offset..offset + output.len()) else {
                return false;
            };
            output.copy_from_slice(source);
            true
        };
        let variables = walk_variables(&mut read_fn, true, region_size - VARIABLE_DATA_OFFSET);
        assert_eq!(variables.len(), 1);
        assert_eq!(variables[0].guid, guid);
        assert_eq!(variables[0].name, [b'R' as u16, b'T' as u16, 0]);
        assert_eq!(variables[0].data, b"data");
        assert_eq!(variables[0].timestamp, Some(timestamp()));
    }
}
