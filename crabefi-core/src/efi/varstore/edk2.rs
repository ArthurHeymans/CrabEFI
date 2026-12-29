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

use crabefi_efi_types::authentication::EfiTime;
pub use crabefi_efi_types::varstore::{
    AUTH_VAR_HEADER_SIZE, FV_HEADER_LENGTH, VAR_HEADER_SIZE, VARIABLE_DATA_OFFSET,
    VS_HEADER_LENGTH, read_variable_data_from_region,
};
use crabefi_efi_types::varstore::{
    HEADER_ALIGNMENT, StandardVariableHeader, VARIABLE_DATA, checked_align_up, is_added,
};
use crabefi_runtime_abi::VariableTimestamp;

pub fn timestamp_from_wire(raw: EfiTime) -> VariableTimestamp {
    VariableTimestamp {
        year: raw.year,
        month: raw.month,
        day: raw.day,
        hour: raw.hour,
        minute: raw.minute,
        second: raw.second,
        pad1: raw.pad1,
        nanosecond: raw.nanosecond,
        timezone: raw.timezone,
        daylight: raw.daylight,
        pad2: raw.pad2,
    }
}

/// The timestamp of a record header.
pub fn timestamp_to_wire(ts: VariableTimestamp) -> EfiTime {
    EfiTime {
        year: ts.year,
        month: ts.month,
        day: ts.day,
        hour: ts.hour,
        minute: ts.minute,
        second: ts.second,
        pad1: 0,
        nanosecond: ts.nanosecond,
        timezone: ts.timezone,
        daylight: ts.daylight,
        pad2: 0,
    }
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
}

/// Characters of a name in a record.
pub fn name_from_bytes(bytes: &[u8]) -> Vec<u16> {
    let units = bytes.as_chunks().0.iter().copied();
    units.map(u16::from_le_bytes).collect()
}

/// Every value in a store with the older headers, which have no timestamps, as
/// far as it can be read, and whether that is all of them.
///
/// `read_fn` reads bytes from the storage region at the given offset.
/// `data_size` is the size of the variable data area.
pub fn walk_unauthenticated<F>(read_fn: &mut F, data_size: u32) -> (Vec<FvVariable>, bool)
where
    F: FnMut(u32, &mut [u8]) -> bool,
{
    let (mut variables, mut complete) = (Vec::new(), true);
    let end = VARIABLE_DATA_OFFSET.saturating_add(data_size);
    let mut offset = VARIABLE_DATA_OFFSET;
    loop {
        let mut header = [0u8; VAR_HEADER_SIZE];
        let header_size =
            u32::try_from(VAR_HEADER_SIZE).expect("fixed variable header fits in u32");
        let name_offset = offset.saturating_add(header_size);
        if name_offset > end {
            return (variables, complete);
        }
        if !read_fn(offset, &mut header) {
            return (variables, false);
        }
        let blank = [0xff, 0]
            .iter()
            .any(|fill| header.iter().all(|byte| byte == fill));
        let header: StandardVariableHeader = zerocopy::transmute!(header);
        if header.start_id.get() != VARIABLE_DATA || header.state == 0xff {
            return (variables, complete && (blank || header.state == 0xff));
        }
        // Every size comes from the untrusted flash image.
        let (name_size, data_size) = (header.name_size.get(), header.data_size.get());
        let data_offset = name_offset.saturating_add(name_size);
        let Some(next) = data_offset
            .checked_add(data_size)
            .filter(|&data_end| data_end <= end)
            .and_then(|data_end| checked_align_up(data_end, HEADER_ALIGNMENT))
        else {
            return (variables, false);
        };
        let mut name = vec![0; name_size as usize];
        let mut data = vec![0; data_size as usize];
        if !is_added(header.state) {
            offset = next;
            continue;
        }
        if header.attributes.get() != u32::MAX
            && read_fn(name_offset, &mut name)
            && (data.is_empty() || read_fn(data_offset, &mut data))
        {
            variables.push(FvVariable {
                guid: header.vendor_guid,
                name: name_from_bytes(&name),
                attributes: header.attributes.get(),
                data,
                timestamp: None,
            });
        } else {
            complete = false;
        }
        offset = next;
    }
}

/// Convert an `r_efi::efi::Guid` to the 16-byte mixed-endian representation
/// used in EDK2 on-disk format.
pub fn guid_to_bytes(guid: &r_efi::efi::Guid) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(guid.as_bytes());
    bytes
}

/// Compare variable names case-sensitively with an optional UTF-16 NUL terminator.
pub fn name_matches(on_disk: &[u16], name: &[u16]) -> bool {
    crabefi_efi_types::secure_boot::name_matches(on_disk, name)
}
