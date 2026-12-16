//! UEFI Boot Variable Support
//!
//! Implements the UEFI boot manager variable protocol:
//! - `Boot####` — individual boot option entries (EFI_LOAD_OPTION format)
//! - `BootOrder` — ordered list of Boot#### option numbers to try
//! - `BootNext` — one-shot next-boot override (deleted before use)
//! - `BootCurrent` — volatile variable set during boot attempt
//! - `Timeout` — seconds to wait before auto-booting
//!
//! All variables use the EFI Global Variable GUID
//! (`8BE4DF61-93CA-11D2-AA0D-00E098032B8C`) and follow the UEFI
//! Specification sections 3.1 (Boot Manager) and 3.1.2 (Load Options).
//!
//! # Binary format of Boot#### (EFI_LOAD_OPTION)
//!
//! ```text
//! Offset 0:  u32    Attributes        (LOAD_OPTION_ACTIVE = 0x01, etc.)
//! Offset 4:  u16    FilePathListLength (bytes)
//! Offset 6:  [u16]  Description        (null-terminated UCS-2)
//! Then:      [u8]   FilePathList       (EFI_DEVICE_PATH, FilePathListLength bytes)
//! Then:      [u8]   OptionalData       (remaining bytes)
//! ```

use core::fmt::Write;

use crabefi_efi_types::secure_boot::EFI_GLOBAL_VARIABLE_GUID;
use crabefi_runtime_abi::MAX_VARIABLE_NAME_LEN;
use r_efi::efi::Guid;
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::efi::auth::attributes;
use crate::efi::protocols::device_path::{RawDevicePathHeader, RawHardDriveMedia};
use heapless::Vec as HeaplessVec;

/// On-wire `EFI_LOAD_OPTION` fixed header (6 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawLoadOptionHeader {
    attributes: U32,
    file_path_list_length: U16,
}

// ============================================================================
// Constants
// ============================================================================

/// EFI_LOAD_OPTION attribute: option is active and should be tried
pub const LOAD_OPTION_ACTIVE: u32 = 0x00000001;

/// EFI_LOAD_OPTION attribute: force reconnect of all drivers before boot
pub const LOAD_OPTION_FORCE_RECONNECT: u32 = 0x00000002;

/// EFI_LOAD_OPTION attribute: option is hidden from the user
pub const LOAD_OPTION_HIDDEN: u32 = 0x00000008;

/// EFI_LOAD_OPTION attribute mask for option category
pub const LOAD_OPTION_CATEGORY: u32 = 0x00001F00;

/// Category: this is a normal boot option
pub const LOAD_OPTION_CATEGORY_BOOT: u32 = 0x00000000;

/// Category: this is an application (not a boot option)
pub const LOAD_OPTION_CATEGORY_APP: u32 = 0x00000100;

/// NV+BS+RT attributes for persistent boot variables
const NV_BS_RT: u32 =
    attributes::NON_VOLATILE | attributes::BOOTSERVICE_ACCESS | attributes::RUNTIME_ACCESS;

/// BS+RT attributes for volatile boot variables (BootCurrent)
const BS_RT: u32 = attributes::BOOTSERVICE_ACCESS | attributes::RUNTIME_ACCESS;

/// Maximum description length (in UCS-2 characters, including null)
const MAX_DESCRIPTION_CHARS: usize = 64;

/// Maximum file path list length we can handle
const MAX_FILE_PATH_SIZE: usize = 512;

// ============================================================================
// UCS-2 variable name constants
// ============================================================================

/// "BootOrder" in UCS-2
const BOOT_ORDER_NAME: [u16; 10] = [
    b'B' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'O' as u16,
    b'r' as u16,
    b'd' as u16,
    b'e' as u16,
    b'r' as u16,
    0,
];

/// "BootNext" in UCS-2
const BOOT_NEXT_NAME: [u16; 9] = [
    b'B' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'N' as u16,
    b'e' as u16,
    b'x' as u16,
    b't' as u16,
    0,
];

/// "BootCurrent" in UCS-2
const BOOT_CURRENT_NAME: [u16; 12] = [
    b'B' as u16,
    b'o' as u16,
    b'o' as u16,
    b't' as u16,
    b'C' as u16,
    b'u' as u16,
    b'r' as u16,
    b'r' as u16,
    b'e' as u16,
    b'n' as u16,
    b't' as u16,
    0,
];

/// "Timeout" in UCS-2
const TIMEOUT_NAME: [u16; 8] = [
    b'T' as u16,
    b'i' as u16,
    b'm' as u16,
    b'e' as u16,
    b'o' as u16,
    b'u' as u16,
    b't' as u16,
    0,
];

// ============================================================================
// EFI_LOAD_OPTION (Boot#### variable data)
// ============================================================================

/// Parsed Boot#### load option
#[derive(Debug, Clone)]
pub struct LoadOption {
    /// Option number (the #### part)
    pub option_number: u16,
    /// LOAD_OPTION_ACTIVE, etc.
    pub attributes: u32,
    /// Human-readable description (ASCII, truncated from UCS-2)
    pub description: heapless::String<MAX_DESCRIPTION_CHARS>,
    /// Raw file path list (EFI_DEVICE_PATH_PROTOCOL nodes)
    pub file_path: HeaplessVec<u8, MAX_FILE_PATH_SIZE>,
    /// Optional data passed to the image as LoadOptions, whole: an EFI stub
    /// command line easily exceeds a few hundred bytes.
    pub optional_data: alloc::vec::Vec<u8>,
}

impl LoadOption {
    /// Check if this option is active (should be tried during boot)
    pub fn is_active(&self) -> bool {
        (self.attributes & LOAD_OPTION_ACTIVE) != 0
    }

    /// Check if this is a normal boot option (not an application)
    pub fn is_boot_category(&self) -> bool {
        (self.attributes & LOAD_OPTION_CATEGORY) == LOAD_OPTION_CATEGORY_BOOT
    }

    /// Check if this option should be attempted during the BootOrder loop
    pub fn should_boot(&self) -> bool {
        self.is_active() && self.is_boot_category()
    }
}

/// Parse a raw Boot#### variable value into a LoadOption
///
/// The binary layout is:
/// ```text
/// u32    Attributes
/// u16    FilePathListLength
/// [u16]  Description (null-terminated UCS-2)
/// [u8]   FilePathList (FilePathListLength bytes)
/// [u8]   OptionalData (remaining bytes)
/// ```
pub fn parse_load_option(option_number: u16, data: &[u8]) -> Option<LoadOption> {
    // Minimum size: 4 (attrs) + 2 (fplen) + 2 (null-term description) = 8
    if data.len() < 8 {
        log::debug!(
            "Boot{:04X}: too short ({} bytes, need >= 8)",
            option_number,
            data.len()
        );
        return None;
    }

    let (hdr, mut rest) = RawLoadOptionHeader::ref_from_prefix(data).ok()?;
    let attrs = hdr.attributes.get();
    let fp_len = hdr.file_path_list_length.get() as usize;

    // Description: null-terminated UCS-2 string
    let mut desc = heapless::String::<MAX_DESCRIPTION_CHARS>::new();

    loop {
        let Ok((ch, next)) = U16::ref_from_prefix(rest) else {
            log::debug!(
                "Boot{:04X}: description runs past end of data",
                option_number
            );
            return None;
        };
        rest = next;
        let ch = ch.get();
        if ch == 0 {
            break; // Null terminator
        }
        // Convert UCS-2 to ASCII (best-effort: non-ASCII becomes '?')
        let ascii = if ch < 128 { ch as u8 as char } else { '?' };
        let _ = desc.push(ascii);
    }

    // FilePathList
    let Some((fp_bytes, opt_bytes)) = rest.split_at_checked(fp_len) else {
        let offset = data.len() - rest.len();
        log::debug!(
            "Boot{:04X}: file path list extends past end (offset={}, fp_len={}, total={})",
            option_number,
            offset,
            fp_len,
            data.len()
        );
        return None;
    };

    let mut file_path = HeaplessVec::<u8, MAX_FILE_PATH_SIZE>::new();
    if fp_len <= MAX_FILE_PATH_SIZE {
        file_path.extend_from_slice(fp_bytes).ok();
    } else {
        log::warn!(
            "Boot{:04X}: file path list too large ({} bytes, max {})",
            option_number,
            fp_len,
            MAX_FILE_PATH_SIZE
        );
    }

    // OptionalData: everything remaining
    let mut optional_data = alloc::vec::Vec::new();
    if optional_data.try_reserve_exact(opt_bytes.len()).is_err() {
        // Starting the image without its options would run it differently.
        log::error!(
            "Boot{:04X}: out of heap for {} bytes of OptionalData; skipping it",
            option_number,
            opt_bytes.len()
        );
        return None;
    }
    optional_data.extend_from_slice(opt_bytes);

    log::debug!(
        "Boot{:04X}: attrs={:#x}, desc='{}', fp_len={}, opt_len={}",
        option_number,
        attrs,
        desc,
        file_path.len(),
        optional_data.len()
    );

    Some(LoadOption {
        option_number,
        attributes: attrs,
        description: desc,
        file_path,
        optional_data,
    })
}

// ============================================================================
// Variable helpers (internal firmware API)
// ============================================================================

/// Build a "Boot####" UCS-2 name for a given option number.
///
/// Returns a fixed-size buffer suitable for variable lookup.
fn boot_option_name(option_number: u16) -> [u16; MAX_VARIABLE_NAME_LEN] {
    let mut name = [0u16; MAX_VARIABLE_NAME_LEN];
    // "Boot" prefix
    name[0] = b'B' as u16;
    name[1] = b'o' as u16;
    name[2] = b'o' as u16;
    name[3] = b't' as u16;

    // 4-digit hex number
    let hex_chars = *b"0123456789ABCDEF";
    name[4] = hex_chars[((option_number >> 12) & 0xF) as usize] as u16;
    name[5] = hex_chars[((option_number >> 8) & 0xF) as usize] as u16;
    name[6] = hex_chars[((option_number >> 4) & 0xF) as usize] as u16;
    name[7] = hex_chars[(option_number & 0xF) as usize] as u16;
    // name[8] = 0 already (null terminator)

    name
}

/// Read a variable from the authoritative runtime-image variable service.
///
/// Returns `Some((attributes, data))` if found, `None` otherwise.
fn read_variable(name: &[u16]) -> Option<(u32, alloc::vec::Vec<u8>)> {
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        name,
    )
}

/// Write or create a variable through the authoritative runtime-image service.
///
/// If `data` is empty and `attrs` is zero, standard `SetVariable` deletion
/// semantics apply.
fn write_variable(name: &[u16], attrs: u32, data: &[u8]) -> bool {
    crate::efi::runtime_image::client::variables::set(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        name,
        attrs,
        data,
    ) == r_efi::efi::Status::SUCCESS
}

/// Delete a variable through the authoritative runtime-image service.
fn delete_variable(name: &[u16]) -> bool {
    write_variable(name, 0, &[])
}

// ============================================================================
// BootNext
// ============================================================================

/// Read and cache the BootNext variable.
///
/// Returns `Some(option_number)` if BootNext is set and valid (exactly 2 bytes).
/// Returns `None` if BootNext is not set or invalid.
///
/// This should be called early in the boot process, before platform hooks
/// can modify it (matching edk2 behavior).
pub fn read_boot_next() -> Option<u16> {
    let (_, data) = read_variable(&BOOT_NEXT_NAME)?;

    let Ok(value) = U16::ref_from_bytes(&data) else {
        log::warn!("BootNext: invalid size {} (expected 2)", data.len());
        return None;
    };

    let value = value.get();
    log::info!("BootNext: Boot{:04X}", value);
    Some(value)
}

/// Delete the BootNext variable.
///
/// Per UEFI spec, BootNext must be deleted before attempting to boot
/// the referenced option, to prevent infinite boot loops.
pub fn delete_boot_next() {
    if delete_variable(&BOOT_NEXT_NAME) {
        log::info!("BootNext: deleted");
    }
}

// ============================================================================
// BootOrder
// ============================================================================

/// Read the BootOrder variable.
///
/// Returns an ordered list of Boot#### option numbers.
/// Returns an empty list if BootOrder is not set.
pub fn read_boot_order() -> alloc::vec::Vec<u16> {
    let mut order = alloc::vec::Vec::new();

    let Some((_, data)) = read_variable(&BOOT_ORDER_NAME) else {
        log::debug!("BootOrder: not set");
        return order;
    };

    let Ok(entries) = <[U16]>::ref_from_bytes(&data) else {
        log::warn!("BootOrder: odd data size {}", data.len());
        return order;
    };

    if order.try_reserve_exact(entries.len()).is_err() {
        log::error!("BootOrder: out of heap for {} entries", entries.len());
        return order;
    }
    order.extend(entries.iter().copied().map(U16::get));

    if !order.is_empty() {
        log::info!("BootOrder: {} entries", order.len());
        for (i, &num) in order.iter().enumerate() {
            log::debug!("  [{}] Boot{:04X}", i, num);
        }
    }

    order
}

// ============================================================================
// Boot#### (Load Option)
// ============================================================================

/// Read and parse a Boot#### variable.
///
/// Returns `None` if the variable doesn't exist or can't be parsed.
pub fn read_boot_option(option_number: u16) -> Option<LoadOption> {
    let name = boot_option_name(option_number);
    let (_, data) = read_variable(&name)?;
    parse_load_option(option_number, &data)
}

/// Read all Boot#### entries referenced by BootOrder.
///
/// Skips entries that don't exist or can't be parsed (matching edk2 behavior
/// which also silently drops invalid entries).
pub fn read_boot_options() -> alloc::vec::Vec<LoadOption> {
    let order = read_boot_order();
    let mut options = alloc::vec::Vec::new();

    for &num in order.iter() {
        match read_boot_option(num) {
            Some(opt) => {
                if options.try_reserve(1).is_err() {
                    log::error!("Boot options: out of heap at {} entries", options.len());
                    break;
                }
                options.push(opt);
            }
            None => {
                log::debug!("Boot{:04X}: not found or invalid, skipping", num);
            }
        }
    }

    options
}

// ============================================================================
// BootCurrent
// ============================================================================

/// Set the BootCurrent variable (volatile, BS+RT).
///
/// Called just before starting a boot option's image.
pub fn set_boot_current(option_number: u16) {
    let data = option_number.to_le_bytes();
    if write_variable(&BOOT_CURRENT_NAME, BS_RT, &data) {
        log::info!("BootCurrent: set to Boot{:04X}", option_number);
    } else {
        log::error!("BootCurrent: failed to set");
    }
}

/// Clear the BootCurrent variable.
///
/// Called after a boot option's image returns.
pub fn clear_boot_current() {
    delete_variable(&BOOT_CURRENT_NAME);
    log::debug!("BootCurrent: cleared");
}

// ============================================================================
// Timeout
// ============================================================================

/// Read the Timeout variable.
///
/// Returns the timeout in seconds:
/// - `Some(0)` — no wait, boot immediately
/// - `Some(0xFFFF)` — wait forever
/// - `Some(n)` — wait n seconds
/// - `None` — variable not set (caller should use a default)
pub fn read_timeout() -> Option<u16> {
    let (_, data) = read_variable(&TIMEOUT_NAME)?;

    let Ok(value) = U16::ref_from_bytes(&data) else {
        log::warn!("Timeout: invalid size {} (expected 2)", data.len());
        return None;
    };

    let value = value.get();
    log::info!("Timeout: {} seconds", value);
    Some(value)
}

/// Write the Timeout variable (NV+BS+RT).
///
/// Sets the boot menu timeout in seconds.
pub fn set_timeout(seconds: u16) {
    let data = seconds.to_le_bytes();
    if write_variable(&TIMEOUT_NAME, NV_BS_RT, &data) {
        log::debug!("Timeout: set to {} seconds", seconds);
    }
}

// ============================================================================
// Device Path Extraction
// ============================================================================

/// The partition a LoadOption's FilePathList names, from its first
/// Media/HardDrive node (type 4, subtype 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionTarget {
    /// Only file path nodes: a file-only short form that any ESP may serve.
    Any,
    /// A GPT partition, by its unique partition GUID. The number is not
    /// compared: earlier CrabEFI numbered only populated slots, and the
    /// options saved then must keep booting.
    Gpt([u8; 16]),
    /// An MBR partition, by its table number, disk signature and start LBA.
    Mbr {
        number: u32,
        disk_signature: u32,
        start_lba: u64,
    },
    /// A path CrabEFI cannot resolve to one partition: a hard-drive node
    /// without a usable signature (none, or a zero MBR signature), a CD-ROM
    /// node, or hardware nodes without a hard-drive node. The option is not
    /// booted rather than served from whatever ESP holds the same file.
    Unsupported,
}

pub fn partition_target(load_option: &LoadOption) -> PartitionTarget {
    let mut rest: &[u8] = &load_option.file_path;
    let mut file_only = true;
    while let Ok((header, _)) = RawDevicePathHeader::ref_from_prefix(rest) {
        let (node_type, subtype) = (header.r#type, header.sub_type);
        let length = usize::from(header.length.get());
        if length < core::mem::size_of::<RawDevicePathHeader>()
            || length > rest.len()
            || (node_type == 0x7F && subtype == 0xFF)
        {
            break;
        }
        if node_type == 4 && subtype == 1 {
            let Ok(node) = RawHardDriveMedia::ref_from_bytes(&rest[..length]) else {
                return PartitionTarget::Unsupported;
            };
            let signature = node.partition_signature;
            let disk_signature = U32::ref_from_prefix(&signature)
                .expect("16-byte signature holds 4-byte disk signature")
                .0
                .get();
            return match node.signature_type {
                // MBR partitions have an all-zero GUID: it names nothing.
                0x02 if signature != [0; 16] => PartitionTarget::Gpt(signature),
                0x01 if disk_signature != 0 => PartitionTarget::Mbr {
                    number: node.partition_number.get(),
                    disk_signature,
                    start_lba: node.partition_start.get(),
                },
                _ => PartitionTarget::Unsupported,
            };
        }
        // Media/FilePath nodes are the file; any other node names hardware.
        if !(node_type == 4 && subtype == 4) {
            file_only = false;
        }
        rest = &rest[length..];
    }
    if file_only {
        PartitionTarget::Any
    } else {
        PartitionTarget::Unsupported
    }
}

/// Extract a file path string from the FilePathList in a LoadOption.
///
/// Walks the EFI_DEVICE_PATH_PROTOCOL nodes looking for a Media/FilePath
/// node (type=4, subtype=4) and extracts the UCS-2 path string from it.
///
/// Returns `None` if no file path node is found.
pub fn extract_file_path(load_option: &LoadOption) -> Option<heapless::String<128>> {
    let mut rest: &[u8] = &load_option.file_path;

    while let Ok((header, _)) = RawDevicePathHeader::ref_from_prefix(rest) {
        let node_type = header.r#type;
        let node_subtype = header.sub_type;
        let node_length = usize::from(header.length.get());

        if node_length < core::mem::size_of::<RawDevicePathHeader>() || node_length > rest.len() {
            break;
        }

        // End of Device Path node (type=0x7F, subtype=0xFF)
        if node_type == 0x7F && node_subtype == 0xFF {
            break;
        }

        // Media/FilePath node (type=4, subtype=4)
        let hdr_len = core::mem::size_of::<RawDevicePathHeader>();
        if node_type == 4 && node_subtype == 4 && node_length > hdr_len {
            let path_data = &rest[hdr_len..node_length];
            let mut path = heapless::String::<128>::new();

            // UCS-2 to ASCII conversion
            let (units, _) = <[U16]>::ref_from_prefix_with_elems(path_data, path_data.len() / 2)
                .expect("prefix length is within path_data");
            for &unit in units {
                let ch = unit.get();
                if ch == 0 {
                    break;
                }
                let ascii = if ch < 128 { ch as u8 as char } else { '?' };
                if path.push(ascii).is_err() {
                    log::warn!("extract_file_path: path exceeds 128 chars, truncated");
                    break;
                }
            }

            if !path.is_empty() {
                return Some(path);
            }
        }

        rest = &rest[node_length..];
    }

    None
}

// ============================================================================
// Boot Manager Integration
// ============================================================================

/// Result of attempting to boot a single option
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootAttemptResult {
    /// Boot was successful (image ran and returned SUCCESS)
    Success,
    /// Boot failed (verification failed, the image returned an error, etc.)
    Failed,
    /// No device in scope holds the option's file on the partition it names.
    NotFound,
    /// Option was skipped (inactive, wrong category, etc.)
    Skipped,
}

/// Summary of the boot variable state, gathered early in boot.
///
/// This is cached before platform hooks run (matching edk2's approach).
pub struct BootVarState {
    /// Cached BootNext value (read and cached early)
    pub boot_next: Option<u16>,
    /// BootOrder entries
    pub boot_order: alloc::vec::Vec<u16>,
    /// Timeout in seconds (None = use default)
    pub timeout: Option<u16>,
}

/// Read all boot manager variables at once.
///
/// Call this early in the boot process, before platform hooks or driver
/// binding, to cache the boot variable state.
pub fn read_boot_var_state() -> BootVarState {
    let boot_next = read_boot_next();
    let boot_order = read_boot_order();
    let timeout = read_timeout();

    log::info!("Boot variable state:");
    log::info!(
        "  BootNext: {}",
        match boot_next {
            Some(n) => {
                let mut s = heapless::String::<16>::new();
                let _ = write!(s, "Boot{:04X}", n);
                s
            }
            None => {
                let mut s = heapless::String::<16>::new();
                let _ = s.push_str("(not set)");
                s
            }
        }
    );
    log::info!("  BootOrder: {} entries", boot_order.len());
    log::info!(
        "  Timeout: {}",
        match timeout {
            Some(0xFFFF) => {
                let mut s = heapless::String::<16>::new();
                let _ = s.push_str("forever");
                s
            }
            Some(n) => {
                let mut s = heapless::String::<16>::new();
                let _ = write!(s, "{}s", n);
                s
            }
            None => {
                let mut s = heapless::String::<16>::new();
                let _ = s.push_str("(default)");
                s
            }
        }
    );

    BootVarState {
        boot_next,
        boot_order,
        timeout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_target_comes_from_the_hard_drive_node() {
        let guid = [0x5a; 16];
        let mut path = alloc::vec::Vec::new();
        // ACPI node, then HD(1,GPT,guid), file path, end.
        path.extend_from_slice(&[2, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let hd = RawHardDriveMedia {
            header: RawDevicePathHeader {
                r#type: 4,
                sub_type: 1,
                length: U16::new(core::mem::size_of::<RawHardDriveMedia>() as u16),
            },
            partition_number: U32::new(1),
            partition_start: zerocopy::little_endian::U64::new(2048),
            partition_size: zerocopy::little_endian::U64::new(4096),
            partition_signature: guid,
            partition_format: 2,
            signature_type: 2,
        };
        path.extend_from_slice(hd.as_bytes());
        path.extend_from_slice(&[4, 4, 8, 0, b'A', 0, 0, 0]);
        path.extend_from_slice(&[0x7F, 0xFF, 4, 0]);
        let mut option = LoadOption {
            option_number: 1,
            attributes: 1,
            description: heapless::String::new(),
            file_path: HeaplessVec::new(),
            optional_data: alloc::vec::Vec::new(),
        };
        option.file_path.extend_from_slice(&path).unwrap();
        // The ACPI node names hardware, the hard-drive node the partition.
        assert_eq!(partition_target(&option), PartitionTarget::Gpt(guid));
        // An all-zero GUID (as MBR partitions have) names no partition.
        let mut zero = option.clone();
        zero.file_path[12 + 24..12 + 40].fill(0);
        assert_eq!(partition_target(&zero), PartitionTarget::Unsupported);
        // An MBR signature names the slot, the disk signature and the start.
        option.file_path[12 + 41] = 1;
        assert_eq!(
            partition_target(&option),
            PartitionTarget::Mbr {
                number: 1,
                disk_signature: 0x5a5a_5a5a,
                start_lba: 2048
            }
        );
        // No signature, or a zero MBR signature, cannot be matched.
        option.file_path[12 + 41] = 0;
        assert_eq!(partition_target(&option), PartitionTarget::Unsupported);
        option.file_path[12 + 41] = 1;
        option.file_path[12 + 24..12 + 28].fill(0);
        assert_eq!(partition_target(&option), PartitionTarget::Unsupported);
        // Hardware nodes without a hard-drive node cannot be matched either.
        option.file_path.clear();
        option.file_path.extend_from_slice(&path[..12]).unwrap();
        option
            .file_path
            .extend_from_slice(&path[12 + 42..])
            .unwrap();
        assert_eq!(partition_target(&option), PartitionTarget::Unsupported);
        // A file-only short form may boot from any ESP.
        option.file_path.clear();
        option
            .file_path
            .extend_from_slice(&path[12 + 42..])
            .unwrap();
        assert_eq!(partition_target(&option), PartitionTarget::Any);
    }
}
