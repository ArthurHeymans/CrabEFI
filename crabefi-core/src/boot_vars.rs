use core::fmt::Write;

use crabefi_efi_types::secure_boot::EFI_GLOBAL_VARIABLE_GUID;
use crabefi_runtime_abi::MAX_VARIABLE_NAME_LEN;
use r_efi::efi::Guid;
use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::efi::auth::attributes;
use crate::efi::protocols::device_path_nodes::{HardDriveNode, Header};
use heapless::Vec as HeaplessVec;

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct RawLoadOptionHeader {
    attributes: U32,
    file_path_list_length: U16,
}

pub const LOAD_OPTION_ACTIVE: u32 = 0x00000001;

pub const LOAD_OPTION_CATEGORY: u32 = 0x00001F00;

pub const LOAD_OPTION_CATEGORY_BOOT: u32 = 0x00000000;

const BS_RT: u32 = attributes::BOOTSERVICE_ACCESS | attributes::RUNTIME_ACCESS;

const MAX_DESCRIPTION_CHARS: usize = 64;

const MAX_FILE_PATH_SIZE: usize = 512;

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

#[derive(Debug, Clone)]
pub struct LoadOption {
    pub option_number: u16,
    pub attributes: u32,
    pub description: heapless::String<MAX_DESCRIPTION_CHARS>,
    pub file_path: HeaplessVec<u8, MAX_FILE_PATH_SIZE>,
    pub optional_data: alloc::vec::Vec<u8>,
}

impl LoadOption {
    pub fn is_active(&self) -> bool {
        (self.attributes & LOAD_OPTION_ACTIVE) != 0
    }

    pub fn is_boot_category(&self) -> bool {
        (self.attributes & LOAD_OPTION_CATEGORY) == LOAD_OPTION_CATEGORY_BOOT
    }

    pub fn should_boot(&self) -> bool {
        self.is_active() && self.is_boot_category()
    }
}

pub fn parse_load_option(option_number: u16, data: &[u8]) -> Option<LoadOption> {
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
            break;
        }
        let ascii = if ch < 128 { ch as u8 as char } else { '?' };
        let _ = desc.push(ascii);
    }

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

    let mut optional_data = alloc::vec::Vec::new();
    if optional_data.try_reserve_exact(opt_bytes.len()).is_err() {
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

fn boot_option_name(option_number: u16) -> [u16; MAX_VARIABLE_NAME_LEN] {
    let mut name = [0u16; MAX_VARIABLE_NAME_LEN];
    name[0] = b'B' as u16;
    name[1] = b'o' as u16;
    name[2] = b'o' as u16;
    name[3] = b't' as u16;

    let hex_chars = *b"0123456789ABCDEF";
    name[4] = hex_chars[((option_number >> 12) & 0xF) as usize] as u16;
    name[5] = hex_chars[((option_number >> 8) & 0xF) as usize] as u16;
    name[6] = hex_chars[((option_number >> 4) & 0xF) as usize] as u16;
    name[7] = hex_chars[(option_number & 0xF) as usize] as u16;

    name
}

fn read_variable(name: &[u16]) -> Option<(u32, alloc::vec::Vec<u8>)> {
    crate::efi::runtime_image::client::variables::get(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        name,
    )
}

fn write_variable(name: &[u16], attrs: u32, data: &[u8]) -> bool {
    crate::efi::runtime_image::client::variables::set(
        &Guid::from_bytes(&EFI_GLOBAL_VARIABLE_GUID),
        name,
        attrs,
        data,
    ) == r_efi::efi::Status::SUCCESS
}

fn delete_variable(name: &[u16]) -> bool {
    write_variable(name, 0, &[])
}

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

pub fn delete_boot_next() {
    if delete_variable(&BOOT_NEXT_NAME) {
        log::info!("BootNext: deleted");
    }
}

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

pub fn read_boot_option(option_number: u16) -> Option<LoadOption> {
    let name = boot_option_name(option_number);
    let (_, data) = read_variable(&name)?;
    parse_load_option(option_number, &data)
}

pub fn set_boot_current(option_number: u16) {
    let data = option_number.to_le_bytes();
    if write_variable(&BOOT_CURRENT_NAME, BS_RT, &data) {
        log::info!("BootCurrent: set to Boot{:04X}", option_number);
    } else {
        log::error!("BootCurrent: failed to set");
    }
}

pub fn clear_boot_current() {
    delete_variable(&BOOT_CURRENT_NAME);
    log::debug!("BootCurrent: cleared");
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionTarget {
    Any,
    Gpt([u8; 16]),
    Mbr {
        number: u32,
        disk_signature: u32,
        start_lba: u64,
    },
    Unsupported,
}

impl PartitionTarget {
    pub(crate) fn from_node(node: &[u8]) -> Self {
        let Ok(node) = HardDriveNode::ref_from_bytes(node) else {
            return Self::Unsupported;
        };
        let signature = node.partition_signature;
        let disk_signature = node.mbr_signature();
        match node.signature_type {
            HardDriveNode::SIGNATURE_GUID if signature != [0; 16] => Self::Gpt(signature),
            HardDriveNode::SIGNATURE_MBR if disk_signature != 0 => Self::Mbr {
                number: node.partition_number.get(),
                disk_signature,
                start_lba: node.partition_start.get(),
            },
            _ => Self::Unsupported,
        }
    }
}

pub fn partition_target(load_option: &LoadOption) -> PartitionTarget {
    let mut rest: &[u8] = &load_option.file_path;
    let mut file_only = true;
    while let Ok((header, _)) = Header::ref_from_prefix(rest) {
        let (node_type, subtype) = (header.r#type, header.sub_type);
        let length = usize::from(header.length.get());
        if length < core::mem::size_of::<Header>()
            || length > rest.len()
            || (node_type == 0x7F && subtype == 0xFF)
        {
            break;
        }
        if node_type == 4 && subtype == 1 {
            return PartitionTarget::from_node(&rest[..length]);
        }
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

pub fn extract_file_path(load_option: &LoadOption) -> Option<heapless::String<128>> {
    let mut rest: &[u8] = &load_option.file_path;

    while let Ok((header, _)) = Header::ref_from_prefix(rest) {
        let node_type = header.r#type;
        let node_subtype = header.sub_type;
        let node_length = usize::from(header.length.get());

        if node_length < core::mem::size_of::<Header>() || node_length > rest.len() {
            break;
        }

        if node_type == 0x7F && node_subtype == 0xFF {
            break;
        }

        let hdr_len = core::mem::size_of::<Header>();
        if node_type == 4 && node_subtype == 4 && node_length > hdr_len {
            let path_data = &rest[hdr_len..node_length];
            let mut path = heapless::String::<128>::new();

            let (units, _) = <[U16]>::ref_from_prefix_with_elems(path_data, path_data.len() / 2)
                .expect("prefix length is within path_data");
            for &unit in units {
                let ch = unit.get();
                if ch == 0 {
                    break;
                }
                let ascii = u8::try_from(ch).ok().filter(u8::is_ascii);
                if ascii.is_none_or(|ascii| path.push(char::from(ascii)).is_err()) {
                    log::warn!("extract_file_path: path is not ASCII or exceeds 128 chars");
                    return None;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootAttemptResult {
    Success,
    Failed,
    NotFound,
    Skipped,
}

pub struct BootVarState {
    pub boot_next: Option<u16>,
    pub boot_order: alloc::vec::Vec<u16>,
    pub timeout: Option<u16>,
}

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
    use crate::efi::protocols::device_path_nodes::file_path_node;

    #[test]
    fn a_path_that_does_not_fit_is_not_shortened() {
        let extracted = |path: &str| {
            extract_file_path(&LoadOption {
                option_number: 0,
                attributes: LOAD_OPTION_ACTIVE,
                description: heapless::String::new(),
                file_path: HeaplessVec::from_slice(&file_path_node(path).unwrap()).unwrap(),
                optional_data: alloc::vec::Vec::new(),
            })
        };
        let longest = "x".repeat(128);
        assert_eq!(extracted(&longest).as_deref(), Some(longest.as_str()));
        assert_eq!(extracted(&"x".repeat(129)), None);
        assert_eq!(extracted("\\EFI\\Bücher.efi"), None);
    }
}
