//! EFI Device Path From Text Protocol
//!
//! Implements `EFI_DEVICE_PATH_FROM_TEXT_PROTOCOL` which converts text strings
//! to device path nodes and full device paths. Used by GRUB2 and systemd-boot
//! to parse device path strings from configuration.
//!
//! Reference: UEFI Specification 2.10, Section 10.6.5
//! Reference: EDK2 `MdePkg/Library/UefiDevicePathLib/DevicePathFromText.c`

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::str::Split;

use r_efi::efi::{Char16, Guid};
use r_efi::protocols::device_path;
use r_efi::protocols::device_path_from_text;
use zerocopy::IntoBytes;

use super::device_path::MAX_DEVICE_PATH_SIZE;
use super::device_path_nodes::{
    AcpiNode, EndNode, HardDriveNode, NvmeNode, PciNode, SataNode, ScsiNode, UsbNode,
    VendorMediaNode, file_path_node,
};
use super::device_path_utilities::publish_built;
use super::device_path_view::terminated;
use crate::efi::utils::allocate_protocol_value_with_log;
use crate::fs::gpt::PartitionSignature;

pub const DEVICE_PATH_FROM_TEXT_GUID: Guid = device_path_from_text::PROTOCOL_GUID;

/// Copy the text a caller passed, up to its NUL. `None` if there is none, or
/// more than fits a path.
///
/// # Safety
/// `text` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn caller_text(text: *const Char16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees every character up to the NUL.
    let unit = |i| unsafe { ptr::read_unaligned(text.add(i)) };
    // A file name takes as much space in a path as in the text.
    let len = (0..MAX_DEVICE_PATH_SIZE / size_of::<Char16>()).find(|&i| unit(i) == 0)?;
    let text: String = char::decode_utf16((0..len).map(unit))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    (!text.is_empty()).then_some(text)
}

/// Parse a decimal number, or a hexadecimal one after `0x`.
fn number<T: TryFrom<u64>>(text: &str) -> Option<T> {
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let value = match hex {
        Some(digits) => u64::from_str_radix(digits, 16),
        None => text.parse(),
    };
    value.ok()?.try_into().ok()
}

/// Parse `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` to the bytes of an EFI GUID.
fn guid(text: &str) -> Option<[u8; 16]> {
    let mut parts = text.split('-');
    let mut part = |digits| {
        let text = parts.next().filter(|part| part.len() == digits)?;
        u64::from_str_radix(text, 16).ok()
    };
    let (data1, data2, data3) = (part(8)?, part(4)?, part(4)?);
    let [.., clock_high, clock_low] = part(4)?.to_be_bytes();
    let [_, _, node @ ..] = part(12)?.to_be_bytes();
    let guid = Guid::from_fields(
        data1.try_into().ok()?,
        data2.try_into().ok()?,
        data3.try_into().ok()?,
        clock_high,
        clock_low,
        &node,
    );
    Some(*guid.as_bytes())
}

/// The arguments of a node, `Keyword(a,b,c)`.
struct Args<'a>(Split<'a, char>);

impl<'a> Args<'a> {
    /// The next argument, empty when it is missing.
    fn text(&mut self) -> &'a str {
        self.0.next().unwrap_or_default().trim()
    }

    /// The next argument as a number, or `default` when it is missing.
    fn number_or<T: TryFrom<u64>>(&mut self, default: T) -> Option<T> {
        match self.text() {
            "" => Some(default),
            text => number(text),
        }
    }

    fn number<T: TryFrom<u64> + Default>(&mut self) -> Option<T> {
        self.number_or(T::default())
    }

    /// The next argument as an EUI-64, `XX-XX-XX-XX-XX-XX-XX-XX`.
    fn eui64(&mut self) -> Option<[u8; 8]> {
        let mut eui64 = [0; 8];
        let text = self.text();
        if !text.is_empty() {
            for (byte, digits) in eui64.iter_mut().rev().zip(text.split('-')) {
                *byte = u8::from_str_radix(digits, 16).ok()?;
            }
        }
        Some(eui64)
    }
}

/// Parse `HD(Partition,Type,Signature,Start,Size)`.
fn hard_drive(args: &mut Args) -> Option<HardDriveNode> {
    let partition = args.number()?;
    let kind = args.text();
    let signature = args.text();
    let (start, size) = (args.number()?, args.number()?);
    let node = |signature| HardDriveNode::new(partition, start, size, signature);
    if kind.eq_ignore_ascii_case("GPT") {
        return Some(node(PartitionSignature::Gpt(guid(signature)?)));
    }
    if kind.eq_ignore_ascii_case("MBR") {
        return Some(node(PartitionSignature::Mbr(number(signature)?)));
    }
    // The type is a number, and the signature has no text form.
    let mut node = node(PartitionSignature::None);
    node.signature_type = number(kind)?;
    Some(node)
}

/// Parse a node of a known type, `Keyword(args)`. Keywords match in any case.
///
/// `None` for any other text, including numbers that do not fit their field.
fn known_node(text: &str) -> Option<Vec<u8>> {
    let (keyword, rest) = text.split_once('(')?;
    let (args, _) = rest.split_once(')')?;
    let args = &mut Args(args.split(','));
    let is = |name| keyword.eq_ignore_ascii_case(name);

    let node = if is("PciRoot") {
        AcpiNode::pci_root(args.number()?).as_bytes().to_vec()
    } else if is("PcieRoot") {
        let root = AcpiNode::new(AcpiNode::PCIE_ROOT_HID, args.number()?);
        root.as_bytes().to_vec()
    } else if is("Acpi") {
        let hid = args.text();
        let hid = AcpiNode::pnp_hid(hid).or_else(|| number(hid))?;
        AcpiNode::new(hid, args.number()?).as_bytes().to_vec()
    } else if is("Pci") {
        let pci = PciNode::new(args.number()?, args.number()?);
        pci.as_bytes().to_vec()
    } else if is("Scsi") {
        let scsi = ScsiNode::new(args.number()?, args.number()?);
        scsi.as_bytes().to_vec()
    } else if is("USB") {
        let usb = UsbNode::new(args.number()?, args.number()?);
        usb.as_bytes().to_vec()
    } else if is("Sata") {
        let port = args.number()?;
        let multiplier = args.number_or(SataNode::NO_PORT_MULTIPLIER)?;
        let sata = SataNode::new(port, multiplier, args.number()?);
        sata.as_bytes().to_vec()
    } else if is("NVMe") {
        let nvme = NvmeNode::new(args.number()?, args.eui64()?);
        nvme.as_bytes().to_vec()
    } else if is("HD") {
        hard_drive(args)?.as_bytes().to_vec()
    } else if is("VenMedia") {
        let media = VendorMediaNode::new(guid(args.text())?);
        media.as_bytes().to_vec()
    } else {
        return None;
    };
    Some(node)
}

/// Parse one node. Text of no known type is a file path.
///
/// `None` when a file path is too long for a node.
fn node(text: &str) -> Option<Vec<u8>> {
    known_node(text).or_else(|| file_path_node(text))
}

/// Parse a path: nodes end at `/`, instances at `,`, outside parentheses.
///
/// `None` when a node or the path would be too long.
pub(crate) fn path(text: &str) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let mut depth = 0;
        let end = rest.find(|c| {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            depth == 0 && matches!(c, '/' | ',')
        });
        let (text, after) = rest.split_at(end.unwrap_or(rest.len()));
        if !text.is_empty() {
            body.extend(node(text)?);
        }
        if after.starts_with(',') {
            body.extend_from_slice(EndNode::INSTANCE.as_bytes());
        }
        // Skip the separator, which is one byte.
        rest = after.get(1..).unwrap_or_default();
    }
    terminated(&[&body])
}

// ============================================================================
// Protocol function implementations
// ============================================================================

/// `ConvertTextToDeviceNode` — parse text into a single allocated device node.
extern "efiapi" fn convert_text_to_device_node(
    text_device_node: *const Char16,
) -> *mut device_path::Protocol {
    // SAFETY: UEFI requires null or a NUL-terminated string.
    let text = unsafe { caller_text(text_device_node) };
    publish_built(text.and_then(|text| node(&text)))
}

/// `ConvertTextToDevicePath` — parse text into a full device path.
extern "efiapi" fn convert_text_to_device_path(
    text_device_path: *const Char16,
) -> *mut device_path::Protocol {
    // SAFETY: UEFI requires null or a NUL-terminated string.
    let text = unsafe { caller_text(text_device_path) };
    publish_built(text.and_then(|text| path(&text)))
}

// ============================================================================
// Protocol creation
// ============================================================================

/// Create a Device Path From Text protocol instance.
///
/// Returns a pointer suitable for `install_protocol`, or null on allocation failure.
pub fn create_protocol() -> *mut c_void {
    let proto = allocate_protocol_value_with_log(
        "DevicePathFromText",
        device_path_from_text::Protocol {
            convert_text_to_device_node,
            convert_text_to_device_path,
        },
    );
    proto as *mut c_void
}
