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
    AcpiNode, EndNode, HardDriveNode, Header, NvmeNode, PciNode, SataNode, ScsiNode, UsbNode,
    VendorMediaNode, hex_u64, push_file_path_node,
};
use super::device_path_utilities::publish_built;
use crate::efi::utils::allocate_protocol_value_with_log;
use crate::fs::gpt::PartitionSignature;

pub const DEVICE_PATH_FROM_TEXT_GUID: Guid = device_path_from_text::PROTOCOL_GUID;

/// Copy the text a caller passed, up to its NUL. `None` if there is none,
/// more than fits a path, or the heap cannot hold it.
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
    if len == 0 {
        return None;
    }
    let decoded =
        char::decode_utf16((0..len).map(unit)).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
    let byte_len = decoded.clone().map(char::len_utf8).sum();
    let mut out = String::new();
    out.try_reserve_exact(byte_len).ok()?;
    out.extend(decoded);
    Some(out)
}

/// Parse a decimal number, or a hexadecimal one after `0x`. Rejects signs.
fn number<T: TryFrom<u64>>(text: &str) -> Option<T> {
    let value = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(digits) => hex_u64(digits)?,
        None => {
            if !text.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            text.parse().ok()?
        }
    };
    value.try_into().ok()
}

/// Parse `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` to the bytes of an EFI GUID.
fn guid(text: &str) -> Option<[u8; 16]> {
    let mut parts = text.split('-');
    let mut part = |digits| {
        let text = parts.next().filter(|part| part.len() == digits)?;
        hex_u64(text)
    };
    let (data1, data2, data3) = (part(8)?, part(4)?, part(4)?);
    let [.., clock_high, clock_low] = part(4)?.to_be_bytes();
    let [_, _, node @ ..] = part(12)?.to_be_bytes();
    if parts.next().is_some() {
        return None;
    }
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

/// Bounded, fallible byte writer for a node or device path under construction.
struct Writer {
    buf: Vec<u8>,
    max_len: usize,
}

impl Writer {
    fn new(max_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_len,
        }
    }

    fn push_within(&mut self, bytes: &[u8], limit: usize) -> Option<()> {
        if self.buf.len().checked_add(bytes.len())? > limit {
            return None;
        }
        self.buf.try_reserve(bytes.len()).ok()?;
        self.buf.extend_from_slice(bytes);
        Some(())
    }

    fn push(&mut self, bytes: &[u8]) -> Option<()> {
        self.push_within(bytes, self.max_len)
    }

    fn finish(mut self) -> Option<Vec<u8>> {
        let end = EndNode::ENTIRE;
        let total = self.max_len.saturating_add(size_of::<Header>());
        self.push_within(end.as_bytes(), total)?;
        Some(self.buf)
    }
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
            let mut parts = text.split('-');
            for byte in eui64.iter_mut().rev() {
                let Some(digits) = parts.next() else {
                    break;
                };
                *byte = u8::try_from(hex_u64(digits)?).ok()?;
            }
            if parts.next().is_some() {
                return None;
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
        let guid = if signature.is_empty() {
            [0; 16]
        } else {
            guid(signature)?
        };
        return Some(node(PartitionSignature::Gpt(guid)));
    }
    if kind.eq_ignore_ascii_case("MBR") {
        let sig = if signature.is_empty() {
            0
        } else {
            number(signature)?
        };
        return Some(node(PartitionSignature::Mbr(sig)));
    }
    // The type is a number, and the signature has no text form (matches EDK2).
    let mut node = node(PartitionSignature::None);
    node.signature_type = if kind.is_empty() { 0 } else { number(kind)? };
    Some(node)
}

enum NodeMatch {
    Written,
    Unknown,
    Invalid,
}

/// Parse a node of a known type, `Keyword(args)`. Keywords match in any case.
///
/// Returns `Unknown` only when no keyword matches, and `Invalid` when a
/// recognized keyword has unbalanced parentheses, invalid arguments, or does
/// not fit in `out`.
fn push_known_node(text: &str, out: &mut Writer) -> NodeMatch {
    let Some((keyword, rest)) = text.split_once('(') else {
        return NodeMatch::Unknown;
    };
    let is = |name| keyword.eq_ignore_ascii_case(name);
    let parse: fn(&mut Args, &mut Writer) -> Option<()> = if is("PciRoot") {
        |args, out| out.push(AcpiNode::pci_root(args.number()?).as_bytes())
    } else if is("PcieRoot") {
        |args, out| out.push(AcpiNode::new(AcpiNode::PCIE_ROOT_HID, args.number()?).as_bytes())
    } else if is("Acpi") {
        |args, out| {
            let hid = args.text();
            let hid = AcpiNode::pnp_hid(hid).or_else(|| number(hid))?;
            out.push(AcpiNode::new(hid, args.number()?).as_bytes())
        }
    } else if is("Pci") {
        |args, out| out.push(PciNode::new(args.number()?, args.number()?).as_bytes())
    } else if is("Scsi") {
        |args, out| out.push(ScsiNode::new(args.number()?, args.number()?).as_bytes())
    } else if is("USB") {
        |args, out| out.push(UsbNode::new(args.number()?, args.number()?).as_bytes())
    } else if is("Sata") {
        |args, out| {
            let port = args.number()?;
            let multiplier = args.number_or(SataNode::NO_PORT_MULTIPLIER)?;
            out.push(SataNode::new(port, multiplier, args.number()?).as_bytes())
        }
    } else if is("NVMe") {
        |args, out| out.push(NvmeNode::new(args.number()?, args.eui64()?).as_bytes())
    } else if is("HD") {
        |args, out| out.push(hard_drive(args)?.as_bytes())
    } else if is("VenMedia") {
        |args, out| {
            let text = args.text();
            let g = if text.is_empty() {
                [0; 16]
            } else {
                guid(text)?
            };
            out.push(VendorMediaNode::new(g).as_bytes())
        }
    } else {
        return NodeMatch::Unknown;
    };
    let Some(args) = rest.strip_suffix(')') else {
        return NodeMatch::Invalid;
    };
    if args.contains(['(', ')']) {
        return NodeMatch::Invalid;
    }
    let args = &mut Args(args.split(','));
    if parse(args, out).is_some() {
        NodeMatch::Written
    } else {
        NodeMatch::Invalid
    }
}

/// Append one node. Text of no known type is a file path.
///
/// `None` when a known keyword has invalid arguments, a file path is too long
/// for a node, or the output cannot grow.
fn push_node(text: &str, out: &mut Writer) -> Option<()> {
    match push_known_node(text, out) {
        NodeMatch::Written => Some(()),
        NodeMatch::Unknown => push_file_path_node(&mut out.buf, text, out.max_len),
        NodeMatch::Invalid => None,
    }
}

fn node(text: &str) -> Option<Vec<u8>> {
    let mut out = Writer::new(usize::MAX);
    push_node(text, &mut out)?;
    Some(out.buf)
}

/// Parse a path: nodes end at `/`, instances at `,`, outside parentheses.
///
/// `None` when a node is invalid, the path would exceed
/// [`MAX_DEVICE_PATH_SIZE`], or the heap cannot hold it.
pub(crate) fn path(text: &str) -> Option<Vec<u8>> {
    let mut out = Writer::new(MAX_DEVICE_PATH_SIZE - size_of::<Header>());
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
            push_node(text, &mut out)?;
        }
        if after.starts_with(',') {
            out.push(EndNode::INSTANCE.as_bytes())?;
        }
        // Skip the separator, which is one byte.
        rest = after.get(1..).unwrap_or_default();
    }
    out.finish()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::efi::protocols::device_path_to_text::format_path;
    use crate::efi::protocols::device_path_view::{DevicePath, Node};
    use crate::test_allocator::with_budget;

    fn round_trip(text: &str) -> Option<String> {
        let bytes = path(text)?;
        let dp = DevicePath::parse(&bytes)?;
        Some(format_path(dp, false).as_str().into())
    }

    #[test]
    fn oom_returns_none_instead_of_aborting() {
        let wide: Vec<Char16> = "PciRoot(0)".encode_utf16().chain([0]).collect();
        let (text, _) = with_budget(0, || unsafe { caller_text(wide.as_ptr()) });
        assert_eq!(text, None);
        let (single, _) = with_budget(0, || node("PciRoot(0)"));
        assert_eq!(single, None);
        let (single_fp, _) = with_budget(0, || node("Foo(1)"));
        assert_eq!(single_fp, None);
        let (full, _) = with_budget(0, || path("PciRoot(0)/Pci(1,0)"));
        assert_eq!(full, None);
    }

    #[test]
    fn invalid_known_nodes_return_none() {
        for bad in [
            "Pci(256,0)",
            "Pci(+1,0)",
            "Pci(1,0)extra",
            "Pci(1,0)(/Usb(1,0)",
            "Pci(1,0,()",
            "PciRoot(0",
            "Acpi(PNP+123,0)",
            "HD(1,GPT,not-a-guid,0,0)",
            "HD(1,MBR,not-a-number,0,0)",
            "NVMe(1,zz)",
            "NVMe(1,00-01-02-03-04-05-06-07-08)",
            "VenMedia(not-a-guid)",
            "VenMedia(00000000-0000-0000-0000-000000000000-extra)",
        ] {
            assert_eq!(node(bad), None, "{bad}");
            assert_eq!(path(bad), None, "{bad}");
        }
        // Unrecognized keyword still falls back to a FilePath node.
        let fp = node("Foo(1)").expect("unknown keyword falls back to file path");
        let parsed = Node::parse(&fp).expect("valid node");
        assert_eq!(
            (parsed.kind(), parsed.subtype()),
            (
                r_efi::protocols::device_path::TYPE_MEDIA,
                r_efi::protocols::device_path::Media::SUBTYPE_FILE_PATH,
            )
        );
    }

    #[test]
    fn missing_arguments_match_edk2_defaults() {
        assert_eq!(round_trip("HD(1)").as_deref(), Some("HD(1,0,0,0x0,0x0)"));
        assert_eq!(
            round_trip("HD(1,MBR)").as_deref(),
            Some("HD(1,MBR,0x00000000,0x0,0x0)")
        );
        assert_eq!(
            round_trip("VenMedia()").as_deref(),
            Some("VenMedia(00000000-0000-0000-0000-000000000000)")
        );
    }

    #[test]
    fn excessive_instance_separators_fail_within_limit() {
        let commas = ",".repeat(MAX_DEVICE_PATH_SIZE / 2);
        assert_eq!(path(&commas), None);
    }
}
