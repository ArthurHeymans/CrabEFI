//! EFI Device Path To Text Protocol
//!
//! Implements `EFI_DEVICE_PATH_TO_TEXT_PROTOCOL` which converts device path
//! nodes and full device paths to human-readable UCS-2 strings. Used by GRUB2
//! and systemd-boot for logging and display.
//!
//! Reference: UEFI Specification 2.10, Section 10.6.4
//! Reference: EDK2 `MdePkg/Library/UefiDevicePathLib/DevicePathToText.c`

use core::ffi::c_void;
use core::fmt::Write;
use core::ptr;

use r_efi::efi::{Boolean, Char16, Guid};
use r_efi::protocols::device_path::{
    self, Media, TYPE_ACPI, TYPE_HARDWARE, TYPE_MEDIA, TYPE_MESSAGING,
};
use r_efi::protocols::device_path_to_text;

use crate::efi::allocator::{self, MemoryType};
use crate::efi::utils::allocate_protocol_value_with_log;

use super::device_path_nodes::{
    AcpiNode, CdromNode, HardDriveNode, MacAddressNode, NodeType, NvmeNode, PciNode, SataNode,
    ScsiNode, UsbNode, VendorMediaNode,
};
use super::device_path_view::{DevicePath, Node};

pub const DEVICE_PATH_TO_TEXT_GUID: Guid = device_path_to_text::PROTOCOL_GUID;

// ============================================================================
// ASCII string builder (we build ASCII first, then convert to UCS-2)
// ============================================================================

/// Fixed-size ASCII buffer for building device path text.
///
/// 512 bytes is generous — device paths rarely exceed ~200 chars. Only ASCII
/// is ever pushed, so truncation cannot split a character.
pub(crate) struct AsciiBuffer {
    buf: [u8; 512],
    len: usize,
}

impl Default for AsciiBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl AsciiBuffer {
    fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }

    fn push_str(&mut self, s: &str) {
        for byte in s.bytes() {
            self.push_ascii(byte);
        }
    }

    /// Push one byte, replacing anything but printable ASCII with `?`.
    fn push_ascii(&mut self, byte: u8) {
        if self.len < self.buf.len() {
            self.buf[self.len] = if (0x20..0x7f).contains(&byte) {
                byte
            } else {
                b'?'
            };
            self.len += 1;
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        // Every pushed byte is printable ASCII.
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }
}

impl Write for AsciiBuffer {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

/// Allocate a UCS-2 string from an ASCII string.
///
/// Returns a `*mut Char16` allocated via `AllocatePool`. Caller frees.
fn ascii_to_ucs2_alloc(s: &str) -> *mut Char16 {
    let char_count = s.len() + 1; // +1 for null terminator
    let byte_count = char_count * 2;
    let buf = match allocator::allocate_pool(MemoryType::BootServicesData, byte_count) {
        Ok(p) => p as *mut u16,
        Err(_) => return ptr::null_mut(),
    };
    for (i, c) in s.bytes().chain([0]).enumerate() {
        // SAFETY: AllocatePool returned `char_count` exclusively owned u16
        // slots, aligned for any EFI type; each is written, never read.
        unsafe { buf.add(i).write(u16::from(c)) };
    }
    buf as *mut Char16
}

// ============================================================================
// Per-node-type formatters
// ============================================================================

fn fmt_pci(node: &PciNode, buf: &mut AsciiBuffer) {
    let _ = write!(buf, "Pci(0x{:X},0x{:X})", node.device, node.function);
}

fn fmt_acpi(node: &AcpiNode, buf: &mut AsciiBuffer) {
    let uid = node.uid.get();
    let _ = match node.hid.get() {
        AcpiNode::PCI_ROOT_HID => write!(buf, "PciRoot(0x{:X})", uid),
        AcpiNode::PCIE_ROOT_HID => write!(buf, "PcieRoot(0x{:X})", uid),
        hid if (hid & 0xffff) == AcpiNode::PNP_VENDOR => {
            write!(buf, "Acpi(PNP{:04X},0x{:X})", hid >> 16, uid)
        }
        hid => write!(buf, "Acpi(0x{:08X},0x{:X})", hid, uid),
    };
}

fn fmt_scsi(node: &ScsiNode, buf: &mut AsciiBuffer) {
    let _ = write!(
        buf,
        "Scsi(0x{:X},0x{:X})",
        node.target.get(),
        node.lun.get()
    );
}

fn fmt_usb(node: &UsbNode, buf: &mut AsciiBuffer) {
    let _ = write!(buf, "USB(0x{:X},0x{:X})", node.port, node.interface);
}

fn fmt_mac(node: &MacAddressNode, buf: &mut AsciiBuffer) {
    // UEFI Spec Table 10.7: 6 bytes for Ethernet/if_type 0 or 1, else 32 bytes.
    let len = if node.if_type <= 1 { 6 } else { 32 };
    buf.push_str("MAC(");
    for byte in &node.address[..len] {
        let _ = write!(buf, "{:02X}", byte);
    }
    let _ = write!(buf, ",0x{:X})", node.if_type);
}

fn fmt_sata(node: &SataNode, buf: &mut AsciiBuffer) {
    let (port, multiplier) = (node.port.get(), node.port_multiplier_port.get());
    let lun = node.lun.get();
    let _ = write!(buf, "Sata(0x{:X},0x{:X},0x{:X})", port, multiplier, lun);
}

fn fmt_nvme(node: &NvmeNode, buf: &mut AsciiBuffer) {
    let _ = write!(buf, "NVMe(0x{:X},", node.namespace_id.get());
    for (i, byte) in node.eui64.iter().rev().enumerate() {
        if i > 0 {
            buf.push_str("-");
        }
        let _ = write!(buf, "{:02X}", byte);
    }
    buf.push_str(")");
}

/// Write a mixed-endian EFI GUID.
fn write_guid(buf: &mut AsciiBuffer, guid: &[u8; 16]) {
    let guid = Guid::from_bytes(guid);
    let (data1, data2, data3, clock_high, clock_low, node) = guid.as_fields();
    let _ = write!(
        buf,
        "{data1:08X}-{data2:04X}-{data3:04X}-{clock_high:02X}{clock_low:02X}-"
    );
    for byte in node {
        let _ = write!(buf, "{byte:02X}");
    }
}

/// Display-only: `HD(PartNo,Type,Sig)`; full: `HD(PartNo,Type,Sig,Start,Size)`.
fn fmt_hard_drive(node: &HardDriveNode, display_only: bool, buf: &mut AsciiBuffer) {
    let _ = write!(buf, "HD({},", node.partition_number.get());
    let _ = match node.signature_type {
        HardDriveNode::SIGNATURE_GUID => {
            buf.push_str("GPT,");
            write_guid(buf, &node.partition_signature);
            Ok(())
        }
        HardDriveNode::SIGNATURE_MBR => write!(buf, "MBR,0x{:08X}", node.mbr_signature()),
        other => write!(buf, "{other},0"),
    };
    if !display_only {
        let (start, size) = (node.partition_start.get(), node.partition_size.get());
        let _ = write!(buf, ",0x{:X},0x{:X}", start, size);
    }
    buf.push_str(")");
}

fn fmt_cdrom(node: &CdromNode, display_only: bool, buf: &mut AsciiBuffer) {
    let entry = node.boot_entry.get();
    let _ = if display_only {
        write!(buf, "CDROM(0x{:X})", entry)
    } else {
        let (start, size) = (node.partition_start.get(), node.partition_size.get());
        write!(buf, "CDROM(0x{:X},0x{:X},0x{:X})", entry, start, size)
    };
}

fn fmt_vendor_media(node: &VendorMediaNode, buf: &mut AsciiBuffer) {
    buf.push_str("VenMedia(");
    write_guid(buf, &node.guid);
    buf.push_str(")");
}

/// A File Path node: a NUL-terminated UCS-2 string after the header, written
/// without a wrapping keyword. Non-ASCII characters become `?`.
fn fmt_file_path(node: Node, buf: &mut AsciiBuffer) {
    for unit in node.payload().as_chunks::<2>().0 {
        let ch = u16::from_le_bytes([unit[0], unit[1]]);
        if ch == 0 {
            break;
        }
        buf.push_ascii(u8::try_from(ch).unwrap_or(b'?'));
    }
}

/// Format an unknown/generic node.
///
/// Uses the EDK2 convention: known-type fallback or fully generic hex dump.
fn fmt_unknown(node: Node, buf: &mut AsciiBuffer) {
    let type_name = match node.kind() {
        TYPE_HARDWARE => "HardwarePath",
        TYPE_ACPI => "AcpiPath",
        TYPE_MESSAGING => "Msg",
        TYPE_MEDIA => "MediaPath",
        _ => "",
    };
    let _ = if type_name.is_empty() {
        write!(buf, "Path({},0x{:X}", node.kind(), node.subtype())
    } else {
        write!(buf, "{}(0x{:X}", type_name, node.subtype())
    };
    if !node.payload().is_empty() {
        buf.push_str(",");
        for byte in node.payload() {
            let _ = write!(buf, "{:02X}", byte);
        }
    }
    buf.push_str(")");
}

/// Format `node` with `fmt` if it is a `T`. A node too short for its type is not.
fn fmt_as<T: NodeType>(
    node: Node,
    buf: &mut AsciiBuffer,
    fmt: impl FnOnce(&T, &mut AsciiBuffer),
) -> bool {
    node.get().map(|node| fmt(node, buf)).is_some()
}

/// Format a single device path node.
pub(crate) fn format_node(node: Node, display_only: bool, buf: &mut AsciiBuffer) {
    if (node.kind(), node.subtype()) == (TYPE_MEDIA, Media::SUBTYPE_FILE_PATH) {
        return fmt_file_path(node, buf);
    }
    let formatted = fmt_as(node, buf, fmt_pci)
        || fmt_as(node, buf, fmt_acpi)
        || fmt_as(node, buf, fmt_scsi)
        || fmt_as(node, buf, fmt_usb)
        || fmt_as(node, buf, fmt_mac)
        || fmt_as(node, buf, fmt_sata)
        || fmt_as(node, buf, fmt_nvme)
        || fmt_as(node, buf, |node, buf| {
            fmt_hard_drive(node, display_only, buf)
        })
        || fmt_as(node, buf, |node, buf| fmt_cdrom(node, display_only, buf))
        || fmt_as(node, buf, fmt_vendor_media);
    if !formatted {
        fmt_unknown(node, buf);
    }
}

/// Text for a whole device path. Nodes are separated by `/`; instances by `,`.
pub(crate) fn format_path(path: DevicePath, display_only: bool) -> AsciiBuffer {
    let mut buf = AsciiBuffer::new();
    let mut first = true;
    for node in path.nodes() {
        if node.is_end_instance() {
            buf.push_str(",");
            first = true;
            continue;
        }
        if !first {
            buf.push_str("/");
        }
        first = false;
        format_node(node, display_only, &mut buf);
    }
    buf
}

// ============================================================================
// Protocol function implementations
// ============================================================================

/// `ConvertDeviceNodeToText` — format a single node as a UCS-2 string.
extern "efiapi" fn convert_device_node_to_text(
    device_node: *mut device_path::Protocol,
    display_only: Boolean,
    _allow_shortcuts: Boolean,
) -> *mut Char16 {
    // SAFETY: the caller passes null or a readable node of its claimed length.
    let Some(node) = (unsafe { Node::from_raw(device_node) }) else {
        return ptr::null_mut();
    };
    let mut buf = AsciiBuffer::new();
    format_node(node, display_only != Boolean::FALSE, &mut buf);
    ascii_to_ucs2_alloc(buf.as_str())
}

/// `ConvertDevicePathToText` — format a full device path as a UCS-2 string.
extern "efiapi" fn convert_device_path_to_text(
    device_path: *mut device_path::Protocol,
    display_only: Boolean,
    _allow_shortcuts: Boolean,
) -> *mut Char16 {
    // SAFETY: the caller passes null or a readable device path.
    let Some(path) = (unsafe { DevicePath::from_raw(device_path) }) else {
        return ptr::null_mut();
    };
    ascii_to_ucs2_alloc(format_path(path, display_only != Boolean::FALSE).as_str())
}

// ============================================================================
// Protocol creation
// ============================================================================

/// Create a Device Path To Text protocol instance.
///
/// Returns a pointer suitable for `install_protocol`, or null on allocation failure.
pub fn create_protocol() -> *mut c_void {
    let proto = allocate_protocol_value_with_log(
        "DevicePathToText",
        device_path_to_text::Protocol {
            convert_device_node_to_text,
            convert_device_path_to_text,
        },
    );
    proto as *mut c_void
}
