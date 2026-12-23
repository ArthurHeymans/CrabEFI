//! EFI Device Path Protocol
//!
//! This module provides device path construction for boot devices.
//! A device path is a sequence of nodes describing the path to a device,
//! terminated by an End node.

use alloc::vec::Vec;
use core::ptr;

use r_efi::efi::Guid;
use r_efi::protocols::device_path::{self, End, Media, Protocol, TYPE_END, TYPE_MEDIA};
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::drivers::ahci;
use crate::drivers::pci::{self, PciAddress};
use crate::drivers::storage::StorageId;
use crate::drivers::usb::{self, UsbLocation};
use crate::efi::allocator::{MemoryType, allocate_pool};
use crate::efi::protocols::device_path_view::Node;
pub use crate::fs::gpt::PartitionSignature;

/// On-wire `EFI_DEVICE_PATH_PROTOCOL` node header (4 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawDevicePathHeader {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: U16,
}

/// On-wire `HARDDRIVE_DEVICE_PATH` media node (42 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct RawHardDriveMedia {
    pub header: RawDevicePathHeader,
    pub partition_number: U32,
    pub partition_start: U64,
    pub partition_size: U64,
    pub partition_signature: [u8; 16],
    pub partition_format: u8,
    pub signature_type: u8,
}

const _: () = assert!(core::mem::size_of::<RawDevicePathHeader>() == 4);
const _: () = assert!(core::mem::size_of::<RawHardDriveMedia>() == 42);

/// Allocate a device path from the bytes of its nodes, adding the End node.
///
/// Returns null, after logging, when the pool is exhausted.
fn allocate_path(nodes: &[&[u8]]) -> *mut Protocol {
    let nodes_size: usize = nodes.iter().map(|node| node.len()).sum();
    let size = nodes_size + usize::from(MIN_NODE_LENGTH);
    let path = alloc_pool(size);
    if path.is_null() {
        log::error!("Failed to allocate device path ({} bytes)", size);
        return ptr::null_mut();
    }
    let mut offset = 0;
    for node in nodes {
        // SAFETY: the allocation holds all nodes back to back.
        unsafe { ptr::copy_nonoverlapping(node.as_ptr(), path.add(offset), node.len()) };
        offset += node.len();
    }
    // SAFETY: the End node's bytes follow the last node.
    unsafe { write_end_node(path.add(offset)) };
    path.cast()
}

/// The messaging node a caller passed, if it has this subtype and the size of `T`.
///
/// # Safety
/// As for [`Node::from_raw`].
pub(crate) unsafe fn read_messaging_node<T: FromBytes>(
    node: *const Protocol,
    sub_type: u8,
) -> Option<T> {
    // SAFETY: forwarded from the caller.
    let node = unsafe { Node::from_raw(node) }?;
    if (node.kind(), node.subtype()) != (TYPE_MESSAGING, sub_type) {
        return None;
    }
    T::read_from_bytes(node.as_bytes()).ok()
}

/// The path of a PCI function from its root bus down, then the nodes below it.
///
/// Root bridges are told apart by segment and bus number. The first one is
/// PciRoot(0); others need not match the _UID of their ACPI device.
fn allocate_pci_path(pci: PciAddress, bus_node: &[u8], media: &[u8]) -> *mut Protocol {
    let route = pci::route(pci);
    let root = u32::from(route.segment) << 8 | u32::from(route.root_bus);
    let functions: Vec<PciDevicePathNode> = route
        .functions
        .iter()
        .map(|&(device, function)| PciDevicePathNode::new(device, function))
        .collect();
    allocate_path(&[
        AcpiDevicePathNode::new(root).as_bytes(),
        functions.as_bytes(),
        bus_node,
        media,
    ])
}

/// Re-export the GUID for external use
pub const DEVICE_PATH_PROTOCOL_GUID: Guid = device_path::PROTOCOL_GUID;

/// UEFI hardware memory-mapped device path (UEFI 10.3.2), plus its end node.
pub(crate) fn create_memory_device_path(start: u64, size: u64) -> *mut Protocol {
    let Some(end) = size.checked_sub(1).and_then(|last| start.checked_add(last)) else {
        return ptr::null_mut();
    };
    const SUBTYPE_MEMORY_MAPPED: u8 = 0x03;
    #[repr(C, packed)]
    #[derive(IntoBytes, Immutable)]
    struct MemoryMappedNode {
        r#type: u8,
        sub_type: u8,
        length: [u8; 2],
        memory_type: u32,
        first: u64,
        last: u64,
    }
    allocate_path(&[MemoryMappedNode {
        r#type: TYPE_HARDWARE,
        sub_type: SUBTYPE_MEMORY_MAPPED,
        length: (core::mem::size_of::<MemoryMappedNode>() as u16).to_le_bytes(),
        memory_type: MemoryType::ReservedMemoryType as u32,
        first: start,
        last: end,
    }
    .as_bytes()])
}

/// No partition signature (e.g., El Torito / synthetic partitions)
const SIGNATURE_TYPE_NONE: u8 = 0x00;

/// Signature type for GPT partitions
const SIGNATURE_TYPE_GUID: u8 = 0x02;

/// HardDrive node signature type: 32-bit MBR disk signature.
const SIGNATURE_TYPE_MBR: u8 = 0x01;

/// No defined partition format
const PARTITION_FORMAT_NONE: u8 = 0x00;

/// Partition format for GPT
const PARTITION_FORMAT_GPT: u8 = 0x02;

/// HardDrive node partition format: legacy MBR.
const PARTITION_FORMAT_MBR: u8 = 0x01;

/// USB Device Path Node (UEFI Spec 10.3.4.5)
#[repr(C, packed)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct UsbDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    /// Parent port number
    pub parent_port: u8,
    /// USB interface number
    pub interface: u8,
}

/// ACPI device path for the PCI root bridge
#[repr(C, packed)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct AcpiDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    pub hid: u32,
    pub uid: u32,
}

/// PCI device path node
#[repr(C, packed)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct PciDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    pub function: u8,
    pub device: u8,
}

/// Type for Messaging device paths
const TYPE_MESSAGING: u8 = 0x03;
/// Sub-type for USB device path
const SUBTYPE_USB: u8 = 0x05;
/// Sub-type for MAC Address device path (UEFI Spec 10.3.4.11)
const SUBTYPE_MAC_ADDRESS: u8 = 0x0b;
/// RFC 3232 interface type for Ethernet
const IF_TYPE_ETHERNET: u8 = 0x01;
/// Type for ACPI device paths
const TYPE_ACPI: u8 = 0x02;
/// Sub-type for ACPI device path
const SUBTYPE_ACPI: u8 = 0x01;
/// Type for Hardware device paths
const TYPE_HARDWARE: u8 = 0x01;
/// Sub-type for PCI device path
const SUBTYPE_PCI: u8 = 0x01;

/// PNP ID for PCI root bridge (ACPI HID: PNP0A03 or PNP0A08)
const EISA_PNP_ID_PCI_ROOT: u32 = 0x0a0341d0; // EISA ID for PNP0A03

// ============================================================================
// Safe Node Constructors
// ============================================================================

impl AcpiDevicePathNode {
    /// Create an ACPI device path node for the PCI root bridge
    #[inline]
    const fn new(uid: u32) -> Self {
        Self {
            r#type: TYPE_ACPI,
            sub_type: SUBTYPE_ACPI,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            hid: EISA_PNP_ID_PCI_ROOT,
            uid,
        }
    }
}

impl PciDevicePathNode {
    /// Create a PCI device path node
    #[inline]
    const fn new(device: u8, function: u8) -> Self {
        Self {
            r#type: TYPE_HARDWARE,
            sub_type: SUBTYPE_PCI,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            device,
            function,
        }
    }
}

impl UsbDevicePathNode {
    /// Create a USB device path node
    #[inline]
    const fn new(port: u8, interface: u8) -> Self {
        Self {
            r#type: TYPE_MESSAGING,
            sub_type: SUBTYPE_USB,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            parent_port: port,
            interface,
        }
    }
}

/// Sub-type for SCSI device path
pub(crate) const SUBTYPE_SCSI: u8 = 0x02;

/// SCSI Device Path Node (UEFI Spec 10.3.4.2)
#[repr(C, packed)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub(crate) struct ScsiDevicePathNode {
    r#type: u8,
    sub_type: u8,
    length: [u8; 2],
    /// Target ID on the SCSI bus (PUN)
    pub(crate) target: u16,
    /// Logical Unit Number
    pub(crate) lun: u16,
}

impl ScsiDevicePathNode {
    pub(crate) const fn new(target: u16, lun: u16) -> Self {
        Self {
            r#type: TYPE_MESSAGING,
            sub_type: SUBTYPE_SCSI,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            target,
            lun,
        }
    }
}

/// MAC Address Device Path Node (UEFI Spec 10.3.4.11).
#[repr(C, packed)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct MacAddressDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    pub mac_address: [u8; 32],
    pub if_type: u8,
}

impl MacAddressDevicePathNode {
    /// Create an Ethernet MAC Address messaging device path node.
    #[inline]
    pub const fn new_ethernet(mac: [u8; 6]) -> Self {
        let mut mac_address = [0u8; 32];
        mac_address[0] = mac[0];
        mac_address[1] = mac[1];
        mac_address[2] = mac[2];
        mac_address[3] = mac[3];
        mac_address[4] = mac[4];
        mac_address[5] = mac[5];
        Self {
            r#type: TYPE_MESSAGING,
            sub_type: SUBTYPE_MAC_ADDRESS,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            mac_address,
            if_type: IF_TYPE_ETHERNET,
        }
    }
}

/// Create a full device path for a PCI Ethernet controller (ACPI + PCI... + MAC + End).
pub fn create_mac_device_path(pci: PciAddress, mac: [u8; 6]) -> *mut Protocol {
    let mac = MacAddressDevicePathNode::new_ethernet(mac);
    allocate_pci_path(pci, mac.as_bytes(), &[])
}

/// Create a HardDrive (partition) device path node (safe)
#[inline]
fn create_hard_drive_node(
    partition_number: u32,
    partition_start: u64,
    partition_size: u64,
    signature: PartitionSignature,
) -> RawHardDriveMedia {
    let mut partition_signature = [0u8; 16];
    let (sig_type, fmt) = match signature {
        PartitionSignature::Gpt(guid) => {
            partition_signature = guid;
            (SIGNATURE_TYPE_GUID, PARTITION_FORMAT_GPT)
        }
        PartitionSignature::Mbr(disk_signature) => {
            partition_signature[..4].copy_from_slice(&disk_signature.to_le_bytes());
            (SIGNATURE_TYPE_MBR, PARTITION_FORMAT_MBR)
        }
        // For example El Torito synthetic partitions.
        PartitionSignature::None => (SIGNATURE_TYPE_NONE, PARTITION_FORMAT_NONE),
    };

    RawHardDriveMedia {
        header: RawDevicePathHeader {
            r#type: TYPE_MEDIA,
            sub_type: Media::SUBTYPE_HARDDRIVE,
            length: U16::new(core::mem::size_of::<RawHardDriveMedia>() as u16),
        },
        partition_number: U32::new(partition_number),
        partition_start: U64::new(partition_start),
        partition_size: U64::new(partition_size),
        partition_signature,
        partition_format: fmt,
        signature_type: sig_type,
    }
}

// ============================================================================
// NVMe Device Paths
// ============================================================================

/// NVMe Namespace Device Path Node (UEFI Spec 10.3.4.17)
#[repr(C, packed)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub struct NvmeDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    /// Namespace Identifier (NSID)
    pub namespace_id: u32,
    /// IEEE Extended Unique Identifier (EUI-64)
    pub eui64: [u8; 8],
}

/// Sub-type for NVMe namespace device path
pub(crate) const SUBTYPE_NVME: u8 = 0x17;

impl NvmeDevicePathNode {
    /// Create an NVMe device path node
    #[inline]
    pub(crate) const fn new(namespace_id: u32) -> Self {
        Self {
            r#type: TYPE_MESSAGING,
            sub_type: SUBTYPE_NVME,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            namespace_id,
            eui64: [0; 8], // EUI-64 is optional, use zeros
        }
    }
}

/// Create a device path for an NVMe namespace (whole disk)
///
/// Creates PciRoot/Pci.../NVMe(nsid,eui64)/End, with a Pci node for each
/// bridge and for the controller.
///
/// # Arguments
/// * `pci` - PCI address of the NVMe controller
/// * `namespace_id` - NVMe namespace ID
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_nvme_device_path(pci: PciAddress, namespace_id: u32) -> *mut Protocol {
    let nvme = NvmeDevicePathNode::new(namespace_id);
    allocate_pci_path(pci, nvme.as_bytes(), &[])
}

// ============================================================================
// SATA (AHCI) Device Paths
// ============================================================================

/// SATA Device Path Node (UEFI Spec 10.3.4.6)
#[repr(C, packed)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub struct SataDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    /// HBA Port Number
    pub hba_port: u16,
    /// Port Multiplier Port Number (0xFFFF if no port multiplier)
    pub port_multiplier_port: u16,
    /// Logical Unit Number
    pub lun: u16,
}

/// Sub-type for SATA device path
pub(crate) const SUBTYPE_SATA: u8 = 0x12;

impl SataDevicePathNode {
    /// Create a SATA device path node
    #[inline]
    pub(crate) const fn new(port: u16) -> Self {
        Self {
            r#type: TYPE_MESSAGING,
            sub_type: SUBTYPE_SATA,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            hba_port: port,
            port_multiplier_port: 0xFFFF, // No port multiplier
            lun: 0,
        }
    }
}

/// Create a device path for a SATA device (whole disk)
///
/// Creates PciRoot/Pci.../Sata(port,0xFFFF,0)/End, with a Pci node for each
/// bridge and for the controller.
///
/// # Arguments
/// * `pci` - PCI address of the AHCI controller
/// * `port` - AHCI port number
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_sata_device_path(pci: PciAddress, port: u16) -> *mut Protocol {
    let sata = SataDevicePathNode::new(port);
    allocate_pci_path(pci, sata.as_bytes(), &[])
}

// ============================================================================
// CD-ROM Device Paths (El Torito)
// ============================================================================

/// CD-ROM Device Path Node (UEFI Spec 10.3.5.2)
#[repr(C, packed)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct CdromDevicePathNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    /// Boot Entry number from El Torito boot catalog
    pub boot_entry: u32,
    /// Starting LBA of the partition
    pub partition_start: u64,
    /// Size of the partition in blocks
    pub partition_size: u64,
}

/// Sub-type for CD-ROM device path (Media type)
const SUBTYPE_CDROM: u8 = 0x02;

impl CdromDevicePathNode {
    /// Create a CD-ROM device path node
    #[inline]
    const fn new(boot_entry: u32, partition_start: u64, partition_size: u64) -> Self {
        Self {
            r#type: TYPE_MEDIA,
            sub_type: SUBTYPE_CDROM,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            boot_entry,
            partition_start,
            partition_size,
        }
    }
}

// ============================================================================
// File Path Device Paths
// ============================================================================

/// Compute the on-wire byte length of a Media/FilePath node for `path`.
///
/// Returns `None` if the encoded length would overflow `u16`.
fn file_path_node_size(path: &str) -> Option<u16> {
    let utf16_bytes = path.encode_utf16().count().checked_add(1)?.checked_mul(2)?;
    let node_size = core::mem::size_of::<RawDevicePathHeader>().checked_add(utf16_bytes)?;
    u16::try_from(node_size).ok()
}

/// Create a file path device path for a bootloader path like "\EFI\BOOT\BOOTX64.EFI"
///
/// # Arguments
/// * `path` - The file path (UTF-8, encoded to UTF-16LE with `/` normalized to `\`)
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_file_path_device_path(path: &str) -> *mut Protocol {
    let Some(file_node_size_u16) = file_path_node_size(path) else {
        log::error!("File path device path exceeds maximum node length");
        return core::ptr::null_mut();
    };
    let file_node_size = usize::from(file_node_size_u16);
    let end_size = core::mem::size_of::<End>();
    let total_size = file_node_size + end_size;

    let ptr = match allocate_pool(MemoryType::BootServicesData, total_size) {
        Ok(p) => p,
        Err(_) => {
            log::error!("Failed to allocate file path device path");
            return core::ptr::null_mut();
        }
    };

    unsafe {
        write_file_path_node(ptr, path, file_node_size_u16);
        write_end_node(ptr.add(file_node_size));
    }

    log::debug!("Created file path device path: {}", path);

    ptr as *mut Protocol
}

// ============================================================================
// Shared device path walking helpers (used by device_path_utilities,
// device_path_to_text, device_path_from_text, and this module).
// ============================================================================

/// End-entire-device-path subtype.
pub(crate) const SUBTYPE_END_ENTIRE: u8 = 0xFF;

/// End-this-instance subtype (multi-instance separator).
pub(crate) const SUBTYPE_END_INSTANCE: u8 = 0x01;

/// Minimum device path node length (4-byte header).
pub(crate) const MIN_NODE_LENGTH: u16 = 4;

/// Maximum accepted device path size when a protocol call does not provide a
/// caller-supplied bound.
///
/// EDK2 validates device paths with a maximum byte count before walking them.
/// UEFI callers normally pass trusted firmware-allocated paths, but a fixed
/// upper bound prevents malformed paths from making protocol helpers scan
/// unbounded memory while searching for an End-Entire node.
pub(crate) const MAX_DEVICE_PATH_SIZE: usize = 64 * 1024;

/// Return the total byte length of a device path (including the End-Entire
/// node).
///
/// Walks the node chain, skipping past End-Instance separators, until the
/// End-Entire node is found. Returns 0 if the pointer is null, malformed, or
/// exceeds [`MAX_DEVICE_PATH_SIZE`].
///
/// # Safety
/// `dp` must be null or point to readable memory containing at least a device
/// path header. This routine bounds the amount of memory it scans, but it
/// cannot make an arbitrary invalid pointer safe to dereference.
pub(crate) unsafe fn device_path_size(dp: *const Protocol) -> usize {
    unsafe { device_path_size_bounded(dp, MAX_DEVICE_PATH_SIZE) }
}

/// Return the total byte length of a bounded device path.
///
/// A return value of 0 means the path is null, malformed, or does not contain
/// an End-Entire node within `max_size` bytes.
///
/// # Safety
/// `dp` must be null or point to readable memory containing at least a device
/// path header. This routine bounds the amount of memory it scans, but it
/// cannot make an arbitrary invalid pointer safe to dereference.
pub(crate) unsafe fn device_path_size_bounded(dp: *const Protocol, max_size: usize) -> usize {
    if dp.is_null() {
        return 0;
    }

    let limit = if max_size == 0 {
        MAX_DEVICE_PATH_SIZE
    } else {
        max_size.min(MAX_DEVICE_PATH_SIZE)
    };
    let mut consumed = 0usize;
    let mut p = dp as *const u8;

    unsafe {
        loop {
            if consumed
                .checked_add(MIN_NODE_LENGTH as usize)
                .is_none_or(|v| v > limit)
            {
                return 0;
            }

            let raw = ptr::read_unaligned(p.cast::<RawDevicePathHeader>());
            let node_type = raw.r#type;
            let node_sub = raw.sub_type;
            let node_len = raw.length.get() as usize;
            if node_len < MIN_NODE_LENGTH as usize {
                return 0;
            }

            let next_consumed = match consumed.checked_add(node_len) {
                Some(v) if v <= limit => v,
                _ => return 0,
            };

            if node_type == TYPE_END {
                if node_len != MIN_NODE_LENGTH as usize {
                    return 0;
                }
                match node_sub {
                    SUBTYPE_END_ENTIRE => return next_consumed,
                    SUBTYPE_END_INSTANCE => {}
                    _ => return 0,
                }
            }

            consumed = next_consumed;
            p = p.add(node_len);
        }
    }
}

/// Write a Media/FilePath device path node (header + NUL-terminated UTF-16LE path)
/// at `dest`.
///
/// # Safety
/// `dest` must point to at least `file_node_size` bytes of writable memory,
/// where `file_node_size == file_path_node_size(path).unwrap()`.
unsafe fn write_file_path_node(dest: *mut u8, path: &str, file_node_size: u16) {
    debug_assert_eq!(Some(file_node_size), file_path_node_size(path));
    let hdr = RawDevicePathHeader {
        r#type: TYPE_MEDIA,
        sub_type: Media::SUBTYPE_FILE_PATH,
        length: U16::new(file_node_size),
    };
    let hdr_size = core::mem::size_of_val(&hdr);
    unsafe {
        ptr::copy_nonoverlapping(hdr.as_bytes().as_ptr(), dest, hdr_size);
        let path_ptr = dest.add(hdr_size) as *mut U16;
        let mut i = 0usize;
        for unit in path.encode_utf16() {
            let unit = if unit == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                unit
            };
            ptr::write_unaligned(path_ptr.add(i), U16::new(unit));
            i += 1;
        }
        ptr::write_unaligned(path_ptr.add(i), U16::new(0));
    }
}

/// Write an End-Entire device path node at the given pointer.
///
/// # Safety
/// `p` must point to at least 4 bytes of writable memory.
pub(crate) unsafe fn write_end_node(p: *mut u8) {
    let end = RawDevicePathHeader {
        r#type: TYPE_END,
        sub_type: SUBTYPE_END_ENTIRE,
        length: U16::new(MIN_NODE_LENGTH),
    };
    unsafe {
        ptr::copy_nonoverlapping(end.as_bytes().as_ptr(), p, core::mem::size_of_val(&end));
    }
}

/// Allocate `size` bytes of BootServicesData memory.
///
/// Returns null on failure.
pub(crate) fn alloc_pool(size: usize) -> *mut u8 {
    allocate_pool(MemoryType::BootServicesData, size).unwrap_or_default()
}

/// Create a loaded image device path by appending a file path node to a device path.
///
/// This is used for `EFI_LOADED_IMAGE_DEVICE_PATH_PROTOCOL`.
/// The result is: `<device_path_nodes> / FilePath(path) / End`
///
/// # Arguments
/// * `device_dp` - Device path of the device (partition) handle
/// * `file_path` - ASCII file path (e.g. `EFI\BOOT\BOOTX64.EFI`)
///
/// # Returns
/// A new device path, or null on failure
pub(crate) fn create_loaded_image_device_path(
    device_dp: *const Protocol,
    file_path: &str,
) -> *mut Protocol {
    if device_dp.is_null() {
        return create_file_path_device_path(file_path);
    }

    let dp_size = unsafe { device_path_size(device_dp) };
    if dp_size == 0 {
        return create_file_path_device_path(file_path);
    }

    // Size of the device path nodes WITHOUT the End node
    let end_size = core::mem::size_of::<End>();
    let dp_nodes_size = dp_size - end_size;

    // File path node: header(4) + UTF-16LE path + null terminator
    let Some(file_node_size_u16) = file_path_node_size(file_path) else {
        log::error!("Loaded image file path exceeds maximum node length");
        return ptr::null_mut();
    };
    let file_node_size = usize::from(file_node_size_u16);

    let Some(total_size) = dp_nodes_size
        .checked_add(file_node_size)
        .and_then(|n| n.checked_add(end_size))
    else {
        return ptr::null_mut();
    };

    let ptr = match allocate_pool(MemoryType::BootServicesData, total_size) {
        Ok(p) => p,
        Err(_) => return ptr::null_mut(),
    };

    unsafe {
        // Copy device path nodes (without End)
        ptr::copy_nonoverlapping(device_dp as *const u8, ptr, dp_nodes_size);

        // Append file path node and End node
        let fp = ptr.add(dp_nodes_size);
        write_file_path_node(fp, file_path, file_node_size_u16);
        write_end_node(fp.add(file_node_size));
    }

    ptr as *mut Protocol
}

/// Create a device path for the video/graphics output device
///
/// Creates a simple ACPI device path: ACPI(PNP0A03,0)/End
/// This indicates the graphics output is on the PCI bus root.
/// GRUB needs a device path on the GOP handle to recognize it.
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_video_device_path() -> *mut Protocol {
    allocate_path(&[AcpiDevicePathNode::new(0).as_bytes()])
}

// ============================================================================
// Unified Device Path Info (Driver Model)
// ============================================================================

/// Device-specific information needed to construct EFI device paths
///
/// This enum captures the differences between storage device types for
/// device path construction, allowing a single generic boot path to
/// work with any storage device.
#[derive(Debug, Clone)]
pub enum DevicePathInfo {
    /// NVMe namespace
    Nvme { pci: PciAddress, namespace_id: u32 },
    /// AHCI/SATA port
    Ahci { pci: PciAddress, port: u16 },
    /// USB mass storage
    Usb {
        pci: PciAddress,
        location: UsbLocation,
    },
    /// AHCI/SATA CD-ROM (El Torito)
    AhciCdrom {
        pci: PciAddress,
        port: u16,
        /// El Torito boot catalog entry number (usually 0)
        boot_entry: u32,
        /// Start LBA of the El Torito boot image
        partition_start: u64,
        /// Size of the El Torito boot image in blocks
        partition_size: u64,
    },
    /// SDHCI (SD card) - uses USB device path with port=0
    Sdhci { pci: PciAddress },
    /// Virtio block device: the PCI node alone, as OVMF publishes it
    Virtio { pci: PciAddress },
    /// Platform-provided block device (non-PCI).
    ///
    /// Uses a vendor-defined device path node since these devices have no
    /// PCI topology. The `index` identifies the device in the platform
    /// block device array.
    Platform { index: usize },
}

impl DevicePathInfo {
    /// Where the disk `storage` is. `pci` is the address of its controller.
    ///
    /// `None` when a USB or SATA disk is gone; the others do not say.
    pub fn for_disk(storage: StorageId, pci: Option<PciAddress>) -> Option<Self> {
        let pci = pci.unwrap_or(PciAddress::new(0, 0, 0, 0));
        Some(match storage {
            StorageId::Nvme { nsid, .. } => Self::Nvme {
                pci,
                namespace_id: nsid,
            },
            StorageId::Ahci {
                controller_id,
                port,
            } => Self::Ahci {
                pci,
                port: ahci::with_controller(controller_id, |controller| {
                    controller.get_port(port).map(|port| port.port_num)
                })??
                .into(),
            },
            StorageId::Usb {
                controller_id,
                device_addr,
                attachment_id,
            } => Self::Usb {
                pci,
                location: usb::mass_storage::location(controller_id, device_addr, attachment_id)?,
            },
            StorageId::Sdhci { .. } => Self::Sdhci { pci },
            StorageId::Virtio { .. } => Self::Virtio { pci },
            StorageId::Platform { index } => Self::Platform { index },
        })
    }
}

/// Hardware Vendor device path subtype (UEFI 10.3.2.4).
const SUBTYPE_VENDOR: u8 = 0x04;

/// Vendor GUID naming a platform-provided block device, the node's data its
/// index in `PlatformConfig::block_devices`.
pub const PLATFORM_BLOCK_DEVICE_GUID: Guid = Guid::from_fields(
    0x4d83e520,
    0x577e,
    0x44e1,
    0xad,
    0x3e,
    &[0x95, 0xdc, 0x7e, 0x45, 0x38, 0xca],
);

/// `VenHw(PLATFORM_BLOCK_DEVICE_GUID, index)`: a platform block device has
/// no PCI topology CrabEFI knows, so it gets a vendor-defined hardware node.
#[repr(C, packed)]
#[derive(Clone, Copy, IntoBytes, Immutable)]
pub struct PlatformBlockNode {
    pub r#type: u8,
    pub sub_type: u8,
    pub length: [u8; 2],
    pub guid: [u8; 16],
    pub index: u32,
}

impl PlatformBlockNode {
    fn new(index: usize) -> Self {
        Self {
            r#type: TYPE_HARDWARE,
            sub_type: SUBTYPE_VENDOR,
            length: (core::mem::size_of::<Self>() as u16).to_le_bytes(),
            guid: *PLATFORM_BLOCK_DEVICE_GUID.as_bytes(),
            index: index as u32,
        }
    }
}

/// Create a whole-disk device path from a DevicePathInfo
///
/// # Arguments
/// * `info` - Device-specific path information
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_disk_device_path(info: &DevicePathInfo) -> *mut Protocol {
    create_device_path(info, &[])
}

/// Create a partition device path from a DevicePathInfo
///
/// # Arguments
/// * `info` - Device-specific path information
/// * `partition_number` - 1-based partition number
/// * `partition_start` - Start LBA of the partition
/// * `partition_size` - Size of the partition in sectors
/// * `signature` - What identifies the partition (GPT GUID, MBR disk signature)
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_partition_device_path(
    info: &DevicePathInfo,
    partition_number: u32,
    partition_start: u64,
    partition_size: u64,
    signature: PartitionSignature,
) -> *mut Protocol {
    // An El Torito image is named by its boot catalog entry instead.
    if let DevicePathInfo::AhciCdrom {
        boot_entry,
        partition_start,
        partition_size,
        ..
    } = *info
    {
        let cdrom = CdromDevicePathNode::new(boot_entry, partition_start, partition_size);
        return create_device_path(info, cdrom.as_bytes());
    }
    let hard_drive =
        create_hard_drive_node(partition_number, partition_start, partition_size, signature);
    create_device_path(info, hard_drive.as_bytes())
}

/// The path of the disk `info` names, then an optional `media` node.
fn create_device_path(info: &DevicePathInfo, media: &[u8]) -> *mut Protocol {
    match *info {
        DevicePathInfo::Nvme { pci, namespace_id } => {
            let nvme = NvmeDevicePathNode::new(namespace_id);
            allocate_pci_path(pci, nvme.as_bytes(), media)
        }
        DevicePathInfo::Ahci { pci, port } | DevicePathInfo::AhciCdrom { pci, port, .. } => {
            let sata = SataDevicePathNode::new(port);
            allocate_pci_path(pci, sata.as_bytes(), media)
        }
        DevicePathInfo::Usb { pci, ref location } => {
            // Hubs have a single interface, number 0.
            let mut nodes: Vec<UsbDevicePathNode> = location
                .ports
                .iter()
                .map(|&port| UsbDevicePathNode::new(port, 0))
                .collect();
            if let Some(disk) = nodes.last_mut() {
                disk.interface = location.interface;
            }
            allocate_pci_path(pci, nodes.as_bytes(), media)
        }
        // SD cards are published as USB port 0.
        DevicePathInfo::Sdhci { pci } => {
            let usb = UsbDevicePathNode::new(0, 0);
            allocate_pci_path(pci, usb.as_bytes(), media)
        }
        DevicePathInfo::Virtio { pci } => allocate_pci_path(pci, &[], media),
        // Loaders build file paths from their device's path (systemd-boot:
        // "Error making file device path" without one), so every platform
        // disk needs one.
        DevicePathInfo::Platform { index } => {
            allocate_path(&[PlatformBlockNode::new(index).as_bytes(), media])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::efi::protocols::{device_path_to_text::format_path, device_path_view::DevicePath};
    use alloc::string::{String, ToString};

    fn text(path: *mut Protocol) -> String {
        // SAFETY: the constructors return complete paths in live pool memory.
        let path = unsafe { DevicePath::from_raw(path) }.unwrap();
        format_path(path, false).as_str().to_string()
    }

    /// Loaders and Windows match on these, so the odd ones are deliberate:
    /// SD cards appear as USB port 0, and only the El Torito image itself,
    /// not its disc, has a CD-ROM node.
    #[test]
    fn disks_and_partitions_keep_their_published_paths() {
        let pci = PciAddress::new(0, 0, 0x1f, 2);
        let paths = |info: DevicePathInfo| {
            let signature = PartitionSignature::Mbr(0x1234_5678);
            (
                text(create_disk_device_path(&info)),
                text(create_partition_device_path(
                    &info, 1, 0x800, 0x1000, signature,
                )),
            )
        };
        crate::efi::allocator::with_host_pages(|| {
            let (disk, partition) = paths(DevicePathInfo::Sdhci { pci });
            assert_eq!(disk, "PciRoot(0x0)/Pci(0x1F,0x2)/USB(0x0,0x0)");
            assert_eq!(
                partition.strip_prefix(&disk),
                Some("/HD(1,MBR,0x12345678,0x800,0x1000)")
            );
            let (disc, image) = paths(DevicePathInfo::AhciCdrom {
                pci,
                port: 3,
                boot_entry: 0,
                partition_start: 0x40,
                partition_size: 0x200,
            });
            assert_eq!(disc, "PciRoot(0x0)/Pci(0x1F,0x2)/Sata(0x3,0xFFFF,0x0)");
            assert_eq!(image.strip_prefix(&disc), Some("/CDROM(0x0,0x40,0x200)"));
            // Behind a hub, which adds a node of its own.
            let (disk, _) = paths(DevicePathInfo::Usb {
                pci,
                location: UsbLocation {
                    ports: alloc::vec![4, 1],
                    interface: 2,
                },
            });
            assert_eq!(disk, "PciRoot(0x0)/Pci(0x1F,0x2)/USB(0x4,0x0)/USB(0x1,0x2)");
        });
    }
}
