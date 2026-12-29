//! EFI Device Path Protocol
//!
//! This module provides device path construction for boot devices.
//! A device path is a sequence of nodes describing the path to a device,
//! terminated by an End node.

use alloc::vec::Vec;
use core::ptr;

use r_efi::efi::Guid;
use r_efi::protocols::device_path::{self, End, Protocol, TYPE_END};
use zerocopy::IntoBytes;

use super::device_path_nodes::{
    AcpiNode, CdromNode, EndNode, HardDriveNode, Header, MacAddressNode, MemoryMappedNode,
    NvmeNode, PciNode, SataNode, UsbNode, VendorHardwareNode, file_path_node,
};
use super::device_path_view::DevicePath;
use crate::drivers::ahci;
use crate::drivers::pci::{self, PciAddress};
use crate::drivers::storage::StorageId;
use crate::drivers::usb::{self, UsbLocation};
use crate::efi::allocator::{MemoryType, allocate_pool};
pub use crate::fs::gpt::PartitionSignature;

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

/// The path of a PCI function from its root bus down, then the nodes below it.
///
/// Root bridges are told apart by segment and bus number. The first one is
/// PciRoot(0); others need not match the _UID of their ACPI device.
fn allocate_pci_path(pci: PciAddress, bus_node: &[u8], media: &[u8]) -> *mut Protocol {
    let route = pci::route(pci);
    let root = u32::from(route.segment) << 8 | u32::from(route.root_bus);
    let functions: Vec<PciNode> = route
        .functions
        .iter()
        .map(|&(device, function)| PciNode::new(device, function))
        .collect();
    allocate_path(&[
        AcpiNode::pci_root(root).as_bytes(),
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
    allocate_path(&[
        MemoryMappedNode::new(MemoryType::ReservedMemoryType as u32, start, end).as_bytes(),
    ])
}

/// Create a full device path for a PCI Ethernet controller (ACPI + PCI... + MAC + End).
pub fn create_mac_device_path(pci: PciAddress, mac: [u8; 6]) -> *mut Protocol {
    let mac = MacAddressNode::new_ethernet(mac);
    allocate_pci_path(pci, mac.as_bytes(), &[])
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
    let nvme = NvmeNode::new(namespace_id, [0; 8]);
    allocate_pci_path(pci, nvme.as_bytes(), &[])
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
    let sata = SataNode::direct(port);
    allocate_pci_path(pci, sata.as_bytes(), &[])
}

// ============================================================================
// File Path Device Paths
// ============================================================================

/// Create a file path device path for a bootloader path like "\EFI\BOOT\BOOTX64.EFI"
///
/// # Arguments
/// * `path` - The file path (UTF-8, encoded to UTF-16LE with `/` normalized to `\`)
///
/// # Returns
/// A pointer to the device path protocol, or null on failure
pub fn create_file_path_device_path(path: &str) -> *mut Protocol {
    let Some(file) = file_path_node(path) else {
        log::error!("File path device path exceeds maximum node length");
        return ptr::null_mut();
    };
    allocate_path(&[&file])
}

// ============================================================================
// Shared device path walking helpers
// ============================================================================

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

            let raw = ptr::read_unaligned(p.cast::<Header>());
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
                    End::SUBTYPE_ENTIRE => return next_consumed,
                    End::SUBTYPE_INSTANCE => {}
                    _ => return 0,
                }
            }

            consumed = next_consumed;
            p = p.add(node_len);
        }
    }
}

/// Write an End-Entire device path node at the given pointer.
///
/// # Safety
/// `p` must point to at least 4 bytes of writable memory.
pub(crate) unsafe fn write_end_node(p: *mut u8) {
    let end = EndNode::ENTIRE;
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
    // SAFETY: the caller passes null or the installed path of a handle.
    let Some(device) = (unsafe { DevicePath::from_raw(device_dp) }) else {
        return create_file_path_device_path(file_path);
    };
    let Some(file) = file_path_node(file_path) else {
        log::error!("Loaded image file path exceeds maximum node length");
        return ptr::null_mut();
    };
    allocate_path(&[device.body(), &file])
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
    allocate_path(&[AcpiNode::pci_root(0).as_bytes()])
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
        let cdrom = CdromNode::new(boot_entry, partition_start, partition_size);
        return create_device_path(info, cdrom.as_bytes());
    }
    let hard_drive =
        HardDriveNode::new(partition_number, partition_start, partition_size, signature);
    create_device_path(info, hard_drive.as_bytes())
}

/// The path of the disk `info` names, then an optional `media` node.
fn create_device_path(info: &DevicePathInfo, media: &[u8]) -> *mut Protocol {
    match *info {
        DevicePathInfo::Nvme { pci, namespace_id } => {
            let nvme = NvmeNode::new(namespace_id, [0; 8]);
            allocate_pci_path(pci, nvme.as_bytes(), media)
        }
        DevicePathInfo::Ahci { pci, port } | DevicePathInfo::AhciCdrom { pci, port, .. } => {
            let sata = SataNode::direct(port);
            allocate_pci_path(pci, sata.as_bytes(), media)
        }
        DevicePathInfo::Usb { pci, ref location } => {
            // Hubs have a single interface, number 0.
            let mut nodes: Vec<UsbNode> = location
                .ports
                .iter()
                .map(|&port| UsbNode::new(port, 0))
                .collect();
            if let Some(disk) = nodes.last_mut() {
                disk.interface = location.interface;
            }
            allocate_pci_path(pci, nodes.as_bytes(), media)
        }
        // SD cards are published as USB port 0.
        DevicePathInfo::Sdhci { pci } => {
            let usb = UsbNode::new(0, 0);
            allocate_pci_path(pci, usb.as_bytes(), media)
        }
        DevicePathInfo::Virtio { pci } => allocate_pci_path(pci, &[], media),
        // Loaders build file paths from their device's path (systemd-boot:
        // "Error making file device path" without one), so every platform
        // disk needs one.
        DevicePathInfo::Platform { index } => {
            let Ok(index) = u32::try_from(index) else {
                return core::ptr::null_mut();
            };
            allocate_path(&[
                VendorHardwareNode::new(&PLATFORM_BLOCK_DEVICE_GUID, index).as_bytes(),
                media,
            ])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::efi::protocols::device_path_to_text::format_path;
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
