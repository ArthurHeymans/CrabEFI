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

pub const DEVICE_PATH_PROTOCOL_GUID: Guid = device_path::PROTOCOL_GUID;

/// UEFI 10.3.2
pub(crate) fn create_memory_device_path(start: u64, size: u64) -> *mut Protocol {
    let Some(end) = size.checked_sub(1).and_then(|last| start.checked_add(last)) else {
        return ptr::null_mut();
    };
    allocate_path(&[
        MemoryMappedNode::new(MemoryType::ReservedMemoryType as u32, start, end).as_bytes(),
    ])
}

pub fn create_mac_device_path(pci: PciAddress, mac: [u8; 6]) -> *mut Protocol {
    let mac = MacAddressNode::new_ethernet(mac);
    allocate_pci_path(pci, mac.as_bytes(), &[])
}

pub fn create_nvme_device_path(pci: PciAddress, namespace_id: u32) -> *mut Protocol {
    let nvme = NvmeNode::new(namespace_id, [0; 8]);
    allocate_pci_path(pci, nvme.as_bytes(), &[])
}

pub fn create_sata_device_path(pci: PciAddress, port: u16) -> *mut Protocol {
    let sata = SataNode::direct(port);
    allocate_pci_path(pci, sata.as_bytes(), &[])
}

pub fn create_file_path_device_path(path: &str) -> *mut Protocol {
    let Some(file) = file_path_node(path) else {
        log::error!("File path device path exceeds maximum node length");
        return ptr::null_mut();
    };
    allocate_path(&[&file])
}

pub(crate) const MIN_NODE_LENGTH: u16 = 4;

pub(crate) const MAX_DEVICE_PATH_SIZE: usize = 64 * 1024;

/// # Safety
/// `dp` must be null or point to readable memory containing at least a device
/// path header. This routine bounds the amount of memory it scans, but it
/// cannot make an arbitrary invalid pointer safe to dereference.
pub(crate) unsafe fn device_path_size(dp: *const Protocol) -> usize {
    unsafe { device_path_size_bounded(dp, MAX_DEVICE_PATH_SIZE) }
}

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

/// # Safety
/// `p` must point to at least 4 bytes of writable memory.
pub(crate) unsafe fn write_end_node(p: *mut u8) {
    let end = EndNode::ENTIRE;
    unsafe {
        ptr::copy_nonoverlapping(end.as_bytes().as_ptr(), p, core::mem::size_of_val(&end));
    }
}

pub(crate) fn alloc_pool(size: usize) -> *mut u8 {
    allocate_pool(MemoryType::BootServicesData, size).unwrap_or_default()
}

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

pub fn create_video_device_path() -> *mut Protocol {
    allocate_path(&[AcpiNode::pci_root(0).as_bytes()])
}

#[derive(Debug, Clone)]
pub enum DevicePathInfo {
    Nvme {
        pci: PciAddress,
        namespace_id: u32,
    },
    Ahci {
        pci: PciAddress,
        port: u16,
    },
    Usb {
        pci: PciAddress,
        location: UsbLocation,
    },
    AhciCdrom {
        pci: PciAddress,
        port: u16,
        boot_entry: u32,
        partition_start: u64,
        partition_size: u64,
    },
    Sdhci {
        pci: PciAddress,
    },
    Virtio {
        pci: PciAddress,
    },
    Platform {
        index: usize,
    },
}

impl DevicePathInfo {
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

pub const PLATFORM_BLOCK_DEVICE_GUID: Guid = Guid::from_fields(
    0x4d83e520,
    0x577e,
    0x44e1,
    0xad,
    0x3e,
    &[0x95, 0xdc, 0x7e, 0x45, 0x38, 0xca],
);

pub fn create_disk_device_path(info: &DevicePathInfo) -> *mut Protocol {
    create_device_path(info, &[])
}

pub fn create_partition_device_path(
    info: &DevicePathInfo,
    partition_number: u32,
    partition_start: u64,
    partition_size: u64,
    signature: PartitionSignature,
) -> *mut Protocol {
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
        DevicePathInfo::Sdhci { pci } => {
            let usb = UsbNode::new(0, 0);
            allocate_pci_path(pci, usb.as_bytes(), media)
        }
        DevicePathInfo::Virtio { pci } => allocate_pci_path(pci, &[], media),
        DevicePathInfo::Platform { index } => allocate_path(&[
            VendorHardwareNode::new(&PLATFORM_BLOCK_DEVICE_GUID, index as u32).as_bytes(),
            media,
        ]),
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
