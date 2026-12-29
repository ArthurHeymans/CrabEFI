use core::ffi::c_void;
use r_efi::efi::{Guid, Handle, Status};

use crate::drivers::storage::StorageId;
use crate::drivers::{ahci, nvme, usb};
use crate::efi::boot_services;
use crate::efi::protocols::ata_pass_thru::{self, ATA_PASS_THRU_GUID};
use crate::efi::protocols::device_path::{self, DevicePathInfo};
use crate::efi::protocols::nvme_pass_thru::{self, NVM_EXPRESS_PASS_THRU_GUID};
use crate::efi::protocols::scsi_pass_thru::{self, EXT_SCSI_PASS_THRU_GUID};
use crate::efi::protocols::storage_security::{self, STORAGE_SECURITY_COMMAND_GUID};

pub fn init() {
    log::info!("Initializing pass-through protocols...");

    init_nvme_pass_thru();
    init_ahci_pass_thru();
    update_usb_pass_thru();

    log::info!("Pass-through protocol initialization complete");
}

fn publish<P>(handle: Handle, guid: &Guid, protocol: *mut P, discard: impl FnOnce(*mut P)) -> bool {
    if protocol.is_null() {
        return false;
    }
    let status = boot_services::install_protocol(handle, guid, protocol.cast());
    if status == Status::SUCCESS {
        log::debug!(
            "Installed protocol {} on {:?}",
            crate::efi::guid_fmt::GuidFmt(*guid),
            handle
        );
        true
    } else {
        discard(protocol);
        log::warn!(
            "Failed to install protocol {} on {:?}: {:?}",
            crate::efi::guid_fmt::GuidFmt(*guid),
            handle,
            status
        );
        false
    }
}

fn init_nvme_pass_thru() {
    for controller_index in 0..nvme::controller_count() {
        let Some((pci_addr, namespace_count)) =
            nvme::with_controller(controller_index, |controller| {
                (controller.pci_address(), controller.namespaces().len())
            })
        else {
            continue;
        };

        if namespace_count == 0 {
            continue;
        }

        log::info!(
            "Installing NVMe pass-through protocols for controller {} ({})",
            controller_index,
            pci_addr
        );

        let controller_handle = match boot_services::create_handle() {
            Some(h) => h,
            None => {
                log::error!(
                    "Failed to create handle for NVMe controller {}",
                    controller_index
                );
                continue;
            }
        };

        let controller_device_path = device_path::create_nvme_device_path(pci_addr, 0);
        if !controller_device_path.is_null() {
            boot_services::install_protocol(
                controller_handle,
                &device_path::DEVICE_PATH_PROTOCOL_GUID,
                controller_device_path as *mut c_void,
            );
        }

        let pass_thru = nvme_pass_thru::create_nvme_pass_thru_protocol(controller_index, pci_addr);
        publish(
            controller_handle,
            &NVM_EXPRESS_PASS_THRU_GUID,
            pass_thru,
            nvme_pass_thru::discard_unpublished,
        );

        for index in 0..namespace_count {
            let Some(nsid) = nvme::with_controller(controller_index, |controller| {
                controller.namespaces().get(index).map(|ns| ns.nsid)
            })
            .flatten() else {
                continue;
            };
            let ns_handle = match boot_services::create_handle() {
                Some(h) => h,
                None => {
                    log::error!("Failed to create handle for NVMe namespace {nsid}");
                    continue;
                }
            };

            let ns_device_path = device_path::create_nvme_device_path(pci_addr, nsid);
            if !ns_device_path.is_null() {
                boot_services::install_protocol(
                    ns_handle,
                    &device_path::DEVICE_PATH_PROTOCOL_GUID,
                    ns_device_path as *mut c_void,
                );
            }

            let storage_security =
                storage_security::create_storage_security_protocol(StorageId::Nvme {
                    controller_id: controller_index,
                    nsid,
                });
            if publish(
                ns_handle,
                &STORAGE_SECURITY_COMMAND_GUID,
                storage_security,
                storage_security::discard_unpublished,
            ) {
                log::info!(
                    "NVMe StorageSecurity installed: controller {controller_index}, namespace {nsid}"
                );
            }
        }
    }
}

fn init_ahci_pass_thru() {
    for controller_index in 0..ahci::controller_count() {
        let Some((pci_addr, num_ports)) = ahci::with_controller(controller_index, |controller| {
            (controller.pci_address(), controller.num_active_ports())
        }) else {
            continue;
        };

        if num_ports == 0 {
            continue;
        }

        log::info!(
            "Installing AHCI pass-through protocols for controller {} ({})",
            controller_index,
            pci_addr
        );

        let controller_handle = match boot_services::create_handle() {
            Some(h) => h,
            None => {
                log::error!(
                    "Failed to create handle for AHCI controller {}",
                    controller_index
                );
                continue;
            }
        };

        let controller_device_path = device_path::create_sata_device_path(pci_addr, 0xFFFF);
        if !controller_device_path.is_null() {
            boot_services::install_protocol(
                controller_handle,
                &device_path::DEVICE_PATH_PROTOCOL_GUID,
                controller_device_path as *mut c_void,
            );
        }

        let ata_pass_thru =
            ata_pass_thru::create_ata_pass_thru_protocol(controller_index, pci_addr);
        publish(
            controller_handle,
            &ATA_PASS_THRU_GUID,
            ata_pass_thru,
            ata_pass_thru::discard_unpublished,
        );

        for port_index in 0..num_ports {
            let Some((port_num, device_type)) =
                ahci::with_controller(controller_index, |controller| {
                    controller
                        .get_port(port_index)
                        .map(|port| (port.port_num, port.device_type))
                })
                .flatten()
            else {
                continue;
            };

            if device_type != ahci::DeviceType::Sata {
                continue;
            }

            let device_handle = match boot_services::create_handle() {
                Some(h) => h,
                None => {
                    log::error!("Failed to create handle for AHCI port {}", port_num);
                    continue;
                }
            };

            let device_path_ptr = device_path::create_sata_device_path(pci_addr, port_num as u16);
            if !device_path_ptr.is_null() {
                boot_services::install_protocol(
                    device_handle,
                    &device_path::DEVICE_PATH_PROTOCOL_GUID,
                    device_path_ptr as *mut c_void,
                );
            }

            let storage_security =
                storage_security::create_storage_security_protocol(StorageId::Ahci {
                    controller_id: controller_index,
                    port: port_index,
                });
            publish(
                device_handle,
                &STORAGE_SECURITY_COMMAND_GUID,
                storage_security,
                storage_security::discard_unpublished,
            );
        }
    }
}

pub(crate) fn update_usb_pass_thru() {
    log::info!("Scanning for USB mass storage devices...");
    let devices = usb::mass_storage::attachments();
    if devices.is_empty() {
        log::info!("No USB mass storage devices found for pass-through protocols");
    }
    let mut published = storage_security::disk_handles();
    published.retain(|&(handle, disk)| {
        let StorageId::Usb {
            controller_id,
            device_addr,
            attachment_id,
        } = disk
        else {
            return false;
        };
        if devices.contains(&(controller_id, device_addr, attachment_id)) {
            return true;
        }
        let mut guids = crate::boot::BLOCK_DEVICE_GUIDS.to_vec();
        guids.extend([
            EXT_SCSI_PASS_THRU_GUID,
            STORAGE_SECURITY_COMMAND_GUID,
            device_path::DEVICE_PATH_PROTOCOL_GUID,
        ]);
        let status = boot_services::uninstall_protocols(handle, &guids);
        log::info!("Withdrew handle {handle:?} of a removed USB disk: {status:?}");
        false
    });
    for (controller_index, device_addr, attachment_id) in devices {
        let storage = StorageId::Usb {
            controller_id: controller_index,
            device_addr,
            attachment_id,
        };
        if !published.iter().any(|&(_, disk)| disk == storage) {
            init_usb_device_pass_thru(controller_index, device_addr, attachment_id);
        }
    }
}

fn init_usb_device_pass_thru(
    controller_index: usize,
    device_addr: u8,
    attachment_id: core::num::NonZeroU64,
) {
    let Some(pci_address) =
        usb::with_controller(controller_index, |controller| controller.pci_address())
    else {
        log::error!("USB controller {} not found", controller_index);
        return;
    };

    let storage = StorageId::Usb {
        controller_id: controller_index,
        device_addr,
        attachment_id,
    };

    log::info!(
        "Installing USB SCSI pass-through protocols for device {} on controller {}",
        device_addr,
        controller_index
    );

    let device_handle = match boot_services::create_handle() {
        Some(h) => h,
        None => {
            log::error!("Failed to create handle for USB mass storage device");
            return;
        }
    };

    let device_path_ptr = DevicePathInfo::for_disk(storage, Some(pci_address))
        .map_or(core::ptr::null_mut(), |info| {
            device_path::create_disk_device_path(&info)
        });
    if !device_path_ptr.is_null() {
        boot_services::install_protocol(
            device_handle,
            &device_path::DEVICE_PATH_PROTOCOL_GUID,
            device_path_ptr as *mut c_void,
        );
    }

    let scsi_pass_thru = scsi_pass_thru::create_scsi_pass_thru_protocol(
        controller_index,
        device_addr,
        attachment_id,
        pci_address,
    );
    publish(
        device_handle,
        &EXT_SCSI_PASS_THRU_GUID,
        scsi_pass_thru,
        scsi_pass_thru::discard_unpublished,
    );

    let storage_security = storage_security::create_storage_security_protocol(storage);
    publish(
        device_handle,
        &STORAGE_SECURITY_COMMAND_GUID,
        storage_security,
        storage_security::discard_unpublished,
    );
}
