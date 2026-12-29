use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{Guid, Handle, Status};

use crate::drivers::nvme::logic::security_cdw10;
use crate::drivers::storage::StorageId;
use crate::drivers::{ahci, nvme, usb};
use crate::efi::protocols::block_io::DISK_MEDIA_ID;
use crate::efi::tables::tables;

pub const STORAGE_SECURITY_COMMAND_GUID: Guid = Guid::from_fields(
    0xC88B0B6D,
    0x0DFC,
    0x49A7,
    0x9C,
    0xB4,
    &[0x49, 0x07, 0x4B, 0x4C, 0x3A, 0x78],
);

#[repr(C)]
pub struct StorageSecurityCommandProtocol {
    pub receive_data: extern "efiapi" fn(
        this: *mut StorageSecurityCommandProtocol,
        media_id: u32,
        timeout: u64,
        security_protocol_id: u8,
        security_protocol_specific: u16,
        payload_buffer_size: usize,
        payload_buffer: *mut c_void,
        payload_transfer_size: *mut usize,
    ) -> Status,

    pub send_data: extern "efiapi" fn(
        this: *mut StorageSecurityCommandProtocol,
        media_id: u32,
        timeout: u64,
        security_protocol_id: u8,
        security_protocol_specific: u16,
        payload_buffer_size: usize,
        payload_buffer: *const c_void,
    ) -> Status,
}

#[derive(Clone, Copy)]
struct StorageSecurityContext {
    storage_type: StorageId,
}

use super::instance::Registry;

static INSTANCES: Registry<StorageSecurityCommandProtocol, StorageSecurityContext> =
    Registry::new();

fn get_context(protocol: *mut StorageSecurityCommandProtocol) -> Option<StorageSecurityContext> {
    INSTANCES.get(protocol)
}

fn decode_sp_specific(raw: u16) -> u16 {
    raw.swap_bytes()
}

extern "efiapi" fn storage_security_receive_data(
    this: *mut StorageSecurityCommandProtocol,
    media_id: u32,
    _timeout: u64,
    security_protocol_id: u8,
    security_protocol_specific: u16,
    payload_buffer_size: usize,
    payload_buffer: *mut c_void,
    payload_transfer_size: *mut usize,
) -> Status {
    log::debug!(
        "StorageSecurity.ReceiveData(protocol={:#x}, sp_specific={:#x}, size={})",
        security_protocol_id,
        security_protocol_specific,
        payload_buffer_size
    );

    let sp_specific = decode_sp_specific(security_protocol_specific);

    let no_output = payload_buffer.is_null() || payload_transfer_size.is_null();
    if this.is_null() || (payload_buffer_size != 0 && no_output) {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("StorageSecurity.ReceiveData: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    if media_id != DISK_MEDIA_ID {
        log::debug!(
            "StorageSecurity.ReceiveData: media_id mismatch ({} vs {})",
            media_id,
            DISK_MEDIA_ID
        );
        return Status::MEDIA_CHANGED;
    }

    let buffer = if payload_buffer_size == 0 {
        &mut []
    } else {
        // SAFETY: the caller owns a buffer of this size, and it is not null.
        unsafe { core::slice::from_raw_parts_mut(payload_buffer as *mut u8, payload_buffer_size) }
    };

    let result = match ctx.storage_type {
        StorageId::Nvme {
            controller_id,
            nsid,
        } => nvme_security_receive(
            controller_id,
            nsid,
            security_protocol_id,
            sp_specific,
            buffer,
        ),
        StorageId::Ahci {
            controller_id,
            port,
        } => ahci_security_receive(
            controller_id,
            port,
            security_protocol_id,
            sp_specific,
            buffer,
        ),
        StorageId::Usb {
            controller_id,
            device_addr,
            attachment_id,
        } => usb_security_receive(
            controller_id,
            device_addr,
            attachment_id,
            security_protocol_id,
            sp_specific,
            buffer,
        ),
        StorageId::Sdhci { .. } => {
            log::warn!("StorageSecurity: SDHCI security commands not supported");
            return Status::UNSUPPORTED;
        }
        StorageId::Virtio { .. } => {
            log::warn!("StorageSecurity: VirtIO security commands not supported");
            return Status::UNSUPPORTED;
        }
        StorageId::Platform { .. } => {
            log::warn!("StorageSecurity: Platform device security commands not supported");
            return Status::UNSUPPORTED;
        }
    };

    match result {
        Ok(bytes_transferred) => {
            if !payload_transfer_size.is_null() {
                // SAFETY: the caller owns this output.
                unsafe { *payload_transfer_size = bytes_transferred };
            }
            log::debug!(
                "StorageSecurity.ReceiveData: transferred {} bytes",
                bytes_transferred
            );
            Status::SUCCESS
        }
        Err(e) => {
            log::error!("StorageSecurity.ReceiveData: failed: {:?}", e);
            Status::DEVICE_ERROR
        }
    }
}

extern "efiapi" fn storage_security_send_data(
    this: *mut StorageSecurityCommandProtocol,
    media_id: u32,
    _timeout: u64,
    security_protocol_id: u8,
    security_protocol_specific: u16,
    payload_buffer_size: usize,
    payload_buffer: *const c_void,
) -> Status {
    log::debug!(
        "StorageSecurity.SendData(protocol={:#x}, sp_specific={:#x}, size={})",
        security_protocol_id,
        security_protocol_specific,
        payload_buffer_size
    );

    let sp_specific = decode_sp_specific(security_protocol_specific);

    if this.is_null() || (payload_buffer_size != 0 && payload_buffer.is_null()) {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("StorageSecurity.SendData: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    if media_id != DISK_MEDIA_ID {
        log::debug!(
            "StorageSecurity.SendData: media_id mismatch ({} vs {})",
            media_id,
            DISK_MEDIA_ID
        );
        return Status::MEDIA_CHANGED;
    }

    let buffer = if payload_buffer_size == 0 {
        &[]
    } else {
        // SAFETY: the caller owns a buffer of this size, and it is not null.
        unsafe { core::slice::from_raw_parts(payload_buffer as *const u8, payload_buffer_size) }
    };

    let result = match ctx.storage_type {
        StorageId::Nvme {
            controller_id,
            nsid,
        } => nvme_security_send(
            controller_id,
            nsid,
            security_protocol_id,
            sp_specific,
            buffer,
        ),
        StorageId::Ahci {
            controller_id,
            port,
        } => ahci_security_send(
            controller_id,
            port,
            security_protocol_id,
            sp_specific,
            buffer,
        ),
        StorageId::Usb {
            controller_id,
            device_addr,
            attachment_id,
        } => usb_security_send(
            controller_id,
            device_addr,
            attachment_id,
            security_protocol_id,
            sp_specific,
            buffer,
        ),
        StorageId::Sdhci { .. } => {
            log::warn!("StorageSecurity: SDHCI security commands not supported");
            return Status::UNSUPPORTED;
        }
        StorageId::Virtio { .. } => {
            log::warn!("StorageSecurity: VirtIO security commands not supported");
            return Status::UNSUPPORTED;
        }
        StorageId::Platform { .. } => {
            log::warn!("StorageSecurity: Platform device security commands not supported");
            return Status::UNSUPPORTED;
        }
    };

    match result {
        Ok(()) => {
            log::debug!("StorageSecurity.SendData: success");
            Status::SUCCESS
        }
        Err(e) => {
            log::error!("StorageSecurity.SendData: failed: {:?}", e);
            Status::DEVICE_ERROR
        }
    }
}

/// NVMe Security Receive (admin opcode 0x82)
fn nvme_security_receive(
    controller_index: usize,
    nsid: u32,
    protocol_id: u8,
    sp_specific: u16,
    buffer: &mut [u8],
) -> Result<usize, &'static str> {
    nvme::with_controller(controller_index, |controller| {
        controller
            .security_receive(nsid, security_cdw10(protocol_id, sp_specific), buffer)
            .map_err(|_| "NVMe security receive failed")
    })
    .ok_or("NVMe controller not found")?
}

/// NVMe Security Send (admin opcode 0x81)
fn nvme_security_send(
    controller_index: usize,
    nsid: u32,
    protocol_id: u8,
    sp_specific: u16,
    buffer: &[u8],
) -> Result<(), &'static str> {
    nvme::with_controller(controller_index, |controller| {
        controller
            .security_send(nsid, security_cdw10(protocol_id, sp_specific), buffer)
            .map_err(|_| "NVMe security send failed")
    })
    .ok_or("NVMe controller not found")?
}

/// AHCI TRUSTED RECEIVE (ATA command 0x5C), or TRUSTED NON-DATA (0x5B) without data
fn ahci_security_receive(
    controller_index: usize,
    port: usize,
    protocol_id: u8,
    sp_specific: u16,
    buffer: &mut [u8],
) -> Result<usize, &'static str> {
    ahci::with_controller(controller_index, |controller| {
        if buffer.is_empty() {
            return controller
                .trusted_non_data(port, true, protocol_id, sp_specific)
                .map(|()| 0)
                .map_err(|_| "AHCI trusted non-data failed");
        }
        controller
            .trusted_receive(
                port,
                ahci::DataProtocol::Pio,
                protocol_id,
                sp_specific,
                buffer,
            )
            .map_err(|_| "AHCI trusted receive failed")
    })
    .ok_or("AHCI controller not found")?
}

/// AHCI TRUSTED SEND (ATA command 0x5E), or TRUSTED NON-DATA (0x5B) without data
fn ahci_security_send(
    controller_index: usize,
    port: usize,
    protocol_id: u8,
    sp_specific: u16,
    buffer: &[u8],
) -> Result<(), &'static str> {
    ahci::with_controller(controller_index, |controller| {
        if buffer.is_empty() {
            return controller
                .trusted_non_data(port, false, protocol_id, sp_specific)
                .map_err(|_| "AHCI trusted non-data failed");
        }
        controller
            .trusted_send(
                port,
                ahci::DataProtocol::Pio,
                protocol_id,
                sp_specific,
                buffer,
            )
            .map_err(|_| "AHCI trusted send failed")
    })
    .ok_or("AHCI controller not found")?
}

/// USB SCSI SECURITY PROTOCOL IN (opcode 0xA2)
fn usb_security_receive(
    controller_index: usize,
    device_addr: u8,
    attachment_id: core::num::NonZeroU64,
    protocol_id: u8,
    sp_specific: u16,
    buffer: &mut [u8],
) -> Result<usize, &'static str> {
    usb::mass_storage::with_device(
        controller_index,
        device_addr,
        attachment_id,
        |device, controller| {
            device
                .security_protocol_in(controller, protocol_id, sp_specific, buffer)
                .map_err(|_| "USB security protocol in failed")
        },
    )
    .ok_or("USB controller or mass storage device not available")?
}

/// USB SCSI SECURITY PROTOCOL OUT (opcode 0xB5)
fn usb_security_send(
    controller_index: usize,
    device_addr: u8,
    attachment_id: core::num::NonZeroU64,
    protocol_id: u8,
    sp_specific: u16,
    buffer: &[u8],
) -> Result<(), &'static str> {
    usb::mass_storage::with_device(
        controller_index,
        device_addr,
        attachment_id,
        |device, controller| {
            device
                .security_protocol_out(controller, protocol_id, sp_specific, buffer)
                .map_err(|_| "USB security protocol out failed")
        },
    )
    .ok_or("USB controller or mass storage device not available")?
}

pub(super) fn discard_unpublished(protocol: *mut StorageSecurityCommandProtocol) {
    INSTANCES.remove(protocol);
}

pub fn disk_handles() -> Vec<(Handle, StorageId)> {
    tables()
        .handles
        .iter()
        .filter_map(|entry| {
            let protocol = entry
                .protocols
                .iter()
                .find(|protocol| protocol.guid == STORAGE_SECURITY_COMMAND_GUID)?;
            let ctx = get_context(protocol.interface.cast())?;
            Some((entry.handle, ctx.storage_type))
        })
        .collect()
}

pub fn disk_handle(storage: StorageId) -> Option<Handle> {
    disk_handles()
        .into_iter()
        .find_map(|(handle, disk)| (disk == storage).then_some(handle))
}

pub fn create_storage_security_protocol(
    storage_type: StorageId,
) -> *mut StorageSecurityCommandProtocol {
    let protocol_ptr = INSTANCES.allocate(
        "StorageSecurityCommandProtocol",
        StorageSecurityContext { storage_type },
        StorageSecurityCommandProtocol {
            receive_data: storage_security_receive_data,
            send_data: storage_security_send_data,
        },
    );
    if protocol_ptr.is_null() {
        return core::ptr::null_mut();
    }

    log::info!(
        "StorageSecurity: created protocol (type={:?})",
        storage_type
    );

    protocol_ptr
}
