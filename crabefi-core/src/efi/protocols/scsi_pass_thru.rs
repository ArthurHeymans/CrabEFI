use alloc::vec::Vec;
use core::ffi::c_void;
use core::num::NonZeroU64;

use r_efi::efi::{Event, Guid, Status};
use r_efi::protocols::device_path::Protocol as DevicePathProtocol;
use zerocopy::IntoBytes;

use crate::drivers::pci::PciAddress;
use crate::drivers::usb::{self, mass_storage::MassStorageError};
use crate::efi::protocols::device_path_nodes::ScsiNode;
use crate::efi::protocols::device_path_utilities;
use crate::efi::protocols::device_path_view::Node;
use crate::efi::utils::allocate_protocol_value_with_log;

pub const EXT_SCSI_PASS_THRU_GUID: Guid = Guid::from_fields(
    0x143b7632,
    0xb81b,
    0x4cb7,
    0xab,
    0xd3,
    &[0xb6, 0x25, 0xa5, 0xb9, 0xbf, 0xfe],
);

pub const ATTRIBUTES_PHYSICAL: u32 = 0x0001;
pub const ATTRIBUTES_LOGICAL: u32 = 0x0002;
pub const ATTRIBUTES_NONBLOCKIO: u32 = 0x0004;

pub const DATA_DIRECTION_READ: u8 = 0;
pub const DATA_DIRECTION_WRITE: u8 = 1;
pub const DATA_DIRECTION_BIDIRECTIONAL: u8 = 2;

pub const HOST_ADAPTER_OK: u8 = 0x00;
pub const HOST_ADAPTER_TIMEOUT_COMMAND: u8 = 0x09;
pub const HOST_ADAPTER_OTHER: u8 = 0x7F;

pub const TARGET_GOOD: u8 = 0x00;
pub const TARGET_CHECK_CONDITION: u8 = 0x02;
pub const TARGET_COMMAND_TERMINATED: u8 = 0x22;

pub const TARGET_MAX_BYTES: usize = 16;

const SCSI_REQUEST_SENSE: u8 = 0x03;

const MAX_CDB_LENGTH: u8 = 16;

#[repr(C)]
pub struct ExtScsiPassThruMode {
    pub adapter_id: u32,
    pub attributes: u32,
    pub io_align: u32,
}

#[repr(C)]
pub struct ExtScsiPassThruScsiRequestPacket {
    pub timeout: u64,
    pub in_data_buffer: *mut c_void,
    pub out_data_buffer: *mut c_void,
    pub sense_data: *mut c_void,
    pub cdb: *mut c_void,
    pub in_transfer_length: u32,
    pub out_transfer_length: u32,
    pub cdb_length: u8,
    pub data_direction: u8,
    pub host_adapter_status: u8,
    pub target_status: u8,
    pub sense_data_length: u8,
}

#[repr(C)]
pub struct ExtScsiPassThruProtocol {
    pub mode: *mut ExtScsiPassThruMode,
    pub pass_thru: extern "efiapi" fn(
        this: *mut ExtScsiPassThruProtocol,
        target: *mut u8,
        lun: u64,
        packet: *mut ExtScsiPassThruScsiRequestPacket,
        event: Event,
    ) -> Status,
    pub get_next_target_lun: extern "efiapi" fn(
        this: *mut ExtScsiPassThruProtocol,
        target: *mut *mut u8,
        lun: *mut u64,
    ) -> Status,
    pub build_device_path: extern "efiapi" fn(
        this: *mut ExtScsiPassThruProtocol,
        target: *mut u8,
        lun: u64,
        device_path: *mut *mut DevicePathProtocol,
    ) -> Status,
    pub get_target_lun: extern "efiapi" fn(
        this: *mut ExtScsiPassThruProtocol,
        device_path: *mut DevicePathProtocol,
        target: *mut *mut u8,
        lun: *mut u64,
    ) -> Status,
    pub reset_channel: extern "efiapi" fn(this: *mut ExtScsiPassThruProtocol) -> Status,
    pub reset_target_lun:
        extern "efiapi" fn(this: *mut ExtScsiPassThruProtocol, target: *mut u8, lun: u64) -> Status,
    pub get_next_target:
        extern "efiapi" fn(this: *mut ExtScsiPassThruProtocol, target: *mut *mut u8) -> Status,
}

#[derive(Clone, Copy)]
struct ScsiPassThruContext {
    controller_index: usize,
    device_addr: u8,
    attachment_id: NonZeroU64,
}

use super::instance::Registry;

static INSTANCES: Registry<ExtScsiPassThruProtocol, ScsiPassThruContext> = Registry::new();

fn get_context(protocol: *mut ExtScsiPassThruProtocol) -> Option<ScsiPassThruContext> {
    INSTANCES.get(protocol)
}

extern "efiapi" fn scsi_pass_thru(
    this: *mut ExtScsiPassThruProtocol,
    target: *mut u8,
    lun: u64,
    packet: *mut ExtScsiPassThruScsiRequestPacket,
    _event: Event,
) -> Status {
    if this.is_null() || target.is_null() || packet.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("ScsiPassThru.PassThru: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    let packet = unsafe { &mut *packet };

    if packet.cdb.is_null() || !(1..=MAX_CDB_LENGTH).contains(&packet.cdb_length) {
        return Status::INVALID_PARAMETER;
    }

    // SAFETY: the caller passes a complete target ID, checked non-null above.
    if !unsafe { is_the_disk(target, lun) } {
        return Status::INVALID_PARAMETER;
    }

    let mut cdb = [0; MAX_CDB_LENGTH as usize];
    let cdb = &mut cdb[..usize::from(packet.cdb_length)];
    // SAFETY: the caller provides a CDB of `cdb_length` bytes.
    unsafe { core::ptr::copy_nonoverlapping(packet.cdb.cast::<u8>(), cdb.as_mut_ptr(), cdb.len()) };
    log::debug!("ScsiPassThru.PassThru: cdb={cdb:02x?}");

    usb::mass_storage::with_device(
        ctx.controller_index,
        ctx.device_addr,
        ctx.attachment_id,
        |device, controller| execute(device, controller, cdb, packet),
    )
    .unwrap_or_else(|| {
        packet.host_adapter_status = HOST_ADAPTER_OTHER;
        Status::NO_MEDIA
    })
}

fn execute(
    device: &mut usb::UsbMassStorage,
    controller: &mut dyn usb::UsbController,
    cdb: &[u8],
    packet: &mut ExtScsiPassThruScsiRequestPacket,
) -> Status {
    let is_read = packet.data_direction == DATA_DIRECTION_READ;
    let (buffer, length) = match packet.data_direction {
        DATA_DIRECTION_READ => (packet.in_data_buffer, &mut packet.in_transfer_length),
        DATA_DIRECTION_WRITE => (packet.out_data_buffer, &mut packet.out_transfer_length),
        direction => {
            log::warn!("ScsiPassThru: unsupported data direction {direction}");
            return Status::UNSUPPORTED;
        }
    };
    let buffer = buffer.cast::<u8>();
    let len = *length as usize;
    if len > controller.max_bulk_transfer_size() {
        *length = controller.max_bulk_transfer_size() as u32;
        return Status::BAD_BUFFER_SIZE;
    }
    if len > 0 && buffer.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let mut data = Vec::new();
    if data.try_reserve_exact(len).is_err() {
        return Status::OUT_OF_RESOURCES;
    }
    data.resize(len, 0u8);
    if !is_read && len > 0 {
        // SAFETY: the caller provides `len` bytes of data, and `data` has room.
        unsafe { core::ptr::copy_nonoverlapping(buffer, data.as_mut_ptr(), len) };
    }
    let transfer = (len > 0).then_some(data.as_mut_slice());
    let result = device.execute_scsi_command(controller, cdb, transfer, is_read);
    let transferred = result.as_ref().map_or(0, |&transferred| transferred);
    *length = transferred as u32;
    if is_read && transferred > 0 {
        // SAFETY: the caller provides a buffer of `len` bytes, and no more than
        // that was transferred.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), buffer, transferred) };
    }

    let sense_capacity = core::mem::take(&mut packet.sense_data_length);
    (packet.host_adapter_status, packet.target_status) = (HOST_ADAPTER_OK, TARGET_GOOD);
    match result {
        Ok(_) => Status::SUCCESS,
        Err(MassStorageError::CommandFailed) => {
            packet.target_status = TARGET_CHECK_CONDITION;
            if !packet.sense_data.is_null() {
                let mut sense = [0; u8::MAX as usize];
                let sense = &mut sense[..usize::from(sense_capacity)];
                let received = request_sense(device, controller, sense);
                // SAFETY: the caller provides `sense_capacity` bytes for it.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        sense.as_ptr(),
                        packet.sense_data.cast::<u8>(),
                        usize::from(received),
                    )
                };
                packet.sense_data_length = received;
            }
            Status::DEVICE_ERROR
        }
        Err(MassStorageError::Usb(usb::UsbError::Timeout)) => {
            packet.host_adapter_status = HOST_ADAPTER_TIMEOUT_COMMAND;
            Status::TIMEOUT
        }
        Err(error) => {
            log::debug!("ScsiPassThru: command failed: {error:?}");
            packet.host_adapter_status = HOST_ADAPTER_OTHER;
            Status::DEVICE_ERROR
        }
    }
}

fn request_sense(
    device: &mut usb::UsbMassStorage,
    controller: &mut dyn usb::UsbController,
    sense: &mut [u8],
) -> u8 {
    let Ok(capacity @ 1..) = u8::try_from(sense.len()) else {
        return 0;
    };
    let cdb = [SCSI_REQUEST_SENSE, 0, 0, 0, capacity, 0];
    device
        .execute_scsi_command(controller, &cdb, Some(sense), true)
        .map_or(0, |received| received as u8)
}

fn check_attached(this: *mut ExtScsiPassThruProtocol) -> Result<(), Status> {
    let ctx = get_context(this).ok_or(Status::INVALID_PARAMETER)?;
    let disk = (ctx.controller_index, ctx.device_addr, ctx.attachment_id);
    if usb::mass_storage::attachments().contains(&disk) {
        Ok(())
    } else {
        Err(Status::NOT_FOUND)
    }
}

/// # Safety
/// `target` must be null or point to a target ID of `TARGET_MAX_BYTES` bytes.
unsafe fn next_target(target: *mut u8) -> Status {
    if target.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: forwarded from the caller.
    let target = unsafe { &mut *target.cast::<[u8; TARGET_MAX_BYTES]>() };
    match *target {
        [0xff, ..] if target.iter().all(|&byte| byte == 0xff) => {
            target.fill(0);
            Status::SUCCESS
        }
        [0, ..] if target.iter().all(|&byte| byte == 0) => Status::NOT_FOUND,
        _ => Status::INVALID_PARAMETER,
    }
}

extern "efiapi" fn scsi_get_next_target_lun(
    this: *mut ExtScsiPassThruProtocol,
    target: *mut *mut u8,
    lun: *mut u64,
) -> Status {
    if this.is_null() || target.is_null() || lun.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if let Err(status) = check_attached(this) {
        return status;
    }
    // SAFETY: `target` was checked, and points to the caller's target ID.
    let status = unsafe { next_target(*target) };
    if status == Status::SUCCESS {
        // SAFETY: `lun` was checked non-null.
        unsafe { *lun = 0 };
    }
    status
}

/// # Safety
/// `target` must point to a target ID of `TARGET_MAX_BYTES` bytes.
unsafe fn is_the_disk(target: *const u8, lun: u64) -> bool {
    // SAFETY: forwarded from the caller.
    let target = unsafe { core::slice::from_raw_parts(target, TARGET_MAX_BYTES) };
    lun == 0 && target.iter().all(|&byte| byte == 0)
}

extern "efiapi" fn scsi_build_device_path(
    this: *mut ExtScsiPassThruProtocol,
    target: *mut u8,
    lun: u64,
    device_path: *mut *mut DevicePathProtocol,
) -> Status {
    if this.is_null() || target.is_null() || device_path.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // SAFETY: the caller passes a complete target ID, checked non-null above.
    if !unsafe { is_the_disk(target, lun) } {
        return Status::NOT_FOUND;
    }

    if let Err(status) = check_attached(this) {
        return status;
    }

    let node = device_path_utilities::publish(ScsiNode::new(0, 0).as_bytes());
    if node.is_null() {
        return Status::OUT_OF_RESOURCES;
    }

    unsafe { *device_path = node };
    Status::SUCCESS
}

extern "efiapi" fn scsi_get_target_lun(
    this: *mut ExtScsiPassThruProtocol,
    device_path: *mut DevicePathProtocol,
    target: *mut *mut u8,
    lun: *mut u64,
) -> Status {
    if this.is_null() || device_path.is_null() || target.is_null() || lun.is_null() {
        return Status::INVALID_PARAMETER;
    }

    if let Err(status) = check_attached(this) {
        return status;
    }
    // SAFETY: `target` was checked, and points to the caller's target ID.
    if unsafe { *target }.is_null() {
        return Status::INVALID_PARAMETER;
    }

    // SAFETY: the caller passes a complete node, checked non-null above.
    let node = unsafe { Node::from_raw(device_path) }.and_then(Node::get_exact::<ScsiNode>);
    let Some(node) = node else {
        return Status::UNSUPPORTED;
    };
    if (node.target.get(), node.lun.get()) != (0, 0) {
        return Status::NOT_FOUND;
    }

    unsafe {
        core::ptr::write_bytes(*target, 0, TARGET_MAX_BYTES);
        *lun = 0;
    }
    Status::SUCCESS
}

extern "efiapi" fn scsi_reset_channel(this: *mut ExtScsiPassThruProtocol) -> Status {
    if this.is_null() {
        return Status::INVALID_PARAMETER;
    }
    Status::UNSUPPORTED
}

extern "efiapi" fn scsi_reset_target_lun(
    this: *mut ExtScsiPassThruProtocol,
    target: *mut u8,
    _lun: u64,
) -> Status {
    if this.is_null() || target.is_null() {
        return Status::INVALID_PARAMETER;
    }
    Status::UNSUPPORTED
}

extern "efiapi" fn scsi_get_next_target(
    this: *mut ExtScsiPassThruProtocol,
    target: *mut *mut u8,
) -> Status {
    if this.is_null() || target.is_null() {
        return Status::INVALID_PARAMETER;
    }
    if let Err(status) = check_attached(this) {
        return status;
    }
    // SAFETY: `target` was checked, and points to the caller's target ID.
    unsafe { next_target(*target) }
}

pub(super) fn discard_unpublished(protocol: *mut ExtScsiPassThruProtocol) {
    INSTANCES.remove_with(protocol, |protocol, _| {
        let _ = crate::efi::allocator::free_pool(protocol.mode as *mut u8);
    });
}

pub fn create_scsi_pass_thru_protocol(
    controller_index: usize,
    device_addr: u8,
    attachment_id: NonZeroU64,
    pci_address: PciAddress,
) -> *mut ExtScsiPassThruProtocol {
    let mode_ptr = allocate_protocol_value_with_log(
        "ExtScsiPassThruMode",
        ExtScsiPassThruMode {
            adapter_id: u32::MAX,
            attributes: ATTRIBUTES_PHYSICAL | ATTRIBUTES_LOGICAL,
            io_align: 4,
        },
    );

    if mode_ptr.is_null() {
        return core::ptr::null_mut();
    }

    let protocol_ptr = INSTANCES.allocate(
        "ExtScsiPassThruProtocol",
        ScsiPassThruContext {
            controller_index,
            device_addr,
            attachment_id,
        },
        ExtScsiPassThruProtocol {
            mode: mode_ptr,
            pass_thru: scsi_pass_thru,
            get_next_target_lun: scsi_get_next_target_lun,
            build_device_path: scsi_build_device_path,
            get_target_lun: scsi_get_target_lun,
            reset_channel: scsi_reset_channel,
            reset_target_lun: scsi_reset_target_lun,
            get_next_target: scsi_get_next_target,
        },
    );
    if protocol_ptr.is_null() {
        crate::efi::allocator::free_pool(mode_ptr.cast());
        return core::ptr::null_mut();
    }

    log::info!(
        "ScsiPassThru: created protocol for USB device {} on controller {} ({})",
        device_addr,
        controller_index,
        pci_address
    );

    protocol_ptr
}
