use core::ffi::c_void;

use r_efi::efi::{Event, Guid, Status};
use r_efi::protocols::device_path::Protocol as DevicePathProtocol;
use zerocopy::IntoBytes;

use crate::drivers::nvme;
use crate::drivers::pci::PciAddress;
use crate::efi::protocols::device_path_nodes::NvmeNode;
use crate::efi::protocols::device_path_utilities;
use crate::efi::protocols::device_path_view::Node;
use crate::efi::utils::allocate_protocol_value_with_log;

pub const NVM_EXPRESS_PASS_THRU_GUID: Guid = Guid::from_fields(
    0x52c78312,
    0x8edc,
    0x4233,
    0x98,
    0xf2,
    &[0x1a, 0x1a, 0xa5, 0xe3, 0x88, 0xa5],
);

pub const ATTRIBUTES_PHYSICAL: u32 = 0x0001;
pub const ATTRIBUTES_LOGICAL: u32 = 0x0002;
pub const ATTRIBUTES_NONBLOCKIO: u32 = 0x0004;
pub const ATTRIBUTES_CMD_SET_NVM: u32 = 0x0008;

pub const NVME_ADMIN_QUEUE: u8 = 0x00;
pub const NVME_IO_QUEUE: u8 = 0x01;

const SECURITY_SEND: u8 = 0x81;
const SECURITY_RECEIVE: u8 = 0x82;

const CDW11_VALID: u8 = 0x08;

#[repr(C)]
pub struct NvmExpressPassThruMode {
    pub attributes: u32,
    pub io_align: u32,
    /// NVMe version (from VS register)
    pub nvme_version: u32,
}

#[repr(C)]
pub struct NvmExpressCommand {
    /// Command Dword 0: Opcode[7:0], Fused[9:8], Reserved[15:10], CID[31:16]
    pub cdw0: u32,
    pub flags: u8,
    pub _reserved: [u8; 3],
    pub nsid: u32,
    pub cdw2: u32,
    pub cdw3: u32,
    pub cdw10: u32,
    pub cdw11: u32,
    pub cdw12: u32,
    pub cdw13: u32,
    pub cdw14: u32,
    pub cdw15: u32,
}

#[repr(C)]
pub struct NvmExpressCompletion {
    pub dw0: u32,
    pub dw1: u32,
    /// Dword 2 - SQ Head Pointer[15:0], SQ Identifier[31:16]
    pub dw2: u32,
    /// Dword 3 - CID[15:0], Phase[16], Status[31:17]
    pub dw3: u32,
}

#[repr(C)]
pub struct NvmExpressPassThruCommandPacket {
    pub command_timeout: u64,
    pub transfer_buffer: *mut c_void,
    pub transfer_length: u32,
    pub metadata_buffer: *mut c_void,
    pub metadata_length: u32,
    pub queue_type: u8,
    pub _reserved: [u8; 3],
    pub nvme_cmd: *mut NvmExpressCommand,
    pub nvme_completion: *mut NvmExpressCompletion,
}

#[repr(C)]
pub struct NvmExpressPassThruProtocol {
    pub mode: *mut NvmExpressPassThruMode,
    pub pass_thru: extern "efiapi" fn(
        this: *mut NvmExpressPassThruProtocol,
        namespace_id: u32,
        packet: *mut NvmExpressPassThruCommandPacket,
        event: Event,
    ) -> Status,
    pub get_next_namespace:
        extern "efiapi" fn(this: *mut NvmExpressPassThruProtocol, namespace_id: *mut u32) -> Status,
    pub build_device_path: extern "efiapi" fn(
        this: *mut NvmExpressPassThruProtocol,
        namespace_id: u32,
        device_path: *mut *mut DevicePathProtocol,
    ) -> Status,
    pub get_namespace: extern "efiapi" fn(
        this: *mut NvmExpressPassThruProtocol,
        device_path: *mut DevicePathProtocol,
        namespace_id: *mut u32,
    ) -> Status,
}

#[derive(Clone, Copy)]
struct NvmePassThruContext {
    controller_index: usize,
}

use super::instance::Registry;

static INSTANCES: Registry<NvmExpressPassThruProtocol, NvmePassThruContext> = Registry::new();

fn get_context(protocol: *mut NvmExpressPassThruProtocol) -> Option<NvmePassThruContext> {
    INSTANCES.get(protocol)
}

extern "efiapi" fn nvme_pass_thru(
    this: *mut NvmExpressPassThruProtocol,
    namespace_id: u32,
    packet: *mut NvmExpressPassThruCommandPacket,
    _event: Event,
) -> Status {
    if this.is_null() || packet.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("NvmePassThru.PassThru: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    let packet = unsafe { &mut *packet };

    if packet.nvme_cmd.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let cmd = unsafe { &*packet.nvme_cmd };
    let opcode = (cmd.cdw0 & 0xFF) as u8;
    log::debug!(
        "NvmePassThru.PassThru: nsid={}, opcode={:#x}, queue_type={}",
        namespace_id,
        opcode,
        packet.queue_type
    );

    let receive = match (packet.queue_type, opcode) {
        (NVME_ADMIN_QUEUE, SECURITY_RECEIVE) => true,
        (NVME_ADMIN_QUEUE, SECURITY_SEND) => false,
        (NVME_ADMIN_QUEUE | NVME_IO_QUEUE, _) => {
            log::warn!("NvmePassThru: unsupported opcode {:#x}", opcode);
            return Status::UNSUPPORTED;
        }
        _ => return Status::INVALID_PARAMETER,
    };

    let length = if cmd.flags & CDW11_VALID != 0 {
        cmd.cdw11
    } else {
        packet.transfer_length
    };
    if length > packet.transfer_length || (length != 0 && packet.transfer_buffer.is_null()) {
        return Status::INVALID_PARAMETER;
    }
    let data = if length == 0 {
        core::ptr::NonNull::dangling().as_ptr()
    } else {
        packet.transfer_buffer as *mut u8
    };

    let result = nvme::with_controller(ctx.controller_index, |controller| {
        if receive {
            // SAFETY: the caller owns a writable buffer of at least this size.
            let buffer = unsafe { core::slice::from_raw_parts_mut(data, length as usize) };
            controller
                .security_receive(namespace_id, cmd.cdw10, buffer)
                .map(|_| ())
        } else {
            // SAFETY: the caller owns a buffer of at least this size, which may
            // be read-only.
            let buffer = unsafe { core::slice::from_raw_parts(data, length as usize) };
            controller.security_send(namespace_id, cmd.cdw10, buffer)
        }
    });
    match result {
        Some(Ok(())) => {}
        Some(Err(_)) => return Status::DEVICE_ERROR,
        None => {
            log::error!("NvmePassThru.PassThru: controller not found");
            return Status::DEVICE_ERROR;
        }
    }

    packet.transfer_length = length;
    if !packet.nvme_completion.is_null() {
        // SAFETY: the caller owns this output.
        unsafe {
            *packet.nvme_completion = NvmExpressCompletion {
                dw0: 0,
                dw1: 0,
                dw2: 0,
                dw3: 0,
            };
        }
    }
    Status::SUCCESS
}

extern "efiapi" fn nvme_get_next_namespace(
    this: *mut NvmExpressPassThruProtocol,
    namespace_id: *mut u32,
) -> Status {
    if this.is_null() || namespace_id.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("NvmePassThru.GetNextNamespace: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    nvme::with_controller(ctx.controller_index, |controller| {
        let namespaces = controller.namespaces();
        let current_nsid = unsafe { *namespace_id };

        log::debug!(
            "NvmePassThru.GetNextNamespace: current={:#x}, total={}",
            current_nsid,
            namespaces.len()
        );

        if current_nsid == 0xFFFFFFFF {
            if let Some(ns) = namespaces.first() {
                unsafe { *namespace_id = ns.nsid };
                return Status::SUCCESS;
            }
            return Status::NOT_FOUND;
        }

        for (i, ns) in namespaces.iter().enumerate() {
            if ns.nsid == current_nsid {
                if let Some(next) = namespaces.get(i + 1) {
                    unsafe { *namespace_id = next.nsid };
                    return Status::SUCCESS;
                }
                return Status::NOT_FOUND;
            }
        }

        Status::NOT_FOUND
    })
    .unwrap_or(Status::DEVICE_ERROR)
}

fn has_namespace(ctx: &NvmePassThruContext, nsid: u32) -> bool {
    nvme::with_controller(ctx.controller_index, |controller| {
        controller.get_namespace(nsid).is_some()
    })
    .unwrap_or(false)
}

extern "efiapi" fn nvme_build_device_path(
    this: *mut NvmExpressPassThruProtocol,
    namespace_id: u32,
    device_path: *mut *mut DevicePathProtocol,
) -> Status {
    if this.is_null() || device_path.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("NvmePassThru.BuildDevicePath: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    log::debug!("NvmePassThru.BuildDevicePath: nsid={}", namespace_id);

    if !has_namespace(&ctx, namespace_id) {
        return Status::NOT_FOUND;
    }
    let node = device_path_utilities::publish(NvmeNode::new(namespace_id, [0; 8]).as_bytes());
    if node.is_null() {
        return Status::OUT_OF_RESOURCES;
    }

    unsafe { *device_path = node };
    Status::SUCCESS
}

extern "efiapi" fn nvme_get_namespace(
    this: *mut NvmExpressPassThruProtocol,
    device_path: *mut DevicePathProtocol,
    namespace_id: *mut u32,
) -> Status {
    if this.is_null() || device_path.is_null() || namespace_id.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let Some(ctx) = get_context(this) else {
        log::error!("NvmePassThru.GetNamespace: unknown protocol instance");
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller passes a complete node, checked non-null above.
    let node = unsafe { Node::from_raw(device_path) }.and_then(Node::get_exact::<NvmeNode>);
    let Some(node) = node else {
        return Status::UNSUPPORTED;
    };
    let nsid = node.namespace_id.get();
    if !has_namespace(&ctx, nsid) {
        return Status::NOT_FOUND;
    }
    unsafe { *namespace_id = nsid };
    Status::SUCCESS
}

pub(super) fn discard_unpublished(protocol: *mut NvmExpressPassThruProtocol) {
    INSTANCES.remove_with(protocol, |protocol, _| {
        let _ = crate::efi::allocator::free_pool(protocol.mode as *mut u8);
    });
}

pub fn create_nvme_pass_thru_protocol(
    controller_index: usize,
    pci: PciAddress,
) -> *mut NvmExpressPassThruProtocol {
    let nvme_version =
        match nvme::with_controller(controller_index, |controller| controller.nvme_version()) {
            Some(version) => version,
            None => {
                log::error!("NvmePassThru: controller {} not found", controller_index);
                return core::ptr::null_mut();
            }
        };

    let mode_ptr = allocate_protocol_value_with_log(
        "NvmExpressPassThruMode",
        NvmExpressPassThruMode {
            attributes: ATTRIBUTES_PHYSICAL | ATTRIBUTES_LOGICAL | ATTRIBUTES_CMD_SET_NVM,
            io_align: 4,
            nvme_version,
        },
    );

    if mode_ptr.is_null() {
        return core::ptr::null_mut();
    }

    let protocol_ptr = INSTANCES.allocate(
        "NvmExpressPassThruProtocol",
        NvmePassThruContext { controller_index },
        NvmExpressPassThruProtocol {
            mode: mode_ptr,
            pass_thru: nvme_pass_thru,
            get_next_namespace: nvme_get_next_namespace,
            build_device_path: nvme_build_device_path,
            get_namespace: nvme_get_namespace,
        },
    );
    if protocol_ptr.is_null() {
        crate::efi::allocator::free_pool(mode_ptr as *mut u8);
        return core::ptr::null_mut();
    }

    log::info!(
        "NvmePassThru: created protocol for controller {} ({}, NVMe version {:#x})",
        controller_index,
        pci,
        nvme_version
    );

    protocol_ptr
}
