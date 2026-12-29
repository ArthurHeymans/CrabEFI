use core::ffi::c_void;

use r_efi::efi::{Event, Guid, Status};
use r_efi::protocols::device_path::Protocol as DevicePathProtocol;
use zerocopy::IntoBytes;

use crate::drivers::ahci::regs::{
    ATA_CMD_TRUSTED_NON_DATA, ATA_CMD_TRUSTED_RECEIVE, ATA_CMD_TRUSTED_RECEIVE_DMA,
    ATA_CMD_TRUSTED_SEND, ATA_CMD_TRUSTED_SEND_DMA,
};
use crate::drivers::ahci::{self, DataProtocol};
use crate::drivers::pci::PciAddress;
use crate::efi::protocols::device_path_nodes::SataNode;
use crate::efi::protocols::device_path_utilities;
use crate::efi::protocols::device_path_view::Node;
use crate::efi::utils::allocate_protocol_value_with_log;

pub const ATA_PASS_THRU_GUID: Guid = Guid::from_fields(
    0x1d3de7f0,
    0x0807,
    0x424f,
    0xaa,
    0x69,
    &[0x11, 0xa5, 0x4e, 0x19, 0xa4, 0x6f],
);

pub const ATTRIBUTES_PHYSICAL: u32 = 0x0001;
pub const ATTRIBUTES_LOGICAL: u32 = 0x0002;
pub const ATTRIBUTES_NONBLOCKIO: u32 = 0x0004;

pub const PROTOCOL_ATA_HARDWARE_RESET: u8 = 0x00;
pub const PROTOCOL_ATA_SOFTWARE_RESET: u8 = 0x01;
pub const PROTOCOL_ATA_NON_DATA: u8 = 0x02;
pub const PROTOCOL_PIO_DATA_IN: u8 = 0x04;
pub const PROTOCOL_PIO_DATA_OUT: u8 = 0x05;
pub const PROTOCOL_DMA: u8 = 0x06;
pub const PROTOCOL_DMA_QUEUED: u8 = 0x07;
pub const PROTOCOL_UDMA_DATA_IN: u8 = 0x0A;
pub const PROTOCOL_UDMA_DATA_OUT: u8 = 0x0B;
pub const PROTOCOL_FPDMA: u8 = 0x0C;

pub const ATA_LENGTH_BYTES: u8 = 0x80;
pub const ATA_LENGTH_MASK: u8 = 0x70;
pub const ATA_LENGTH_NO_DATA: u8 = 0x00;
pub const ATA_LENGTH_FEATURES: u8 = 0x10;
pub const ATA_LENGTH_SECTOR_COUNT: u8 = 0x20;
pub const ATA_LENGTH_TPSIU: u8 = 0x30;

#[repr(C)]
pub struct AtaPassThruMode {
    pub attributes: u32,
    pub io_align: u32,
}

#[repr(C)]
pub struct AtaCommandBlock {
    pub reserved1: [u8; 2],
    pub ata_command: u8,
    pub ata_features: u8,
    pub ata_sector_number: u8,
    pub ata_cylinder_low: u8,
    pub ata_cylinder_high: u8,
    pub ata_device_head: u8,
    pub ata_sector_number_exp: u8,
    pub ata_cylinder_low_exp: u8,
    pub ata_cylinder_high_exp: u8,
    pub ata_features_exp: u8,
    pub ata_sector_count: u8,
    pub ata_sector_count_exp: u8,
    pub reserved2: [u8; 6],
}

#[repr(C)]
pub struct AtaStatusBlock {
    pub reserved1: [u8; 2],
    pub ata_status: u8,
    pub ata_error: u8,
    pub ata_sector_number: u8,
    pub ata_cylinder_low: u8,
    pub ata_cylinder_high: u8,
    pub ata_device_head: u8,
    pub ata_sector_number_exp: u8,
    pub ata_cylinder_low_exp: u8,
    pub ata_cylinder_high_exp: u8,
    pub reserved2: u8,
    pub ata_sector_count: u8,
    pub ata_sector_count_exp: u8,
    pub reserved3: [u8; 6],
}

#[repr(C)]
pub struct AtaPassThruCommandPacket {
    pub asb: *mut AtaStatusBlock,
    pub acb: *mut AtaCommandBlock,
    pub timeout: u64,
    pub in_data_buffer: *mut c_void,
    pub out_data_buffer: *mut c_void,
    pub in_transfer_length: u32,
    pub out_transfer_length: u32,
    pub protocol: u8,
    pub length: u8,
}

#[repr(C)]
pub struct AtaPassThruProtocol {
    pub mode: *mut AtaPassThruMode,
    pub pass_thru: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: u16,
        packet: *mut AtaPassThruCommandPacket,
        event: Event,
    ) -> Status,
    pub get_next_port: extern "efiapi" fn(this: *mut AtaPassThruProtocol, port: *mut u16) -> Status,
    pub get_next_device: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: *mut u16,
    ) -> Status,
    pub build_device_path: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: u16,
        device_path: *mut *mut DevicePathProtocol,
    ) -> Status,
    pub get_device: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        device_path: *mut DevicePathProtocol,
        port: *mut u16,
        port_multiplier_port: *mut u16,
    ) -> Status,
    pub reset_port: extern "efiapi" fn(this: *mut AtaPassThruProtocol, port: u16) -> Status,
    pub reset_device: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: u16,
    ) -> Status,
}

#[derive(Clone, Copy)]
struct AtaPassThruContext {
    controller_index: usize,
}

use super::instance::Registry;

static INSTANCES: Registry<AtaPassThruProtocol, AtaPassThruContext> = Registry::new();

fn get_context(protocol: *mut AtaPassThruProtocol) -> Option<AtaPassThruContext> {
    INSTANCES.get(protocol)
}

extern "efiapi" fn ata_pass_thru(
    this: *mut AtaPassThruProtocol,
    port: u16,
    _port_multiplier_port: u16,
    packet: *mut AtaPassThruCommandPacket,
    _event: Event,
) -> Status {
    if this.is_null() || packet.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("AtaPassThru.PassThru: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    let packet = unsafe { &mut *packet };

    if packet.acb.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let acb = unsafe { &*packet.acb };
    let command = acb.ata_command;

    log::debug!(
        "AtaPassThru.PassThru: port={}, command={:#x}, protocol={:#x}",
        port,
        command,
        packet.protocol
    );

    ahci::with_controller(ctx.controller_index, |controller| {
        let port_index = match (0..controller.num_active_ports()).find(|&i| {
            controller
                .get_port(i)
                .is_some_and(|p| p.port_num as u16 == port)
        }) {
            Some(idx) => idx,
            None => {
                log::error!("AtaPassThru.PassThru: port {} not found", port);
                return Status::INVALID_PARAMETER;
            }
        };

        let security_protocol = acb.ata_features;
        let sp_specific = u16::from_le_bytes([acb.ata_cylinder_low, acb.ata_cylinder_high]);
        let result = match command {
            ATA_CMD_TRUSTED_NON_DATA => {
                let receive = acb.ata_device_head & 1 != 0;
                controller.trusted_non_data(port_index, receive, security_protocol, sp_specific)
            }
            ATA_CMD_TRUSTED_RECEIVE | ATA_CMD_TRUSTED_RECEIVE_DMA => {
                if packet.in_data_buffer.is_null() || packet.in_transfer_length == 0 {
                    return Status::INVALID_PARAMETER;
                }
                // SAFETY: the caller supplies a writable buffer of this length.
                let buffer = unsafe {
                    core::slice::from_raw_parts_mut(
                        packet.in_data_buffer.cast::<u8>(),
                        packet.in_transfer_length as usize,
                    )
                };
                let protocol = if command == ATA_CMD_TRUSTED_RECEIVE_DMA {
                    DataProtocol::Dma
                } else {
                    DataProtocol::Pio
                };
                controller
                    .trusted_receive(port_index, protocol, security_protocol, sp_specific, buffer)
                    .map(|bytes| packet.in_transfer_length = bytes as u32)
            }
            ATA_CMD_TRUSTED_SEND | ATA_CMD_TRUSTED_SEND_DMA => {
                if packet.out_data_buffer.is_null() || packet.out_transfer_length == 0 {
                    return Status::INVALID_PARAMETER;
                }
                // SAFETY: the caller supplies a readable buffer of this length.
                let buffer = unsafe {
                    core::slice::from_raw_parts(
                        packet.out_data_buffer.cast::<u8>(),
                        packet.out_transfer_length as usize,
                    )
                };
                let protocol = if command == ATA_CMD_TRUSTED_SEND_DMA {
                    DataProtocol::Dma
                } else {
                    DataProtocol::Pio
                };
                controller.trusted_send(
                    port_index,
                    protocol,
                    security_protocol,
                    sp_specific,
                    buffer,
                )
            }
            _ => {
                log::warn!("AtaPassThru: unsupported command {:#x}", command);
                return Status::UNSUPPORTED;
            }
        };

        // Status and error registers: ready, or an aborted command.
        let (ata_status, ata_error, status) = match result {
            Ok(()) => (0x50, 0, Status::SUCCESS),
            Err(error) => {
                log::error!("AtaPassThru: command {command:#x} failed: {error}");
                (0x51, 0x04, Status::DEVICE_ERROR)
            }
        };
        if !packet.asb.is_null() {
            // SAFETY: the caller supplies a writable status block.
            let asb = unsafe { &mut *packet.asb };
            asb.ata_status = ata_status;
            asb.ata_error = ata_error;
        }
        status
    })
    .unwrap_or_else(|| {
        log::error!("AtaPassThru.PassThru: controller not found");
        Status::DEVICE_ERROR
    })
}

extern "efiapi" fn ata_get_next_port(this: *mut AtaPassThruProtocol, port: *mut u16) -> Status {
    if this.is_null() || port.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("AtaPassThru.GetNextPort: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    ahci::with_controller(ctx.controller_index, |controller| {
        let current_port = unsafe { *port };

        log::debug!(
            "AtaPassThru.GetNextPort: current={:#x}, num_ports={}",
            current_port,
            controller.num_active_ports()
        );

        if current_port == 0xFFFF {
            if let Some(p) = controller.get_port(0) {
                unsafe { *port = p.port_num as u16 };
                return Status::SUCCESS;
            }
            return Status::NOT_FOUND;
        }

        for i in 0..controller.num_active_ports() {
            if let Some(p) = controller.get_port(i)
                && p.port_num as u16 == current_port
            {
                if let Some(next_p) = controller.get_port(i + 1) {
                    unsafe { *port = next_p.port_num as u16 };
                    return Status::SUCCESS;
                }
                return Status::NOT_FOUND;
            }
        }

        Status::NOT_FOUND
    })
    .unwrap_or(Status::DEVICE_ERROR)
}

extern "efiapi" fn ata_get_next_device(
    this: *mut AtaPassThruProtocol,
    port: u16,
    port_multiplier_port: *mut u16,
) -> Status {
    if this.is_null() || port_multiplier_port.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("AtaPassThru.GetNextDevice: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    ahci::with_controller(ctx.controller_index, |controller| {
        let port_exists = (0..controller.num_active_ports()).any(|i| {
            controller
                .get_port(i)
                .is_some_and(|p| p.port_num as u16 == port)
        });

        if !port_exists {
            return Status::INVALID_PARAMETER;
        }

        let current_pmp = unsafe { *port_multiplier_port };

        log::debug!(
            "AtaPassThru.GetNextDevice: port={}, current_pmp={:#x}",
            port,
            current_pmp
        );

        if current_pmp == 0xFFFF {
            unsafe { *port_multiplier_port = 0 };
            return Status::SUCCESS;
        }

        Status::NOT_FOUND
    })
    .unwrap_or(Status::DEVICE_ERROR)
}

fn has_device(ctx: &AtaPassThruContext, port: u16, port_multiplier_port: u16) -> bool {
    if !matches!(port_multiplier_port, 0 | 0xffff) {
        return false;
    }
    ahci::with_controller(ctx.controller_index, |controller| {
        (0..controller.num_active_ports())
            .filter_map(|i| controller.get_port(i))
            .any(|p| u16::from(p.port_num) == port)
    })
    .unwrap_or(false)
}

extern "efiapi" fn ata_build_device_path(
    this: *mut AtaPassThruProtocol,
    port: u16,
    port_multiplier_port: u16,
    device_path: *mut *mut DevicePathProtocol,
) -> Status {
    if this.is_null() || device_path.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("AtaPassThru.BuildDevicePath: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    log::debug!("AtaPassThru.BuildDevicePath: port={}", port);

    if !has_device(&ctx, port, port_multiplier_port) {
        return Status::NOT_FOUND;
    }
    let node = device_path_utilities::publish(SataNode::direct(port).as_bytes());
    if node.is_null() {
        return Status::OUT_OF_RESOURCES;
    }

    unsafe { *device_path = node };
    Status::SUCCESS
}

extern "efiapi" fn ata_get_device(
    this: *mut AtaPassThruProtocol,
    device_path: *mut DevicePathProtocol,
    port: *mut u16,
    port_multiplier_port: *mut u16,
) -> Status {
    if this.is_null() || device_path.is_null() || port.is_null() || port_multiplier_port.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let Some(ctx) = get_context(this) else {
        log::error!("AtaPassThru.GetDevice: unknown protocol instance");
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller passes a complete node, checked non-null above.
    let node = unsafe { Node::from_raw(device_path) }.and_then(Node::get_exact::<SataNode>);
    let Some(node) = node else {
        return Status::UNSUPPORTED;
    };
    let multiplier = node.port_multiplier_port.get();
    if node.lun.get() != 0 || !has_device(&ctx, node.port.get(), multiplier) {
        return Status::NOT_FOUND;
    }
    unsafe {
        *port = node.port.get();
        *port_multiplier_port = multiplier;
    }
    Status::SUCCESS
}

extern "efiapi" fn ata_reset_port(this: *mut AtaPassThruProtocol, port: u16) -> Status {
    if this.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let ctx = match get_context(this) {
        Some(c) => c,
        None => {
            log::error!("AtaPassThru.ResetPort: unknown protocol instance");
            return Status::INVALID_PARAMETER;
        }
    };

    log::info!("AtaPassThru.ResetPort: port={}", port);

    ahci::with_controller(ctx.controller_index, |controller| {
        let port_exists = (0..controller.num_active_ports()).any(|i| {
            controller
                .get_port(i)
                .is_some_and(|p| p.port_num as u16 == port)
        });

        if !port_exists {
            return Status::INVALID_PARAMETER;
        }

        log::warn!("AtaPassThru.ResetPort: port reset is not implemented");
        Status::UNSUPPORTED
    })
    .unwrap_or(Status::DEVICE_ERROR)
}

extern "efiapi" fn ata_reset_device(
    this: *mut AtaPassThruProtocol,
    port: u16,
    _port_multiplier_port: u16,
) -> Status {
    ata_reset_port(this, port)
}

pub(super) fn discard_unpublished(protocol: *mut AtaPassThruProtocol) {
    INSTANCES.remove_with(protocol, |protocol, _| {
        let _ = crate::efi::allocator::free_pool(protocol.mode as *mut u8);
    });
}

pub fn create_ata_pass_thru_protocol(
    controller_index: usize,
    pci: PciAddress,
) -> *mut AtaPassThruProtocol {
    if controller_index >= ahci::controller_count() {
        log::error!("AtaPassThru: controller {} not found", controller_index);
        return core::ptr::null_mut();
    }

    let mode_ptr = allocate_protocol_value_with_log(
        "AtaPassThruMode",
        AtaPassThruMode {
            attributes: ATTRIBUTES_PHYSICAL | ATTRIBUTES_LOGICAL,
            io_align: 4,
        },
    );

    if mode_ptr.is_null() {
        return core::ptr::null_mut();
    }

    let protocol_ptr = INSTANCES.allocate(
        "AtaPassThruProtocol",
        AtaPassThruContext { controller_index },
        AtaPassThruProtocol {
            mode: mode_ptr,
            pass_thru: ata_pass_thru,
            get_next_port: ata_get_next_port,
            get_next_device: ata_get_next_device,
            build_device_path: ata_build_device_path,
            get_device: ata_get_device,
            reset_port: ata_reset_port,
            reset_device: ata_reset_device,
        },
    );
    if protocol_ptr.is_null() {
        crate::efi::allocator::free_pool(mode_ptr as *mut u8);
        return core::ptr::null_mut();
    }

    log::info!(
        "AtaPassThru: created protocol for controller {} ({})",
        controller_index,
        pci,
    );

    protocol_ptr
}
