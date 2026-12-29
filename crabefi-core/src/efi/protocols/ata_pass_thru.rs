//! EFI ATA Pass Through Protocol
//!
//! This module implements the EFI_ATA_PASS_THRU_PROTOCOL which provides raw ATA
//! command access for applications requiring direct AHCI/SATA controller access.
//!
//! The protocol allows sending arbitrary ATA commands to SATA devices, which is
//! necessary for TCG Opal self-encrypting drive management and other advanced
//! storage operations.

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

/// ATA Pass Thru Protocol GUID
/// {1D3DE7F0-0807-424F-AA69-11A54E19A46F}
pub const ATA_PASS_THRU_GUID: Guid = Guid::from_fields(
    0x1d3de7f0,
    0x0807,
    0x424f,
    0xaa,
    0x69,
    &[0x11, 0xa5, 0x4e, 0x19, 0xa4, 0x6f],
);

// ============================================================================
// Attribute Flags
// ============================================================================

/// Protocol supports physical SATA devices
pub const ATTRIBUTES_PHYSICAL: u32 = 0x0001;
/// Protocol supports logical SATA devices
pub const ATTRIBUTES_LOGICAL: u32 = 0x0002;
/// Protocol supports non-blocking I/O
pub const ATTRIBUTES_NONBLOCKIO: u32 = 0x0004;

// ============================================================================
// ATA Protocol Types
// ============================================================================

/// ATA Hardware Reset
pub const PROTOCOL_ATA_HARDWARE_RESET: u8 = 0x00;
/// ATA Software Reset
pub const PROTOCOL_ATA_SOFTWARE_RESET: u8 = 0x01;
/// ATA Non-Data command
pub const PROTOCOL_ATA_NON_DATA: u8 = 0x02;
/// PIO Data In
pub const PROTOCOL_PIO_DATA_IN: u8 = 0x04;
/// PIO Data Out
pub const PROTOCOL_PIO_DATA_OUT: u8 = 0x05;
/// DMA
pub const PROTOCOL_DMA: u8 = 0x06;
/// DMA Queued
pub const PROTOCOL_DMA_QUEUED: u8 = 0x07;
/// UDMA Data In
pub const PROTOCOL_UDMA_DATA_IN: u8 = 0x0A;
/// UDMA Data Out
pub const PROTOCOL_UDMA_DATA_OUT: u8 = 0x0B;
/// FPDMA (NCQ)
pub const PROTOCOL_FPDMA: u8 = 0x0C;

/// Flag in the length field: the transfer length is in bytes
pub const ATA_LENGTH_BYTES: u8 = 0x80;
/// Bits of the length field that name the register with the transfer length
pub const ATA_LENGTH_MASK: u8 = 0x70;
/// No data transfer
pub const ATA_LENGTH_NO_DATA: u8 = 0x00;
/// The features register has the transfer length
pub const ATA_LENGTH_FEATURES: u8 = 0x10;
/// The sector count register has the transfer length
pub const ATA_LENGTH_SECTOR_COUNT: u8 = 0x20;
/// The transport has the transfer length (TPSIU)
pub const ATA_LENGTH_TPSIU: u8 = 0x30;

// ============================================================================
// Protocol Data Structures
// ============================================================================

/// ATA Pass Thru Mode
///
/// Describes the capabilities of the ATA Pass Thru protocol instance.
#[repr(C)]
pub struct AtaPassThruMode {
    /// Attribute flags indicating protocol capabilities
    pub attributes: u32,
    /// I/O alignment requirement (must be power of 2)
    pub io_align: u32,
}

/// ATA Command Block (ACB)
///
/// Contains the ATA command to be sent to the device.
#[repr(C)]
pub struct AtaCommandBlock {
    /// Reserved
    pub reserved1: [u8; 2],
    /// ATA Command register value
    pub ata_command: u8,
    /// ATA Features register value (low byte)
    pub ata_features: u8,
    /// ATA Sector Number register value
    pub ata_sector_number: u8,
    /// ATA Cylinder Low register value
    pub ata_cylinder_low: u8,
    /// ATA Cylinder High register value
    pub ata_cylinder_high: u8,
    /// ATA Device/Head register value
    pub ata_device_head: u8,
    /// ATA Sector Number Exp register value (for 48-bit LBA)
    pub ata_sector_number_exp: u8,
    /// ATA Cylinder Low Exp register value (for 48-bit LBA)
    pub ata_cylinder_low_exp: u8,
    /// ATA Cylinder High Exp register value (for 48-bit LBA)
    pub ata_cylinder_high_exp: u8,
    /// ATA Features Exp register value (for 48-bit LBA)
    pub ata_features_exp: u8,
    /// ATA Sector Count register value
    pub ata_sector_count: u8,
    /// ATA Sector Count Exp register value (for 48-bit LBA)
    pub ata_sector_count_exp: u8,
    /// Reserved
    pub reserved2: [u8; 6],
}

/// ATA Status Block (ASB)
///
/// Contains the status returned from the device after command execution.
#[repr(C)]
pub struct AtaStatusBlock {
    /// Reserved
    pub reserved1: [u8; 2],
    /// ATA Status register value
    pub ata_status: u8,
    /// ATA Error register value
    pub ata_error: u8,
    /// ATA Sector Number register value
    pub ata_sector_number: u8,
    /// ATA Cylinder Low register value
    pub ata_cylinder_low: u8,
    /// ATA Cylinder High register value
    pub ata_cylinder_high: u8,
    /// ATA Device/Head register value
    pub ata_device_head: u8,
    /// ATA Sector Number Exp register value
    pub ata_sector_number_exp: u8,
    /// ATA Cylinder Low Exp register value
    pub ata_cylinder_low_exp: u8,
    /// ATA Cylinder High Exp register value
    pub ata_cylinder_high_exp: u8,
    /// Reserved
    pub reserved2: u8,
    /// ATA Sector Count register value
    pub ata_sector_count: u8,
    /// ATA Sector Count Exp register value
    pub ata_sector_count_exp: u8,
    /// Reserved
    pub reserved3: [u8; 6],
}

/// ATA Pass Thru Command Packet
///
/// Contains all information needed to execute an ATA command.
#[repr(C)]
pub struct AtaPassThruCommandPacket {
    /// Pointer to the ATA Status Block to receive status
    pub asb: *mut AtaStatusBlock,
    /// Pointer to the ATA Command Block
    pub acb: *mut AtaCommandBlock,
    /// Timeout in 100ns units (0 = wait forever)
    pub timeout: u64,
    /// Data buffer for read operations
    pub in_data_buffer: *mut c_void,
    /// Data buffer for write operations
    pub out_data_buffer: *mut c_void,
    /// Input data buffer size in bytes
    pub in_transfer_length: u32,
    /// Output data buffer size in bytes
    pub out_transfer_length: u32,
    /// ATA protocol type
    pub protocol: u8,
    /// Length indicator (how to interpret transfer lengths)
    pub length: u8,
}

/// ATA Pass Thru Protocol
#[repr(C)]
pub struct AtaPassThruProtocol {
    /// Protocol mode information
    pub mode: *mut AtaPassThruMode,
    /// Pass through function
    pub pass_thru: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: u16,
        packet: *mut AtaPassThruCommandPacket,
        event: Event,
    ) -> Status,
    /// Get next port function
    pub get_next_port: extern "efiapi" fn(this: *mut AtaPassThruProtocol, port: *mut u16) -> Status,
    /// Get next device on a port
    pub get_next_device: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: *mut u16,
    ) -> Status,
    /// Build device path function
    pub build_device_path: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: u16,
        device_path: *mut *mut DevicePathProtocol,
    ) -> Status,
    /// Get device from device path
    pub get_device: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        device_path: *mut DevicePathProtocol,
        port: *mut u16,
        port_multiplier_port: *mut u16,
    ) -> Status,
    /// Reset a port
    pub reset_port: extern "efiapi" fn(this: *mut AtaPassThruProtocol, port: u16) -> Status,
    /// Reset a device
    pub reset_device: extern "efiapi" fn(
        this: *mut AtaPassThruProtocol,
        port: u16,
        port_multiplier_port: u16,
    ) -> Status,
}

/// Internal context for ATA Pass Thru protocol instance
#[derive(Clone, Copy)]
struct AtaPassThruContext {
    /// Controller index in the global controller list
    controller_index: usize,
}

use super::instance::Registry;

static INSTANCES: Registry<AtaPassThruProtocol, AtaPassThruContext> = Registry::new();

/// Get context for a protocol instance
fn get_context(protocol: *mut AtaPassThruProtocol) -> Option<AtaPassThruContext> {
    INSTANCES.get(protocol)
}

// ============================================================================
// Protocol Functions
// ============================================================================

/// Execute an ATA command via pass-through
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
        // Find the port index that matches the requested port number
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
                    .map(|bytes| {
                        packet.in_transfer_length = u32::try_from(bytes)
                            .expect("trusted_receive is bounded by the u32 transfer length");
                    })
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

/// Get the next port number
///
/// Used to enumerate ports. Pass 0xFFFF to get the first port.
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
            // Return first port
            if let Some(p) = controller.get_port(0) {
                unsafe { *port = p.port_num as u16 };
                return Status::SUCCESS;
            }
            return Status::NOT_FOUND;
        }

        // Find current port and return the next one
        for i in 0..controller.num_active_ports() {
            if let Some(p) = controller.get_port(i)
                && p.port_num as u16 == current_port
            {
                // Found current, return next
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

/// Get the next device on a port (port multiplier support)
///
/// Currently we don't support port multipliers, so each port has exactly one device.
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
        // Verify the port exists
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

        // No port multiplier support - each port has device at PMP 0
        if current_pmp == 0xFFFF {
            // 0xFFFF means "get first device", return PMP 0 (no port multiplier)
            unsafe { *port_multiplier_port = 0 };
            return Status::SUCCESS;
        }

        // Already returned the only device (PMP 0)
        Status::NOT_FOUND
    })
    .unwrap_or(Status::DEVICE_ERROR)
}

/// Whether a device is attached to `port`. Port multipliers are not supported,
/// so it has the multiplier port 0 of GetNextDevice or 0xffff for none.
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

/// Build the device path node of an ATA device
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

/// Get device (port/pmp) from a device path node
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

/// Reset a port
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
        // Verify the port exists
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

/// Reset a device
extern "efiapi" fn ata_reset_device(
    this: *mut AtaPassThruProtocol,
    port: u16,
    _port_multiplier_port: u16,
) -> Status {
    // Device reset is essentially the same as port reset when there's no port multiplier
    ata_reset_port(this, port)
}

// ============================================================================
// Protocol Creation
// ============================================================================

pub(super) fn discard_unpublished(protocol: *mut AtaPassThruProtocol) {
    INSTANCES.remove_with(protocol, |protocol, _| {
        let _ = crate::efi::allocator::free_pool(protocol.mode as *mut u8);
    });
}

/// Create an ATA Pass Thru Protocol instance.
/// Returns null on failure.
pub fn create_ata_pass_thru_protocol(
    controller_index: usize,
    pci: PciAddress,
) -> *mut AtaPassThruProtocol {
    // Verify controller exists
    if controller_index >= ahci::controller_count() {
        log::error!("AtaPassThru: controller {} not found", controller_index);
        return core::ptr::null_mut();
    }

    // Allocate mode structure
    let mode_ptr = allocate_protocol_value_with_log(
        "AtaPassThruMode",
        AtaPassThruMode {
            attributes: ATTRIBUTES_PHYSICAL | ATTRIBUTES_LOGICAL,
            io_align: 4, // 4-byte alignment
        },
    );

    if mode_ptr.is_null() {
        return core::ptr::null_mut();
    }

    // Allocate protocol structure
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
