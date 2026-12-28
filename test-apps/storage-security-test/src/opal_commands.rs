//! Commands with every length and route that Opal software uses.
//!
//! For emulated drives only: TPER_RESET can lock a real one. On every route the
//! drive first has to answer as an emulated one. It logs what it receives, and the
//! femu suite `opal` compares that with this list.

use core::ffi::c_void;
use r_efi::efi::{Guid, Handle, Status};
use r_efi::protocols::device_path;

use crate::ata_passthru::{
    AtaCommandBlock, AtaPassThruCommandPacket, AtaPassThruProtocol, AtaStatusBlock,
    ATA_PASS_THRU_GUID,
};
use crate::nvme_passthru::{
    NvmExpressCommand, NvmExpressCompletion, NvmExpressPassThruCommandPacket,
    NvmExpressPassThruProtocol, NVM_EXPRESS_PASS_THRU_GUID,
};
use crate::scsi_passthru::{
    ExtScsiPassThruProtocol, ExtScsiPassThruScsiRequestPacket, EXT_SCSI_PASS_THRU_GUID,
};
use crate::storage_security::{StorageSecurityCommandProtocol, STORAGE_SECURITY_COMMAND_GUID};
use crate::{console, efi_helpers};

/// The session ComID of the emulated drives. Its two bytes differ, so a swapped
/// or lost byte shows.
const SESSION_COM_ID: u16 = 0x1234;
const TPER_RESET_COM_ID: u16 = 0x0004;
const LEVEL_0_DISCOVERY: u16 = 0x0001;
const FEATURE_OPAL_V2: [u8; 2] = [0x02, 0x03];

pub fn test_opal_commands() -> Result<bool, Status> {
    let mut handles: [Handle; 16] = [core::ptr::null_mut(); 16];
    let count = efi_helpers::locate_handle_buffer(&STORAGE_SECURITY_COMMAND_GUID, &mut handles)?;
    let disks = &handles[..count];
    for (index, &disk) in disks.iter().enumerate() {
        if disks[..index]
            .iter()
            .any(|&other| path(other) == path(disk))
        {
            console().print_line("    Two disks share a device path");
            return Err(Status::COMPROMISED_DATA);
        }
        through_storage_security(disk)?;
    }

    let count = efi_helpers::locate_handle_buffer(&NVM_EXPRESS_PASS_THRU_GUID, &mut handles)?;
    for &controller in &handles[..count] {
        through_nvme(controller)?;
    }
    let count = efi_helpers::locate_handle_buffer(&ATA_PASS_THRU_GUID, &mut handles)?;
    for &controller in &handles[..count] {
        through_ata(controller)?;
    }
    let count = efi_helpers::locate_handle_buffer(&EXT_SCSI_PASS_THRU_GUID, &mut handles)?;
    for &disk in &handles[..count] {
        through_scsi(disk)?;
    }
    Ok(true)
}

/// The device path on a handle, without its end node.
fn path(handle: Handle) -> &'static [u8] {
    let path: *mut u8 = efi_helpers::open_protocol(handle, &device_path::PROTOCOL_GUID);
    if path.is_null() {
        return &[];
    }
    let mut len = 0;
    // SAFETY: a device path is a list of nodes that an end node terminates.
    unsafe {
        while *path.add(len) != device_path::TYPE_END {
            let node = u16::from_le_bytes([*path.add(len + 2), *path.add(len + 3)]);
            if node < 4 {
                return &[];
            }
            len += usize::from(node);
        }
        core::slice::from_raw_parts(path, len)
    }
}

/// Aligned for every pass-through protocol.
#[repr(align(4096))]
struct Buffer([u8; 4096]);

impl Buffer {
    /// Bytes that show a lost, moved or repeated block.
    fn pattern() -> Self {
        Self(core::array::from_fn(|i| (i % 251) as u8))
    }

    /// Check a reply that Security Protocol 1 gave to `com_id`.
    fn check_reply(&self, com_id: u16) -> Result<(), Status> {
        let genuine = match com_id {
            LEVEL_0_DISCOVERY => self.session_com_id() == Some(SESSION_COM_ID),
            // A ComPacket header: reserved, ComID, and an extension that is not
            // zero when the drive has no such ComID.
            _ => self.0[..8] == [0, 0, 0, 0, 0x12, 0x34, 0, 0],
        };
        if genuine {
            Ok(())
        } else {
            console().print_line("    Not the reply of an emulated drive");
            Err(Status::COMPROMISED_DATA)
        }
    }

    /// The base ComID in a Level 0 Discovery reply of an Opal 2 drive.
    fn session_com_id(&self) -> Option<u16> {
        const HEADER_LEN: usize = 48;
        let reply = &self.0[..512];
        // The length does not count its own four bytes.
        let len = u32::from_be_bytes(reply[..4].try_into().ok()?) as usize + 4;
        let mut features = reply.get(HEADER_LEN..len)?;
        // Each feature has a code, a version, and the length of its data.
        while let [c0, c1, _, len, rest @ ..] = features {
            let data = rest.get(..usize::from(*len))?;
            if [*c0, *c1] == FEATURE_OPAL_V2 {
                return Some(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
            }
            features = &rest[data.len()..];
        }
        None
    }
}

fn open<T>(handle: Handle, guid: &Guid) -> Result<*mut T, Status> {
    let protocol: *mut T = efi_helpers::open_protocol(handle, guid);
    if protocol.is_null() {
        Err(Status::DEVICE_ERROR)
    } else {
        Ok(protocol)
    }
}

fn check(status: Status) -> Result<(), Status> {
    match status {
        Status::SUCCESS => Ok(()),
        error => Err(error),
    }
}

/// Receive 512 bytes with Security Protocol 1, and check them.
fn receive(
    protocol: *mut StorageSecurityCommandProtocol,
    media_id: u32,
    com_id: u16,
) -> Result<(), Status> {
    let mut data = Buffer::pattern();
    let mut received = 0;
    // SAFETY: the protocol is live, and the buffer holds the 512 bytes.
    check(unsafe {
        ((*protocol).receive_data)(
            protocol,
            media_id,
            0,
            1,
            com_id.swap_bytes(),
            512,
            data.0.as_mut_ptr().cast(),
            &mut received,
        )
    })?;
    if received != 512 {
        return Err(Status::BAD_BUFFER_SIZE);
    }
    data.check_reply(com_id)
}

fn through_storage_security(disk: Handle) -> Result<(), Status> {
    let protocol = open(disk, &STORAGE_SECURITY_COMMAND_GUID)?;
    let media_id = efi_helpers::media_id(disk)?;

    receive(protocol, media_id, LEVEL_0_DISCOVERY)?;
    let data = Buffer::pattern();
    for len in [512, 4096] {
        // SAFETY: the protocol is live and the buffer holds `len` bytes.
        check(unsafe {
            ((*protocol).send_data)(
                protocol,
                media_id,
                0,
                2,
                TPER_RESET_COM_ID.swap_bytes(),
                len,
                data.0.as_ptr().cast(),
            )
        })?;
    }
    // Without data, the buffers may be null. The drives refuse such commands.
    let com_id = SESSION_COM_ID.swap_bytes();
    // SAFETY: the protocol is live.
    let without_data = unsafe {
        [
            ((*protocol).receive_data)(
                protocol,
                media_id,
                0,
                1,
                com_id,
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            ((*protocol).send_data)(protocol, media_id, 0, 1, com_id, 0, core::ptr::null()),
        ]
    };
    if without_data != [Status::DEVICE_ERROR; 2] {
        return Err(Status::COMPROMISED_DATA);
    }
    receive(protocol, media_id, SESSION_COM_ID)
}

fn through_nvme(controller: Handle) -> Result<(), Status> {
    let protocol: *mut NvmExpressPassThruProtocol = open(controller, &NVM_EXPRESS_PASS_THRU_GUID)?;
    // Security Receive twice, then Security Send. CDW10 holds the ComID in bits 23:8.
    for (opcode, protocol_id, com_id) in [
        (0x82, 1, LEVEL_0_DISCOVERY),
        (0x82, 1, SESSION_COM_ID),
        (0x81, 2, TPER_RESET_COM_ID),
    ] {
        let mut data = Buffer::pattern();
        // SAFETY: all-zero is valid for these plain structures.
        let mut command: NvmExpressCommand = unsafe { core::mem::zeroed() };
        let mut completion: NvmExpressCompletion = unsafe { core::mem::zeroed() };
        let mut packet: NvmExpressPassThruCommandPacket = unsafe { core::mem::zeroed() };
        command.cdw0 = opcode;
        command.flags = 0x0c; // CDW10 and CDW11 valid
        command.cdw10 = protocol_id << 24 | u32::from(com_id) << 8;
        command.cdw11 = 512;
        packet.transfer_buffer = data.0.as_mut_ptr().cast::<c_void>();
        // More than the command uses.
        packet.transfer_length = 1024;
        packet.nvme_cmd = &mut command;
        packet.nvme_completion = &mut completion;
        // SAFETY: the packet points at live structures and a large enough buffer.
        check(unsafe { ((*protocol).pass_thru)(protocol, 0, &mut packet, core::ptr::null_mut()) })?;
        if packet.transfer_length != 512 {
            return Err(Status::BAD_BUFFER_SIZE);
        }
        if protocol_id == 1 {
            data.check_reply(com_id)?;
        }
    }
    Ok(())
}

/// How the drive moves data for an ATA command, as `packet.protocol` has it.
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum Transfer {
    NonData = 0x02,
    PioIn = 0x04,
    PioOut = 0x05,
    UdmaIn = 0x0a,
    UdmaOut = 0x0b,
}

fn through_ata(controller: Handle) -> Result<(), Status> {
    use Transfer::{NonData, PioIn, PioOut, UdmaIn, UdmaOut};
    // Transfer lengths are in bytes, and the sector count register has them.
    const LENGTH_BYTES_IN_SECTOR_COUNT: u8 = 0x80 | 0x20;
    const ATA_STATUS_ERROR: u8 = 0x01;

    let protocol: *mut AtaPassThruProtocol = open(controller, &ATA_PASS_THRU_GUID)?;
    let mut port = 0xffff;
    // SAFETY: the protocol is live.
    check(unsafe { ((*protocol).get_next_port)(protocol, &mut port) })?;
    // The drive refuses a TCG command without data, and must then still accept
    // the last command.
    for (command, transfer, com_id) in [
        (0x5c, PioIn, LEVEL_0_DISCOVERY),
        (0x5c, PioIn, SESSION_COM_ID),
        (0x5e, PioOut, TPER_RESET_COM_ID),
        (0x5d, UdmaIn, SESSION_COM_ID),
        (0x5f, UdmaOut, TPER_RESET_COM_ID),
        (0x5b, NonData, SESSION_COM_ID),
        (0x5c, PioIn, SESSION_COM_ID),
    ] {
        let mut data = Buffer::pattern();
        let buffer = data.0.as_mut_ptr().cast::<c_void>();
        // SAFETY: all-zero is valid for these plain structures.
        let mut acb: AtaCommandBlock = unsafe { core::mem::zeroed() };
        let mut asb: AtaStatusBlock = unsafe { core::mem::zeroed() };
        let mut packet: AtaPassThruCommandPacket = unsafe { core::mem::zeroed() };
        acb.ata_command = command;
        acb.ata_features = 1;
        acb.ata_device_head = 0xe0;
        packet.protocol = transfer as u8;
        if transfer == NonData {
            acb.ata_device_head |= 1; // Receive
        } else {
            acb.ata_sector_count = 1;
            packet.length = LENGTH_BYTES_IN_SECTOR_COUNT;
        }
        if matches!(transfer, PioIn | UdmaIn) {
            packet.in_data_buffer = buffer;
            packet.in_transfer_length = 512;
        }
        if matches!(transfer, PioOut | UdmaOut) {
            acb.ata_features = 2;
            packet.out_data_buffer = buffer;
            packet.out_transfer_length = 512;
        }
        [acb.ata_cylinder_low, acb.ata_cylinder_high] = com_id.to_le_bytes();
        packet.acb = &mut acb;
        packet.asb = &mut asb;
        // SAFETY: the packet points at live structures and a large enough buffer.
        let status = unsafe {
            ((*protocol).pass_thru)(protocol, port, 0xffff, &mut packet, core::ptr::null_mut())
        };
        let as_expected = if transfer == NonData {
            status == Status::DEVICE_ERROR && asb.ata_status & ATA_STATUS_ERROR != 0
        } else {
            status == Status::SUCCESS
        };
        if !as_expected {
            console().print("    ATA command failed: ");
            console().print_hex(u64::from(command));
            console().print_line("");
            return Err(Status::DEVICE_ERROR);
        }
        if matches!(transfer, PioIn | UdmaIn) {
            if packet.in_transfer_length != 512 {
                return Err(Status::BAD_BUFFER_SIZE);
            }
            data.check_reply(com_id)?;
        }
    }
    Ok(())
}

fn through_scsi(disk: Handle) -> Result<(), Status> {
    const SECURITY_PROTOCOL_IN: u8 = 0xa2;
    const SECURITY_PROTOCOL_OUT: u8 = 0xb5;
    /// The length counts 512-byte blocks. The TCG protocols require it.
    const INC_512: u8 = 0x80;
    const READ: u8 = 0;
    const WRITE: u8 = 1;
    const CHECK_CONDITION: u8 = 2;
    // Sense key ILLEGAL REQUEST, additional sense code INVALID FIELD IN CDB.
    const INVALID_FIELD: (u8, u8) = (0x05, 0x24);

    let protocol: *mut ExtScsiPassThruProtocol = open(disk, &EXT_SCSI_PASS_THRU_GUID)?;
    let mut target = [0u8; 16];
    // SAFETY: the protocol is live, and the target has the size it expects.
    let resets = unsafe {
        [
            ((*protocol).reset_channel)(protocol),
            ((*protocol).reset_target_lun)(protocol, target.as_mut_ptr(), 0),
        ]
    };
    if resets != [Status::UNSUPPORTED; 2] {
        console().print_line("    Success for a SCSI reset that did not happen");
        return Err(Status::DEVICE_ERROR);
    }
    // Only target 0 is this drive.
    let mut cdb = [0u8; 6]; // TEST UNIT READY
                            // SAFETY: all-zero is valid for this plain structure.
    let mut packet: ExtScsiPassThruScsiRequestPacket = unsafe { core::mem::zeroed() };
    packet.cdb = cdb.as_mut_ptr().cast();
    packet.cdb_length = cdb.len() as u8;
    for (id, expected) in [(1, Status::INVALID_PARAMETER), (0, Status::SUCCESS)] {
        let mut target = [0u8; 16];
        target[0] = id;
        // SAFETY: the packet points at live structures and moves no data.
        let status = unsafe {
            ((*protocol).pass_thru)(
                protocol,
                target.as_mut_ptr(),
                0,
                &mut packet,
                core::ptr::null_mut(),
            )
        };
        if status != expected {
            console().print_line("    Wrong status for a SCSI command without data");
            return Err(Status::DEVICE_ERROR);
        }
    }

    let mut target = [0u8; 16];
    // The drive refuses a length in bytes, and must then still accept the last
    // command.
    for (opcode, protocol_id, com_id, flags) in [
        (SECURITY_PROTOCOL_IN, 1, LEVEL_0_DISCOVERY, INC_512),
        (SECURITY_PROTOCOL_IN, 1, SESSION_COM_ID, INC_512),
        (SECURITY_PROTOCOL_OUT, 2, TPER_RESET_COM_ID, INC_512),
        (SECURITY_PROTOCOL_IN, 1, SESSION_COM_ID, 0),
        (SECURITY_PROTOCOL_IN, 1, SESSION_COM_ID, INC_512),
    ] {
        let mut data = Buffer::pattern();
        let mut sense = [0u8; 18];
        let [com_id_high, com_id_low] = com_id.to_be_bytes();
        let length: u32 = if flags == INC_512 { 1 } else { 512 };
        let mut cdb = [0u8; 12];
        cdb[..5].copy_from_slice(&[opcode, protocol_id, com_id_high, com_id_low, flags]);
        cdb[6..10].copy_from_slice(&length.to_be_bytes());

        // SAFETY: all-zero is valid for this plain structure.
        let mut packet: ExtScsiPassThruScsiRequestPacket = unsafe { core::mem::zeroed() };
        packet.cdb = cdb.as_mut_ptr().cast();
        packet.cdb_length = cdb.len() as u8;
        packet.sense_data = sense.as_mut_ptr().cast();
        packet.sense_data_length = sense.len() as u8;
        if opcode == SECURITY_PROTOCOL_IN {
            packet.data_direction = READ;
            packet.in_data_buffer = data.0.as_mut_ptr().cast();
            packet.in_transfer_length = 512;
        } else {
            packet.data_direction = WRITE;
            packet.out_data_buffer = data.0.as_mut_ptr().cast();
            // More than the command uses.
            packet.out_transfer_length = 1024;
        }
        // SAFETY: the packet points at live and large enough buffers.
        let status = unsafe {
            ((*protocol).pass_thru)(
                protocol,
                target.as_mut_ptr(),
                0,
                &mut packet,
                core::ptr::null_mut(),
            )
        };
        if flags != INC_512 {
            let reason = (sense[2] & 0x0f, sense[12]);
            let refused = (status, packet.target_status) == (Status::DEVICE_ERROR, CHECK_CONDITION);
            if !refused || packet.sense_data_length != 18 || reason != INVALID_FIELD {
                console().print_line("    No sense data for a refused SCSI command");
                return Err(Status::DEVICE_ERROR);
            }
            continue;
        }
        check(status)?;
        if opcode == SECURITY_PROTOCOL_IN {
            if packet.in_transfer_length != 512 {
                return Err(Status::BAD_BUFFER_SIZE);
            }
            data.check_reply(com_id)?;
        } else if packet.out_transfer_length != 512 {
            return Err(Status::BAD_BUFFER_SIZE);
        }
    }
    Ok(())
}
