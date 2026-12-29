use core::ffi::c_void;
use r_efi::efi::{Event, Guid, Handle, Status};
use r_efi::protocols::device_path::Protocol as DevicePathProtocol;

use crate::{console, efi_helpers};

pub const EXT_SCSI_PASS_THRU_GUID: Guid = Guid::from_fields(
    0x143b7632,
    0xb81b,
    0x4cb7,
    0xab,
    0xd3,
    &[0xb6, 0x25, 0xa5, 0xb9, 0xbf, 0xfe],
);

pub const TARGET_MAX_BYTES: usize = 16;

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

fn check_device_path(
    protocol: *mut ExtScsiPassThruProtocol,
    target: *mut u8,
    lun: u64,
) -> Result<(), Status> {
    let mut node = core::ptr::null_mut();
    // SAFETY: the protocol is live, and so are the outputs.
    let status = unsafe { ((*protocol).build_device_path)(protocol, target, lun, &mut node) };
    if status != Status::SUCCESS {
        return Err(status);
    }
    let mut found = [0xff; TARGET_MAX_BYTES];
    let mut found_ptr = found.as_mut_ptr();
    let mut found_lun = u64::MAX;
    let status = efi_helpers::with_built_node(node, 0x02, 8, |node| unsafe {
        ((*protocol).get_target_lun)(protocol, node, &mut found_ptr, &mut found_lun)
    })?;
    // SAFETY: the caller passes a target ID of this size.
    let same_target = unsafe { core::slice::from_raw_parts(target, TARGET_MAX_BYTES) } == found;
    if status != Status::SUCCESS || !same_target || found_lun != lun {
        return Err(Status::COMPROMISED_DATA);
    }
    Ok(())
}

pub fn test_scsi_pass_thru() -> Result<bool, Status> {
    let mut handles: [Handle; 16] = [core::ptr::null_mut(); 16];
    let count = efi_helpers::locate_handle_buffer(&EXT_SCSI_PASS_THRU_GUID, &mut handles)?;

    if count == 0 {
        console().print_line("    No SCSI/USB mass storage controllers found");
        return Ok(false);
    }

    console().print("    Found ");
    console().print_dec(count as u64);
    console().print_line(" SCSI controller(s)");

    let mut success = false;

    for i in 0..count {
        let handle = handles[i];
        if handle.is_null() {
            return Err(Status::COMPROMISED_DATA);
        }

        console().print("    Controller ");
        console().print_dec(i as u64);
        console().print(": ");

        let protocol: *mut ExtScsiPassThruProtocol =
            efi_helpers::open_protocol(handle, &EXT_SCSI_PASS_THRU_GUID);

        if protocol.is_null() {
            console().print_line("Failed to open protocol");
            return Err(Status::DEVICE_ERROR);
        }

        unsafe {
            let mode = (*protocol).mode;
            if !mode.is_null() {
                console().print("Adapter ID ");
                console().print_dec((*mode).adapter_id as u64);
                console().print(", ");
            }
        }

        let mut target: [u8; TARGET_MAX_BYTES] = [0xFF; TARGET_MAX_BYTES];
        let mut target_ptr: *mut u8 = target.as_mut_ptr();
        let mut lun: u64 = 0;
        let mut target_count = 0u32;

        loop {
            let status =
                unsafe { ((*protocol).get_next_target_lun)(protocol, &mut target_ptr, &mut lun) };

            if status != Status::SUCCESS {
                if status != Status::NOT_FOUND {
                    efi_helpers::close_protocol(handle, &EXT_SCSI_PASS_THRU_GUID);
                    return Err(status);
                }
                break;
            }

            target_count += 1;
            console().print("Target");
            console().print_dec(target[0] as u64);
            console().print(":LUN");
            console().print_dec(lun);
            console().print(" ");
            check_device_path(protocol, target_ptr, lun)?;
        }

        if target_count > 0 {
            console().print("(");
            console().print_dec(target_count as u64);
            console().print_line(" device(s))");
            success = true;
        } else {
            console().print_line("No targets found");
        }

        efi_helpers::close_protocol(handle, &EXT_SCSI_PASS_THRU_GUID);
    }

    Ok(success)
}
