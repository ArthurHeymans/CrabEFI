use core::ffi::c_void;
use r_efi::efi::{Guid, Handle, Status};
use r_efi::protocols::device_path;

use crate::boot_services;

pub fn locate_handle_buffer(protocol: &Guid, handles: &mut [Handle]) -> Result<usize, Status> {
    let bs = boot_services();
    if bs.is_null() {
        return Err(Status::DEVICE_ERROR);
    }

    let mut buffer_size = (handles.len() * core::mem::size_of::<Handle>()) as usize;

    let status = unsafe {
        ((*bs).locate_handle)(
            r_efi::efi::BY_PROTOCOL,
            protocol as *const Guid as *mut Guid,
            core::ptr::null_mut(),
            &mut buffer_size,
            handles.as_mut_ptr(),
        )
    };

    if status == Status::NOT_FOUND {
        return Ok(0);
    }
    if status != Status::SUCCESS {
        return Err(status);
    }
    let handle_size = core::mem::size_of::<Handle>();
    if !buffer_size.is_multiple_of(handle_size) || buffer_size > core::mem::size_of_val(handles) {
        return Err(Status::COMPROMISED_DATA);
    }
    Ok(buffer_size / handle_size)
}

pub fn open_protocol<T>(handle: Handle, protocol: &Guid) -> *mut T {
    let bs = boot_services();
    if bs.is_null() {
        return core::ptr::null_mut();
    }

    let mut interface: *mut c_void = core::ptr::null_mut();

    let status = unsafe {
        ((*bs).open_protocol)(
            handle,
            protocol as *const Guid as *mut Guid,
            &mut interface,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0x00000002,
        )
    };

    if status == Status::SUCCESS {
        interface as *mut T
    } else {
        core::ptr::null_mut()
    }
}

#[cfg(feature = "hardware-security-probes")]
pub fn media_id(handle: Handle) -> Result<u32, Status> {
    use r_efi::protocols::block_io;
    let protocol: *mut block_io::Protocol = open_protocol(handle, &block_io::PROTOCOL_GUID);
    if protocol.is_null() {
        return Ok(0);
    }
    // SAFETY: OpenProtocol returned the interface; its media record is firmware-owned.
    let media = unsafe { (*protocol).media };
    let result = if media.is_null() {
        Err(Status::COMPROMISED_DATA)
    } else {
        Ok(unsafe { (*media).media_id })
    };
    close_protocol(handle, &block_io::PROTOCOL_GUID);
    result
}

pub fn close_protocol(handle: Handle, protocol: &Guid) {
    let bs = boot_services();
    if bs.is_null() {
        return;
    }

    unsafe {
        ((*bs).close_protocol)(
            handle,
            protocol as *const Guid as *mut Guid,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
    }
}

pub fn allocate_pool(size: usize) -> *mut u8 {
    let bs = boot_services();
    if bs.is_null() {
        return core::ptr::null_mut();
    }

    let mut buffer: *mut c_void = core::ptr::null_mut();

    let status = unsafe { ((*bs).allocate_pool)(r_efi::efi::LOADER_DATA, size, &mut buffer) };

    if status == Status::SUCCESS {
        buffer as *mut u8
    } else {
        core::ptr::null_mut()
    }
}

pub fn free_pool(buffer: *mut u8) {
    let bs = boot_services();
    if bs.is_null() || buffer.is_null() {
        return;
    }

    unsafe {
        ((*bs).free_pool)(buffer as *mut c_void);
    }
}

pub fn with_built_node<R>(
    node: *mut device_path::Protocol,
    sub_type: u8,
    len: u16,
    lookup: impl FnOnce(*mut device_path::Protocol) -> R,
) -> Result<R, Status> {
    if node.is_null() {
        return Err(Status::DEVICE_ERROR);
    }
    // SAFETY: a successful BuildDevicePath returned this pool allocation.
    let header = unsafe { &*node };
    let expected = (device_path::TYPE_MESSAGING, sub_type, len.to_le_bytes());
    if (header.r#type, header.sub_type, header.length) != expected {
        crate::console().print_line("BuildDevicePath did not return a device node");
        free_pool(node.cast());
        return Err(Status::COMPROMISED_DATA);
    }
    let found = lookup(node);
    free_pool(node.cast());
    Ok(found)
}
