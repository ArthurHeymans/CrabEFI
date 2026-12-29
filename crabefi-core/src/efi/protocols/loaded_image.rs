use core::ffi::c_void;
use r_efi::efi::{Guid, Handle, SystemTable};
use r_efi::protocols::loaded_image;

pub const LOADED_IMAGE_PROTOCOL_GUID: Guid = loaded_image::PROTOCOL_GUID;

pub fn create_loaded_image_protocol(
    parent_handle: Handle,
    system_table: *mut SystemTable,
    device_handle: Handle,
    image_base: u64,
    image_size: u64,
) -> *mut loaded_image::Protocol {
    use crate::efi::utils::allocate_protocol_value_with_log;

    let ptr = allocate_protocol_value_with_log(
        "LoadedImageProtocol",
        loaded_image::Protocol {
            revision: loaded_image::REVISION,
            parent_handle,
            system_table,
            device_handle,
            file_path: core::ptr::null_mut(),
            reserved: core::ptr::null_mut(),
            load_options_size: 0,
            load_options: core::ptr::null_mut(),
            image_base: image_base as *mut c_void,
            image_size,
            image_code_type: r_efi::efi::LOADER_CODE,
            image_data_type: r_efi::efi::LOADER_DATA,
            unload: None,
        },
    );
    if ptr.is_null() {
        return ptr;
    }

    log::debug!(
        "Created LoadedImageProtocol: base={:#x}, size={:#x}, device_handle={:?}",
        image_base,
        image_size,
        device_handle
    );

    ptr
}

/// # Safety
/// The protocol pointer must be valid and describe an image loaded with the
/// supplied subsystem's memory types.
pub unsafe fn set_image_subsystem(protocol: *mut loaded_image::Protocol, subsystem: u16) {
    if protocol.is_null() {
        return;
    }
    let (code, data) = crate::pe::image_memory_types(subsystem);
    // SAFETY: the caller guarantees the protocol pointer is valid.
    unsafe {
        (*protocol).image_code_type = code as u32;
        (*protocol).image_data_type = data as u32;
    }
}
