use alloc::vec::Vec;
use core::ffi::c_void;

use r_efi::efi::{Guid, Handle, Status};
use r_efi::protocols::device_path::{self, Media, Protocol as DevicePathProtocol, TYPE_MEDIA};
use r_efi::protocols::file::Protocol as FileProtocol;
use r_efi::protocols::simple_file_system::Protocol as SimpleFileSystemProtocol;

use super::allocator::{self, MemoryType};
use super::boot_services;
use super::protocols::device_path_to_text::format_path;
use super::protocols::device_path_view::{DevicePath, Node};
use super::protocols::loaded_image::LOADED_IMAGE_PROTOCOL_GUID;
use super::protocols::simple_file_system::SIMPLE_FILE_SYSTEM_GUID;
use crate::boot_vars::PartitionTarget;

fn is_file_path(node: &Node) -> bool {
    (node.kind(), node.subtype()) == (TYPE_MEDIA, Media::SUBTYPE_FILE_PATH)
}

fn is_hard_drive(node: &Node) -> bool {
    (node.kind(), node.subtype()) == (TYPE_MEDIA, Media::SUBTYPE_HARDDRIVE)
}

fn device_nodes(path: DevicePath<'_>) -> impl Iterator<Item = Node<'_>> {
    path.nodes()
        .take_while(|node| !node.is_end_instance() && !is_file_path(node))
}

fn file_name(path: DevicePath) -> Option<Vec<u16>> {
    let node = path
        .nodes()
        .take_while(|node| !node.is_end_instance())
        .find(|node| is_file_path(node) && !node.payload().is_empty())?;
    let units = node.payload().as_chunks::<2>().0;
    let mut name = Vec::new();
    name.try_reserve_exact(units.len() + 1).ok()?;
    name.extend(
        units
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .take_while(|&unit| unit != 0),
    );
    name.push(0);
    Some(name)
}

fn get_protocol_on_handle(handle: Handle, guid: &Guid) -> Option<*mut c_void> {
    let ptr = boot_services::get_protocol_on_handle(handle, guid);
    if ptr.is_null() { None } else { Some(ptr) }
}

pub(crate) fn load_image_from_device_path(
    device_path: *mut DevicePathProtocol,
    parent: Handle,
) -> Result<(*mut c_void, usize, Handle), Status> {
    boot_services::with_image_callback(|| read_image_file(device_path, parent))
}

#[inline]
#[track_caller]
fn foreign<R>(call: impl FnOnce() -> R) -> R {
    crate::cell::assert_no_live_borrows();
    call()
}

fn close_both(file: *mut FileProtocol, root: *mut FileProtocol) {
    // SAFETY: both handles were opened by this reader and are closed once.
    foreign(|| unsafe { ((*file).close)(file) });
    foreign(|| unsafe { ((*root).close)(root) });
}

fn file_size(file: *mut FileProtocol) -> Result<u64, Status> {
    const MAX_INFO_SIZE: usize = 1024;

    let mut info = [0u64; MAX_INFO_SIZE / size_of::<u64>()];
    let mut info_size = MAX_INFO_SIZE;
    let status = foreign(|| unsafe {
        ((*file).get_info)(
            file,
            &r_efi::protocols::file::INFO_ID as *const Guid as *mut Guid,
            &mut info_size,
            info.as_mut_ptr() as *mut c_void,
        )
    });
    let [_, file_size, ..] = info;
    match status {
        Status::SUCCESS if info_size >= 16 => Ok(file_size),
        Status::SUCCESS => Err(Status::DEVICE_ERROR),
        status => Err(status),
    }
}

fn read_image_file(
    device_path: *mut DevicePathProtocol,
    parent: Handle,
) -> Result<(*mut c_void, usize, Handle), Status> {
    // SAFETY: LoadImage's caller passes null or a complete device path.
    let path = unsafe { DevicePath::from_raw(device_path) };
    let (path, mut path_utf16) = path
        .and_then(|path| Some((path, file_name(path)?)))
        .ok_or_else(|| {
            log::error!("BS.LoadImage: No file path found in device path");
            Status::INVALID_PARAMETER
        })?;
    log::info!(
        "BS.LoadImage: Loading from device path: {}",
        format_path(path, true).as_str()
    );

    let sfs_handle = find_volume(path, parent).ok_or_else(|| {
        log::error!("BS.LoadImage: no file system matches the device path");
        Status::NOT_FOUND
    })?;

    let sfs_interface =
        get_protocol_on_handle(sfs_handle, &SIMPLE_FILE_SYSTEM_GUID).ok_or_else(|| {
            log::error!("BS.LoadImage: Failed to get SimpleFileSystem protocol");
            Status::NOT_FOUND
        })?;

    let sfs = sfs_interface as *mut SimpleFileSystemProtocol;

    let mut root: *mut FileProtocol = core::ptr::null_mut();
    let status = foreign(|| unsafe { ((*sfs).open_volume)(sfs, &mut root) });

    if status != Status::SUCCESS || root.is_null() {
        log::error!("BS.LoadImage: Failed to open volume: {:?}", status);
        return Err(status);
    }

    let mut file: *mut FileProtocol = core::ptr::null_mut();
    let status = foreign(|| unsafe {
        ((*root).open)(
            root,
            &mut file,
            path_utf16.as_mut_ptr(),
            r_efi::protocols::file::MODE_READ,
            0,
        )
    });

    if status != Status::SUCCESS || file.is_null() {
        log::error!("BS.LoadImage: Failed to open file: {:?}", status);
        foreign(|| unsafe { ((*root).close)(root) });
        return Err(status);
    }

    let file_size = match file_size(file) {
        Ok(size) => size,
        Err(status) => {
            log::error!("BS.LoadImage: Failed to get file info: {:?}", status);
            close_both(file, root);
            return Err(Status::DEVICE_ERROR);
        }
    };
    log::debug!("BS.LoadImage: File size = {} bytes", file_size);

    if file_size == 0 || file_size > 256 * 1024 * 1024 {
        log::error!("BS.LoadImage: Invalid file size: {}", file_size);
        close_both(file, root);
        return Err(Status::INVALID_PARAMETER);
    }

    let buffer = match allocator::allocate_pool(MemoryType::BootServicesData, file_size as usize) {
        Ok(ptr) => ptr,
        Err(status) => {
            log::error!("BS.LoadImage: Failed to allocate {} bytes", file_size);
            close_both(file, root);
            return Err(status);
        }
    };

    let mut read_size = file_size as usize;
    let status = foreign(|| unsafe { ((*file).read)(file, &mut read_size, buffer as *mut c_void) });

    close_both(file, root);

    if status != Status::SUCCESS {
        log::error!("BS.LoadImage: Failed to read file: {:?}", status);
        let _ = allocator::free_pool(buffer);
        return Err(status);
    }

    log::info!(
        "BS.LoadImage: Successfully loaded {} bytes from device path",
        read_size
    );

    Ok((buffer as *mut c_void, read_size, sfs_handle))
}

fn find_volume(path: DevicePath, parent: Handle) -> Option<Handle> {
    let Some(first) = device_nodes(path).next() else {
        let device = get_device_handle_from_parent(parent);
        return get_protocol_on_handle(device, &SIMPLE_FILE_SYSTEM_GUID).map(|_| device);
    };
    let tables = super::tables::tables();
    let volumes = tables.handles.iter().filter_map(|entry| {
        let interface = |guid| {
            let protocol = entry.protocols.iter().find(|p| p.guid == guid)?;
            Some(protocol.interface)
        };
        interface(SIMPLE_FILE_SYSTEM_GUID)?;
        // SAFETY: an installed device path interface is a complete path.
        let path = unsafe { DevicePath::from_raw(interface(device_path::PROTOCOL_GUID)?.cast()) }?;
        Some((entry.handle, path))
    });
    if is_hard_drive(&first) {
        let wanted = PartitionTarget::from_node(first.as_bytes());
        if wanted == PartitionTarget::Unsupported {
            return None;
        }
        return { volumes }
            .find(|(_, volume)| {
                device_nodes(*volume).last().is_some_and(|node| {
                    is_hard_drive(&node) && PartitionTarget::from_node(node.as_bytes()) == wanted
                })
            })
            .map(|(handle, _)| handle);
    }
    volumes
        .filter_map(|(handle, volume)| Some((handle, path.strip_prefix(volume)?)))
        .max_by_key(|&(_, matched)| matched)
        .map(|(handle, _)| handle)
}

pub(crate) fn get_device_handle_from_parent(parent_handle: Handle) -> Handle {
    if parent_handle.is_null() {
        return core::ptr::null_mut();
    }

    let efi_state = super::tables::tables();
    efi_state
        .handle(parent_handle)
        .and_then(|entry| {
            entry
                .protocols
                .iter()
                .find(|proto| {
                    proto.guid == LOADED_IMAGE_PROTOCOL_GUID && !proto.interface.is_null()
                })
                .map(|proto| {
                    let loaded_image = unsafe {
                        &*(proto.interface as *const r_efi::protocols::loaded_image::Protocol)
                    };
                    loaded_image.device_handle
                })
        })
        .unwrap_or(core::ptr::null_mut())
}
