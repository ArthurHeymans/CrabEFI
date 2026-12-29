//! EFI Boot Services image loading and boot handoff.
//!
//! `LoadImage`/`StartImage`/`UnloadImage`/`ExitBootServices` and the
//! TCG deferred-measurement plumbing for boot applications.

use super::super::allocator::{self, MemoryType};
use super::super::image_loader;
use super::super::protocols::device_path_view::DevicePath;
use super::super::protocols::loaded_image::{
    LOADED_IMAGE_PROTOCOL_GUID, create_loaded_image_protocol,
};
use super::super::runtime_image::RuntimeImageClient;
use super::super::system_table;
#[cfg(feature = "tpm")]
use super::super::tables::DeferredImageMeasurement;
use super::super::tables::{
    ImagePhase, ImageTrust, LoadedImageEntry, Tables, tables, with_tables_mut,
};
use super::events::signal_event_group;
use super::events::{
    measure_efi_application_return, measure_efi_application_start, signal_exit_events,
};
use super::protocol_open_blocks_removal;
use crate::pe;
#[cfg(feature = "tpm")]
use alloc::vec::Vec;
use core::ffi::c_void;
use r_efi::efi::{self, Boolean, Guid, Handle, Status};

#[path = "image_execution.rs"]
mod execution;
pub(super) use execution::exit;

use r_efi::protocols::device_path::Protocol as DevicePathProtocol;

/// EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES GUID (UEFI 2.8+)
const EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES: Guid = Guid::from_fields(
    0x8be0e274,
    0x3970,
    0x4b44,
    0x80,
    0xc5,
    &[0x1a, 0xb9, 0x50, 0x2f, 0x3b, 0xfc],
);

/// EFI_EVENT_GROUP_EXIT_BOOT_SERVICES GUID
const EFI_EVENT_GROUP_EXIT_BOOT_SERVICES: Guid = Guid::from_fields(
    0x27ABF055,
    0xB1B8,
    0x4C26,
    0x80,
    0x48,
    &[0x74, 0x8F, 0x37, 0xBA, 0xA2, 0xDF],
);

/// Full device path to the loaded image (distinct from LoadedImage.FilePath).
const LOADED_IMAGE_DEVICE_PATH_GUID: Guid = Guid::from_fields(
    0xbc62157e,
    0x3e33,
    0x4fec,
    0x99,
    0x20,
    &[0x2d, 0x3b, 0x36, 0xd7, 0x50, 0xdf],
);

/// Co-own a copied full path with the LoadedImage allocation, so caller buffers
/// may be freed immediately after LoadImage. One FreePool releases both.
/// A malformed path counts as no path.
fn own_image_path(
    protocol: *mut r_efi::protocols::loaded_image::Protocol,
    path: *mut DevicePathProtocol,
) -> (
    *mut r_efi::protocols::loaded_image::Protocol,
    *mut DevicePathProtocol,
) {
    if protocol.is_null() {
        return (protocol, core::ptr::null_mut());
    }
    // SAFETY: LoadImage's caller supplies null or a readable device path.
    let Some(path) = (unsafe { DevicePath::from_raw(path) }) else {
        return (protocol, core::ptr::null_mut());
    };
    let path = path.as_bytes();
    let protocol_size = core::mem::size_of::<r_efi::protocols::loaded_image::Protocol>();
    let allocation = protocol_size
        .checked_add(path.len())
        .and_then(|size| allocator::allocate_pool(MemoryType::BootServicesData, size).ok());
    let result = match allocation {
        Some(allocation) => {
            let owned = allocation.cast::<r_efi::protocols::loaded_image::Protocol>();
            // SAFETY: fresh pool storage fits the protocol and complete byte path;
            // the protocol contains only plain EFI fields, with no Rust ownership.
            unsafe {
                core::ptr::copy_nonoverlapping(protocol, owned, 1);
                let owned_path = allocation.add(protocol_size);
                core::ptr::copy_nonoverlapping(path.as_ptr(), owned_path, path.len());
                (owned, owned_path.cast())
            }
        }
        None => (core::ptr::null_mut(), core::ptr::null_mut()),
    };
    let _ = allocator::free_pool(protocol.cast());
    result
}

/// Resources acquired during `LoadImage` before the image is committed to the
/// loaded-image table. Rolled back via `DropGuard` on any intermediate failure.
struct PendingImage {
    loaded_image: pe::LoadedImage,
    #[cfg(feature = "tpm")]
    deferred_measurement: Option<DeferredImageMeasurement>,
    handle: Option<Handle>,
    protocol: *mut r_efi::protocols::loaded_image::Protocol,
}

impl PendingImage {
    fn rollback(self) {
        // Reclaim the handle before freeing the protocol allocation so the
        // handle table never retains a dangling interface pointer.
        if let Some(handle) = self.handle {
            reclaim_image_handle(handle);
        }
        if !self.protocol.is_null() {
            let _ = allocator::free_pool(self.protocol.cast());
        }
        pe::unload_image(&self.loaded_image);
        #[cfg(feature = "tpm")]
        if let Some(measurement) = self.deferred_measurement {
            let _ = allocator::free_pool(measurement.event_data);
        }
    }
}

// ============================================================================
// Image Functions
// ============================================================================
// Device path parsing and file loading helpers are in `super::super::image_loader`.

pub(super) extern "efiapi" fn load_image(
    boot_policy: Boolean,
    parent_image_handle: Handle,
    device_path: *mut DevicePathProtocol,
    source_buffer: *mut c_void,
    source_size: usize,
    image_handle: *mut Handle,
) -> Status {
    log::debug!(
        "BS.LoadImage(boot_policy={:?}, parent={:?}, device_path={:?}, buf={:?}, size={})",
        boot_policy,
        parent_image_handle,
        device_path,
        source_buffer,
        source_size
    );

    // Validate parameters
    if image_handle.is_null() {
        log::error!("BS.LoadImage: image_handle is NULL");
        return Status::INVALID_PARAMETER;
    }

    // Determine the image source: either a caller-provided buffer or loaded from device path.
    enum ImageSource {
        /// Caller-provided buffer — not owned by us, must not be freed
        Buffer {
            data_ptr: *mut c_void,
            data_size: usize,
        },
        /// Loaded from device path — we allocated this buffer and must free it
        DevicePath {
            data_ptr: *mut c_void,
            data_size: usize,
            device_handle: Handle,
        },
    }

    let source = if !source_buffer.is_null() && source_size > 0 {
        ImageSource::Buffer {
            data_ptr: source_buffer,
            data_size: source_size,
        }
    } else if !device_path.is_null() {
        match image_loader::load_image_from_device_path(device_path, parent_image_handle) {
            Ok((ptr, size, dev_handle)) => ImageSource::DevicePath {
                data_ptr: ptr,
                data_size: size,
                device_handle: dev_handle,
            },
            Err(status) => {
                log::error!(
                    "BS.LoadImage: Failed to load from device path: {:?}",
                    status
                );
                return status;
            }
        }
    } else {
        log::error!("BS.LoadImage: No source buffer and no device path provided");
        return Status::INVALID_PARAMETER;
    };

    let (data_ptr, data_size) = match &source {
        ImageSource::Buffer {
            data_ptr,
            data_size,
        } => (*data_ptr, *data_size),
        ImageSource::DevicePath {
            data_ptr,
            data_size,
            ..
        } => (*data_ptr, *data_size),
    };

    // Create a slice from the source buffer
    let data = unsafe { core::slice::from_raw_parts(data_ptr as *const u8, data_size) };

    // Helper to free the buffer only if we own it (loaded from device path)
    let free_if_owned = |source: &ImageSource| {
        if let ImageSource::DevicePath { data_ptr, .. } = source {
            let _ = allocator::free_pool(*data_ptr as *mut u8);
        }
    };

    // An image that cannot be hashed must not run without a trace in the TPM.
    #[cfg(feature = "tpm")]
    let digests = match super::super::tcg::measured_boot::precompute_pe_image_digests_all(data) {
        Ok(digests) => digests,
        Err(error) => {
            log::error!("BS.LoadImage: cannot measure the image: {:?}", error);
            free_if_owned(&source);
            return Status::LOAD_ERROR;
        }
    };

    // Secure Boot verification (if enabled). As UEFI requires for
    // SECURITY_VIOLATION, a rejected image is still loaded and gets a handle,
    // but StartImage refuses it.
    // An enforced build verifies every image, so StartImage never sees one
    // that was loaded unverified while enforcement happened to be off.
    #[cfg(feature = "secure-boot")]
    let trust = if cfg!(feature = "secure-boot-enforced")
        || super::super::auth::is_secure_boot_enabled()
    {
        log::debug!("BS.LoadImage: Secure Boot verification required");
        match super::super::auth::verify_pe_image_secure_boot(data) {
            Ok(true) => {
                log::info!("BS.LoadImage: Secure Boot verification passed");
                ImageTrust::Allowed
            }
            Ok(false) => {
                log::error!("BS.LoadImage: Secure Boot verification FAILED - image not authorized");
                crate::display_secure_boot_error();
                ImageTrust::SecurityViolation
            }
            Err(e) => {
                log::error!("BS.LoadImage: Secure Boot verification error: {:?}", e);
                crate::display_secure_boot_error();
                ImageTrust::SecurityViolation
            }
        }
    } else {
        ImageTrust::Allowed
    };
    #[cfg(not(feature = "secure-boot"))]
    let trust = ImageTrust::Allowed;

    // Load the PE image using our PE loader
    let loaded_image = match pe::load_image(data) {
        Ok(img) => img,
        Err(status) => {
            log::error!("BS.LoadImage: Failed to load PE image: {:?}", status);
            free_if_owned(&source);
            return status;
        }
    };

    log::debug!(
        "BS.LoadImage: PE loaded at {:#x}, entry={:#x}, size={:#x}",
        loaded_image.image_base,
        loaded_image.entry_point,
        loaded_image.image_size
    );

    // Preserve metadata before releasing an owned source buffer.
    let image_subsystem = pe::parse_headers(data)
        .map(|headers| headers.subsystem())
        .unwrap_or(0);

    // TCG measured boot: drivers are measured now; applications are deferred
    // until StartImage after ReadyToBoot, with digests computed before freeing data.
    #[cfg(feature = "tpm")]
    let deferred_measurement = digests.and_then(|(count, digests)| {
        measure_pe_image_for_tcg(
            data,
            count,
            digests,
            &loaded_image,
            device_path as *const DevicePathProtocol,
        )
    });

    // Free the buffer now that PE is loaded and measured (PE loading makes its own copy).
    free_if_owned(&source);

    // Roll back every acquired image resource on any error before the image is
    // committed to the loaded images table.
    let mut pending = core::mem::DropGuard::new(
        PendingImage {
            loaded_image,
            #[cfg(feature = "tpm")]
            deferred_measurement,
            handle: None,
            protocol: core::ptr::null_mut(),
        },
        PendingImage::rollback,
    );

    // Create a new handle for this image
    let Some(new_handle) = super::create_handle() else {
        log::error!("BS.LoadImage: Failed to create handle");
        return Status::OUT_OF_RESOURCES;
    };
    pending.handle = Some(new_handle);

    // Create LoadedImageProtocol for this image
    // Use the device handle from loading if we loaded from device path,
    // otherwise try to get it from the parent
    let device_handle = match &source {
        ImageSource::DevicePath { device_handle, .. } => *device_handle,
        _ => image_loader::get_device_handle_from_parent(parent_image_handle),
    };

    let system_table = super::super::get_system_table();
    let loaded_image_protocol = create_loaded_image_protocol(
        parent_image_handle,
        system_table,
        device_handle,
        pending.loaded_image.image_base,
        pending.loaded_image.image_size,
    );

    let (loaded_image_protocol, owned_path) = own_image_path(loaded_image_protocol, device_path);
    if loaded_image_protocol.is_null() {
        log::error!("BS.LoadImage: Failed to create LoadedImageProtocol");
        return Status::OUT_OF_RESOURCES;
    }
    pending.protocol = loaded_image_protocol;

    // SAFETY: the protocol was just allocated by us and is not yet published.
    unsafe {
        super::super::protocols::loaded_image::set_image_subsystem(
            loaded_image_protocol,
            image_subsystem,
        );
    }

    // Resolve the supplied path to the device it names and the path relative
    // to that device, as UEFI defines DeviceHandle and FilePath: first a file
    // system, then, for buffer loads as edk2 does, any handle whose device
    // path prefixes it (such as memory holding the image). An image read from
    // a file system keeps the handle that supplied it. The firmware parent
    // itself has no device to inherit.
    if !owned_path.is_null() {
        let locate = |mut guid: r_efi::efi::Guid| {
            let mut remaining = owned_path;
            let mut handle = core::ptr::null_mut();
            (super::protocols_db::locate_device_path(&mut guid, &mut remaining, &mut handle)
                == Status::SUCCESS)
                .then_some((handle, remaining))
        };
        let resolved = locate(super::super::protocols::simple_file_system::SIMPLE_FILE_SYSTEM_GUID)
            .or_else(|| match source {
                ImageSource::Buffer { .. } => {
                    locate(super::super::protocols::device_path::DEVICE_PATH_PROTOCOL_GUID)
                }
                ImageSource::DevicePath { .. } => None,
            });
        // SAFETY: both paths point within our co-owned allocation; the interface
        // is not yet published and will retain these bytes until UnloadImage.
        unsafe {
            if let Some((handle, remaining)) = resolved {
                (*loaded_image_protocol).device_handle = handle;
                (*loaded_image_protocol).file_path = remaining;
            } else {
                (*loaded_image_protocol).file_path = owned_path;
            }
        }
    }
    // SAFETY: the protocol is ours until it is installed below.
    if unsafe { (*loaded_image_protocol).device_handle.is_null() } {
        log::warn!("BS.LoadImage: no DeviceHandle; the image cannot open its boot device");
    }

    // Install the LoadedImageProtocol on the handle
    let status = super::install_protocol_internal(
        new_handle,
        &LOADED_IMAGE_PROTOCOL_GUID,
        loaded_image_protocol as *mut c_void,
        false,
    );
    let status = if status == Status::SUCCESS && !owned_path.is_null() {
        super::install_protocol_internal(
            new_handle,
            &LOADED_IMAGE_DEVICE_PATH_GUID,
            owned_path.cast(),
            false,
        )
    } else {
        status
    };

    if status != Status::SUCCESS {
        log::error!(
            "BS.LoadImage: Failed to install LoadedImageProtocol: {:?}",
            status
        );
        return status;
    }

    // Store the loaded image info so StartImage can find it
    let store_result = with_tables_mut(|efi_state| {
        // Reuse a slot freed by UnloadImage, else grow the table.
        let images = &mut efi_state.loaded_images;
        let slot = match images.iter().position(|entry| entry.handle.is_null()) {
            Some(index) => Some(index),
            None if images.try_reserve(1).is_ok() => {
                images.push(LoadedImageEntry::empty());
                Some(images.len() - 1)
            }
            None => None,
        };

        match slot.map(|index| &mut images[index]) {
            Some(entry) => {
                entry.handle = new_handle;
                entry.image_base = pending.loaded_image.image_base;
                entry.image_size = pending.loaded_image.image_size;
                entry.entry_point = pending.loaded_image.entry_point;
                entry.alloc_base = pending.loaded_image.alloc_base;
                entry.num_pages = pending.loaded_image.num_pages;
                entry.parent_handle = parent_image_handle;
                entry.subsystem = image_subsystem;
                entry.trust = trust;
                #[cfg(feature = "tpm")]
                {
                    entry.deferred_measurement = pending.deferred_measurement;
                }
                true
            }
            None => false,
        }
    });

    if !store_result {
        log::error!("BS.LoadImage: out of heap for the loaded images table");
        return Status::OUT_OF_RESOURCES;
    }

    let loaded_image = core::mem::DropGuard::dismiss(pending).loaded_image;

    for guid in [LOADED_IMAGE_PROTOCOL_GUID, LOADED_IMAGE_DEVICE_PATH_GUID] {
        if guid == LOADED_IMAGE_DEVICE_PATH_GUID && owned_path.is_null() {
            continue;
        }
        let notifications = with_tables_mut(|state| {
            super::protocols_db::protocol_notification_events(state, &guid)
        });
        for event in notifications {
            super::events::signal_event(event);
        }
    }

    // Return the new handle
    unsafe {
        *image_handle = new_handle;
    }

    if trust == ImageTrust::SecurityViolation {
        log::error!(
            "BS.LoadImage: handle={:?} loaded but not startable",
            new_handle
        );
        return Status::SECURITY_VIOLATION;
    }

    log::info!(
        "BS.LoadImage: SUCCESS - handle={:?}, base={:#x}, entry={:#x}",
        new_handle,
        loaded_image.image_base,
        loaded_image.entry_point
    );

    Status::SUCCESS
}

/// The phase of a loaded image, or `None` when `image_handle` is not one.
fn image_phase(image_handle: Handle) -> Option<ImagePhase> {
    tables().image(image_handle).map(|entry| entry.phase)
}

fn is_started(image_handle: Handle) -> bool {
    matches!(
        image_phase(image_handle),
        Some(ImagePhase::Running | ImagePhase::Resident)
    )
}

fn set_image_phase(image_handle: Handle, phase: ImagePhase) {
    with_tables_mut(|state| {
        if let Some(entry) = state.image_mut(image_handle) {
            entry.phase = phase;
        }
    });
}

pub(super) extern "efiapi" fn start_image(
    image_handle: Handle,
    exit_data_size: *mut usize,
    exit_data: *mut *mut u16,
) -> Status {
    log::debug!("BS.StartImage(handle={:?})", image_handle);

    if image_handle.is_null() {
        log::error!("BS.StartImage: image_handle is NULL");
        return Status::INVALID_PARAMETER;
    }

    // Find the loaded image entry
    let (entry_point, image_base, image_subsystem, trust) = {
        let efi_state = tables();
        match efi_state.image(image_handle).map(|entry| {
            (
                entry.entry_point,
                entry.image_base,
                entry.subsystem,
                entry.trust,
            )
        }) {
            Some(info) => info,
            None => {
                log::error!(
                    "BS.StartImage: handle {:?} not found in loaded images",
                    image_handle
                );
                return Status::INVALID_PARAMETER;
            }
        }
    };

    if trust == ImageTrust::SecurityViolation {
        log::error!("BS.StartImage: image failed Secure Boot verification");
        return Status::SECURITY_VIOLATION;
    }
    // An enforced build never runs an image without enforcement, whatever
    // left it off (no persistent store, a failed key enrollment).
    #[cfg(feature = "secure-boot-enforced")]
    if !crate::efi::auth::is_secure_boot_enforcing_confirmed() {
        log::error!("BS.StartImage: Secure Boot is not enforcing in an enforced build");
        return Status::SECURITY_VIOLATION;
    }

    // An image starts only once. Mark it running before ReadyToBoot can
    // reenter UnloadImage.
    let started = with_tables_mut(|state| {
        state
            .image_mut(image_handle)
            .filter(|entry| entry.phase == ImagePhase::Loaded)
            .map(|entry| entry.phase = ImagePhase::Running)
    });
    if started.is_none() {
        return Status::INVALID_PARAMETER;
    }

    log::info!(
        "BS.StartImage: Executing image at {:#x} (base={:#x})",
        entry_point,
        image_base
    );

    // Every started image is third-party code: payload MM's firmware phase
    // must be over before it runs, whichever path loaded it.
    #[cfg(target_arch = "x86_64")]
    crate::efi::payload_mm::ready_to_boot();

    // Signal EFI_EVENT_GROUP_READY_TO_BOOT before the first image is started
    // and measure boot-attempt action events without duplicating separators.
    let is_application = image_subsystem == 10;
    measure_efi_application_start(is_application);

    #[cfg(feature = "tpm")]
    let deferred_measurement = with_tables_mut(|efi_state| {
        efi_state
            .image_mut(image_handle)
            .and_then(|entry| entry.deferred_measurement.take())
    });

    #[cfg(feature = "tpm")]
    if let Some(measurement) = deferred_measurement {
        let event_data = unsafe {
            // SAFETY: deferred measurement event data was allocated and filled in
            // LoadImage and remains owned by this loaded-image entry until now.
            core::slice::from_raw_parts(measurement.event_data, measurement.event_data_size)
        };
        if let Err(e) = super::super::tcg::measured_boot::measure_pe_image_digests_all(
            measurement.pcr_index,
            measurement.event_type,
            &measurement.digests[..measurement.digest_count],
            event_data,
        ) {
            log::warn!("Failed to measure PE image: {:?}", e);
        }
        let _ = allocator::free_pool(measurement.event_data);
    }

    // Update table CRC32s one final time before handing off to the image
    // (config tables may have changed since efi::init())
    super::super::system_table::update_crc32();

    // Get the system table
    let system_table = super::super::get_system_table();

    // The image may call any Boot Service, which may borrow any cell.
    crate::cell::assert_no_live_borrows();
    let mut context = execution::Context::new(image_handle);
    execution::CURRENT.set(core::ptr::addr_of_mut!(context));
    // SAFETY: entry_point is the validated PE entry; context stays at a stable
    // address until the assembly invocation returns, normally or via Exit.
    let returned = unsafe {
        let _priority = super::CURRENT_TPL.scoped_set(efi::TPL_APPLICATION);
        execution::invoke(
            core::ptr::addr_of_mut!(context),
            usize::try_from(entry_point).expect("loaded image entry point is in mapped memory"),
            image_handle,
            system_table,
        )
    };
    execution::CURRENT.set(context.previous);
    set_image_phase(image_handle, ImagePhase::Resident);
    let status = if context.exited {
        context.status
    } else {
        returned
    };

    log::info!("BS.StartImage: Image returned with status: {:?}", status);
    measure_efi_application_return(is_application);

    if !exit_data_size.is_null() && !exit_data.is_null() {
        // SAFETY: caller supplies writable output parameters. Ownership of the
        // pool allocation transfers to the StartImage caller, not the image.
        unsafe {
            *exit_data_size = context.size;
            *exit_data = context.data;
        }
    } else if !context.data.is_null() {
        let _ = allocator::free_pool(context.data.cast());
    }

    // Applications, and drivers that failed initialization, do not stay resident.
    if is_application || status.is_error() {
        let _ = release_image(image_handle);
    }
    status
}

/// Prepare Exit without abandoning a Rust frame. The assembly wrapper performs
/// the transfer only after this function has returned and released all borrows.
extern "efiapi" fn prepare_exit(
    image_handle: Handle,
    exit_status: Status,
    exit_data_size: usize,
    exit_data: *mut u16,
) -> usize {
    let current = execution::CURRENT.get();
    if current.is_null() || unsafe { (*current).handle != image_handle } {
        // UEFI also permits Exit on an image that has not been started.
        return if is_started(image_handle) {
            Status::INVALID_PARAMETER.as_usize()
        } else {
            // Return success through the assembly wrapper, not as a context.
            let status = release_image(image_handle);
            if status == Status::SUCCESS {
                0
            } else {
                status.as_usize()
            }
        };
    }
    // Exit may only abandon image frames, not an intervening firmware callback.
    if unsafe { (*current).callback_depth } != super::image_callback_depth() {
        return Status::INVALID_PARAMETER.as_usize();
    }
    let (data, size) = if exit_status == Status::SUCCESS || exit_data_size == 0 {
        (core::ptr::null_mut(), 0)
    } else {
        if exit_data.is_null() {
            return Status::INVALID_PARAMETER.as_usize();
        }
        let buffer = match allocator::allocate_pool(MemoryType::BootServicesData, exit_data_size) {
            Ok(buffer) => buffer,
            Err(status) => return status.as_usize(),
        };
        // SAFETY: EFI caller supplies exit_data_size readable bytes; the fresh
        // allocation is disjoint and remains valid after freeing image pages.
        unsafe {
            core::ptr::copy_nonoverlapping(exit_data.cast::<u8>(), buffer, exit_data_size);
        }
        (buffer.cast(), exit_data_size)
    };
    // SAFETY: CURRENT points at the innermost live assembly invocation's context.
    // No references or table borrows remain live across the non-local transfer.
    unsafe {
        (*current).status = exit_status;
        (*current).data = data;
        (*current).size = size;
        (*current).exited = true;
    }
    current as usize
}

/// Remove image-owned protocol records and reclaim the now-empty handle.
/// Interface allocation ownership is handled by the caller, not the database.
fn reclaim_image_handle(image_handle: Handle) {
    with_tables_mut(|state| remove_image_handle_records(state, image_handle));
}

fn remove_image_handle_records(state: &mut Tables, image_handle: Handle) {
    if let Some(index) = state.handles.iter().position(|h| h.handle == image_handle) {
        state.handles.remove(index);
    }
    state
        .open_protocols
        .retain(|open| open.handle != image_handle);
}

/// Detach an image only when no other agent still has a blocking open on it.
fn detach_loaded_image(
    state: &mut Tables,
    image_handle: Handle,
) -> Result<Option<LoadedImageEntry>, Status> {
    if state.open_protocols.iter().any(|open| {
        (open.handle == image_handle || open.controller_handle == image_handle)
            && open.agent_handle != image_handle
            && protocol_open_blocks_removal(open.attributes)
    }) {
        return Err(Status::ACCESS_DENIED);
    }
    let Some(entry) = state.image_mut(image_handle) else {
        return Ok(None);
    };
    let image = core::mem::replace(entry, LoadedImageEntry::empty());
    state.open_protocols.retain(|open| {
        open.agent_handle != image_handle
            && open.controller_handle != image_handle
            && open.handle != image_handle
    });
    Ok(Some(image))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::efi::tables::OpenProtocolEntry;

    #[test]
    fn pending_start_cannot_be_unloaded_before_context_initialization() {
        let _guard = crate::efi::boot_services::IMAGE_EXECUTION_TEST_LOCK
            .lock()
            .unwrap();
        let image = 0xf000usize as Handle;
        assert!(execution::CURRENT.get().is_null());
        with_tables_mut(|state| {
            state.loaded_images.push(LoadedImageEntry {
                handle: image,
                phase: ImagePhase::Running,
                ..LoadedImageEntry::empty()
            });
        });
        let status = unload_image(image);
        // A started image that is not current can be neither exited nor
        // restarted.
        let exit = prepare_exit(image, Status::SUCCESS, 0, core::ptr::null_mut());
        // An enforced build refuses every start here: this test has no runtime
        // image to confirm enforcement with.
        #[cfg(not(feature = "secure-boot-enforced"))]
        let restart = start_image(image, core::ptr::null_mut(), core::ptr::null_mut());
        let phase = image_phase(image);
        with_tables_mut(|state| state.loaded_images.retain(|entry| entry.handle != image));
        assert_eq!(status, Status::ACCESS_DENIED);
        assert_eq!(exit, Status::INVALID_PARAMETER.as_usize());
        #[cfg(not(feature = "secure-boot-enforced"))]
        assert_eq!(restart, Status::INVALID_PARAMETER);
        assert_eq!(phase, Some(ImagePhase::Running));
    }

    #[test]
    fn unload_preserves_images_with_external_blocking_opens() {
        let image = 1usize as Handle;
        let other = 2usize as Handle;
        for attributes in [
            efi::OPEN_PROTOCOL_BY_DRIVER,
            efi::OPEN_PROTOCOL_BY_CHILD_CONTROLLER,
            efi::OPEN_PROTOCOL_EXCLUSIVE,
        ] {
            for (handle, controller) in [(image, other), (other, image)] {
                let mut state = Tables::new();
                state.loaded_images.push(LoadedImageEntry {
                    handle: image,
                    alloc_base: 0x1000,
                    num_pages: 1,
                    ..LoadedImageEntry::empty()
                });
                state.open_protocols.push(OpenProtocolEntry {
                    handle,
                    protocol: LOADED_IMAGE_PROTOCOL_GUID,
                    agent_handle: other,
                    controller_handle: controller,
                    attributes,
                    open_count: 1,
                });
                assert!(matches!(
                    detach_loaded_image(&mut state, image),
                    Err(Status::ACCESS_DENIED)
                ));
                assert_eq!(state.loaded_images[0].handle, image);
                assert_eq!(state.loaded_images[0].alloc_base, 0x1000);
                assert_eq!(state.open_protocols.len(), 1);
            }
        }
    }

    #[test]
    fn image_cleanup_removes_protocols_and_reclaims_handle_slot() {
        use crate::efi::tables::{HandleEntry, ProtocolEntry};

        let image = 1usize as Handle;
        let other = 2usize as Handle;
        for count in [0, 1, 2] {
            let mut state = Tables::new();
            let mut record = HandleEntry::new(image);
            record.protocols.resize(
                count,
                ProtocolEntry {
                    guid: LOADED_IMAGE_PROTOCOL_GUID,
                    interface: 0x1000usize as *mut c_void,
                    generation: 1,
                },
            );
            state.handles.push(record);
            state.handles.push(HandleEntry::new(other));
            remove_image_handle_records(&mut state, image);
            assert_eq!(state.handles.len(), 1);
            assert_eq!(state.handles[0].handle, other);
        }
    }

    #[test]
    fn unload_releases_image_opens_but_preserves_unrelated_opens() {
        let image = 1usize as Handle;
        let other = 2usize as Handle;
        let mut state = Tables::new();
        state.loaded_images.push(LoadedImageEntry {
            handle: image,
            alloc_base: 0x1000,
            num_pages: 1,
            ..LoadedImageEntry::empty()
        });
        for (handle, agent, controller) in [
            (other, image, other),
            (image, image, other),
            (other, image, image),
            (other, other, other),
        ] {
            state.open_protocols.push(OpenProtocolEntry {
                handle,
                protocol: LOADED_IMAGE_PROTOCOL_GUID,
                agent_handle: agent,
                controller_handle: controller,
                attributes: efi::OPEN_PROTOCOL_BY_DRIVER,
                open_count: 1,
            });
        }
        let detached = detach_loaded_image(&mut state, image).unwrap().unwrap();
        assert_eq!(detached.alloc_base, 0x1000);
        assert!(state.loaded_images[0].handle.is_null());
        assert_eq!(state.open_protocols.len(), 1);
        assert_eq!(state.open_protocols[0].agent_handle, other);
    }

    #[test]
    fn pending_image_rollback_reclaims_handle_protocol_pages_and_measurement() {
        allocator::with_host_pages(|| {
            let mut alloc_base = 0u64;
            assert_eq!(
                allocator::allocate_pages(
                    allocator::AllocateType::AllocateAnyPages,
                    MemoryType::LoaderCode,
                    1,
                    &mut alloc_base,
                ),
                Status::SUCCESS
            );
            let handle = super::super::create_handle().unwrap();
            let protocol = create_loaded_image_protocol(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                alloc_base,
                4096,
            );
            assert!(!protocol.is_null());
            assert_eq!(
                super::super::install_protocol_internal(
                    handle,
                    &LOADED_IMAGE_PROTOCOL_GUID,
                    protocol.cast(),
                    false,
                ),
                Status::SUCCESS
            );
            #[cfg(feature = "tpm")]
            let event_data = allocator::allocate_pool(MemoryType::BootServicesData, 32).unwrap();

            {
                let mut pending = core::mem::DropGuard::new(
                    PendingImage {
                        loaded_image: pe::LoadedImage {
                            image_base: alloc_base,
                            image_size: 4096,
                            entry_point: alloc_base,
                            alloc_base,
                            num_pages: 1,
                        },
                        #[cfg(feature = "tpm")]
                        deferred_measurement: Some(DeferredImageMeasurement {
                            pcr_index: 4,
                            event_type: 0,
                            digest_count: 0,
                            digests: [super::super::super::tcg::types::TaggedDigest::zeroed(0); 5],
                            event_data,
                            event_data_size: 32,
                        }),
                        handle: None,
                        protocol: core::ptr::null_mut(),
                    },
                    PendingImage::rollback,
                );
                pending.handle = Some(handle);
                pending.protocol = protocol;
                // Drop `pending` without dismissing to simulate an error path.
            }

            assert!(tables().handles.iter().all(|entry| entry.handle != handle));
            assert_eq!(
                allocator::get_memory_type_at(alloc_base),
                Some(MemoryType::ConventionalMemory)
            );
            assert_eq!(
                allocator::free_pool(protocol.cast()),
                Status::INVALID_PARAMETER
            );
            #[cfg(feature = "tpm")]
            assert_eq!(allocator::free_pool(event_data), Status::INVALID_PARAMETER);
        });
    }

    #[test]
    fn pending_image_dismiss_keeps_resources_live() {
        allocator::with_host_pages(|| {
            let mut alloc_base = 0u64;
            assert_eq!(
                allocator::allocate_pages(
                    allocator::AllocateType::AllocateAnyPages,
                    MemoryType::LoaderCode,
                    1,
                    &mut alloc_base,
                ),
                Status::SUCCESS
            );
            let handle = super::super::create_handle().unwrap();
            let protocol = create_loaded_image_protocol(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                alloc_base,
                4096,
            );
            assert!(!protocol.is_null());

            let pending = core::mem::DropGuard::new(
                PendingImage {
                    loaded_image: pe::LoadedImage {
                        image_base: alloc_base,
                        image_size: 4096,
                        entry_point: alloc_base,
                        alloc_base,
                        num_pages: 1,
                    },
                    #[cfg(feature = "tpm")]
                    deferred_measurement: None,
                    handle: Some(handle),
                    protocol,
                },
                PendingImage::rollback,
            );
            let committed = core::mem::DropGuard::dismiss(pending);

            assert!(tables().handles.iter().any(|entry| entry.handle == handle));
            assert_eq!(
                allocator::get_memory_type_at(alloc_base),
                Some(MemoryType::LoaderCode)
            );

            // Clean up host test resources.
            committed.rollback();
            assert!(tables().handles.iter().all(|entry| entry.handle != handle));
            assert_eq!(
                allocator::get_memory_type_at(alloc_base),
                Some(MemoryType::ConventionalMemory)
            );
        });
    }
}

pub(super) extern "efiapi" fn unload_image(image_handle: Handle) -> Status {
    // This includes starts pending ReadyToBoot/measurement callbacks, before
    // an initialized assembly context exists.
    if image_phase(image_handle) == Some(ImagePhase::Running) {
        return Status::ACCESS_DENIED;
    }
    // Active images cannot be freed while their instruction pointer is live.
    let mut current = execution::CURRENT.get();
    while !current.is_null() {
        // SAFETY: contexts form the live, single-hart StartImage invocation stack.
        unsafe {
            if (*current).handle == image_handle {
                return Status::ACCESS_DENIED;
            }
            current = (*current).previous;
        }
    }
    if is_started(image_handle) {
        let protocol = super::get_protocol_on_handle(image_handle, &LOADED_IMAGE_PROTOCOL_GUID)
            .cast::<r_efi::protocols::loaded_image::Protocol>();
        if protocol.is_null() {
            return Status::INVALID_PARAMETER;
        }
        // SAFETY: the interface remains installed while its unload callback runs.
        let Some(unload) = (unsafe { (*protocol).unload }) else {
            return Status::UNSUPPORTED;
        };
        // SAFETY: this callback belongs to the installed LoadedImage protocol,
        // which remains live until after it returns.
        let status = super::with_image_callback(|| unsafe { unload(image_handle) });
        if status != Status::SUCCESS {
            return status;
        }
    }
    release_image(image_handle)
}

/// Give a loaded, not yet started image a pool copy of `options` as its
/// LoadedImage.LoadOptions. The image record owns the copy and frees it when
/// the image is unloaded, also if the image stays resident.
pub(crate) fn set_image_load_options(image_handle: Handle, options: &[u8]) -> Result<(), Status> {
    let size = u32::try_from(options.len()).map_err(|_| Status::INVALID_PARAMETER)?;
    let protocol = super::get_protocol_on_handle(image_handle, &LOADED_IMAGE_PROTOCOL_GUID)
        .cast::<r_efi::protocols::loaded_image::Protocol>();
    if protocol.is_null() {
        return Err(Status::INVALID_PARAMETER);
    }
    let buffer = allocator::allocate_pool(MemoryType::LoaderData, options.len())?;
    // SAFETY: the pool buffer holds `options.len()` bytes.
    unsafe { core::ptr::copy_nonoverlapping(options.as_ptr(), buffer, options.len()) };
    let previous = with_tables_mut(|state| {
        state
            .image_mut(image_handle)
            .map(|entry| core::mem::replace(&mut entry.load_options, buffer))
    });
    let Some(previous) = previous else {
        let _ = allocator::free_pool(buffer);
        return Err(Status::INVALID_PARAMETER);
    };
    if !previous.is_null() {
        let _ = allocator::free_pool(previous);
    }
    // SAFETY: the protocol is installed on this live image; the record keeps
    // the buffer until the image is released.
    unsafe {
        (*protocol).load_options = buffer.cast();
        (*protocol).load_options_size = size;
    }
    Ok(())
}

fn release_image(image_handle: Handle) -> Status {
    if image_handle.is_null() {
        return Status::INVALID_PARAMETER;
    }
    let image = match with_tables_mut(|state| detach_loaded_image(state, image_handle)) {
        Ok(Some(image)) => image,
        Ok(None) => return Status::INVALID_PARAMETER,
        Err(status) => return status,
    };
    let protocol = super::get_protocol_on_handle(image_handle, &LOADED_IMAGE_PROTOCOL_GUID);
    // Remove every interface before freeing code/data: image-installed interfaces
    // can point inside those pages too. Only LoadedImage is allocated by us.
    reclaim_image_handle(image_handle);
    if !protocol.is_null() {
        let _ = allocator::free_pool(protocol.cast());
    }
    #[cfg(feature = "tpm")]
    if let Some(measurement) = image.deferred_measurement
        && !measurement.event_data.is_null()
    {
        let _ = allocator::free_pool(measurement.event_data);
    }
    if !image.load_options.is_null() {
        let _ = allocator::free_pool(image.load_options);
    }
    allocator::free_pe_image(image.alloc_base, image.num_pages)
}

pub(super) extern "efiapi" fn exit_boot_services(image_handle: Handle, map_key: usize) -> Status {
    crate::timestamp::record(crate::timestamp::TS_CRABEFI_EXIT_BOOT_SERVICES_ENTRY);
    log::info!(
        "BS.ExitBootServices(handle={:?}, map_key={:#x})",
        image_handle,
        map_key
    );

    match attempt_exit_boot_services(
        map_key,
        prepare_boot_handoff,
        crate::drivers::quiesce_dma_for_os_handoff,
        finish_exit,
    ) {
        Ok(()) => Status::SUCCESS,
        Err(status) => status,
    }
}

static EXIT_ATTEMPT_ACTIVE: crate::cell::LocalCell<bool> = crate::cell::LocalCell::new(false);
static BEFORE_EXIT_SIGNALED: crate::cell::LocalCell<bool> = crate::cell::LocalCell::new(false);

fn attempt_exit_boot_services<T>(
    key: usize,
    prepare: impl FnOnce() -> Result<T, Status>,
    quiesce_dma: impl FnOnce(),
    finish: impl FnOnce(T),
) -> Result<(), Status> {
    // Both event groups call foreign code. A nested attempt must not signal
    // the next group or commit while an outer callback is still running.
    if EXIT_ATTEMPT_ACTIVE.get() {
        return Err(Status::INVALID_PARAMETER);
    }
    let _attempt = EXIT_ATTEMPT_ACTIVE.scoped_set(true);

    #[cfg(feature = "tpm")]
    super::super::tcg::measured_boot::measure_action_all(5, "Exit Boot Services Invocation");
    signal_before_exit_boot_services_once();

    let status = allocator::validate_map_key(key);
    if status != Status::SUCCESS {
        record_exit_failure(status);
        return Err(status);
    }
    let prepared = prepare().inspect_err(|&status| record_exit_failure(status))?;
    allocator::begin_exit_boot_services(key).inspect_err(|&status| record_exit_failure(status))?;

    // The accepted map is frozen. Callbacks cannot change it, and firmware
    // pages keep their Boot Services types until DMA has been quiesced.
    notify_exit_boot_services();
    quiesce_dma();
    allocator::finish_exit_boot_services();
    finish(prepared);
    Ok(())
}

fn signal_before_exit_boot_services_once() {
    // UEFI 2.8+ orders the before-exit group ahead of key validation and the
    // exit group, while handoff preparation can still allocate. Latch it once
    // (matching EDK2 DxeMain) so a callback that allocates does not invalidate
    // the map key on every retry and break loaders (like Linux) that retry once.
    if !BEFORE_EXIT_SIGNALED.get() {
        BEFORE_EXIT_SIGNALED.set(true);
        signal_event_group(&EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES);
    }
}

fn notify_exit_boot_services() {
    // The key has been accepted and the map frozen, but firmware memory
    // has not been reclaimed yet. Exit handlers may not allocate or free.
    crate::exec::stop_background();
    signal_exit_events(&EFI_EVENT_GROUP_EXIT_BOOT_SERVICES);
}

fn prepare_boot_handoff() -> Result<RuntimeImageClient, Status> {
    let Some(runtime_image) = crate::efi::runtime_image::installed() else {
        log::error!("ExitBootServices refused: runtime image client is missing");
        return Err(Status::DEVICE_ERROR);
    };

    // Rebuild the Memory Attributes Table in-place BEFORE locking the allocator.
    // Runtime image and retained-buffer regions are registered after the
    // initial table setup, so the final MAT must be rebuilt from the allocator.
    // A stale MEMATTR table with missing entries causes Windows to crash.
    // We use the in-place variant that overwrites the existing page without
    // calling allocate_pages(), so the map_key stays valid for the caller.
    let prepare_status = system_table::rebuild_memory_attributes_table_in_place();
    if prepare_status != Status::SUCCESS {
        return Err(prepare_status);
    }
    Ok(runtime_image)
}

fn record_exit_failure(status: Status) {
    #[cfg(feature = "tpm")]
    super::super::tcg::measured_boot::measure_action_all(
        5,
        "Exit Boot Services Returned with Failure",
    );
    log::warn!("ExitBootServices FAILED: {:?}", status);
}

fn finish_exit(runtime_image: RuntimeImageClient) {
    // TCG measured boot: measure ExitBootServices success into PCR 5.
    #[cfg(feature = "tpm")]
    super::super::tcg::measured_boot::measure_action_all(
        5,
        "Exit Boot Services Returned with Success",
    );

    log::info!("ExitBootServices SUCCESS - transitioning to OS");

    // Clean up hardware state for OS handoff.
    // Re-enable keyboard interrupts so Linux's i8042 driver works.
    crate::drivers::keyboard_common::cleanup();
    #[cfg(feature = "ui")]
    crate::drivers::pointer::stop();

    // Seal only after the allocator accepted the map key, while boot-time
    // diagnostics are still reachable. A failed seal leaves no safe way to
    // return to the OS after allocator EBS, so report it and halt explicitly.
    if let Err(seal_status) = runtime_image.seal() {
        log::error!(
            "FATAL: runtime image seal failed after allocator ExitBootServices: {:?}",
            seal_status
        );
        loop {
            crate::arch::halt();
        }
    }
    #[cfg(feature = "variable-store")]
    crate::efi::varstore::persistence::detach_backend();
    log::info!("Runtime image sealed successfully");

    // Let platform glue clean up integration-specific handoff state only
    // after the final fallible step; hooks may disable non-runtime log
    // buffers needed to diagnose a seal failure.
    if let Some(hooks) = crate::handoff::callbacks().hooks {
        hooks.on_exit_boot_services();
    }

    // The OS gets control right after this: everything above is part of
    // ExitBootServices.
    crate::timestamp::record(crate::timestamp::TS_CRABEFI_EXIT_BOOT_SERVICES);

    // CRITICAL: Disable logging only after the final fallible runtime-image
    // transition. The OS generally does not map firmware log devices as
    // runtime memory.
    log::set_max_level(log::LevelFilter::Off);

    // Security-state transitions are platform-owned. In particular,
    // coreboot/TF-A already entered Non-Secure EL2. A PSCI version does
    // not identify fstart or authorize its vendor-specific NS-switch SMC.
    // Platforms needing that service must opt in through their own
    // on_exit_boot_services hook, with the matching EL3 ABI.
}

#[cfg(feature = "tpm")]
pub(crate) fn serialize_tcg_image_load_event(
    loaded_image: &pe::LoadedImage,
    image_link_time_address: u64,
    device_path_ptr: *const DevicePathProtocol,
) -> Vec<u8> {
    let device_path_size = if device_path_ptr.is_null() {
        0
    } else {
        unsafe { super::super::protocols::device_path::device_path_size(device_path_ptr) }
    };

    let mut event = Vec::with_capacity(32 + device_path_size);
    event.extend_from_slice(&loaded_image.image_base.to_le_bytes());
    event.extend_from_slice(&loaded_image.image_size.to_le_bytes());
    event.extend_from_slice(&image_link_time_address.to_le_bytes());
    event.extend_from_slice(&(device_path_size as u64).to_le_bytes());
    if device_path_size != 0 {
        let device_path =
            unsafe { core::slice::from_raw_parts(device_path_ptr as *const u8, device_path_size) };
        event.extend_from_slice(device_path);
    }
    event
}

/// Measure or defer a PE/COFF image for TCG measured boot.
///
/// Driver images are measured immediately. For applications the event data is
/// made here, so `StartImage()` can log them after ReadyToBoot.
#[cfg(feature = "tpm")]
fn measure_pe_image_for_tcg(
    pe_data: &[u8],
    digest_count: usize,
    digests: [super::super::tcg::types::TaggedDigest; 5],
    loaded_image: &pe::LoadedImage,
    device_path: *const DevicePathProtocol,
) -> Option<DeferredImageMeasurement> {
    use super::super::tcg::measured_boot::measure_pe_image_digests_all;
    use super::super::tcg::types::*;

    let headers = pe::parse_headers(pe_data).ok()?;
    let subsystem = headers.subsystem();
    let (pcr_index, event_type) = match subsystem {
        10 => (4, EV_EFI_BOOT_SERVICES_APPLICATION),
        11 => (2, EV_EFI_BOOT_SERVICES_DRIVER),
        12 => (2, EV_EFI_RUNTIME_SERVICES_DRIVER),
        _ => (4, EV_EFI_BOOT_SERVICES_APPLICATION),
    };

    let event_data =
        serialize_tcg_image_load_event(loaded_image, headers.preferred_image_base(), device_path);

    if subsystem != 10 {
        if let Err(e) = measure_pe_image_digests_all(
            pcr_index,
            event_type,
            &digests[..digest_count],
            &event_data,
        ) {
            log::warn!("Failed to measure PE image: {:?}", e);
        }
        return None;
    }

    let event_data_size = event_data.len();
    let event_data_ptr =
        match allocator::allocate_pool(MemoryType::BootServicesData, event_data_size) {
            Ok(ptr) => ptr,
            Err(status) => {
                log::warn!(
                    "Failed to allocate deferred PE measurement event data: {:?}",
                    status
                );
                return None;
            }
        };
    unsafe {
        // SAFETY: `event_data_ptr` points to `event_data_size` bytes just
        // allocated above, and `event_data` has exactly that many initialized bytes.
        core::ptr::copy_nonoverlapping(event_data.as_ptr(), event_data_ptr, event_data_size);
    }

    Some(DeferredImageMeasurement {
        pcr_index,
        event_type,
        digest_count,
        digests,
        event_data: event_data_ptr,
        event_data_size,
    })
}

#[cfg(test)]
mod exit_notification_tests {
    use super::*;
    use crate::efi::boot_services::{
        events::{create_event, create_event_ex, set_timer},
        memory, raise_tpl, restore_tpl,
    };
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};

    const RAM: u64 = 0x10_0000;
    static BEFORE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static EXIT_CALLS: AtomicUsize = AtomicUsize::new(0);
    static TIMER_FIRED: AtomicBool = AtomicBool::new(false);

    extern "efiapi" fn timer(_event: efi::Event, _context: *mut c_void) {
        TIMER_FIRED.store(true, Relaxed);
    }
    static EXIT_BLOCKED_CHANGES: AtomicBool = AtomicBool::new(false);

    extern "efiapi" fn before(_event: efi::Event, _context: *mut c_void) {
        BEFORE_CALLS.fetch_add(1, Relaxed);
        let mut address = RAM;
        let _ = memory::allocate_pages(
            efi::ALLOCATE_ADDRESS,
            efi::BOOT_SERVICES_DATA,
            1,
            &mut address,
        );
    }

    extern "efiapi" fn exit(_event: efi::Event, _context: *mut c_void) {
        EXIT_CALLS.fetch_add(1, Relaxed);
        let prior = raise_tpl(efi::TPL_NOTIFY);
        restore_tpl(prior);
        let mut address = 0;
        let mut pool = core::ptr::null_mut();
        let rejected = memory::allocate_pages(
            efi::ALLOCATE_ANY_PAGES,
            efi::RUNTIME_SERVICES_DATA,
            1,
            &mut address,
        ) == Status::UNSUPPORTED
            && memory::free_pages(RAM, 1) == Status::UNSUPPORTED
            && memory::allocate_pool(efi::BOOT_SERVICES_DATA, 32, &mut pool) == Status::UNSUPPORTED
            && attempt_exit_boot_services(allocator::get_map_key(), || Ok(()), || {}, |()| {})
                == Err(Status::INVALID_PARAMETER);
        EXIT_BLOCKED_CHANGES.store(rejected && prior == efi::TPL_CALLBACK, Relaxed);
    }

    #[test]
    fn preparation_that_changes_the_key_cannot_freeze_the_map() {
        allocator::with_isolated_allocator(|| {
            // Skip notification here; the other test covers it with real events.
            BEFORE_EXIT_SIGNALED.set(true);
            let key = allocator::get_map_key();
            let result = attempt_exit_boot_services(
                key,
                || allocator::force_add_region(RAM, 4, allocator::MemoryType::ConventionalMemory),
                || panic!("DMA was quiesced after preparation changed the map"),
                |()| panic!("exit finished after preparation changed the map"),
            );
            BEFORE_EXIT_SIGNALED.set(false);
            assert_eq!(result, Err(Status::INVALID_PARAMETER));
            assert_eq!(allocator::get_map_key(), key + 1);
            assert!(!allocator::exit_in_progress());
            assert_eq!(allocator::validate_map_key(key + 1), Status::SUCCESS);
        });
    }

    #[test]
    fn stale_first_exit_with_allocating_before_callback_needs_only_one_retry() {
        allocator::with_isolated_allocator(|| {
            struct ResetEvents;
            impl Drop for ResetEvents {
                fn drop(&mut self) {
                    BEFORE_EXIT_SIGNALED.set(false);
                    with_tables_mut(|state| *state = Tables::new());
                }
            }
            let _reset = ResetEvents;
            with_tables_mut(|state| *state = Tables::new());
            crate::efi::tables::init_caches().unwrap();
            BEFORE_CALLS.store(0, Relaxed);
            EXIT_CALLS.store(0, Relaxed);
            EXIT_BLOCKED_CHANGES.store(false, Relaxed);
            allocator::force_add_region(RAM, 4, allocator::MemoryType::ConventionalMemory).unwrap();
            for (group, callback) in [
                (EFI_EVENT_GROUP_EXIT_BOOT_SERVICES, exit as efi::EventNotify),
                (EFI_EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES, before),
            ] {
                let mut event = core::ptr::null_mut();
                assert_eq!(
                    create_event_ex(
                        efi::EVT_NOTIFY_SIGNAL,
                        efi::TPL_CALLBACK,
                        Some(callback),
                        core::ptr::null(),
                        &group,
                        &mut event,
                    ),
                    Status::SUCCESS
                );
            }
            let initial = allocator::get_map_key();
            assert_eq!(
                attempt_exit_boot_services(
                    initial - 1,
                    || panic!("MAT preparation ran on a stale key"),
                    || panic!("DMA was quiesced on a stale key"),
                    |()| panic!("handoff finished on a stale key"),
                ),
                Err(Status::INVALID_PARAMETER)
            );
            assert_eq!(BEFORE_CALLS.load(Relaxed), 1);
            assert_eq!(EXIT_CALLS.load(Relaxed), 0);
            let fresh = allocator::get_map_key();
            assert_eq!(fresh, initial + 1);

            let mut handle = core::ptr::null_mut();
            TIMER_FIRED.store(false, Relaxed);
            assert_eq!(
                create_event(
                    efi::EVT_TIMER | efi::EVT_NOTIFY_SIGNAL,
                    efi::TPL_NOTIFY,
                    Some(timer),
                    core::ptr::null_mut(),
                    &mut handle
                ),
                Status::SUCCESS
            );
            assert_eq!(set_timer(handle, efi::TIMER_RELATIVE, 0), Status::SUCCESS);
            let quiesced = core::cell::Cell::new(false);
            assert_eq!(
                attempt_exit_boot_services(
                    fresh,
                    || {
                        assert_eq!(BEFORE_CALLS.load(Relaxed), 1);
                        assert_eq!(EXIT_CALLS.load(Relaxed), 0);
                        assert!(!allocator::exit_in_progress());
                        Ok(())
                    },
                    || {
                        assert_eq!(EXIT_CALLS.load(Relaxed), 1);
                        assert!(EXIT_BLOCKED_CHANGES.load(Relaxed));
                        assert!(!TIMER_FIRED.load(Relaxed));
                        assert!(allocator::exit_in_progress());
                        assert_eq!(allocator::get_map_key(), fresh);
                        assert_eq!(
                            allocator::release_boot_services_pages(RAM, 1),
                            Status::SUCCESS
                        );
                        assert_eq!(allocator::get_map_key(), fresh);
                        assert_eq!(
                            allocator::get_memory_type_at(RAM),
                            Some(allocator::MemoryType::BootServicesData)
                        );
                        quiesced.set(true);
                    },
                    |()| {
                        assert!(quiesced.get());
                        assert_eq!(allocator::get_map_key(), fresh + 1);
                        assert_eq!(
                            allocator::get_memory_type_at(RAM),
                            Some(allocator::MemoryType::ConventionalMemory)
                        );
                    },
                ),
                Ok(())
            );
            assert_eq!(BEFORE_CALLS.load(Relaxed), 1);
            assert_eq!(EXIT_CALLS.load(Relaxed), 1);
        });
    }
}
