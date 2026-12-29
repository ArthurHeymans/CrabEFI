#[cfg(feature = "tpm")]
use core::sync::atomic::{AtomicBool, Ordering};

use r_efi::efi::Status;

use crate::drivers::block::{BlockDevice, BlockDeviceInfo};
use crate::drivers::storage::{self, StorageId};
use crate::efi;
use crate::efi::boot_services;
use crate::efi::protocols::block_io::{self, BLOCK_IO_PROTOCOL_GUID};
use crate::efi::protocols::device_path::{self, DEVICE_PATH_PROTOCOL_GUID, DevicePathInfo};
use crate::efi::protocols::disk_io::DISK_IO_PROTOCOL_GUID;
use crate::efi::protocols::simple_file_system::{self, SIMPLE_FILE_SYSTEM_GUID};
use crate::efi::protocols::storage_security::STORAGE_SECURITY_COMMAND_GUID;
use crate::fs;
use crate::menu;

#[cfg(feature = "tpm")]
static GPT_MEASURED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "tpm")]
fn measure_gpt_once(gpt: &fs::gpt::Gpt) {
    if GPT_MEASURED.load(Ordering::Relaxed) {
        return;
    }
    let event_data = match gpt.measurement_event() {
        Ok(data) => data,
        Err(error) => {
            log::warn!("Could not build GPT measurement event: {error}");
            return;
        }
    };
    if !GPT_MEASURED.swap(true, Ordering::Relaxed) {
        efi::tcg::measured_boot::measure_event_all(
            5,
            efi::tcg::types::EV_EFI_GPT_EVENT,
            &event_data,
            &event_data,
            "GPT partition table",
        );
    }
}

#[cfg(not(feature = "tpm"))]
fn measure_gpt_once(_gpt: &fs::gpt::Gpt) {}

pub(crate) const BLOCK_DEVICE_GUIDS: [r_efi::efi::Guid; 3] = [
    SIMPLE_FILE_SYSTEM_GUID,
    DISK_IO_PROTOCOL_GUID,
    BLOCK_IO_PROTOCOL_GUID,
];

pub(crate) fn retire_block_devices() {
    let mut handles = alloc::vec::Vec::new();
    for entry in &efi::tables::tables().handles {
        let ours = entry.protocols.iter().any(|protocol| {
            protocol.guid == BLOCK_IO_PROTOCOL_GUID
                && block_io::is_instance(protocol.interface.cast())
        });
        if ours {
            let has_security = entry
                .protocols
                .iter()
                .any(|protocol| protocol.guid == STORAGE_SECURITY_COMMAND_GUID);
            handles.push((entry.handle, has_security));
        }
    }
    for (handle, has_security) in handles {
        let mut guids = BLOCK_DEVICE_GUIDS.to_vec();
        if !has_security {
            guids.push(DEVICE_PATH_PROTOCOL_GUID);
        }
        let volume = boot_services::get_protocol_on_handle(handle, &SIMPLE_FILE_SYSTEM_GUID);
        let status = boot_services::uninstall_protocols(handle, &guids);
        if status == Status::SUCCESS {
            simple_file_system::retire(volume.cast());
        } else {
            log::warn!("Block device handle {handle:?} is still in use: {status:?}");
        }
    }
}

pub(crate) fn publish_disks(
    boot_disk: StorageId,
    info: BlockDeviceInfo,
    path_info: &DevicePathInfo,
    boot_partition: &fs::gpt::Partition,
) -> Option<r_efi::efi::Handle> {
    let boot_handle = publish_disk(boot_disk, info, path_info, scan_partitions)
        .into_iter()
        .find(|(partition, _)| partition.first_lba == boot_partition.first_lba)
        .map(|(_, handle)| handle)
        .or_else(|| publish_partition(boot_disk, info.block_size, path_info, boot_partition));
    for device in storage::devices() {
        if device.id == boot_disk || !crate::boot_policy::secondary_disk_allowed(&device) {
            continue;
        }
        if let Some(path_info) = DevicePathInfo::for_disk(device.id, device.pci) {
            publish_disk(
                device.id,
                device.info,
                &path_info,
                fs::gpt::read_partitions_auto,
            );
        }
    }
    boot_handle
}

fn publish_disk(
    storage: StorageId,
    info: BlockDeviceInfo,
    path_info: &DevicePathInfo,
    scan: fn(
        &mut dyn BlockDevice,
    ) -> Result<alloc::vec::Vec<fs::gpt::Partition>, fs::gpt::GptError>,
) -> alloc::vec::Vec<(fs::gpt::Partition, r_efi::efi::Handle)> {
    publish_block_device(
        "whole disk",
        held_handle(storage, 0, info.num_blocks)
            .or_else(|| efi::protocols::storage_security::disk_handle(storage)),
        || block_io::create_disk_block_io(storage, info.num_blocks, info.block_size),
        || device_path::create_disk_device_path(path_info),
    );
    let partitions = match storage::with_disk(storage, scan) {
        Ok(Ok(partitions)) => partitions,
        Ok(Err(fs::gpt::GptError::OutOfMemory)) => {
            log::error!("Out of heap scanning partitions on {:?}", storage);
            return alloc::vec::Vec::new();
        }
        Ok(Err(error)) => {
            log::debug!("No partition table on {storage:?}: {error:?}");
            return alloc::vec::Vec::new();
        }
        Err(error) => {
            log::debug!("Failed to access {:?}: {}", storage, error);
            return alloc::vec::Vec::new();
        }
    };
    partitions
        .into_iter()
        .filter_map(|partition| {
            let handle = publish_partition(storage, info.block_size, path_info, &partition)?;
            Some((partition, handle))
        })
        .collect()
}

fn held_handle(storage: StorageId, start: u64, blocks: u64) -> Option<r_efi::efi::Handle> {
    efi::tables::tables()
        .handles
        .iter()
        .find(|entry| {
            entry.protocols.iter().any(|protocol| {
                protocol.guid == BLOCK_IO_PROTOCOL_GUID
                    && block_io::is_view_of(protocol.interface.cast(), storage, start, blocks)
            })
        })
        .map(|entry| entry.handle)
}

fn publish_partition(
    storage: StorageId,
    block_size: u32,
    path_info: &DevicePathInfo,
    partition: &fs::gpt::Partition,
) -> Option<r_efi::efi::Handle> {
    let blocks = partition.size_sectors();
    let handle = publish_block_device(
        "partition",
        held_handle(storage, partition.first_lba, blocks),
        || {
            block_io::create_partition_block_io(
                storage,
                partition.number,
                partition.first_lba,
                blocks,
                block_size,
            )
        },
        || {
            device_path::create_partition_device_path(
                path_info,
                partition.number,
                partition.first_lba,
                blocks,
                partition.signature(),
            )
        },
    )?;
    if !boot_services::get_protocol_on_handle(handle, &SIMPLE_FILE_SYSTEM_GUID).is_null() {
        return Some(handle);
    }
    let volume = simple_file_system::create_protocol(storage, partition.first_lba, blocks);
    if !volume.is_null()
        && !efi::install(
            "SimpleFileSystem",
            handle,
            &SIMPLE_FILE_SYSTEM_GUID,
            volume.cast(),
        )
    {
        simple_file_system::discard_unpublished(volume);
    }
    Some(handle)
}

fn publish_block_device(
    what: &str,
    existing: Option<r_efi::efi::Handle>,
    block_io: impl FnOnce() -> *mut block_io::BlockIoProtocol,
    device_path: impl FnOnce() -> *mut r_efi::protocols::device_path::Protocol,
) -> Option<r_efi::efi::Handle> {
    let has = |handle, guid| !boot_services::get_protocol_on_handle(handle, guid).is_null();
    let handle = match existing {
        Some(handle) if has(handle, &BLOCK_IO_PROTOCOL_GUID) => handle,
        _ => {
            let block_io = block_io();
            if block_io.is_null() {
                return None;
            }
            let handle = existing.or_else(boot_services::create_handle)?;
            efi::install("BlockIO", handle, &BLOCK_IO_PROTOCOL_GUID, block_io.cast());
            handle
        }
    };
    efi::protocols::disk_io::install_disk_io_on_handle(handle);
    if !has(handle, &DEVICE_PATH_PROTOCOL_GUID) {
        efi::install(
            "DevicePath",
            handle,
            &DEVICE_PATH_PROTOCOL_GUID,
            device_path().cast(),
        );
    }
    log::info!("Block device handle {handle:?}: {what}");
    Some(handle)
}

fn scan_partitions(
    disk: &mut dyn BlockDevice,
) -> Result<alloc::vec::Vec<fs::gpt::Partition>, fs::gpt::GptError> {
    match fs::gpt::Gpt::read(disk) {
        Ok(gpt) => {
            measure_gpt_once(&gpt);
            Ok(gpt.into_partitions())
        }
        Err(fs::gpt::GptError::OutOfMemory) => Err(fs::gpt::GptError::OutOfMemory),
        Err(error) => {
            log::debug!("GPT partition scan failed: {:?}; trying MBR", error);
            fs::gpt::read_mbr_partitions(disk)
        }
    }
}

pub(crate) fn try_boot_path_from_esp(
    device_handle: r_efi::efi::Handle,
    esp: &fs::gpt::Partition,
    storage: StorageId,
    boot_path: &str,
    load_options: &[u8],
) -> bool {
    if boot_services::get_protocol_on_handle(device_handle, &SIMPLE_FILE_SYSTEM_GUID).is_null() {
        log::error!("The boot partition has no readable FAT file system");
        return false;
    }

    let image = match storage::with_disk(storage, |disk| {
        read_bootloader(disk, esp.first_lba, boot_path)
    }) {
        Ok(Ok(image)) => image,
        Ok(Err(_)) => return false,
        Err(error) => {
            log::error!("Failed to access {:?}: {}", storage, error);
            return false;
        }
    };

    match execute_bootloader(image, boot_path, device_handle, load_options) {
        Ok(()) => true,
        Err(e) => {
            log::error!("Failed to execute bootloader: {:?}", e);
            false
        }
    }
}

#[cfg(feature = "net-boot")]
pub(crate) fn boot_efi_image_buffer(
    buf: crate::net_boot::DownloadBuffer,
    boot_path: &str,
    device_handle: r_efi::efi::Handle,
) -> bool {
    if buf.is_empty() {
        return false;
    }
    let (buffer, len) = buf.into_pool_ptr();
    if buffer.is_null() {
        return false;
    }
    let image = BootloaderImage { buffer, len };
    match execute_bootloader(image, boot_path, device_handle, &[]) {
        Ok(()) => true,
        Err(e) => {
            log::error!("net-boot: failed to execute {}: {:?}", boot_path, e);
            false
        }
    }
}

struct BootloaderImage {
    buffer: *mut u8,
    len: usize,
}

fn read_bootloader(
    disk: &mut dyn BlockDevice,
    partition_start: u64,
    path: &str,
) -> Result<BootloaderImage, Status> {
    use efi::allocator::{MemoryType, allocate_pool, free_pool};

    let mut fat = fs::fat::FatFilesystem::new(disk, partition_start).map_err(|e| {
        log::error!("Failed to mount FAT filesystem: {:?}", e);
        Status::VOLUME_CORRUPTED
    })?;
    let file_size = fat.file_size(path).map_err(|e| {
        log::warn!("Bootloader not found: {:?}", e);
        Status::NOT_FOUND
    })?;
    log::info!("Loading bootloader: {} ({} bytes)", path, file_size);

    let buffer = allocate_pool(MemoryType::LoaderData, file_size as usize)?;
    // SAFETY: the pool allocation spans file_size bytes and is exclusively owned here.
    let slice = unsafe { core::slice::from_raw_parts_mut(buffer, file_size as usize) };
    match fat.read_file_all(path, slice) {
        Ok(len) => Ok(BootloaderImage { buffer, len }),
        Err(e) => {
            log::error!("Failed to read bootloader file: {:?}", e);
            let _ = free_pool(buffer);
            Err(Status::DEVICE_ERROR)
        }
    }
}

fn execute_bootloader(
    image: BootloaderImage,
    path: &str,
    device_handle: r_efi::efi::Handle,
    load_options: &[u8],
) -> Result<(), Status> {
    use efi::allocator::free_pool;

    let device_dp =
        boot_services::get_protocol_on_handle(device_handle, &DEVICE_PATH_PROTOCOL_GUID);
    let full_path = device_path::create_loaded_image_device_path(device_dp.cast(), path);
    if full_path.is_null() {
        let _ = free_pool(image.buffer);
        return Err(Status::OUT_OF_RESOURCES);
    }
    // SAFETY: the pool buffer holds the image.len bytes read from the file.
    let source = unsafe { core::slice::from_raw_parts(image.buffer, image.len) };
    let loaded = LoadedBootImage::load(source, full_path, device_handle);
    let _ = free_pool(image.buffer);
    let _ = free_pool(full_path.cast());
    let loaded = loaded?.with_load_options(load_options)?;

    log::info!("Executing bootloader...");
    let status = loaded.start();
    log::info!("Bootloader returned with status: {:?}", status);
    status
}

pub(crate) struct LoadedBootImage {
    handle: r_efi::efi::Handle,
}

impl LoadedBootImage {
    pub(crate) fn load(
        source: &[u8],
        file_path: *mut r_efi::protocols::device_path::Protocol,
        device: r_efi::efi::Handle,
    ) -> Result<Self, Status> {
        use efi::protocols::loaded_image::LOADED_IMAGE_PROTOCOL_GUID;

        let bs = boot_services::get_boot_services();
        let mut handle = core::ptr::null_mut();
        crate::timestamp::record(crate::timestamp::TS_CRABEFI_OS_LOADER_LOAD);
        // SAFETY: the table is installed for this boot; both buffers are live
        // for the call, and LoadImage writes the new handle to `handle`.
        let status = unsafe {
            ((*bs).load_image)(
                r_efi::efi::Boolean::TRUE,
                efi::get_firmware_handle(),
                file_path,
                source.as_ptr().cast_mut().cast(),
                source.len(),
                &mut handle,
            )
        };
        if status != Status::SUCCESS {
            if !handle.is_null() {
                // SAFETY: LoadImage wrote this handle for the rejected image.
                let _ = unsafe { ((*bs).unload_image)(handle) };
            }
            return Err(status);
        }
        let protocol = boot_services::get_protocol_on_handle(handle, &LOADED_IMAGE_PROTOCOL_GUID)
            .cast::<r_efi::protocols::loaded_image::Protocol>();
        if protocol.is_null() {
            // SAFETY: `handle` came from the successful LoadImage call.
            let _ = unsafe { ((*bs).unload_image)(handle) };
            return Err(Status::PROTOCOL_ERROR);
        }
        // SAFETY: LoadImage installed the protocol on the new handle; it
        // stays installed until the image is started or unloaded.
        unsafe {
            if (*protocol).device_handle.is_null() {
                (*protocol).device_handle = device;
                log::info!("LoadedImage.DeviceHandle set to {device:?}");
            }
        }
        Ok(Self { handle })
    }

    pub(crate) fn with_load_options(self, load_options: &[u8]) -> Result<Self, Status> {
        if load_options.is_empty() {
            return Ok(self);
        }
        match boot_services::set_image_load_options(self.handle, load_options) {
            Ok(()) => Ok(self),
            Err(status) => {
                let bs = boot_services::get_boot_services();
                // SAFETY: the handle came from a successful LoadImage and was
                // never started.
                let _ = unsafe { ((*bs).unload_image)(self.handle) };
                Err(status)
            }
        }
    }

    pub(crate) fn start(self) -> Result<(), Status> {
        let bs = boot_services::get_boot_services();
        crate::timestamp::record(crate::timestamp::TS_CRABEFI_OS_LOADER_START);
        // SAFETY: the handle came from a successful LoadImage; no exit data is
        // requested.
        let status = unsafe {
            ((*bs).start_image)(self.handle, core::ptr::null_mut(), core::ptr::null_mut())
        };
        if status == Status::SUCCESS {
            Ok(())
        } else {
            // SAFETY: the handle is the loaded image from this invocation.
            let _ = unsafe { ((*bs).unload_image)(self.handle) };
            Err(status)
        }
    }
}

pub fn device_path_info_from_entry(entry: &menu::BootEntry) -> Option<DevicePathInfo> {
    let info = DevicePathInfo::for_disk(entry.storage, entry.pci)?;
    Some(match info {
        DevicePathInfo::Ahci { pci, port } if entry.partition_num == 0 => {
            DevicePathInfo::AhciCdrom {
                pci,
                port,
                boot_entry: 0,
                partition_start: entry.partition.first_lba,
                partition_size: entry
                    .partition
                    .last_lba
                    .saturating_sub(entry.partition.first_lba)
                    + 1,
            }
        }
        info => info,
    })
}
