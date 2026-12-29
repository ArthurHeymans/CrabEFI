use core::ptr;
use r_efi::efi::{NATIVE_INTERFACE, Status};

use crate::boot::LoadedBootImage;
use crate::efi::{
    boot_services,
    protocols::device_path::{self, DEVICE_PATH_PROTOCOL_GUID},
};
use crate::firmware_phase::ReadyToBoot;

pub struct StagedImage<'a> {
    image: &'a [u8],
    load_options: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagedImageError {
    NotPe,
    NotApplication,
    InvalidLoadOptions,
}

impl<'a> StagedImage<'a> {
    pub fn new(image: &'a [u8], load_options: &'a [u8]) -> Result<Self, StagedImageError> {
        let headers = crate::pe::parse_headers(image).map_err(|_| StagedImageError::NotPe)?;
        if headers.subsystem() != crate::pe::SUBSYSTEM_EFI_APPLICATION {
            return Err(StagedImageError::NotApplication);
        }
        if !load_options.is_empty()
            && (!load_options.len().is_multiple_of(2) || !load_options.ends_with(&[0, 0]))
        {
            return Err(StagedImageError::InvalidLoadOptions);
        }
        Ok(Self {
            image,
            load_options,
        })
    }
}

pub(crate) fn run(image: StagedImage<'_>, _ready: ReadyToBoot) -> ! {
    log::info!("Memory boot: no disk, USB or network drivers initialized");
    match start(image) {
        Ok(()) => log::info!("Memory boot: EFI application returned successfully"),
        Err(status) => log::error!("Memory boot: EFI application failed: {:?}", status),
    }
    loop {
        crate::arch::halt();
    }
}

fn start(image: StagedImage<'_>) -> Result<(), Status> {
    let path = device_path::create_memory_device_path(
        image.image.as_ptr() as u64,
        image.image.len() as u64,
    );
    if path.is_null() {
        return Err(Status::OUT_OF_RESOURCES);
    }
    let mut device = ptr::null_mut();
    let mut path_guid = DEVICE_PATH_PROTOCOL_GUID;
    let bs = boot_services::get_boot_services();
    // SAFETY: the table is installed for this boot; `path` is an EFI pool
    // allocation holding a terminated device path.
    let status = unsafe {
        ((*bs).install_protocol_interface)(
            &mut device,
            &mut path_guid,
            NATIVE_INTERFACE,
            path.cast(),
        )
    };
    if status != Status::SUCCESS {
        return Err(status);
    }

    log::info!(
        "Memory boot: LoadImage from RAM ({} bytes)",
        image.image.len()
    );
    let loaded =
        LoadedBootImage::load(image.image, path, device)?.with_load_options(image.load_options)?;
    log::info!("Memory boot: StartImage");
    loaded.start()
}
