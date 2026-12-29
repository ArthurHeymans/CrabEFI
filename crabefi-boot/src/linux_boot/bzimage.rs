//! Reference: https://www.kernel.org/doc/html/latest/arch/x86/boot.html

use super::params::{BootParams, E820MapError, HEADER_OFFSET, SetupHeader};

#[derive(Debug)]
pub enum BzImageError {
    FileTooSmall,
    InvalidMagic,
    UnsupportedVersion,
    NotRelocatable,
    Missing64BitEntry,
    EntryOutsideImage,
    InvalidAlignment,
    ReadError,
    KernelTooLarge,
    NoInitrdMemory,
    CmdLineTooLong,
}

pub const BOOT_PARAMS_ADDR: u64 = 0x10000;

pub const CMDLINE_ADDR: u32 = 0x4b000;

pub const CMDLINE_MAX_SIZE: usize = 0x10000;

#[derive(Debug)]
pub struct BzImage {
    pub header: SetupHeader,
    pub setup_size: u32,
    pub kernel_size: u32,
    pub file_size: u32,
}

impl BzImage {
    pub fn parse_header(data: &[u8], total_size: u32) -> Result<Self, BzImageError> {
        if data.len() < 1024 {
            return Err(BzImageError::FileTooSmall);
        }

        let header = unsafe {
            let ptr = data.as_ptr().add(HEADER_OFFSET) as *const SetupHeader;
            ptr.read_unaligned()
        };

        if !header.is_valid() {
            let boot_flag = header.boot_flag;
            let hdr = header.header;
            log::error!(
                "Invalid bzImage magic: boot_flag={:#x}, header={:?}",
                boot_flag,
                hdr
            );
            return Err(BzImageError::InvalidMagic);
        }

        if !header.is_version_supported() {
            let version = header.version;
            log::error!(
                "Unsupported boot protocol version: {:#x} (need >= {:#x})",
                version,
                SetupHeader::MIN_VERSION
            );
            return Err(BzImageError::UnsupportedVersion);
        }

        if !header.is_relocatable() {
            log::error!("Kernel is not relocatable");
            return Err(BzImageError::NotRelocatable);
        }

        // xloadflags is defined starting with boot protocol 2.12.
        if header.version < 0x020c || !header.has_64bit_entry() {
            log::error!("bzImage does not advertise a 64-bit entry point");
            return Err(BzImageError::Missing64BitEntry);
        }

        let setup_size = header.setup_size();
        let Some(kernel_size) = total_size.checked_sub(setup_size).filter(|size| *size > 0) else {
            log::error!(
                "bzImage setup ({}B) leaves no kernel in {}B file",
                setup_size,
                total_size
            );
            return Err(BzImageError::FileTooSmall);
        };

        if header.entry64_offset() >= u64::from(kernel_size) {
            return Err(BzImageError::EntryOutsideImage);
        }

        // The decompressor rounds its load address up to this alignment.
        let alignment = header.kernel_alignment;
        if !alignment.is_power_of_two() {
            log::error!("Invalid bzImage kernel alignment: {alignment:#x}");
            return Err(BzImageError::InvalidAlignment);
        }

        let version = header.version;
        let relocatable = header.is_relocatable();
        log::info!(
            "bzImage: version={:#x}, setup={}B, kernel={}B, relocatable={}",
            version,
            setup_size,
            kernel_size,
            relocatable
        );

        Ok(Self {
            header,
            setup_size,
            kernel_size,
            file_size: total_size,
        })
    }

    pub fn entry_point_64(&self, kernel_addr: u64) -> u64 {
        kernel_addr + self.header.entry64_offset()
    }

    pub fn efi_handover_entry(&self, kernel_addr: u64) -> Option<u64> {
        self.efi_handover_offset()
            .map(|offset| kernel_addr + offset)
    }

    pub fn has_efi_handover(&self) -> bool {
        self.efi_handover_offset().is_some()
    }

    fn efi_handover_offset(&self) -> Option<u64> {
        if !self.header.supports_efi_handover() {
            return None;
        }
        let offset = u64::from(self.header.handover_offset) + self.header.entry64_offset();
        (offset < u64::from(self.kernel_size)).then_some(offset)
    }
}

/// # Safety
///
/// Caller must ensure the destination address is valid and writable.
/// The caller should validate that the address is in usable RAM before calling.
pub unsafe fn set_cmdline(cmdline: &str, addr: u32) -> Result<(), BzImageError> {
    if cmdline.len() >= CMDLINE_MAX_SIZE {
        return Err(BzImageError::CmdLineTooLong);
    }

    let dst = addr as *mut u8;
    let bytes = cmdline.as_bytes();

    // SAFETY: Caller ensures the destination address is valid and writable,
    // and that the address is in usable RAM.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());

        *dst.add(bytes.len()) = 0;
    }

    log::debug!("Command line at {:#x}: {}", addr, cmdline);

    Ok(())
}

pub fn prepare_boot_params(
    backend: &dyn super::LinuxMemoryBackend,
    bzimage: &BzImage,
    acpi_rsdp: Option<u64>,
    framebuffer: Option<&crabefi_ui::FramebufferConfig>,
    cmdline_addr: u32,
) -> Result<BootParams, E820MapError> {
    let mut params = BootParams::new();

    params.hdr = bzimage.header;

    let e820_count = backend.populate_e820(&mut params)?;
    log::info!("Direct Linux E820 map built ({} entries)", e820_count);

    if let Some(rsdp) = acpi_rsdp {
        params.set_acpi_rsdp(rsdp);
    }

    if let Some(fb) = framebuffer {
        params.set_framebuffer(fb);
    }

    params.set_loader_type();

    params.set_cmdline(cmdline_addr);

    Ok(params)
}
