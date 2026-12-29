#[cfg(feature = "efi")]
use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "efi")]
static FRAMEBUFFER_HEADER_ADDR: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "efi")]
static FRAMEBUFFER_RECORD_ADDR: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "efi")]
pub fn store_framebuffer_record(record: crate::tables::FramebufferRecord) {
    FRAMEBUFFER_HEADER_ADDR.store(record.header_addr, Ordering::Relaxed);
    FRAMEBUFFER_RECORD_ADDR.store(record.record_addr, Ordering::Release);
}

/// This should be called at ExitBootServices to prevent a race condition
/// where Linux tries to use both the coreboot framebuffer (via simplefb)
/// and the EFI framebuffer (via efifb). By changing the record tag to
/// CB_TAG_UNUSED (0x0000) and recomputing the table and header checksums,
/// Linux ignores the coreboot framebuffer while `cbmem` can still validate
/// # Safety
///
/// This function modifies memory in the coreboot tables area. It must only
/// be called when it's safe to modify that memory (at ExitBootServices).
#[cfg(feature = "efi")]
pub unsafe fn invalidate_framebuffer_record() {
    let record_addr = FRAMEBUFFER_RECORD_ADDR.load(Ordering::Acquire);
    let header_addr = FRAMEBUFFER_HEADER_ADDR.load(Ordering::Relaxed);

    if record_addr != 0 && header_addr != 0 {
        let record = crate::tables::FramebufferRecord {
            header_addr,
            record_addr,
        };
        // SAFETY: caller guarantees exclusive write access to the coreboot
        // tables at ExitBootServices time.
        unsafe {
            crate::tables::invalidate_record_tag(record, crate::tables::tags::CB_TAG_FRAMEBUFFER);
        }
    } else {
        log::debug!("No coreboot framebuffer record to invalidate");
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FramebufferInfo {
    pub physical_address: u64,
    pub x_resolution: u32,
    pub y_resolution: u32,
    pub bytes_per_line: u32,
    pub bits_per_pixel: u8,
    pub red_mask_pos: u8,
    pub red_mask_size: u8,
    pub green_mask_pos: u8,
    pub green_mask_size: u8,
    pub blue_mask_pos: u8,
    pub blue_mask_size: u8,
}

impl From<crabefi::platform::FramebufferConfig> for FramebufferInfo {
    fn from(fb: crabefi::platform::FramebufferConfig) -> Self {
        Self {
            physical_address: fb.physical_address,
            x_resolution: fb.width,
            y_resolution: fb.height,
            bytes_per_line: fb.bytes_per_line(),
            bits_per_pixel: fb.bits_per_pixel,
            red_mask_pos: fb.red_mask_pos,
            red_mask_size: fb.red_mask_size,
            green_mask_pos: fb.green_mask_pos,
            green_mask_size: fb.green_mask_size,
            blue_mask_pos: fb.blue_mask_pos,
            blue_mask_size: fb.blue_mask_size,
        }
    }
}

impl From<FramebufferInfo> for crabefi::platform::FramebufferConfig {
    fn from(fb: FramebufferInfo) -> Self {
        let bpp = fb.bits_per_pixel as u32;
        Self {
            physical_address: fb.physical_address,
            width: fb.x_resolution,
            height: fb.y_resolution,
            stride: if bpp >= 8 {
                fb.bytes_per_line / (bpp / 8)
            } else {
                fb.x_resolution
            },
            bits_per_pixel: fb.bits_per_pixel,
            red_mask_pos: fb.red_mask_pos,
            red_mask_size: fb.red_mask_size,
            green_mask_pos: fb.green_mask_pos,
            green_mask_size: fb.green_mask_size,
            blue_mask_pos: fb.blue_mask_pos,
            blue_mask_size: fb.blue_mask_size,
        }
    }
}
