use heapless::Vec;

use crate::cell::{Local, LocalCell};
use crate::platform::{FirmwareInfo, FramebufferConfig, MemoryRegion};

pub const MAX_MEMORY_REGIONS: usize = 96;

pub struct Handoff {
    pub memory_regions: Vec<MemoryRegion, MAX_MEMORY_REGIONS>,

    pub acpi_rsdp: Option<u64>,

    pub efi_fw_info: Option<FirmwareInfo>,

    pub boot_events: Vec<u8, { crate::boot_event_log::MAX_BOOT_EVENTS_SIZE }>,

    pub fdt_info: crate::fdt::PlatformInfo,

    pub acpi_info: crate::fdt::PlatformInfo,
}

impl Handoff {
    const fn new() -> Self {
        Self {
            memory_regions: Vec::new(),
            acpi_rsdp: None,
            efi_fw_info: None,
            boot_events: Vec::new(),
            fdt_info: crate::fdt::PlatformInfo::new(),
            acpi_info: crate::fdt::PlatformInfo::new(),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Callbacks {
    pub hooks: Option<&'static dyn crate::platform::PlatformHooks>,
    pub reset: Option<&'static dyn crate::platform::ResetHandler>,
    pub timestamp_recorder: Option<&'static dyn crate::platform::TimestampRecorder>,
}

impl Callbacks {
    const fn new() -> Self {
        Self {
            hooks: None,
            reset: None,
            timestamp_recorder: None,
        }
    }
}

static HANDOFF: Local<Handoff> = Local::new(Handoff::new());
static FRAMEBUFFER: LocalCell<Option<FramebufferConfig>> = LocalCell::new(None);
static CALLBACKS: LocalCell<Callbacks> = LocalCell::new(Callbacks::new());

#[inline]
#[track_caller]
pub fn get() -> crate::cell::Borrowed<'static, Handoff> {
    HANDOFF.borrow()
}

#[inline]
#[track_caller]
pub fn with_mut<R>(f: impl FnOnce(&mut Handoff) -> R) -> R {
    HANDOFF.with_mut(f)
}

pub fn store_framebuffer(fb: FramebufferConfig) {
    FRAMEBUFFER.set(Some(fb));
}

pub fn framebuffer() -> Option<FramebufferConfig> {
    FRAMEBUFFER.get()
}

#[inline]
pub fn callbacks() -> Callbacks {
    CALLBACKS.get()
}

#[inline]
pub fn set_callbacks(callbacks: Callbacks) {
    CALLBACKS.set(callbacks)
}
