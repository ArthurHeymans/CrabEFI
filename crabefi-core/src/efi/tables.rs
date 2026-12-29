use alloc::vec::Vec;

use r_efi::efi::{self, Guid, Handle};

use crate::cell::Local;
#[cfg(feature = "tpm")]
use crate::efi::tcg::types::TaggedDigest;

static TABLES: Local<Tables> = Local::new(Tables::new());

#[inline]
#[track_caller]
pub fn tables() -> crate::cell::Borrowed<'static, Tables> {
    TABLES.borrow()
}

#[inline]
#[track_caller]
pub fn with_tables_mut<R>(f: impl FnOnce(&mut Tables) -> R) -> R {
    TABLES.with_mut(f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TableInitError;

impl core::fmt::Display for TableInitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "out of memory while allocating EFI state tables")
    }
}

pub fn init_caches() -> Result<(), TableInitError> {
    with_tables_mut(|efi| {
        if efi.events.is_empty() {
            efi.events
                .try_reserve_exact(MAX_EVENTS)
                .map_err(|_| TableInitError)?;
            efi.events.extend((0..MAX_EVENTS).map(EventSlot::for_slot));
        }
        efi.handles
            .try_reserve(INITIAL_HANDLES)
            .map_err(|_| TableInitError)?;
        efi.loaded_images
            .try_reserve(INITIAL_LOADED_IMAGES)
            .map_err(|_| TableInitError)?;
        Ok(())
    })
}

const INITIAL_HANDLES: usize = 128;

const INITIAL_LOADED_IMAGES: usize = 32;

pub const MAX_EVENTS: usize = 32;

#[derive(Clone, Copy)]
pub struct ProtocolEntry {
    pub guid: Guid,
    pub interface: *mut core::ffi::c_void,
    pub generation: u64,
}

pub struct HandleEntry {
    pub handle: Handle,
    pub protocols: Vec<ProtocolEntry>,
}

impl HandleEntry {
    pub const fn new(handle: Handle) -> Self {
        Self {
            handle,
            protocols: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum TimerType {
    Cancel = 0,
    Periodic = 1,
    Relative = 2,
}

impl TryFrom<u32> for TimerType {
    type Error = InvalidTimerType;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(TimerType::Cancel),
            1 => Ok(TimerType::Periodic),
            2 => Ok(TimerType::Relative),
            other => Err(InvalidTimerType(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTimerType(pub u32);

impl core::fmt::Display for InvalidTimerType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "invalid TimerType value {}", self.0)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EventNotifyHandler {
    pub pending: bool,
    pub tpl: efi::Tpl,
    pub function: efi::EventNotify,
    pub context: *mut core::ffi::c_void,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerSchedule {
    Cancelled,
    Relative(crate::time::Timeout),
    Periodic {
        interval_100ns: u64,
        deadline: crate::time::Timeout,
    },
}

#[derive(Clone, Copy)]
pub struct LiveEvent {
    pub generation: usize,
    pub event_type: u32,
    pub signaled: bool,
    pub notify: Option<EventNotifyHandler>,
    pub event_group: Option<efi::Guid>,
    pub timer: TimerSchedule,
}

#[derive(Clone, Copy)]
pub enum EventSlot {
    Free { generation: usize },
    Static { signaled: bool },
    Live(LiveEvent),
}

impl EventSlot {
    pub const fn empty() -> Self {
        Self::Free { generation: 0 }
    }

    pub const fn for_slot(slot_id: usize) -> Self {
        match slot_id {
            super::boot_services::KEYBOARD_EVENT_ID => Self::Static { signaled: false },
            #[cfg(feature = "ui")]
            super::boot_services::POINTER_EVENT_ID => Self::Static { signaled: false },
            _ => Self::empty(),
        }
    }

    pub const fn is_free(&self) -> bool {
        matches!(self, Self::Free { .. })
    }

    pub const fn generation(&self) -> usize {
        match self {
            Self::Free { generation } => *generation,
            Self::Static { .. } => 0,
            Self::Live(event) => event.generation,
        }
    }

    pub const fn signaled(&self) -> bool {
        match self {
            Self::Free { .. } => false,
            Self::Static { signaled } => *signaled,
            Self::Live(event) => event.signaled,
        }
    }

    pub fn set_signaled(&mut self, value: bool) {
        match self {
            Self::Free { .. } => {}
            Self::Static { signaled } => *signaled = value,
            Self::Live(event) => event.signaled = value,
        }
    }

    pub const fn as_live(&self) -> Option<&LiveEvent> {
        match self {
            Self::Free { .. } | Self::Static { .. } => None,
            Self::Live(event) => Some(event),
        }
    }

    pub fn as_live_mut(&mut self) -> Option<&mut LiveEvent> {
        match self {
            Self::Free { .. } | Self::Static { .. } => None,
            Self::Live(event) => Some(event),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageTrust {
    Allowed,
    SecurityViolation,
}

#[cfg(feature = "tpm")]
#[derive(Clone, Copy)]
pub struct DeferredImageMeasurement {
    pub pcr_index: u32,
    pub event_type: u32,
    pub digest_count: usize,
    pub digests: [TaggedDigest; 5],
    pub event_data: *mut u8,
    pub event_data_size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImagePhase {
    Loaded,
    Running,
    Resident,
}

#[derive(Clone, Copy)]
pub struct LoadedImageEntry {
    pub handle: Handle,
    pub image_base: u64,
    pub image_size: u64,
    pub entry_point: u64,
    pub alloc_base: u64,
    pub num_pages: u64,
    pub parent_handle: Handle,
    pub subsystem: u16,
    pub trust: ImageTrust,
    pub phase: ImagePhase,
    #[cfg(feature = "tpm")]
    pub deferred_measurement: Option<DeferredImageMeasurement>,
    pub load_options: *mut u8,
}

impl LoadedImageEntry {
    pub const fn empty() -> Self {
        Self {
            handle: core::ptr::null_mut(),
            image_base: 0,
            image_size: 0,
            entry_point: 0,
            alloc_base: 0,
            num_pages: 0,
            parent_handle: core::ptr::null_mut(),
            subsystem: 0,
            trust: ImageTrust::Allowed,
            phase: ImagePhase::Loaded,
            #[cfg(feature = "tpm")]
            deferred_measurement: None,
            load_options: core::ptr::null_mut(),
        }
    }
}

pub const MAX_PROTOCOL_NOTIFIES: usize = 16;

pub struct ProtocolNotifyEntry {
    pub registration: usize,
    pub protocol: Guid,
    pub event: efi::Event,
    pub cursor: u64,
}

#[derive(Clone, Copy)]
pub struct OpenProtocolEntry {
    pub handle: Handle,
    pub protocol: Guid,
    pub agent_handle: Handle,
    pub controller_handle: Handle,
    pub attributes: u32,
    pub open_count: u32,
}

pub struct Tables {
    pub handles: Vec<HandleEntry>,
    pub next_handle: usize,
    pub open_protocols: Vec<OpenProtocolEntry>,
    pub protocol_notifies: Vec<ProtocolNotifyEntry>,
    pub next_registration: usize,
    pub protocol_generation: u64,

    pub events: Vec<EventSlot>,

    pub loaded_images: Vec<LoadedImageEntry>,

    pub monotonic_count: u64,

    pub ready_to_boot_signaled: bool,
}

impl Tables {
    pub const fn new() -> Self {
        Self {
            handles: Vec::new(),
            next_handle: 1,
            open_protocols: Vec::new(),
            protocol_notifies: Vec::new(),
            next_registration: 1,
            protocol_generation: 0,
            events: Vec::new(),
            loaded_images: Vec::new(),
            monotonic_count: 0,
            ready_to_boot_signaled: false,
        }
    }

    pub fn handle(&self, handle: Handle) -> Option<&HandleEntry> {
        self.handles.iter().find(|entry| entry.handle == handle)
    }

    pub fn image(&self, handle: Handle) -> Option<&LoadedImageEntry> {
        self.loaded_images
            .iter()
            .find(|entry| entry.handle == handle)
    }

    pub fn image_mut(&mut self, handle: Handle) -> Option<&mut LoadedImageEntry> {
        self.loaded_images
            .iter_mut()
            .find(|entry| entry.handle == handle)
    }
}

impl Default for Tables {
    fn default() -> Self {
        Self::new()
    }
}
