//! UEFI Specification 2.10, Section 12.5

use crate::cell::{LocalCell, StaticMut};
use crate::drivers::{mouse_cursor, pointer};
use crate::efi::boot_services::POINTER_EVENT_ID;
use core::ffi::c_void;
use r_efi::efi::{Boolean, Event, Status};

pub const SIMPLE_POINTER_PROTOCOL_GUID: r_efi::efi::Guid = r_efi::efi::Guid::from_fields(
    0x31878C87,
    0x0B75,
    0x11D5,
    0x9A,
    0x4F,
    &[0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
);

const RESOLUTION_X: u64 = 1;
const RESOLUTION_Y: u64 = 1;
const RESOLUTION_Z: u64 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SimplePointerState {
    pub relative_movement_x: i32,
    pub relative_movement_y: i32,
    pub relative_movement_z: i32,
    pub left_button: Boolean,
    pub right_button: Boolean,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SimplePointerMode {
    pub resolution_x: u64,
    pub resolution_y: u64,
    pub resolution_z: u64,
    pub left_button: Boolean,
    pub right_button: Boolean,
}

#[repr(C)]
pub struct SimplePointerProtocol {
    pub reset: unsafe extern "efiapi" fn(
        this: *mut SimplePointerProtocol,
        extended_verification: Boolean,
    ) -> Status,
    pub get_state: unsafe extern "efiapi" fn(
        this: *mut SimplePointerProtocol,
        state: *mut SimplePointerState,
    ) -> Status,
    pub wait_for_input: Event,
    pub mode: *mut SimplePointerMode,
}

// SAFETY: SimplePointerProtocol contains function pointers and an event handle.
// These are set once during init and remain valid for the firmware lifetime.
// CrabEFI is single-threaded.
unsafe impl Send for SimplePointerProtocol {}
unsafe impl Sync for SimplePointerProtocol {}

static LAST_ABSOLUTE: LocalCell<Option<(i32, i32)>> = LocalCell::new(None);

unsafe extern "efiapi" fn pointer_reset(
    _this: *mut SimplePointerProtocol,
    _extended_verification: Boolean,
) -> Status {
    pointer::poll();
    let _ = pointer::take();
    LAST_ABSOLUTE.set(None);
    Status::SUCCESS
}

unsafe extern "efiapi" fn pointer_get_state(
    _this: *mut SimplePointerProtocol,
    state: *mut SimplePointerState,
) -> Status {
    if state.is_null() {
        return Status::INVALID_PARAMETER;
    }

    crate::efi::poll_idle();

    pointer::poll();
    if !pointer::is_ready() {
        return Status::NOT_READY;
    }
    let pointer::PointerReport {
        mut dx,
        mut dy,
        dz,
        buttons,
        absolute,
    } = pointer::take();
    if let Some((x, y)) = absolute {
        let (width, height) = mouse_cursor::screen_size();
        let position = (
            mouse_cursor::absolute_pixel(x, width),
            mouse_cursor::absolute_pixel(y, height),
        );
        if let Some(previous) = LAST_ABSOLUTE.get() {
            dx = dx.saturating_add(position.0 - previous.0);
            dy = dy.saturating_add(position.1 - previous.1);
        }
        LAST_ABSOLUTE.set(Some(position));
    }

    unsafe {
        (*state).relative_movement_x = dx;
        (*state).relative_movement_y = dy;
        (*state).relative_movement_z = dz;
        (*state).left_button = if (buttons & 1) != 0 {
            Boolean::TRUE
        } else {
            Boolean::FALSE
        };
        (*state).right_button = if (buttons & 2) != 0 {
            Boolean::TRUE
        } else {
            Boolean::FALSE
        };
    }

    Status::SUCCESS
}

static POINTER_MODE: StaticMut<SimplePointerMode> = StaticMut::new(SimplePointerMode {
    resolution_x: RESOLUTION_X,
    resolution_y: RESOLUTION_Y,
    resolution_z: RESOLUTION_Z,
    left_button: Boolean::TRUE,
    right_button: Boolean::TRUE,
});

static POINTER_PROTOCOL: StaticMut<SimplePointerProtocol> = StaticMut::new(SimplePointerProtocol {
    reset: pointer_reset,
    get_state: pointer_get_state,
    wait_for_input: POINTER_EVENT_ID as *mut c_void as Event,
    mode: POINTER_MODE.get(),
});

pub fn get_protocol() -> *mut SimplePointerProtocol {
    POINTER_PROTOCOL.get()
}

pub fn guid() -> r_efi::efi::Guid {
    SIMPLE_POINTER_PROTOCOL_GUID
}

pub(crate) fn pointer_check_ready() -> bool {
    pointer::poll();
    pointer::is_ready()
}
