use crate::drivers::keyboard_common as keyboard;
use crate::efi::boot_services::KEYBOARD_EVENT_ID;
use crate::efi::protocols::console;
use crate::efi::utils::allocate_protocol_value_with_log;
use core::ffi::c_void;
use r_efi::efi::{Boolean, Event, Handle, Status};
use r_efi::protocols::simple_text_input::InputKey;
use r_efi::protocols::simple_text_input_ex;

pub const SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID: r_efi::efi::Guid =
    simple_text_input_ex::PROTOCOL_GUID;

pub type KeyState = simple_text_input_ex::KeyState;
pub type KeyData = simple_text_input_ex::KeyData;
pub type KeyNotifyFunction = simple_text_input_ex::KeyNotifyFunction;
pub type SimpleTextInputExProtocol = simple_text_input_ex::Protocol;

const MAX_KEY_NOTIFY: usize = 16;

struct KeyNotifyEntry {
    active: bool,
    key: InputKey,
    shift_state: u32,
    callback: Option<KeyNotifyFunction>,
}

impl KeyNotifyEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            key: InputKey {
                scan_code: 0,
                unicode_char: 0,
            },
            shift_state: 0,
            callback: None,
        }
    }
}

static KEY_NOTIFY_REGISTRY: spin::Mutex<[KeyNotifyEntry; MAX_KEY_NOTIFY]> =
    spin::Mutex::new([const { KeyNotifyEntry::empty() }; MAX_KEY_NOTIFY]);

extern "efiapi" fn text_input_ex_reset(
    _this: *mut SimpleTextInputExProtocol,
    _extended_verification: Boolean,
) -> Status {
    log::debug!("SimpleTextInputEx.Reset()");
    console::with_state_mut(|console| {
        console.input.reset();
    });
    Status::SUCCESS
}

extern "efiapi" fn text_input_ex_read_key_stroke(
    _this: *mut SimpleTextInputExProtocol,
    key_data: *mut KeyData,
) -> Status {
    if key_data.is_null() {
        return Status::INVALID_PARAMETER;
    }

    crate::efi::poll_idle();

    let key =
        console::with_state_mut(|console_state| console::try_read_key(&mut console_state.input));

    match key {
        Some(((scan_code, unicode_char), state)) => {
            let shift_state = state.shift_state | keyboard::efi_shift_state::SHIFT_STATE_VALID;
            let toggle_state = state.toggle_state | keyboard::efi_toggle_state::TOGGLE_STATE_VALID;
            unsafe {
                (*key_data).key.scan_code = scan_code;
                (*key_data).key.unicode_char = unicode_char;
                (*key_data).key_state.key_shift_state = shift_state;
                (*key_data).key_state.key_toggle_state = toggle_state;
            }

            log::trace!(
                "SimpleTextInputEx.ReadKeyStrokeEx: scan={:#x}, unicode={:#x}, shift={:#x}, toggle={:#x}",
                scan_code,
                unicode_char,
                shift_state,
                toggle_state
            );

            dispatch_key_notifications(scan_code, unicode_char, shift_state, toggle_state);

            Status::SUCCESS
        }
        None => {
            let (shift_state, toggle_state) = keyboard::get_efi_key_state();
            unsafe {
                (*key_data).key.scan_code = 0;
                (*key_data).key.unicode_char = 0;
                (*key_data).key_state.key_shift_state = shift_state;
                (*key_data).key_state.key_toggle_state = toggle_state;
            }
            Status::NOT_READY
        }
    }
}

extern "efiapi" fn text_input_ex_set_state(
    _this: *mut SimpleTextInputExProtocol,
    key_toggle_state: *mut u8,
) -> Status {
    if key_toggle_state.is_null() {
        return Status::INVALID_PARAMETER;
    }

    let toggle = unsafe { *key_toggle_state };
    log::debug!("SimpleTextInputEx.SetState(toggle={:#x})", toggle);

    Status::SUCCESS
}

extern "efiapi" fn text_input_ex_register_key_notify(
    _this: *mut SimpleTextInputExProtocol,
    key_data: *mut KeyData,
    key_notification_function: Option<KeyNotifyFunction>,
    notify_handle: *mut Handle,
) -> Status {
    if key_data.is_null() || notify_handle.is_null() || key_notification_function.is_none() {
        return Status::INVALID_PARAMETER;
    }

    let kd = unsafe { &*key_data };
    log::debug!(
        "SimpleTextInputEx.RegisterKeyNotify(scan={:#x}, unicode={:#x}, shift={:#x})",
        kd.key.scan_code,
        kd.key.unicode_char,
        kd.key_state.key_shift_state
    );

    let mut registry = KEY_NOTIFY_REGISTRY.lock();

    for (i, entry) in registry.iter_mut().enumerate() {
        if !entry.active {
            entry.active = true;
            entry.key = kd.key;
            entry.shift_state = kd.key_state.key_shift_state;
            entry.callback = key_notification_function;

            let handle = (i + 1) as *mut c_void;
            unsafe {
                *notify_handle = handle;
            }
            log::debug!("  -> registered as handle {:p}", handle);
            return Status::SUCCESS;
        }
    }

    log::warn!("SimpleTextInputEx: too many key notifications registered");
    Status::OUT_OF_RESOURCES
}

// SAFETY: `Option<fn>` has the ABI of `fn`, with `None` as null.
const REGISTER_KEY_NOTIFY: simple_text_input_ex::ProtocolRegisterKeyNotify = unsafe {
    core::mem::transmute::<
        extern "efiapi" fn(
            *mut SimpleTextInputExProtocol,
            *mut KeyData,
            Option<KeyNotifyFunction>,
            *mut Handle,
        ) -> Status,
        simple_text_input_ex::ProtocolRegisterKeyNotify,
    >(text_input_ex_register_key_notify)
};

extern "efiapi" fn text_input_ex_unregister_key_notify(
    _this: *mut SimpleTextInputExProtocol,
    notification_handle: Handle,
) -> Status {
    let idx = notification_handle as usize;
    log::debug!("SimpleTextInputEx.UnregisterKeyNotify(handle={})", idx);

    if idx == 0 || idx > MAX_KEY_NOTIFY {
        return Status::INVALID_PARAMETER;
    }

    let mut registry = KEY_NOTIFY_REGISTRY.lock();
    let entry = &mut registry[idx - 1];

    if !entry.active {
        return Status::INVALID_PARAMETER;
    }

    *entry = KeyNotifyEntry::empty();
    Status::SUCCESS
}

struct PendingNotify {
    callback: KeyNotifyFunction,
    key_data: KeyData,
}

fn dispatch_key_notifications(
    scan_code: u16,
    unicode_char: u16,
    shift_state: u32,
    toggle_state: u8,
) {
    let mut callbacks: [core::mem::MaybeUninit<PendingNotify>; MAX_KEY_NOTIFY] =
        [const { core::mem::MaybeUninit::uninit() }; MAX_KEY_NOTIFY];
    let mut count = 0;

    {
        let registry = KEY_NOTIFY_REGISTRY.lock();
        for entry in registry.iter() {
            if !entry.active {
                continue;
            }
            let callback = match entry.callback {
                Some(f) => f,
                None => continue,
            };

            let key_matches = (entry.key.scan_code == 0 && entry.key.unicode_char == 0)
                || (entry.key.scan_code == scan_code && entry.key.unicode_char == unicode_char);

            let shift_matches = (entry.shift_state & keyboard::efi_shift_state::SHIFT_STATE_VALID)
                == 0
                || (entry.shift_state & !keyboard::efi_shift_state::SHIFT_STATE_VALID)
                    == (shift_state & !keyboard::efi_shift_state::SHIFT_STATE_VALID);

            if key_matches && shift_matches && count < MAX_KEY_NOTIFY {
                let kd = KeyData {
                    key: InputKey {
                        scan_code,
                        unicode_char,
                    },
                    key_state: KeyState {
                        key_shift_state: shift_state,
                        key_toggle_state: toggle_state,
                    },
                };
                callbacks[count].write(PendingNotify {
                    callback,
                    key_data: kd,
                });
                count += 1;
            }
        }
    }

    for entry in callbacks.iter().take(count) {
        // Safety: we only read entries that were written above
        let pending = unsafe { entry.assume_init_ref() };
        let mut kd = pending.key_data;
        // SAFETY: this registered callback receives a live, writable KeyData
        // for the duration of the call.
        crate::efi::boot_services::with_image_callback(|| unsafe { (pending.callback)(&mut kd) });
    }
}

pub fn create_protocol() -> *mut c_void {
    let ptr = allocate_protocol_value_with_log(
        "SimpleTextInputExProtocol",
        SimpleTextInputExProtocol {
            reset: text_input_ex_reset,
            read_key_stroke_ex: text_input_ex_read_key_stroke,
            wait_for_key_ex: KEYBOARD_EVENT_ID as *mut c_void as Event,
            set_state: text_input_ex_set_state,
            register_key_notify: REGISTER_KEY_NOTIFY,
            unregister_key_notify: text_input_ex_unregister_key_notify,
        },
    );
    if ptr.is_null() {
        return core::ptr::null_mut();
    }

    log::debug!("Created SimpleTextInputExProtocol at {:p}", ptr);
    ptr as *mut c_void
}
