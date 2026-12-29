use crate::cell::Local;
use crate::platform::{Key, KeyState};
use alloc::{boxed::Box, vec::Vec};

/// EFI shift state flags (from UEFI spec Table 107)
pub mod efi_shift_state {
    pub const SHIFT_STATE_VALID: u32 = 0x8000_0000;
    pub const RIGHT_SHIFT_PRESSED: u32 = 0x0000_0001;
    pub const LEFT_SHIFT_PRESSED: u32 = 0x0000_0002;
    pub const RIGHT_CONTROL_PRESSED: u32 = 0x0000_0004;
    pub const LEFT_CONTROL_PRESSED: u32 = 0x0000_0008;
    pub const RIGHT_ALT_PRESSED: u32 = 0x0000_0010;
    pub const LEFT_ALT_PRESSED: u32 = 0x0000_0020;
    pub const RIGHT_LOGO_PRESSED: u32 = 0x0000_0040;
    pub const LEFT_LOGO_PRESSED: u32 = 0x0000_0080;
}

/// EFI toggle state flags (from UEFI spec Table 108)
pub mod efi_toggle_state {
    pub const TOGGLE_STATE_VALID: u8 = 0x80;
    pub const KEY_STATE_EXPOSED: u8 = 0x40;
    pub const SCROLL_LOCK_ACTIVE: u8 = 0x01;
    pub const NUM_LOCK_ACTIVE: u8 = 0x02;
    pub const CAPS_LOCK_ACTIVE: u8 = 0x04;
}

pub trait KeyboardDevice {
    fn is_available(&mut self) -> bool {
        true
    }

    fn is_pending(&mut self) -> bool {
        false
    }

    fn wait_until_settled(&mut self) {}

    fn read_key(&mut self) -> Option<Key>;

    fn read_key_with_state(&mut self) -> Option<(Key, KeyState)> {
        let key = self.read_key()?;
        Some((key, self.key_state()))
    }

    fn key_state(&mut self) -> KeyState {
        KeyState::default()
    }

    fn usb_identity(&self) -> Option<(usize, u8)> {
        None
    }

    fn stop(&mut self) {}
}

static DEVICES: Local<Vec<Box<dyn KeyboardDevice>>> = Local::new(Vec::new());

pub fn register(device: Box<dyn KeyboardDevice>) {
    DEVICES.borrow_mut().push(device);
}

pub fn is_usb_registered(controller_idx: usize, device_address: u8) -> bool {
    DEVICES
        .borrow()
        .iter()
        .any(|device| device.usb_identity() == Some((controller_idx, device_address)))
}

pub fn unregister_usb(controller_idx: usize, device_address: u8) {
    DEVICES
        .borrow_mut()
        .retain(|device| device.usb_identity() != Some((controller_idx, device_address)));
}

fn with_devices<R>(f: impl FnOnce(&mut Vec<Box<dyn KeyboardDevice>>) -> R) -> R {
    let mut devices = core::mem::take(&mut *DEVICES.borrow_mut());
    let result = f(&mut devices);
    let mut registered = DEVICES.borrow_mut();
    devices.append(&mut registered);
    *registered = devices;
    result
}

pub fn is_available() -> bool {
    with_devices(|devices| devices.iter_mut().any(|device| device.is_available()))
}

pub fn is_pending() -> bool {
    with_devices(|devices| devices.iter_mut().any(|device| device.is_pending()))
}

pub fn wait_until_settled() {
    with_devices(|devices| {
        devices
            .iter_mut()
            .for_each(|device| device.wait_until_settled())
    });
}

pub fn init() {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        crate::drivers::keyboard::init();
        register(Box::new(crate::drivers::keyboard::Ps2Keyboard));
    }
}

pub fn cleanup() {
    let mut devices = core::mem::take(&mut *DEVICES.borrow_mut());
    devices.iter_mut().for_each(|device| device.stop());
    core::mem::forget(devices);
}

pub fn try_read_key() -> Option<(u16, u16)> {
    with_devices(|devices| devices.iter_mut().find_map(|device| device.read_key()))
        .map(|key| (key.scancode, key.unicode_char))
}

pub fn try_read_key_with_state() -> Option<(Key, KeyState)> {
    with_devices(|devices| {
        devices
            .iter_mut()
            .find_map(|device| device.read_key_with_state())
    })
}

pub fn get_efi_key_state() -> (u32, u8) {
    let state = with_devices(|devices| {
        devices.iter_mut().map(|device| device.key_state()).fold(
            KeyState::default(),
            |all, state| KeyState {
                shift_state: all.shift_state | state.shift_state,
                toggle_state: all.toggle_state | state.toggle_state,
            },
        )
    });
    (
        state.shift_state | efi_shift_state::SHIFT_STATE_VALID,
        state.toggle_state | efi_toggle_state::TOGGLE_STATE_VALID,
    )
}

pub struct PlatformKeyboard(pub &'static mut dyn crate::platform::ConsoleInput);

impl KeyboardDevice for PlatformKeyboard {
    fn read_key(&mut self) -> Option<Key> {
        self.0.poll();
        self.0.read_key()
    }

    fn read_key_with_state(&mut self) -> Option<(Key, KeyState)> {
        self.0.poll();
        self.0.read_key_with_state()
    }

    fn key_state(&mut self) -> KeyState {
        self.0.key_state()
    }
}
