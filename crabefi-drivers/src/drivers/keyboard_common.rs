//! Keyboards
//!
//! PS/2 and USB HID keyboards, the platform's console input and peripheral
//! drivers each register a [`KeyboardDevice`]. Console and menu code read keys
//! from all of them through [`try_read_key`] and [`get_efi_key_state`].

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

// ============================================================================
// Keyboard devices
// ============================================================================

/// A keyboard or equivalent key source.
pub trait KeyboardDevice {
    /// Whether initialization succeeded and this device can accept input.
    /// Deferred drivers must override this; registration alone is not readiness.
    fn is_available(&mut self) -> bool {
        true
    }

    /// Whether initialization is still in flight (for example, a deferred
    /// PS/2 keyboard reset/BAT) and could still become available.
    fn is_pending(&mut self) -> bool {
        false
    }

    /// Wait for any in-flight initialization to settle into ready or failed.
    fn wait_until_settled(&mut self) {}

    /// Next key press, or `None` when none is waiting. Must not wait for input.
    fn read_key(&mut self) -> Option<Key>;

    /// A key with the modifiers that accompanied it. Buffered devices should
    /// override this instead of sampling state after processing releases.
    fn read_key_with_state(&mut self) -> Option<(Key, KeyState)> {
        let key = self.read_key()?;
        Some((key, self.key_state()))
    }

    /// Pressed modifiers and active toggles, without the VALID bits.
    fn key_state(&mut self) -> KeyState {
        KeyState::default()
    }

    /// USB identity `(controller_idx, device_address)` if this is a USB keyboard.
    fn usb_identity(&self) -> Option<(usize, u8)> {
        None
    }

    /// Hand the device to the OS. Must not allocate or change the EFI memory
    /// map.
    fn stop(&mut self) {}
}

static DEVICES: Local<Vec<Box<dyn KeyboardDevice>>> = Local::new(Vec::new());

/// Register a keyboard for the rest of boot services.
pub fn register(device: Box<dyn KeyboardDevice>) {
    DEVICES.borrow_mut().push(device);
}

/// Whether a USB keyboard with `(controller_idx, device_address)` is already registered.
pub fn is_usb_registered(controller_idx: usize, device_address: u8) -> bool {
    DEVICES
        .borrow()
        .iter()
        .any(|device| device.usb_identity() == Some((controller_idx, device_address)))
}

/// Remove a disconnected USB keyboard from the registry.
pub fn unregister_usb(controller_idx: usize, device_address: u8) {
    DEVICES
        .borrow_mut()
        .retain(|device| device.usb_identity() != Some((controller_idx, device_address)));
}

/// Run `f` on the registered devices without holding a borrow across their
/// callbacks.
fn with_devices<R>(f: impl FnOnce(&mut Vec<Box<dyn KeyboardDevice>>) -> R) -> R {
    let mut devices = core::mem::take(&mut *DEVICES.borrow_mut());
    let result = f(&mut devices);
    let mut registered = DEVICES.borrow_mut();
    devices.append(&mut registered);
    *registered = devices;
    result
}

/// Whether any registered keyboard is ready, without consuming a key.
pub fn is_available() -> bool {
    with_devices(|devices| devices.iter_mut().any(|device| device.is_available()))
}

/// Whether any registered keyboard is still finishing deferred initialization.
pub fn is_pending() -> bool {
    with_devices(|devices| devices.iter_mut().any(|device| device.is_pending()))
}

/// Wait for all registered keyboards with deferred initialization to settle.
pub fn wait_until_settled() {
    with_devices(|devices| {
        devices
            .iter_mut()
            .for_each(|device| device.wait_until_settled())
    });
}

/// Initialize and register the PS/2 keyboard. USB keyboards register when
/// USB is enumerated.
pub fn init() {
    #[cfg(target_arch = "x86_64")]
    {
        crate::drivers::keyboard::init();
        register(Box::new(crate::drivers::keyboard::Ps2Keyboard));
    }
}

/// Hand every keyboard to the OS before ExitBootServices.
pub fn cleanup() {
    let mut devices = core::mem::take(&mut *DEVICES.borrow_mut());
    devices.iter_mut().for_each(|device| device.stop());
    // No deallocation during the handoff.
    core::mem::forget(devices);
}

/// Read a key from the first keyboard that has one.
///
/// Returns `(scan_code, unicode_char)` following EFI conventions.
pub fn try_read_key() -> Option<(u16, u16)> {
    with_devices(|devices| devices.iter_mut().find_map(|device| device.read_key()))
        .map(|key| (key.scancode, key.unicode_char))
}

/// Read a UI key and sample modifiers from that same device at dequeue time.
/// Keep the legacy tuple API unchanged for EFI console consumers.
pub fn try_read_key_with_state() -> Option<(Key, KeyState)> {
    with_devices(|devices| {
        devices
            .iter_mut()
            .find_map(|device| device.read_key_with_state())
    })
}

/// Combined EFI shift and toggle state of every keyboard, with VALID bits.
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

/// The platform's console input as a keyboard.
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

#[cfg(test)]
mod tests {
    use super::*;

    // The test harness runs tests on parallel threads, but the registry is a
    // single-hart RefCell. Serialize the tests that touch it.
    static DEVICES_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn lock_devices() -> std::sync::MutexGuard<'static, ()> {
        DEVICES_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    struct FakeUsbKeyboard {
        controller: usize,
        addr: u8,
    }

    impl KeyboardDevice for FakeUsbKeyboard {
        fn read_key(&mut self) -> Option<Key> {
            None
        }

        fn usb_identity(&self) -> Option<(usize, u8)> {
            Some((self.controller, self.addr))
        }
    }

    #[test]
    fn usb_keyboard_register_and_unregister() {
        let _devices = lock_devices();
        assert!(!is_usb_registered(99, 7));
        register(Box::new(FakeUsbKeyboard {
            controller: 99,
            addr: 7,
        }));
        assert!(is_usb_registered(99, 7));
        assert!(!is_usb_registered(99, 8));

        unregister_usb(99, 7);
        assert!(!is_usb_registered(99, 7));
    }

    struct FakePendingKeyboard {
        settled: bool,
        succeeds: bool,
    }

    impl KeyboardDevice for FakePendingKeyboard {
        fn is_available(&mut self) -> bool {
            self.settled && self.succeeds
        }

        fn is_pending(&mut self) -> bool {
            !self.settled
        }

        fn wait_until_settled(&mut self) {
            self.settled = true;
        }

        fn read_key(&mut self) -> Option<Key> {
            None
        }

        fn usb_identity(&self) -> Option<(usize, u8)> {
            Some((98, 1))
        }
    }

    #[test]
    fn pending_keyboard_settles_on_wait() {
        let _devices = lock_devices();
        register(Box::new(FakePendingKeyboard {
            settled: false,
            succeeds: true,
        }));
        assert!(is_pending());
        assert!(!is_available());

        wait_until_settled();
        assert!(!is_pending());
        assert!(is_available());

        unregister_usb(98, 1);

        register(Box::new(FakePendingKeyboard {
            settled: false,
            succeeds: false,
        }));
        assert!(is_pending());
        wait_until_settled();
        assert!(!is_pending());
        assert!(!is_available());

        unregister_usb(98, 1);
    }
}
