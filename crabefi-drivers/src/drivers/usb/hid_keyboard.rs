//! USB HID Keyboard Driver
//!
//! Prefer boot protocol, with descriptor-defined decoding for keyboards that
//! reject the boot protocol request (including some BMC KVM gadgets).
//!
//! # References
//! - USB HID Specification 1.11
//! - libpayload usbhid.c

use super::controller::{EndpointInfo, UsbController, UsbError, hid_request, req_type};
use super::port::{Control, Pipe, hid_report};
use crate::drivers::hid_descriptor::{input_capacity, input_size, parse};
use crate::time::Timeout;
use alloc::vec::Vec;

#[cfg(test)]
#[path = "hid_keyboard_tests.rs"]
mod tests;

// ============================================================================
// HID Boot Protocol Keyboard
// ============================================================================

/// Boot protocol keyboard report (8 bytes)
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct KeyboardReport {
    /// Modifier keys (Ctrl, Shift, Alt, GUI)
    pub modifiers: u8,
    /// Reserved byte
    pub reserved: u8,
    /// Key codes (up to 6 simultaneous keys)
    pub keys: [u8; 6],
}

impl KeyboardReport {
    /// Left Control
    pub const MOD_LEFT_CTRL: u8 = 1 << 0;
    /// Left Shift
    pub const MOD_LEFT_SHIFT: u8 = 1 << 1;
    /// Left Alt
    pub const MOD_LEFT_ALT: u8 = 1 << 2;
    /// Left GUI (Windows key)
    pub const MOD_LEFT_GUI: u8 = 1 << 3;
    /// Right Control
    pub const MOD_RIGHT_CTRL: u8 = 1 << 4;
    /// Right Shift
    pub const MOD_RIGHT_SHIFT: u8 = 1 << 5;
    /// Right Alt
    pub const MOD_RIGHT_ALT: u8 = 1 << 6;
    /// Right GUI
    pub const MOD_RIGHT_GUI: u8 = 1 << 7;

    /// Check if any shift is pressed
    pub fn shift_pressed(&self) -> bool {
        (self.modifiers & (Self::MOD_LEFT_SHIFT | Self::MOD_RIGHT_SHIFT)) != 0
    }

    /// Check if any control is pressed
    pub fn ctrl_pressed(&self) -> bool {
        (self.modifiers & (Self::MOD_LEFT_CTRL | Self::MOD_RIGHT_CTRL)) != 0
    }

    /// Check if any alt is pressed
    pub fn alt_pressed(&self) -> bool {
        (self.modifiers & (Self::MOD_LEFT_ALT | Self::MOD_RIGHT_ALT)) != 0
    }

    /// Check if a key is pressed (in this report)
    pub fn is_key_pressed(&self, keycode: u8) -> bool {
        self.keys.iter().any(|&k| k == keycode && k != 0)
    }

    /// Find new keys that weren't in the previous report
    pub fn new_keys<'a>(&'a self, prev: &'a KeyboardReport) -> impl Iterator<Item = u8> + 'a {
        self.keys
            .iter()
            .copied()
            .filter(move |&k| k != 0 && !prev.keys.contains(&k))
    }
}

// ============================================================================
// USB HID Keyboard State
// ============================================================================

/// Initial delay before key repeat starts (ms)
const REPEAT_INITIAL_DELAY_MS: u64 = 500;
/// Interval between key repeats (ms) - about 33 chars/sec
const REPEAT_INTERVAL_MS: u64 = 30;

/// Polling lifecycle for a USB HID keyboard.
enum PollHealth {
    /// Actively polling with consecutive error count and next-poll deadline.
    Active {
        errors: u8,
        next_poll: Option<Timeout>,
    },
    /// Disabled after repeated terminal failures until replug.
    Disabled,
}

/// USB HID keyboard state
pub struct UsbHidKeyboard {
    /// Controller index
    controller_idx: usize,
    /// Device address
    device_address: u8,
    /// Interface owning the boot-protocol interrupt endpoint.
    interface_number: u8,
    /// Interrupt endpoint number (USB endpoint hardware property)
    #[allow(dead_code)] // Endpoint descriptor shadow; completeness for re-enumeration.
    endpoint: u8,
    /// Max packet size (USB endpoint hardware property)
    #[allow(dead_code)] // Endpoint descriptor shadow; completeness for re-enumeration.
    max_packet: u16,
    /// Polling interval in ms (USB endpoint hardware property)
    #[allow(dead_code)] // Endpoint descriptor shadow; completeness for re-enumeration.
    interval: u8,
    /// Key translation, buffer and repeat
    pub(crate) keys: BootKeys,
    /// Polling health and rate-limiting state
    poll_health: PollHealth,
    report_buffer: Vec<u8>,
    report: Option<crate::drivers::hid_report::Keyboard>,
}

/// Boot-protocol keyboard reports turned into EFI keys, with a key buffer,
/// key repeat and lock state. Shared by every HID keyboard transport.
#[derive(Default)]
pub struct BootKeys {
    /// Previous report (for detecting changes)
    pub prev_report: KeyboardReport,
    /// Caps Lock state
    caps_lock: bool,
    /// Num Lock state
    num_lock: bool,
    /// Key buffer
    key_buffer: [u16; 16],
    /// Modifier/toggle snapshot for each queued press.
    key_states: [crate::platform::KeyState; 16],
    /// Buffer read index
    read_idx: usize,
    /// Buffer write index
    write_idx: usize,
    /// Last key for repeat
    last_key: u16,
    /// Timeout for initial repeat delay (None = no key held)
    repeat_delay_timeout: Option<Timeout>,
    /// Timeout for repeat interval
    repeat_interval_timeout: Option<Timeout>,
}

impl UsbHidKeyboard {
    /// Create a new USB HID keyboard
    pub fn new(
        controller_idx: usize,
        device_address: u8,
        endpoint: u8,
        max_packet: u16,
        interval: u8,
    ) -> Self {
        Self {
            controller_idx,
            device_address,
            interface_number: 0,
            endpoint,
            max_packet,
            interval,
            keys: BootKeys::default(),
            poll_health: PollHealth::Active {
                errors: 0,
                next_poll: None,
            },
            report_buffer: alloc::vec![0; 8],
            report: None,
        }
    }

    fn load_report(&mut self, bytes: &[u8]) {
        if let Some(descriptor) = parse(bytes)
            && let Some(capacity) = input_capacity(self.max_packet, input_size(&descriptor))
        {
            self.report = crate::drivers::hid_report::Keyboard::find(&descriptor);
            if self.report.is_some() {
                self.report_buffer.resize(capacity, 0);
            }
        }
    }

    fn use_boot_report(&mut self) -> Result<(), UsbError> {
        let capacity = input_capacity(self.max_packet, 8).ok_or(UsbError::NotSupported)?;
        self.report_buffer.resize(capacity, 0);
        self.report = None;
        Ok(())
    }

    /// Set LED state
    pub fn set_leds<C: UsbController + ?Sized>(
        &mut self,
        controller: &mut C,
    ) -> Result<(), UsbError> {
        let mut led_byte = 0u8;
        if self.keys.num_lock {
            led_byte |= 1;
        }
        if self.keys.caps_lock {
            led_byte |= 2;
        }
        // Scroll Lock would be bit 2

        let led_output = match &self.report {
            Some(report) => report.led_output,
            None => crate::drivers::hid_report::LedOutput::Unnumbered,
        };
        let mut boot_data = [led_byte];
        let mut id_data = [0u8, led_byte];
        let (w_value, payload): (u16, &mut [u8]) = match led_output {
            crate::drivers::hid_report::LedOutput::None => return Ok(()),
            crate::drivers::hid_report::LedOutput::Unnumbered => (0x0200, &mut boot_data),
            crate::drivers::hid_report::LedOutput::Numbered(id) => {
                id_data[0] = id;
                (0x0200 | u16::from(id), &mut id_data)
            }
        };
        controller.control_transfer(
            self.device_address,
            req_type::DIR_OUT | req_type::TYPE_CLASS | req_type::RCPT_INTERFACE,
            hid_request::SET_REPORT,
            w_value,
            self.interface_number as u16,
            Some(payload),
        )?;
        Ok(())
    }

    /// Get device address
    pub fn device_address(&self) -> u8 {
        self.device_address
    }

    /// Get controller index
    pub fn controller_idx(&self) -> usize {
        self.controller_idx
    }
}

impl BootKeys {
    /// Process a keyboard report
    pub fn process_report(&mut self, report: &KeyboardReport) {
        // Collect new keycodes first to avoid borrow conflict
        let new_keycodes: heapless::Vec<u8, 6> = report.new_keys(&self.prev_report).collect();

        // Process each new keycode
        for keycode in new_keycodes {
            // Handle lock keys before translation: Caps/Num Lock have no EFI keycode.
            match keycode {
                0x39 => {
                    self.caps_lock = !self.caps_lock;
                    continue;
                }
                0x53 => {
                    self.num_lock = !self.num_lock;
                    continue;
                }
                _ => {}
            }

            if let Some(efi_key) = self.translate_keycode(keycode, report) {
                self.enqueue_key(efi_key, self.efi_state_for(report.modifiers));

                // Set last key for repeat - start the initial delay timer
                self.last_key = efi_key;
                self.repeat_delay_timeout = Some(Timeout::from_ms(REPEAT_INITIAL_DELAY_MS));
                self.repeat_interval_timeout = None;
            }
        }

        // Check for key release
        if !report.keys.iter().any(|&k| k != 0) {
            self.last_key = 0;
            self.repeat_delay_timeout = None;
            self.repeat_interval_timeout = None;
        }

        self.prev_report = *report;
    }

    /// Handle key repeat using Timeout-based timing
    pub fn handle_repeat(&mut self) {
        if self.last_key == 0 {
            return;
        }

        // Check if we're still in the initial delay period
        if let Some(ref delay_timeout) = self.repeat_delay_timeout {
            if !delay_timeout.is_expired() {
                // Still waiting for initial delay
                return;
            }
            // Initial delay expired - start repeating
            self.repeat_delay_timeout = None;
            self.repeat_interval_timeout = Some(Timeout::from_ms(REPEAT_INTERVAL_MS));
            self.enqueue_key(self.last_key, self.efi_state());
            return;
        }

        // Check repeat interval
        if let Some(ref interval_timeout) = self.repeat_interval_timeout
            && interval_timeout.is_expired()
        {
            // Time for another repeat
            self.enqueue_key(self.last_key, self.efi_state());
            self.repeat_interval_timeout = Some(Timeout::from_ms(REPEAT_INTERVAL_MS));
        }
    }

    /// Enqueue a key
    fn enqueue_key(&mut self, key: u16, state: crate::platform::KeyState) {
        let next_write = (self.write_idx + 1) % self.key_buffer.len();
        if next_write != self.read_idx {
            self.key_buffer[self.write_idx] = key;
            self.key_states[self.write_idx] = state;
            self.write_idx = next_write;
        }
    }

    /// Check if keys are available
    pub fn has_key(&self) -> bool {
        self.read_idx != self.write_idx
    }

    /// Get a key from the buffer
    pub fn get_key(&mut self) -> Option<u16> {
        if self.read_idx == self.write_idx {
            return None;
        }
        let key = self.key_buffer[self.read_idx];
        self.read_idx = (self.read_idx + 1) % self.key_buffer.len();
        Some(key)
    }

    /// Translate HID keycode to EFI key
    ///
    /// Returns packed (scan_code << 8) | unicode_char
    fn translate_keycode(&self, keycode: u8, report: &KeyboardReport) -> Option<u16> {
        let raw_shift = report.shift_pressed();
        // Caps Lock only affects letter keys (a-z), not numbers/symbols
        let alpha_shift = raw_shift ^ self.caps_lock;
        let ctrl = report.ctrl_pressed();

        // EFI scan codes
        const SCAN_UP: u16 = 0x01;
        const SCAN_DOWN: u16 = 0x02;
        const SCAN_RIGHT: u16 = 0x03;
        const SCAN_LEFT: u16 = 0x04;
        const SCAN_HOME: u16 = 0x05;
        const SCAN_END: u16 = 0x06;
        const SCAN_INSERT: u16 = 0x07;
        const SCAN_DELETE: u16 = 0x08;
        const SCAN_PAGE_UP: u16 = 0x09;
        const SCAN_PAGE_DOWN: u16 = 0x0A;
        const SCAN_F1: u16 = 0x0B;
        const SCAN_F2: u16 = 0x0C;
        const SCAN_F3: u16 = 0x0D;
        const SCAN_F4: u16 = 0x0E;
        const SCAN_F5: u16 = 0x0F;
        const SCAN_F6: u16 = 0x10;
        const SCAN_F7: u16 = 0x11;
        const SCAN_F8: u16 = 0x12;
        const SCAN_F9: u16 = 0x13;
        const SCAN_F10: u16 = 0x14;
        const SCAN_F11: u16 = 0x15;
        const SCAN_F12: u16 = 0x16;
        const SCAN_ESC: u16 = 0x17;

        // Special keys (return scan_code << 8)
        let scan_code = match keycode {
            0x29 => return Some(SCAN_ESC << 8), // Escape
            0x3A => return Some(SCAN_F1 << 8),
            0x3B => return Some(SCAN_F2 << 8),
            0x3C => return Some(SCAN_F3 << 8),
            0x3D => return Some(SCAN_F4 << 8),
            0x3E => return Some(SCAN_F5 << 8),
            0x3F => return Some(SCAN_F6 << 8),
            0x40 => return Some(SCAN_F7 << 8),
            0x41 => return Some(SCAN_F8 << 8),
            0x42 => return Some(SCAN_F9 << 8),
            0x43 => return Some(SCAN_F10 << 8),
            0x44 => return Some(SCAN_F11 << 8),
            0x45 => return Some(SCAN_F12 << 8),
            0x49 => return Some(SCAN_INSERT << 8),
            0x4A => return Some(SCAN_HOME << 8),
            0x4B => return Some(SCAN_PAGE_UP << 8),
            0x4C => return Some(SCAN_DELETE << 8),
            0x4D => return Some(SCAN_END << 8),
            0x4E => return Some(SCAN_PAGE_DOWN << 8),
            0x4F => return Some(SCAN_RIGHT << 8),
            0x50 => return Some(SCAN_LEFT << 8),
            0x51 => return Some(SCAN_DOWN << 8),
            0x52 => return Some(SCAN_UP << 8),
            _ => 0,
        };

        if scan_code != 0 {
            return Some(scan_code << 8);
        }

        // Character keys
        let ch = match keycode {
            // Letters (a-z: 0x04-0x1D)
            0x04..=0x1D => {
                let base = b'a' + (keycode - 0x04);
                if ctrl {
                    base - b'a' + 1 // Ctrl+A = 1, Ctrl+Z = 26
                } else if alpha_shift {
                    base.to_ascii_uppercase()
                } else {
                    base
                }
            }

            // Numbers (1-9, 0: 0x1E-0x27)
            0x1E => {
                if raw_shift {
                    b'!'
                } else {
                    b'1'
                }
            }
            0x1F => {
                if raw_shift {
                    b'@'
                } else {
                    b'2'
                }
            }
            0x20 => {
                if raw_shift {
                    b'#'
                } else {
                    b'3'
                }
            }
            0x21 => {
                if raw_shift {
                    b'$'
                } else {
                    b'4'
                }
            }
            0x22 => {
                if raw_shift {
                    b'%'
                } else {
                    b'5'
                }
            }
            0x23 => {
                if raw_shift {
                    b'^'
                } else {
                    b'6'
                }
            }
            0x24 => {
                if raw_shift {
                    b'&'
                } else {
                    b'7'
                }
            }
            0x25 => {
                if raw_shift {
                    b'*'
                } else {
                    b'8'
                }
            }
            0x26 => {
                if raw_shift {
                    b'('
                } else {
                    b'9'
                }
            }
            0x27 => {
                if raw_shift {
                    b')'
                } else {
                    b'0'
                }
            }

            // Special characters
            0x28 => 0x0D, // Enter
            0x2A => 0x08, // Backspace
            0x2B => 0x09, // Tab
            0x2C => b' ', // Space
            0x2D => {
                if raw_shift {
                    b'_'
                } else {
                    b'-'
                }
            }
            0x2E => {
                if raw_shift {
                    b'+'
                } else {
                    b'='
                }
            }
            0x2F => {
                if raw_shift {
                    b'{'
                } else {
                    b'['
                }
            }
            0x30 => {
                if raw_shift {
                    b'}'
                } else {
                    b']'
                }
            }
            0x31 => {
                if raw_shift {
                    b'|'
                } else {
                    b'\\'
                }
            }
            0x33 => {
                if raw_shift {
                    b':'
                } else {
                    b';'
                }
            }
            0x34 => {
                if raw_shift {
                    b'"'
                } else {
                    b'\''
                }
            }
            0x35 => {
                if raw_shift {
                    b'~'
                } else {
                    b'`'
                }
            }
            0x36 => {
                if raw_shift {
                    b'<'
                } else {
                    b','
                }
            }
            0x37 => {
                if raw_shift {
                    b'>'
                } else {
                    b'.'
                }
            }
            0x38 => {
                if raw_shift {
                    b'?'
                } else {
                    b'/'
                }
            }

            // Keypad numbers (if NumLock is on)
            0x59 => {
                if self.num_lock {
                    b'1'
                } else {
                    return Some(SCAN_END << 8);
                }
            }
            0x5A => {
                if self.num_lock {
                    b'2'
                } else {
                    return Some(SCAN_DOWN << 8);
                }
            }
            0x5B => {
                if self.num_lock {
                    b'3'
                } else {
                    return Some(SCAN_PAGE_DOWN << 8);
                }
            }
            0x5C => {
                if self.num_lock {
                    b'4'
                } else {
                    return Some(SCAN_LEFT << 8);
                }
            }
            0x5D if self.num_lock => b'5',
            0x5D => return None,
            0x5E => {
                if self.num_lock {
                    b'6'
                } else {
                    return Some(SCAN_RIGHT << 8);
                }
            }
            0x5F => {
                if self.num_lock {
                    b'7'
                } else {
                    return Some(SCAN_HOME << 8);
                }
            }
            0x60 => {
                if self.num_lock {
                    b'8'
                } else {
                    return Some(SCAN_UP << 8);
                }
            }
            0x61 => {
                if self.num_lock {
                    b'9'
                } else {
                    return Some(SCAN_PAGE_UP << 8);
                }
            }
            0x62 => {
                if self.num_lock {
                    b'0'
                } else {
                    return Some(SCAN_INSERT << 8);
                }
            }
            0x63 => {
                if self.num_lock {
                    b'.'
                } else {
                    return Some(SCAN_DELETE << 8);
                }
            }

            // Keypad operators
            0x54 => b'/',
            0x55 => b'*',
            0x56 => b'-',
            0x57 => b'+',
            0x58 => 0x0D, // Keypad Enter

            _ => return None,
        };

        Some(ch as u16)
    }
}

// ============================================================================
// Keyboard lifecycle
// ============================================================================

/// Minimum poll interval in milliseconds
/// USB keyboards typically have 8-10ms poll intervals
const MIN_POLL_INTERVAL_MS: u64 = 8;

pub(super) async fn bind(pipe: Pipe) -> Result<UsbHidKeyboard, UsbError> {
    let ep = super::with_controller(pipe.controller, |host| {
        host.get_interrupt_endpoint(pipe.address)
    })
    .flatten()
    .ok_or(UsbError::DeviceNotFound)?;
    bind_with(pipe, ep, async |request, data| {
        pipe.control(request, data).await
    })
    .await
}

async fn bind_with(
    pipe: Pipe,
    ep: EndpointInfo,
    mut control: impl AsyncFnMut(Control, Option<&mut [u8]>) -> Result<usize, UsbError>,
) -> Result<UsbHidKeyboard, UsbError> {
    let mut keyboard = UsbHidKeyboard::new(
        pipe.controller,
        pipe.address,
        ep.number,
        ep.max_packet_size,
        ep.interval,
    );
    let (interface, descriptor) = hid_report(ep.number, &mut control).await?;
    keyboard.interface_number = interface;
    if let Some(descriptor) = descriptor {
        keyboard.load_report(&descriptor);
    }
    let request_type = req_type::TYPE_CLASS | req_type::RCPT_INTERFACE;
    match control(
        Control::new(
            request_type,
            hid_request::SET_PROTOCOL,
            0,
            u16::from(interface),
        ),
        None,
    )
    .await
    {
        Ok(_) => keyboard.use_boot_report()?,
        Err(error) if matches!(error, UsbError::Timeout) || keyboard.report.is_none() => {
            return Err(error);
        }
        Err(error) => log::debug!("Boot protocol rejected: {error:?}; using report descriptor"),
    }
    if let Err(error) = control(
        Control::new(
            request_type,
            hid_request::SET_IDLE,
            (30 / 4) << 8,
            u16::from(interface),
        ),
        None,
    )
    .await
    {
        log::warn!("Failed to set idle rate: {error:?}");
    }
    Ok(keyboard)
}

impl UsbHidKeyboard {
    const MAX_CONSECUTIVE_ERRORS: u8 = 3;
    const ERROR_BACKOFF_MS: u64 = 500;

    /// Poll for a new report, at most every [`MIN_POLL_INTERVAL_MS`], and
    /// generate key repeats.
    fn poll<C: UsbController + ?Sized>(&mut self, controller: &mut C) {
        let PollHealth::Active { next_poll, .. } = &mut self.poll_health else {
            return;
        };
        if next_poll.as_ref().is_some_and(|next| !next.is_expired()) {
            self.keys.handle_repeat();
            return;
        }
        *next_poll = Some(Timeout::from_ms(MIN_POLL_INTERVAL_MS));
        self.poll_report(controller);
    }

    fn poll_report<C: UsbController + ?Sized>(&mut self, controller: &mut C) {
        if matches!(self.poll_health, PollHealth::Disabled) {
            return;
        }
        // Most real keyboards require interrupt IN; GET_REPORT is only a legacy
        // controller fallback. A pending interrupt TD is not an all-keys-up report.
        let report_id = self
            .report
            .as_ref()
            .and_then(|report| report.report_id)
            .map_or(0, u16::from);
        let mut used_interrupt = true;
        let result = match controller.interrupt_transfer(
            self.device_address,
            self.endpoint,
            &mut self.report_buffer,
        ) {
            Err(UsbError::NotSupported) => {
                used_interrupt = false;
                controller.control_transfer(
                    self.device_address,
                    req_type::DIR_IN | req_type::TYPE_CLASS | req_type::RCPT_INTERFACE,
                    hid_request::GET_REPORT,
                    0x0100 | report_id,
                    self.interface_number as u16,
                    Some(&mut self.report_buffer),
                )
            }
            result => result,
        };

        match result {
            Ok(0) => {
                // Pending xHCI interrupt TD submission: do not clear errors so a
                // perpetually stalling keyboard still hits MAX_CONSECUTIVE_ERRORS.
            }
            Ok(length) => {
                if let PollHealth::Active { errors, .. } = &mut self.poll_health {
                    *errors = 0;
                }
                if let Some(report) = self.decode_report(length) {
                    let prev_leds = (self.keys.num_lock, self.keys.caps_lock);
                    self.keys.process_report(&report);
                    let next_leds = (self.keys.num_lock, self.keys.caps_lock);
                    if next_leds != prev_leds {
                        let _ = self.set_leds(controller);
                    }
                }
            }
            Err(UsbError::Nak) => {
                if let PollHealth::Active { errors, .. } = &mut self.poll_health {
                    *errors = 0;
                }
            }
            Err(error) => {
                if used_interrupt && matches!(error, UsbError::Stall) {
                    let _ =
                        controller.clear_endpoint_halt(self.device_address, self.endpoint, true);
                }
                // Release held keys so an unresponsive keyboard cannot repeat forever.
                self.keys.process_report(&KeyboardReport::default());
                if let PollHealth::Active { errors, next_poll } = &mut self.poll_health {
                    *errors = errors.saturating_add(1);
                    if *errors >= Self::MAX_CONSECUTIVE_ERRORS {
                        log::warn!(
                            "USB keyboard {}: polling repeatedly failed ({:?}); disabling until replug",
                            self.device_address,
                            error
                        );
                        self.poll_health = PollHealth::Disabled;
                    } else {
                        *next_poll = Some(Timeout::from_ms(Self::ERROR_BACKOFF_MS));
                    }
                }
                return;
            }
        }

        self.keys.handle_repeat();
    }
}

impl UsbHidKeyboard {
    fn decode_report(&self, length: usize) -> Option<KeyboardReport> {
        if let Some(report) = &self.report {
            return report.read(&self.report_buffer[..length]);
        }
        if length != 8 {
            return None;
        }
        let bytes = &self.report_buffer;
        Some(KeyboardReport {
            modifiers: bytes[0],
            reserved: bytes[1],
            keys: [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]],
        })
    }
}

impl crate::drivers::keyboard_common::KeyboardDevice for UsbHidKeyboard {
    fn read_key(&mut self) -> Option<crate::platform::Key> {
        super::with_controller(self.controller_idx, |controller| {
            UsbHidKeyboard::poll(self, controller)
        })?;
        self.keys.read_key()
    }

    fn read_key_with_state(&mut self) -> Option<(crate::platform::Key, crate::platform::KeyState)> {
        super::with_controller(self.controller_idx, |controller| {
            UsbHidKeyboard::poll(self, controller)
        })?;
        self.keys.read_key_with_state()
    }

    fn key_state(&mut self) -> crate::platform::KeyState {
        self.keys.efi_state()
    }

    fn usb_identity(&self) -> Option<(usize, u8)> {
        Some((self.controller_idx, self.device_address))
    }
}

impl BootKeys {
    /// The next buffered key as an EFI key.
    pub fn read_key(&mut self) -> Option<crate::platform::Key> {
        let key = self.get_key()?;
        Some(crate::platform::Key {
            scancode: (key >> 8) & 0xFF,
            unicode_char: key & 0xFF,
        })
    }

    pub fn read_key_with_state(
        &mut self,
    ) -> Option<(crate::platform::Key, crate::platform::KeyState)> {
        let state = self.key_states[self.read_idx];
        self.read_key().map(|key| (key, state))
    }

    /// EFI shift/toggle state bits, without the VALID flags.
    pub fn efi_state(&self) -> crate::platform::KeyState {
        self.efi_state_for(self.prev_report.modifiers)
    }

    fn efi_state_for(&self, mods: u8) -> crate::platform::KeyState {
        use crate::drivers::keyboard_common::efi_shift_state::*;
        use crate::drivers::keyboard_common::efi_toggle_state::*;

        let mut shift_state = 0u32;
        let mut toggle_state = 0u8;

        if mods & KeyboardReport::MOD_LEFT_SHIFT != 0 {
            shift_state |= LEFT_SHIFT_PRESSED;
        }
        if mods & KeyboardReport::MOD_RIGHT_SHIFT != 0 {
            shift_state |= RIGHT_SHIFT_PRESSED;
        }
        if mods & KeyboardReport::MOD_LEFT_CTRL != 0 {
            shift_state |= LEFT_CONTROL_PRESSED;
        }
        if mods & KeyboardReport::MOD_RIGHT_CTRL != 0 {
            shift_state |= RIGHT_CONTROL_PRESSED;
        }
        if mods & KeyboardReport::MOD_LEFT_ALT != 0 {
            shift_state |= LEFT_ALT_PRESSED;
        }
        if mods & KeyboardReport::MOD_RIGHT_ALT != 0 {
            shift_state |= RIGHT_ALT_PRESSED;
        }
        if mods & KeyboardReport::MOD_LEFT_GUI != 0 {
            shift_state |= LEFT_LOGO_PRESSED;
        }
        if mods & KeyboardReport::MOD_RIGHT_GUI != 0 {
            shift_state |= RIGHT_LOGO_PRESSED;
        }

        if self.caps_lock {
            toggle_state |= CAPS_LOCK_ACTIVE;
        }
        if self.num_lock {
            toggle_state |= NUM_LOCK_ACTIVE;
        }

        crate::platform::KeyState {
            shift_state,
            toggle_state,
        }
    }
}
