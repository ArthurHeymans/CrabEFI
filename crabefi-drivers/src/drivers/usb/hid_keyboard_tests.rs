use super::*;
use crate::drivers::usb::controller::{Direction, EndpointType, request};

#[test]
fn queued_tab_keeps_shift_after_a_release_report() {
    let mut keys = BootKeys::default();
    keys.process_report(&KeyboardReport {
        modifiers: KeyboardReport::MOD_LEFT_SHIFT,
        keys: [0x2b, 0, 0, 0, 0, 0],
        ..KeyboardReport::default()
    });
    keys.process_report(&KeyboardReport::default());
    assert_eq!(keys.efi_state().shift_state, 0);
    let (key, state) = keys.read_key_with_state().unwrap();
    assert_eq!(key.unicode_char, b'\t' as u16);
    assert_ne!(
        state.shift_state & crate::drivers::keyboard_common::efi_shift_state::LEFT_SHIFT_PRESSED,
        0
    );
}

struct Controller {
    report: [u8; 8],
    length: usize,
    supported: bool,
    get_reports: usize,
    class_indices: alloc::vec::Vec<u16>,
    descriptor: Option<alloc::vec::Vec<u8>>,
    boot_protocol_stalls: bool,
    descriptor_stalls: bool,
}

impl Controller {
    fn new() -> Self {
        Self {
            report: [0, 0, 4, 0, 0, 0, 0, 0],
            length: 8,
            supported: true,
            get_reports: 0,
            class_indices: alloc::vec::Vec::new(),
            descriptor: None,
            boot_protocol_stalls: false,
            descriptor_stalls: false,
        }
    }
}

impl UsbController for Controller {
    fn controller_type(&self) -> &'static str {
        "test"
    }
    fn control_transfer(
        &mut self,
        _device: u8,
        request_type: u8,
        req: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        if request_type & req_type::TYPE_CLASS == 0 {
            assert_eq!(req, request::GET_DESCRIPTOR);
            if value >> 8 == u16::from(super::super::controller::desc_type::HID_REPORT)
                && self.descriptor_stalls
            {
                return Err(UsbError::Stall);
            }
            return super::super::port::fake_hid_descriptor(
                value,
                index,
                data.unwrap(),
                3,
                1,
                1,
                self.descriptor.as_deref(),
            );
        }
        self.class_indices.push(index);
        if req == hid_request::SET_PROTOCOL && self.boot_protocol_stalls {
            return Err(UsbError::Stall);
        }
        if req == hid_request::GET_REPORT {
            self.get_reports += 1;
            data.unwrap()[..8].copy_from_slice(&self.report);
            return Ok(8);
        }
        Ok(0)
    }
    fn interrupt_transfer(
        &mut self,
        _device: u8,
        endpoint: u8,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        assert_eq!(endpoint, 1);
        if !self.supported {
            return Err(UsbError::NotSupported);
        }
        data[..self.length].copy_from_slice(&self.report[..self.length]);
        Ok(self.length)
    }
    fn bulk_transfer(&mut self, _: u8, _: u8, _: bool, _: &mut [u8]) -> Result<usize, UsbError> {
        unreachable!()
    }
    fn create_interrupt_queue(
        &mut self,
        _: u8,
        _: u8,
        _: bool,
        _: u16,
        _: u8,
    ) -> Result<u32, UsbError> {
        unreachable!()
    }
    fn poll_interrupt_queue(&mut self, _: u32, _: &mut [u8]) -> Option<usize> {
        unreachable!()
    }
    fn destroy_interrupt_queue(&mut self, _: u32) {
        unreachable!()
    }
}

fn bind_test_keyboard(controller: &mut Controller) -> UsbHidKeyboard {
    crate::exec::block_on(bind_with(
        Pipe {
            controller: 0,
            address: 1,
        },
        EndpointInfo {
            number: 1,
            direction: Direction::In,
            transfer_type: EndpointType::Interrupt,
            max_packet_size: 8,
            interval: 10,
            toggle: false,
        },
        async |r, data| controller.control_transfer(1, r.ty, r.request, r.value, r.index, data),
    ))
    .unwrap()
}

#[test]
fn stalled_report_descriptor_can_still_use_boot_protocol() {
    let mut controller = Controller::new();
    controller.descriptor = Some(alloc::vec![0; 40]);
    controller.descriptor_stalls = true;
    let mut keyboard = bind_test_keyboard(&mut controller);
    assert!(keyboard.report.is_none());
    keyboard.poll_report(&mut controller);
    assert_eq!(keyboard.keys.get_key(), Some(u16::from(b'a')));
}

#[test]
fn stalled_boot_protocol_uses_the_keyboard_report_descriptor_and_report_id() {
    // Standard keyboard fields, with report ID 42 rather than boot layout.
    let mut descriptor = alloc::vec![
        0x05, 1, 0x09, 6, 0xa1, 1, 0x85, 42, 0x05, 7, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0, 0x25, 1,
        0x75, 1, 0x95, 8, 0x81, 2, 0x95, 1, 0x75, 8, 0x81, 3, 0x95, 6, 0x75, 8, 0x15, 0, 0x25,
        0x65, 0x05, 7, 0x19, 0, 0x29, 0x65, 0x81, 0, 0xc0,
    ];
    let mut controller = Controller::new();
    controller.descriptor = Some(descriptor.clone());
    controller.boot_protocol_stalls = true;
    let mut keyboard = bind_test_keyboard(&mut controller);
    assert_eq!(keyboard.report_buffer.len(), 16);
    keyboard.report_buffer[..9].copy_from_slice(&[42, 0, 0, 0x52, 0, 0, 0, 0, 0]);
    let report = keyboard.decode_report(9).unwrap();
    assert_eq!(report.modifiers, 0);
    assert_eq!(report.keys[0], 0x52);
    assert!(keyboard.decode_report(8).is_none());
    keyboard.report_buffer[..9].copy_from_slice(&[42, 0, 0, 4, 0, 0, 0, 0, 0]);
    keyboard
        .keys
        .process_report(&keyboard.decode_report(9).unwrap());
    assert_eq!(keyboard.keys.get_key(), Some(u16::from(b'a')));

    // Other IDs on this interface must fit without babbling, even when their
    // reports span multiple packets and are ignored by the key decoder.
    let mut shared = descriptor.clone();
    shared.extend_from_slice(&[
        0x06, 0, 0xff, 0x09, 1, 0xa1, 1, 0x85, 43, 0x75, 8, 0x95, 32, 0x09, 1, 0x81, 2, 0xc0,
    ]);
    controller.descriptor = Some(shared);
    let mut keyboard = bind_test_keyboard(&mut controller);
    assert_eq!(keyboard.report_buffer.len(), 40);
    keyboard.report_buffer[0] = 43;
    assert!(keyboard.decode_report(33).is_none());
    keyboard.report_buffer[..9].copy_from_slice(&[42, 0, 0, 4, 0, 0, 0, 0, 0]);
    assert_eq!(keyboard.decode_report(9).unwrap().keys[0], 4);

    // Without an ID, the same stalled device uses an eight-byte report.
    descriptor.drain(6..8);
    controller.descriptor = Some(descriptor);
    let mut keyboard = bind_test_keyboard(&mut controller);
    controller.report = [0, 0, 0x52, 0, 0, 0, 0, 0];
    keyboard.poll_report(&mut controller);
    assert_eq!(keyboard.keys.get_key(), Some(0x0100));
}

#[test]
fn keyboard_polling_disables_and_releases_keys_after_repeated_errors() {
    struct FailingController {
        calls: usize,
        fail: bool,
    }
    impl UsbController for FailingController {
        fn controller_type(&self) -> &'static str {
            "failing"
        }
        fn control_transfer(
            &mut self,
            _: u8,
            _: u8,
            _: u8,
            _: u16,
            _: u16,
            data: Option<&mut [u8]>,
        ) -> Result<usize, UsbError> {
            self.calls += 1;
            if self.fail {
                return Err(UsbError::Timeout);
            }
            data.unwrap()[..8].copy_from_slice(&[0, 0, 4, 0, 0, 0, 0, 0]);
            Ok(8)
        }
        fn interrupt_transfer(&mut self, _: u8, _: u8, _: &mut [u8]) -> Result<usize, UsbError> {
            Err(UsbError::NotSupported)
        }
        fn bulk_transfer(
            &mut self,
            _: u8,
            _: u8,
            _: bool,
            _: &mut [u8],
        ) -> Result<usize, UsbError> {
            unreachable!()
        }
        fn create_interrupt_queue(
            &mut self,
            _: u8,
            _: u8,
            _: bool,
            _: u16,
            _: u8,
        ) -> Result<u32, UsbError> {
            unreachable!()
        }
        fn poll_interrupt_queue(&mut self, _: u32, _: &mut [u8]) -> Option<usize> {
            unreachable!()
        }
        fn destroy_interrupt_queue(&mut self, _: u32) {
            unreachable!()
        }
    }

    let mut keyboard = UsbHidKeyboard::new(0, 1, 1, 8, 10);
    let mut controller = FailingController {
        calls: 0,
        fail: false,
    };
    keyboard.poll_report(&mut controller);
    assert_eq!(keyboard.keys.get_key(), Some(u16::from(b'a')));
    assert!(keyboard.keys.prev_report.is_key_pressed(4));

    controller.fail = true;
    for _ in 0..5 {
        keyboard.poll_report(&mut controller);
    }
    // Stopped after MAX_CONSECUTIVE_ERRORS (3) + the 1 initial success = 4 total calls.
    assert_eq!(controller.calls, 4);
    assert!(matches!(keyboard.poll_health, PollHealth::Disabled));
    assert!(!keyboard.keys.prev_report.is_key_pressed(4));
}

#[test]
fn interrupt_reports_preserve_keys_when_pending_or_short() {
    let mut controller = Controller::new();
    let mut keyboard = UsbHidKeyboard::new(0, 1, 1, 8, 10);
    keyboard.poll_report(&mut controller);
    assert_eq!(keyboard.keys.get_key(), Some(b'a' as u16));
    assert_eq!(keyboard.keys.prev_report.keys[0], 4);
    controller.report.fill(0);
    for length in [0, 2, 7] {
        controller.length = length;
        keyboard.poll_report(&mut controller);
        assert_eq!(keyboard.keys.prev_report.keys[0], 4);
    }
    controller.length = 8;
    keyboard.poll_report(&mut controller);
    assert_eq!(keyboard.keys.prev_report.keys[0], 0);
    assert_eq!(controller.get_reports, 0);
}

#[test]
fn keyboard_arrays_resolve_selectors_and_reject_unsupported_widths() {
    // Selectors 1..26 map to usages 4..29 (letters a..z).
    let bytes = alloc::vec![
        0x05, 1, 0x09, 6, 0xa1, 1, 0x05, 7, 0x19, 4, 0x29, 29, 0x15, 1, 0x25, 26, 0x75, 8, 0x95, 6,
        0x81, 0, 0xc0,
    ];
    let descriptor = crate::drivers::hid_descriptor::parse(&bytes).unwrap();
    let keyboard = crate::drivers::hid_report::Keyboard::find(&descriptor).unwrap();
    assert_eq!(
        keyboard.read(&[1, 4, 26, 0, 27, 0]).unwrap().keys,
        [4, 7, 29, 0, 0, 0]
    );
    // Explicit usage lists are also indexed, not interpreted as raw keycodes.
    let mut explicit = bytes.clone();
    explicit.splice(8..12, [0x09, 4, 0x09, 29]);
    let descriptor = crate::drivers::hid_descriptor::parse(&explicit).unwrap();
    let keyboard = crate::drivers::hid_report::Keyboard::find(&descriptor).unwrap();
    assert_eq!(
        keyboard.read(&[1, 2, 0, 0, 0, 0]).unwrap().keys,
        [4, 29, 0, 0, 0, 0]
    );
    let mut wide = bytes;
    let size = wide.windows(2).position(|w| w == [0x75, 8]).unwrap();
    wide[size + 1] = 64;
    let descriptor = crate::drivers::hid_descriptor::parse(&wide).unwrap();
    assert!(crate::drivers::hid_report::Keyboard::find(&descriptor).is_none());
}

#[test]
fn composite_interface_is_used_for_all_class_requests() {
    let mut controller = Controller::new();
    let mut keyboard = bind_test_keyboard(&mut controller);
    keyboard.set_leds(&mut controller).unwrap();
    controller.supported = false;
    keyboard.poll_report(&mut controller);
    assert_eq!(controller.class_indices, [3, 3, 3, 3]);
    assert_eq!(controller.get_reports, 1);
}
