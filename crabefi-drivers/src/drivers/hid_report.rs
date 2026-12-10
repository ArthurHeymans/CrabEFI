//! Transport-independent HID keyboard and pointer report decoding.
//!
//! Shared by USB HID and HID-over-I2C. The descriptor, not the transport or
//! vendor identity, defines field locations, report IDs and coordinate ranges.

#[cfg(feature = "ui")]
use super::pointer::PointerReport;
use super::usb::hid_keyboard::KeyboardReport;
use alloc::vec::Vec;
use hidreport::{Field, Report, ReportDescriptor, VariableField};
#[cfg(feature = "ui")]
use hidreport::{FieldAttributes, Usage};

const GENERIC_DESKTOP: u16 = 0x01;
#[cfg(feature = "ui")]
const MOUSE: u16 = 0x02;
const KEYBOARD: u16 = 0x06;
#[cfg(feature = "ui")]
const X: u16 = 0x30;
#[cfg(feature = "ui")]
const Y: u16 = 0x31;
#[cfg(feature = "ui")]
const WHEEL: u16 = 0x38;
const KEY_CODES: u16 = 0x07;
#[cfg(feature = "ui")]
const BUTTONS: u16 = 0x09;

fn usage(page: u16, id: u16) -> u32 {
    (u32::from(page) << 16) | u32::from(id)
}

fn in_collection(field: &VariableField, collection: u32) -> bool {
    field
        .collections
        .iter()
        .any(|c| c.usages().iter().any(|u| u32::from(u) == collection))
}

fn variables(report: &impl Report, collection: u32) -> impl Iterator<Item = &VariableField> + '_ {
    report.fields().iter().filter_map(move |field| match field {
        Field::Variable(field)
            if in_collection(field, collection) && (1..=32).contains(&field.bits.len()) =>
        {
            Some(field)
        }
        _ => None,
    })
}

#[cfg(feature = "ui")]
fn variable(report: &impl Report, collection: u32, usage: u32) -> Option<VariableField> {
    variables(report, collection)
        .find(|field| u32::from(&field.usage) == usage)
        .cloned()
}

/// Mouse fields of one input report, in relative or absolute mode.
#[cfg(feature = "ui")]
pub struct Mouse {
    pub report_id: Option<u8>,
    pub size: usize,
    x: VariableField,
    y: VariableField,
    wheel: Option<VariableField>,
    buttons: Vec<(u32, VariableField)>,
}

#[cfg(feature = "ui")]
impl Mouse {
    pub fn find(descriptor: &ReportDescriptor) -> Option<Self> {
        let collection = usage(GENERIC_DESKTOP, MOUSE);
        descriptor.input_reports().iter().find_map(|report| {
            let x = variable(report, collection, usage(GENERIC_DESKTOP, X))?;
            let y = variable(report, collection, usage(GENERIC_DESKTOP, Y))?;
            if x.is_relative() != y.is_relative() {
                return None;
            }
            if !x.is_relative()
                && [&x, &y]
                    .iter()
                    .any(|f| i32::from(f.logical_maximum) <= i32::from(f.logical_minimum))
            {
                return None;
            }
            let buttons: Vec<_> = variables(report, collection)
                .filter_map(|field| {
                    let Usage {
                        usage_page,
                        usage_id,
                    } = field.usage;
                    let index = u16::from(usage_id);
                    (u16::from(usage_page) == BUTTONS && (1..=3).contains(&index))
                        .then(|| (1 << (index - 1), field.clone()))
                })
                .collect();
            // Do not select movement alone when button reports use another ID.
            // Unsupported split layouts can still use USB boot protocol.
            if buttons.is_empty() {
                return None;
            }
            Some(Self {
                report_id: (*report.report_id()).map(u8::from),
                size: report.size_in_bytes(),
                x,
                y,
                wheel: variable(report, collection, usage(GENERIC_DESKTOP, WHEEL)),
                buttons,
            })
        })
    }

    pub fn read(&self, report: &[u8]) -> Option<PointerReport> {
        if !matches(report, self.report_id, self.size) {
            return None;
        }
        let value = |field: &VariableField| field.extract(report).ok().map(i32::from);
        let x = value(&self.x)?;
        let y = value(&self.y)?;
        let absolute = if self.x.is_relative() {
            None
        } else {
            Some((normalize(&self.x, x), normalize(&self.y, y)))
        };
        Some(PointerReport {
            dx: if absolute.is_none() { x } else { 0 },
            dy: if absolute.is_none() { y } else { 0 },
            dz: self
                .wheel
                .as_ref()
                .and_then(value)
                .map_or(0, i32::saturating_neg),
            buttons: self
                .buttons
                .iter()
                .filter(|(_, field)| value(field).is_some_and(|pressed| pressed != 0))
                .fold(0, |buttons, (bit, _)| buttons | bit),
            absolute,
        })
    }
}

/// Normalize a validated absolute field to the full u16 coordinate range.
#[cfg(feature = "ui")]
fn normalize(field: &VariableField, value: i32) -> u16 {
    let minimum = i64::from(i32::from(field.logical_minimum));
    let maximum = i64::from(i32::from(field.logical_maximum));
    let value = i64::from(value).clamp(minimum, maximum);
    ((value - minimum) * i64::from(u16::MAX) / (maximum - minimum)) as u16
}

enum KeyFields {
    Array(hidreport::ArrayField),
    /// NKRO bitmap keyboard: 1-bit variable fields per key usage (0x04..=0xdf).
    Bitmap(Vec<(u8, VariableField)>),
}

/// Output report format for keyboard LEDs declared by a HID report descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedOutput {
    /// Descriptor declares no LED output report.
    None,
    /// Unnumbered output report (no Report ID prefix byte).
    Unnumbered,
    /// Numbered output report prefixed with the given Report ID byte.
    Numbered(u8),
}

/// Boot-keyboard-like or NKRO-bitmap fields of one input report.
pub struct Keyboard {
    pub report_id: Option<u8>,
    pub led_output: LedOutput,
    pub size: usize,
    modifiers: Vec<(u8, VariableField)>,
    keys: KeyFields,
}

impl Keyboard {
    pub fn find(descriptor: &ReportDescriptor) -> Option<Self> {
        let collection = usage(GENERIC_DESKTOP, KEYBOARD);
        descriptor.input_reports().iter().find_map(|report| {
            let keys = report
                .fields()
                .iter()
                .find_map(|field| match field {
                    Field::Array(field)
                        if usize::from(field.report_count) > 0
                            && (1..=32).contains(
                                &(field.bits.len() / usize::from(field.report_count)),
                            )
                            && field
                                .collections
                                .iter()
                                .any(|c| c.usages().iter().any(|u| u32::from(u) == collection))
                            && field
                                .usages()
                                .first()
                                .is_some_and(|u| u16::from(u.usage_page) == KEY_CODES) =>
                    {
                        Some(KeyFields::Array(field.clone()))
                    }
                    _ => None,
                })
                .or_else(|| {
                    let bitmap: Vec<(u8, VariableField)> = variables(report, collection)
                        .filter_map(|field| {
                            let id = u16::from(field.usage.usage_id);
                            (u16::from(field.usage.usage_page) == KEY_CODES
                                && (0x04..=0xdf).contains(&id))
                            .then(|| (id as u8, field.clone()))
                        })
                        .collect();
                    (!bitmap.is_empty()).then_some(KeyFields::Bitmap(bitmap))
                })?;
            let modifiers = variables(report, collection)
                .filter_map(|field| {
                    let id = u16::from(field.usage.usage_id);
                    (u16::from(field.usage.usage_page) == KEY_CODES && (0xe0..=0xe7).contains(&id))
                        .then(|| (1 << (id - 0xe0), field.clone()))
                })
                .collect();
            let led_output = descriptor
                .output_reports()
                .iter()
                .find_map(|out| {
                    let has_leds = out.fields().iter().any(|field| match field {
                        Field::Variable(v) => u16::from(v.usage.usage_page) == 0x08,
                        _ => false,
                    });
                    has_leds.then(|| match (*out.report_id()).map(u8::from) {
                        Some(id) => LedOutput::Numbered(id),
                        None => LedOutput::Unnumbered,
                    })
                })
                .unwrap_or(LedOutput::None);
            Some(Self {
                report_id: (*report.report_id()).map(u8::from),
                led_output,
                size: report.size_in_bytes(),
                modifiers,
                keys,
            })
        })
    }

    pub fn read(&self, report: &[u8]) -> Option<KeyboardReport> {
        if !matches(report, self.report_id, self.size) {
            return None;
        }
        let modifiers = self
            .modifiers
            .iter()
            .filter(|(_, field)| field.extract(report).is_ok_and(|v| u32::from(v) != 0))
            .fold(0, |modifiers, (bit, _)| modifiers | bit);
        let mut keys = [0; 6];
        match &self.keys {
            KeyFields::Array(array) => {
                array
                    .extract(report)
                    .ok()?
                    .iter()
                    .filter_map(|selector| {
                        let index = i64::from(i32::from(selector))
                            - i64::from(i32::from(array.logical_minimum));
                        let usage = array.usages().get(usize::try_from(index).ok()?)?;
                        (u16::from(usage.usage_page) == KEY_CODES)
                            .then(|| u8::try_from(u16::from(usage.usage_id)).ok())
                            .flatten()
                    })
                    .filter(|&key| key > 3)
                    .take(keys.len())
                    .enumerate()
                    .for_each(|(slot, key)| keys[slot] = key);
            }
            KeyFields::Bitmap(bitmap) => {
                bitmap
                    .iter()
                    .filter(|(_, field)| field.extract(report).is_ok_and(|v| u32::from(v) != 0))
                    .map(|&(code, _)| code)
                    .take(keys.len())
                    .enumerate()
                    .for_each(|(slot, key)| keys[slot] = key);
            }
        }
        Some(KeyboardReport {
            modifiers,
            reserved: 0,
            keys,
        })
    }
}

/// Whether `report` has the expected ID and complete payload.
pub fn matches(report: &[u8], id: Option<u8>, size: usize) -> bool {
    report.len() >= size.max(1) && id.is_none_or(|id| report[0] == id)
}

#[cfg(all(test, feature = "ui"))]
pub(super) mod tests {
    use super::*;

    // Ordinary relative wheel mouse, independent of BMC/vendor identity.
    pub const RELATIVE_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x03, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75,
        0x08, 0x95, 0x03, 0x81, 0x06, 0xc0, 0xc0,
    ];

    #[test]
    fn absolute_mouse_ranges_and_ids_come_from_the_descriptor() {
        for (minimum, maximum) in [(100i32, 10100i32), (-500, 500), (0, 4095), (0, 65535)] {
            let mut bytes = ABSOLUTE_MOUSE.to_vec();
            let range = bytes
                .windows(6)
                .position(|w| w == [0x16, 0, 0, 0x26, 0xff, 0x7f])
                .unwrap();
            bytes[range + 1..range + 3].copy_from_slice(&(minimum as i16).to_le_bytes());
            bytes[range + 4..range + 6].copy_from_slice(&(maximum as u16).to_le_bytes());
            bytes.splice(6..6, [0x85, 7]);
            let descriptor = ReportDescriptor::try_from(bytes.as_slice()).unwrap();
            let mouse = Mouse::find(&descriptor)
                .unwrap_or_else(|| panic!("absolute axis range {minimum}..{maximum}"));
            assert_eq!((mouse.report_id, mouse.size), (Some(7), 7));
            let mut report = [7, 1, 0, 0, 0, 0, 0];
            report[2..4].copy_from_slice(&(minimum as i16).to_le_bytes());
            report[4..6].copy_from_slice(&(maximum as u16).to_le_bytes());
            let pointer = mouse.read(&report).unwrap();
            assert_eq!(pointer.absolute, Some((0, u16::MAX)));
            assert_eq!((pointer.dx, pointer.dy, pointer.buttons), (0, 0, 1));
            assert!(mouse.read(&report[..6]).is_none());
            report[0] = 8;
            assert!(mouse.read(&report).is_none());
        }
    }

    #[test]
    fn degenerate_absolute_ranges_are_rejected_before_normalization() {
        let mut bytes = ABSOLUTE_MOUSE.to_vec();
        let maximum = bytes
            .windows(3)
            .position(|w| w == [0x26, 0xff, 0x7f])
            .unwrap();
        bytes[maximum + 1..maximum + 3].fill(0);
        let descriptor = ReportDescriptor::try_from(bytes.as_slice()).unwrap();
        assert!(Mouse::find(&descriptor).is_none());
    }

    // Insyde 0b1f:03e9: three buttons, two absolute u16 axes (0..32767), wheel.
    pub const ABSOLUTE_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x16, 0x00, 0x00, 0x26, 0xff, 0x7f, 0x36,
        0x00, 0x00, 0x46, 0xff, 0x7f, 0x66, 0x00, 0x00, 0x75, 0x10, 0x95, 0x02, 0x81, 0x22, 0x05,
        0x01, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x35, 0x81, 0x45, 0x7f, 0x75, 0x08, 0x95, 0x01,
        0x81, 0x06, 0xc0, 0xc0,
    ];

    #[test]
    fn absolute_mouse_uses_descriptor_ranges_and_wheel_sign() {
        let descriptor = ReportDescriptor::try_from(ABSOLUTE_MOUSE).unwrap();
        let mouse = Mouse::find(&descriptor).unwrap();
        assert_eq!(mouse.size, 6);
        let report = mouse.read(&[1, 0xff, 0x7f, 0, 0, 0xff]).unwrap();
        assert_eq!(report.absolute, Some((u16::MAX, 0)));
        assert_eq!(
            (report.dx, report.dy, report.dz, report.buttons),
            (0, 0, 1, 1)
        );
        assert!(mouse.read(&[0; 5]).is_none());
        let report = mouse.read(&[0, 0, 0x40, 0, 0x40, 0]).unwrap();
        assert_eq!(report.absolute, Some((32768, 32768)));
    }
}
