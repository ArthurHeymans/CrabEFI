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
    let normalized = (value - minimum) * i64::from(u16::MAX) / (maximum - minimum);
    u16::try_from(normalized).expect("clamped coordinate scales to 16 bits")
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
                            let Ok(id) = u8::try_from(u16::from(field.usage.usage_id)) else {
                                return None;
                            };
                            (u16::from(field.usage.usage_page) == KEY_CODES
                                && (0x04..=0xdf).contains(&id))
                            .then(|| (id, field.clone()))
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
