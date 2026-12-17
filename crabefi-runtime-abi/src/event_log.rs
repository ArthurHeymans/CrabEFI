//! Identity of the firmware-owned boot event log variable.

pub use crate::settings::SETTINGS_GUID as SETTINGS_VARIABLE_GUID;

/// Boot event log; only firmware writes it, before the first boot option.
pub const EVENT_LOG_VARIABLE_NAME: &[u16] = &[
    b'C' as u16,
    b'r' as u16,
    b'a' as u16,
    b'b' as u16,
    b'E' as u16,
    b'F' as u16,
    b'I' as u16,
    b'E' as u16,
    b'v' as u16,
    b'e' as u16,
    b'n' as u16,
    b't' as u16,
    b'L' as u16,
    b'o' as u16,
    b'g' as u16,
];

/// Return whether a variable is the firmware-owned boot event log.
pub fn is_event_log_variable(guid: &[u8; 16], name: &[u16]) -> bool {
    if guid != &SETTINGS_VARIABLE_GUID {
        return false;
    }
    let name_len = name
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(name.len());
    name.get(..name_len) == Some(EVENT_LOG_VARIABLE_NAME)
}
