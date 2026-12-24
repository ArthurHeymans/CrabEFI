//! Print CrabEFI's boot event log (UEFI variable `CrabEFIEventLog`).
//!
//! The variable holds a coreboot event log (ELOG): an 8-byte header (`"ELOG"`,
//! version 1, header size 8, two reserved bytes), the events, and a `0xff` end
//! marker. Each event holds type, length, BCD timestamp, payload bytes, and a
//! trailing checksum byte that makes the event sum to zero modulo 256.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use crabefi_runtime_abi::event_log::{
    EVENT_LOG_VARIABLE_NAME, SETTINGS_VARIABLE_GUID,
    elog::{
        EVENT_HEADER_SIZE, HEADER_SIZE, MAX_EVENT_SIZE, SIGNATURE, TYPE_BOOT, TYPE_EOL, VERSION,
    },
};

const EVENT_MIN_SIZE: usize = EVENT_HEADER_SIZE + 1;

fn event_name(kind: u8) -> Option<&'static str> {
    match kind {
        0x08 => Some("POST error"),
        0x0b => Some("CPU failure"),
        0x16 => Some("Log area cleared"),
        TYPE_BOOT => Some("System boot"),
        0x92 => Some("Power fail"),
        0x96 => Some("Power on"),
        0x97 => Some("Power button"),
        0x98 => Some("Power button override"),
        0x99 => Some("Reset button"),
        0x9a => Some("System reset"),
        0x9b => Some("RTC reset"),
        0x9c => Some("Watchdog (TCO) reset"),
        0x9d => Some("ACPI enter"),
        0x9e => Some("ACPI wake"),
        0x9f => Some("Wake source"),
        0xa3 => Some("Last POST code in previous boot"),
        0xa6 => Some("Extra info from previous boot"),
        0xa7 => Some("Sleep"),
        0xa8 => Some("Wake"),
        0xab => Some("CPU thermal trip"),
        0xb1 => Some("Extended event"),
        _ => None,
    }
}

fn wake_source_name(source: u8) -> Option<&'static str> {
    match source {
        0x00 => Some("PCIe"),
        0x01 => Some("PME"),
        0x03 => Some("RTC"),
        0x04 => Some("GPE"),
        0x06 => Some("power button"),
        0x2c => Some("GPIO"),
        _ => None,
    }
}

/// AMD FCH PMxC0 (S5/reset status) bit names.
const PMXC0_BITS: &[(u32, &str)] = &[
    (0, "ThermalTrip"),
    (1, "FourSecondPwrBtn"),
    (2, "Shutdown"),
    (3, "ThermalTripFromTemp"),
    (4, "RemotePowerDownFromASF"),
    (5, "ShutDownFan0"),
    (9, "InternalThermalTrip"),
    (16, "UserRst"),
    (17, "SoftPciRst"),
    (18, "DoInit"),
    (19, "DoReset"),
    (20, "DoFullReset"),
    (21, "SleepReset"),
    (22, "KbReset"),
    (23, "LtReset/ShutdownMsg"),
    (24, "FailBootRst"),
    (25, "WatchdogIssueReset"),
    (26, "RemoteResetFromASF"),
    (27, "SyncFlood"),
    (28, "HangReset"),
    (29, "EcWatchdogRst"),
    (30, "SdpParityErr"),
    (31, "SwSyncFloodFlag"),
];

fn bcd(value: u8) -> u8 {
    (value / 16) * 10 + (value % 16)
}

fn write_hex_bytes(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.write_all(b" ")?;
        }
        write!(out, "{byte:02x}")?;
    }
    Ok(())
}

fn write_pmxc0(out: &mut impl Write, value: u32) -> io::Result<()> {
    let mut sep = "";
    for bit in 0u32..32 {
        if value & (1u32 << bit) == 0 {
            continue;
        }
        out.write_all(sep.as_bytes())?;
        sep = " ";
        if let Some((_, name)) = PMXC0_BITS.iter().find(|(b, _)| *b == bit) {
            out.write_all(name.as_bytes())?;
        } else {
            write!(out, "BIT{bit}")?;
        }
    }
    Ok(())
}

fn write_detail(out: &mut impl Write, kind: u8, data: &[u8]) -> io::Result<()> {
    match kind {
        TYPE_BOOT if data.len() >= 4 => {
            let boot = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            write!(out, "boot {boot}")
        }
        0xa6 if data.len() >= 4 => {
            let value = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            write!(out, "{value:#010x}")
        }
        0xa3 if data.len() >= 2 => {
            let code = u16::from_le_bytes([data[0], data[1]]);
            write!(out, "{code:#04x}")
        }
        0x9d | 0x9e if !data.is_empty() => write!(out, "S{}", data[0]),
        0x9f if data.len() >= 5 => {
            let instance = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
            match wake_source_name(data[0]) {
                Some(name) => write!(out, "{name} {instance}"),
                None => write!(out, "{:#04x} {instance}", data[0]),
            }
        }
        0xb1 if data.len() >= 5 => {
            let subtype = data[0];
            let value = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
            if subtype == 3 {
                write!(out, "SoC reset status {value:#010x} (AMD FCH PMxC0: ")?;
                write_pmxc0(out, value)?;
                out.write_all(b")")
            } else {
                write!(out, "subtype {subtype:#04x} {value:#010x}")
            }
        }
        _ => write_hex_bytes(out, data),
    }
}

fn write_log(out: &mut impl Write, raw: &[u8], label: &str) -> Result<()> {
    // efivarfs prepends the 4-byte UEFI variable attributes.
    let log = if raw.get(4..8) == Some(SIGNATURE.as_slice()) {
        &raw[4..]
    } else {
        raw
    };
    if log.len() <= HEADER_SIZE
        || log.get(..SIGNATURE.len()) != Some(SIGNATURE.as_slice())
        || log[4] != VERSION
        || usize::from(log[5]) != HEADER_SIZE
    {
        bail!("{label}: not an event log");
    }

    let mut offset = HEADER_SIZE;
    loop {
        let Some(&kind) = log.get(offset) else {
            bail!("no end marker: the log is truncated");
        };
        if kind == TYPE_EOL {
            break;
        }
        let rest = &log[offset..];
        if rest.len() < EVENT_MIN_SIZE {
            bail!("truncated event at offset {offset}");
        }
        let length = usize::from(rest[1]);
        if !(EVENT_MIN_SIZE..=MAX_EVENT_SIZE).contains(&length) || rest.len() < length {
            bail!("damaged event at offset {offset}");
        }
        let event = &rest[..length];
        let indent = if kind == TYPE_BOOT { "" } else { "    " };
        if event[3] != 0 {
            write!(
                out,
                "{indent}20{:02}-{:02}-{:02} {:02}:{:02}:{:02}  ",
                bcd(event[2]),
                bcd(event[3]),
                bcd(event[4]),
                bcd(event[5]),
                bcd(event[6]),
                bcd(event[7]),
            )?;
        } else {
            write!(out, "{indent}time unknown  ")?;
        }
        match event_name(kind) {
            Some(name) => out.write_all(name.as_bytes())?,
            None => write!(out, "type {kind:#04x}")?,
        }
        if length > EVENT_MIN_SIZE {
            out.write_all(b": ")?;
            write_detail(out, kind, &event[EVENT_HEADER_SIZE..length - 1])?;
        }
        let sum = event.iter().fold(0u8, |acc, byte| acc.wrapping_add(*byte));
        if sum != 0 {
            out.write_all(b"  [bad checksum]")?;
        }
        out.write_all(b"\n")?;
        offset += length;
    }
    Ok(())
}

pub(crate) fn run(path: Option<&Path>) -> Result<()> {
    let default = {
        let name: String = EVENT_LOG_VARIABLE_NAME
            .iter()
            .filter_map(|&unit| char::from_u32(u32::from(unit)))
            .collect();
        let g = SETTINGS_VARIABLE_GUID;
        let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
        let d2 = u16::from_le_bytes([g[4], g[5]]);
        let d3 = u16::from_le_bytes([g[6], g[7]]);
        format!(
            "/sys/firmware/efi/efivars/{name}-{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
        )
    };
    let target = path.unwrap_or_else(|| Path::new(&default));
    let raw = fs::read(target).with_context(|| format!("read {}", target.display()))?;
    let mut stdout = io::stdout().lock();
    write_log(&mut stdout, &raw, &target.display().to_string())
}
