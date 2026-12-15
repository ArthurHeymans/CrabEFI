//! Parser for `.osrel` (systemd `os-release`) sections embedded in UKIs.
//!
//! Reference: <https://www.freedesktop.org/software/systemd/man/latest/os-release.html>
#![deny(
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used
)]

use alloc::string::String;

/// Maximum byte length of any parsed `.osrel` field.
pub const MAX_OSREL_FIELD_LEN: usize = 256;

/// Metadata extracted from a UKI `.osrel` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsRelease {
    pub pretty_name: String,
    pub name: String,
    pub version_id: String,
    pub image_version: String,
    pub sort_key: String,
    pub id: String,
}

impl OsRelease {
    /// Parse `KEY=VALUE` lines from an `os-release` text payload.
    pub fn parse(content: &str) -> Self {
        let mut out = Self::default();
        for line in content.lines() {
            let Some((key, raw_val)) = split_assignment(line) else {
                continue;
            };
            let dst = match key {
                "PRETTY_NAME" => &mut out.pretty_name,
                "NAME" => &mut out.name,
                "VERSION_ID" => &mut out.version_id,
                "IMAGE_VERSION" => &mut out.image_version,
                "SORT_KEY" => &mut out.sort_key,
                "ID" => &mut out.id,
                _ => continue,
            };
            unescape_value_into(raw_val, dst, MAX_OSREL_FIELD_LEN);
        }
        out
    }

    /// Best display title per systemd-boot conventions (`PRETTY_NAME`, then `NAME`, then `ID`).
    pub fn display_title(&self) -> Option<&str> {
        if !self.pretty_name.is_empty() {
            Some(&self.pretty_name)
        } else if !self.name.is_empty() {
            Some(&self.name)
        } else if !self.id.is_empty() {
            Some(&self.id)
        } else {
            None
        }
    }

    /// Best version string (`IMAGE_VERSION`, then `VERSION_ID`).
    pub fn version(&self) -> Option<&str> {
        if !self.image_version.is_empty() {
            Some(&self.image_version)
        } else if !self.version_id.is_empty() {
            Some(&self.version_id)
        } else {
            None
        }
    }

    /// Sort key (`SORT_KEY`, falling back to `ID` per systemd-boot).
    pub fn sort_key(&self) -> &str {
        if !self.sort_key.is_empty() {
            &self.sort_key
        } else {
            &self.id
        }
    }
}

/// Split a single `os-release` line into `(key, raw_value)`, skipping blank lines and comments.
pub(crate) fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_ascii();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let eq = trimmed.as_bytes().iter().position(|&b| b == b'=')?;
    let key = trimmed.get(..eq)?.trim_ascii();
    let value = trimmed.get(eq.saturating_add(1)..)?.trim_ascii();
    if key.is_empty() {
        return None;
    }
    Some((key, value))
}

/// Unescape a single `os-release` value into `dst`, truncating at a UTF-8 boundary
/// if the result would exceed `max_len`.
pub(crate) fn unescape_value_into(raw: &str, dst: &mut String, max_len: usize) {
    dst.clear();

    if let Some(inner) = raw.strip_prefix('\'') {
        let inner = inner.strip_suffix('\'').unwrap_or(inner);
        for ch in inner.chars() {
            if crate::bounded::push_char(dst, ch, max_len).is_err() {
                break;
            }
        }
        return;
    }

    if let Some(inner) = raw.strip_prefix('"') {
        let inner = inner.strip_suffix('"').unwrap_or(inner);
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            let emitted = if ch == '\\' {
                match chars.next() {
                    Some(escaped) => escaped,
                    None => break,
                }
            } else {
                ch
            };
            if crate::bounded::push_char(dst, emitted, max_len).is_err() {
                break;
            }
        }
        return;
    }

    for ch in raw.chars() {
        if crate::bounded::push_char(dst, ch, max_len).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nixos_os_release() {
        let content = "\
# NixOS os-release
ANSI_COLOR=\"1;34\"
ID=nixos
NAME=NixOS
PRETTY_NAME=\"NixOS 25.05 (Warbler)\"
VERSION_ID=\"25.05\"
IMAGE_VERSION=\"428\"
";
        let osrel = OsRelease::parse(content);
        assert_eq!(osrel.display_title(), Some("NixOS 25.05 (Warbler)"));
        assert_eq!(osrel.version(), Some("428"));
        assert_eq!(osrel.sort_key(), "nixos");
    }

    #[test]
    fn unescapes_quotes_and_truncates_utf8_safely() {
        let osrel = OsRelease::parse("PRETTY_NAME=\"Foo \\\"Bar\\\" \\\\ Baz\"\n");
        assert_eq!(osrel.pretty_name, "Foo \"Bar\" \\ Baz");

        let mut out = String::new();
        unescape_value_into("ééé", &mut out, 3);
        assert_eq!(out, "é");
    }
}
