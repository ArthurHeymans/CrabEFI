//! Reference: <https://uapi-group.org/specifications/specs/boot_loader_specification/>
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used
    )
)]

use crate::bounded::{self, BoundError};
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_METADATA_LEN: usize = 256;
pub const MAX_PATH_LEN: usize = 512;
pub const MAX_OPTIONS_LEN: usize = crabefi_ui::MAX_CMDLINE_LEN;
pub const MAX_INITRDS: usize = crabefi_ui::MAX_INITRDS;
pub type Initrds = crabefi_ui::Initrds;

#[derive(Debug, Clone)]
pub struct BlsEntry {
    pub id: String,
    pub title: String,
    pub version: String,
    pub linux: String,
    pub initrds: Initrds,
    pub options: String,
    pub machine_id: String,
    pub sort_key: String,
    pub devicetree: String,
    pub architecture: String,
    pub(super) scan_order: usize,
}

impl Default for BlsEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl BlsEntry {
    pub const fn new() -> Self {
        Self {
            id: String::new(),
            title: String::new(),
            version: String::new(),
            linux: String::new(),
            initrds: Vec::new(),
            options: String::new(),
            machine_id: String::new(),
            sort_key: String::new(),
            devicetree: String::new(),
            architecture: String::new(),
            scan_order: 0,
        }
    }

    pub fn is_valid(&self) -> bool {
        (!self.title.is_empty() || !self.version.is_empty()) && !self.linux.is_empty()
    }

    pub fn matches_native_architecture(&self) -> bool {
        if self.architecture.is_empty() {
            return true;
        }
        #[cfg(target_arch = "x86_64")]
        const NATIVE_ARCH: &str = "x64";
        #[cfg(target_arch = "aarch64")]
        const NATIVE_ARCH: &str = "aa64";
        #[cfg(target_arch = "riscv64")]
        const NATIVE_ARCH: &str = "riscv64";
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )))]
        const NATIVE_ARCH: &str = "";

        !NATIVE_ARCH.is_empty() && self.architecture.eq_ignore_ascii_case(NATIVE_ARCH)
    }

    pub fn display_title(&self) -> &str {
        if !self.title.is_empty() {
            &self.title
        } else if !self.version.is_empty() {
            &self.version
        } else if !self.id.is_empty() {
            &self.id
        } else {
            "Unknown"
        }
    }

    pub fn parse(content: &str) -> Result<Self, BlsParseError> {
        let mut entry = BlsEntry::new();

        for line in content.lines() {
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            if let Some((key, value)) = split_key_value(line) {
                match key {
                    "title" => {
                        bounded::set_truncated(&mut entry.title, value, MAX_METADATA_LEN);
                    }
                    "version" => {
                        bounded::set_truncated(&mut entry.version, value, MAX_METADATA_LEN);
                    }
                    "linux" => {
                        let path = validate_bls_path(value).ok_or(BlsParseError::InvalidPath)?;
                        bounded::set_exact(&mut entry.linux, path, MAX_PATH_LEN)
                            .map_err(map_path_err)?;
                    }
                    "initrd" => {
                        if entry.initrds.len() >= MAX_INITRDS {
                            return Err(BlsParseError::Initrd);
                        }
                        let norm = validate_bls_path(value).ok_or(BlsParseError::Initrd)?;
                        let mut path = String::new();
                        bounded::set_exact(&mut path, norm, MAX_PATH_LEN)
                            .map_err(|_| BlsParseError::Initrd)?;
                        entry
                            .initrds
                            .try_reserve(1)
                            .map_err(|_| BlsParseError::OutOfMemory)?;
                        entry.initrds.push(path);
                    }
                    "options" => {
                        bounded::append_space_separated(&mut entry.options, value, MAX_OPTIONS_LEN)
                            .map_err(|err| match err {
                                BoundError::TooLong => BlsParseError::OptionsTooLong,
                                BoundError::OutOfMemory => BlsParseError::OutOfMemory,
                            })?;
                    }
                    "machine-id" => {
                        bounded::set_truncated(&mut entry.machine_id, value, MAX_METADATA_LEN);
                    }
                    "sort-key" => {
                        bounded::set_truncated(&mut entry.sort_key, value, MAX_METADATA_LEN);
                    }
                    "devicetree" => {
                        let path = validate_bls_path(value).ok_or(BlsParseError::InvalidPath)?;
                        bounded::set_exact(&mut entry.devicetree, path, MAX_PATH_LEN)
                            .map_err(map_path_err)?;
                    }
                    "architecture" => {
                        bounded::set_truncated(&mut entry.architecture, value, MAX_METADATA_LEN);
                    }
                    _ => {
                        log::trace!("Unknown BLS key: {}", key);
                    }
                }
            }
        }

        if entry.is_valid() {
            Ok(entry)
        } else {
            Err(BlsParseError::MissingRequired)
        }
    }
}

fn map_path_err(err: BoundError) -> BlsParseError {
    match err {
        BoundError::TooLong => BlsParseError::PathTooLong,
        BoundError::OutOfMemory => BlsParseError::OutOfMemory,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BlsParseError {
    MissingRequired,
    Initrd,
    InvalidPath,
    PathTooLong,
    OptionsTooLong,
    OutOfMemory,
}

pub(crate) fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_ascii();
    let ws = line
        .as_bytes()
        .iter()
        .position(|b| b.is_ascii_whitespace())?;
    let key = line.get(..ws)?;
    let value = line.get(ws..)?.trim_ascii();

    if key.is_empty() || value.is_empty() {
        None
    } else {
        Some((key, value))
    }
}

fn validate_bls_path(path: &str) -> Option<&str> {
    if path.as_bytes().contains(&0) {
        return None;
    }
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.split(['/', '\\']).any(|part| part == "..") {
        return None;
    }
    Some(trimmed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderTimeout {
    Seconds(u32),
    MenuForce,
    MenuHidden,
}

#[derive(Debug, Clone)]
pub struct LoaderConf {
    pub default: String,
    pub timeout: Option<LoaderTimeout>,
}

impl Default for LoaderConf {
    fn default() -> Self {
        Self::new()
    }
}

impl LoaderConf {
    pub const fn new() -> Self {
        Self {
            default: String::new(),
            timeout: None,
        }
    }

    pub fn parse(content: &str) -> Self {
        let mut conf = LoaderConf::new();

        for line in content.lines() {
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            if let Some((key, value)) = split_key_value(line) {
                match key {
                    "default" => {
                        bounded::set_truncated(&mut conf.default, value, MAX_METADATA_LEN);
                    }
                    "timeout" => {
                        if value == "menu-force" {
                            conf.timeout = Some(LoaderTimeout::MenuForce);
                        } else if value == "menu-hidden" {
                            conf.timeout = Some(LoaderTimeout::MenuHidden);
                        } else if let Ok(secs) = value.parse::<u32>() {
                            conf.timeout = Some(LoaderTimeout::Seconds(secs));
                        }
                    }
                    _ => {
                        log::trace!("Ignoring loader.conf key: {}", key);
                    }
                }
            }
        }

        conf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn keeps_every_initrd_in_order() {
        let entry = BlsEntry::parse(
            "title Arch Linux\nlinux /vmlinuz-linux\ninitrd /amd-ucode.img\ninitrd /initramfs-linux.img\noptions root=UUID=2f6c rw\n",
        )
        .unwrap();
        assert_eq!(entry.initrds, ["amd-ucode.img", "initramfs-linux.img"]);
    }

    #[test]
    fn rejects_initrds_and_traversal_paths() {
        let with = |initrds: &str| {
            BlsEntry::parse(&format!("title Arch\nlinux /vmlinuz-linux\n{initrds}")).map(|_| ())
        };
        let many = "initrd /a.img\n".repeat(MAX_INITRDS + 1);
        assert_eq!(with(&many), Err(BlsParseError::Initrd));
        let long = format!("initrd /{}.img\n", "x".repeat(MAX_PATH_LEN));
        assert_eq!(with(&long), Err(BlsParseError::Initrd));
        assert!(with(&"initrd /a.img\n".repeat(MAX_INITRDS)).is_ok());
        assert_eq!(
            BlsEntry::parse("title Bad\nlinux /boot/../vmlinuz\n").unwrap_err(),
            BlsParseError::InvalidPath
        );
    }

    #[test]
    fn concatenates_multiple_options_lines_and_rejects_overflow() {
        let entry = BlsEntry::parse(
            "title NixOS\nlinux /efi/nixos/vmlinuz\noptions init=/nix/store/abc-nixos/init\noptions loglevel=4 quiet\n",
        )
        .unwrap();
        assert_eq!(
            entry.options,
            "init=/nix/store/abc-nixos/init loglevel=4 quiet"
        );

        let huge = format!(
            "title NixOS\nlinux /vmlinuz\noptions {}\n",
            "a".repeat(MAX_OPTIONS_LEN + 1)
        );
        assert_eq!(
            BlsEntry::parse(&huge).unwrap_err(),
            BlsParseError::OptionsTooLong
        );
    }

    #[test]
    fn preserves_long_nixos_fields_and_truncates_oversized_metadata() {
        let entry = BlsEntry::parse(
            "\
title NixOS
version Generation 428 NixOS 25.05.20250512.abcdef0, Linux Kernel 6.12.28, Built on 2025-05-12
linux /efi/nixos/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-linux-6.12.28-bzImage.efi
initrd /efi/nixos/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-initrd-linux-6.12.28-initrd.efi
options init=/nix/store/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-nixos-system-thinkpad-25.05.20250512.abcdef0/init loglevel=4
sort-key nixos
",
        )
        .unwrap();
        assert_eq!(
            entry.version,
            "Generation 428 NixOS 25.05.20250512.abcdef0, Linux Kernel 6.12.28, Built on 2025-05-12"
        );
        assert_eq!(entry.sort_key, "nixos");

        let overlong = "é".repeat(MAX_METADATA_LEN);
        let entry = BlsEntry::parse(&format!("title T\nlinux /k\nversion {overlong}\n")).unwrap();
        assert!(entry.version.len() <= MAX_METADATA_LEN);
        assert!(!entry.version.is_empty());
    }

    #[test]
    fn parses_loader_conf_default_and_timeout_modes() {
        let conf = LoaderConf::parse("default nixos-generation-428.conf\ntimeout menu-force\n");
        assert_eq!(conf.default, "nixos-generation-428.conf");
        assert_eq!(conf.timeout, Some(LoaderTimeout::MenuForce));

        let conf = LoaderConf::parse("default nixos-*.efi\ntimeout menu-hidden\n");
        assert_eq!(conf.default, "nixos-*.efi");
        assert_eq!(conf.timeout, Some(LoaderTimeout::MenuHidden));

        let conf = LoaderConf::parse("timeout 3\n");
        assert_eq!(conf.timeout, Some(LoaderTimeout::Seconds(3)));
    }
}
