//! BLS Entry Parser
//!
//! Parses individual Boot Loader Specification Type #1 entry files.
//! These are text files in `/loader/entries/*.conf` format.
//!
//! Reference: https://uapi-group.org/specifications/specs/boot_loader_specification/

use heapless::String;

/// Maximum length for various BLS entry fields
const MAX_TITLE_LEN: usize = 96;
const MAX_VERSION_LEN: usize = 128;
const MAX_PATH_LEN: usize = 128;
/// The most initrds an entry may load (e.g. microcode, then the initramfs).
pub const MAX_INITRDS: usize = 4;
/// The initrds of an entry, in load order.
pub type Initrds = heapless::Vec<String<MAX_PATH_LEN>, MAX_INITRDS>;
const MAX_OPTIONS_LEN: usize = 512;
const MAX_MACHINE_ID_LEN: usize = 33; // 32 hex chars + null
const MAX_SORT_KEY_LEN: usize = 64;
const MAX_ENTRY_ID_LEN: usize = 128;

/// A parsed BLS Type #1 entry
#[derive(Debug, Clone)]
pub struct BlsEntry {
    /// The entry ID: its file name without `.conf`, which `loader.conf`'s
    /// `default` names
    pub id: String<MAX_ENTRY_ID_LEN>,
    /// Display title for the menu
    pub title: String<MAX_TITLE_LEN>,
    /// Kernel version string
    pub version: String<MAX_VERSION_LEN>,
    /// Path to the Linux kernel (relative to ESP root)
    pub linux: String<MAX_PATH_LEN>,
    /// The initrds, in order (relative to ESP root)
    pub initrds: Initrds,
    /// Kernel command line options
    pub options: String<MAX_OPTIONS_LEN>,
    /// Machine ID (for sorting)
    pub machine_id: String<MAX_MACHINE_ID_LEN>,
    /// Sort key (for ordering entries)
    pub sort_key: String<MAX_SORT_KEY_LEN>,
    /// Device tree path (optional, mainly for ARM)
    pub devicetree: String<MAX_PATH_LEN>,
    /// Architecture (x64, ia32, arm, etc.)
    pub architecture: String<8>,
    /// Directory order, used as the tie-breaker when sorting boot entries.
    pub(super) scan_order: usize,
}

impl Default for BlsEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl BlsEntry {
    /// Create a new empty BLS entry
    pub const fn new() -> Self {
        Self {
            id: String::new(),
            title: String::new(),
            version: String::new(),
            linux: String::new(),
            initrds: heapless::Vec::new(),
            options: String::new(),
            machine_id: String::new(),
            sort_key: String::new(),
            devicetree: String::new(),
            architecture: String::new(),
            scan_order: 0,
        }
    }

    /// Check if this entry is valid (has required fields)
    pub fn is_valid(&self) -> bool {
        // At minimum, we need a title and linux path
        !self.title.is_empty() && !self.linux.is_empty()
    }

    /// Get a display title, using version as fallback
    pub fn display_title(&self) -> &str {
        if !self.title.is_empty() {
            &self.title
        } else if !self.version.is_empty() {
            &self.version
        } else {
            "Unknown"
        }
    }

    /// Parse a BLS entry from text content
    ///
    /// # Arguments
    ///
    /// * `content` - The text content of the .conf file
    ///
    /// # Returns
    ///
    /// A parsed `BlsEntry` if successful
    pub fn parse(content: &str) -> Result<Self, BlsParseError> {
        let mut entry = BlsEntry::new();

        for line in content.lines() {
            let line = line.trim();

            // Skip empty lines and comments
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Parse key-value pairs
            if let Some((key, value)) = split_key_value(line) {
                match key {
                    "title" => {
                        set_truncated(&mut entry.title, value);
                    }
                    "version" => {
                        set_truncated(&mut entry.version, value);
                    }
                    "linux" => {
                        set_truncated(&mut entry.linux, normalize_path(value));
                    }
                    "initrd" => {
                        // Each initrd line adds one, in order. An entry
                        // missing one of its initrds can't boot right, so
                        // too long a path or too many initrds reject it.
                        let mut path = String::new();
                        path.push_str(normalize_path(value))
                            .map_err(|_| BlsParseError::Initrd)?;
                        entry
                            .initrds
                            .push(path)
                            .map_err(|_| BlsParseError::Initrd)?;
                    }
                    "options" => {
                        if !set_truncated(&mut entry.options, value) {
                            log::warn!(
                                "BLS: truncating kernel options to {} bytes",
                                MAX_OPTIONS_LEN
                            );
                        }
                    }
                    "machine-id" => {
                        set_truncated(&mut entry.machine_id, value);
                    }
                    "sort-key" => {
                        set_truncated(&mut entry.sort_key, value);
                    }
                    "devicetree" => {
                        if !set_truncated(&mut entry.devicetree, normalize_path(value)) {
                            log::warn!("BLS: truncating devicetree path to {} bytes", MAX_PATH_LEN);
                        }
                    }
                    "architecture" => {
                        set_truncated(&mut entry.architecture, value);
                    }
                    _ => {
                        // Unknown key - ignore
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

/// Error parsing a BLS entry
#[derive(Debug)]
pub enum BlsParseError {
    /// Missing required fields (title or linux)
    MissingRequired,
    /// An initrd path longer than supported, or more than [`MAX_INITRDS`]
    Initrd,
}

/// Split a line into key and value
///
/// BLS uses whitespace to separate key from value.
/// Example: "title    Fedora 40"
fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.splitn(2, |c: char| c.is_whitespace());
    let key = parts.next()?.trim();
    let value = parts.next()?.trim();

    if key.is_empty() || value.is_empty() {
        None
    } else {
        Some((key, value))
    }
}

/// Normalize a path from BLS format to our internal format
///
/// BLS uses forward slashes and paths relative to the boot partition root.
/// We convert to backslashes for FAT filesystem compatibility.
fn normalize_path(path: &str) -> &str {
    // Remove leading slash if present
    path.trim_start_matches('/')
}

/// Copy `value` into `dst`, truncating at a UTF-8 character boundary if it
/// does not fit. Returns `true` if the full value fit without truncation.
pub(super) fn set_truncated<const N: usize>(dst: &mut String<N>, value: &str) -> bool {
    dst.clear();
    for ch in value.chars() {
        if dst.push(ch).is_err() {
            return false;
        }
    }
    true
}

/// BLS loader.conf settings
#[derive(Debug, Clone)]
pub struct LoaderConf {
    /// Default entry pattern (filename without .conf extension)
    pub default: String<MAX_ENTRY_ID_LEN>,
    /// Timeout in seconds (0 = no timeout, empty = no timeout)
    pub timeout: Option<u32>,
    /// Console mode (keep, text, auto, max, etc.)
    pub console_mode: String<16>,
    /// Editor enabled (true/false/auto)
    pub editor: bool,
    /// Auto-entries generation
    pub auto_entries: bool,
    /// Auto-firmware reboot entries
    pub auto_firmware: bool,
}

impl Default for LoaderConf {
    fn default() -> Self {
        Self::new()
    }
}

impl LoaderConf {
    /// Create a new loader.conf with defaults
    pub const fn new() -> Self {
        Self {
            default: String::new(),
            timeout: None,
            console_mode: String::new(),
            editor: true,
            auto_entries: true,
            auto_firmware: true,
        }
    }

    /// Parse loader.conf content
    ///
    /// # Arguments
    ///
    /// * `content` - The text content of loader.conf
    pub fn parse(content: &str) -> Self {
        let mut conf = LoaderConf::new();

        for line in content.lines() {
            let line = line.trim();

            // Skip empty lines and comments
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            if let Some((key, value)) = split_key_value(line) {
                match key {
                    "default" => {
                        // Remove .conf extension if present
                        let value = value.strip_suffix(".conf").unwrap_or(value);
                        set_truncated(&mut conf.default, value);
                    }
                    "timeout" => {
                        if value == "menu-force" || value == "menu-hidden" {
                            conf.timeout = None;
                        } else if let Ok(secs) = value.parse::<u32>() {
                            conf.timeout = Some(secs);
                        }
                    }
                    "console-mode" => {
                        conf.console_mode.clear();
                        let _ = conf.console_mode.push_str(value);
                    }
                    "editor" => {
                        conf.editor = value == "yes" || value == "true" || value == "1";
                    }
                    "auto-entries" => {
                        conf.auto_entries = value == "yes" || value == "true" || value == "1";
                    }
                    "auto-firmware" => {
                        conf.auto_firmware = value == "yes" || value == "true" || value == "1";
                    }
                    _ => {
                        log::trace!("Unknown loader.conf key: {}", key);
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
    fn rejects_initrds_that_dont_fit() {
        let with = |initrds: &str| {
            BlsEntry::parse(&format!("title Arch\nlinux /vmlinuz-linux\n{initrds}")).map(|_| ())
        };
        let many = "initrd /a.img\n".repeat(MAX_INITRDS + 1);
        assert!(matches!(with(&many), Err(BlsParseError::Initrd)));
        let long = format!("initrd /{}.img\n", "x".repeat(MAX_PATH_LEN));
        assert!(matches!(with(&long), Err(BlsParseError::Initrd)));
        assert!(with(&"initrd /a.img\n".repeat(MAX_INITRDS)).is_ok());
    }

    #[test]
    fn overlong_fields_are_truncated_not_dropped() {
        let version = "x".repeat(MAX_VERSION_LEN + 40);
        let entry = BlsEntry::parse(&format!("title T\nlinux /k\nversion {version}\n")).unwrap();
        assert_eq!(entry.version.len(), MAX_VERSION_LEN);
        assert_eq!(entry.title.as_str(), "T");
    }

    #[test]
    fn loader_conf_default_strips_only_conf_suffix() {
        let conf = LoaderConf::parse("default nixos-generation-428-specialisation-foo.conf\n");
        assert_eq!(
            conf.default.as_str(),
            "nixos-generation-428-specialisation-foo"
        );
        let conf = LoaderConf::parse("default nixos-generation-428-fn\n");
        assert_eq!(conf.default.as_str(), "nixos-generation-428-fn");
    }
}
