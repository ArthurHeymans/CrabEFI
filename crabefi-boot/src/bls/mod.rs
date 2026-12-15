//! Boot Loader Specification Support
//!
//! Implements Type #1 (text-based) entries from the Boot Loader Specification,
//! plus shared UAPI ordering (`vercmp`), default glob matching, and `.osrel`
//! parsing for Type #2 (UKI) entries.
//!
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

pub mod entry;
pub mod osrel;
pub mod vercmp;

pub use entry::{BlsEntry, BlsParseError, Initrds, LoaderConf, LoaderTimeout, MAX_INITRDS};
pub use osrel::OsRelease;
pub use vercmp::vercmp;

use crate::bounded;
use crate::fs::boot::BootFilesystem;
use alloc::format;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Maximum size of a `.conf` file we'll read (16 KiB).
const MAX_CONF_SIZE: usize = 16 * 1024;

/// Path to BLS entries directory.
const ENTRIES_DIR: &str = "loader/entries";

/// Path to `loader.conf`.
const LOADER_CONF_PATH: &str = "loader/loader.conf";

/// Error during BLS discovery.
#[derive(Debug)]
pub enum BlsError {
    /// Failed to read filesystem.
    FsError,
    /// Directory not found.
    DirectoryNotFound,
    /// No valid entries found.
    NoEntries,
}

/// Discovered BLS entries with optional loader configuration.
#[derive(Debug)]
pub struct BlsDiscovery {
    /// Parsed boot entries.
    pub entries: Vec<BlsEntry>,
    /// Loader configuration (if `loader.conf` exists).
    pub loader_conf: Option<LoaderConf>,
}

impl BlsDiscovery {
    /// Create a new empty discovery result.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            loader_conf: None,
        }
    }

    /// Get the number of discovered entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if no entries were found.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `loader.conf`'s `default` names `entry`.
    pub fn is_default(&self, entry: &BlsEntry) -> bool {
        self.loader_conf
            .as_ref()
            .is_some_and(|conf| matches_type1_default(&conf.default, &entry.id))
    }

    /// Get the timeout policy from `loader.conf`, if configured.
    pub fn timeout(&self) -> Option<LoaderTimeout> {
        self.loader_conf.as_ref().and_then(|c| c.timeout)
    }
}

impl Default for BlsDiscovery {
    fn default() -> Self {
        Self::new()
    }
}

/// Strip an ASCII suffix case-insensitively (e.g. `.conf` or `.CONF` on FAT).
fn strip_ascii_suffix_ignore_case<'a>(s: &'a str, suffix: &str) -> &'a str {
    let bytes = s.as_bytes();
    let suf = suffix.as_bytes();
    if let Some(prefix_len) = bytes.len().checked_sub(suf.len())
        && bytes
            .get(prefix_len..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suf))
        && let Some(stem) = s.get(..prefix_len)
    {
        return stem;
    }
    s
}

/// Match a `loader.conf` `default` pattern against a BLS Type #1 entry ID
/// (stripping a single trailing `.conf` case-insensitively if present).
pub fn matches_type1_default(pattern: &str, id: &str) -> bool {
    let pattern = strip_ascii_suffix_ignore_case(pattern, ".conf");
    matches_default_pattern(pattern, id)
}

/// Match a `loader.conf` `default` pattern against a BLS Type #2 UKI entry
/// (matching either the full filename with `.efi` or the stem without `.efi`).
pub fn matches_uki_default(pattern: &str, filename: &str, stem: &str) -> bool {
    matches_default_pattern(pattern, filename) || matches_default_pattern(pattern, stem)
}

/// Whether a `loader.conf` `default` glob pattern matches `candidate`.
pub fn matches_default_pattern(pattern: &str, candidate: &str) -> bool {
    !pattern.is_empty()
        && !pattern.starts_with('@')
        && glob_match(pattern.as_bytes(), candidate.as_bytes())
}

/// Fields used to order two BLS entries (Type #1 or Type #2) per the UAPI spec.
#[derive(Debug, Clone, Copy)]
pub struct BlsOrderKey<'a> {
    pub sort_key: &'a str,
    pub machine_id: &'a str,
    pub version: &'a str,
    pub id: &'a str,
    pub scan_order: usize,
}

/// Compare two BLS entries (Type #1 or Type #2) per the UAPI BLS specification:
///
/// 1. Entries with a non-empty `sort-key` sort before those without.
/// 2. When both have a `sort-key`, compare `sort-key` ascending, then
///    `machine-id` ascending, then `version` descending (`vercmp`).
/// 3. Otherwise (or on ties), compare `id` descending (`vercmp`), then
///    `scan_order` ascending for deterministic tie-breaking.
pub fn compare_bls_keys(a: BlsOrderKey<'_>, b: BlsOrderKey<'_>) -> Ordering {
    let primary = match (a.sort_key.is_empty(), b.sort_key.is_empty()) {
        (false, false) => a
            .sort_key
            .cmp(b.sort_key)
            .then_with(|| a.machine_id.cmp(b.machine_id))
            .then_with(|| vercmp(b.version, a.version)),
        (false, true) => Ordering::Less,
        (true, false) => Ordering::Greater,
        (true, true) => Ordering::Equal,
    };

    primary
        .then_with(|| vercmp(b.id, a.id))
        .then_with(|| a.scan_order.cmp(&b.scan_order))
}

/// Read `loader/loader.conf` (with optional `prefix`) if present and valid UTF-8.
pub fn read_loader_conf(fs: &mut dyn BootFilesystem, prefix: &str) -> Option<LoaderConf> {
    let loader_conf = format!("{prefix}{LOADER_CONF_PATH}");
    let size = fs.file_size(&loader_conf).ok()?;
    if size == 0 || size > MAX_CONF_SIZE as u64 {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    let mut buf = bounded::alloc_zeroed(size)?;
    let bytes_read = fs.read_file_all(&loader_conf, &mut buf).ok()?;
    let content = core::str::from_utf8(buf.get(..bytes_read)?).ok()?;
    let conf = LoaderConf::parse(content);
    log::debug!("Parsed loader.conf: {:?}", conf);
    Some(conf)
}

/// Discover BLS entries on a boot filesystem.
pub fn discover_entries(fs: &mut dyn BootFilesystem) -> Result<BlsDiscovery, BlsError> {
    discover_entries_at(fs, "")
}

/// Discover BLS entries under `prefix` (e.g. `""` on an ESP or `"boot/"` on a root volume).
pub fn discover_entries_at(
    fs: &mut dyn BootFilesystem,
    prefix: &str,
) -> Result<BlsDiscovery, BlsError> {
    let loader_conf = read_loader_conf(fs, prefix);
    discover_entries_with_conf(fs, prefix, loader_conf)
}

/// Discover BLS entries under `prefix` using an already-read `loader.conf`.
pub fn discover_entries_with_conf(
    fs: &mut dyn BootFilesystem,
    prefix: &str,
    loader_conf: Option<LoaderConf>,
) -> Result<BlsDiscovery, BlsError> {
    let mut discovery = BlsDiscovery::new();
    discovery.loader_conf = loader_conf;

    let entries_dir = format!("{prefix}{ENTRIES_DIR}");

    if let Ok(conf_files) = fs.list_files(&entries_dir, ".conf") {
        log::debug!("Found {} .conf files in {}", conf_files.len(), entries_dir);
        for filename in conf_files.iter() {
            // BLS spec requires skipping dotfiles.
            if filename.starts_with('.') {
                continue;
            }
            let path = format!("{entries_dir}/{filename}");
            if let Some(mut entry) = try_load_entry(fs, path.as_str()) {
                if !entry.matches_native_architecture() {
                    log::debug!(
                        "Skipping BLS entry '{}' for foreign architecture '{}'",
                        entry.display_title(),
                        entry.architecture
                    );
                    continue;
                }
                if discovery.entries.try_reserve(1).is_err() {
                    log::error!("BLS: out of heap; stopping discovery at {}", path);
                    break;
                }
                entry.scan_order = discovery.entries.len();
                discovery.entries.push(entry);
            }
        }
    }

    crate::sort::sort_by(&mut discovery.entries, |a, b| {
        compare_bls_keys(
            BlsOrderKey {
                sort_key: &a.sort_key,
                machine_id: &a.machine_id,
                version: &a.version,
                id: &a.id,
                scan_order: a.scan_order,
            },
            BlsOrderKey {
                sort_key: &b.sort_key,
                machine_id: &b.machine_id,
                version: &b.version,
                id: &b.id,
                scan_order: b.scan_order,
            },
        )
    });

    if discovery.is_empty() {
        log::debug!("No BLS entries found");
        Err(BlsError::NoEntries)
    } else {
        log::info!("Found {} BLS entries", discovery.len());
        Ok(discovery)
    }
}

/// Try to load and parse a single BLS entry file.
fn try_load_entry(fs: &mut dyn BootFilesystem, path: &str) -> Option<BlsEntry> {
    let size = fs.file_size(path).ok()?;

    if size == 0 || size > MAX_CONF_SIZE as u64 {
        return None;
    }

    let size = usize::try_from(size).ok()?;
    let mut buf = bounded::alloc_zeroed(size)?;
    let bytes_read = fs.read_file_all(path, &mut buf).ok()?;
    let content = core::str::from_utf8(buf.get(..bytes_read)?).ok()?;

    match BlsEntry::parse(content) {
        Ok(mut entry) => {
            let name = path.rsplit('/').next().unwrap_or(path);
            let id = strip_ascii_suffix_ignore_case(name, ".conf");
            bounded::set_truncated(&mut entry.id, id, entry::MAX_METADATA_LEN);
            log::debug!("Loaded BLS entry: {} ({})", entry.display_title(), path);
            Some(entry)
        }
        Err(e) => {
            log::warn!("Failed to parse BLS entry {}: {:?}", path, e);
            None
        }
    }
}

/// Match `text` against a glob `pattern` with `*` (any run) and `?` (any
/// byte), ignoring ASCII case, as systemd-boot matches entry IDs. Iterative,
/// backtracking only to the last `*`: at most `pattern.len() * text.len()`
/// steps.
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while let Some(&tb) = text.get(t) {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p = p.saturating_add(1);
            }
            Some(&c) if c == b'?' || c.eq_ignore_ascii_case(&tb) => {
                p = p.saturating_add(1);
                t = t.saturating_add(1);
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    let next_t = star_t.saturating_add(1);
                    star = Some((star_p, next_t));
                    p = star_p.saturating_add(1);
                    t = next_t;
                }
                None => return false,
            },
        }
    }
    pattern
        .get(p..)
        .is_some_and(|tail| tail.iter().all(|&c| c == b'*'))
}

/// Check if a filesystem has BLS entries.
pub fn has_bls_entries(fs: &mut dyn BootFilesystem) -> bool {
    fs.file_size(LOADER_CONF_PATH).is_ok() || fs.list_files(ENTRIES_DIR, ".conf").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn discovery(default: &str, ids: &[&str]) -> BlsDiscovery {
        let mut discovery = BlsDiscovery::new();
        let mut conf = LoaderConf::new();
        conf.default = String::from(default);
        discovery.loader_conf = Some(conf);
        for id in ids {
            let mut entry = BlsEntry::new();
            entry.id = String::from(*id);
            discovery.entries.push(entry);
        }
        discovery
    }

    #[test]
    fn the_default_names_an_entry_id() {
        let ids = ["02-archiso-speech-linux", "01-archiso-linux"];
        let default = |pattern| {
            let discovery = discovery(pattern, &ids);
            discovery
                .entries
                .iter()
                .find(|e| discovery.is_default(e))
                .map(|e| e.id.clone())
        };
        assert_eq!(
            default("01-archiso-linux").as_deref(),
            Some("01-archiso-linux")
        );
        assert_eq!(
            default("01-archiso-linux.conf").as_deref(),
            Some("01-archiso-linux")
        );
        assert_eq!(
            default("*speech*").as_deref(),
            Some("02-archiso-speech-linux")
        );
        assert_eq!(
            default("0?-archiso-linux").as_deref(),
            Some("01-archiso-linux")
        );
        assert_eq!(default("01-ARCHISO-*").as_deref(), Some("01-archiso-linux"));
        assert_eq!(default("archiso"), None);
        assert_eq!(default("@saved"), None);
        assert_eq!(default(""), None);
    }

    #[test]
    fn uki_default_matches_with_or_without_efi_suffix() {
        assert!(matches_uki_default(
            "nixos-*.efi",
            "nixos-generation-428.efi",
            "nixos-generation-428"
        ));
        assert!(matches_uki_default(
            "nixos-generation-428",
            "nixos-generation-428.efi",
            "nixos-generation-428"
        ));
        assert!(!matches_uki_default(
            "@saved",
            "nixos-generation-428.efi",
            "nixos-generation-428"
        ));
    }

    #[test]
    fn equal_sort_keys_order_by_newest_version_first() {
        let mut entries = [
            ("nixos-generation-9", "nixos", "Generation 9 NixOS 25.05", 0),
            (
                "nixos-generation-428",
                "nixos",
                "Generation 428 NixOS 25.05",
                1,
            ),
            (
                "nixos-generation-42",
                "nixos",
                "Generation 42 NixOS 25.05",
                2,
            ),
        ];
        crate::sort::sort_by(&mut entries, |a, b| {
            compare_bls_keys(
                BlsOrderKey {
                    sort_key: a.1,
                    machine_id: "",
                    version: a.2,
                    id: a.0,
                    scan_order: a.3,
                },
                BlsOrderKey {
                    sort_key: b.1,
                    machine_id: "",
                    version: b.2,
                    id: b.0,
                    scan_order: b.3,
                },
            )
        });
        let ids: Vec<&str> = entries.iter().map(|e| e.0).collect();
        assert_eq!(
            ids,
            [
                "nixos-generation-428",
                "nixos-generation-42",
                "nixos-generation-9",
            ]
        );
    }

    #[test]
    fn glob_work_is_bounded() {
        assert!(glob_match(b"*a*b", b"xaxxb"));
        assert!(glob_match(b"**", b""));
        assert!(!glob_match(b"a*", b"b"));
        let pattern = [b"*a".repeat(30).as_slice(), b"*b"].concat();
        assert!(!glob_match(&pattern, &[b'a'; 120]));
    }
}
