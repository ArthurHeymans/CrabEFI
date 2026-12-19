//! GRUB Configuration Parser
//!
//! Parses GRUB configuration files (`grub.cfg`) using a quote- and comment-aware
//! lexer, scoped per-`menuentry` variable expansion, `search` filesystem target
//! tracking, and `configfile`/`source` stub extraction.
//!
//! # Supported Directives
//!
//! - `menuentry "title" [--class ...] [--id ...] { ... }` (including nested in `submenu`)
//! - `submenu "title" { ... }`
//! - `linux` / `linuxefi` / `linux16` — kernel path and command-line options
//! - `initrd` / `initrdefi` / `initrd16` — one or more initrd paths
//! - `devicetree` — device tree blob path
//! - `set var=val` / `var=val` — variable assignment (`timeout`, `default`, custom vars)
//! - `search --fs-uuid / --label [--set[=var]] <value>` and `search.fs_uuid` / `search.fs_label`
//! - `configfile` / `source` / `.` — chained config file references (e.g. ESP stubs)
//! - `blscfg` — triggers BLS discovery
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used,
        clippy::expect_used
    )
)]

pub mod lexer;
mod path;

use crate::bls::entry::{MAX_INITRDS, MAX_METADATA_LEN, MAX_OPTIONS_LEN, MAX_PATH_LEN};
use crate::bounded;
use crate::fs::boot::BootFilesystem;
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use lexer::{
    ExpandMode, LexError, RawToken, expand_word_into, extract_device_var,
    has_explicit_device_prefix, leading_var_name, next_raw_token, normalize_grub_path,
};

/// Maximum size of `grub.cfg` we'll read (256 KiB, heap-allocated).
pub const MAX_CONFIG_SIZE: usize = 256 * 1024;
/// Maximum number of menu entries accepted from a single `grub.cfg`.
const MAX_ENTRIES: usize = 256;
/// Maximum number of variables tracked in the GRUB variable table.
const MAX_VARS: usize = 64;
/// Maximum number of `configfile`/`source` references recorded per file.
const MAX_CONFIGFILES: usize = 8;
/// Maximum brace nesting depth.
const MAX_BRACE_DEPTH: usize = 32;
/// Maximum raw words per statement (overflow inside a menuentry rejects the entry).
const MAX_STMT_WORDS: usize = 128;

/// Common non-EFI paths to check for `grub.cfg`.
const GRUB_TOPLEVEL_PATHS: &[&str] = &[
    "boot/grub/grub.cfg",
    "grub/grub.cfg",
    "grub2/grub.cfg",
    "boot/grub2/grub.cfg",
];

/// A filesystem target discovered via `search --fs-uuid` or `search --label`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchTarget {
    FsUuid(String),
    Label(String),
}

/// Which volume a GRUB path refers to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Volume {
    /// No explicit device or `search` target was bound: use the current volume.
    #[default]
    Current,
    /// Explicitly bound to a filesystem UUID or label via `search`.
    Search(SearchTarget),
    /// Named an explicit GRUB device (e.g. `(hd0,gpt1)` or an unbound `($var)`)
    /// that cannot be safely resolved to a partition. Never loaded.
    Unresolved,
}

/// A `configfile` / `source` reference found in `grub.cfg` (e.g. an ESP stub
/// redirecting to `/boot/grub/grub.cfg` on an ext4 partition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrubConfigRef {
    /// Normalized path on the target filesystem (e.g. `boot/grub/grub.cfg`).
    pub path: String,
    /// Volume target for this configfile reference.
    pub volume: Volume,
}

/// How `set default=...` selects the default GRUB entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrubDefault {
    /// Zero-based entry index.
    Index(usize),
    /// Entry ID (`--id`) or title string.
    Name(String),
}

/// A parsed GRUB menu entry.
#[derive(Debug, Clone)]
pub struct GrubEntry {
    /// Menu title.
    pub title: String,
    /// Optional entry ID (`--id` or `$menuentry_id_option`).
    pub id: String,
    /// Path to Linux kernel.
    pub linux: String,
    /// The initrds, in order.
    pub initrds: crate::bls::Initrds,
    /// Optional device tree path.
    pub devicetree: String,
    /// Kernel command line options.
    pub options: String,
    /// Entry class (for styling, ignored).
    pub class: String,
    /// Volume target resolved for this entry's kernel and initrds.
    pub volume: Volume,
    /// Whether `linux` or `initrd` has already bound `volume`.
    volume_bound: bool,
}

impl Default for GrubEntry {
    fn default() -> Self {
        Self::new()
    }
}

impl GrubEntry {
    /// Create a new empty GRUB entry.
    pub const fn new() -> Self {
        Self {
            title: String::new(),
            id: String::new(),
            linux: String::new(),
            initrds: Vec::new(),
            devicetree: String::new(),
            options: String::new(),
            class: String::new(),
            volume: Volume::Current,
            volume_bound: false,
        }
    }

    /// Check if this entry is valid (has required fields and a resolvable volume).
    pub fn is_valid(&self) -> bool {
        !self.title.is_empty() && !self.linux.is_empty() && self.volume != Volume::Unresolved
    }
}

/// Result of GRUB config parsing.
#[derive(Debug)]
pub struct GrubConfig {
    /// Parsed menu entries.
    pub entries: Vec<GrubEntry>,
    /// Default entry selector (if specified).
    pub default: Option<GrubDefault>,
    /// Timeout in seconds.
    pub timeout: Option<u32>,
    /// Whether `blscfg` directive was found.
    pub has_blscfg: bool,
    /// Chained `configfile` / `source` targets (e.g. ESP stub -> ext4 `/boot/grub/grub.cfg`).
    pub configfiles: Vec<GrubConfigRef>,
}

impl Default for GrubConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl GrubConfig {
    /// Create a new empty GRUB config.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            default: None,
            timeout: None,
            has_blscfg: false,
            configfiles: Vec::new(),
        }
    }

    /// Get the number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Resolve `self.default` to an index into `self.entries`, matching `--id`
    /// before `title` for string defaults.
    pub fn default_index(&self) -> Option<usize> {
        match self.default.as_ref()? {
            GrubDefault::Index(idx) => (*idx < self.entries.len()).then_some(*idx),
            GrubDefault::Name(name) => self
                .entries
                .iter()
                .position(|e| !e.id.is_empty() && e.id == *name)
                .or_else(|| self.entries.iter().position(|e| e.title == *name)),
        }
    }
}

/// Error during GRUB config parsing.
#[derive(Debug, PartialEq, Eq)]
pub enum GrubError {
    /// Config file not found.
    ConfigNotFound,
    /// Failed to read file.
    ReadError,
    /// Parse error.
    ParseError,
    /// No valid entries found.
    NoEntries,
}

/// Parse GRUB configuration from a boot filesystem.
///
/// Searches common paths for `grub.cfg` and parses the first one found.
/// For EFI subdirectories, dynamically lists `EFI/*` and checks each
/// for `grub.cfg` rather than probing hardcoded distro names.
pub fn parse_config(fs: &mut dyn BootFilesystem) -> Result<GrubConfig, GrubError> {
    for path in GRUB_TOPLEVEL_PATHS {
        if let Ok(size) = fs.file_size(path)
            && size > 0
            && size <= MAX_CONFIG_SIZE as u64
        {
            log::debug!("Found grub.cfg at {}", path);
            return parse_config_file(fs, path);
        }
    }

    if let Ok(subdirs) = fs.list_subdirectories("EFI") {
        for subdir in subdirs.iter() {
            if subdir.as_str().eq_ignore_ascii_case("BOOT") {
                continue;
            }
            let path = format!("EFI/{subdir}/grub.cfg");
            if let Ok(size) = fs.file_size(&path)
                && size > 0
                && size <= MAX_CONFIG_SIZE as u64
            {
                log::debug!("Found grub.cfg at {}", path);
                return parse_config_file(fs, &path);
            }
        }
    }

    Err(GrubError::ConfigNotFound)
}

/// Parse a specific `grub.cfg` file on `fs`.
pub fn parse_config_file(fs: &mut dyn BootFilesystem, path: &str) -> Result<GrubConfig, GrubError> {
    let size = fs.file_size(path).map_err(|_| GrubError::ConfigNotFound)?;
    if size == 0 || size > MAX_CONFIG_SIZE as u64 {
        return Err(GrubError::ReadError);
    }
    let size = usize::try_from(size).map_err(|_| GrubError::ReadError)?;
    let mut buf = bounded::alloc_zeroed(size).ok_or(GrubError::ReadError)?;

    let bytes_read = fs
        .read_file_all(path, &mut buf)
        .map_err(|_| GrubError::ReadError)?;

    let content = core::str::from_utf8(buf.get(..bytes_read).ok_or(GrubError::ReadError)?)
        .map_err(|_| GrubError::ParseError)?;

    parse_grub_content(content)
}

/// Bounded key-value store for GRUB variables and `search` filesystem bindings.
#[derive(Clone, Default)]
struct ParseEnv {
    vars: Vec<(String, String)>,
    fs_targets: Vec<(String, SearchTarget)>,
}

impl ParseEnv {
    fn get_var(&self, name: &str) -> Option<&str> {
        self.vars
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn set_var(&mut self, name: &str, value: String) {
        if name.is_empty() || name.len() > MAX_METADATA_LEN {
            return;
        }
        if let Some((_, existing)) = self.vars.iter_mut().find(|(k, _)| k == name) {
            *existing = value;
            return;
        }
        if self.vars.len() < MAX_VARS && self.vars.try_reserve(1).is_ok() {
            self.vars.push((String::from(name), value));
        }
    }

    fn get_target(&self, var: &str) -> Option<&SearchTarget> {
        self.fs_targets
            .iter()
            .find(|(k, _)| k == var)
            .map(|(_, t)| t)
    }

    fn set_target(&mut self, var: &str, target: SearchTarget) {
        if var.is_empty() || var.len() > MAX_METADATA_LEN {
            return;
        }
        if let Some((_, existing)) = self.fs_targets.iter_mut().find(|(k, _)| k == var) {
            *existing = target;
            return;
        }
        if self.fs_targets.len() < MAX_VARS && self.fs_targets.try_reserve(1).is_ok() {
            self.fs_targets.push((String::from(var), target));
        }
    }

    fn clear_var(&mut self, name: &str) {
        self.vars.retain(|(k, _)| k != name);
    }

    fn clear_target(&mut self, var: &str) {
        self.fs_targets.retain(|(k, _)| k != var);
    }
}

struct MenuEntryFrame {
    /// `None` once the entry has been dropped due to invalid/oversized fields.
    entry: Option<GrubEntry>,
    /// Scoped copy of the enclosing environment so `search` inside one
    /// `menuentry` never bleeds into subsequent entries.
    env: ParseEnv,
}

/// Typed brace-stack frame. Putting `MenuEntry`'s active entry and scoped
/// `ParseEnv` directly inside the stack frame makes block-state desync and
/// cross-entry `search` target leaks unrepresentable.
enum Block {
    MenuEntry(Box<MenuEntryFrame>),
    Submenu,
    Function,
    Other,
}

/// Pending block header waiting for its opening `{`.
enum PendingBlock {
    MenuEntry(Box<GrubEntry>),
    Submenu,
    Function,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchKind {
    FsUuid,
    Label,
}

enum SearchOutcome {
    Bind(String, SearchTarget),
    /// Unsupported search mode (e.g. `--file`): clear any prior binding on `var`.
    Clear(String),
}

/// Parse GRUB configuration content.
pub fn parse_grub_content(content: &str) -> Result<GrubConfig, GrubError> {
    let mut config = GrubConfig::new();
    let mut global_env = ParseEnv::default();
    let mut block_stack: Vec<Block> = Vec::new();
    // Counts `{` nested past `MAX_BRACE_DEPTH` so matching `}` never pops an outer frame.
    let mut overflow_depth = 0usize;
    let mut pending: Option<PendingBlock> = None;
    let mut stmt_words: Vec<&str> = Vec::new();
    let mut stmt_overflow = false;

    let mut rest = content;
    while let Some((token, next)) = next_raw_token(rest) {
        rest = next;
        match token {
            RawToken::Word(w) => {
                if stmt_words.len() < MAX_STMT_WORDS && stmt_words.try_reserve(1).is_ok() {
                    stmt_words.push(w);
                } else {
                    stmt_overflow = true;
                }
            }
            RawToken::Newline | RawToken::Semicolon => {
                if !stmt_words.is_empty() || stmt_overflow {
                    if overflow_depth == 0 {
                        process_statement(
                            &stmt_words,
                            stmt_overflow,
                            &mut global_env,
                            &mut config,
                            &mut block_stack,
                            &mut pending,
                        );
                    }
                    stmt_words.clear();
                    stmt_overflow = false;
                }
            }
            RawToken::LBrace => {
                if !stmt_words.is_empty() || stmt_overflow {
                    if overflow_depth == 0 {
                        process_statement(
                            &stmt_words,
                            stmt_overflow,
                            &mut global_env,
                            &mut config,
                            &mut block_stack,
                            &mut pending,
                        );
                    }
                    stmt_words.clear();
                    stmt_overflow = false;
                }
                if overflow_depth > 0 || block_stack.len() >= MAX_BRACE_DEPTH {
                    pending = None;
                    overflow_depth = overflow_depth.saturating_add(1);
                } else {
                    let frame = match pending.take() {
                        Some(PendingBlock::MenuEntry(entry)) => {
                            Block::MenuEntry(Box::new(MenuEntryFrame {
                                entry: Some(*entry),
                                env: global_env.clone(),
                            }))
                        }
                        Some(PendingBlock::Submenu) => Block::Submenu,
                        Some(PendingBlock::Function) => Block::Function,
                        None => Block::Other,
                    };
                    if block_stack.try_reserve(1).is_ok() {
                        block_stack.push(frame);
                    } else {
                        overflow_depth = overflow_depth.saturating_add(1);
                    }
                }
            }
            RawToken::RBrace => {
                if !stmt_words.is_empty() || stmt_overflow {
                    if overflow_depth == 0 {
                        process_statement(
                            &stmt_words,
                            stmt_overflow,
                            &mut global_env,
                            &mut config,
                            &mut block_stack,
                            &mut pending,
                        );
                    }
                    stmt_words.clear();
                    stmt_overflow = false;
                }
                pending = None;
                if overflow_depth > 0 {
                    overflow_depth = overflow_depth.saturating_sub(1);
                } else if let Some(Block::MenuEntry(frame)) = block_stack.pop()
                    && let Some(entry) = frame.entry
                    && entry.is_valid()
                    && config.entries.len() < MAX_ENTRIES
                {
                    log::debug!("Parsed GRUB entry: {}", entry.title);
                    if config.entries.try_reserve(1).is_ok() {
                        config.entries.push(entry);
                    } else {
                        log::error!("GRUB: out of heap; skipping entry '{}'", entry.title);
                    }
                }
            }
        }
    }

    if (!stmt_words.is_empty() || stmt_overflow) && overflow_depth == 0 {
        process_statement(
            &stmt_words,
            stmt_overflow,
            &mut global_env,
            &mut config,
            &mut block_stack,
            &mut pending,
        );
    }

    if config.is_empty() && !config.has_blscfg && config.configfiles.is_empty() {
        Err(GrubError::NoEntries)
    } else {
        log::info!(
            "Parsed {} GRUB entries ({} configfile refs, blscfg={})",
            config.len(),
            config.configfiles.len(),
            config.has_blscfg
        );
        Ok(config)
    }
}

fn process_statement(
    words: &[&str],
    stmt_overflow: bool,
    global_env: &mut ParseEnv,
    config: &mut GrubConfig,
    block_stack: &mut [Block],
    pending: &mut Option<PendingBlock>,
) {
    // Any new statement cancels an unconsumed pending header (e.g. a malformed
    // `menuentry` line with no `{`).
    *pending = None;

    // Ignore statements inside `function ... { ... }` bodies.
    if block_stack.iter().any(|b| matches!(b, Block::Function)) {
        return;
    }

    // Inside a `menuentry` block (even nested inside `{ ... }`): use the innermost
    // entry's scoped `ParseEnv` so statements never leak into `global_env`.
    if let Some(frame) = block_stack.iter_mut().rev().find_map(|b| match b {
        Block::MenuEntry(frame) => Some(frame),
        _ => None,
    }) {
        let entry = &mut frame.entry;
        let env = &mut frame.env;
        if stmt_overflow {
            if let Some(e) = entry.take() {
                log::warn!(
                    "Skipping GRUB entry '{}': statement exceeded word cap",
                    e.title
                );
            }
            return;
        }
        let Some(&raw_cmd) = words.first() else {
            return;
        };
        let mut cmd = String::new();
        let _ = expand_word_into(
            raw_cmd,
            &|k| env.get_var(k),
            &mut cmd,
            MAX_METADATA_LEN,
            ExpandMode::Truncate,
        );
        let args = words.get(1..).unwrap_or(&[]);
        if let Some(active) = entry.as_mut()
            && parse_menuentry_statement(&cmd, raw_cmd, args, env, active).is_err()
        {
            log::warn!(
                "Skipping GRUB entry '{}': oversized/invalid fields",
                active.title
            );
            *entry = None;
        }
        return;
    }

    // Outside a menuentry (top-level or inside a submenu).
    if stmt_overflow {
        return;
    }
    let Some(&raw_cmd) = words.first() else {
        return;
    };
    let mut cmd = String::new();
    let _ = expand_word_into(
        raw_cmd,
        &|k| global_env.get_var(k),
        &mut cmd,
        MAX_METADATA_LEN,
        ExpandMode::Truncate,
    );
    let args = words.get(1..).unwrap_or(&[]);

    match cmd.as_str() {
        "function" => {
            *pending = Some(PendingBlock::Function);
        }
        "submenu" => {
            *pending = Some(PendingBlock::Submenu);
        }
        "menuentry" => {
            if let Some(entry) = parse_menuentry_header(args, global_env) {
                *pending = Some(PendingBlock::MenuEntry(Box::new(entry)));
            }
        }
        "blscfg" => {
            config.has_blscfg = true;
            log::debug!("Found blscfg directive");
        }
        "set" => {
            if let Some(&assign) = args.first() {
                handle_assignment(assign, global_env, config);
            }
        }
        "search" => match parse_search_args(args, global_env) {
            SearchOutcome::Bind(var, target) => global_env.set_target(&var, target),
            SearchOutcome::Clear(var) => global_env.clear_target(&var),
        },
        "search.fs_uuid" => {
            if let Some((var, target)) =
                parse_search_shorthand(args, global_env, SearchKind::FsUuid)
            {
                global_env.set_target(&var, target);
            }
        }
        "search.fs_label" => {
            if let Some((var, target)) = parse_search_shorthand(args, global_env, SearchKind::Label)
            {
                global_env.set_target(&var, target);
            }
        }
        "configfile" | "source" | "." => {
            if let Some(&raw_path) = args.first()
                && config.configfiles.len() < MAX_CONFIGFILES
            {
                let volume = resolve_volume_for_raw_path(raw_path, global_env);
                let mut expanded = String::new();
                if volume != Volume::Unresolved
                    && expand_word_into(
                        raw_path,
                        &|k| global_env.get_var(k),
                        &mut expanded,
                        MAX_PATH_LEN,
                        ExpandMode::Exact,
                    )
                    .is_ok()
                {
                    let mut normalized = String::new();
                    if normalize_grub_path(&expanded, &mut normalized, MAX_PATH_LEN).is_ok()
                        && config.configfiles.try_reserve(1).is_ok()
                    {
                        config.configfiles.push(GrubConfigRef {
                            path: normalized,
                            volume,
                        });
                    }
                }
            }
        }
        _ => {
            if raw_cmd.contains('=') {
                handle_assignment(raw_cmd, global_env, config);
            }
        }
    }
}

/// Handle `var=value` (from `set var=value` or bare `var=value`).
fn handle_assignment(raw_assign: &str, env: &mut ParseEnv, config: &mut GrubConfig) {
    let Some((raw_name, raw_val)) = raw_assign.split_once('=') else {
        return;
    };
    let name = raw_name.trim_ascii();
    if name.is_empty() {
        return;
    }

    let mut value = String::new();
    if expand_word_into(
        raw_val,
        &|k| env.get_var(k),
        &mut value,
        MAX_PATH_LEN,
        ExpandMode::Exact,
    )
    .is_err()
    {
        // Do not store a truncated value that a later `linux $var` could expand as exact.
        env.clear_var(name);
        env.clear_target(name);
        return;
    }

    match name {
        "timeout" => {
            if let Ok(secs) = value.parse::<u32>() {
                config.timeout = Some(secs);
            }
        }
        "default" if !value.is_empty() && value != "saved" => {
            if let Ok(idx) = value.parse::<usize>() {
                config.default = Some(GrubDefault::Index(idx));
            } else {
                config.default = Some(GrubDefault::Name(value.clone()));
            }
        }
        _ => {}
    }

    // Propagate searched device target if `raw_val` references one (`($var)` or `$var`);
    // otherwise clear any stale target previously bound to `name`.
    let target = extract_device_var(raw_val)
        .or_else(|| leading_var_name(raw_val))
        .and_then(|var| env.get_target(var).cloned());
    if let Some(target) = target {
        env.set_target(name, target);
    } else {
        env.clear_target(name);
    }

    env.set_var(name, value);
}

/// Handle `set var=val` or bare `var=val` inside a `menuentry` (scoped to `env`).
fn handle_menuentry_assignment(raw_assign: &str, env: &mut ParseEnv) {
    let Some((raw_name, raw_val)) = raw_assign.split_once('=') else {
        return;
    };
    let name = raw_name.trim_ascii();
    if name.is_empty() {
        return;
    }

    let mut value = String::new();
    if expand_word_into(
        raw_val,
        &|k| env.get_var(k),
        &mut value,
        MAX_PATH_LEN,
        ExpandMode::Exact,
    )
    .is_err()
    {
        env.clear_var(name);
        env.clear_target(name);
        return;
    }

    let target = extract_device_var(raw_val)
        .or_else(|| leading_var_name(raw_val))
        .and_then(|var| env.get_target(var).cloned());
    if let Some(target) = target {
        env.set_target(name, target);
    } else {
        env.clear_target(name);
    }

    env.set_var(name, value);
}

/// Parse `menuentry <title> [--class <c>] [--id <id>] ...` header arguments.
fn parse_menuentry_header(args: &[&str], env: &ParseEnv) -> Option<GrubEntry> {
    let &raw_title = args.first()?;
    let mut entry = GrubEntry::new();
    let _ = expand_word_into(
        raw_title,
        &|k| env.get_var(k),
        &mut entry.title,
        MAX_METADATA_LEN,
        ExpandMode::Truncate,
    );
    if entry.title.is_empty() {
        return None;
    }

    let mut i = 1usize;
    while let Some(&arg) = args.get(i) {
        let mut expanded = String::new();
        let _ = expand_word_into(
            arg,
            &|k| env.get_var(k),
            &mut expanded,
            MAX_METADATA_LEN,
            ExpandMode::Truncate,
        );
        if expanded == "--class"
            && let Some(&next) = args.get(i.saturating_add(1))
        {
            if entry.class.is_empty() {
                let _ = expand_word_into(
                    next,
                    &|k| env.get_var(k),
                    &mut entry.class,
                    MAX_METADATA_LEN,
                    ExpandMode::Truncate,
                );
            }
            i = i.saturating_add(2);
            continue;
        } else if (expanded == "--id" || arg == "$menuentry_id_option")
            && let Some(&next) = args.get(i.saturating_add(1))
        {
            let _ = expand_word_into(
                next,
                &|k| env.get_var(k),
                &mut entry.id,
                MAX_METADATA_LEN,
                ExpandMode::Truncate,
            );
            i = i.saturating_add(2);
            continue;
        }
        i = i.saturating_add(1);
    }

    Some(entry)
}

/// Parse `search.fs_uuid <uuid> [var]` or `search.fs_label <label> [var]`.
fn parse_search_shorthand(
    args: &[&str],
    env: &ParseEnv,
    kind: SearchKind,
) -> Option<(String, SearchTarget)> {
    let &raw_val = args.first()?;
    let mut val = String::new();
    let _ = expand_word_into(
        raw_val,
        &|k| env.get_var(k),
        &mut val,
        MAX_METADATA_LEN,
        ExpandMode::Truncate,
    );
    if val.is_empty() {
        return None;
    }
    let var = if let Some(&raw_var) = args.get(1) {
        let mut v = String::new();
        let _ = expand_word_into(
            raw_var,
            &|k| env.get_var(k),
            &mut v,
            MAX_METADATA_LEN,
            ExpandMode::Truncate,
        );
        if v.is_empty() {
            String::from("root")
        } else {
            v
        }
    } else {
        String::from("root")
    };
    let target = match kind {
        SearchKind::FsUuid => SearchTarget::FsUuid(val),
        SearchKind::Label => SearchTarget::Label(val),
    };
    Some((var, target))
}

/// Parse `search [--no-floppy] [--fs-uuid|--label|--file] [--set[=var]] <value>`.
fn parse_search_args(args: &[&str], env: &ParseEnv) -> SearchOutcome {
    let mut kind: Option<SearchKind> = None;
    let mut target_var = String::from("root");
    let mut value: Option<String> = None;

    let mut i = 0usize;
    while let Some(&raw) = args.get(i) {
        let mut arg = String::new();
        let _ = expand_word_into(
            raw,
            &|k| env.get_var(k),
            &mut arg,
            MAX_METADATA_LEN,
            ExpandMode::Truncate,
        );
        if arg == "--fs-uuid" || arg == "-u" {
            kind = Some(SearchKind::FsUuid);
        } else if arg == "--label" || arg == "-l" {
            kind = Some(SearchKind::Label);
        } else if let Some(var) = arg.strip_prefix("--set=") {
            if !var.is_empty() {
                target_var = String::from(var);
            }
        } else if arg == "--set" || arg == "-s" {
            target_var = String::from("root");
        } else if arg.starts_with("--hint") {
            if !arg.contains('=') {
                i = i.saturating_add(1);
            }
        } else if !arg.starts_with('-') && value.is_none() {
            value = Some(arg);
        }
        i = i.saturating_add(1);
    }

    if let (Some(kind), Some(val)) = (kind, value)
        && !val.is_empty()
    {
        let target = match kind {
            SearchKind::FsUuid => SearchTarget::FsUuid(val),
            SearchKind::Label => SearchTarget::Label(val),
        };
        SearchOutcome::Bind(target_var, target)
    } else {
        SearchOutcome::Clear(target_var)
    }
}

/// Resolve which [`Volume`] applies to a raw path like `($drive1)//kernels/vmlinuz`,
/// `(hd0,gpt1)/vmlinuz`, `${prefix}/grub.cfg`, or `/vmlinuz`.
fn resolve_volume_for_raw_path(raw_path: &str, env: &ParseEnv) -> Volume {
    if let Some(dev_var) = extract_device_var(raw_path) {
        return match env.get_target(dev_var) {
            Some(target) => Volume::Search(target.clone()),
            None => Volume::Unresolved,
        };
    }
    if has_explicit_device_prefix(raw_path) {
        return Volume::Unresolved;
    }
    if let Some(var) = leading_var_name(raw_path)
        && let Some(target) = env.get_target(var)
    {
        return Volume::Search(target.clone());
    }
    match env.get_target("root") {
        Some(target) => Volume::Search(target.clone()),
        None => Volume::Current,
    }
}

/// Merge a resolved path [`Volume`] into an entry, rejecting `Unresolved` or
/// cross-volume mismatches symmetrically between `linux` and `initrd`.
fn bind_entry_volume(entry: &mut GrubEntry, vol: Volume) -> Result<(), LexError> {
    if vol == Volume::Unresolved {
        return Err(LexError);
    }
    if !entry.volume_bound {
        entry.volume = vol;
        entry.volume_bound = true;
        Ok(())
    } else if entry.volume == vol {
        Ok(())
    } else {
        Err(LexError)
    }
}

/// Parse one statement inside a `menuentry { ... }` block.
fn parse_menuentry_statement(
    cmd: &str,
    raw_cmd: &str,
    args: &[&str],
    env: &mut ParseEnv,
    entry: &mut GrubEntry,
) -> Result<(), LexError> {
    match cmd {
        "set" => {
            if let Some(&assign) = args.first() {
                handle_menuentry_assignment(assign, env);
            }
        }
        "search" => match parse_search_args(args, env) {
            SearchOutcome::Bind(var, target) => env.set_target(&var, target),
            SearchOutcome::Clear(var) => env.clear_target(&var),
        },
        "search.fs_uuid" => {
            if let Some((var, target)) = parse_search_shorthand(args, env, SearchKind::FsUuid) {
                env.set_target(&var, target);
            }
        }
        "search.fs_label" => {
            if let Some((var, target)) = parse_search_shorthand(args, env, SearchKind::Label) {
                env.set_target(&var, target);
            }
        }
        "linux" | "linuxefi" | "linux16" => {
            let Some(&raw_path) = args.first() else {
                return Ok(());
            };
            let vol = resolve_volume_for_raw_path(raw_path, env);
            bind_entry_volume(entry, vol)?;
            let mut expanded_path = String::new();
            expand_word_into(
                raw_path,
                &|k| env.get_var(k),
                &mut expanded_path,
                MAX_PATH_LEN,
                ExpandMode::Exact,
            )?;
            normalize_grub_path(&expanded_path, &mut entry.linux, MAX_PATH_LEN)?;

            entry.options.clear();
            let mut arg_buf = String::new();
            for &raw_arg in args.get(1..).unwrap_or(&[]) {
                expand_word_into(
                    raw_arg,
                    &|k| env.get_var(k),
                    &mut arg_buf,
                    MAX_OPTIONS_LEN,
                    ExpandMode::Exact,
                )?;
                append_cmdline_arg(&mut entry.options, raw_arg, &arg_buf, MAX_OPTIONS_LEN)?;
            }
        }
        "initrd" | "initrdefi" | "initrd16" => {
            let mut initrds = Vec::new();
            let mut expanded = String::new();
            for &raw_path in args {
                if initrds.len() >= MAX_INITRDS {
                    return Err(LexError);
                }
                let vol = resolve_volume_for_raw_path(raw_path, env);
                bind_entry_volume(entry, vol)?;
                expand_word_into(
                    raw_path,
                    &|k| env.get_var(k),
                    &mut expanded,
                    MAX_PATH_LEN,
                    ExpandMode::Exact,
                )?;
                let mut normalized = String::new();
                normalize_grub_path(&expanded, &mut normalized, MAX_PATH_LEN)?;
                initrds.try_reserve(1).map_err(|_| LexError)?;
                initrds.push(normalized);
            }
            entry.initrds = initrds;
        }
        "devicetree" => {
            if let Some(&raw_path) = args.first() {
                let mut expanded = String::new();
                expand_word_into(
                    raw_path,
                    &|k| env.get_var(k),
                    &mut expanded,
                    MAX_PATH_LEN,
                    ExpandMode::Exact,
                )?;
                normalize_grub_path(&expanded, &mut entry.devicetree, MAX_PATH_LEN)?;
            }
        }
        _ => {
            if raw_cmd.contains('=') {
                handle_menuentry_assignment(raw_cmd, env);
            }
        }
    }
    Ok(())
}

/// Append one kernel command-line argument.
///
/// Unquoted words (such as `$args` expanding to `quiet splash`) pass through
/// unquoted so GRUB/kernel word splitting works as expected. Quoted words whose
/// expanded text contains whitespace (e.g. `myarg="two words"`) are re-quoted
/// fallibly to preserve argument boundaries.
fn append_cmdline_arg(
    dst: &mut String,
    raw_arg: &str,
    arg: &str,
    max_len: usize,
) -> Result<(), LexError> {
    if arg.is_empty() {
        return Ok(());
    }
    let has_quotes = raw_arg.as_bytes().iter().any(|&b| b == b'"' || b == b'\'');
    if !has_quotes || !arg.as_bytes().iter().any(|b| b.is_ascii_whitespace()) {
        return bounded::append_space_separated(dst, arg, max_len).map_err(|_| LexError);
    }
    let sep = usize::from(!dst.is_empty());
    let added = sep
        .checked_add(arg.len())
        .and_then(|n| n.checked_add(2))
        .ok_or(LexError)?;
    let new_len = dst.len().checked_add(added).ok_or(LexError)?;
    if new_len > max_len {
        return Err(LexError);
    }
    dst.try_reserve(added).map_err(|_| LexError)?;
    if sep != 0 {
        dst.push(' ');
    }
    if let Some((k, v)) = arg.split_once('=') {
        dst.push_str(k);
        dst.push_str("=\"");
        dst.push_str(v);
        dst.push('"');
    } else {
        dst.push('"');
        dst.push_str(arg);
        dst.push('"');
    }
    Ok(())
}

/// Check if a filesystem has a GRUB configuration.
pub fn has_grub_config(fs: &mut dyn BootFilesystem) -> bool {
    if GRUB_TOPLEVEL_PATHS
        .iter()
        .any(|path| fs.file_size(path).is_ok())
    {
        return true;
    }
    if let Ok(subdirs) = fs.list_subdirectories("EFI") {
        for subdir in subdirs.iter() {
            if subdir.as_str().eq_ignore_ascii_case("BOOT") {
                continue;
            }
            let path = format!("EFI/{subdir}/grub.cfg");
            if fs.file_size(&path).is_ok() {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// grub-mkconfig on Arch (BIOS, separate /boot): tabs after the
    /// directives, a submenu, `${...}` variables and function blocks.
    pub(super) const ARCH: &str = "\
function load_video {
  if [ x$feature_all_video_module = xy ]; then
    insmod all_video
  fi
}
if [ \"${next_entry}\" ] ; then
   set default=\"${next_entry}\"
fi
set timeout=5
menuentry 'Arch Linux' --class arch --class gnu-linux --class gnu --class os $menuentry_id_option 'gnulinux-simple-2f6c' {
\tload_video
\tset gfxpayload=keep
\tinsmod part_msdos
\tsearch --no-floppy --fs-uuid --set=root 1A2B-3C4D
\techo\t'Loading Linux linux ...'
\tlinux\t/vmlinuz-linux root=UUID=2f6c rw  loglevel=3 quiet
\techo\t'Loading initial ramdisk ...'
\tinitrd\t/amd-ucode.img /initramfs-linux.img
}
submenu 'Advanced options for Arch Linux' $menuentry_id_option 'gnulinux-advanced-2f6c' {
\tmenuentry 'Arch Linux, with Linux linux' --class arch $menuentry_id_option 'gnulinux-linux-advanced-2f6c' {
\t\tlinux\t/vmlinuz-linux root=UUID=2f6c rw  loglevel=3 quiet
\t\tinitrd\t/amd-ucode.img /initramfs-linux.img
\t}
\tmenuentry 'Arch Linux, with Linux linux (fallback initramfs)' --class arch $menuentry_id_option 'gnulinux-linux-fallback-2f6c' {
\t\tlinux\t/vmlinuz-linux root=UUID=2f6c rw  loglevel=3 quiet
\t\tinitrd\t/amd-ucode.img /initramfs-linux-fallback.img
\t}
}
";

    #[test]
    fn parses_grub_mkconfig_entries_without_leaking_search_between_entries() {
        let config = parse_grub_content(ARCH).unwrap();
        let titles: Vec<&str> = config.entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Arch Linux",
                "Arch Linux, with Linux linux",
                "Arch Linux, with Linux linux (fallback initramfs)"
            ]
        );
        assert!(config.entries.iter().all(|e| e.linux == "vmlinuz-linux"));
        assert_eq!(
            config.entries[0].options,
            "root=UUID=2f6c rw loglevel=3 quiet"
        );
        assert_eq!(
            config.entries[0].initrds,
            ["amd-ucode.img", "initramfs-linux.img"]
        );
        assert_eq!(
            config.entries[0].volume,
            Volume::Search(SearchTarget::FsUuid(String::from("1A2B-3C4D")))
        );
        // Entry 0's `search --set=root` must NOT leak into entry 1.
        assert_eq!(config.entries[1].volume, Volume::Current);
        assert_eq!(config.entries[0].id, "gnulinux-simple-2f6c");
        assert_eq!(config.entries[2].initrds[1], "initramfs-linux-fallback.img");
        assert_eq!(config.timeout, Some(5));
    }

    #[test]
    fn parses_nixos_grub_cfg_with_long_titles_and_drive_vars() {
        let nixos = "\
set default=0
set timeout=5
search --set=drive1 --fs-uuid 550e8400-e29b-41d4-a716-446655440000
menuentry \"NixOS - Configuration 428 (2025-05-12 - 25.05.20250512.abcdef0) - Default\" --class nixos --unrestricted {
  search --set=drive1 --fs-uuid 550e8400-e29b-41d4-a716-446655440000
  linux \"($drive1)//kernels/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-linux-6.12.28-bzImage\" init=/nix/store/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-nixos-system-host-25.05/init loglevel=4
  initrd ($drive1)//kernels/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-initrd-linux-6.12.28-initrd
}
";
        let config = parse_grub_content(nixos).unwrap();
        assert_eq!(config.entries.len(), 1);
        assert_eq!(
            config.entries[0].title,
            "NixOS - Configuration 428 (2025-05-12 - 25.05.20250512.abcdef0) - Default"
        );
        assert_eq!(
            config.entries[0].linux,
            "kernels/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-linux-6.12.28-bzImage"
        );
        assert_eq!(
            config.entries[0].initrds,
            ["kernels/5kg0k0b55f3mz75b7bl2fvkl0cqkzmam-initrd-linux-6.12.28-initrd"]
        );
        assert_eq!(
            config.entries[0].volume,
            Volume::Search(SearchTarget::FsUuid(String::from(
                "550e8400-e29b-41d4-a716-446655440000"
            )))
        );
        assert_eq!(config.default_index(), Some(0));
    }

    #[test]
    fn parses_ubuntu_esp_stub_configfile() {
        let stub = "\
search.fs_uuid 12345678-1234-1234-1234-123456789abc root hd0,gpt2
set prefix=($root)'/boot/grub'
configfile $prefix/grub.cfg
";
        let config = parse_grub_content(stub).unwrap();
        assert_eq!(config.configfiles.len(), 1);
        assert_eq!(config.configfiles[0].path, "boot/grub/grub.cfg");
        assert_eq!(
            config.configfiles[0].volume,
            Volume::Search(SearchTarget::FsUuid(String::from(
                "12345678-1234-1234-1234-123456789abc"
            )))
        );
    }

    #[test]
    fn handles_unquoted_var_cmdline_literal_devices_local_set_and_midword_hash() {
        let cfg = "\
search --fs-uuid --set=root AAAA
set args=\"quiet splash\"
menuentry 'UnquotedVar' {
  linux /vmlinuz $args myarg=\"two words\" foo#bar
}
menuentry 'LiteralDev' {
  linux (hd0,gpt1)/vmlinuz
}
menuentry 'LocalSet' {
  set k=/vmlinuz-c
  linux $k
}
menuentry 'SearchFileClearsRoot' {
  search --file --set=root /boot/marker
  linux /vmlinuz-f
}
";
        let config = parse_grub_content(cfg).unwrap();
        let titles: Vec<&str> = config.entries.iter().map(|e| e.title.as_str()).collect();
        // LiteralDev is dropped because `(hd0,gpt1)` is an unresolved explicit device.
        assert_eq!(titles, ["UnquotedVar", "LocalSet", "SearchFileClearsRoot"]);
        assert_eq!(
            config.entries[0].options,
            "quiet splash myarg=\"two words\" foo#bar"
        );
        assert_eq!(config.entries[1].linux, "vmlinuz-c");
        assert_eq!(config.entries[2].volume, Volume::Current);
    }

    #[test]
    fn drops_entry_when_statement_exceeds_word_cap() {
        let many_args = (0..=MAX_STMT_WORDS)
            .map(|i| format!("arg{i}=1"))
            .collect::<Vec<_>>()
            .join(" ");
        let cfg = format!(
            "menuentry 'Huge' {{\n\tlinux /vmlinuz {many_args}\n}}\n\
             menuentry 'Ok' {{\n\tlinux /vmlinuz quiet\n}}\n"
        );
        let config = parse_grub_content(&cfg).unwrap();
        assert_eq!(config.entries.len(), 1);
        assert_eq!(config.entries[0].title, "Ok");
    }

    #[test]
    fn drops_an_entry_with_too_many_initrds() {
        let too_many = (0..=MAX_INITRDS)
            .map(|i| format!("/i{i}.img"))
            .collect::<Vec<_>>()
            .join(" ");
        let cfg = format!(
            "menuentry 'Many' {{\n\tlinux\t/vmlinuz\n\tinitrd\t{too_many}\n}}\n\
             menuentry 'Ok' {{\n\tlinux\t/vmlinuz\n\tinitrd\t/a /b\n}}\n"
        );
        let config = parse_grub_content(&cfg).unwrap();
        assert_eq!(config.entries.len(), 1);
        assert_eq!(config.entries[0].title, "Ok");
    }

    #[test]
    fn resolves_default_by_id_before_title() {
        let cfg = "\
set default=\"second-id\"
menuentry 'second-id' --id 'first-id' {
  linux /vmlinuz-1
}
menuentry 'Second Entry' --id 'second-id' {
  linux /vmlinuz-2
}
";
        let config = parse_grub_content(cfg).unwrap();
        assert_eq!(config.default_index(), Some(1));
    }
}
