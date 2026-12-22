//! Bounded worker-pool execution engine for `femu` validation profiles.

use std::cell::RefCell;
use std::io::{self, Write};
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Result, bail, ensure};
use femu_bus::Clock;
use femu_pc::coreboot::{LoadSegment, build_coreboot_machine, build_coreboot_machine_with_config};
use femu_pc::test_board::{SerialCapture, TestBoard};
use femu_pc::uart::Uart;

use super::elf::{EntryAbi, LoadedElf};
use super::esp::EspCache;
use super::report::{ProfileReport, Reporter};
use super::{Milestone, Profile, StepAction, StepContext};

#[cfg(test)]
mod writes;

const POST_HANDOFF_WINDOW_NS: u64 = 50_000_000;
const POST_HANDOFF_MAX_STEPS: usize = 64;

/// A selected `(suite_name, profile)` pair queued for execution.
#[derive(Clone, Copy)]
pub(crate) struct SelectedProfile {
    pub(crate) suite: &'static str,
    /// The suite's EFI application, if it does not use the default ESP.
    pub(crate) efi_app: Option<&'static str>,
    pub(crate) profile: &'static Profile,
}

enum SerialBacking {
    Buffer(Rc<RefCell<Vec<u8>>>),
    Capture(SerialCapture),
}

/// Shared byte buffer wired to either the board's COM1 [`Uart`] or its
/// [`SerialCapture`] so serial output can be scanned incrementally.
pub(crate) struct SerialWatcher {
    backing: SerialBacking,
}

struct SerialWriter(Rc<RefCell<Vec<u8>>>);

impl Write for SerialWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.borrow_mut().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SerialWatcher {
    fn attach(board: &mut TestBoard, use_board_serial: bool) -> Self {
        if use_board_serial {
            return Self {
                backing: SerialBacking::Capture(board.serial.clone()),
            };
        }
        let buf = Rc::new(RefCell::new(Vec::new()));
        board.uart = Uart::new(Box::new(SerialWriter(buf.clone())));
        Self {
            backing: SerialBacking::Buffer(buf),
        }
    }

    fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        match &self.backing {
            SerialBacking::Buffer(buf) => f(&buf.borrow()),
            SerialBacking::Capture(cap) => {
                let bytes = cap.bytes();
                f(&bytes)
            }
        }
    }

    /// Searches the captured serial bytes for `needle`.
    pub(crate) fn contains(&self, needle: &str) -> bool {
        self.with_bytes(|bytes| contains_bytes(bytes, needle.as_bytes()))
    }

    /// Counts non-overlapping occurrences of `needle` in the captured serial log.
    pub(crate) fn count(&self, needle: &str) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let pat = needle.as_bytes();
        self.with_bytes(|bytes| {
            let mut count = 0usize;
            let mut i = 0usize;
            while i + pat.len() <= bytes.len() {
                if &bytes[i..i + pat.len()] == pat {
                    count += 1;
                    i += pat.len();
                } else {
                    i += 1;
                }
            }
            count
        })
    }

    /// Converts the complete captured serial log once at end-of-run.
    fn text(&self) -> String {
        match &self.backing {
            SerialBacking::Buffer(buf) => String::from_utf8_lossy(&buf.borrow()).into_owned(),
            SerialBacking::Capture(cap) => cap.text(),
        }
    }
}

/// Cursor-tracked scanner over [`SerialWatcher`] that only inspects newly
/// appended bytes (plus a small overlap so markers split across polls match).
struct IncrementalScanner {
    cursor: usize,
}

impl IncrementalScanner {
    fn new() -> Self {
        Self { cursor: 0 }
    }

    fn find_any<'a>(&mut self, watcher: &SerialWatcher, needles: &[&'a str]) -> Option<&'a str> {
        watcher.with_bytes(|bytes| {
            let len = bytes.len();
            if len <= self.cursor {
                return None;
            }
            let max_needle = needles.iter().map(|n| n.len()).max().unwrap_or(0);
            let start = self.cursor.saturating_sub(max_needle.saturating_sub(1));
            let window = &bytes[start..len];
            let matched = needles
                .iter()
                .copied()
                .find(|needle| contains_bytes(window, needle.as_bytes()));
            self.cursor = len;
            matched
        })
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Runs all selected profiles across a bounded `std::thread::scope` pool.
pub(crate) fn run_all(
    selected: &[SelectedProfile],
    elf: &LoadedElf,
    esp_cache: &EspCache,
    jobs: Option<usize>,
) -> Result<()> {
    if let Some(n) = jobs {
        ensure!(n > 0, "--jobs must be at least 1");
    }
    let default_jobs = std::thread::available_parallelism().map_or(1, usize::from);
    let worker_count = jobs.unwrap_or(default_jobs).min(selected.len().max(1));

    let segments = elf.as_load_segments();
    let entry = elf.entry();
    let abi = elf.abi();
    let reporter = Reporter::new();
    let next_idx = AtomicUsize::new(0);
    let reports: Mutex<Vec<ProfileReport>> = Mutex::new(Vec::with_capacity(selected.len()));
    let total_start = Instant::now();

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let segs = &segments;
            let next = &next_idx;
            let rep = &reporter;
            let out = &reports;
            handles.push(scope.spawn(move || -> Result<()> {
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&item) = selected.get(idx) else {
                        break;
                    };
                    let report = run_profile(item, segs, entry, abi, esp_cache)?;
                    rep.emit(&report);
                    out.lock().expect("reports mutex poisoned").push(report);
                }
                Ok(())
            }));
        }
        for handle in handles {
            handle.join().expect("femu worker thread panicked")?;
        }
        Ok::<(), anyhow::Error>(())
    })?;

    let reports = reports.into_inner().expect("reports mutex poisoned");
    let total = reports.len();
    let failed: Vec<String> = reports
        .iter()
        .filter(|r| !r.passed)
        .map(|r| format!("{}/{}", r.suite, r.profile))
        .collect();
    let passed = total - failed.len();
    println!(
        "femu: {passed}/{total} passed in {}ms wall time",
        total_start.elapsed().as_millis()
    );
    if !failed.is_empty() {
        bail!("femu validation failed for: {}", failed.join(", "));
    }
    Ok(())
}

fn run_profile(
    item: SelectedProfile,
    segments: &[LoadSegment<'_>],
    entry: u64,
    abi: EntryAbi,
    esp_cache: &EspCache,
) -> Result<ProfileReport> {
    let profile = item.profile;
    let payload = match (item.efi_app, profile.needs_esp) {
        (Some(app), false) => Some(esp_cache.raw_app(app)?),
        (Some(app), true) => Some(esp_cache.get_app(app)?),
        (None, true) => Some(esp_cache.get()?),
        (None, false) => None,
    };

    let started = Instant::now();
    let clock = Clock::new();
    let mut built = (profile.build)(clock.clone(), payload.as_deref().unwrap_or(&[]));
    if let Some(err) = built.init_error {
        bail!("{}/{}: {err}", item.suite, profile.name);
    }
    let serial = SerialWatcher::attach(&mut built.board, built.use_board_serial);
    let mut machine = match built.coreboot {
        Some(config) => build_coreboot_machine_with_config(
            built.board,
            |board| &mut board.ram,
            clock.clone(),
            segments,
            entry,
            &config,
        )?,
        None => build_coreboot_machine(
            built.board,
            |board| &mut board.ram,
            clock.clone(),
            segments,
            entry,
        ),
    };
    if abi == EntryAbi::Entry64 {
        super::entry64::enter_long_mode(&mut machine);
    }

    let mut scanner = IncrementalScanner::new();
    let mut stop_reason: Option<String> = None;
    let mut reached_milestone = false;
    let mut check_errors = Vec::new();
    let max_insns = profile.expect.max_instructions;

    while machine.system.instructions < max_insns {
        if let Err(stop) = machine.step() {
            stop_reason = Some(format!("{stop:?}"));
            break;
        }
        let insns = machine.system.instructions;
        match profile.milestone {
            Milestone::BootMenu => {
                if insns.is_multiple_of(8192)
                    && scanner
                        .find_any(&serial, &["Showing boot menu", "No bootable"])
                        .is_some()
                {
                    if let Some(settle) = built.milestone_settle.as_ref() {
                        for _ in 0..settle.max_instructions {
                            if (settle.ready)() {
                                break;
                            }
                            if let Err(stop) = machine.step() {
                                stop_reason = Some(format!("{stop:?}"));
                                break;
                            }
                        }
                    }
                    reached_milestone = true;
                    break;
                }
            }
            Milestone::SerialMarkers { pass, fail } => {
                if insns.is_multiple_of(4096) {
                    let mut needles = Vec::with_capacity(fail.len() + pass.len());
                    needles.extend_from_slice(fail);
                    needles.extend_from_slice(pass);
                    if let Some(hit) = scanner.find_any(&serial, &needles) {
                        if fail.contains(&hit) {
                            check_errors.push(format!("hit failure marker: {hit:?}"));
                        } else {
                            reached_milestone = true;
                        }
                        break;
                    }
                }
            }
            Milestone::DebugExit { expected } => {
                if let Some(code) = machine.system.chipset.debug_exit_code() {
                    if code == expected {
                        reached_milestone = true;
                    } else {
                        check_errors.push(format!(
                            "unexpected debug_exit code: got {code:#x}, expected {expected:#x}"
                        ));
                    }
                    break;
                }
            }
            Milestone::ExitBootServices {
                pass_marker,
                fail_marker,
                expected_debug_exit,
            } => {
                if let Some(code) = machine.system.chipset.debug_exit_code() {
                    match expected_debug_exit {
                        Some(expected) if code != expected => {
                            check_errors.push(format!(
                                "unexpected debug_exit code: got {code:#x}, expected {expected:#x}"
                            ));
                        }
                        _ => {
                            reached_milestone = true;
                        }
                    }
                    break;
                }
                if insns.is_multiple_of(4096)
                    && let Some(hit) = scanner.find_any(&serial, &[pass_marker, fail_marker])
                {
                    reached_milestone = hit == pass_marker;
                    break;
                }
            }
            Milestone::Scripted => {
                if insns.is_multiple_of(4096)
                    && let Some(hook) = built.step_hook.as_mut()
                {
                    let ctx = StepContext {
                        insns,
                        now_ns: clock.now(),
                        serial: &serial,
                    };
                    match hook(&ctx) {
                        StepAction::Continue => {}
                        StepAction::Done => {
                            reached_milestone = true;
                            break;
                        }
                        StepAction::Fail(msg) => {
                            check_errors.push(msg);
                            break;
                        }
                    }
                }
            }
        }
    }

    if !reached_milestone && let Milestone::SerialMarkers { pass, fail } = profile.milestone {
        if let Some(hit) = fail.iter().copied().find(|m| serial.contains(m)) {
            check_errors.push(format!("hit failure marker: {hit:?}"));
        } else if pass.iter().any(|m| serial.contains(m)) {
            reached_milestone = true;
        }
    }

    let mut violations: Vec<String> = machine
        .system
        .chipset
        .take_violations()
        .into_iter()
        .map(|v| v.to_string())
        .collect();
    if let Some(expected) = built.expected_violation {
        let before = violations.len();
        violations.retain(|violation| !violation.contains(expected));
        if violations.len() == before {
            check_errors.push(format!("expected the violation {expected:?}"));
        }
    }
    let mut quiesce_issues = Vec::new();
    if profile.expect.post_handoff_audit && reached_milestone {
        let handoff = machine
            .system
            .chipset
            .audit_post_handoff(POST_HANDOFF_WINDOW_NS, POST_HANDOFF_MAX_STEPS);
        quiesce_issues.extend(handoff.quiesce_issues.into_iter().map(|q| q.to_string()));
        violations.extend(handoff.violations.into_iter().map(|v| v.to_string()));
    }

    let mut metrics = Vec::new();
    if let Some(check) = built.check {
        let outcome = check(&mut machine.system.chipset);
        metrics.extend(outcome.metrics);
        check_errors.extend(outcome.errors);
    }

    let text = serial.text();
    let missing_markers: Vec<&'static str> = profile
        .expect
        .required_markers
        .iter()
        .copied()
        .filter(|m| !text.contains(m))
        .collect();
    let forbidden_markers: Vec<&'static str> = profile
        .expect
        .forbidden_markers
        .iter()
        .copied()
        .filter(|m| text.contains(m))
        .collect();

    let passed = reached_milestone
        && violations.is_empty()
        && quiesce_issues.is_empty()
        && missing_markers.is_empty()
        && forbidden_markers.is_empty()
        && check_errors.is_empty()
        && stop_reason.is_none();

    let serial_tail = if passed {
        Vec::new()
    } else {
        text.lines()
            .rev()
            .take(35)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .map(str::to_owned)
            .collect()
    };

    Ok(ProfileReport {
        suite: item.suite,
        profile: profile.name,
        passed,
        wall_ms: started.elapsed().as_millis(),
        virt_ms: clock.now() / 1_000_000,
        insns: machine.system.instructions,
        reached_milestone,
        stop_reason,
        metrics,
        violations,
        quiesce_issues,
        missing_markers,
        forbidden_markers,
        check_errors,
        serial_tail,
    })
}
