//! Uniform `[PASS]`/`[FAIL]` telemetry reporting for `femu` validation suites.

use std::fmt::Write as _;
use std::sync::Mutex;

/// Structured outcome for a single executed `femu` profile.
pub(crate) struct ProfileReport {
    pub(crate) suite: &'static str,
    pub(crate) profile: &'static str,
    pub(crate) passed: bool,
    pub(crate) wall_ms: u128,
    pub(crate) virt_ms: u64,
    pub(crate) insns: u64,
    pub(crate) reached_milestone: bool,
    pub(crate) stop_reason: Option<String>,
    pub(crate) metrics: Vec<(&'static str, String)>,
    pub(crate) violations: Vec<String>,
    pub(crate) quiesce_issues: Vec<String>,
    pub(crate) missing_markers: Vec<&'static str>,
    pub(crate) forbidden_markers: Vec<&'static str>,
    pub(crate) check_errors: Vec<String>,
    pub(crate) serial_tail: Vec<String>,
}

/// Synchronizes multi-line `[PASS]`/`[FAIL]` output across parallel workers.
#[derive(Default)]
pub(crate) struct Reporter {
    lock: Mutex<()>,
}

impl Reporter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn emit(&self, report: &ProfileReport) {
        let _guard = self.lock.lock().expect("reporter mutex poisoned");
        let label = format!("{}/{}", report.suite, report.profile);
        let mut metrics = String::new();
        for (key, value) in &report.metrics {
            let _ = write!(metrics, " {key}={value}");
        }

        if report.passed {
            println!(
                "[PASS] femu {:30} wall={}ms virt={}ms insns={}{metrics}",
                label, report.wall_ms, report.virt_ms, report.insns
            );
            return;
        }

        eprintln!(
            "[FAIL] femu {:30} wall={}ms virt={}ms milestone={} insns={} stop={:?}{metrics}",
            label,
            report.wall_ms,
            report.virt_ms,
            report.reached_milestone,
            report.insns,
            report.stop_reason,
        );
        for v in &report.violations {
            eprintln!("  VIOLATION: {v}");
        }
        for q in &report.quiesce_issues {
            eprintln!("  QUIESCE: {q}");
        }
        if !report.missing_markers.is_empty() {
            eprintln!("  MISSING MARKERS: {:?}", report.missing_markers);
        }
        if !report.forbidden_markers.is_empty() {
            eprintln!("  FORBIDDEN MARKERS: {:?}", report.forbidden_markers);
        }
        for err in &report.check_errors {
            eprintln!("  CHECK: {err}");
        }
        if !report.serial_tail.is_empty() {
            eprintln!("--- serial tail ---");
            for line in &report.serial_tail {
                eprintln!("  {line}");
            }
        }
    }
}
