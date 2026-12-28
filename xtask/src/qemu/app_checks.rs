//! What each test app must have printed for its QEMU run to pass.

use super::{StorageType, TestResult};
use crate::Arch;

/// A marker the output must contain: check name, marker, what it shows.
type Marker = (&'static str, &'static str, &'static str);

const HELLO: &[Marker] = &[
    (
        "hello_output",
        "Hello from CrabEFI!",
        "Hello message printed",
    ),
    (
        "efi_app_executed",
        "EFI app executed successfully!",
        "EFI application ran successfully",
    ),
];

const SECURE_BOOT: &[Marker] = &[
    (
        "test_started",
        "Secure Boot Test Suite",
        "Secure Boot test suite started",
    ),
    (
        "passing_tests_section",
        "Passing Tests",
        "Passing tests section found",
    ),
    (
        "failing_tests_section",
        "Failing Tests",
        "Failing tests section found",
    ),
    ("results_summary", "Results:", "Test results summary found"),
    (
        "sb_read_test",
        "read_secure_boot",
        "SecureBoot read test executed",
    ),
    (
        "sm_read_test",
        "read_setup_mode",
        "SetupMode read test executed",
    ),
    (
        "consistency_test",
        "mode_consistency",
        "Mode consistency test executed",
    ),
    (
        "all_tests_passed",
        "All Secure Boot tests passed!",
        "All Secure Boot tests passed",
    ),
];

const RNG: &[Marker] = &[
    (
        "test_started",
        "RNG Protocol Test",
        "RNG protocol test started",
    ),
    (
        "locate_protocol",
        "[PASS] locate_protocol",
        "RNG protocol found",
    ),
    (
        "get_info",
        "[PASS] get_info",
        "Algorithm enumeration succeeded",
    ),
    (
        "get_rng_default",
        "[PASS] get_rng_default",
        "Default algorithm produced random bytes",
    ),
    (
        "uniqueness",
        "[PASS] uniqueness",
        "Multiple calls return different data",
    ),
    (
        "all_passed",
        "All RNG tests passed!",
        "All RNG tests passed",
    ),
];

const PROTOCOL_NOTIFY: &[Marker] = &[
    (
        "test_started",
        "RegisterProtocolNotify Test",
        "protocol notify test started",
    ),
    (
        "timer_notification",
        "[PASS] timer notification",
        "timer event notified",
    ),
    (
        "register_notify",
        "[PASS] register_notify",
        "registration accepted",
    ),
    (
        "empty_queue",
        "[PASS] empty_queue",
        "no handles before an install",
    ),
    (
        "install_signals",
        "[PASS] install_signals",
        "install signals the event",
    ),
    (
        "drain_once",
        "[PASS] drain_once",
        "each handle is returned once",
    ),
    (
        "locate_handle_buffer",
        "[PASS] locate_handle_buffer",
        "handles found by registration",
    ),
    (
        "guid_scoping",
        "[PASS] guid_scoping",
        "other protocols do not signal",
    ),
    (
        "unknown_registration",
        "[PASS] unknown_registration",
        "unknown registration rejected",
    ),
    (
        "close_event",
        "[PASS] close_event",
        "closing the event ends the registration",
    ),
    (
        "transaction",
        "[PASS] transaction",
        "multiple-protocol install notifies",
    ),
    (
        "all_passed",
        "All protocol notify tests passed!",
        "All protocol notify tests passed",
    ),
];

const GRUB_LINUX: &[Marker] = &[
    // Direct Linux boot reaches userspace too, but never runs GRUB.
    (
        "grub_started",
        "GRUB_EFI_STARTED",
        "GRUB ran as an EFI application",
    ),
    ("linux_started", "Linux version", "Linux kernel started"),
    // Not UROOT_BOOT_SUCCESS: the kernel prints that with its command line, and
    // on AArch64 and RISC-V init itself cannot print with these test kernels.
    (
        "init_started",
        "Run /bbin/echo as init process",
        "the kernel unpacked the initramfs and started init",
    ),
];

const TCG: &[Marker] = &[
    (
        "test_started",
        "TCG Protocol Test",
        "TCG protocol test started",
    ),
    (
        "unmeasurable_image",
        "[PASS] unmeasurable_image",
        "LoadImage refuses what it cannot measure",
    ),
    ("tcg2_locate", "[PASS] tcg2_locate", "TCG2 protocol found"),
    (
        "tcg2_get_capability",
        "[PASS] tcg2_get_capability",
        "GetCapability succeeded",
    ),
    (
        "tcg2_hardware_tpm",
        "[PASS] tcg2_hardware_tpm",
        "Hardware TPM via swtpm is active",
    ),
    (
        "tcg2_get_event_log",
        "[PASS] tcg2_get_event_log",
        "Event log available",
    ),
    (
        "tcg2_hash_log_extend",
        "[PASS] tcg2_hash_log_extend",
        "HashLogExtendEvent succeeded",
    ),
    (
        "tcg2_get_active_pcr_banks",
        "[PASS] tcg2_get_active_pcr_banks",
        "active banks reported correctly",
    ),
    (
        "tcg2_set_active_pcr_banks",
        "[PASS] tcg2_set_active_pcr_banks",
        "current bank set accepted",
    ),
    (
        "tcg2_get_result_of_set_active_pcr_banks",
        "[PASS] tcg2_get_result_of_set_active_pcr_banks",
        "no pending operation",
    ),
    (
        "tcg2_submit_command",
        "[PASS] tcg2_submit_command",
        "SubmitCommand returned an expected status",
    ),
    (
        "tcg2_log_replay",
        "[PASS] tcg2_log_replay",
        "event log replays TPM PCRs 0-7",
    ),
    (
        "tcg2_boot_measurements",
        "[PASS] tcg2_boot_measurements",
        "firmware boot events measured",
    ),
    (
        "tcg2_acpi_log",
        "[PASS] tcg2_acpi_log",
        "ACPI TPM2 log area holds the event log",
    ),
    (
        "tcg1_locate",
        "[PASS] tcg1_locate",
        "TCG (TPM 1.2) protocol found",
    ),
    (
        "all_passed",
        "All TCG tests passed!",
        "All TCG tests passed",
    ),
];

const DEVICE_PATH: &[Marker] = &[
    (
        "test_started",
        "Device Path Protocol Test Suite",
        "Device Path test suite started",
    ),
    (
        "all_passed",
        "All device path tests passed!",
        "All device path tests passed",
    ),
];

/// Tests the device path app itself must report as passed.
const DEVICE_PATH_TESTS: &[&str] = &[
    "locate_utilities",
    "locate_to_text",
    "locate_from_text",
    "create_device_node",
    "get_size",
    "duplicate",
    "append_device_path",
    "append_both_null",
    "is_multi_instance_multi",
    "get_next_instance_1",
    "get_next_instance_2",
    "node_to_text_pci",
    "path_to_text_pci_root",
    "node_to_text_acpi_pnp",
    "text_to_node_pci_root",
    "text_to_node_acpi_pnp",
    "text_to_path_pci",
    "round_trip",
    "round_trip_hd_unsigned",
    "round_trip_scsi",
    "round_trip_sata_direct",
    "text_to_node_unicode",
    "text_to_node_invalid_pci",
];

const CAPSULE: &[Marker] = &[
    (
        "test_started",
        "Capsule Update Test Suite",
        "Capsule test suite started",
    ),
    // As read by the app; the firmware's own Info message is off by default.
    (
        "firmware_os_ind",
        "OsIndicationsSupported = ",
        "Firmware set OsIndicationsSupported",
    ),
    (
        "all_passed",
        "All capsule tests passed!",
        "All capsule tests passed",
    ),
];

const CAPSULE_TESTS: &[&str] = &[
    "os_ind_supported_read",
    "os_ind_fmp_capsule_bit",
    "os_ind_file_capsule_bit",
    "capsule_runtime_properties",
    "query_caps_call",
    "query_caps_max_size",
    "update_capsule_null_rejected",
];

/// With `CRABEFI_CAPSULE_ON_DISK_ONLY`.
const CAPSULE_ON_DISK_ONLY_TESTS: &[&str] = &[
    "os_ind_supported_read",
    "os_ind_fmp_capsule_bit",
    "os_ind_file_capsule_bit",
    "capsule_runtime_properties",
    "query_caps_persist_unsupported",
    "update_capsule_null_rejected",
    "update_capsule_runtime_unsupported",
    "query_caps_runtime_unsupported",
    "capsule_update_data_deleted",
];

/// Every gate must have been checked; a skipped run proves nothing.
const MM_GATES: &[&str] = &[
    "ping",
    "ring0-flash-write-blocked",
    "firmware-write-denied",
    "firmware-variable-denied",
    "setup-authorize-denied",
    "second-load-refused",
    "mm-still-answers",
];

/// The checks of one run, printed as they are made.
pub(super) struct Report<'a> {
    output: &'a str,
    pub(super) passed: usize,
    pub(super) failed: usize,
}

impl<'a> Report<'a> {
    fn check(&mut self, name: &str, passed: bool, what: &str) {
        if passed {
            println!("[PASS] {name}: {what}");
            self.passed += 1;
        } else {
            println!("[FAIL] {name}: not seen: {what}");
            self.failed += 1;
        }
    }

    fn result(&mut self, name: &str, result: Result<(), String>, what: &str) {
        match result {
            Ok(()) => self.check(name, true, what),
            Err(error) => self.check(name, false, &format!("{what} ({error})")),
        }
    }

    fn has(&self, marker: &str) -> bool {
        self.output.contains(marker)
    }

    fn markers(&mut self, markers: &[Marker]) {
        for (name, marker, what) in markers {
            self.check(name, self.has(marker), what);
        }
    }

    /// Tests the app reports itself, as `[PASS] <name>`.
    fn app_tests(&mut self, names: &[&str]) {
        for name in names {
            let passed = self.has(&format!("[PASS] {name}"));
            self.check(name, passed, "passed in the test app");
        }
    }
}

/// Check a finished run of `app`.
pub(super) fn check<'a>(
    app: &str,
    arch: Arch,
    storage: &StorageType,
    result: &'a TestResult,
) -> Report<'a> {
    let mut r = Report {
        output: &result.output,
        passed: 0,
        failed: 0,
    };
    // Only x86-64 QEMU runs carry on after SetVirtualAddressMap or a reset.
    let x86 = arch == Arch::X86_64;
    match app {
        "hello" | "basic-data-test" => {
            r.markers(HELLO);
            let extra = super::extra_nvme_controllers();
            if x86 && matches!(storage, StorageType::Nvme) && extra != 0 {
                let count = super::check_nvme_controller_count(r.output, extra);
                r.result("extra_nvme", count, "every controller registered");
                if super::multi_namespace_nvme() {
                    let published = super::check_nvme_namespace_publication(r.output, extra);
                    r.result(
                        "multi_namespace_nvme",
                        published,
                        "every namespace published",
                    );
                }
            }
        }
        "mm-gate-test" => {
            for line in r.output.lines().filter(|l| l.contains("MMGATE ")) {
                println!("  {}", line.trim());
            }
            for gate in MM_GATES {
                let marker = format!("MMGATE PASS {gate}");
                let passed = r.output.lines().any(|l| l.trim_end().ends_with(&marker));
                r.check(gate, passed, "gate checked");
            }
            let complete = r.has("MMGATE DONE") && !r.has("MMGATE FAIL") && !r.has("MMGATE SKIP");
            r.check("mm_gate", complete, "all gates ran, none failed or skipped");
        }
        "mm-seal-test" => {
            r.check(
                "mm_seal_refused",
                r.has("payload MM did not end the firmware phase"),
                "the boot stopped when MM did not confirm READY_TO_BOOT",
            );
            r.check(
                "mm_seal_no_app",
                !r.has("Hello from CrabEFI!"),
                "no boot option ran with MM's firmware phase open",
            );
        }
        "storage-security-test" => {
            r.markers(&[(
                "test_started",
                "Storage Security Protocol Test",
                "Storage security test started",
            )]);
            // All probes may skip, but an operation error must fail the run.
            r.check(
                "completed",
                super::storage_security_test_passed(r.output),
                "Storage security test completed without failures",
            );
        }
        "secure-boot-test" => r.markers(SECURE_BOOT),
        "rng-test" => r.markers(RNG),
        "image-exit-test" => {
            r.check(
                "image_exit",
                r.has("All image exit tests passed!") && !r.has("[FAIL] image_exit"),
                "Nested Exit, exit data, and image cleanup",
            );
            // On x86-64 the test also exits Boot Services from an image whose
            // notify function writes to the console, then resets, which ends
            // QEMU before the timeout.
            if x86 {
                let notified = r.has("ExitBootServices notify wrote to the console");
                r.check(
                    "exit_notify",
                    notified && result.exited_cleanly,
                    "ExitBootServices notify ran, then the system reset",
                );
            }
        }
        "protocol-notify-test" => r.markers(PROTOCOL_NOTIFY),
        "grub-linux" => r.markers(GRUB_LINUX),
        "tcg-test" => r.markers(TCG),
        "directory-test" => {
            let valid = super::filesystem::validate(r.output).map_err(|e| e.to_string());
            r.result("filesystem", valid, "directory and mutation checks passed");
        }
        "device-path-test" => {
            r.markers(DEVICE_PATH);
            r.app_tests(DEVICE_PATH_TESTS);
        }
        "capsule-test" => {
            r.markers(CAPSULE);
            r.app_tests(if crate::capsule_on_disk_only() {
                CAPSULE_ON_DISK_ONLY_TESTS
            } else {
                CAPSULE_TESTS
            });
        }
        "runtime-image-test" | "runtime-replay-interrupt-test" => {
            let interrupted = app == "runtime-replay-interrupt-test";
            if interrupted {
                r.check(
                    "replay_interrupted",
                    r.has("replay fault injection: reset before the journal acknowledgement"),
                    "replay reset after persisting a record",
                );
            }
            r.check(
                "runtime_image_boundary",
                r.has("RUNTIME IMAGE TEST PASSED"),
                "all Runtime Services entries are image code",
            );
            if x86 {
                r.check(
                    "runtime_post_svam",
                    r.has("RUNTIME POST SVAM PASSED"),
                    "variable, conversion, and reset paths survived SVAM",
                );
                r.check(
                    "runtime_variable_replay",
                    r.has("RUNTIME DEFERRED VARIABLE REPLAY PASSED"),
                    "deferred variable replayed after a reset",
                );
                // A reset in the middle of the boot loses the capsule staged
                // at runtime, so the interrupted run only checks the variables.
                if !interrupted {
                    r.check(
                        "runtime_capsule",
                        r.has("RUNTIME CAPSULE CONSUMPTION PASSED"),
                        "runtime capsule consumed after a reset",
                    );
                }
            }
        }
        app if crate::ext_linux_filesystem(app).is_some() => {
            // The kernel logs its command line too. Only a standalone marker
            // line proves that /bbin/echo ran from the ext-backed initramfs.
            let booted = r
                .output
                .lines()
                .any(|line| line.trim() == crate::disk::EXT_BOOT_SUCCESS);
            r.check(
                "ext_userspace",
                booted,
                "Linux ran the initramfs from the ext volume",
            );
            if app == "native-only-linux" {
                r.check(
                    "native_only",
                    r.has("Native-only boot: UEFI services are disabled")
                        && !r.has("EFI System Table at:"),
                    "Booted without publishing EFI services",
                );
            }
        }
        _ => {}
    }
    r.check("crabefi_init", r.has("CrabEFI"), "CrabEFI initialized");
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passes(app: &str, output: &str) -> bool {
        let result = TestResult {
            output: format!("CrabEFI\n{output}"),
            exited_cleanly: true,
        };
        check(app, Arch::X86_64, &StorageType::Usb, &result).failed == 0
    }

    /// Dropping any one marker from a passing run must fail it.
    #[test]
    fn every_marker_is_required() {
        for (app, markers) in [
            ("hello", HELLO),
            ("secure-boot-test", SECURE_BOOT),
            ("rng-test", RNG),
            ("protocol-notify-test", PROTOCOL_NOTIFY),
            ("grub-linux", GRUB_LINUX),
            ("tcg-test", TCG),
        ] {
            let output = |skip: Option<usize>| {
                let kept = markers.iter().enumerate().filter(|(i, _)| Some(*i) != skip);
                kept.map(|(_, (_, marker, _))| format!("{marker}\n"))
                    .collect::<String>()
            };
            assert!(passes(app, &output(None)), "{app}");
            for (i, (name, ..)) in markers.iter().enumerate() {
                assert!(!passes(app, &output(Some(i))), "{app} without {name}");
            }
        }
    }
}
