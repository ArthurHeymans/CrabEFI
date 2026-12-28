//! Strict PCI / PCIe fabric and config-space validation suite running CrabEFI in `femu`.

use femu_bus::Clock;
use femu_pc::coreboot::CorebootConfig;
use femu_pc::test_board::TestBoard;
use femu_pci::{
    Bdf, CMD_BUS_MASTER, CMD_IO_ENABLE, CMD_MEM_ENABLE, Crs, EcamWindow, Identity, QuiescePolicy,
    STATUS_W1C_MASK, StrictFunctionConfig,
};
use femu_usb::{MassStorage, PortPath, UsbSpeed, XhciConfig, XhciController};

use crate::femu::acpi::{AcpiTables, DEFAULT_ACPI_BASE};
use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const ECAM_BASE: u64 = 0xb000_0000;
const XHCI_BDF: Bdf = Bdf::new(0, 0x14, 0);
const XHCI_STICKY_STATUS: u16 = 0x8900 & STATUS_W1C_MASK;

pub(crate) const SUITE: Suite = Suite {
    name: "pci",
    description: "PCI/PCIe CAM/ECAM enumeration, W1C status, BAR quirks, CRS, and handoff quiesce",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

/// Populates a dense >64-function multi-bus topology with sparse multi-function
/// devices, hidden functions (no MF bit / missing fn 0), and sticky W1C status bits.
fn populate_large_topology(board: &mut TestBoard) {
    // Bus 0 -> Bus 1..=2 non-display bridge (DMA devices behind it).
    board.pci.add_bridge(
        Bdf::new(0, 0x1c, 0),
        1,
        2,
        0xe000_0000,
        0xe7ff_ffff,
        StrictFunctionConfig {
            sticky_status: 0x8100,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    // Bus 0 -> Bus 3 display bridge (discrete GPU on bus 3; must stay enabled).
    board.pci.add_bridge(
        Bdf::new(0, 0x1c, 1),
        3,
        3,
        0xe800_0000,
        0xefff_ffff,
        StrictFunctionConfig {
            sticky_status: 0x2800,
            quiesce_policy: QuiescePolicy::MustKeepDisplayEnabled,
            ..StrictFunctionConfig::default()
        },
    );

    // Bus 0 integrated display controller (class 0x03_00_00): MUST remain enabled.
    let igd = board.pci.add_function(
        Bdf::new(0, 0x02, 0),
        Identity {
            vendor: 0x8086,
            device: 0x3e9b,
            revision: 0x00,
            class: 0x03_00_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            sticky_status: 0x8900,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustKeepDisplayEnabled,
            ..StrictFunctionConfig::default()
        },
    );
    igd.set_mmio64_bar(0, 0xe800_0000, 0x100_0000, false);
    igd.set_io_bar(4, 0x3000, 64);
    igd.set_initial_command(CMD_IO_ENABLE | CMD_MEM_ENABLE | CMD_BUS_MASTER);

    // Bus 3 discrete display controller behind bridge 00:1c.1: MUST remain enabled.
    let dgpu = board.pci.add_function(
        Bdf::new(3, 0x00, 0),
        Identity {
            vendor: 0x1002,
            device: 0x73ff,
            revision: 0x01,
            class: 0x03_00_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            sticky_status: 0x8100,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustKeepDisplayEnabled,
            ..StrictFunctionConfig::default()
        },
    );
    dgpu.set_mmio64_bar(0, 0x0000_0001_0000_0000, 0x1000_0000, true);
    dgpu.set_io_bar(4, 0x4000, 256);
    dgpu.set_ext_dword(0x100, 0x1401_0001); // PCIe AER Extended Cap
    dgpu.set_initial_command(CMD_IO_ENABLE | CMD_MEM_ENABLE | CMD_BUS_MASTER);

    // Sparse multi-function device on Bus 0 dev 0x04: fn 0 (MF=1) + fn 3 + fn 7.
    for (idx, func_no) in [0u8, 3, 7].into_iter().enumerate() {
        let f = board.pci.add_function(
            Bdf::new(0, 0x04, func_no),
            Identity {
                vendor: 0x8086,
                device: 0x15b0 + u16::from(func_no),
                revision: 0x02,
                class: 0x02_00_00,
                header_type: if func_no == 0 { 0x80 } else { 0x00 },
            },
            StrictFunctionConfig {
                sticky_status: 0x8900,
                forbid_bar_writes: true,
                quiesce_policy: QuiescePolicy::MustDisableBme,
                ..StrictFunctionConfig::default()
            },
        );
        f.set_mmio32_bar(0, 0xd000_0000 + (idx as u32) * 0x1_0000, 0x1_0000);
        f.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);
    }

    // Hidden function #1: Bus 0 dev 0x05 fn 0 lacks MF bit (header_type = 0x00),
    // yet fn 3 is present and actively bus-mastering.
    let f0 = board.pci.add_function(
        Bdf::new(0, 0x05, 0),
        Identity {
            vendor: 0x8086,
            device: 0x9d10,
            revision: 0x00,
            class: 0x08_80_00,
            header_type: 0x00, // MF bit intentionally clear!
        },
        StrictFunctionConfig {
            sticky_status: 0x2800,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    f0.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);
    let hidden_no_mf = board.pci.add_function(
        Bdf::new(0, 0x05, 3),
        Identity {
            vendor: 0x8086,
            device: 0x9d13,
            revision: 0x00,
            class: 0x08_80_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            sticky_status: 0x8100,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    hidden_no_mf.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);

    // Hidden function #2: Bus 0 dev 0x06 has NO fn 0, yet fn 5 is present and bus-mastering.
    let hidden_orphan = board.pci.add_function(
        Bdf::new(0, 0x06, 5),
        Identity {
            vendor: 0x1022,
            device: 0x1485,
            revision: 0x00,
            class: 0x10_80_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            sticky_status: 0x8900,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    hidden_orphan.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);

    // Nested bridge on Bus 1 -> Bus 2 (exercises 2-level bridge traversal under 00:1c.0).
    board.pci.add_bridge(
        Bdf::new(1, 0x00, 0),
        2,
        2,
        0xe400_0000,
        0xe7ff_ffff,
        StrictFunctionConfig {
            sticky_status: 0x8100,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );

    // Populate >64 visible functions across buses 1 and 2 (31 devices x 2 functions on bus 1,
    // plus 16 devices on bus 2 => 80+ functions total, well beyond any 64-device cap).
    for dev_no in 1..32u8 {
        for func_no in [0u8, 1u8] {
            let f = board.pci.add_function(
                Bdf::new(1, dev_no, func_no),
                Identity {
                    vendor: 0x1af4,
                    device: 0x1040 + u16::from(dev_no),
                    revision: 0x01,
                    class: 0x02_00_00,
                    header_type: if func_no == 0 { 0x80 } else { 0x00 },
                },
                StrictFunctionConfig {
                    sticky_status: 0x2800,
                    forbid_bar_writes: true,
                    quiesce_policy: QuiescePolicy::MustDisableBme,
                    ..StrictFunctionConfig::default()
                },
            );
            f.set_mmio32_bar(
                0,
                0xe100_0000 + (u32::from(dev_no) * 2 + u32::from(func_no)) * 0x4000,
                0x4000,
            );
            f.set_ext_dword(0x100, 0x0001_0001);
            f.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);
        }
    }
    for dev_no in 0..16u8 {
        let f = board.pci.add_function(
            Bdf::new(2, dev_no, 0),
            Identity {
                vendor: 0x1b36,
                device: 0x0100 + u16::from(dev_no),
                revision: 0x00,
                class: 0x08_80_00,
                header_type: 0x00,
            },
            StrictFunctionConfig {
                sticky_status: 0x8100,
                forbid_bar_writes: true,
                quiesce_policy: QuiescePolicy::MustDisableBme,
                ..StrictFunctionConfig::default()
            },
        );
        f.set_mmio64_bar(
            0,
            0x0000_0002_0000_0000 + u64::from(dev_no) * 0x10_0000,
            0x10_0000,
            true,
        );
        f.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);
    }
}

/// Adds hardware quirk functions: all-ones BARs, 64-bit BARs with upper-32
/// zero/non-zero, illegal 64-bit BAR5, invalid 0xFFFF Command, and virtual-time CRS.
fn populate_quirk_devices(board: &mut TestBoard) {
    // 1) All-ones BARs + valid 64-bit BAR with upper-32 zero and upper-32 non-zero.
    let bar_quirk = board.pci.add_function(
        Bdf::new(0, 0x07, 0),
        Identity {
            vendor: 0x10de,
            device: 0x2001,
            revision: 0x00,
            class: 0x04_03_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            sticky_status: 0x8900,
            all_ones_bars: 0b00_0001, // BAR0 reads 0xFFFF_FFFF
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    bar_quirk.set_mmio64_bar(1, 0x0000_0000_d200_0000, 0x1_0000, false); // upper-32 == 0
    bar_quirk.set_mmio64_bar(3, 0x0000_0004_8000_0000, 0x10_0000, true); // upper-32 != 0
    bar_quirk.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);

    // 2) Illegal 64-bit BAR5 (traps any CardBus CIS 0x28 read as BAR5 high dword).
    let bar5_quirk = board.pci.add_function(
        Bdf::new(0, 0x08, 0),
        Identity {
            vendor: 0x10ec,
            device: 0x8168,
            revision: 0x06,
            class: 0x02_00_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            sticky_status: 0x2800,
            broken_bar5_64bit: true,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    bar5_quirk.set_mmio32_bar(0, 0xd300_0000, 0x4000);
    bar5_quirk.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);

    // 3) Invalid Command register (0xFFFF): writing to Command flags InvalidCommandWrite.
    let _inv_cmd = board.pci.add_function(
        Bdf::new(0, 0x09, 0),
        Identity {
            vendor: 0x14e4,
            device: 0x165f,
            revision: 0x00,
            class: 0x02_00_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            invalid_command: true,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::Ignore,
            ..StrictFunctionConfig::default()
        },
    );

    // 4) PCIe CRS Software Visibility: timed virtual-time CRS (50ms) + stuck CRS.
    let crs_ok = board.pci.add_function(
        Bdf::new(0, 0x0a, 0),
        Identity {
            vendor: 0x1b21,
            device: 0x1142,
            revision: 0x00,
            class: 0x08_80_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            crs: Crs::UntilNs(50_000_000),
            sticky_status: 0x8100,
            forbid_bar_writes: true,
            quiesce_policy: QuiescePolicy::MustDisableBme,
            ..StrictFunctionConfig::default()
        },
    );
    crs_ok.set_initial_command(CMD_MEM_ENABLE | CMD_BUS_MASTER);

    let _crs_stuck = board.pci.add_function(
        Bdf::new(0, 0x0b, 0),
        Identity {
            vendor: 0x1b21,
            device: 0x9999,
            revision: 0x00,
            class: 0x08_80_00,
            header_type: 0x00,
        },
        StrictFunctionConfig {
            crs: Crs::Forever,
            quiesce_policy: QuiescePolicy::Ignore,
            ..StrictFunctionConfig::default()
        },
    );
}

fn install_ecam_acpi(board: &mut TestBoard) -> CorebootConfig {
    let ecam = EcamWindow::new(ECAM_BASE, 0, 0, 3);
    board.pci.set_ecam(ecam);
    let installed = AcpiTables::new()
        .with_ecam(ECAM_BASE, 3)
        .install(&mut board.ram, DEFAULT_ACPI_BASE);
    CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    }
}

fn attach_boot_xhci(board: &mut TestBoard, clock: Clock, esp_disk: &[u8]) {
    let mut xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let cur = xhci.pci.header.status.get();
    xhci.pci.header.status.set(cur | XHCI_STICKY_STATUS);
    let msc = MassStorage::new(UsbSpeed::Super, esp_disk.to_vec());
    xhci.bus
        .borrow_mut()
        .attach(&PortPath::root(5), Box::new(msc))
        .expect("attach USB ESP to xHCI port 5");
    board.pci.add_endpoint(XHCI_BDF, Box::new(xhci));
}

fn parse_enumerated_count(serial: &str) -> Option<usize> {
    serial.lines().find_map(|line| {
        let rest = line.split("PCI enumeration complete: ").nth(1)?;
        rest.split_whitespace().next()?.parse::<usize>().ok()
    })
}

fn finish_pci(
    board: TestBoard,
    coreboot: Option<CorebootConfig>,
    expect_ecam: bool,
    min_enumerated: usize,
    check_xhci_sticky: bool,
) -> BuiltProfile {
    BuiltProfile {
        coreboot,
        use_board_serial: true,
        check: Some(Box::new(move |board| {
            let stats = board.pci.stats();
            let text = board.serial.text();
            let enumerated = parse_enumerated_count(&text);
            let mut outcome = ProfileOutcome {
                metrics: vec![
                    ("devs", enumerated.unwrap_or(0).to_string()),
                    ("cam", stats.cam_accesses.to_string()),
                    ("ecam", stats.ecam_accesses.to_string()),
                ],
                errors: Vec::new(),
            };
            if expect_ecam && stats.ecam_accesses == 0 {
                outcome
                    .errors
                    .push("expected ecam_accesses > 0, got 0".to_owned());
            }
            if !enumerated.is_some_and(|n| n >= min_enumerated) {
                outcome.errors.push(format!(
                    "expected >= {min_enumerated} enumerated PCI devices, got {enumerated:?}"
                ));
            }
            if check_xhci_sticky && let Some(ep) = board.pci.endpoint(XHCI_BDF) {
                let status = ep.config().status.get();
                let lost = XHCI_STICKY_STATUS & !status;
                if lost != 0 {
                    outcome.errors.push(format!(
                        "xHCI sticky W1C Status bits clobbered (expected {XHCI_STICKY_STATUS:#06x}, now {status:#06x}, lost {lost:#06x})"
                    ));
                }
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_cam_w1c_bars_quirks(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    populate_quirk_devices(&mut board);
    finish_pci(board, None, false, 4, false)
}

/// The FADT names a PM timer that never counts: a port nothing answers.
fn build_stuck_pm_timer(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    const NOTHING: u16 = 0x608;
    let mut board = TestBoard::new(RAM_BYTES, clock);
    let installed = AcpiTables::new()
        .with_pm_timer(NOTHING)
        .install(&mut board.ram, DEFAULT_ACPI_BASE);
    BuiltProfile {
        coreboot: Some(CorebootConfig {
            acpi_rsdp: Some(installed.rsdp_addr),
            reserved: vec![installed.reserved],
            // Otherwise CrabEFI does not need the timer.
            tsc_khz: 0,
            ..CorebootConfig::default()
        }),
        ..BuiltProfile::new(board)
    }
}

fn build_cam_large_topology(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    populate_large_topology(&mut board);
    finish_pci(board, None, false, 85, false)
}

fn build_ecam_mcfg_parity(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    let coreboot = install_ecam_acpi(&mut board);
    populate_large_topology(&mut board);
    populate_quirk_devices(&mut board);
    finish_pci(board, Some(coreboot), true, 88, false)
}

fn build_cam_exit_quiesce(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    populate_large_topology(&mut board);
    populate_quirk_devices(&mut board);
    attach_boot_xhci(&mut board, clock, esp);
    finish_pci(board, None, false, 88, true)
}

fn build_ecam_exit_quiesce(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let coreboot = install_ecam_acpi(&mut board);
    populate_large_topology(&mut board);
    populate_quirk_devices(&mut board);
    attach_boot_xhci(&mut board, clock, esp);
    finish_pci(board, Some(coreboot), true, 88, true)
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "stuck-pm-timer",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["TSC calibration failed"]),
        needs_esp: false,
        build: build_stuck_pm_timer,
    },
    Profile {
        name: "cam-w1c-bars-quirks",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "PCI: no ECAM supplied; using legacy segment-0 I/O CAM",
            "PCI enumeration complete:",
        ])
        .with_forbidden(&["0001:ffff"]),
        needs_esp: false,
        build: build_cam_w1c_bars_quirks,
    },
    Profile {
        name: "cam-large-topology",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "PCI: no ECAM supplied; using legacy segment-0 I/O CAM",
            "PCI enumeration complete:",
        ])
        .with_forbidden(&["0001:ffff"]),
        needs_esp: false,
        build: build_cam_large_topology,
    },
    Profile {
        name: "ecam-mcfg-parity",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "PCI: using 1 ECAM allocation(s)",
            "PCI enumeration complete:",
        ])
        .with_forbidden(&["0001:ffff"]),
        needs_esp: false,
        build: build_ecam_mcfg_parity,
    },
    Profile {
        name: "cam-exit-quiesce",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "PCI enumeration complete:",
            "USB: attached storage",
            "All image exit tests passed!",
        ])
        .with_forbidden(&["0001:ffff"])
        .with_post_handoff_audit(),
        needs_esp: true,
        build: build_cam_exit_quiesce,
    },
    Profile {
        name: "ecam-exit-quiesce",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "PCI: using 1 ECAM allocation(s)",
            "PCI enumeration complete:",
            "USB: attached storage",
            "All image exit tests passed!",
        ])
        .with_forbidden(&["0001:ffff"])
        .with_post_handoff_audit(),
        needs_esp: true,
        build: build_ecam_exit_quiesce,
    },
];
