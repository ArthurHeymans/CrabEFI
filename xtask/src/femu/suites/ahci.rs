//! Strict AHCI / SATA / ATAPI validation suite running CrabEFI in `femu`.

use std::cell::Cell;
use std::fs;
use std::io::ErrorKind;
use std::process::Command;
use std::rc::Rc;
use std::sync::OnceLock;

use femu_ahci::{AhciConfig, AhciController, AhciDevice, AtapiDrive, LinkProfile, SataDisk};
use femu_bus::Clock;
use femu_pc::test_board::TestBoard;
use femu_pci::{Bdf, Identity, QuiescePolicy, StrictFunctionConfig};

use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;

pub(crate) const SUITE: Suite = Suite {
    name: "ahci",
    description: "AHCI 1.3.1 Intel PCS/SSS, COMRESET debounce, ATAPI, 32-bit BOHC, and quiesce",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

fn non_zero_sata_disk(sector_size: usize) -> Vec<u8> {
    let mut disk = vec![0u8; 256 * sector_size];
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk
}

/// Builds a real ISO9660 image once per process using `xorriso` (or `mkisofs`/`genisoimage`),
/// failing with a clear diagnostic if none of those tools is available on `PATH`.
fn real_iso9660_image() -> Result<Vec<u8>, String> {
    static CACHE: OnceLock<Result<Vec<u8>, String>> = OnceLock::new();
    CACHE.get_or_init(generate_iso9660_image).clone()
}

fn generate_iso9660_image() -> Result<Vec<u8>, String> {
    let temp =
        tempfile::tempdir().map_err(|e| format!("failed to create temp dir for ISO: {e}"))?;
    let content_dir = temp.path().join("iso-root");
    fs::create_dir(&content_dir).map_err(|e| format!("failed to create ISO staging dir: {e}"))?;
    fs::write(
        content_dir.join("README.TXT"),
        b"CrabEFI femu ATAPI test volume\n",
    )
    .map_err(|e| format!("failed to write ISO staging file: {e}"))?;
    let iso_path = temp.path().join("femu.iso");

    let candidates: &[(&str, &[&str])] = &[
        (
            "xorriso",
            &["-as", "mkisofs", "-quiet", "-V", "FEMU_ISO", "-o"],
        ),
        ("mkisofs", &["-quiet", "-V", "FEMU_ISO", "-o"]),
        ("genisoimage", &["-quiet", "-V", "FEMU_ISO", "-o"]),
    ];

    let mut errors = Vec::new();
    for &(tool, base_args) in candidates {
        let mut cmd = Command::new(tool);
        cmd.args(base_args).arg(&iso_path).arg(&content_dir);
        match cmd.output() {
            Ok(out) if out.status.success() => {
                let bytes = fs::read(&iso_path)
                    .map_err(|e| format!("failed to read generated ISO9660 image: {e}"))?;
                if bytes.is_empty() || !bytes.len().is_multiple_of(2048) {
                    return Err(format!(
                        "{tool} produced invalid ISO9660 size {} bytes",
                        bytes.len()
                    ));
                }
                return Ok(bytes);
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                errors.push(format!("{tool} failed ({}): {}", out.status, stderr.trim()));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => errors.push(format!("failed to invoke {tool}: {e}")),
        }
    }

    if errors.is_empty() {
        Err(
            "ISO9660 generator not found on PATH (install `xorriso`, `mkisofs`, or `genisoimage`, e.g. `nix-shell -p xorriso`)"
                .to_owned(),
        )
    } else {
        Err(format!("ISO9660 generation failed: {}", errors.join("; ")))
    }
}

/// Mounts a multi-function Intel LPC/ISA bridge at `00:1f.0` so PCI enumeration
/// probes sibling function `00:1f.2` (where Intel PCH/ICH AHCI lives).
fn add_intel_lpc_bridge(board: &mut TestBoard) {
    board.pci.add_function(
        Bdf::new(0, 0x1f, 0),
        Identity {
            vendor: 0x8086,
            device: 0x2918,
            revision: 0x00,
            class: 0x06_01_00,
            header_type: 0x80,
        },
        StrictFunctionConfig {
            quiesce_policy: QuiescePolicy::Ignore,
            ..StrictFunctionConfig::default()
        },
    );
}

fn finish_ahci(
    board: TestBoard,
    sata_reads: Option<Rc<Cell<u64>>>,
    atapi_reads: Option<Rc<Cell<u64>>>,
) -> BuiltProfile {
    BuiltProfile {
        check: Some(Box::new(move |_| {
            let sata_r = sata_reads.as_ref().map_or(0, |c| c.get());
            let atapi_r = atapi_reads.as_ref().map_or(0, |c| c.get());
            let mut outcome = ProfileOutcome {
                metrics: vec![
                    ("sata_r", sata_r.to_string()),
                    ("atapi_r", atapi_r.to_string()),
                ],
                errors: Vec::new(),
            };
            if sata_reads.is_some() && sata_r == 0 {
                outcome
                    .errors
                    .push("expected SATA reads > 0, got 0".to_owned());
            }
            if atapi_reads.is_some() && atapi_r == 0 {
                outcome
                    .errors
                    .push("expected ATAPI reads > 0, got 0".to_owned());
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

/// Intel 6-series Cougar Point AHCI (`8086:1c03`):
/// decoy BAR0..BAR4, Intel PCS (`0x92`) quirk, Staggered Spin-Up (`CAP.SSS`),
/// HBA reset virtual time, SATA disk with initial BSY spin-up delay + ATAPI CD-ROM.
fn build_intel_cougar_point_pcs_sss(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let iso = match real_iso9660_image() {
        Ok(img) => img,
        Err(msg) => return BuiltProfile::error(clock, msg),
    };
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut ahci = AhciController::new(AhciConfig::intel_cougar_point(4), clock);

    let mut disk = SataDisk::new("FEMU CPT SATA SSD", non_zero_sata_disk(512));
    disk.faults.initial_bsy_delay_ns = 25_000_000; // 25 ms spin-up
    let sata_reads = disk.reads_counter();

    let cdrom = AtapiDrive::new("FEMU CPT DVD-ROM", iso);
    let atapi_reads = cdrom.reads_counter();

    ahci.attach(0, AhciDevice::Sata(disk));
    ahci.attach(1, AhciDevice::Atapi(cdrom));
    add_intel_lpc_bridge(&mut board);
    board.pci.add_endpoint(Bdf::new(0, 0x1f, 2), Box::new(ahci));

    finish_ahci(board, Some(sata_reads), Some(atapi_reads))
}

/// Intel ICH9 AHCI (`8086:2922`) with PCS ports already enabled (no Cougar Point
/// `0x92` PCS-disabled quirk), matching QEMU Q35 / non-PCS ICH9 behavior.
fn intel_ich9_enabled(num_ports: u8) -> AhciConfig {
    let mut cfg = AhciConfig::intel_ich9(num_ports);
    cfg.intel_pcs_quirk = false;
    cfg
}

/// COMRESET + link flapping (`DET` bouncing `0 -> 1 -> 3 -> 1 -> 3` over virtual time)
/// to exercise `establish_link` COMRESET + `debounce.rs` stability window.
fn build_comreset_flapping_debounce(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut ahci = AhciController::new(intel_ich9_enabled(4), clock);

    let mut flappy = SataDisk::new("FEMU FLAPPY SSD", non_zero_sata_disk(512));
    flappy.link = LinkProfile::FlappingAfterComreset {
        initial_det: 1, // Stuck in PresentNoComm -> forces COMRESET
        post_comreset_phases: vec![
            (10_000_000, 0),
            (15_000_000, 1),
            (25_000_000, 3),
            (10_000_000, 1),
        ],
    };
    let sata_reads = flappy.reads_counter();

    let mut delayed = SataDisk::new("FEMU SLOW-LINK HDD", non_zero_sata_disk(512));
    delayed.link = LinkProfile::DelayedPhases(vec![(15_000_000, 1)]);
    delayed.faults.initial_bsy_delay_ns = 40_000_000;

    ahci.attach(0, AhciDevice::Sata(flappy));
    ahci.attach(1, AhciDevice::Sata(delayed));
    add_intel_lpc_bridge(&mut board);
    board.pci.add_endpoint(Bdf::new(0, 0x1f, 2), Box::new(ahci));

    finish_ahci(board, Some(sata_reads), None)
}

/// ATAPI CD-ROM optical drive with `UNIT ATTENTION` on both `READ CAPACITY(10)`
/// and `READ(10)`, 2048-byte sectors, DMA mode.
fn build_atapi_cdrom_unit_attention(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let iso = match real_iso9660_image() {
        Ok(img) => img,
        Err(msg) => return BuiltProfile::error(clock, msg),
    };
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut ahci = AhciController::new(intel_ich9_enabled(2), clock);

    let mut cdrom = AtapiDrive::new("FEMU ATAPI CD-ROM", iso);
    cdrom.faults.atapi_unit_attention_on_capacity = 2;
    cdrom.faults.atapi_unit_attention_on_read = 1;
    let atapi_reads = cdrom.reads_counter();

    ahci.attach(0, AhciDevice::Atapi(cdrom));
    add_intel_lpc_bridge(&mut board);
    board.pci.add_endpoint(Bdf::new(0, 0x1f, 2), Box::new(ahci));

    finish_ahci(board, None, Some(atapi_reads))
}

/// Legacy 32-bit-only AHCI (`CAP.S64A = 0`, `CAP.SCLO = 0`, `CAP2.BOH = 1` BIOS/OS handoff,
/// `CAP.SSS = 1`): LBA28 disk with transient `PxTFD.ERR` / `PxIS.TFES` errors + 4Kn disk.
fn build_legacy_32bit_bohc_error_recovery(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut ahci = AhciController::new(AhciConfig::legacy_32bit(4), clock);

    let mut lba28_disk = SataDisk::new("FEMU LBA28 FLAKY", non_zero_sata_disk(512));
    lba28_disk.lba48 = false;
    lba28_disk.faults.transient_read_error_count = 2;
    let sata_reads = lba28_disk.reads_counter();

    let mut disk_4k = SataDisk::new("FEMU 4KN DISK", non_zero_sata_disk(4096));
    disk_4k.sector_size = 4096;

    ahci.attach(0, AhciDevice::Sata(lba28_disk));
    ahci.attach(1, AhciDevice::Sata(disk_4k));
    board.pci.add_endpoint(Bdf::new(0, 0x11, 0), Box::new(ahci));

    finish_ahci(board, Some(sata_reads), None)
}

/// External PCIe AHCI controller behind a Type-1 PCIe bridge (`00:1c.0` -> `01:00.0`)
/// with a healthy SATA disk on port 0 and a permanently hung ATAPI drive on port 1
/// (verifies fail-closed 5s IDENTIFY PACKET timeout does not wedge port 0).
fn build_pcie_bridge_fail_closed_timeout(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let iso = match real_iso9660_image() {
        Ok(img) => img,
        Err(msg) => return BuiltProfile::error(clock, msg),
    };
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    board.pci.add_bridge(
        Bdf::new(0, 0x1c, 0),
        1,
        1,
        0xe000_0000,
        0xefff_ffff,
        StrictFunctionConfig::default(),
    );

    let mut ahci = AhciController::new(intel_ich9_enabled(2), clock);
    let mut disk = SataDisk::new("FEMU PCIE SATA", non_zero_sata_disk(512));
    disk.faults.command_latency_ns = 2_000_000; // 2 ms
    let sata_reads = disk.reads_counter();

    let mut hung_cd = AtapiDrive::new("FEMU HUNG ATAPI", iso);
    hung_cd.faults.permanent_hang = true;

    ahci.attach(0, AhciDevice::Sata(disk));
    ahci.attach(1, AhciDevice::Atapi(hung_cd));
    board.pci.add_endpoint(Bdf::new(1, 0x00, 0), Box::new(ahci));

    finish_ahci(board, Some(sata_reads), None)
}

/// End-to-end Intel Cougar Point AHCI boot of `image-exit-test.efi` through `ExitBootServices`
/// + `audit_post_handoff` DMA trap.
fn build_sata_handoff_quiesce(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let iso = match real_iso9660_image() {
        Ok(img) => img,
        Err(msg) => return BuiltProfile::error(clock, msg),
    };
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut ahci = AhciController::new(AhciConfig::intel_cougar_point(4), clock);

    let mut disk = SataDisk::new("FEMU BOOT SSD", esp.to_vec());
    disk.faults.transient_read_error_count = 1;
    let sata_reads = disk.reads_counter();

    let cdrom = AtapiDrive::new("FEMU DOCK DVD", iso);
    let atapi_reads = cdrom.reads_counter();

    ahci.attach(0, AhciDevice::Sata(disk));
    ahci.attach(1, AhciDevice::Atapi(cdrom));
    add_intel_lpc_bridge(&mut board);
    board.pci.add_endpoint(Bdf::new(0, 0x1f, 2), Box::new(ahci));

    finish_ahci(board, Some(sata_reads), Some(atapi_reads))
}

/// End-to-end legacy 32-bit AHCI (`CAP.S64A = 0`, BOHC handoff, SSS) boot of
/// `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_legacy_32bit_handoff_quiesce(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut ahci = AhciController::new(AhciConfig::legacy_32bit(2), clock);

    let disk = SataDisk::new("FEMU 32BIT BOOT", esp.to_vec());
    let sata_reads = disk.reads_counter();

    ahci.attach(0, AhciDevice::Sata(disk));
    board.pci.add_endpoint(Bdf::new(0, 0x11, 0), Box::new(ahci));

    finish_ahci(board, Some(sata_reads), None)
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "intel-cougar-point-pcs-sss",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AHCI Port 0: FEMU CPT SATA SSD",
            "AHCI Port 1: ATAPI device: FEMU CPT DVD-ROM",
            "AHCI: 2 ports initialized",
        ]),
        needs_esp: false,
        build: build_intel_cougar_point_pcs_sss,
    },
    Profile {
        name: "comreset-flapping-debounce",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AHCI Port 0: FEMU FLAPPY SSD",
            "AHCI Port 1: FEMU SLOW-LINK HDD",
            "AHCI: 2 ports initialized",
        ]),
        needs_esp: false,
        build: build_comreset_flapping_debounce,
    },
    Profile {
        name: "atapi-cdrom-unit-attention",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AHCI Port 0: ATAPI device: FEMU ATAPI CD-ROM",
            "AHCI Port 0: ATAPI capacity:",
            "sectors x 2048 bytes",
            "AHCI: 1 ports initialized",
        ]),
        needs_esp: false,
        build: build_atapi_cdrom_unit_attention,
    },
    Profile {
        name: "legacy-32bit-bohc-error-recovery",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AHCI Port 0: FEMU LBA28 FLAKY",
            "AHCI Port 1: FEMU 4KN DISK",
            "AHCI: 2 ports initialized",
        ]),
        needs_esp: false,
        build: build_legacy_32bit_bohc_error_recovery,
    },
    Profile {
        name: "pcie-bridge-fail-closed-timeout",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["AHCI Port 0: FEMU PCIE SATA", "AHCI: 1 ports initialized"]),
        needs_esp: false,
        build: build_pcie_bridge_fail_closed_timeout,
    },
    Profile {
        name: "sata-handoff-quiesce",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&["AHCI Port 0: FEMU BOOT SSD", "All image exit tests passed!"])
            .with_post_handoff_audit(),
        needs_esp: true,
        build: build_sata_handoff_quiesce,
    },
    Profile {
        name: "legacy-32bit-handoff-quiesce",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "AHCI Port 0: FEMU 32BIT BOOT",
            "All image exit tests passed!",
        ])
        .with_post_handoff_audit(),
        needs_esp: true,
        build: build_legacy_32bit_handoff_quiesce,
    },
];
