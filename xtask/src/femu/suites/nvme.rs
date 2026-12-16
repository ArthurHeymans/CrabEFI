//! Strict NVMe 1.4/2.0 controller and Linux quirk validation suite running CrabEFI in `femu`.

use femu_bus::Clock;
use femu_nvme::{Nvme, NvmeConfig, NvmeFaultConfig, NvmeNamespaceConfig};
use femu_pc::test_board::TestBoard;
use femu_pci::{Bdf, StrictFunctionConfig};

use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const NVME_MAX_INSTRUCTIONS: u64 = 160_000_000;

pub(crate) const SUITE: Suite = Suite {
    name: "nvme",
    description: "NVMe 1.4/2.0 strict PRP/MDTS, CRTO/DSTRD, Linux quirks, sparse 4K NS, and quiesce",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

fn non_zero_disk(size_bytes: usize) -> Vec<u8> {
    let mut disk = vec![0u8; size_bytes];
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk
}

fn finish_nvme(
    board: TestBoard,
    bdfs: Vec<Bdf>,
    expect_retries: bool,
    expect_dnr_errors: bool,
) -> BuiltProfile {
    BuiltProfile {
        check: Some(Box::new(move |board| {
            let mut reads = 0u64;
            let mut retries_injected = 0u64;
            let mut dnr_injected = 0u64;
            let mut errors = Vec::new();

            for bdf in bdfs {
                match board
                    .pci
                    .endpoint(bdf)
                    .and_then(|ep| ep.as_any().downcast_ref::<Nvme>())
                {
                    Some(ctrl) => {
                        reads += ctrl.reads;
                        retries_injected += ctrl.retries_injected;
                        dnr_injected += ctrl.dnr_errors_injected;
                    }
                    None => errors.push(format!("missing NVMe endpoint at {bdf}")),
                }
            }

            if reads == 0 {
                errors.push("expected NVMe reads > 0, got 0".to_owned());
            }
            if expect_retries && retries_injected == 0 {
                errors.push("expected injected retryable NVMe errors > 0, got 0".to_owned());
            }
            if expect_dnr_errors && dnr_injected == 0 {
                errors.push("expected injected DNR NVMe errors > 0, got 0".to_owned());
            }

            ProfileOutcome {
                metrics: vec![
                    ("reads", reads.to_string()),
                    ("retries", retries_injected.to_string()),
                    ("dnr", dnr_injected.to_string()),
                ],
                errors,
            }
        })),
        ..BuiltProfile::new(board)
    }
}

/// Strict NVMe 1.4 controller with 32-bit ASQ/ACQ split-write enforcement,
/// 1.5s virtual-time `CSTS.RDY` enable delay (honoring `CAP.TO`), strict PRP/MDTS,
/// and 100ms `CC.SHN` -> `CSTS.SHST=2` clean shutdown + post-handoff DMA trap.
fn build_strict_handoff(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let cfg = NvmeConfig {
        strict_32bit_queue_base: true,
        enable_delay_ns: 1_500_000_000,
        disable_delay_ns: 50_000_000,
        shutdown_delay_ns: 100_000_000,
        ..NvmeConfig::strict()
    };
    let nvme = Nvme::with_config(
        cfg,
        vec![NvmeNamespaceConfig::new_512(1, esp.to_vec())],
        Some(clock),
    );
    let bdf = Bdf::new(0, 0x04, 0);
    board.pci.add_endpoint(bdf, Box::new(nvme));
    finish_nvme(board, vec![bdf], false, false)
}

/// NVMe 2.0 `CRTO.CRWMT` + non-zero `CAP.DSTRD`:
/// - `CAP.TO = 2` (1000ms), `CRTO.CRWMT = 6` (3000ms), `enable_delay_ns = 1.8s` (> `CAP.TO`)
/// - `CAP.DSTRD = 1` (8-byte doorbell stride)
fn build_crto_dstrd(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let cfg = NvmeConfig {
        version: 0x0002_0000,
        model: "FEMU NVMe 2.0 CRTO".to_owned(),
        cap_to: 2,
        crto_crwmt: Some(6),
        dstrd: 1,
        enable_delay_ns: 1_800_000_000,
        disable_delay_ns: 20_000_000,
        shutdown_delay_ns: 50_000_000,
        ..NvmeConfig::strict()
    };
    let nvme = Nvme::with_config(
        cfg,
        vec![NvmeNamespaceConfig::new_512(1, esp.to_vec())],
        Some(clock),
    );
    let bdf = Bdf::new(0, 0x05, 0);
    board.pci.add_endpoint(bdf, Box::new(nvme));
    finish_nvme(board, vec![bdf], false, false)
}

/// Linux `NVME_QUIRK_*` gauntlet:
/// - `NVME_QUIRK_QDEPTH_ONE` (`MQES=1`, depth 2)
/// - `NVME_QUIRK_IDENTIFY_CNS` (CNS 0x02 rejected -> must fall back to sequential `1..=NN`)
/// - Buggy MaxIO `CRTO = Some(0)` (must fall back to `CAP.TO`)
/// - Small `MDTS = 1` (8 KiB)
/// - Retryable media errors (`DNR=0`) and transient I/O errors injected on reads
fn build_linux_quirks(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let cfg = NvmeConfig {
        version: 0x0001_0000,
        model: "FEMU Quirk SSD".to_owned(),
        mqes: 1,
        cap_to: 6,
        crto_crwmt: Some(0),
        mdts: 1,
        enable_delay_ns: 200_000_000,
        shutdown_delay_ns: 50_000_000,
        faults: NvmeFaultConfig {
            retryable_media_errors: 2,
            transient_io_errors: 1,
            fail_identify_cns02: true,
            dnr_media_error_nsid: None,
        },
        ..NvmeConfig::strict()
    };
    let nvme = Nvme::with_config(
        cfg,
        vec![
            NvmeNamespaceConfig::inactive(1),
            NvmeNamespaceConfig::new_512(2, esp.to_vec()),
        ],
        Some(clock),
    );
    let bdf = Bdf::new(0, 0x06, 0);
    board.pci.add_endpoint(bdf, Box::new(nvme));
    finish_nvme(board, vec![bdf], true, false)
}

/// Multi-namespace controller with sparse NSIDs, 4 KiB LBA format (`FLBAS=1`),
/// 512 B LBA format, and a namespace returning permanent `DNR=1` media errors.
fn build_multi_ns_sparse_4k(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let cfg = NvmeConfig {
        model: "FEMU Multi-NS 4K".to_owned(),
        faults: NvmeFaultConfig {
            dnr_media_error_nsid: Some(7),
            ..NvmeFaultConfig::default()
        },
        ..NvmeConfig::strict()
    };
    let nvme = Nvme::with_config(
        cfg,
        vec![
            NvmeNamespaceConfig::inactive(1),
            NvmeNamespaceConfig::new_4k(2, non_zero_disk(256 * 1024)),
            NvmeNamespaceConfig::new_512(5, non_zero_disk(64 * 1024)),
            NvmeNamespaceConfig::new_512(7, non_zero_disk(64 * 1024)),
        ],
        Some(clock),
    );
    let bdf = Bdf::new(0, 0x04, 0);
    board.pci.add_endpoint(bdf, Box::new(nvme));
    finish_nvme(board, vec![bdf], false, true)
}

/// Five NVMe controllers (3 on bus 0 + 2 behind a PCIe bridge on bus 1),
/// with the bootable ESP on the 5th controller, verifying unlimited controller discovery and
/// clean `ExitBootServices` quiesce across all 5 controllers.
fn build_five_controllers(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    board.pci.add_bridge(
        Bdf::new(0, 0x1c, 0),
        1,
        1,
        0xe000_0000,
        0xefff_ffff,
        StrictFunctionConfig::default(),
    );

    let bdfs = vec![
        Bdf::new(0, 0x04, 0),
        Bdf::new(0, 0x05, 0),
        Bdf::new(0, 0x06, 0),
        Bdf::new(1, 0x00, 0),
        Bdf::new(1, 0x01, 0),
    ];

    for (idx, &bdf) in bdfs.iter().enumerate() {
        let cfg = NvmeConfig {
            model: format!("FEMU NVMe #{}", idx + 1),
            serial: format!("FEMU-NVME-{:04}", idx + 1),
            shutdown_delay_ns: 20_000_000,
            ..NvmeConfig::strict()
        };
        let disk = if idx == 4 {
            esp.to_vec()
        } else {
            non_zero_disk(64 * 1024)
        };
        let nvme = Nvme::with_config(
            cfg,
            vec![NvmeNamespaceConfig::new_512(1, disk)],
            Some(clock.clone()),
        );
        board.pci.add_endpoint(bdf, Box::new(nvme));
    }

    finish_nvme(board, bdfs, false, false)
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "strict-handoff",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "NVMe Controller: FEMU NVMe SSD",
            "NVMe Namespace 1:",
            "All image exit tests passed!",
        ])
        .with_post_handoff_audit()
        .with_max_instructions(NVME_MAX_INSTRUCTIONS),
        needs_esp: true,
        build: build_strict_handoff,
    },
    Profile {
        name: "crto-dstrd",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "NVMe version: 2.0.0",
            "NVMe Controller: FEMU NVMe 2.0 CRTO",
            "All image exit tests passed!",
        ])
        .with_post_handoff_audit()
        .with_max_instructions(NVME_MAX_INSTRUCTIONS),
        needs_esp: true,
        build: build_crto_dstrd,
    },
    Profile {
        name: "linux-quirks",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "NVMe Controller: FEMU Quirk SSD",
            "NVMe Namespace 2:",
            "All image exit tests passed!",
        ])
        .with_post_handoff_audit()
        .with_max_instructions(NVME_MAX_INSTRUCTIONS),
        needs_esp: true,
        build: build_linux_quirks,
    },
    Profile {
        name: "multi-ns-sparse-4k",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "NVMe Namespace 2: 64 blocks x 4096 bytes",
            "NVMe Namespace 5: 128 blocks x 512 bytes",
            "NVMe Namespace 7: 128 blocks x 512 bytes",
        ]),
        needs_esp: false,
        build: build_multi_ns_sparse_4k,
    },
    Profile {
        name: "five-controllers",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&[
            "NVMe Controller: FEMU NVMe #1",
            "NVMe Controller: FEMU NVMe #5",
            "NVMe: 5 controllers ready for OS handoff",
            "All image exit tests passed!",
        ])
        .with_post_handoff_audit()
        .with_max_instructions(NVME_MAX_INSTRUCTIONS),
        needs_esp: true,
        build: build_five_controllers,
    },
];
