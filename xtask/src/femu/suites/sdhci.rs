//! Strict SDHCI / SD / eMMC host controller validation suite running CrabEFI in `femu`.

use std::cell::Cell;
use std::rc::Rc;

use femu_bus::Clock;
use femu_pc::acpi::aml;
use femu_pc::coreboot::CorebootConfig;
use femu_pc::test_board::TestBoard;
use femu_pci::{Bdf, StrictFunctionConfig};
use femu_sdhci::{Card, EmmcCard, SDHCI_MMIO_LEN, SdCard, SdhciConfig, SdhciController};

use crate::femu::acpi::{AcpiTables, DEFAULT_ACPI_BASE};
use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;
pub(crate) const AMD_FCH_EMMC_BASE: u64 = 0xfedd_5000;

pub(crate) const SUITE: Suite = Suite {
    name: "sdhci",
    description: "SDHCI v2/v3 SDHC/SDSC, HS rollback, PCIe bridge, AMD FCH MMIO eMMC, and quiesce",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

fn non_zero_disk() -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk
}

pub(crate) fn install_emmc_acpi(board: &mut TestBoard, hid: &str, base: u64) -> CorebootConfig {
    let dev = aml::device(
        b"EMMC",
        &aml::concat(&[
            &aml::name(b"_HID", &aml::string(hid)),
            &aml::name(
                b"_CRS",
                &aml::crs(&[&aml::memory32_fixed(
                    u32::try_from(base).expect("eMMC MMIO base fits u32"),
                    u32::try_from(SDHCI_MMIO_LEN).expect("SDHCI MMIO length fits u32"),
                )]),
            ),
        ]),
    );
    let dsdt = aml::scope("\\_SB", &dev);
    let installed = AcpiTables::new()
        .with_dsdt_aml(dsdt)
        .install(&mut board.ram, DEFAULT_ACPI_BASE);
    CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    }
}

fn finish_sdhci(
    board: TestBoard,
    coreboot: Option<CorebootConfig>,
    reads: Vec<Rc<Cell<u64>>>,
    expect_reads: bool,
) -> BuiltProfile {
    BuiltProfile {
        coreboot,
        check: Some(Box::new(move |_board| {
            let total_reads: u64 = reads.iter().map(|c| c.get()).sum();
            let mut errors = Vec::new();
            if expect_reads && !reads.iter().all(|c| c.get() > 0) {
                errors.push("expected every attached card to serve reads > 0".to_owned());
            }
            ProfileOutcome {
                metrics: vec![("reads", total_reads.to_string())],
                errors,
            }
        })),
        ..BuiltProfile::new(board)
    }
}

/// PCI SDHCI v3.00 + SDHC card (CSD v2.0, ACMD41 virtual-time busy polling, R2 shift, 4-bit, HS 50 MHz).
fn build_pci_sdhc_v3(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let card = SdCard::sdhc(non_zero_disk());
    let reads = card.reads_counter();
    let ctrl = SdhciController::new(SdhciConfig::pci_v3(), clock, Some(Card::Sd(card)));
    board.pci.add_endpoint(Bdf::new(0, 0x1e, 0), Box::new(ctrl));
    finish_sdhci(board, None, vec![reads], true)
}

/// Legacy PCI SDHCI v2.00 (8-bit power-of-2 divider) + SDSC v1.x card (CMD8 timeout fallback, CSD v1.0, byte-addressed).
fn build_pci_sdsc_v2_legacy(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut card = SdCard::sdsc(non_zero_disk());
    card.faults.sd_v1_no_cmd8 = true;
    let reads = card.reads_counter();
    let ctrl = SdhciController::new(SdhciConfig::pci_v2(), clock, Some(Card::Sd(card)));
    board.pci.add_endpoint(Bdf::new(0, 0x1e, 0), Box::new(ctrl));
    finish_sdhci(board, None, vec![reads], true)
}

/// PCI SDHCI v3.00 where 50 MHz high-speed clock fails to stabilize -> verifies clean rollback to 25 MHz default speed.
fn build_pci_sdhc_hs_rollback(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut cfg = SdhciConfig::pci_v3();
    cfg.faults.fail_high_speed_clock = true;
    let card = SdCard::sdhc(non_zero_disk());
    let reads = card.reads_counter();
    let ctrl = SdhciController::new(cfg, clock, Some(Card::Sd(card)));
    board.pci.add_endpoint(Bdf::new(0, 0x1e, 0), Box::new(ctrl));
    finish_sdhci(board, None, vec![reads], true)
}

/// PCI SDHCI behind a Type-1 PCIe bridge on bus 1 -> verifies bridge MMIO & BME forwarding.
fn build_pci_sdhc_pcie_bridge(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    board.pci.add_bridge(
        Bdf::new(0, 0x1c, 0),
        1,
        1,
        0xe000_0000,
        0xefff_ffff,
        StrictFunctionConfig::default(),
    );
    let card = SdCard::sdhc(non_zero_disk());
    let reads = card.reads_counter();
    let ctrl = SdhciController::new(SdhciConfig::pci_v3(), clock, Some(Card::Sd(card)));
    board.pci.add_endpoint(Bdf::new(1, 0x00, 0), Box::new(ctrl));
    finish_sdhci(board, None, vec![reads], true)
}

/// PCI SDHCI with an empty slot (no card present) -> must not hang boot.
fn build_pci_empty_slot(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let ctrl = SdhciController::new(SdhciConfig::pci_v3(), clock, None);
    board.pci.add_endpoint(Bdf::new(0, 0x1e, 0), Box::new(ctrl));
    finish_sdhci(board, None, Vec::new(), false)
}

/// More than 4 SDHCI controllers (6 PCI controllers: mix of populated SDHC, SDSC, and empty slots).
fn build_pci_many_controllers(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut reads = Vec::new();
    for idx in 0..6u8 {
        let card = match idx {
            0 | 2 | 4 => {
                let c = SdCard::sdhc(non_zero_disk());
                reads.push(c.reads_counter());
                Some(Card::Sd(c))
            }
            1 => {
                let c = SdCard::sdsc(non_zero_disk());
                reads.push(c.reads_counter());
                Some(Card::Sd(c))
            }
            _ => None,
        };
        let cfg = if idx == 1 {
            SdhciConfig::pci_v2()
        } else {
            SdhciConfig::pci_v3()
        };
        let ctrl = SdhciController::new(cfg, clock.clone(), card);
        board
            .pci
            .add_endpoint(Bdf::new(0, 0x18 + idx, 0), Box::new(ctrl));
    }
    finish_sdhci(board, None, reads, true)
}

/// AMD FCH MMIO eMMC (`AMDI0040` at `0xfedd5000` via ACPI DSDT, unwired card-detect, CMD1 busy polling, EXT_CSD SEC_COUNT).
fn build_amd_fch_emmc_mmio(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let emmc = EmmcCard::new(non_zero_disk());
    let reads = emmc.reads_counter();
    let ctrl = SdhciController::new(SdhciConfig::amd_fch_emmc(), clock, Some(Card::Emmc(emmc)));
    board
        .add_mmio(
            AMD_FCH_EMMC_BASE..AMD_FCH_EMMC_BASE + SDHCI_MMIO_LEN,
            Box::new(ctrl),
        )
        .expect("AMD FCH eMMC MMIO range");
    let coreboot = install_emmc_acpi(&mut board, "AMDI0040", AMD_FCH_EMMC_BASE);
    finish_sdhci(board, Some(coreboot), vec![reads], true)
}

/// End-to-end PCI SDHCI SDHC boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_pci_sdhc_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let card = SdCard::sdhc(esp_disk.to_vec());
    let reads = card.reads_counter();
    let ctrl = SdhciController::new(SdhciConfig::pci_v3(), clock, Some(Card::Sd(card)));
    board.pci.add_endpoint(Bdf::new(0, 0x1e, 0), Box::new(ctrl));
    finish_sdhci(board, None, vec![reads], true)
}

/// End-to-end AMD FCH MMIO eMMC (`AMDI0041`) boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_amd_emmc_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let emmc = EmmcCard::new(esp_disk.to_vec());
    let reads = emmc.reads_counter();
    let ctrl = SdhciController::new(SdhciConfig::amd_fch_emmc(), clock, Some(Card::Emmc(emmc)));
    board
        .add_mmio(
            AMD_FCH_EMMC_BASE..AMD_FCH_EMMC_BASE + SDHCI_MMIO_LEN,
            Box::new(ctrl),
        )
        .expect("AMD FCH eMMC MMIO range");
    let coreboot = install_emmc_acpi(&mut board, "AMDI0041", AMD_FCH_EMMC_BASE);
    finish_sdhci(board, Some(coreboot), vec![reads], true)
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "pci-sdhc-v3",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "SDHCI: Card type: SDHC/SDXC",
            "SDHCI: High-speed mode enabled (50 MHz)",
            "SDHCI: Card initialized:",
        ]),
        needs_esp: false,
        build: build_pci_sdhc_v3,
    },
    Profile {
        name: "pci-sdsc-v2-legacy",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["SDHCI: Card type: SDSC", "SDHCI: Card initialized:"]),
        needs_esp: false,
        build: build_pci_sdsc_v2_legacy,
    },
    Profile {
        name: "pci-sdhc-hs-rollback",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "SDHCI: High-speed clock failed; restored default-speed mode",
            "SDHCI: Card initialized:",
        ]),
        needs_esp: false,
        build: build_pci_sdhc_hs_rollback,
    },
    Profile {
        name: "pci-sdhc-pcie-bridge",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["SDHCI: Card type: SDHC/SDXC", "SDHCI: Card initialized:"]),
        needs_esp: false,
        build: build_pci_sdhc_pcie_bridge,
    },
    Profile {
        name: "pci-empty-slot",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["SDHCI: No card detected"]),
        needs_esp: false,
        build: build_pci_empty_slot,
    },
    Profile {
        name: "pci-many-controllers",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "SDHCI: Card type: SDHC/SDXC",
            "SDHCI: Card type: SDSC",
            "SDHCI: No card detected",
        ]),
        needs_esp: false,
        build: build_pci_many_controllers,
    },
    Profile {
        name: "amd-fch-emmc-mmio",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "SDHCI: Card detected (Emmc)",
            "SDHCI: eMMC initialized:",
            "MMIO SDHCI controller initialized",
        ]),
        needs_esp: false,
        build: build_amd_fch_emmc_mmio,
    },
    Profile {
        name: "pci-sdhc-handoff-quiesce",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&["SDHCI: Card initialized:", "All image exit tests passed!"])
            .with_post_handoff_audit(),
        needs_esp: true,
        build: build_pci_sdhc_handoff_quiesce,
    },
    Profile {
        name: "amd-emmc-handoff-quiesce",
        milestone: Milestone::ExitBootServices {
            pass_marker: "All image exit tests passed!",
            fail_marker: "[FAIL] image_exit",
            expected_debug_exit: None,
        },
        expect: Expect::markers(&["SDHCI: eMMC initialized:", "All image exit tests passed!"])
            .with_post_handoff_audit(),
        needs_esp: true,
        build: build_amd_emmc_handoff_quiesce,
    },
];
