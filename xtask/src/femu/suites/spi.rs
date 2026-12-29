//! Strict SPI flash controller validation suite (Intel ICH9/PCH100/PCH300 + AMD FCH SPI100)
//! running the real CrabEFI ELF on `TestBoard` + `femu-spi`.

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;

use femu_bus::{Clock, Device, Width};
use femu_pc::coreboot::{CorebootConfig, LbRecord, SpiFlashWindow};
use femu_pc::test_board::{MmioPeripheral, TestBoard};
use femu_pci::{Bdf, DeviceViolation, Header, PciEndpoint};
use femu_spi::{
    AmdPspAbLayout, AmdSpi100Config, AmdSpi100Controller, BIOS_CNTL_BLE, BIOS_CNTL_BWE,
    BIOS_CNTL_SMM_BWP, FmapAreaSpec, IntelSpiConfig, IntelSpiController, NorFlash, NorFlashConfig,
    ProtectedRange, SpiMmapWindow, write_amd_psp_ab, write_fmap, write_intel_ifd,
};

use crate::femu::{
    Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, SharedMmio, Suite,
};

const RAM_BYTES: usize = 128 * 1024 * 1024;

pub(crate) const SUITE: Suite = Suite {
    name: "spi",
    description: "Intel ICH9/PCH100/PCH300 & AMD FCH SPI100 flash controllers and 16 MiB mmap aliasing",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

/// Bridges an [`IntelSpiController`] PCI function (`00:1f.0` LPC or `00:1f.5` SPI) onto [`TestBoard`].
struct IntelSpiPciEndpoint {
    bdf: Bdf,
    header: Header,
    spi: Rc<RefCell<IntelSpiController>>,
}

impl IntelSpiPciEndpoint {
    fn new(bdf: Bdf, spi: Rc<RefCell<IntelSpiController>>) -> Self {
        Self {
            bdf,
            header: Header::default(),
            spi,
        }
    }
}

impl Device for IntelSpiPciEndpoint {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.spi
            .borrow()
            .pci_read(self.bdf, offset, width)
            .unwrap_or_else(|| width.mask())
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.spi.borrow().pci_write(self.bdf, offset, width, value);
    }
}

impl PciEndpoint for IntelSpiPciEndpoint {
    fn label(&self) -> &'static str {
        "intel_spi_pci"
    }

    fn config(&self) -> &Header {
        &self.header
    }

    fn config_mut(&mut self) -> &mut dyn Device {
        self
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Bridges an [`AmdSpi100Controller`] PCI function (`00:14.0` SMBus or `00:14.3` LPC) onto [`TestBoard`].
struct AmdSpiPciEndpoint {
    bdf: Bdf,
    header: Header,
    spi: Rc<RefCell<AmdSpi100Controller>>,
}

impl AmdSpiPciEndpoint {
    fn new(bdf: Bdf, spi: Rc<RefCell<AmdSpi100Controller>>) -> Self {
        Self {
            bdf,
            header: Header::default(),
            spi,
        }
    }
}

impl Device for AmdSpiPciEndpoint {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.spi
            .borrow()
            .pci_read(self.bdf, offset, width)
            .unwrap_or_else(|| width.mask())
    }

    fn write(&mut self, _offset: u64, _width: Width, _value: u64) {}
}

impl PciEndpoint for AmdSpiPciEndpoint {
    fn label(&self) -> &'static str {
        "amd_spi_pci"
    }

    fn config(&self) -> &Header {
        &self.header
    }

    fn config_mut(&mut self) -> &mut dyn Device {
        self
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Mounts a [`SpiMmapWindow`] on [`TestBoard`] and forwards flash violations.
struct MmapFlashPeripheral {
    window: SpiMmapWindow,
    flash: NorFlash,
}

impl Device for MmapFlashPeripheral {
    fn read(&mut self, offset: u64, width: Width) -> u64 {
        self.window.read(offset, width)
    }

    fn write(&mut self, offset: u64, width: Width, value: u64) {
        self.window.write(offset, width, value);
    }
}

impl MmioPeripheral for MmapFlashPeripheral {
    fn label(&self) -> &'static str {
        "spi_mmap"
    }

    fn take_violations(&mut self) -> Vec<Box<dyn DeviceViolation>> {
        self.flash
            .take_violations()
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn DeviceViolation>)
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlashExpectation {
    /// CrabEFI formats `SMMSTORE` with a valid EDK2 Firmware Volume header (`_FVH` at +0x28).
    FormattedEdk2Fv { smmstore_offset: usize },
    /// Hardware write-protection blocks writes; `SMMSTORE` remains erased (`0xFF`).
    RemainsErased { smmstore_offset: usize },
}

struct SpiExpectations {
    flash: NorFlash,
    expectation: FlashExpectation,
    intel_spi: Option<Rc<RefCell<IntelSpiController>>>,
    expect_hidden_pci_probe: bool,
    expect_64k_erase: bool,
}

fn attach_mmap_window(
    board: &mut TestBoard,
    flash: &NorFlash,
    host_base: u64,
    flash_off: usize,
    len: usize,
) {
    let window = flash.mmap_window(host_base, flash_off, len);
    let end = window.host_base + window.window_len as u64;
    board
        .add_mmio(
            window.host_base..end,
            Box::new(MmapFlashPeripheral {
                window,
                flash: flash.clone(),
            }),
        )
        .expect("SPI mmap MMIO range");
}

fn attach_intel_spi(board: &mut TestBoard, spi: Rc<RefCell<IntelSpiController>>) {
    let (mmio_base, mmio_len) = spi.borrow().mmio_window();
    board
        .add_mmio(
            mmio_base..mmio_base + mmio_len,
            Box::new(SharedMmio(spi.clone())),
        )
        .expect("Intel SPI MMIO range");
    let lpc_bdf = Bdf::new(0, 0x1f, 0);
    let spi_bdf = Bdf::new(0, 0x1f, 5);
    board.pci.add_endpoint(
        lpc_bdf,
        Box::new(IntelSpiPciEndpoint::new(lpc_bdf, spi.clone())),
    );
    board
        .pci
        .add_endpoint(spi_bdf, Box::new(IntelSpiPciEndpoint::new(spi_bdf, spi)));
}

fn attach_amd_spi(board: &mut TestBoard, spi: Rc<RefCell<AmdSpi100Controller>>) {
    let (mmio_base, mmio_len) = spi.borrow().mmio_window();
    board
        .add_mmio(
            mmio_base..mmio_base + mmio_len,
            Box::new(SharedMmio(spi.clone())),
        )
        .expect("AMD SPI100 MMIO range");
    let smbus_bdf = Bdf::new(0, 0x14, 0);
    let lpc_bdf = Bdf::new(0, 0x14, 3);
    board.pci.add_endpoint(
        smbus_bdf,
        Box::new(AmdSpiPciEndpoint::new(smbus_bdf, spi.clone())),
    );
    board
        .pci
        .add_endpoint(lpc_bdf, Box::new(AmdSpiPciEndpoint::new(lpc_bdf, spi)));
}

fn finish_spi(board: TestBoard, records: Vec<LbRecord>, expect: SpiExpectations) -> BuiltProfile {
    let coreboot = CorebootConfig {
        records,
        ..CorebootConfig::default()
    };
    BuiltProfile {
        coreboot: Some(coreboot),
        check: Some(Box::new(move |_board| {
            let mut errors = Vec::new();
            match expect.expectation {
                FlashExpectation::FormattedEdk2Fv { smmstore_offset } => {
                    // EDK2 Firmware Volume signature "_FVH" sits at offset +0x28.
                    let sig = expect.flash.snapshot(smmstore_offset + 0x28, 4);
                    if sig != b"_FVH" {
                        errors.push(format!(
                            "expected EDK2 '_FVH' signature at {:#x}, got {:02x?}",
                            smmstore_offset + 0x28,
                            sig
                        ));
                    }
                }
                FlashExpectation::RemainsErased { smmstore_offset } => {
                    let head = expect.flash.snapshot(smmstore_offset, 64);
                    if head.iter().any(|&b| b != 0xff) {
                        errors.push(format!(
                            "expected write-protected SMMSTORE at {smmstore_offset:#x} to remain 0xFF"
                        ));
                    }
                }
            }

            if expect.expect_hidden_pci_probe {
                let probes = expect
                    .intel_spi
                    .as_ref()
                    .map_or(0, |c| c.borrow().stats().hidden_pci_probes);
                if probes == 0 {
                    errors.push("expected hidden D31:F5 PCI probe count > 0".to_owned());
                }
            }
            if expect.expect_64k_erase {
                let erases = expect
                    .intel_spi
                    .as_ref()
                    .map_or(0, |c| c.borrow().stats().hw_erases_64k);
                if erases == 0 {
                    errors.push("expected ICH9 64 KiB hardware erase count > 0".to_owned());
                }
            }

            ProfileOutcome {
                metrics: vec![
                    ("reads", expect.flash.read_count().to_string()),
                    ("erases", expect.flash.erase_count().to_string()),
                    ("progs", expect.flash.program_count().to_string()),
                ],
                errors,
            }
        })),
        ..BuiltProfile::new(board)
    }
}

fn setup_standard_16m_layout(flash: &NorFlash, with_ifd: bool) -> Vec<LbRecord> {
    if with_ifd {
        write_intel_ifd(flash, 0x0000_1000, 0x00ff_ffff);
    }
    let fmap_offset = 0x0020_0000usize;
    let smmstore_offset = 0x00e0_0000u32;
    let smmstore_size = 256 * 1024u32;
    write_fmap(
        flash,
        fmap_offset,
        0xff00_0000,
        16 * 1024 * 1024,
        &[
            FmapAreaSpec {
                name: "FMAP",
                offset: u32::try_from(fmap_offset).expect("FMAP offset fits its area entry"),
                size: 0x1000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "COREBOOT",
                offset: 0x0020_1000,
                size: 0x00bf_f000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "SMMSTORE",
                offset: smmstore_offset,
                size: smmstore_size,
                flags: 0,
            },
        ],
    );
    vec![
        LbRecord::BootMedia {
            fmap_offset: fmap_offset as u64,
            cbfs_offset: 0x0020_1000,
            cbfs_size: 0x00bf_f000,
            boot_media_size: 16 * 1024 * 1024,
        },
        LbRecord::SpiFlash {
            flash_size: 16 * 1024 * 1024,
            sector_size: 4096,
            erase_cmd: 0x20,
            four_byte_mode: false,
            windows: vec![SpiFlashWindow {
                flash_base: 0,
                host_base: 0xff00_0000,
                size: 16 * 1024 * 1024,
            }],
        },
    ]
}

/// 1. Intel PCH100 Sunrise Point-LP visible SPI (`8086:9d24` at `00:1f.5`), hwseq, writable BIOS_CNTL.
fn build_intel_pch100_visible(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, true);
    let spi = Rc::new(RefCell::new(IntelSpiController::new(
        IntelSpiConfig::pch100_visible(),
        flash.clone(),
        clock,
    )));
    attach_intel_spi(&mut board, spi.clone());
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::FormattedEdk2Fv {
                smmstore_offset: 0x00e0_0000,
            },
            intel_spi: Some(spi),
            expect_hidden_pci_probe: false,
            expect_64k_erase: false,
        },
    )
}

/// 2. Intel PCH100 Sunrise Point-LP hidden SPI function (`00:1f.0` LPC `8086:9d48`, hidden `00:1f.5`).
fn build_intel_pch100_hidden(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, true);
    let spi = Rc::new(RefCell::new(IntelSpiController::new(
        IntelSpiConfig::pch100_hidden(),
        flash.clone(),
        clock,
    )));
    attach_intel_spi(&mut board, spi.clone());
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::FormattedEdk2Fv {
                smmstore_offset: 0x00e0_0000,
            },
            intel_spi: Some(spi),
            expect_hidden_pci_probe: true,
            expect_64k_erase: false,
        },
    )
}

/// 3. Intel PCH300 Cannon Point-H hidden SPI with `BIOS_CNTL` = `BLE | SMM_BWP` (hardware write-protected).
fn build_intel_pch300_bios_cntl_wp(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, true);
    let mut cfg = IntelSpiConfig::pch300_hidden();
    cfg.bios_cntl_init = BIOS_CNTL_BLE | BIOS_CNTL_SMM_BWP;
    cfg.ble_reverts_bwe = true;
    let spi = Rc::new(RefCell::new(IntelSpiController::new(
        cfg,
        flash.clone(),
        clock,
    )));
    attach_intel_spi(&mut board, spi.clone());
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::RemainsErased {
                smmstore_offset: 0x00e0_0000,
            },
            intel_spi: Some(spi),
            expect_hidden_pci_probe: true,
            expect_64k_erase: false,
        },
    )
}

/// 4. Intel PCH100 visible SPI where `PR0` write-protects the `SMMSTORE` region (`0x00e0_0000..0x00e3_ffff`).
fn build_intel_pch100_pr0_protected(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, true);
    let mut cfg = IntelSpiConfig::pch100_visible();
    cfg.bios_cntl_init = BIOS_CNTL_BWE;
    cfg.protected_ranges[0] = ProtectedRange::new(0x00e0_0000, 0x00e3_ffff, false, true);
    let spi = Rc::new(RefCell::new(IntelSpiController::new(
        cfg,
        flash.clone(),
        clock,
    )));
    attach_intel_spi(&mut board, spi.clone());
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::RemainsErased {
                smmstore_offset: 0x00e0_0000,
            },
            intel_spi: Some(spi),
            expect_hidden_pci_probe: false,
            expect_64k_erase: false,
        },
    )
}

/// 5. Intel ICH9R (`8086:2916` at `00:1f.0`, RCBA + `0x3800`) with 64 KiB `BERASE` granularity.
fn build_intel_ich9_64k_erase(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, true);
    let mut cfg = IntelSpiConfig::ich9();
    cfg.ich9_berase = 3; // 64 KiB erase blocks
    cfg.flockdn = true;
    let spi = Rc::new(RefCell::new(IntelSpiController::new(
        cfg,
        flash.clone(),
        clock,
    )));
    attach_intel_spi(&mut board, spi.clone());
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::FormattedEdk2Fv {
                smmstore_offset: 0x00e0_0000,
            },
            intel_spi: Some(spi),
            expect_hidden_pci_probe: false,
            expect_64k_erase: true,
        },
    )
}

/// 6. Intel PCH100 on a 32 MiB flash with a 16 MiB top-of-4GiB mmap window alias:
///    `FMAP` and `SMMSTORE` sit in the lower 16 MiB (`0x0020_0000`, `0x00e0_0000`), unreachable
///    from the 16 MiB mmap window (`flash[0x0100_0000..0x0200_0000]`), proving CrabEFI uses
///    27-bit `FADDR` controller access rather than the aliased mmap window.
fn build_intel_pch100_32m_mmap_alias(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(32 * 1024 * 1024, NorFlashConfig::w25q256jv());
    write_intel_ifd(&flash, 0x0000_1000, 0x01ff_ffff);
    let fmap_offset = 0x0020_0000usize;
    let smmstore_offset = 0x00e0_0000u32;
    let smmstore_size = 256 * 1024u32;
    write_fmap(
        &flash,
        fmap_offset,
        0xfe00_0000,
        32 * 1024 * 1024,
        &[
            FmapAreaSpec {
                name: "FMAP",
                offset: u32::try_from(fmap_offset).expect("FMAP offset fits its area entry"),
                size: 0x1000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "COREBOOT",
                offset: 0x0100_0000,
                size: 0x0100_0000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "SMMSTORE",
                offset: smmstore_offset,
                size: smmstore_size,
                flags: 0,
            },
        ],
    );
    let records = vec![
        LbRecord::BootMedia {
            fmap_offset: fmap_offset as u64,
            cbfs_offset: 0x0100_0000,
            cbfs_size: 0x0100_0000,
            boot_media_size: 32 * 1024 * 1024,
        },
        LbRecord::SpiFlash {
            flash_size: 32 * 1024 * 1024,
            sector_size: 4096,
            erase_cmd: 0x20,
            four_byte_mode: true,
            // Only the top 16 MiB is mapped below 4 GiB.
            windows: vec![SpiFlashWindow {
                flash_base: 0x0100_0000,
                host_base: 0xff00_0000,
                size: 16 * 1024 * 1024,
            }],
        },
    ];
    let spi = Rc::new(RefCell::new(IntelSpiController::new(
        IntelSpiConfig::pch100_visible(),
        flash.clone(),
        clock,
    )));
    attach_intel_spi(&mut board, spi.clone());
    attach_mmap_window(
        &mut board,
        &flash,
        0xff00_0000,
        16 * 1024 * 1024,
        16 * 1024 * 1024,
    );
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::FormattedEdk2Fv {
                smmstore_offset: smmstore_offset as usize,
            },
            intel_spi: Some(spi),
            expect_hidden_pci_probe: false,
            expect_64k_erase: false,
        },
    )
}

/// 7. AMD FCH SPI100 Phoenix (`1022:790b` rev `0x71` + `1022:790e` LPC), 16 MiB W25Q128JV.
fn build_amd_spi100_phoenix(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, false);
    let spi = Rc::new(RefCell::new(AmdSpi100Controller::new(
        AmdSpi100Config::phoenix(),
        flash.clone(),
        clock,
    )));
    attach_amd_spi(&mut board, spi);
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::FormattedEdk2Fv {
                smmstore_offset: 0x00e0_0000,
            },
            intel_spi: None,
            expect_hidden_pci_probe: false,
            expect_64k_erase: false,
        },
    )
}

/// 8. AMD FCH SPI100 on 32 MiB W25Q256JV with PSP A/B slot layout + Slot A write-protected bounds.
///    `SMMSTORE` sits at `0x00fc_0000` (lower 16 MiB ROM2 window, outside write-protected Slot A)
///    while `COREBOOT_B` occupies `0x0100_0000..0x01fc_0000` in the upper 16 MiB.
fn build_amd_spi100_psp_ab_32m(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(32 * 1024 * 1024, NorFlashConfig::w25q256jv());
    write_amd_psp_ab(&flash, AmdPspAbLayout::default());
    let fmap_offset = 0x0003_0000usize;
    let smmstore_offset = 0x00fc_0000u32;
    let smmstore_size = 256 * 1024u32;
    write_fmap(
        &flash,
        fmap_offset,
        0xff00_0000,
        32 * 1024 * 1024,
        &[
            FmapAreaSpec {
                name: "FMAP",
                offset: u32::try_from(fmap_offset).expect("FMAP offset fits its area entry"),
                size: 0x1000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "COREBOOT",
                offset: 0x0004_0000,
                size: 0x00f8_0000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "SMMSTORE",
                offset: smmstore_offset,
                size: smmstore_size,
                flags: 0,
            },
            FmapAreaSpec {
                name: "COREBOOT_B",
                offset: 0x0100_0000,
                size: 0x00fc_0000,
                flags: 0,
            },
            FmapAreaSpec {
                name: "RW_MRC_CACHE",
                offset: 0x01fc_0000,
                size: 0x0004_0000,
                flags: 0,
            },
        ],
    );
    let records = vec![
        LbRecord::BootMedia {
            fmap_offset: fmap_offset as u64,
            cbfs_offset: 0x0004_0000,
            cbfs_size: 0x00f8_0000,
            boot_media_size: 32 * 1024 * 1024,
        },
        LbRecord::SpiFlash {
            flash_size: 32 * 1024 * 1024,
            sector_size: 4096,
            erase_cmd: 0x20,
            four_byte_mode: true,
            windows: vec![SpiFlashWindow {
                flash_base: 0,
                host_base: 0xff00_0000,
                size: 16 * 1024 * 1024,
            }],
        },
    ];
    let mut cfg = AmdSpi100Config::phoenix();
    cfg.protected_ranges
        .push(("COREBOOT".into(), 0x0004_0000..0x00fc_0000));
    let spi = Rc::new(RefCell::new(AmdSpi100Controller::new(
        cfg,
        flash.clone(),
        clock,
    )));
    attach_amd_spi(&mut board, spi);
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    finish_spi(
        board,
        records,
        SpiExpectations {
            flash,
            expectation: FlashExpectation::FormattedEdk2Fv {
                smmstore_offset: smmstore_offset as usize,
            },
            intel_spi: None,
            expect_hidden_pci_probe: false,
            expect_64k_erase: false,
        },
    )
}

/// 9. AMD FCH SPI100 with ROM Armor / `ILLEGAL_ACCESS` write protection enabled.
fn build_amd_spi100_rom_armor_wp(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let flash = NorFlash::new_erased(16 * 1024 * 1024, NorFlashConfig::w25q128jv());
    let records = setup_standard_16m_layout(&flash, false);
    let mut cfg = AmdSpi100Config::renoir();
    cfg.write_protected = true;
    let spi = Rc::new(RefCell::new(AmdSpi100Controller::new(
        cfg,
        flash.clone(),
        clock,
    )));
    attach_amd_spi(&mut board, spi);
    attach_mmap_window(&mut board, &flash, 0xff00_0000, 0, 16 * 1024 * 1024);
    // The firmware only learns of the protection by trying to format the store.
    let expected_violation = Some("while protected (SPI100 write_protected / ROM Armor)");
    BuiltProfile {
        expected_violation,
        ..finish_spi(
            board,
            records,
            SpiExpectations {
                flash,
                expectation: FlashExpectation::RemainsErased {
                    smmstore_offset: 0x00e0_0000,
                },
                intel_spi: None,
                expect_hidden_pci_probe: false,
                expect_64k_erase: false,
            },
        )
    }
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "intel-pch100-visible-hwseq",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "Intel SPI controller initialized in hwseq mode",
            "Variable store formatted as authenticated EDK2 FV successfully",
        ]),
        needs_esp: false,
        build: build_intel_pch100_visible,
    },
    Profile {
        name: "intel-pch100-hidden-d31f5",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "Intel SPI controller initialized in hwseq mode",
            "Variable store formatted as authenticated EDK2 FV successfully",
        ]),
        needs_esp: false,
        build: build_intel_pch100_hidden,
    },
    Profile {
        name: "intel-pch300-bios-cntl-wp",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "Intel SPI controller initialized in hwseq mode",
            "SPI variable region remains write-protected",
        ]),
        needs_esp: false,
        build: build_intel_pch300_bios_cntl_wp,
    },
    Profile {
        name: "intel-pch100-pr0-protected",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "Intel SPI controller initialized in hwseq mode",
            "Variable store configured from platform locator: 'SMMSTORE'",
        ]),
        needs_esp: false,
        build: build_intel_pch100_pr0_protected,
    },
    Profile {
        name: "intel-ich9-rcba-64k-erase",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "Intel SPI controller initialized in hwseq mode",
            "Variable store formatted as authenticated EDK2 FV successfully",
        ]),
        needs_esp: false,
        build: build_intel_ich9_64k_erase,
    },
    Profile {
        name: "intel-pch100-32m-mmap-alias",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "Intel SPI controller initialized in hwseq mode",
            "Variable store formatted as authenticated EDK2 FV successfully",
        ]),
        needs_esp: false,
        build: build_intel_pch100_32m_mmap_alias,
    },
    Profile {
        name: "amd-fch-spi100-phoenix",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AMD SPI100 controller initialized",
            "Variable store formatted as authenticated EDK2 FV successfully",
        ]),
        needs_esp: false,
        build: build_amd_spi100_phoenix,
    },
    Profile {
        name: "amd-fch-spi100-psp-ab-32m",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AMD SPI100 controller initialized",
            "Variable store formatted as authenticated EDK2 FV successfully",
        ]),
        needs_esp: false,
        build: build_amd_spi100_psp_ab_32m,
    },
    Profile {
        name: "amd-fch-spi100-rom-armor-wp",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "AMD SPI100 controller initialized",
            "Variable store configured from platform locator: 'SMMSTORE'",
        ]),
        needs_esp: false,
        build: build_amd_spi100_rom_armor_wp,
    },
];
