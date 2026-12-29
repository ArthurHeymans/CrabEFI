//! Strict TPM 2.0 (TIS, CRB, I2C GSC) validation suite running CrabEFI in `femu`.

use std::cell::RefCell;
use std::rc::Rc;

use femu_amd::gpio::{AMD_GPIO_MMIO_LEN, AmdGpio, PinConfig};
use femu_bus::{Clock, Device, Width};
use femu_i2c::{DESIGNWARE_MMIO_LEN, DesignWareConfig, DesignWareI2c, I2cBus, I2cSpeed};
use femu_pc::acpi::aml;
use femu_pc::coreboot::{CbmemEntry, CorebootConfig};
use femu_pc::test_board::TestBoard;
use femu_pc::tpm::{
    CrbMode, GscI2cConfig, GscI2cTpm, TPM_RC_TESTING, TPM2_CC_PCR_EXTEND, Tpm2Config, Tpm2Crb,
    Tpm2CrbConfig, Tpm2Engine, Tpm2Tis, Tpm2TisConfig, build_prepopulated_tpm2_log,
    parse_tpm2_log_area, replay_tcg2_event_log, sha256,
};

use crate::femu::acpi::{AcpiTables, Tpm2Config as AcpiTpm2Config};
use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const ACPI_BASE: u64 = 0x0700_0000;
const CRB_DRAM_BUF: u64 = 0x0702_0000;
const CBMEM_LOG_ADDR: u64 = 0x0704_0000;
const CBMEM_ID_TPM2_TCG_LOG: u32 = 0x5450_4d32;

const GPIO_BASE: u64 = 0xfed8_1500;
const I2C_BASE: u64 = 0xfedc_4000;

pub(crate) const SUITE: Suite = Suite {
    name: "tpm",
    description: "TPM 2.0 TIS, CRB (PTT & AMD fTPM DRAM), I2C GSC (Cr50/Ti50), and TCG2 event log",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

fn build_tis_dsdt() -> Vec<u8> {
    let base = u32::try_from(Tpm2Tis::BASE).expect("TPM2 TIS MMIO base fits u32");
    let len = u32::try_from(Tpm2Tis::LEN).expect("TPM2 TIS MMIO length fits u32");
    let tpm = aml::device(
        b"TPM0",
        &aml::concat(&[
            &aml::name(b"_HID", &aml::string("MSFT0101")),
            &aml::name(b"_STA", &aml::integer(0x0f)),
            &aml::name(b"_CRS", &aml::crs(&[&aml::memory32_fixed(base, len)])),
        ]),
    );
    aml::scope("\\_SB", &tpm)
}

fn build_gsc_i2c_dsdt(i2c_addr: u16, speed_hz: u32, gpio_pin: Option<u16>) -> Vec<u8> {
    let i2c_base = u32::try_from(I2C_BASE).expect("DesignWare MMIO base fits u32");
    let i2c_len = u32::try_from(DESIGNWARE_MMIO_LEN).expect("DesignWare MMIO length fits u32");
    let mut sb_body = Vec::new();
    let i2c_dev = aml::device(
        b"I2C2",
        &aml::concat(&[
            &aml::name(b"_HID", &aml::string("AMDI0010")),
            &aml::name(b"_STA", &aml::integer(0x0f)),
            &aml::name(
                b"_CRS",
                &aml::crs(&[&aml::memory32_fixed(i2c_base, i2c_len)]),
            ),
        ]),
    );
    sb_body.extend_from_slice(&i2c_dev);

    if gpio_pin.is_some() {
        let gpio_dev = aml::device(
            b"GPIO",
            &aml::concat(&[
                &aml::name(b"_HID", &aml::string("AMD0030")),
                &aml::name(b"_STA", &aml::integer(0x0f)),
                &aml::name(
                    b"_CRS",
                    &aml::crs(&[&aml::memory32_fixed(
                        u32::try_from(GPIO_BASE).expect("AMD GPIO MMIO base fits u32"),
                        u32::try_from(AMD_GPIO_MMIO_LEN).expect("AMD GPIO MMIO length fits u32"),
                    )]),
                ),
            ]),
        );
        sb_body.extend_from_slice(&gpio_dev);
    }

    let i2c_res = aml::i2c_serial_bus_v2(i2c_addr, speed_hz, "\\_SB.I2C2");
    let gpio_res = gpio_pin.map(|pin| aml::gpio_int(pin, true, true, "\\_SB.GPIO"));
    let crs = match &gpio_res {
        Some(g) => aml::crs(&[&i2c_res, g]),
        None => aml::crs(&[&i2c_res]),
    };
    let gsc_dev = aml::device(
        b"GSC0",
        &aml::concat(&[
            &aml::name(b"_HID", &aml::string("GOOG0005")),
            &aml::name(b"_STA", &aml::integer(0x0f)),
            &aml::name(b"_CRS", &crs),
        ]),
    );
    sb_body.extend_from_slice(&gsc_dev);

    aml::scope("\\_SB", &sb_body)
}

struct TpmExpectations {
    tpm2_addr: Option<u64>,
    expect_extends: bool,
    verify_acpi_log: bool,
    min_log_events: usize,
    expect_retries: u32,
}

fn finish_tpm(
    board: TestBoard,
    coreboot: CorebootConfig,
    engine: Rc<RefCell<Tpm2Engine>>,
    expect: TpmExpectations,
) -> BuiltProfile {
    let TpmExpectations {
        tpm2_addr,
        expect_extends,
        verify_acpi_log,
        min_log_events,
        expect_retries,
    } = expect;
    BuiltProfile {
        coreboot: Some(coreboot),
        check: Some(Box::new(move |board| {
            let eng = engine.borrow();
            let extend_count = eng.extends.len();
            let mut errors = Vec::new();

            if expect_extends && extend_count == 0 {
                errors.push("expected PCR extends > 0, got 0".to_owned());
            }
            if eng.faults.retries_injected < expect_retries {
                errors.push(format!(
                    "expected >= {expect_retries} TPM retries, got {}",
                    eng.faults.retries_injected
                ));
            }

            let mut log_events = 0usize;
            if verify_acpi_log {
                match tpm2_addr {
                    None => errors.push("missing ACPI TPM2 table".to_owned()),
                    Some(addr) => {
                        let ram_bytes = board.ram.bytes().expect("RAM bytes available");
                        match parse_tpm2_log_area(ram_bytes, addr) {
                            None => errors.push(
                                "ACPI TPM2 table LASA/LAML missing or checksum invalid".to_owned(),
                            ),
                            Some((lasa, laml)) => {
                                let log = lasa.checked_add(u64::from(laml)).and_then(|end| {
                                    ram_bytes.get(
                                        usize::try_from(lasa).ok()?..usize::try_from(end).ok()?,
                                    )
                                });
                                if let Some(log) = log {
                                    match replay_tcg2_event_log(log) {
                                        Err(e) => {
                                            errors.push(format!("event log replay failed: {e}"))
                                        }
                                        Ok(replayed) => {
                                            log_events = replayed.event_count;
                                            if log_events < min_log_events {
                                                errors.push(format!(
                                                    "expected >= {min_log_events} log events, got {log_events}"
                                                ));
                                            } else if replayed.pcr_sha256 != eng.pcr_sha256 {
                                                let mismatched: Vec<usize> = (0..24)
                                                    .filter(|&i| {
                                                        replayed.pcr_sha256[i] != eng.pcr_sha256[i]
                                                    })
                                                    .collect();
                                                errors.push(format!(
                                                    "hardware SHA-256 PCRs disagree with ACPI TPM2 event log on PCRs {mismatched:?}"
                                                ));
                                            }
                                        }
                                    }
                                } else {
                                    errors.push(format!(
                                        "ACPI TPM2 log area {lasa:#x}+{laml:#x} out of RAM bounds"
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            ProfileOutcome {
                metrics: vec![
                    ("cmds", eng.command_count.to_string()),
                    ("extends", extend_count.to_string()),
                    ("log_events", log_events.to_string()),
                ],
                errors,
            }
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_tis_strict_quirks(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config::default())));
    let tis = Tpm2Tis::new(
        Tpm2TisConfig {
            initial_active_locality: None,
            locality_grant_delay_ns: 30_000,
            command_ready_delay_ns: 50_000,
            exec_delay_ns: 200_000,
            burst_pattern: vec![1, 2, 4, 8],
            burst_zero_polls: 2,
            ..Tpm2TisConfig::default()
        },
        engine.clone(),
        clock,
    );
    board
        .add_mmio(Tpm2Tis::BASE..Tpm2Tis::BASE + Tpm2Tis::LEN, Box::new(tis))
        .expect("TPM2 TIS MMIO range");

    let installed = AcpiTables::new()
        .with_dsdt_aml(build_tis_dsdt())
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area: 0,
            start_method: 6,
            include_log_area: true,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: true,
            min_log_events: 1,
            expect_retries: 0,
        },
    )
}

fn build_tis_prepopulated_log(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config {
        already_started: true,
        ..Tpm2Config::default()
    })));

    let d0 = sha256(b"coreboot bootblock");
    let d2 = sha256(b"coreboot romstage");
    {
        let mut eng = engine.borrow_mut();
        eng.pre_extend_sha256(0, &d0);
        eng.pre_extend_sha256(2, &d2);
    }
    let prior_log = build_prepopulated_tpm2_log(&[
        (0, 0x0000_0008, d0, b"bootblock"),
        (2, 0x0000_0008, d2, b"romstage"),
    ]);
    for (i, &b) in prior_log.iter().enumerate() {
        board
            .ram
            .write(CBMEM_LOG_ADDR + i as u64, Width::B1, u64::from(b));
    }

    let tis = Tpm2Tis::new(
        Tpm2TisConfig {
            burst_pattern: vec![3, 5, 7],
            burst_zero_polls: 1,
            ..Tpm2TisConfig::default()
        },
        engine.clone(),
        clock,
    );
    board
        .add_mmio(Tpm2Tis::BASE..Tpm2Tis::BASE + Tpm2Tis::LEN, Box::new(tis))
        .expect("TPM2 TIS MMIO range");

    let installed = AcpiTables::new()
        .with_dsdt_aml(build_tis_dsdt())
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area: 0,
            start_method: 6,
            include_log_area: true,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        cbmem: vec![CbmemEntry {
            address: CBMEM_LOG_ADDR,
            size: u32::try_from(prior_log.len()).expect("TPM log fits a CBMEM entry"),
            id: CBMEM_ID_TPM2_TCG_LOG,
        }],
        reserved: vec![installed.reserved, CBMEM_LOG_ADDR..CBMEM_LOG_ADDR + 0x20000],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: true,
            min_log_events: 3,
            expect_retries: 0,
        },
    )
}

fn build_tis_retry_and_faults(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config::default())));
    {
        let mut eng = engine.borrow_mut();
        eng.faults.self_test_rc = Some(TPM_RC_TESTING);
        eng.faults.retry_count = 2;
        eng.faults.retry_command_code = Some(TPM2_CC_PCR_EXTEND);
    }
    let tis = Tpm2Tis::new(
        Tpm2TisConfig {
            burst_pattern: vec![4, 8],
            burst_zero_polls: 1,
            ..Tpm2TisConfig::default()
        },
        engine.clone(),
        clock,
    );
    board
        .add_mmio(Tpm2Tis::BASE..Tpm2Tis::BASE + Tpm2Tis::LEN, Box::new(tis))
        .expect("TPM2 TIS MMIO range");

    let installed = AcpiTables::new()
        .with_dsdt_aml(build_tis_dsdt())
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area: 0,
            start_method: 6,
            include_log_area: true,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: true,
            min_log_events: 7,
            expect_retries: 2,
        },
    )
}

fn build_tis_log_capacity_edge(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config::default())));
    let full_log = build_prepopulated_tpm2_log(&[(
        0,
        0x0000_0008,
        sha256(b"coreboot full"),
        &vec![0x41u8; 64 * 1024],
    )]);
    for (i, &b) in full_log.iter().enumerate() {
        board
            .ram
            .write(CBMEM_LOG_ADDR + i as u64, Width::B1, u64::from(b));
    }

    let tis = Tpm2Tis::new(Tpm2TisConfig::default(), engine.clone(), clock);
    board
        .add_mmio(Tpm2Tis::BASE..Tpm2Tis::BASE + Tpm2Tis::LEN, Box::new(tis))
        .expect("TPM2 TIS MMIO range");

    let installed = AcpiTables::new()
        .with_dsdt_aml(build_tis_dsdt())
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area: 0,
            start_method: 6,
            include_log_area: true,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        cbmem: vec![CbmemEntry {
            address: CBMEM_LOG_ADDR,
            size: u32::try_from(full_log.len()).expect("TPM log fits a CBMEM entry"),
            id: CBMEM_ID_TPM2_TCG_LOG,
        }],
        reserved: vec![installed.reserved, CBMEM_LOG_ADDR..CBMEM_LOG_ADDR + 0x20000],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: false,
            verify_acpi_log: false,
            min_log_events: 0,
            expect_retries: 0,
        },
    )
}

fn build_crb_standard_ptt(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    build_crb_standard(clock, true)
}

/// A 52-byte TPM2 table without the optional log area fields.
fn build_crb_no_log_area(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    build_crb_standard(clock, false)
}

fn build_crb_standard(clock: Clock, include_log_area: bool) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config {
        manufacturer_id: 0x494E_5443, // "INTC"
        ..Tpm2Config::default()
    })));
    let crb = Tpm2Crb::new(
        Tpm2CrbConfig {
            mode: CrbMode::Crb,
            zero_buffers_when_idle: true,
            locality_delay_ns: 25_000,
            cmd_ready_delay_ns: 50_000,
            exec_delay_ns: 200_000,
            ..Tpm2CrbConfig::default()
        },
        engine.clone(),
        clock,
    );
    let control_area = crb.control_area();
    board
        .add_mmio(
            Tpm2Crb::DEFAULT_BASE..Tpm2Crb::DEFAULT_BASE + Tpm2Crb::LEN,
            Box::new(crb),
        )
        .expect("TPM2 CRB MMIO range");

    let installed = AcpiTables::new()
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area,
            start_method: 7,
            include_log_area,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: include_log_area,
            min_log_events: 1,
            expect_retries: 0,
        },
    )
}

fn build_crb_amd_ftpm_dram(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config {
        manufacturer_id: 0x414D_4400, // "AMD\0"
        already_started: true,
        ..Tpm2Config::default()
    })));
    let crb = Tpm2Crb::new(
        Tpm2CrbConfig {
            mode: CrbMode::AcpiFftpm,
            dram_cmd_addr: Some(CRB_DRAM_BUF),
            dram_rsp_addr: Some(CRB_DRAM_BUF),
            buffer_size: 4096,
            exec_delay_ns: 200_000,
            preseed_last_response: true,
            ..Tpm2CrbConfig::default()
        },
        engine.clone(),
        clock,
    );
    crb.seed_dram_if_needed(&mut board.ram);
    let control_area = crb.control_area();
    board
        .add_mmio(
            Tpm2Crb::DEFAULT_BASE..Tpm2Crb::DEFAULT_BASE + Tpm2Crb::LEN,
            Box::new(crb),
        )
        .expect("TPM2 CRB MMIO range");

    let installed = AcpiTables::new()
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area,
            start_method: 8,
            include_log_area: true,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved, CRB_DRAM_BUF..CRB_DRAM_BUF + 0x2000],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: true,
            min_log_events: 1,
            expect_retries: 0,
        },
    )
}

fn build_gsc_i2c_cr50_irq(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config {
        manufacturer_id: 0x4352_3530, // "CR50"
        ..Tpm2Config::default()
    })));

    let mut gpio = AmdGpio::new(16);
    gpio.configure_pin(
        3,
        PinConfig {
            active_low: true,
            edge_triggered: true,
            config_bits: 0x0000_1000,
        },
    );

    let gsc = GscI2cTpm::new(
        GscI2cConfig {
            irq_pin: Some(3),
            did_vid: 0x0028_1ae0, // Cr50
            wake_nack_count: 2,
            locality_grant_reads: 3,
            burst_size: 24,
            irq_delay_ns: 50_000,
            exec_delay_ns: 200_000,
            ..GscI2cConfig::default()
        },
        engine.clone(),
    );
    let bus = I2cBus::new_shared();
    bus.borrow_mut().attach(Box::new(gsc));
    if let Some(line) = gpio.pin_line(3) {
        bus.borrow_mut()
            .attach_irq_line(GscI2cTpm::DEFAULT_ADDR, line);
    }
    let dw = DesignWareI2c::new(DesignWareConfig::amd_fch(I2cSpeed::Fast400k), clock, bus);

    board
        .add_mmio(GPIO_BASE..GPIO_BASE + AMD_GPIO_MMIO_LEN, Box::new(gpio))
        .expect("AMD GPIO MMIO range");
    board
        .add_mmio(I2C_BASE..I2C_BASE + DESIGNWARE_MMIO_LEN, Box::new(dw))
        .expect("DesignWare I2C MMIO range");

    let installed = AcpiTables::new()
        .with_dsdt_aml(build_gsc_i2c_dsdt(
            u16::from(GscI2cTpm::DEFAULT_ADDR),
            400_000,
            Some(3),
        ))
        .with_tpm2(AcpiTpm2Config {
            platform_class: 0,
            control_area: 0,
            start_method: 6,
            include_log_area: true,
            log_area: None,
        })
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: true,
            min_log_events: 1,
            expect_retries: 0,
        },
    )
}

fn build_gsc_i2c_ti50_polled_guard(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let engine = Rc::new(RefCell::new(Tpm2Engine::new(Tpm2Config {
        manufacturer_id: 0x5449_3530, // "TI50"
        ..Tpm2Config::default()
    })));
    let gsc = GscI2cTpm::new(
        GscI2cConfig {
            irq_pin: None,
            did_vid: 0x504a_6666, // Ti50 DT
            wake_nack_count: 1,
            guard_time_ns: 2_500_000,
            burst_size: 16,
            exec_delay_ns: 200_000,
            ..GscI2cConfig::default()
        },
        engine.clone(),
    );
    let bus = I2cBus::new_shared();
    bus.borrow_mut().attach(Box::new(gsc));
    let dw = DesignWareI2c::new(DesignWareConfig::amd_fch(I2cSpeed::Fast400k), clock, bus);
    board
        .add_mmio(I2C_BASE..I2C_BASE + DESIGNWARE_MMIO_LEN, Box::new(dw))
        .expect("DesignWare I2C MMIO range");

    let installed = AcpiTables::new()
        .with_dsdt_aml(build_gsc_i2c_dsdt(
            u16::from(GscI2cTpm::DEFAULT_ADDR),
            400_000,
            None,
        ))
        .install(&mut board.ram, ACPI_BASE);
    let coreboot = CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    };
    finish_tpm(
        board,
        coreboot,
        engine,
        TpmExpectations {
            tpm2_addr: installed.tpm2_addr,
            expect_extends: true,
            verify_acpi_log: false,
            min_log_events: 0,
            expect_retries: 0,
        },
    )
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "tis-strict-quirks",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "ACPI exposes an MMIO TIS TPM",
            "TCG2 state initialized with TIS hardware TPM",
            "ACPI TPM2 log area moved to",
        ]),
        needs_esp: false,
        build: build_tis_strict_quirks,
    },
    Profile {
        name: "tis-prepopulated-log",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "TCG2 state initialized with TIS hardware TPM",
            "ACPI TPM2 log area moved to",
        ]),
        needs_esp: false,
        build: build_tis_prepopulated_log,
    },
    Profile {
        name: "tis-retry-and-faults",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["TCG2 state initialized with TIS hardware TPM"]),
        needs_esp: false,
        build: build_tis_retry_and_faults,
    },
    Profile {
        name: "tis-log-capacity-edge",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["Hardware TPM not available"]),
        needs_esp: false,
        build: build_tis_log_capacity_edge,
    },
    Profile {
        name: "crb-standard-ptt",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "ACPI TPM2 table describes a CRB TPM",
            "TCG2 state initialized with platform TPM",
            "ACPI TPM2 log area moved to",
        ]),
        needs_esp: false,
        build: build_crb_standard_ptt,
    },
    Profile {
        name: "crb-no-log-area",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "ACPI TPM2 table describes a CRB TPM",
            "TCG2 state initialized with platform TPM",
        ])
        .with_forbidden(&["ACPI TPM2 log area moved to"]),
        needs_esp: false,
        build: build_crb_no_log_area,
    },
    Profile {
        name: "crb-amd-ftpm-dram",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "ACPI TPM2 table describes a CRB TPM",
            "is the last response's length",
            "TCG2 state initialized with platform TPM",
            "ACPI TPM2 log area moved to",
        ]),
        needs_esp: false,
        build: build_crb_amd_ftpm_dram,
    },
    Profile {
        name: "gsc-i2c-cr50-irq",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "GSC TPM at 0x50: DID_VID 0x00281ae0",
            "TCG2 state initialized with platform TPM",
            "ACPI TPM2 log area moved to",
        ]),
        needs_esp: false,
        build: build_gsc_i2c_cr50_irq,
    },
    Profile {
        name: "gsc-i2c-ti50-polled-guard",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "GSC TPM at 0x50: DID_VID 0x504a6666",
            "TCG2 state initialized with platform TPM",
        ]),
        needs_esp: false,
        build: build_gsc_i2c_ti50_polled_guard,
    },
];
