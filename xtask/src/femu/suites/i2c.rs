//! Strict DesignWare I2C + HID-over-I2C + ELAN touchpad + AMD GPIO validation suite
//! running CrabEFI (`--features ui`) in `femu`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use femu_amd::gpio::{AmdGpio, PinConfig};
use femu_bus::Clock;
use femu_i2c::{
    DESIGNWARE_MMIO_LEN, DesignWareConfig, DesignWareI2c, ElanConfig, ElanTouchpadDevice,
    HidI2cConfig, HidI2cDevice, HidI2cFaults, I2cBus, I2cSlave, I2cSpeed, SharedI2cBus,
};
use femu_pc::acpi::aml;
use femu_pc::coreboot::{CbFramebuffer, CorebootConfig};
use femu_pc::test_board::TestBoard;

use crate::femu::acpi::{AcpiTables, DEFAULT_ACPI_BASE};
use crate::femu::{
    Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, SharedMmio, StepAction,
    StepContext, Suite,
};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const I2C_MAX_INSTRUCTIONS: u64 = 160_000_000;
const FB_ADDR: u64 = 0x0700_0000;

const GPIO_BASE: u32 = 0xfed8_1500;
const GPIO_SIZE: u32 = 0x400;
const I2C2_BASE: u32 = 0xfedc_4000;

pub(crate) const SUITE: Suite = Suite {
    name: "i2c",
    description: "DesignWare I2C, HID-over-I2C, ELAN 34/39-byte touchpads, AMD GPIO, and faults",
    build: Build::Ui,
    efi_app: None,
    profiles: PROFILES,
};

struct AcpiGpioInt {
    pin: u16,
    active_low: bool,
    edge: bool,
}

struct AcpiI2cDevice {
    name: [u8; 4],
    hid: &'static str,
    cid: Option<&'static str>,
    address: u16,
    speed_hz: u32,
    gpio: Option<AcpiGpioInt>,
    hid_desc_reg: Option<u16>,
}

fn install_i2c_acpi(
    board: &mut TestBoard,
    fb: CbFramebuffer,
    devices: &[AcpiI2cDevice],
) -> CorebootConfig {
    let gpio_dev = aml::device(
        b"GPIO",
        &aml::concat(&[
            &aml::name(b"_HID", &aml::string("AMD0030")),
            &aml::name(b"_STA", &aml::integer(0x0f)),
            &aml::name(
                b"_CRS",
                &aml::crs(&[&aml::memory32_fixed(GPIO_BASE, GPIO_SIZE)]),
            ),
        ]),
    );
    let i2c_dev = aml::device(
        b"I2C2",
        &aml::concat(&[
            &aml::name(b"_HID", &aml::string("AMDI0010")),
            &aml::name(b"_STA", &aml::integer(0x0f)),
            &aml::name(
                b"_CRS",
                &aml::crs(&[&aml::memory32_fixed(
                    I2C2_BASE,
                    u32::try_from(DESIGNWARE_MMIO_LEN).expect("DesignWare MMIO length fits u32"),
                )]),
            ),
        ]),
    );

    let mut sb_body = Vec::new();
    sb_body.extend_from_slice(&gpio_dev);
    sb_body.extend_from_slice(&i2c_dev);

    for dev in devices {
        let mut body = Vec::new();
        body.extend_from_slice(&aml::name(b"_HID", &aml::string(dev.hid)));
        if let Some(cid) = dev.cid {
            body.extend_from_slice(&aml::name(b"_CID", &aml::string(cid)));
        }
        body.extend_from_slice(&aml::name(b"_STA", &aml::integer(0x0f)));

        let i2c_res = aml::i2c_serial_bus_v2(dev.address, dev.speed_hz, "\\_SB.I2C2");
        let gpio_res = dev
            .gpio
            .as_ref()
            .map(|g| aml::gpio_int(g.pin, g.active_low, g.edge, "\\_SB.GPIO"));
        let crs = match &gpio_res {
            Some(g) => aml::crs(&[&i2c_res, g]),
            None => aml::crs(&[&i2c_res]),
        };
        body.extend_from_slice(&aml::name(b"_CRS", &crs));

        if let Some(reg) = dev.hid_desc_reg {
            body.extend_from_slice(&aml::hid_i2c_dsm(reg));
        }

        sb_body.extend_from_slice(&aml::device(&dev.name, &body));
    }

    let dsdt = aml::scope("\\_SB", &sb_body);
    let installed = AcpiTables::new()
        .with_dsdt_aml(dsdt)
        .install(&mut board.ram, DEFAULT_ACPI_BASE);
    CorebootConfig {
        acpi_rsdp: Some(installed.rsdp_addr),
        framebuffer: Some(fb),
        reserved: vec![installed.reserved],
        ..CorebootConfig::default()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    KeyboardMenuTransition,
    PointerPoll,
}

struct ProfileParts {
    board: TestBoard,
    coreboot: CorebootConfig,
    bus: SharedI2cBus,
    gpio: Rc<RefCell<AmdGpio>>,
    scenario: Scenario,
    hid_kbd: Option<Rc<RefCell<HidI2cDevice>>>,
    hid_fault_kbd: Option<Rc<RefCell<HidI2cDevice>>>,
    hid_mouse: Option<Rc<RefCell<HidI2cDevice>>>,
    elan: Option<Rc<RefCell<ElanTouchpadDevice>>>,
    min_hid_reports: u64,
    min_elan_reports: u64,
    hid_delivered: Option<Rc<Cell<u64>>>,
    elan_delivered: Option<Rc<Cell<u64>>>,
    check_wake_preserved_pin: Option<u16>,
}

fn wire_irq(bus: &SharedI2cBus, gpio: &AmdGpio, addr: u8, pin: u16) {
    if let Some(line) = gpio.pin_line(pin) {
        bus.borrow_mut().attach_irq_line(addr, line);
    }
}

fn finish_i2c(parts: ProfileParts) -> BuiltProfile {
    let bus_hook = parts.bus.clone();
    let gpio_hook = parts.gpio.clone();
    let scenario = parts.scenario;
    let hid_kbd = parts.hid_kbd;
    let hid_fault_kbd = parts.hid_fault_kbd;
    let hid_mouse = parts.hid_mouse;
    let elan = parts.elan;
    let hid_delivered_hook = parts.hid_delivered.clone();
    let elan_delivered_hook = parts.elan_delivered.clone();
    let min_hid_hook = parts.min_hid_reports;
    let min_elan_hook = parts.min_elan_reports;
    let check_wake_hook = parts.check_wake_preserved_pin;

    let mut fault_injected = false;
    let mut injected = false;
    let mut edge_second_injected = false;
    let mut phase_insns = 0u64;

    let step_hook = Box::new(move |ctx: &StepContext<'_>| -> StepAction {
        let sync = || {
            bus_hook.borrow().sync_irq_lines();
            gpio_hook.borrow_mut().sync_lines();
        };
        match scenario {
            Scenario::KeyboardMenuTransition => {
                if !injected {
                    if ctx.serial.contains("S Security") || ctx.serial.contains("Enter: Boot") {
                        if phase_insns == 0 {
                            phase_insns = ctx.insns;
                        } else if let Some(bad) = &hid_fault_kbd
                            && !fault_injected
                            && ctx.insns - phase_insns >= 150_000
                        {
                            bad.borrow_mut().push_combo_key(0, 0x04);
                            sync();
                            fault_injected = true;
                            phase_insns = ctx.insns;
                        } else if (hid_fault_kbd.is_none()
                            || (fault_injected && ctx.serial.contains("disabled: InvalidReport")))
                            && ctx.insns - phase_insns >= 150_000
                        {
                            if let Some(kbd) = &hid_kbd {
                                // HID usage 0x16 = 's' (opens Secure Boot menu)
                                kbd.borrow_mut().push_combo_key(0, 0x16);
                            }
                            sync();
                            injected = true;
                            phase_insns = ctx.insns;
                        } else if fault_injected && ctx.insns - phase_insns >= 5_000_000 {
                            return StepAction::Fail(
                                "timed out waiting for faulty HID device to be disabled".to_owned(),
                            );
                        }
                    }
                } else if ctx.serial.contains("Esc/Q: Back") {
                    return StepAction::Done;
                } else if ctx.insns - phase_insns >= 10_000_000 {
                    return StepAction::Fail(
                        "timed out waiting for Secure Boot menu transition".to_owned(),
                    );
                }
            }
            Scenario::PointerPoll => {
                if !injected {
                    if ctx.serial.contains("Entering graphical boot menu")
                        || ctx.serial.contains("Showing boot menu")
                        || ctx.serial.contains("No bootable")
                    {
                        if let Some(elan_dev) = &elan {
                            let mut dev = elan_dev.borrow_mut();
                            if check_wake_hook.is_some() {
                                // Edge-triggered GPIO: send one contact first so IRQ deasserts
                                // between packets and generates a clean second rising edge.
                                dev.push_contact(Some(0), 500, 400, 0, true);
                            } else {
                                dev.push_trackpoint_packet();
                                dev.push_contact(Some(0), 500, 400, 0, true);
                                dev.push_contact(Some(0), 520, 415, 1, false);
                                dev.push_contact(None, 0, 0, 0, false);
                            }
                        }
                        if let Some(mouse) = &hid_mouse {
                            let mut dev = mouse.borrow_mut();
                            dev.push_quirky_abs_mouse(1, 32_768, 32_768, 1);
                            dev.push_quirky_abs_mouse(0, 40_000, 30_000, 0);
                        }
                        sync();
                        injected = true;
                        phase_insns = ctx.insns;
                    }
                } else {
                    let hid_cnt = hid_delivered_hook.as_ref().map_or(0, |c| c.get());
                    let elan_cnt = elan_delivered_hook.as_ref().map_or(0, |c| c.get());
                    if hid_cnt >= min_hid_hook && elan_cnt >= min_elan_hook {
                        return StepAction::Done;
                    }
                    if check_wake_hook.is_some()
                        && !edge_second_injected
                        && elan_cnt >= 1
                        && let Some(elan_dev) = &elan
                        && !elan_dev.borrow().irq_asserted()
                    {
                        sync();
                        elan_dev
                            .borrow_mut()
                            .push_contact(Some(0), 520, 415, 1, false);
                        sync();
                        edge_second_injected = true;
                    }
                    if ctx.insns - phase_insns >= 40_000_000 {
                        return StepAction::Fail(format!(
                            "timed out draining pointer reports (hid={hid_cnt}/{min_hid_hook}, elan={elan_cnt}/{min_elan_hook})"
                        ));
                    }
                }
            }
        }
        StepAction::Continue
    });

    let gpio_check = parts.gpio;
    let hid_delivered = parts.hid_delivered;
    let elan_delivered = parts.elan_delivered;
    let min_hid_reports = parts.min_hid_reports;
    let min_elan_reports = parts.min_elan_reports;
    let check_wake_pin = parts.check_wake_preserved_pin;

    BuiltProfile {
        coreboot: Some(parts.coreboot),
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_board| {
            let hid_cnt = hid_delivered.as_ref().map_or(0, |c| c.get());
            let elan_cnt = elan_delivered.as_ref().map_or(0, |c| c.get());
            let mut errors = Vec::new();
            if hid_cnt < min_hid_reports {
                errors.push(format!(
                    "expected >= {min_hid_reports} HID-I2C reports, got {hid_cnt}"
                ));
            }
            if elan_cnt < min_elan_reports {
                errors.push(format!(
                    "expected >= {min_elan_reports} ELAN reports, got {elan_cnt}"
                ));
            }
            if let Some(pin) = check_wake_pin
                && !gpio_check.borrow().wake_status(pin)
            {
                errors.push(format!("AMD GPIO pin {pin} WakeSts was clobbered"));
            }
            ProfileOutcome {
                metrics: vec![("hid", hid_cnt.to_string()), ("elan", elan_cnt.to_string())],
                errors,
            }
        })),
        ..BuiltProfile::new(parts.board)
    }
}

fn attach_mmio_peripherals(board: &mut TestBoard, gpio: &Rc<RefCell<AmdGpio>>, dw: DesignWareI2c) {
    board
        .add_mmio(
            u64::from(GPIO_BASE)..u64::from(GPIO_BASE) + u64::from(GPIO_SIZE),
            Box::new(SharedMmio(Rc::clone(gpio))),
        )
        .expect("AMD GPIO MMIO range");
    board
        .add_mmio(
            u64::from(I2C2_BASE)..u64::from(I2C2_BASE) + DESIGNWARE_MMIO_LEN,
            Box::new(dw),
        )
        .expect("DesignWare I2C MMIO range");
}

/// HID-over-I2C combo keyboard + mouse with 60ms power-on settle check, delayed 0x0000
/// reset sentinel, active-low AMD GPIO pin, and live `'s'` keystroke menu transition.
fn build_hid_combo_keyboard(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut gpio_inner = AmdGpio::new(64);
    gpio_inner.configure_pin(10, PinConfig::default());

    let bus = I2cBus::new_shared();
    let hid = Rc::new(RefCell::new(HidI2cDevice::new(
        HidI2cConfig::combo_mouse_keyboard(0x2c, 10, 0x0020),
    )));
    let hid_delivered = hid.borrow().reports_delivered_counter();
    bus.borrow_mut().attach_shared(hid.clone());
    wire_irq(&bus, &gpio_inner, 0x2c, 10);

    let gpio = Rc::new(RefCell::new(gpio_inner));
    let dw = DesignWareI2c::new(
        DesignWareConfig::amd_fch(I2cSpeed::Fast400k),
        clock,
        bus.clone(),
    );
    attach_mmio_peripherals(&mut board, &gpio, dw);

    // Small 320x200 framebuffer enters `no_media_text` (fast serial text menu polling read_key).
    let coreboot = install_i2c_acpi(
        &mut board,
        CbFramebuffer::xrgb32(FB_ADDR, 320, 200),
        &[AcpiI2cDevice {
            name: *b"HID0",
            hid: "SYNA0001",
            cid: Some("PNP0C50"),
            address: 0x2c,
            speed_hz: 400_000,
            gpio: Some(AcpiGpioInt {
                pin: 10,
                active_low: true,
                edge: false,
            }),
            hid_desc_reg: Some(0x0020),
        }],
    );

    finish_i2c(ProfileParts {
        board,
        coreboot,
        bus,
        gpio,
        scenario: Scenario::KeyboardMenuTransition,
        hid_kbd: Some(hid),
        hid_fault_kbd: None,
        hid_mouse: None,
        elan: None,
        min_hid_reports: 1,
        min_elan_reports: 0,
        hid_delivered: Some(hid_delivered),
        elan_delivered: None,
        check_wake_preserved_pin: None,
    })
}

/// Shared DesignWare I2C bus with native 34-byte ELAN touchpad (`ELAN0000`, Vilboz hover quirk
/// + TrackPoint `0x5e` packet) AND quirky unsigned-range (0..65535) HID-over-I2C absolute mouse.
fn build_shared_bus_elan34_and_quirky_hid(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut gpio_inner = AmdGpio::new(64);
    gpio_inner.configure_pin(9, PinConfig::default());
    gpio_inner.configure_pin(10, PinConfig::default());

    let bus = I2cBus::new_shared();
    let elan = Rc::new(RefCell::new(ElanTouchpadDevice::new(
        ElanConfig::standard_34(0x15, 9),
    )));
    let elan_delivered = elan.borrow().reports_delivered_counter();
    bus.borrow_mut().attach_shared(elan.clone());
    wire_irq(&bus, &gpio_inner, 0x15, 9);

    let hid = Rc::new(RefCell::new(HidI2cDevice::new(
        HidI2cConfig::quirky_abs_mouse(0x2c, 10, 0x0020),
    )));
    let hid_delivered = hid.borrow().reports_delivered_counter();
    bus.borrow_mut().attach_shared(hid.clone());
    wire_irq(&bus, &gpio_inner, 0x2c, 10);

    let gpio = Rc::new(RefCell::new(gpio_inner));
    let dw = DesignWareI2c::new(
        DesignWareConfig::amd_fch(I2cSpeed::Fast400k),
        clock,
        bus.clone(),
    );
    attach_mmio_peripherals(&mut board, &gpio, dw);

    let coreboot = install_i2c_acpi(
        &mut board,
        CbFramebuffer::xrgb32(FB_ADDR, 640, 480),
        &[
            AcpiI2cDevice {
                name: *b"TPAD",
                hid: "ELAN0000",
                cid: None,
                address: 0x15,
                speed_hz: 400_000,
                gpio: Some(AcpiGpioInt {
                    pin: 9,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: None,
            },
            AcpiI2cDevice {
                name: *b"HIDM",
                hid: "SYNA0002",
                cid: Some("PNP0C50"),
                address: 0x2c,
                speed_hz: 400_000,
                gpio: Some(AcpiGpioInt {
                    pin: 10,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: Some(0x0020),
            },
        ],
    );

    finish_i2c(ProfileParts {
        board,
        coreboot,
        bus,
        gpio,
        scenario: Scenario::PointerPoll,
        hid_kbd: None,
        hid_fault_kbd: None,
        hid_mouse: Some(hid),
        elan: Some(elan),
        min_hid_reports: 1,
        min_elan_reports: 3,
        hid_delivered: Some(hid_delivered),
        elan_delivered: Some(elan_delivered),
        check_wake_preserved_pin: None,
    })
}

/// High-precision 39-byte ELAN touchpad (`pattern = 0x0200`, report ID `0x60`) wired to an
/// edge-triggered AMD GPIO pin with `WakeSts` pre-set to verify W1C preserves wake status.
fn build_elan39_edge_gpio(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut gpio_inner = AmdGpio::new(64);
    gpio_inner.configure_pin(
        9,
        PinConfig {
            active_low: true,
            edge_triggered: true,
            config_bits: 0x0000_1000,
        },
    );
    gpio_inner.set_wake_status(9, true);

    let bus = I2cBus::new_shared();
    let elan = Rc::new(RefCell::new(ElanTouchpadDevice::new(
        ElanConfig::high_precision_39(0x15, 9),
    )));
    let elan_delivered = elan.borrow().reports_delivered_counter();
    bus.borrow_mut().attach_shared(elan.clone());
    wire_irq(&bus, &gpio_inner, 0x15, 9);

    let gpio = Rc::new(RefCell::new(gpio_inner));
    let dw = DesignWareI2c::new(
        DesignWareConfig::amd_fch(I2cSpeed::Fast400k),
        clock,
        bus.clone(),
    );
    attach_mmio_peripherals(&mut board, &gpio, dw);

    let coreboot = install_i2c_acpi(
        &mut board,
        CbFramebuffer::xrgb32(FB_ADDR, 640, 480),
        &[AcpiI2cDevice {
            name: *b"TPAD",
            hid: "ELAN0000",
            cid: None,
            address: 0x15,
            speed_hz: 400_000,
            gpio: Some(AcpiGpioInt {
                pin: 9,
                active_low: true,
                edge: true,
            }),
            hid_desc_reg: None,
        }],
    );

    finish_i2c(ProfileParts {
        board,
        coreboot,
        bus,
        gpio,
        scenario: Scenario::PointerPoll,
        hid_kbd: None,
        hid_fault_kbd: None,
        hid_mouse: None,
        elan: Some(elan),
        min_hid_reports: 0,
        min_elan_reports: 2,
        hid_delivered: None,
        elan_delivered: Some(elan_delivered),
        check_wake_preserved_pin: Some(9),
    })
}

/// Fault-injection gauntlet on a shared DesignWare I2C bus:
/// - Probe address NACK (`0x20`)
/// - Bad reset sentinel (`0x21`)
/// - Shared-bus speed mismatch (`0x16` requesting 100 kHz on 400 kHz bus)
/// - Malformed oversized input report during runtime polling (`0x2d` disabled cleanly)
/// - Healthy HID-over-I2C keyboard (`0x2c`) still delivers `'s'` to enter Secure Boot menu.
fn build_fault_injection_gauntlet(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut gpio_inner = AmdGpio::new(64);
    for pin in [5u16, 6, 7, 10, 11] {
        gpio_inner.configure_pin(pin, PinConfig::default());
    }

    let bus = I2cBus::new_shared();

    let mut nack_cfg = HidI2cConfig::combo_mouse_keyboard(0x20, 5, 0x0020);
    nack_cfg.faults.nack_probe_count = 10;
    bus.borrow_mut()
        .attach(Box::new(HidI2cDevice::new(nack_cfg)));
    wire_irq(&bus, &gpio_inner, 0x20, 5);

    let mut bad_reset_cfg = HidI2cConfig::combo_mouse_keyboard(0x21, 6, 0x0020);
    bad_reset_cfg.faults.bad_reset_sentinel = true;
    bus.borrow_mut()
        .attach(Box::new(HidI2cDevice::new(bad_reset_cfg)));
    wire_irq(&bus, &gpio_inner, 0x21, 6);

    let mut bad_rpt_cfg = HidI2cConfig::combo_mouse_keyboard(0x2d, 11, 0x0020);
    bad_rpt_cfg.faults = HidI2cFaults {
        oversized_next_report: true,
        ..HidI2cFaults::default()
    };
    let bad_rpt_dev = Rc::new(RefCell::new(HidI2cDevice::new(bad_rpt_cfg)));
    bus.borrow_mut().attach_shared(bad_rpt_dev.clone());
    wire_irq(&bus, &gpio_inner, 0x2d, 11);

    let good_hid = Rc::new(RefCell::new(HidI2cDevice::new(
        HidI2cConfig::combo_mouse_keyboard(0x2c, 10, 0x0020),
    )));
    let hid_delivered = good_hid.borrow().reports_delivered_counter();
    bus.borrow_mut().attach_shared(good_hid.clone());
    wire_irq(&bus, &gpio_inner, 0x2c, 10);

    let gpio = Rc::new(RefCell::new(gpio_inner));
    let dw = DesignWareI2c::new(
        DesignWareConfig::amd_fch(I2cSpeed::Fast400k),
        clock,
        bus.clone(),
    );
    attach_mmio_peripherals(&mut board, &gpio, dw);

    let coreboot = install_i2c_acpi(
        &mut board,
        CbFramebuffer::xrgb32(FB_ADDR, 320, 200),
        &[
            AcpiI2cDevice {
                name: *b"NACK",
                hid: "SYNA0010",
                cid: Some("PNP0C50"),
                address: 0x20,
                speed_hz: 400_000,
                gpio: Some(AcpiGpioInt {
                    pin: 5,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: Some(0x0020),
            },
            AcpiI2cDevice {
                name: *b"BADR",
                hid: "SYNA0011",
                cid: Some("PNP0C50"),
                address: 0x21,
                speed_hz: 400_000,
                gpio: Some(AcpiGpioInt {
                    pin: 6,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: Some(0x0020),
            },
            AcpiI2cDevice {
                name: *b"MISM",
                hid: "ELAN0000",
                cid: None,
                address: 0x16,
                speed_hz: 100_000,
                gpio: Some(AcpiGpioInt {
                    pin: 7,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: None,
            },
            AcpiI2cDevice {
                name: *b"OVSZ",
                hid: "SYNA0012",
                cid: Some("PNP0C50"),
                address: 0x2d,
                speed_hz: 400_000,
                gpio: Some(AcpiGpioInt {
                    pin: 11,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: Some(0x0020),
            },
            AcpiI2cDevice {
                name: *b"GOOD",
                hid: "SYNA0013",
                cid: Some("PNP0C50"),
                address: 0x2c,
                speed_hz: 400_000,
                gpio: Some(AcpiGpioInt {
                    pin: 10,
                    active_low: true,
                    edge: false,
                }),
                hid_desc_reg: Some(0x0020),
            },
        ],
    );

    finish_i2c(ProfileParts {
        board,
        coreboot,
        bus,
        gpio,
        scenario: Scenario::KeyboardMenuTransition,
        hid_kbd: Some(good_hid),
        hid_fault_kbd: Some(bad_rpt_dev),
        hid_mouse: None,
        elan: None,
        min_hid_reports: 1,
        min_elan_reports: 0,
        hid_delivered: Some(hid_delivered),
        elan_delivered: None,
        check_wake_preserved_pin: None,
    })
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "hid-combo-keyboard",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "HID I2C device 04f3:1234 at 0x2c: mouse true, keyboard true",
            "Esc/Q: Back",
        ])
        .with_max_instructions(I2C_MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_hid_combo_keyboard,
    },
    Profile {
        name: "shared-elan34-quirky-hid",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "ELAN I2C touchpad: product 0x0001, 3282x1793, 34-byte reports",
            "HID I2C device 06cb:ce44 at 0x2c: mouse true, keyboard false",
        ])
        .with_max_instructions(I2C_MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_shared_bus_elan34_and_quirky_hid,
    },
    Profile {
        name: "elan39-edge-gpio",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["ELAN I2C touchpad: product 0x0042, 4095x4095, 39-byte reports"])
            .with_max_instructions(I2C_MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_elan39_edge_gpio,
    },
    Profile {
        name: "fault-injection-gauntlet",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "HID I2C device at 0x20: Bus(NoAcknowledge(Address))",
            "HID I2C device at 0x21: ResetAcknowledgement",
            "requests 100000 Hz, adopted bus uses 400000 Hz",
            "HID I2C device at 0x2d disabled: InvalidReport",
            "HID I2C device 04f3:1234 at 0x2c: mouse true, keyboard true",
            "Esc/Q: Back",
        ])
        .with_max_instructions(I2C_MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_fault_injection_gauntlet,
    },
];
