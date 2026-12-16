//! Strict Serial / UART validation suite running CrabEFI in `femu`.

use std::cell::RefCell;
use std::rc::Rc;

use femu_bus::Clock;
use femu_pc::coreboot::{CbSerial, CorebootConfig};
use femu_pc::test_board::TestBoard;
use femu_pc::uart::{
    CHAR_TIME_115200_NS, FloatingUart, LSR_BI, LSR_FE, RxEvent, StrictUart, StrictUartConfig,
    UartQuirks,
};
use femu_pci::Bdf;
use femu_usb::UhciController;

use crate::femu::{
    Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, SharedIo, SharedMmio,
    StepAction, StepContext, Suite,
};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const AMD_FCH_UART0_BASE: u32 = 0xfedc_9000;
const FLOATING_BUDGET_INSNS: u64 = 15_000_000;

pub(crate) const SUITE: Suite = Suite {
    name: "serial",
    description: "16550A TX backpressure, AMD FCH MMIO stride32, floating UARTs, and ANSI RX",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

fn mount_idle_uhci(board: &mut TestBoard, clock: Clock) {
    board.pci.add_endpoint(
        Bdf::new(0, 0x1d, 0),
        Box::new(UhciController::intel_ich9(clock)),
    );
}

fn uart_metrics(uart: &StrictUart) -> Vec<(&'static str, String)> {
    let s = uart.stats();
    vec![
        ("tx", s.tx_bytes.to_string()),
        ("bp", s.tx_backpressure_polls.to_string()),
        ("rx", s.rx_bytes_delivered.to_string()),
        ("oe", s.rx_overruns.to_string()),
        ("err_pop", s.rx_error_bytes_popped.to_string()),
    ]
}

fn build_com1_backpressure(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut cfg = StrictUartConfig::com1_16550a();
    cfg.char_time_ns = CHAR_TIME_115200_NS;
    cfg.quirks = UartQuirks {
        bug_thre: true,
        bug_nomsr: true,
        ..UartQuirks::default()
    };
    let uart = Rc::new(RefCell::new(StrictUart::new(
        cfg,
        clock,
        Box::new(board.serial.clone()),
    )));
    board
        .add_io(0x3f8..0x400, Box::new(SharedIo(Rc::clone(&uart))))
        .expect("COM1 PIO range free");

    BuiltProfile {
        use_board_serial: true,
        check: Some(Box::new(move |_| {
            let u = uart.borrow();
            let mut outcome = ProfileOutcome {
                metrics: uart_metrics(&u),
                errors: Vec::new(),
            };
            if u.stats().tx_backpressure_polls == 0 {
                outcome.errors.push(
                    "expected TX FIFO backpressure polls > 0 at 115200 baud, got 0".to_owned(),
                );
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_amd_fch_mmio(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    mount_idle_uhci(&mut board, clock.clone());
    let mut cfg = StrictUartConfig::amd_fch_dw8250();
    // Faster virtual char time so menu redraws stay snappy while still exercising USR.BUSY.
    cfg.char_time_ns = 10_000;
    let uart = Rc::new(RefCell::new(StrictUart::new(
        cfg,
        clock,
        Box::new(board.serial.clone()),
    )));
    let base = u64::from(AMD_FCH_UART0_BASE);
    board
        .add_mmio(base..base + 0x100, Box::new(SharedMmio(Rc::clone(&uart))))
        .expect("AMD FCH UART MMIO range free");

    let uart_hook = Rc::clone(&uart);
    let mut phase: u8 = 0;
    let mut phase_marker_count: usize = 0;
    let step_hook = Box::new(move |ctx: &StepContext<'_>| -> StepAction {
        match phase {
            0 if ctx.serial.contains("Enter: Boot") => {
                // Inject 's' to enter Secure Boot menu over 32-bit MMIO UART.
                uart_hook
                    .borrow_mut()
                    .schedule_rx_byte(ctx.now_ns + 1_000_000, b's');
                phase = 1;
            }
            1 if ctx.serial.contains("Esc/Q: Back") => {
                phase_marker_count = ctx.serial.count("Esc/Q: Back");
                // Split CSI Down sequence (ESC [ B) across 3 ms virtual gaps.
                uart_hook.borrow_mut().schedule_rx_bytes_spaced(
                    ctx.now_ns + 1_000_000,
                    3_000_000,
                    b"\x1b[B",
                );
                phase = 2;
            }
            2 if ctx.serial.count("Esc/Q: Back") > phase_marker_count => {
                return StepAction::Done;
            }
            _ => {}
        }
        StepAction::Continue
    });

    let coreboot = CorebootConfig {
        serial: Some(CbSerial::amd_fch_mmio(AMD_FCH_UART0_BASE)),
        ..CorebootConfig::default()
    };

    BuiltProfile {
        coreboot: Some(coreboot),
        use_board_serial: true,
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_| {
            let u = uart.borrow();
            let s = u.stats();
            let mut outcome = ProfileOutcome {
                metrics: uart_metrics(&u),
                errors: Vec::new(),
            };
            if u.divisor() != 26 {
                outcome.errors.push(format!(
                    "AMD FCH divisor was clobbered: expected 26, got {}",
                    u.divisor()
                ));
            }
            if u.lcr() != 0x03 {
                outcome.errors.push(format!(
                    "AMD FCH LCR was clobbered: expected 0x03, got {:#04x}",
                    u.lcr()
                ));
            }
            if s.lcr_writes != 0 || s.divisor_writes != 0 {
                outcome.errors.push(format!(
                    "expected 0 LCR/divisor writes on pre-configured MMIO UART, got lcr={} div={}",
                    s.lcr_writes, s.divisor_writes
                ));
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

fn finish_floating(
    board: TestBoard,
    coreboot: Option<CorebootConfig>,
    floating: Rc<RefCell<FloatingUart>>,
) -> BuiltProfile {
    let step_hook = Box::new(|ctx: &StepContext<'_>| -> StepAction {
        if ctx.insns >= FLOATING_BUDGET_INSNS {
            StepAction::Done
        } else {
            StepAction::Continue
        }
    });

    BuiltProfile {
        coreboot,
        use_board_serial: true,
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_| {
            let f = floating.borrow();
            let mut outcome = ProfileOutcome {
                metrics: vec![
                    ("floating_r", f.reads.to_string()),
                    ("floating_w", f.writes.to_string()),
                ],
                errors: Vec::new(),
            };
            if f.reads == 0 {
                outcome
                    .errors
                    .push("floating UART was never probed".to_owned());
            } else if f.reads > 100 || f.writes > 100 {
                outcome.errors.push(format!(
                    "floating UART was not disabled after detection (reads={}, writes={})",
                    f.reads, f.writes
                ));
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_absent_floating_io(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    let floating = Rc::new(RefCell::new(FloatingUart::default()));
    board
        .add_io(0x3f8..0x400, Box::new(SharedIo(Rc::clone(&floating))))
        .expect("COM1 PIO range free");
    finish_floating(board, None, floating)
}

fn build_absent_floating_mmio(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    let floating = Rc::new(RefCell::new(FloatingUart::default()));
    let base = u64::from(AMD_FCH_UART0_BASE);
    board
        .add_mmio(
            base..base + 0x100,
            Box::new(SharedMmio(Rc::clone(&floating))),
        )
        .expect("AMD FCH UART MMIO range free");
    let coreboot = CorebootConfig {
        serial: Some(CbSerial::amd_fch_mmio(AMD_FCH_UART0_BASE)),
        ..CorebootConfig::default()
    };
    finish_floating(board, Some(coreboot), floating)
}

fn build_ansi_split_and_bare_esc(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    mount_idle_uhci(&mut board, clock.clone());
    let mut cfg = StrictUartConfig::com1_16550a();
    cfg.char_time_ns = 5_000;
    let uart = Rc::new(RefCell::new(StrictUart::new(
        cfg,
        clock,
        Box::new(board.serial.clone()),
    )));
    board
        .add_io(0x3f8..0x400, Box::new(SharedIo(Rc::clone(&uart))))
        .expect("COM1 PIO range free");

    let uart_hook = Rc::clone(&uart);
    let mut phase: u8 = 0;
    let mut phase_marker_count: usize = 0;
    let mut boot_menu_count: usize = 0;
    let step_hook = Box::new(move |ctx: &StepContext<'_>| -> StepAction {
        match phase {
            0 if ctx.serial.contains("Enter: Boot") => {
                uart_hook
                    .borrow_mut()
                    .schedule_rx_byte(ctx.now_ns + 1_000_000, b's');
                phase = 1;
            }
            1 if ctx.serial.contains("Esc/Q: Back") => {
                // Phase 1 -> 2: Split CSI Down (ESC, +4ms, '[', +4ms, 'B').
                phase_marker_count = ctx.serial.count("Esc/Q: Back");
                uart_hook.borrow_mut().schedule_rx_bytes_spaced(
                    ctx.now_ns + 2_000_000,
                    4_000_000,
                    b"\x1b[B",
                );
                phase = 2;
            }
            2 if ctx.serial.count("Esc/Q: Back") > phase_marker_count => {
                // Phase 2 -> 3: Split SS3 Up (ESC, +4ms, 'O', +4ms, 'A').
                phase_marker_count = ctx.serial.count("Esc/Q: Back");
                uart_hook.borrow_mut().schedule_rx_bytes_spaced(
                    ctx.now_ns + 2_000_000,
                    4_000_000,
                    b"\x1bOA",
                );
                phase = 3;
            }
            3 if ctx.serial.count("Esc/Q: Back") > phase_marker_count => {
                // Phase 3 -> 4: Bare ESC (0x1b) followed by silence (>30ms timeout)
                // must return to main Boot Menu, and a subsequent 's' at +80ms must
                // not be swallowed and must re-enter Secure Boot.
                phase_marker_count = ctx.serial.count("Esc/Q: Back");
                boot_menu_count = ctx.serial.count("Enter: Boot");
                let mut u = uart_hook.borrow_mut();
                u.schedule_rx_byte(ctx.now_ns + 2_000_000, 0x1b);
                u.schedule_rx_byte(ctx.now_ns + 80_000_000, b's');
                phase = 4;
            }
            4 => {
                let exited_to_boot = ctx.serial.count("Enter: Boot") > boot_menu_count;
                let reentered_sb = ctx.serial.count("Esc/Q: Back") > phase_marker_count;
                if exited_to_boot && reentered_sb {
                    return StepAction::Done;
                }
            }
            _ => {}
        }
        StepAction::Continue
    });

    BuiltProfile {
        use_board_serial: true,
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_| ProfileOutcome {
            metrics: uart_metrics(&uart.borrow()),
            errors: Vec::new(),
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_ansi_stale_and_rx_errors(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    mount_idle_uhci(&mut board, clock.clone());
    let mut cfg = StrictUartConfig::com1_16550a();
    cfg.char_time_ns = 5_000;
    let uart = Rc::new(RefCell::new(StrictUart::new(
        cfg,
        clock,
        Box::new(board.serial.clone()),
    )));
    board
        .add_io(0x3f8..0x400, Box::new(SharedIo(Rc::clone(&uart))))
        .expect("COM1 PIO range free");

    let uart_hook = Rc::clone(&uart);
    let mut phase: u8 = 0;
    let mut phase_ns: u64 = 0;
    let mut boot_menu_count: usize = 0;
    let step_hook = Box::new(move |ctx: &StepContext<'_>| -> StepAction {
        match phase {
            0 if ctx.serial.contains("Enter: Boot") => {
                // Inject framing-error 's' and break 0x00: must be discarded.
                let mut u = uart_hook.borrow_mut();
                u.schedule_rx_error(ctx.now_ns + 1_000_000, b's', LSR_FE);
                u.schedule_rx_error(ctx.now_ns + 3_000_000, 0x00, LSR_BI);
                phase_ns = ctx.now_ns + 20_000_000;
                phase = 1;
            }
            1 if ctx.now_ns >= phase_ns => {
                if ctx.serial.contains("Esc/Q: Back") {
                    return StepAction::Fail(
                        "framing-error 's' byte was NOT discarded and triggered Secure Boot"
                            .to_owned(),
                    );
                }
                // Inject stale incomplete CSI ("ESC [") then pause 50ms (>30ms timeout),
                // then send 's'. The incomplete CSI must expire cleanly and 's' must work.
                let mut u = uart_hook.borrow_mut();
                u.schedule_rx_bytes_spaced(ctx.now_ns + 1_000_000, 2_000_000, b"\x1b[");
                u.schedule_rx_byte(ctx.now_ns + 55_000_000, b's');
                phase = 2;
            }
            2 if ctx.serial.contains("Esc/Q: Back") => {
                // Inside Secure Boot: inject a 24-byte burst (exceeds 16-byte RX FIFO,
                // triggering LSR.OE) followed by 'q' to exit back to Boot Menu.
                boot_menu_count = ctx.serial.count("Enter: Boot");
                let mut u = uart_hook.borrow_mut();
                u.schedule_rx(ctx.now_ns + 2_000_000, RxEvent::Burst(vec![b'x'; 24]));
                u.schedule_rx_byte(ctx.now_ns + 25_000_000, b'q');
                phase = 3;
            }
            3 if ctx.serial.count("Enter: Boot") > boot_menu_count => {
                return StepAction::Done;
            }
            _ => {}
        }
        StepAction::Continue
    });

    BuiltProfile {
        use_board_serial: true,
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_| {
            let u = uart.borrow();
            let s = u.stats();
            let mut outcome = ProfileOutcome {
                metrics: uart_metrics(&u),
                errors: Vec::new(),
            };
            if s.rx_error_bytes_popped < 2 {
                outcome.errors.push(format!(
                    "expected >= 2 error bytes popped from RX FIFO, got {}",
                    s.rx_error_bytes_popped
                ));
            }
            if s.rx_overruns == 0 {
                outcome
                    .errors
                    .push("expected RX FIFO overrun count > 0, got 0".to_owned());
            }
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "com1-io-backpressure-quirks",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "[CrabEFI] Serial initialized",
            "Serial: type=I/O, base=0x3f8",
            "No bootable",
        ]),
        needs_esp: false,
        build: build_com1_backpressure,
    },
    Profile {
        name: "amd-fch-mmio-stride32",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "[CrabEFI] MMIO serial initialized",
            "Serial: type=MMIO, base=0xfedc9000",
            "Esc/Q: Back",
        ]),
        needs_esp: false,
        build: build_amd_fch_mmio,
    },
    Profile {
        name: "absent-floating-io-uart",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[]).with_max_instructions(FLOATING_BUDGET_INSNS + 8_192),
        needs_esp: false,
        build: build_absent_floating_io,
    },
    Profile {
        name: "absent-floating-mmio-uart",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[]).with_max_instructions(FLOATING_BUDGET_INSNS + 8_192),
        needs_esp: false,
        build: build_absent_floating_mmio,
    },
    Profile {
        name: "ansi-split-and-bare-esc",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["Esc/Q: Back"]),
        needs_esp: false,
        build: build_ansi_split_and_bare_esc,
    },
    Profile {
        name: "ansi-stale-and-rx-errors",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["Esc/Q: Back"]),
        needs_esp: false,
        build: build_ansi_stale_and_rx_errors,
    },
];
