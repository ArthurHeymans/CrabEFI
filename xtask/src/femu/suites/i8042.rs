//! Strict PS/2 / i8042 KBC + Synaptics Touchpad validation suite running CrabEFI in `femu`.

use std::cell::RefCell;
use std::rc::Rc;

use femu_bus::Clock;
use femu_pc::coreboot::{CbFramebuffer, CorebootConfig};
use femu_pc::i8042::{AuxDeviceKind, AuxFaults, I8042, I8042Config, SynapticsConfig, set2};
use femu_pc::test_board::TestBoard;

use crate::femu::{
    Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, SharedIo, StepAction,
    StepContext, Suite,
};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const MAX_INSTRUCTIONS: u64 = 160_000_000;
const FB_ADDR: u64 = 0x0700_0000;

pub(crate) const SUITE: Suite = Suite {
    name: "i8042",
    description: "PS/2 KBC timing/resend quirks, ChromeEC AUX inhibit, IntelliMouse, and Synaptics",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

#[derive(Clone, Copy)]
enum Scenario {
    /// Text menu: wait for boot menu, inject Pause/Break + extended arrows + CapsLock + `'s'`,
    /// verify Secure Boot menu transition (`Esc/Q: Back`).
    KbdSecureBootMenu,
    /// Text menu: persistent keyboard init failure — verify boot reaches menu without hanging.
    KbdPersistentFailure,
    /// Graphical UI (`--features ui` + framebuffer): wait for AUX init / graphical menu, inject
    /// device-specific pointer packets + `'s'` or verify AUX state & keyboard restoration.
    UiPointerAndKbd {
        inject_standard_mouse: bool,
        inject_intellimouse: bool,
        inject_synaptics: bool,
        inject_early_aux_before_bat: bool,
        expect_aux_inhibited: bool,
    },
}

fn build_i8042_profile(
    clock: Clock,
    with_fb: bool,
    config: I8042Config,
    scenario: Scenario,
    check_fn: fn(&I8042, &mut Vec<String>),
) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let irq1 = board.irq_line(1);
    let irq12 = board.irq_line(12);
    let kbc = Rc::new(RefCell::new(I8042::with_config(irq1, irq12, clock, config)));
    board
        .add_io(0x60..0x65, Box::new(SharedIo(Rc::clone(&kbc))))
        .expect("i8042 PIO range free");

    let fb = if with_fb {
        CbFramebuffer::xrgb32(FB_ADDR, 640, 480)
    } else {
        // 320x240 keeps CrabEFI in the interactive text no-media menu (`no_media_text`)
        // without triggering full graphical rendering.
        CbFramebuffer::xrgb32(FB_ADDR, 320, 240)
    };
    let coreboot = CorebootConfig {
        framebuffer: Some(fb),
        ..CorebootConfig::default()
    };

    let kbc_hook = Rc::clone(&kbc);
    let mut phase: u8 = 0;
    let mut phase_insns: u64 = 0;
    let mut early_aux_sent = false;
    let step_hook = Box::new(move |ctx: &StepContext<'_>| -> StepAction {
        match scenario {
            Scenario::KbdSecureBootMenu => match phase {
                0 if ctx.serial.contains("No bootable") || ctx.serial.contains("Enter: Boot") => {
                    if phase_insns == 0 {
                        phase_insns = ctx.insns;
                    } else if ctx.insns - phase_insns >= 100_000
                        && ctx.serial.contains("PS/2 keyboard initialized")
                    {
                        // Exercise Pause/Break (0xE1), extended nav keys (0xE0), CapsLock, then 's'.
                        let mut k = kbc_hook.borrow_mut();
                        let _ = k.inject_pause_break();
                        let _ = k.inject_kbd_extended_key(set2::DOWN);
                        let _ = k.inject_kbd_extended_key(set2::UP);
                        let _ = k.inject_kbd_key(set2::CAPS_LOCK);
                        let _ = k.inject_kbd_key(set2::KEY_S);
                        phase = 1;
                        phase_insns = ctx.insns;
                    }
                }
                1 => {
                    if ctx.serial.contains("Esc/Q: Back") {
                        return StepAction::Done;
                    }
                    if ctx.insns - phase_insns >= 8_000_000 {
                        return StepAction::Fail(
                            "timed out waiting for Secure Boot menu transition".to_owned(),
                        );
                    }
                }
                _ => {}
            },
            Scenario::KbdPersistentFailure => {
                if ctx.serial.contains("No bootable") && ctx.serial.contains("Failed to configure")
                {
                    return StepAction::Done;
                }
            }
            Scenario::UiPointerAndKbd {
                inject_standard_mouse,
                inject_intellimouse,
                inject_synaptics,
                inject_early_aux_before_bat,
                expect_aux_inhibited,
            } => {
                if inject_early_aux_before_bat && !early_aux_sent {
                    let mut k = kbc_hook.borrow_mut();
                    if k.kbd_resets_received() > 0 {
                        // Inject spurious AUX byte while keyboard BAT is still in flight.
                        k.inject_raw_aux_byte(0x08);
                        early_aux_sent = true;
                    }
                }
                match phase {
                    0 if ctx.serial.contains("No bootable media")
                        || ctx.serial.contains("Showing graphical boot menu")
                        || ctx.serial.contains("Showing boot menu") =>
                    {
                        if phase_insns == 0 {
                            phase_insns = ctx.insns;
                        } else if ctx.insns - phase_insns >= 400_000
                            && ctx.serial.contains("PS/2 keyboard initialized")
                            && (expect_aux_inhibited
                                || ctx.serial.contains("PS/2 mouse initialized"))
                        {
                            let mut k = kbc_hook.borrow_mut();
                            if inject_standard_mouse {
                                // Move + quick click (press then release between polls).
                                k.aux_mut().push_relative_packet(0x00, 12, -8, 0);
                                k.aux_mut().push_relative_packet(0x01, 0, 0, 0);
                                k.aux_mut().push_relative_packet(0x00, 0, 0, 0);
                            } else if inject_intellimouse {
                                k.aux_mut().push_relative_packet(0x00, 10, 5, -1);
                                k.aux_mut().push_relative_packet(0x01, 0, 0, 1);
                                k.aux_mut().push_relative_packet(0x00, 0, 0, 0);
                            } else if inject_synaptics {
                                // Touchpad contact + motion + ClickPad press, plus TrackPoint PT packet.
                                k.aux_mut()
                                    .push_synaptics_abs(1800, 1600, 60, false, false, false);
                                k.aux_mut()
                                    .push_synaptics_abs(1960, 1520, 60, false, false, true);
                                k.aux_mut()
                                    .push_synaptics_abs(1960, 1520, 0, false, false, false);
                                k.aux_mut().push_synaptics_passthrough(0x01, 6, -4);
                                k.aux_mut().push_synaptics_passthrough(0x00, 2, 0);
                            }
                            if expect_aux_inhibited || k.kbd_scanning_enabled() {
                                let _ = k.inject_kbd_extended_key(set2::DOWN);
                                let _ = k.inject_kbd_key(set2::KEY_S);
                            }
                            phase = 1;
                            phase_insns = ctx.insns;
                        }
                    }
                    1 => {
                        let aux_done =
                            (!inject_standard_mouse && !inject_intellimouse && !inject_synaptics)
                                || kbc_hook.borrow().aux_bytes_delivered() >= 6;
                        if aux_done && ctx.insns - phase_insns >= 600_000 {
                            return StepAction::Done;
                        }
                        if ctx.insns - phase_insns >= 10_000_000 {
                            return StepAction::Fail(
                                "timed out waiting for pointer/keyboard delivery".to_owned(),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        StepAction::Continue
    });

    BuiltProfile {
        coreboot: Some(coreboot),
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_| {
            let k = kbc.borrow();
            let mut outcome = ProfileOutcome {
                metrics: vec![
                    ("kbd_rx", k.kbd_bytes_delivered().to_string()),
                    ("aux_rx", k.aux_bytes_delivered().to_string()),
                ],
                errors: Vec::new(),
            };
            check_fn(&k, &mut outcome.errors);
            outcome
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_delayed_bat_ui(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 50_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(400_000_000),
        spurious_init_bytes: vec![(false, 0xfa), (true, 0x00), (false, 0xff)],
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        false,
        config,
        Scenario::KbdSecureBootMenu,
        |k, errs| {
            if !k.kbd_scanning_enabled() {
                errs.push("keyboard scanning should be enabled".to_owned());
            }
            if k.kbd_scancode_set() != 2 {
                errs.push(format!(
                    "expected scancode set 2, got {}",
                    k.kbd_scancode_set()
                ));
            }
        },
    )
}

fn build_resend_transient(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 25_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(10_000_000),
        kbd_resend_reset: 2,
        kbd_resend_scan_set: 1,
        kbd_resend_enable: 1,
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        false,
        config,
        Scenario::KbdSecureBootMenu,
        |k, errs| {
            if k.kbd_resends_sent() < 4 {
                errs.push(format!(
                    "expected >= 4 keyboard resends, got {}",
                    k.kbd_resends_sent()
                ));
            }
            if !k.kbd_scanning_enabled() {
                errs.push("keyboard scanning should be enabled after resend recovery".to_owned());
            }
        },
    )
}

fn build_resend_persistent(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 10_000,
        bat_delay_ns: Some(5_000_000),
        kbd_resend_scan_set: u32::MAX,
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        false,
        config,
        Scenario::KbdPersistentFailure,
        |k, errs| {
            if k.kbd_resends_sent() < 3 {
                errs.push(format!(
                    "expected >= 3 resends on persistent failure, got {}",
                    k.kbd_resends_sent()
                ));
            }
        },
    )
}

fn build_flaky_aux_chromeec(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 25_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(5_000_000),
        aux_port_test_result: Some(0x01), // AUX clock stuck low
        chromeec_inhibit_clears_scanning: true,
        spurious_init_bytes: vec![(true, 0x08), (true, 0x00)],
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        true,
        config,
        Scenario::UiPointerAndKbd {
            inject_standard_mouse: false,
            inject_intellimouse: false,
            inject_synaptics: false,
            inject_early_aux_before_bat: false,
            expect_aux_inhibited: true,
        },
        |k, errs| {
            let cmd = k.command_byte();
            if cmd & 0x20 == 0 {
                errs.push(format!(
                    "AUX should be inhibited after port test failure (config={cmd:#04x})"
                ));
            }
            if cmd & 0x10 != 0 {
                errs.push(format!(
                    "keyboard clock should be restored after AUX failure (config={cmd:#04x})"
                ));
            }
            if !k.kbd_scanning_enabled() {
                errs.push(
                    "keyboard scanning should be restored via 0xF4 after ChromeEC 0xAD inhibit"
                        .to_owned(),
                );
            }
        },
    )
}

fn build_standard_mouse(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 20_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(5_000_000),
        chromeec_inhibit_clears_scanning: true,
        aux_leak_bytes_on_enable: vec![0x08, 0x01, 0x00],
        aux_device: AuxDeviceKind::StandardMouse,
        aux_faults: AuxFaults {
            resend_count: 1,
            ..Default::default()
        },
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        true,
        config,
        Scenario::UiPointerAndKbd {
            inject_standard_mouse: true,
            inject_intellimouse: false,
            inject_synaptics: false,
            inject_early_aux_before_bat: false,
            expect_aux_inhibited: false,
        },
        |k, errs| {
            if !k.aux().reporting_enabled() {
                errs.push("standard PS/2 mouse reporting should be enabled".to_owned());
            }
            if k.aux().packets_emitted == 0 {
                errs.push("expected standard PS/2 mouse packets to be emitted".to_owned());
            }
            if !k.kbd_scanning_enabled() {
                errs.push("keyboard scanning should remain enabled after AUX init".to_owned());
            }
        },
    )
}

fn build_intellimouse_wheel(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 20_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(5_000_000),
        aux_device: AuxDeviceKind::IntelliMouse {
            start_in_wheel_mode: false,
        },
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        true,
        config,
        Scenario::UiPointerAndKbd {
            inject_standard_mouse: false,
            inject_intellimouse: true,
            inject_synaptics: false,
            inject_early_aux_before_bat: false,
            expect_aux_inhibited: false,
        },
        |k, errs| {
            if k.aux().device_id() != 0x03 {
                errs.push(format!(
                    "expected IntelliMouse device ID 0x03, got {:#04x}",
                    k.aux().device_id()
                ));
            }
            if !k.aux().reporting_enabled() {
                errs.push("IntelliMouse reporting should be enabled".to_owned());
            }
            if k.aux().packets_emitted == 0 {
                errs.push("expected IntelliMouse 4-byte wheel packets to be emitted".to_owned());
            }
        },
    )
}

fn build_synaptics_passthrough_clickpad(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 20_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(5_000_000),
        chromeec_inhibit_clears_scanning: true,
        aux_device: AuxDeviceKind::Synaptics(SynapticsConfig {
            major: 8,
            minor: 1,
            ext_cap_requests: 4,
            has_passthrough: true,
            clickpad: true,
        }),
        aux_faults: AuxFaults {
            resend_count: 1,
            ..Default::default()
        },
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        true,
        config,
        Scenario::UiPointerAndKbd {
            inject_standard_mouse: false,
            inject_intellimouse: false,
            inject_synaptics: true,
            inject_early_aux_before_bat: false,
            expect_aux_inhibited: false,
        },
        |k, errs| {
            let aux = k.aux();
            if !aux.is_synaptics_absolute() {
                errs.push("Synaptics touchpad should be in absolute mode".to_owned());
            }
            if !aux.is_passthrough_enabled() {
                errs.push("Synaptics TrackPoint pass-through should be enabled".to_owned());
            }
            if aux.pt_packets_emitted == 0 {
                errs.push("expected TrackPoint pass-through packets to be emitted".to_owned());
            }
            if !k.kbd_scanning_enabled() {
                errs.push(
                    "keyboard scanning should remain enabled after Synaptics init".to_owned(),
                );
            }
        },
    )
}

fn build_delayed_bat_synaptics(clock: Clock, _esp: &[u8]) -> BuiltProfile {
    let config = I8042Config {
        ibf_drain_ns: 20_000,
        self_test_resets_config: true,
        bat_delay_ns: Some(300_000_000),
        aux_device: AuxDeviceKind::Synaptics(SynapticsConfig {
            major: 8,
            minor: 1,
            ext_cap_requests: 4,
            has_passthrough: true,
            clickpad: false,
        }),
        strict_violations: true,
        ..Default::default()
    };
    build_i8042_profile(
        clock,
        true,
        config,
        Scenario::UiPointerAndKbd {
            inject_standard_mouse: false,
            inject_intellimouse: false,
            inject_synaptics: true,
            inject_early_aux_before_bat: true,
            expect_aux_inhibited: false,
        },
        |_, _| {},
    )
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "kbd-delayed-bat-ui",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["PS/2 keyboard initialized", "Esc/Q: Back"])
            .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_delayed_bat_ui,
    },
    Profile {
        name: "kbd-resend-transient",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["PS/2 keyboard initialized", "Esc/Q: Back"])
            .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_resend_transient,
    },
    Profile {
        name: "kbd-resend-persistent",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["Failed to configure PS/2 keyboard scanning", "No bootable"])
            .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_resend_persistent,
    },
    Profile {
        name: "aux-flaky-chromeec-restore",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["PS/2 keyboard initialized", "Mouse cursor initialized"])
            .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_flaky_aux_chromeec,
    },
    Profile {
        name: "aux-noisy-standard-mouse",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "PS/2 keyboard initialized",
            "PS/2 mouse initialized (protocol: Standard)",
        ])
        .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_standard_mouse,
    },
    Profile {
        name: "aux-intellimouse-wheel",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "PS/2 keyboard initialized",
            "PS/2 mouse initialized (protocol: IntelliMouse)",
        ])
        .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_intellimouse_wheel,
    },
    Profile {
        name: "aux-synaptics-passthrough-clickpad",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "PS/2 keyboard initialized",
            "Synaptics touchpad detected",
            "pass-through=true clickpad=true",
            "Synaptics absolute mode enabled",
            "PS/2 mouse initialized (protocol: SynapticsAbsolute)",
        ])
        .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_synaptics_passthrough_clickpad,
    },
    Profile {
        name: "aux-delayed-bat-synaptics",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "PS/2 keyboard initialized",
            "Synaptics touchpad detected",
            "pass-through=true clickpad=false",
            "Synaptics absolute mode enabled",
            "PS/2 mouse initialized (protocol: SynapticsAbsolute)",
        ])
        .with_max_instructions(MAX_INSTRUCTIONS),
        needs_esp: false,
        build: build_delayed_bat_synaptics,
    },
];
