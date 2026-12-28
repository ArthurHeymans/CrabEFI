//! Strict USB host controller validation suite running CrabEFI in `femu`.

use std::cell::Cell;
use std::rc::Rc;

use femu_bus::Clock;
use femu_pc::test_board::TestBoard;
use femu_pci::{Bdf, StrictFunctionConfig};
use femu_usb::{
    EhciConfig, EhciController, FaultEvent, HidKeyboard, HidMouse, Hub, HubKind, KeyboardProfile,
    KeyboardReportMode, MassStorage, MouseProfile, MouseReportMode, OhciController, PortOwner,
    PortPath, SharedBus, StorageFaults, UhciController, UsbBus, UsbSpeed, XhciConfig,
    XhciController,
};

use crate::femu::{
    Build, BuiltProfile, Expect, Milestone, MilestoneSettle, Profile, ProfileOutcome, StepAction,
    StepContext, Suite,
};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const BOOT_MENU_SETTLE_INSNS: u64 = 200_000;

pub(crate) const SUITE: Suite = Suite {
    name: "usb",
    description: "xHCI, EHCI, OHCI, UHCI, hubs, HID input, MSC quirks, and ExitBootServices quiesce",
    build: Build::Default,
    efi_app: None,
    profiles: PROFILES,
};

struct InputCheck {
    bus: SharedBus,
    kbd_path: PortPath,
    expect_led: bool,
    led_reports: Rc<Cell<u64>>,
    last_led_mask: Rc<Cell<u8>>,
    /// Set when the menu is up, before the first key.
    late_completion: Option<Rc<Cell<bool>>>,
}

fn non_zero_disk() -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk
}

fn add_bridge(board: &mut TestBoard, bdf: Bdf, secondary_bus: u8, subordinate_bus: u8) {
    board.pci.add_bridge(
        bdf,
        secondary_bus,
        subordinate_bus,
        0xe000_0000,
        0xefff_ffff,
        StrictFunctionConfig::default(),
    );
}

fn finish_boot_menu(
    board: TestBoard,
    msc_reads: Option<Rc<Cell<u64>>>,
    kbd_delivered: Option<Rc<Cell<u64>>>,
) -> BuiltProfile {
    let settle = kbd_delivered.as_ref().map(|counter| {
        let counter = Rc::clone(counter);
        MilestoneSettle {
            max_instructions: BOOT_MENU_SETTLE_INSNS,
            ready: Box::new(move || counter.get() > 0),
        }
    });
    BuiltProfile {
        milestone_settle: settle,
        check: Some(Box::new(move |_| {
            usb_outcome(msc_reads, kbd_delivered, None)
        })),
        ..BuiltProfile::new(board)
    }
}

fn finish_handoff(board: TestBoard, msc_reads: Rc<Cell<u64>>) -> BuiltProfile {
    BuiltProfile {
        check: Some(Box::new(move |_| usb_outcome(Some(msc_reads), None, None))),
        ..BuiltProfile::new(board)
    }
}

fn finish_input(board: TestBoard, kbd_delivered: Rc<Cell<u64>>, input: InputCheck) -> BuiltProfile {
    let led_reports_hook = Rc::clone(&input.led_reports);
    let bus = input.bus.clone();
    let kbd_path = input.kbd_path.clone();
    let expect_led = input.expect_led;
    let late_completion = input.late_completion.clone();

    let mut phase: u8 = 0; // 0=waiting for menu, 1=caps lock injected, 2='s' injected
    let mut phase_insns: u64 = 0;
    let step_hook = Box::new(move |ctx: &StepContext<'_>| -> StepAction {
        match phase {
            0 if ctx.serial.contains("No bootable") || ctx.serial.contains("Enter: Boot") => {
                // Let CrabEFI poll & NAK a few times first, then inject Caps Lock or 's'.
                if phase_insns == 0 {
                    phase_insns = ctx.insns;
                    if let Some(late) = &late_completion {
                        late.set(true);
                    }
                } else if ctx.insns - phase_insns >= 150_000 {
                    if expect_led {
                        bus.borrow_mut().inject_key(&kbd_path, 0, 0x39); // Caps Lock
                        phase = 1;
                        phase_insns = ctx.insns;
                    } else {
                        bus.borrow_mut().inject_key(&kbd_path, 0, 0x16); // 's'
                        phase = 2;
                        phase_insns = ctx.insns;
                    }
                }
                StepAction::Continue
            }
            1 => {
                if led_reports_hook.get() > 0 || ctx.insns - phase_insns >= 600_000 {
                    bus.borrow_mut().inject_key(&kbd_path, 0, 0x16); // 's'
                    phase = 2;
                    phase_insns = ctx.insns;
                }
                StepAction::Continue
            }
            2 => {
                if ctx.serial.contains("Esc/Q: Back") {
                    StepAction::Done
                } else if ctx.insns - phase_insns >= 4_000_000 {
                    StepAction::Fail("timed out waiting for Secure Boot menu transition".to_owned())
                } else {
                    StepAction::Continue
                }
            }
            _ => StepAction::Continue,
        }
    });

    BuiltProfile {
        step_hook: Some(step_hook),
        check: Some(Box::new(move |_| {
            usb_outcome(None, Some(kbd_delivered), Some(&input))
        })),
        ..BuiltProfile::new(board)
    }
}

fn usb_outcome(
    msc_reads: Option<Rc<Cell<u64>>>,
    kbd_delivered: Option<Rc<Cell<u64>>>,
    input: Option<&InputCheck>,
) -> ProfileOutcome {
    let mut outcome = ProfileOutcome::default();
    let reads = msc_reads.as_ref().map_or(0, |c| c.get());
    let kbd_reports = kbd_delivered.as_ref().map_or(0, |c| c.get());
    outcome.metrics.push(("reads", reads.to_string()));
    outcome.metrics.push(("kbd", kbd_reports.to_string()));

    if msc_reads.is_some() && reads == 0 {
        outcome
            .errors
            .push("MASS STORAGE: expected reads > 0, got 0".to_owned());
    }
    if kbd_delivered.is_some() && kbd_reports == 0 {
        outcome
            .errors
            .push("HID KEYBOARD: expected kbd > 0, got 0".to_owned());
    }
    if let Some(ic) = input
        && ic.expect_led
    {
        let count = ic.led_reports.get();
        let mask = ic.last_led_mask.get();
        outcome.metrics.push(("led", count.to_string()));
        if count == 0 || (mask & 0x02) == 0 {
            outcome.errors.push(format!(
                "HID LED SET_REPORT: expected Caps Lock LED (bit 1), got reports={count} mask={mask:#x}"
            ));
        }
    }
    outcome
}

/// Intel 6/7-series PCH EHCI with PPC=1 and integrated HS Multi-TT RMH hub.
fn build_ehci_intel_rmh(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let ehci = EhciController::new(EhciConfig::intel_pch(4), clock);
    let mut rmh = Hub::new(HubKind::HighSpeedMultiTt, 4);
    let mut kbd = HidKeyboard::new(KeyboardProfile::default());
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    let msc = MassStorage::new(UsbSpeed::High, non_zero_disk());
    let msc_reads = msc.reads_counter();
    rmh.port_mut(1).unwrap().attach(Box::new(kbd));
    rmh.port_mut(2).unwrap().attach(Box::new(msc));
    ehci.bus
        .borrow_mut()
        .attach(&PortPath::root(1), Box::new(rmh))
        .unwrap();
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// Intel 7/8-series PCH: xHCI + EHCI sharing one physical port bank (initially owned by EHCI).
fn build_xhci_intel_pch(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let shared = UsbBus::new_shared(8, true, PortOwner::Ehci);
    let mut hub = Hub::new(HubKind::HighSpeedMultiTt, 4);
    let mut kbd = HidKeyboard::new(KeyboardProfile::default());
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    let msc = MassStorage::new(UsbSpeed::High, non_zero_disk());
    let msc_reads = msc.reads_counter();
    hub.port_mut(1).unwrap().attach(Box::new(kbd));
    hub.port_mut(2).unwrap().attach(Box::new(msc));
    shared
        .borrow_mut()
        .attach(&PortPath::root(1), Box::new(hub))
        .unwrap();

    let xhci =
        XhciController::with_shared_bus(XhciConfig::intel_pch(4, 4), clock.clone(), shared.clone());
    let ehci = EhciController::with_shared_bus(EhciConfig::intel_pch(4), clock, shared);
    board.pci.add_endpoint(Bdf::new(0, 0x14, 0), Box::new(xhci));
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// AMD Phoenix/Zen FCH xHCI (CSZ=1 64-byte contexts) + composite HID + SuperSpeed MSC w/ UA.
fn build_xhci_amd_fch(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        failing_extra_interface: true,
        ..KeyboardProfile::default()
    });
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    let mut msc = MassStorage::new(UsbSpeed::Super, non_zero_disk());
    msc.faults.unit_attention_count = 1;
    let msc_reads = msc.reads_counter();
    {
        let mut bus = xhci.bus.borrow_mut();
        bus.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
        bus.attach(&PortPath::root(5), Box::new(msc)).unwrap();
    }
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// External PCIe Renesas uPD720201 behind a Type-1 PCIe bridge on bus 1.
fn build_xhci_pcie_external(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    add_bridge(&mut board, Bdf::new(0, 0x1c, 0), 1, 1);
    let xhci = XhciController::new(XhciConfig::renesas_upd720201(2, 2), clock);
    let mut kbd = HidKeyboard::new(KeyboardProfile::default());
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    let msc = MassStorage::new(UsbSpeed::Super, non_zero_disk());
    let msc_reads = msc.reads_counter();
    {
        let mut bus = xhci.bus.borrow_mut();
        bus.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
        bus.attach(&PortPath::root(3), Box::new(msc)).unwrap();
    }
    board.pci.add_endpoint(Bdf::new(1, 0x00, 0), Box::new(xhci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// External PCIe ASMedia ASM2142 + VIA VL805 behind a bridge: late hotplug + report-protocol fallback.
fn build_xhci_asmedia_via_faults(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    add_bridge(&mut board, Bdf::new(0, 0x1c, 0), 1, 1);
    add_bridge(&mut board, Bdf::new(0, 0x1c, 1), 2, 2);
    let asm = XhciController::new(XhciConfig::asmedia_asm2142(2, 2), clock.clone());
    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        stall_boot_protocol: true,
        ..KeyboardProfile::default()
    });
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    asm.bus.borrow_mut().script_mut().schedule(
        50_000_000,
        FaultEvent::Attach {
            path: PortPath::root(1),
            device: Box::new(kbd),
        },
    );
    let via = XhciController::new(XhciConfig::via_vl805(2, 2), clock);
    let mut msc = MassStorage::new(UsbSpeed::Super, non_zero_disk());
    msc.faults.unit_attention_count = 1;
    let msc_reads = msc.reads_counter();
    via.bus
        .borrow_mut()
        .attach(&PortPath::root(3), Box::new(msc))
        .unwrap();
    board.pci.add_endpoint(Bdf::new(1, 0x00, 0), Box::new(asm));
    board.pci.add_endpoint(Bdf::new(2, 0x00, 0), Box::new(via));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// AMD FCH EHCI + OHCI companion sharing one physical port bank.
fn build_amd_ehci_ohci_companion(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let shared = UsbBus::new_shared(4, false, PortOwner::Companion(0));
    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        ..KeyboardProfile::default()
    });
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    let msc = MassStorage::new(UsbSpeed::High, non_zero_disk());
    let msc_reads = msc.reads_counter();
    {
        let mut bus = shared.borrow_mut();
        bus.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
        bus.attach(&PortPath::root(2), Box::new(msc)).unwrap();
    }
    let ehci =
        EhciController::with_shared_bus(EhciConfig::amd_fch(4, 1), clock.clone(), shared.clone());
    let ohci = OhciController::amd_fch_companion(4, clock, shared, 0, 0);
    board.pci.add_endpoint(Bdf::new(0, 0x12, 2), Box::new(ehci));
    board.pci.add_endpoint(Bdf::new(0, 0x12, 0), Box::new(ohci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// Intel ICH9 EHCI + UHCI companion sharing one physical port bank.
fn build_ich9_ehci_uhci_companion(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let shared = UsbBus::new_shared(2, false, PortOwner::Companion(0));
    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        ..KeyboardProfile::default()
    });
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();
    let msc = MassStorage::new(UsbSpeed::High, non_zero_disk());
    let msc_reads = msc.reads_counter();
    {
        let mut bus = shared.borrow_mut();
        bus.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
        bus.attach(&PortPath::root(2), Box::new(msc)).unwrap();
    }
    let ehci = EhciController::with_shared_bus(
        EhciConfig::intel_ich9(2, 1),
        clock.clone(),
        shared.clone(),
    );
    let uhci = UhciController::intel_ich9_companion(clock, shared, 0, 0);
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 7), Box::new(ehci));
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(uhci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// Active-fault xHCI profile: BOT STALL + BABBLE + UNIT_ATTENTION recovery,
/// failing hub port-control requests (hub parking), and USB2->USB3 port migration.
fn build_xhci_active_faults(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let mut msc = MassStorage::new(UsbSpeed::Super, non_zero_disk());
    msc.faults.unit_attention_count = 1;
    msc.faults.stall_bulk_in_count = 1;
    msc.faults.babble_bulk_in_count = 1;
    let msc_reads = msc.reads_counter();

    let mut flaky_hub = Hub::new(HubKind::HighSpeedSingleTt, 4);
    flaky_hub.fail_port_control_count = 20;

    let mut kbd = HidKeyboard::new(KeyboardProfile::default());
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();

    {
        let mut bus = xhci.bus.borrow_mut();
        bus.attach(&PortPath::root(1), Box::new(flaky_hub)).unwrap();
        bus.attach(&PortPath::root(2), Box::new(kbd)).unwrap();
        bus.attach(&PortPath::root(5), Box::new(msc)).unwrap();
        // Migrate keyboard from port 2 to port 3 at 40 ms to exercise hot-unplug + re-attach.
        bus.script_mut().schedule(
            40_000_000,
            FaultEvent::PortMigrate {
                from: PortPath::root(2),
                to: PortPath::root(3),
                reattach_delay_ns: 20_000_000,
            },
        );
    }
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// End-to-end xHCI + EHCI boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_xhci_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let shared = UsbBus::new_shared(8, true, PortOwner::Ehci);
    let msc = MassStorage::new(UsbSpeed::Super, esp_disk.to_vec());
    let msc_reads = msc.reads_counter();
    shared
        .borrow_mut()
        .attach(&PortPath::root(5), Box::new(msc))
        .unwrap();
    let xhci =
        XhciController::with_shared_bus(XhciConfig::intel_pch(4, 4), clock.clone(), shared.clone());
    let ehci = EhciController::with_shared_bus(EhciConfig::intel_pch(4), clock, shared);
    board.pci.add_endpoint(Bdf::new(0, 0x14, 0), Box::new(xhci));
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    finish_handoff(board, msc_reads)
}

/// End-to-end EHCI + RMH hub + UHCI boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_ehci_rmh_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let ehci = EhciController::new(EhciConfig::intel_pch(4), clock.clone());
    let mut rmh = Hub::new(HubKind::HighSpeedMultiTt, 4);
    let msc = MassStorage::new(UsbSpeed::High, esp_disk.to_vec());
    let msc_reads = msc.reads_counter();
    rmh.port_mut(1)
        .unwrap()
        .attach(Box::new(HidKeyboard::new(KeyboardProfile::default())));
    rmh.port_mut(2).unwrap().attach(Box::new(msc));
    ehci.bus
        .borrow_mut()
        .attach(&PortPath::root(1), Box::new(rmh))
        .unwrap();
    let uhci = UhciController::intel_ich9(clock);
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    board.pci.add_endpoint(Bdf::new(0, 0x1a, 0), Box::new(uhci));
    finish_handoff(board, msc_reads)
}

/// End-to-end AMD FCH EHCI + OHCI companion boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_amd_ehci_ohci_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let shared = UsbBus::new_shared(4, false, PortOwner::Companion(0));
    let kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        ..KeyboardProfile::default()
    });
    let msc = MassStorage::new(UsbSpeed::High, esp_disk.to_vec());
    let msc_reads = msc.reads_counter();
    {
        let mut bus = shared.borrow_mut();
        bus.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
        bus.attach(&PortPath::root(2), Box::new(msc)).unwrap();
    }
    let ehci =
        EhciController::with_shared_bus(EhciConfig::amd_fch(4, 1), clock.clone(), shared.clone());
    let ohci = OhciController::amd_fch_companion(4, clock, shared, 0, 0);
    board.pci.add_endpoint(Bdf::new(0, 0x12, 2), Box::new(ehci));
    board.pci.add_endpoint(Bdf::new(0, 0x12, 0), Box::new(ohci));
    finish_handoff(board, msc_reads)
}

/// Linux xHCI + USB core + usb-storage quirk gauntlet:
/// - xHCI: MaxScratchpad=4 (DCBAA[0] check), XHCI_SPURIOUS_SUCCESS, USBLEGSUP BIOS_OWNED, AC64=0
/// - HID: Full-Speed bMaxPacketSize0=8, SET_IDLE STALL, SET_PROTOCOL(Boot) STALL, connect bounce
/// - MSC: non-zero interface (if=1, ep 0x83/0x04), GET_MAX_LUN STALL, US_FL_NO_WP_DETECT
///   (MODE SENSE fail), delayed NOT_READY (2x 0x02), READ(10) PHASE_ERROR, and short-read cap (2 sectors)
fn build_xhci_linux_quirks(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let mut cfg = XhciConfig::amd_fch(4, 4);
    cfg.max_scratchpad = 4;
    cfg.short_tx_reports_success = true;
    cfg.bios_owned_handoff = true;
    cfg.ac64 = false;
    let xhci = XhciController::new(cfg, clock);

    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        stall_boot_protocol: true,
        stall_set_idle: true,
        ep0_mps_override: Some(8),
        ..KeyboardProfile::default()
    });
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();

    let mut msc = MassStorage::new(UsbSpeed::Super, non_zero_disk());
    msc.faults.non_zero_interface = true;
    msc.faults.stall_get_max_lun = true;
    msc.faults.fail_mode_sense = true;
    msc.faults.not_ready_count = 2;
    msc.faults.phase_error_on_read_count = 1;
    msc.faults.max_read_sectors = Some(2);
    let msc_reads = msc.reads_counter();

    {
        let mut bus = xhci.bus.borrow_mut();
        // Connect bounce on port 1: attach @ 10 ms, detach @ 25 ms, re-attach @ 45 ms.
        bus.script_mut().schedule(
            10_000_000,
            FaultEvent::Attach {
                path: PortPath::root(1),
                device: Box::new(HidKeyboard::new(KeyboardProfile::default())),
            },
        );
        bus.script_mut().schedule(
            25_000_000,
            FaultEvent::Detach {
                path: PortPath::root(1),
            },
        );
        bus.script_mut().schedule(
            45_000_000,
            FaultEvent::Attach {
                path: PortPath::root(1),
                device: Box::new(kbd),
            },
        );
        bus.attach(&PortPath::root(5), Box::new(msc)).unwrap();
    }
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// Linux EHCI + RMH + usb-storage quirk gauntlet:
/// Full-Speed bMaxPacketSize0=8 + SET_IDLE STALL keyboard and unusual_devs MSC behind an RMH hub.
fn build_ehci_linux_quirks(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let ehci = EhciController::new(EhciConfig::intel_pch(4), clock);
    let mut rmh = Hub::new(HubKind::HighSpeedMultiTt, 4);

    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        stall_set_idle: true,
        ep0_mps_override: Some(8),
        ..KeyboardProfile::default()
    });
    kbd.push_key(0, 0x0b);
    let kbd_delivered = kbd.delivered_counter();

    let mut msc = MassStorage::new(UsbSpeed::High, non_zero_disk());
    msc.faults.non_zero_interface = true;
    msc.faults.stall_get_max_lun = true;
    msc.faults.fail_mode_sense = true;
    msc.faults.not_ready_count = 2;
    msc.faults.phase_error_on_read_count = 1;
    msc.faults.max_read_sectors = Some(2);
    let msc_reads = msc.reads_counter();

    rmh.port_mut(1).unwrap().attach(Box::new(kbd));
    rmh.port_mut(2).unwrap().attach(Box::new(msc));
    ehci.bus
        .borrow_mut()
        .attach(&PortPath::root(1), Box::new(rmh))
        .unwrap();
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    finish_boot_menu(board, Some(msc_reads), Some(kbd_delivered))
}

/// Rigorous xHCI HID input profile:
/// - Report-ID keyboard (non-zero interface 1 / EP 0x83, Boot STALL, interrupt-IN STALL,
///   Phantom State rollover report, late Caps Lock + `'s'` injected after idle NAKs, LED SET_REPORT)
/// - Report-ID wheel mouse (non-zero interface 1 / EP 0x82, SET_IDLE STALL)
/// - Absolute pointer tablet (16-bit X/Y)
fn build_xhci_hid_report_id_mouse(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let bus = xhci.bus.clone();

    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        stall_boot_protocol: true,
        stall_set_idle: true,
        report_mode: KeyboardReportMode::ReportId { id: 1 },
        non_zero_interface: true,
        stall_interrupt_in_count: 1,
        ..KeyboardProfile::default()
    });
    // Queue a Phantom State rollover report before any real key so we prove it is ignored.
    kbd.push_rollover();
    let kbd_delivered = kbd.delivered_counter();
    let led_reports = kbd.led_reports_counter();
    let last_led_mask = kbd.last_led_mask();

    let mut wheel_mouse = HidMouse::new(MouseProfile {
        speed: UsbSpeed::Full,
        report_mode: MouseReportMode::ReportIdWheel { id: 2 },
        stall_set_idle: true,
        non_zero_interface: true,
        ..MouseProfile::default()
    });
    wheel_mouse.push_move(1, 10, -5, 1);

    let mut abs_mouse = HidMouse::new(MouseProfile {
        speed: UsbSpeed::Full,
        report_mode: MouseReportMode::Absolute { id: 3 },
        ..MouseProfile::default()
    });
    abs_mouse.push_move(0, 16_384, 16_384, 0);

    {
        let mut b = bus.borrow_mut();
        b.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
        b.attach(&PortPath::root(2), Box::new(wheel_mouse)).unwrap();
        b.attach(&PortPath::root(3), Box::new(abs_mouse)).unwrap();
    }
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish_input(
        board,
        kbd_delivered,
        InputCheck {
            bus,
            kbd_path: PortPath::root(1),
            expect_led: true,
            led_reports,
            last_led_mask,
            late_completion: None,
        },
    )
}

/// Rigorous xHCI NKRO bitmap keyboard (QMK/gaming style) + Boot mouse + hot-unplug during polling.
fn build_xhci_hid_nkro_hotplug(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let bus = xhci.bus.clone();

    let nkro = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        stall_boot_protocol: true,
        report_mode: KeyboardReportMode::NkroBitmap { id: 1 },
        ..KeyboardProfile::default()
    });
    let kbd_delivered = nkro.delivered_counter();
    let led_reports = nkro.led_reports_counter();
    let last_led_mask = nkro.last_led_mask();

    let extra_kbd = HidKeyboard::new(KeyboardProfile::default());
    let mut boot_mouse = HidMouse::new(MouseProfile::default());
    boot_mouse.push_move(1, 4, 4, 0);

    {
        let mut b = bus.borrow_mut();
        b.attach(&PortPath::root(1), Box::new(nkro)).unwrap();
        b.attach(&PortPath::root(2), Box::new(extra_kbd)).unwrap();
        b.attach(&PortPath::root(3), Box::new(boot_mouse)).unwrap();
        // Hot-unplug the secondary keyboard mid-boot and re-attach it later.
        b.script_mut().schedule(
            250_000_000,
            FaultEvent::Detach {
                path: PortPath::root(2),
            },
        );
        b.script_mut().schedule(
            350_000_000,
            FaultEvent::Attach {
                path: PortPath::root(2),
                device: Box::new(HidKeyboard::new(KeyboardProfile::default())),
            },
        );
    }
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish_input(
        board,
        kbd_delivered,
        InputCheck {
            bus,
            kbd_path: PortPath::root(1),
            expect_led: false,
            led_reports,
            last_led_mask,
            late_completion: None,
        },
    )
}

/// Rigorous EHCI + HS Multi-TT RMH hub HID input profile:
/// Report-ID keyboard (Boot STALL + interrupt-IN STALL + Caps Lock LED + `'s'` menu transition)
/// + Boot mouse behind an RMH hub.
fn build_ehci_hid_rmh_input(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let ehci = EhciController::new(EhciConfig::intel_pch(4), clock);
    let bus = ehci.bus.clone();
    let mut rmh = Hub::new(HubKind::HighSpeedMultiTt, 4);

    let kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        stall_boot_protocol: true,
        report_mode: KeyboardReportMode::ReportId { id: 1 },
        stall_interrupt_in_count: 1,
        ..KeyboardProfile::default()
    });
    let kbd_delivered = kbd.delivered_counter();
    let led_reports = kbd.led_reports_counter();
    let last_led_mask = kbd.last_led_mask();

    let mut mouse = HidMouse::new(MouseProfile::default());
    mouse.push_move(1, 5, 5, 0);

    rmh.port_mut(1).unwrap().attach(Box::new(kbd));
    rmh.port_mut(2).unwrap().attach(Box::new(mouse));
    bus.borrow_mut()
        .attach(&PortPath::root(1), Box::new(rmh))
        .unwrap();
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    finish_input(
        board,
        kbd_delivered,
        InputCheck {
            bus,
            kbd_path: PortPath::from_slice(&[1, 1]),
            expect_led: true,
            led_reports,
            last_led_mask,
            late_completion: None,
        },
    )
}

/// The disk reads at most 4 KiB at a time and ends such a short read with an
/// empty packet. The host must count that packet, or its data toggle is wrong
/// for the status that follows.
fn build_ehci_empty_packet(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let ehci = EhciController::new(EhciConfig::intel_pch(4), clock);
    let mut msc = MassStorage::new(UsbSpeed::High, esp_disk.to_vec());
    msc.faults.max_read_sectors = Some(8);
    msc.faults.short_read_ends_with_zlp = true;
    let msc_reads = msc.reads_counter();
    ehci.bus
        .borrow_mut()
        .attach(&PortPath::root(1), Box::new(msc))
        .unwrap();
    board.pci.add_endpoint(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    finish_boot_menu(board, Some(msc_reads), None)
}

/// The first read returns an empty packet and nothing else. The host must not
/// take what was in its buffer for the data.
fn build_ohci_empty_packet(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    ohci_faulty_disk(clock, esp_disk, |faults| faults.empty_read_count = 1)
}

/// The disk never answers one read. The host has to take the transfer off the
/// list, reset the disk and go on.
fn build_ohci_hung_read(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    ohci_faulty_disk(clock, esp_disk, |faults| faults.hung_read_count = 1)
}

fn ohci_faulty_disk(
    clock: Clock,
    esp_disk: &[u8],
    set_faults: impl FnOnce(&mut StorageFaults),
) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let shared = UsbBus::new_shared(4, false, PortOwner::Companion(0));
    let mut msc = MassStorage::new(UsbSpeed::Full, esp_disk.to_vec());
    set_faults(&mut msc.faults);
    let msc_reads = msc.reads_counter();
    shared
        .borrow_mut()
        .attach(&PortPath::root(1), Box::new(msc))
        .unwrap();
    let ohci = OhciController::amd_fch_companion(4, clock, shared, 0, 0);
    board.pci.add_endpoint(Bdf::new(0, 0x12, 0), Box::new(ohci));
    finish_boot_menu(board, Some(msc_reads), None)
}

/// The completion of a command that timed out arrives while only the keyboard
/// is polled. Its reports come after it on the same event ring.
fn build_xhci_late_completion(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let bus = xhci.bus.clone();
    let late_completion = Some(xhci.late_completion());
    let kbd = HidKeyboard::new(KeyboardProfile::default());
    let kbd_delivered = kbd.delivered_counter();
    let led_reports = kbd.led_reports_counter();
    let last_led_mask = kbd.last_led_mask();
    bus.borrow_mut()
        .attach(&PortPath::root(1), Box::new(kbd))
        .unwrap();
    board.pci.add_endpoint(Bdf::new(0, 0x10, 0), Box::new(xhci));
    finish_input(
        board,
        kbd_delivered,
        InputCheck {
            bus,
            kbd_path: PortPath::root(1),
            expect_led: false,
            led_reports,
            last_led_mask,
            late_completion,
        },
    )
}

const IMAGE_EXIT_MILESTONE: Milestone = Milestone::ExitBootServices {
    pass_marker: "All image exit tests passed!",
    fail_marker: "[FAIL] image_exit",
    expected_debug_exit: Some(0),
};

const PROFILES: &[Profile] = &[
    Profile {
        name: "ehci-empty-packet",
        milestone: IMAGE_EXIT_MILESTONE,
        expect: Expect::markers(&["USB: attached storage"]),
        needs_esp: true,
        build: build_ehci_empty_packet,
    },
    Profile {
        name: "ohci-empty-packet",
        milestone: IMAGE_EXIT_MILESTONE,
        expect: Expect::markers(&["USB: attached storage"]),
        needs_esp: true,
        build: build_ohci_empty_packet,
    },
    Profile {
        name: "ohci-hung-read",
        milestone: IMAGE_EXIT_MILESTONE,
        expect: Expect::markers(&["USB: attached storage"]),
        needs_esp: true,
        build: build_ohci_hung_read,
    },
    Profile {
        name: "xhci-late-completion",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["USB: attached keyboard", "Esc/Q: Back"]),
        needs_esp: false,
        build: build_xhci_late_completion,
    },
    Profile {
        name: "ehci-intel-rmh",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB hub", "USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_ehci_intel_rmh,
    },
    Profile {
        name: "xhci-intel-pch",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB hub", "USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_xhci_intel_pch,
    },
    Profile {
        name: "xhci-amd-fch",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_xhci_amd_fch,
    },
    Profile {
        name: "xhci-pcie-external",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_xhci_pcie_external,
    },
    Profile {
        name: "xhci-asmedia-via-faults",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_xhci_asmedia_via_faults,
    },
    Profile {
        name: "amd-ehci-ohci-companion",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "releasing to companion",
            "USB: attached keyboard",
            "USB: attached storage",
        ]),
        needs_esp: false,
        build: build_amd_ehci_ohci_companion,
    },
    Profile {
        name: "ich9-ehci-uhci-companion",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&[
            "releasing to companion",
            "USB: attached keyboard",
            "USB: attached storage",
        ]),
        needs_esp: false,
        build: build_ich9_ehci_uhci_companion,
    },
    Profile {
        name: "xhci-active-faults",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_xhci_active_faults,
    },
    Profile {
        name: "xhci-linux-quirks",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_xhci_linux_quirks,
    },
    Profile {
        name: "ehci-linux-quirks",
        milestone: Milestone::BootMenu,
        expect: Expect::markers(&["USB hub", "USB: attached keyboard", "USB: attached storage"]),
        needs_esp: false,
        build: build_ehci_linux_quirks,
    },
    Profile {
        name: "xhci-hid-report-id-mouse",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "USB: attached keyboard",
            "Found USB HID Mouse interface 1",
            "Esc/Q: Back",
        ]),
        needs_esp: false,
        build: build_xhci_hid_report_id_mouse,
    },
    Profile {
        name: "xhci-hid-nkro-hotplug",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&[
            "USB: attached keyboard",
            "Found USB HID Mouse interface 0",
            "Esc/Q: Back",
        ]),
        needs_esp: false,
        build: build_xhci_hid_nkro_hotplug,
    },
    Profile {
        name: "ehci-hid-rmh-input",
        milestone: Milestone::Scripted,
        expect: Expect::markers(&["USB hub", "USB: attached keyboard", "Esc/Q: Back"]),
        needs_esp: false,
        build: build_ehci_hid_rmh_input,
    },
    Profile {
        name: "xhci-handoff-quiesce",
        milestone: IMAGE_EXIT_MILESTONE,
        expect: Expect::markers(&["USB: attached storage", "All image exit tests passed!"])
            .with_forbidden(&["[FAIL] image_exit"])
            .with_post_handoff_audit(),
        needs_esp: true,
        build: build_xhci_handoff_quiesce,
    },
    Profile {
        name: "ehci-rmh-handoff-quiesce",
        milestone: IMAGE_EXIT_MILESTONE,
        expect: Expect::markers(&[
            "USB hub",
            "USB: attached storage",
            "All image exit tests passed!",
        ])
        .with_forbidden(&["[FAIL] image_exit"])
        .with_post_handoff_audit(),
        needs_esp: true,
        build: build_ehci_rmh_handoff_quiesce,
    },
    Profile {
        name: "amd-ehci-ohci-handoff-quiesce",
        milestone: IMAGE_EXIT_MILESTONE,
        expect: Expect::markers(&[
            "releasing to companion",
            "USB: attached storage",
            "All image exit tests passed!",
        ])
        .with_forbidden(&["[FAIL] image_exit"])
        .with_post_handoff_audit(),
        needs_esp: true,
        build: build_amd_ehci_ohci_handoff_quiesce,
    },
];
