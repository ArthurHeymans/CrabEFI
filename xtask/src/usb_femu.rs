//! Strict USB host controller validation running the real CrabEFI ELF in `femu`.

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use femu_bus::Clock;
use femu_pc::coreboot::{LoadSegment, build_coreboot_machine};
use femu_pci::Bdf;
use femu_usb::{
    EhciConfig, EhciController, FaultEvent, HidKeyboard, HidMouse, Hub, HubKind, KeyboardProfile,
    KeyboardReportMode, MassStorage, MouseProfile, MouseReportMode, OhciController, PortOwner,
    PortPath, SharedBus, UhciController, UsbBus, UsbSpeed, UsbTestChipset, XhciConfig,
    XhciController,
};
use object::Endianness;
use object::elf::{FileHeader64, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const MAX_INSTRUCTIONS: u64 = 120_000_000;

struct OwnedSegment {
    paddr: u64,
    data: Vec<u8>,
    memsz: usize,
}

struct LoadedElf {
    entry: u64,
    segments: Vec<OwnedSegment>,
}

impl LoadedElf {
    fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path)
            .with_context(|| format!("reading CrabEFI ELF at {}", path.display()))?;
        let header = FileHeader64::<Endianness>::parse(raw.as_slice())
            .context("parsing CrabEFI ELF64 header")?;
        let endian = header.endian().context("reading ELF endianness")?;
        let entry = header.e_entry(endian);
        let phdrs = header.program_headers(endian, raw.as_slice())?;
        let mut segments = Vec::new();
        for ph in phdrs {
            if ph.p_type(endian) != PT_LOAD {
                continue;
            }
            let paddr = ph.p_paddr(endian);
            let memsz = ph.p_memsz(endian) as usize;
            let data = ph
                .data(endian, raw.as_slice())
                .map_err(|()| anyhow::anyhow!("truncated PT_LOAD segment at {paddr:#x}"))?
                .to_vec();
            segments.push(OwnedSegment { paddr, data, memsz });
        }
        Ok(Self { entry, segments })
    }

    fn as_load_segments(&self) -> Vec<LoadSegment<'_>> {
        self.segments
            .iter()
            .map(|s| LoadSegment {
                paddr: s.paddr,
                data: &s.data,
                memsz: s.memsz,
            })
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopMode {
    /// Stop once CrabEFI enters the boot menu and polls HID keyboard input.
    BootMenu,
    /// Wait for the boot menu (after idle NAK polling), inject live keystrokes
    /// (Caps Lock + `'s'`), and assert guest-visible Secure Boot menu transition
    /// plus LED `SET_REPORT` feedback.
    InputInteraction,
    /// Boot `image-exit-test.efi` from USB Mass Storage through `ExitBootServices`
    /// and verify `check_all_quiesced()` + post-handoff DMA trap.
    ExitBootServices,
}

struct InputCheck {
    bus: SharedBus,
    kbd_path: PortPath,
    expect_led: bool,
    led_reports: Rc<Cell<u64>>,
    last_led_mask: Rc<Cell<u8>>,
}

struct BuiltProfile {
    chipset: UsbTestChipset,
    msc_reads: Option<Rc<Cell<u64>>>,
    kbd_delivered: Option<Rc<Cell<u64>>>,
    input_check: Option<InputCheck>,
}

struct Profile {
    name: &'static str,
    stop_mode: StopMode,
    build: fn(Clock, &[u8]) -> BuiltProfile,
    required_markers: &'static [&'static str],
}

fn non_zero_disk() -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk
}

/// Intel 6/7-series PCH EHCI with PPC=1 and integrated HS Multi-TT RMH hub.
fn build_ehci_intel_rmh(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// Intel 7/8-series PCH: xHCI + EHCI sharing one physical port bank (initially owned by EHCI).
fn build_xhci_intel_pch(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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

    let xhci = XhciController::with_shared_bus(
        XhciConfig::intel_pch(4, 4),
        clock.clone(),
        shared.clone(),
    );
    let ehci = EhciController::with_shared_bus(EhciConfig::intel_pch(4), clock, shared);
    chipset.add_usb_host(Bdf::new(0, 0x14, 0), Box::new(xhci));
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// AMD Phoenix/Zen FCH xHCI (CSZ=1 64-byte contexts) + composite HID + SuperSpeed MSC w/ UA.
fn build_xhci_amd_fch(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x10, 0), Box::new(xhci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// External PCIe Renesas uPD720201 behind a Type-1 PCIe bridge on bus 1.
fn build_xhci_pcie_external(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    chipset.add_pcie_bridge(Bdf::new(0, 0x1c, 0), 1, 1);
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
    chipset.add_usb_host(Bdf::new(1, 0x00, 0), Box::new(xhci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// External PCIe ASMedia ASM2142 + VIA VL805 behind a bridge: late hotplug + report-protocol fallback.
fn build_xhci_asmedia_via_faults(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    chipset.add_pcie_bridge(Bdf::new(0, 0x1c, 0), 1, 2);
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
    chipset.add_usb_host(Bdf::new(1, 0x00, 0), Box::new(asm));
    chipset.add_usb_host(Bdf::new(2, 0x00, 0), Box::new(via));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// AMD FCH EHCI + OHCI companion sharing one physical port bank.
fn build_amd_ehci_ohci_companion(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    let ehci = EhciController::with_shared_bus(
        EhciConfig::amd_fch(4, 1),
        clock.clone(),
        shared.clone(),
    );
    let ohci = OhciController::amd_fch_companion(4, clock, shared, 0, 0);
    chipset.add_usb_host(Bdf::new(0, 0x12, 2), Box::new(ehci));
    chipset.add_usb_host(Bdf::new(0, 0x12, 0), Box::new(ohci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// Intel ICH9 EHCI + UHCI companion sharing one physical port bank.
fn build_ich9_ehci_uhci_companion(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x1d, 7), Box::new(ehci));
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(uhci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// Active-fault xHCI profile: BOT STALL + BABBLE + UNIT_ATTENTION recovery,
/// failing hub port-control requests (hub parking), and USB2->USB3 port migration.
fn build_xhci_active_faults(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x10, 0), Box::new(xhci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// End-to-end xHCI + EHCI boot of `boot-events-test.efi` through `ExitBootServices` + quiesce audit.
fn build_xhci_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let shared = UsbBus::new_shared(8, true, PortOwner::Ehci);
    let msc = MassStorage::new(UsbSpeed::Super, esp_disk.to_vec());
    let msc_reads = msc.reads_counter();
    shared
        .borrow_mut()
        .attach(&PortPath::root(5), Box::new(msc))
        .unwrap();
    let xhci = XhciController::with_shared_bus(
        XhciConfig::intel_pch(4, 4),
        clock.clone(),
        shared.clone(),
    );
    let ehci = EhciController::with_shared_bus(EhciConfig::intel_pch(4), clock, shared);
    chipset.add_usb_host(Bdf::new(0, 0x14, 0), Box::new(xhci));
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: None,
        input_check: None,
    }
}

/// End-to-end EHCI + RMH hub + UHCI boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_ehci_rmh_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    chipset.add_usb_host(Bdf::new(0, 0x1a, 0), Box::new(uhci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: None,
        input_check: None,
    }
}

/// End-to-end AMD FCH EHCI + OHCI companion boot of `image-exit-test.efi` through `ExitBootServices` + quiesce audit.
fn build_amd_ehci_ohci_handoff_quiesce(clock: Clock, esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    let ehci = EhciController::with_shared_bus(
        EhciConfig::amd_fch(4, 1),
        clock.clone(),
        shared.clone(),
    );
    let ohci = OhciController::amd_fch_companion(4, clock, shared, 0, 0);
    chipset.add_usb_host(Bdf::new(0, 0x12, 2), Box::new(ehci));
    chipset.add_usb_host(Bdf::new(0, 0x12, 0), Box::new(ohci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: None,
        input_check: None,
    }
}

/// Linux xHCI + USB core + usb-storage quirk gauntlet:
/// - xHCI: MaxScratchpad=4 (DCBAA[0] check), XHCI_SPURIOUS_SUCCESS, USBLEGSUP BIOS_OWNED, AC64=0
/// - HID: Full-Speed bMaxPacketSize0=8, SET_IDLE STALL, SET_PROTOCOL(Boot) STALL, connect bounce
/// - MSC: non-zero interface (if=1, ep 0x83/0x04), GET_MAX_LUN STALL, US_FL_NO_WP_DETECT
///   (MODE SENSE fail), delayed NOT_READY (2x 0x02), READ(10) PHASE_ERROR, and short-read cap (2 sectors)
fn build_xhci_linux_quirks(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let mut cfg = XhciConfig::amd_fch(4, 4);
    cfg.max_scratchpad = 4;
    cfg.spurious_success = true;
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
    chipset.add_usb_host(Bdf::new(0, 0x10, 0), Box::new(xhci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// Linux EHCI + RMH + usb-storage quirk gauntlet:
/// Full-Speed bMaxPacketSize0=8 + SET_IDLE STALL keyboard and unusual_devs MSC behind an RMH hub.
fn build_ehci_linux_quirks(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    BuiltProfile {
        chipset,
        msc_reads: Some(msc_reads),
        kbd_delivered: Some(kbd_delivered),
        input_check: None,
    }
}

/// Rigorous xHCI HID input profile:
/// - Report-ID keyboard (non-zero interface 1 / EP 0x83, Boot STALL, interrupt-IN STALL,
///   Phantom State rollover report, late Caps Lock + `'s'` injected after idle NAKs, LED SET_REPORT)
/// - Report-ID wheel mouse (non-zero interface 1 / EP 0x82, SET_IDLE STALL)
/// - Absolute pointer tablet (16-bit X/Y)
fn build_xhci_hid_report_id_mouse(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x10, 0), Box::new(xhci));
    BuiltProfile {
        chipset,
        msc_reads: None,
        kbd_delivered: Some(kbd_delivered),
        input_check: Some(InputCheck {
            bus,
            kbd_path: PortPath::root(1),
            expect_led: true,
            led_reports,
            last_led_mask,
        }),
    }
}

/// Rigorous xHCI NKRO bitmap keyboard (QMK/gaming style) + Boot mouse + hot-unplug during polling.
fn build_xhci_hid_nkro_hotplug(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x10, 0), Box::new(xhci));
    BuiltProfile {
        chipset,
        msc_reads: None,
        kbd_delivered: Some(kbd_delivered),
        input_check: Some(InputCheck {
            bus,
            kbd_path: PortPath::root(1),
            expect_led: false,
            led_reports,
            last_led_mask,
        }),
    }
}

/// Rigorous EHCI + HS Multi-TT RMH hub HID input profile:
/// Report-ID keyboard (Boot STALL + interrupt-IN STALL + Caps Lock LED + `'s'` menu transition)
/// + Boot mouse behind an RMH hub.
fn build_ehci_hid_rmh_input(clock: Clock, _esp_disk: &[u8]) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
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
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), Box::new(ehci));
    BuiltProfile {
        chipset,
        msc_reads: None,
        kbd_delivered: Some(kbd_delivered),
        input_check: Some(InputCheck {
            bus,
            kbd_path: PortPath::from_slice(&[1, 1]),
            expect_led: true,
            led_reports,
            last_led_mask,
        }),
    }
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "ehci-intel-rmh",
        stop_mode: StopMode::BootMenu,
        build: build_ehci_intel_rmh,
        required_markers: &["USB hub", "USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-intel-pch",
        stop_mode: StopMode::BootMenu,
        build: build_xhci_intel_pch,
        required_markers: &["USB hub", "USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-amd-fch",
        stop_mode: StopMode::BootMenu,
        build: build_xhci_amd_fch,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-pcie-external",
        stop_mode: StopMode::BootMenu,
        build: build_xhci_pcie_external,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-asmedia-via-faults",
        stop_mode: StopMode::BootMenu,
        build: build_xhci_asmedia_via_faults,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "amd-ehci-ohci-companion",
        stop_mode: StopMode::BootMenu,
        build: build_amd_ehci_ohci_companion,
        required_markers: &[
            "releasing to companion",
            "USB: attached keyboard",
            "USB: attached storage",
        ],
    },
    Profile {
        name: "ich9-ehci-uhci-companion",
        stop_mode: StopMode::BootMenu,
        build: build_ich9_ehci_uhci_companion,
        required_markers: &[
            "releasing to companion",
            "USB: attached keyboard",
            "USB: attached storage",
        ],
    },
    Profile {
        name: "xhci-active-faults",
        stop_mode: StopMode::BootMenu,
        build: build_xhci_active_faults,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-linux-quirks",
        stop_mode: StopMode::BootMenu,
        build: build_xhci_linux_quirks,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "ehci-linux-quirks",
        stop_mode: StopMode::BootMenu,
        build: build_ehci_linux_quirks,
        required_markers: &["USB hub", "USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-hid-report-id-mouse",
        stop_mode: StopMode::InputInteraction,
        build: build_xhci_hid_report_id_mouse,
        required_markers: &[
            "USB: attached keyboard",
            "Found USB HID Mouse interface 1",
            "Esc/Q: Back",
        ],
    },
    Profile {
        name: "xhci-hid-nkro-hotplug",
        stop_mode: StopMode::InputInteraction,
        build: build_xhci_hid_nkro_hotplug,
        required_markers: &[
            "USB: attached keyboard",
            "Found USB HID Mouse interface 0",
            "Esc/Q: Back",
        ],
    },
    Profile {
        name: "ehci-hid-rmh-input",
        stop_mode: StopMode::InputInteraction,
        build: build_ehci_hid_rmh_input,
        required_markers: &[
            "USB hub",
            "USB: attached keyboard",
            "Esc/Q: Back",
        ],
    },
    Profile {
        name: "xhci-handoff-quiesce",
        stop_mode: StopMode::ExitBootServices,
        build: build_xhci_handoff_quiesce,
        required_markers: &["USB: attached storage", "All image exit tests passed!"],
    },
    Profile {
        name: "ehci-rmh-handoff-quiesce",
        stop_mode: StopMode::ExitBootServices,
        build: build_ehci_rmh_handoff_quiesce,
        required_markers: &["USB hub", "USB: attached storage", "All image exit tests passed!"],
    },
    Profile {
        name: "amd-ehci-ohci-handoff-quiesce",
        stop_mode: StopMode::ExitBootServices,
        build: build_amd_ehci_ohci_handoff_quiesce,
        required_markers: &[
            "releasing to companion",
            "USB: attached storage",
            "All image exit tests passed!",
        ],
    },
];

fn run_profile(
    profile: &Profile,
    segments: &[LoadSegment<'_>],
    entry: u64,
    esp_disk: &[u8],
) -> Result<()> {
    let started = Instant::now();
    let clock = Clock::new();
    let built = (profile.build)(clock.clone(), esp_disk);
    let serial = built.chipset.serial.clone();
    let mut machine = build_coreboot_machine(
        built.chipset,
        |c| &mut c.ram,
        clock.clone(),
        segments,
        entry,
    );

    let mut stop_reason = None;
    let mut reached_milestone = false;
    let mut input_phase: u8 = 0; // 0=waiting for menu, 1=caps lock injected, 2='s' injected
    let mut input_phase_insns: u64 = 0;
    while machine.system.instructions < MAX_INSTRUCTIONS {
        if let Err(stop) = machine.step() {
            stop_reason = Some(stop);
            break;
        }
        match profile.stop_mode {
            StopMode::BootMenu => {
                if machine.system.instructions.is_multiple_of(8192) {
                    let text = serial.text();
                    if text.contains("Showing boot menu") || text.contains("No bootable") {
                        for _ in 0..200_000 {
                            if built.kbd_delivered.as_ref().is_some_and(|c| c.get() > 0) {
                                break;
                            }
                            if let Err(stop) = machine.step() {
                                stop_reason = Some(stop);
                                break;
                            }
                        }
                        reached_milestone = true;
                        break;
                    }
                }
            }
            StopMode::InputInteraction => {
                if machine.system.instructions.is_multiple_of(4096) {
                    let text = serial.text();
                    match input_phase {
                        0 if text.contains("No bootable") || text.contains("Enter: Boot") => {
                            // Let CrabEFI poll & NAK a few times first, then inject Caps Lock or 's'.
                            if input_phase_insns == 0 {
                                input_phase_insns = machine.system.instructions;
                            } else if machine.system.instructions - input_phase_insns >= 150_000
                                && let Some(ic) = built.input_check.as_ref()
                            {
                                if ic.expect_led {
                                    ic.bus.borrow_mut().inject_key(&ic.kbd_path, 0, 0x39); // Caps Lock
                                    input_phase = 1;
                                    input_phase_insns = machine.system.instructions;
                                } else {
                                    ic.bus.borrow_mut().inject_key(&ic.kbd_path, 0, 0x16); // 's'
                                    input_phase = 2;
                                    input_phase_insns = machine.system.instructions;
                                }
                            }
                        }
                        1 => {
                            let led_seen = built
                                .input_check
                                .as_ref()
                                .is_some_and(|ic| ic.led_reports.get() > 0);
                            if led_seen || machine.system.instructions - input_phase_insns >= 600_000 {
                                if let Some(ic) = built.input_check.as_ref() {
                                    ic.bus.borrow_mut().inject_key(&ic.kbd_path, 0, 0x16); // 's'
                                }
                                input_phase = 2;
                                input_phase_insns = machine.system.instructions;
                            }
                        }
                        2 => {
                            if text.contains("Esc/Q: Back") {
                                reached_milestone = true;
                                break;
                            }
                            if machine.system.instructions - input_phase_insns >= 4_000_000 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
            }
            StopMode::ExitBootServices => {
                if machine.system.chipset.debug_exit_code().is_some() {
                    reached_milestone = true;
                    break;
                }
                if machine.system.instructions.is_multiple_of(4096) {
                    let text = serial.text();
                    if text.contains("All image exit tests passed!")
                        || text.contains("[FAIL] image_exit")
                    {
                        reached_milestone = text.contains("All image exit tests passed!");
                        break;
                    }
                }
            }
        }
    }

    let mut quiesce_errors = Vec::new();
    if profile.stop_mode == StopMode::ExitBootServices && reached_milestone {
        if let Err(errs) = machine.system.chipset.check_all_quiesced() {
            quiesce_errors.extend(errs);
        }
        // Enable post-handoff DMA trap and tick all controllers to verify zero DMA after ExitBootServices.
        machine.system.chipset.set_all_handoff_quiesced(true);
        femu_pc::Chipset::tick(&mut machine.system.chipset);
    }

    let violations = machine.system.chipset.take_all_violations();
    let text = serial.text();
    let missing: Vec<&str> = profile
        .required_markers
        .iter()
        .copied()
        .filter(|m| !text.contains(m))
        .collect();
    let reads = built.msc_reads.as_ref().map_or(0, |c| c.get());
    let msc_ok = built.msc_reads.is_none() || reads > 0;
    let kbd_reports = built.kbd_delivered.as_ref().map_or(0, |c| c.get());
    let kbd_ok = built.kbd_delivered.is_none() || kbd_reports > 0;
    let (led_reports, led_mask, led_ok) = match built.input_check.as_ref() {
        Some(ic) if ic.expect_led => {
            let count = ic.led_reports.get();
            let mask = ic.last_led_mask.get();
            (count, mask, count > 0 && (mask & 0x02) != 0)
        }
        _ => (0, 0, true),
    };

    let wall_ms = started.elapsed().as_millis();
    let virt_ms = clock.now() / 1_000_000;
    let insns = machine.system.instructions;

    if reached_milestone
        && violations.is_empty()
        && quiesce_errors.is_empty()
        && missing.is_empty()
        && msc_ok
        && kbd_ok
        && led_ok
        && stop_reason.is_none()
    {
        println!(
            "[PASS] usb-femu {:26} wall={wall_ms}ms virt={virt_ms}ms reads={reads} kbd={kbd_reports} insns={insns}",
            profile.name
        );
        Ok(())
    } else {
        eprintln!(
            "[FAIL] usb-femu {:26} wall={wall_ms}ms virt={virt_ms}ms milestone={reached_milestone} reads={reads} kbd={kbd_reports} stop={stop_reason:?}",
            profile.name
        );
        for (bdf, v) in &violations {
            eprintln!("  VIOLATION {bdf}: {v}");
        }
        for e in &quiesce_errors {
            eprintln!("  QUIESCE: {e}");
        }
        if !missing.is_empty() {
            eprintln!("  MISSING MARKERS: {missing:?}");
        }
        if !msc_ok {
            eprintln!("  MASS STORAGE: expected reads > 0, got 0");
        }
        if !kbd_ok {
            eprintln!("  HID KEYBOARD: expected kbd > 0, got 0");
        }
        if !led_ok {
            eprintln!(
                "  HID LED SET_REPORT: expected Caps Lock LED (bit 1), got reports={led_reports} mask={led_mask:#x}"
            );
        }
        eprintln!("--- serial tail ---");
        for line in text
            .lines()
            .rev()
            .take(35)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            eprintln!("  {line}");
        }
        bail!("{} failed", profile.name)
    }
}

pub(crate) fn run(
    root: &Path,
    elf_override: Option<&Path>,
    efi_app_override: Option<&Path>,
    only_profile: Option<&str>,
) -> Result<()> {
    let default_elf = root.join("target/x86_64-unknown-none/release/crabefi");
    let elf_path = elf_override.unwrap_or(&default_elf);
    let elf = LoadedElf::load(elf_path)?;
    let segments = elf.as_load_segments();

    let selected: Vec<&Profile> = PROFILES
        .iter()
        .filter(|p| only_profile.is_none_or(|f| p.name == f))
        .collect();
    if selected.is_empty() {
        bail!("unknown usb-femu profile: {}", only_profile.unwrap_or(""));
    }

    let needs_esp = selected
        .iter()
        .any(|p| p.stop_mode == StopMode::ExitBootServices);
    let esp_disk = if needs_esp {
        let default_app = root.join(
            "test-apps/image-exit-test/target/x86_64-unknown-uefi/release/image-exit-test.efi",
        );
        let app_path = efi_app_override.unwrap_or(&default_app);
        if !app_path.exists() {
            bail!(
                "EFI test app not found at {} (build with `./crabefi build-test-app image-exit-test` or pass --efi-app)",
                app_path.display()
            );
        }
        let temp = tempfile::tempdir()?;
        let disk_path = temp.path().join("esp.img");
        crate::disk::create_test_disk(
            disk_path.to_str().context("non-UTF8 temp path")?,
            Some(app_path.to_str().context("non-UTF8 efi app path")?),
            crate::Arch::X86_64,
        )?;
        fs::read(&disk_path)?
    } else {
        Vec::new()
    };

    let total_start = Instant::now();
    let results: Vec<(&str, Result<()>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = selected
            .into_iter()
            .map(|profile| {
                let segs = &segments;
                let entry = elf.entry;
                let disk = &esp_disk;
                (
                    profile.name,
                    scope.spawn(move || run_profile(profile, segs, entry, disk)),
                )
            })
            .collect();
        handles
            .into_iter()
            .map(|(name, handle)| (name, handle.join().expect("usb-femu thread panicked")))
            .collect()
    });

    let failed: Vec<&str> = results
        .into_iter()
        .filter_map(|(name, res)| res.err().map(|_| name))
        .collect();
    println!(
        "usb-femu finished in {}ms wall time",
        total_start.elapsed().as_millis()
    );
    if !failed.is_empty() {
        bail!("usb-femu failed for: {}", failed.join(", "));
    }
    Ok(())
}
