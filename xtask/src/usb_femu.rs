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
    EhciConfig, EhciController, FaultEvent, HidKeyboard, Hub, HubKind, KeyboardProfile,
    MassStorage, OhciController, PortOwner, PortPath, UhciController, UsbBus, UsbSpeed,
    UsbTestChipset, XhciConfig, XhciController,
};
use object::Endianness;
use object::elf::{FileHeader64, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const MAX_INSTRUCTIONS: u64 = 40_000_000;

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

struct BuiltProfile {
    chipset: UsbTestChipset,
    msc_reads: Option<Rc<Cell<u64>>>,
    kbd_delivered: Option<Rc<Cell<u64>>>,
}

struct Profile {
    name: &'static str,
    build: fn(Clock) -> BuiltProfile,
    required_markers: &'static [&'static str],
}

fn non_zero_disk() -> Vec<u8> {
    let mut disk = vec![0u8; 64 * 1024];
    // Non-zero MBR signature so sector 0 read returns real non-zero bytes.
    disk[510] = 0x55;
    disk[511] = 0xaa;
    disk
}

/// Intel 6/7-series PCH EHCI with PPC=1 and integrated HS Multi-TT RMH hub.
fn build_ehci_intel_rmh(clock: Clock) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let ehci = EhciController::new(EhciConfig::intel_pch(4), clock);
    let mut rmh = Hub::new(HubKind::HighSpeedMultiTt, 4);
    let mut kbd = HidKeyboard::new(KeyboardProfile::default());
    kbd.push_key(0, 0x0b); // 'h'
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
    }
}

/// Intel 7/8-series PCH: xHCI + EHCI sharing one physical port bank (initially owned by EHCI).
/// CrabEFI must switch shared ports via XUSB2PR/USB3_PSSEN so xHCI discovers the HS hub.
fn build_xhci_intel_pch(clock: Clock) -> BuiltProfile {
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
    }
}

/// AMD Phoenix/Zen FCH xHCI (CSZ=1 64-byte contexts) + composite HID + SuperSpeed MSC w/ UA.
fn build_xhci_amd_fch(clock: Clock) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        failing_extra_interface: true,
        stall_boot_protocol: false,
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
    }
}

/// External PCIe Renesas uPD720201 behind a Type-1 PCIe bridge on bus 1.
fn build_xhci_pcie_external(clock: Clock) -> BuiltProfile {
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
    }
}

/// External PCIe ASMedia ASM2142 + VIA VL805 behind a bridge: late hotplug + report-protocol fallback.
fn build_xhci_asmedia_via_faults(clock: Clock) -> BuiltProfile {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    chipset.add_pcie_bridge(Bdf::new(0, 0x1c, 0), 1, 2);
    let asm = XhciController::new(XhciConfig::asmedia_asm2142(2, 2), clock.clone());
    let mut kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        failing_extra_interface: false,
        stall_boot_protocol: true,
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
    }
}

/// AMD FCH EHCI + OHCI companion sharing one physical port bank.
/// EHCI must hand off Full-Speed keyboard on port 1 via PORTSC.PO=1 to OHCI,
/// while keeping High-Speed mass storage on port 2.
fn build_amd_ehci_ohci_companion(clock: Clock) -> BuiltProfile {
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
    }
}

/// Intel ICH9 EHCI + UHCI companion sharing one physical port bank.
/// EHCI must release Full-Speed keyboard on port 1 to UHCI while keeping HS storage on port 2.
fn build_ich9_ehci_uhci_companion(clock: Clock) -> BuiltProfile {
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
    }
}

const PROFILES: &[Profile] = &[
    Profile {
        name: "ehci-intel-rmh",
        build: build_ehci_intel_rmh,
        required_markers: &["USB hub", "USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-intel-pch",
        build: build_xhci_intel_pch,
        required_markers: &["USB hub", "USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-amd-fch",
        build: build_xhci_amd_fch,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-pcie-external",
        build: build_xhci_pcie_external,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "xhci-asmedia-via-faults",
        build: build_xhci_asmedia_via_faults,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "amd-ehci-ohci-companion",
        build: build_amd_ehci_ohci_companion,
        required_markers: &[
            "releasing to companion",
            "USB: attached keyboard",
            "USB: attached storage",
        ],
    },
    Profile {
        name: "ich9-ehci-uhci-companion",
        build: build_ich9_ehci_uhci_companion,
        required_markers: &[
            "releasing to companion",
            "USB: attached keyboard",
            "USB: attached storage",
        ],
    },
];

fn run_profile(profile: &Profile, segments: &[LoadSegment<'_>], entry: u64) -> Result<()> {
    let started = Instant::now();
    let clock = Clock::new();
    let built = (profile.build)(clock.clone());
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
    while machine.system.instructions < MAX_INSTRUCTIONS {
        if let Err(stop) = machine.step() {
            stop_reason = Some(stop);
            break;
        }
        if machine.system.instructions.is_multiple_of(8192) {
            let text = serial.text();
            if text.contains("Showing boot menu") || text.contains("No bootable") {
                // Step briefly inside the boot menu so HID keyboard polling drains queued reports.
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

    let wall_ms = started.elapsed().as_millis();
    let virt_ms = clock.now() / 1_000_000;
    let insns = machine.system.instructions;

    if reached_milestone
        && violations.is_empty()
        && missing.is_empty()
        && msc_ok
        && kbd_ok
        && stop_reason.is_none()
    {
        println!(
            "[PASS] usb-femu {:24} wall={wall_ms}ms virt={virt_ms}ms reads={reads} kbd={kbd_reports} insns={insns}",
            profile.name
        );
        Ok(())
    } else {
        eprintln!(
            "[FAIL] usb-femu {:24} wall={wall_ms}ms virt={virt_ms}ms milestone={reached_milestone} reads={reads} kbd={kbd_reports} stop={stop_reason:?}",
            profile.name
        );
        for (bdf, v) in &violations {
            eprintln!("  VIOLATION {bdf}: {v}");
        }
        if !missing.is_empty() {
            eprintln!("  MISSING MARKERS: {missing:?}");
        }
        if !msc_ok {
            eprintln!("  MASS STORAGE: expected reads > 0, got 0");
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

pub(crate) fn run(root: &Path, elf_override: Option<&Path>, only_profile: Option<&str>) -> Result<()> {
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

    let total_start = Instant::now();
    let results: Vec<(&str, Result<()>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = selected
            .into_iter()
            .map(|profile| {
                let segs = &segments;
                let entry = elf.entry;
                (
                    profile.name,
                    scope.spawn(move || run_profile(profile, segs, entry)),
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
