//! Strict USB host controller validation running the real CrabEFI ELF in `femu`.

use std::fs;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use femu_bus::Clock;
use femu_pci::Bdf;
use femu_usb::{
    EhciConfig, EhciController, FaultEvent, HidKeyboard, Hub, HubKind, KeyboardProfile,
    LoadSegment, MassStorage, OhciController, PortPath, UhciController, UsbHost, UsbSpeed,
    UsbTestChipset, XhciConfig, XhciController, build_coreboot_machine,
};
use object::elf::{FileHeader64, PT_LOAD};
use object::read::elf::{FileHeader, ProgramHeader};
use object::Endianness;

const RAM_BYTES: usize = 128 * 1024 * 1024;
const MAX_INSTRUCTIONS: u64 = 40_000_000;

struct LoadedElf {
    raw: Vec<u8>,
    entry: u64,
}

impl LoadedElf {
    fn load(path: &Path) -> Result<Self> {
        let raw = fs::read(path)
            .with_context(|| format!("reading CrabEFI ELF at {}", path.display()))?;
        let header = FileHeader64::<Endianness>::parse(raw.as_slice())
            .context("parsing CrabEFI ELF64 header")?;
        let endian = header.endian().context("reading ELF endianness")?;
        let entry = header.e_entry(endian);
        Ok(Self { raw, entry })
    }

    fn segments(&self) -> Result<Vec<LoadSegment<'_>>> {
        let header = FileHeader64::<Endianness>::parse(self.raw.as_slice())?;
        let endian = header.endian()?;
        let phdrs = header.program_headers(endian, self.raw.as_slice())?;
        let mut out = Vec::new();
        for ph in phdrs {
            if ph.p_type(endian) != PT_LOAD {
                continue;
            }
            let paddr = ph.p_paddr(endian);
            let memsz = ph.p_memsz(endian) as usize;
            let data = ph
                .data(endian, self.raw.as_slice())
                .map_err(|()| anyhow::anyhow!("truncated PT_LOAD segment at {paddr:#x}"))?;
            out.push(LoadSegment { paddr, data, memsz });
        }
        Ok(out)
    }
}

struct Profile {
    name: &'static str,
    build: fn(Clock) -> UsbTestChipset,
    required_markers: &'static [&'static str],
}

fn build_ehci_intel_rmh(clock: Clock) -> UsbTestChipset {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let mut ehci = EhciController::new(EhciConfig::intel_pch(4, 2), clock);
    let mut rmh = Hub::new(HubKind::HighSpeedMultiTt, 4);
    let mut kbd = HidKeyboard::new(KeyboardProfile::default());
    kbd.push_key(0, 0x0b); // 'h'
    rmh.port_mut(1).unwrap().attach(Box::new(kbd));
    rmh.port_mut(2)
        .unwrap()
        .attach(Box::new(MassStorage::new(UsbSpeed::High, vec![0u8; 64 * 1024])));
    ehci.bus.attach(&PortPath::root(1), Box::new(rmh)).unwrap();
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), UsbHost::Ehci(ehci));
    chipset
}

fn build_xhci_intel_pch(clock: Clock) -> UsbTestChipset {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let mut xhci = XhciController::new(XhciConfig::intel_pch(4, 4), clock.clone());
    let mut hub = Hub::new(HubKind::HighSpeedMultiTt, 4);
    hub.port_mut(1)
        .unwrap()
        .attach(Box::new(HidKeyboard::new(KeyboardProfile::default())));
    hub.port_mut(2)
        .unwrap()
        .attach(Box::new(MassStorage::new(UsbSpeed::High, vec![0u8; 64 * 1024])));
    xhci.bus.attach(&PortPath::root(1), Box::new(hub)).unwrap();
    // Present companion Intel EHCI so intel_port_switch_applies() activates XUSB2PR/USB3_PSSEN.
    let ehci = EhciController::new(EhciConfig::intel_pch(4, 0), clock);
    chipset.add_usb_host(Bdf::new(0, 0x14, 0), UsbHost::Xhci(Box::new(xhci)));
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), UsbHost::Ehci(ehci));
    chipset
}

fn build_xhci_amd_fch(clock: Clock) -> UsbTestChipset {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let mut xhci = XhciController::new(XhciConfig::amd_fch(4, 4), clock);
    let kbd = HidKeyboard::new(KeyboardProfile {
        speed: UsbSpeed::Full,
        failing_extra_interface: true,
        stall_boot_protocol: false,
    });
    xhci.bus.attach(&PortPath::root(1), Box::new(kbd)).unwrap();
    let mut msc = MassStorage::new(UsbSpeed::Super, vec![0u8; 64 * 1024]);
    msc.faults.unit_attention_count = 1;
    xhci.bus.attach(&PortPath::root(5), Box::new(msc)).unwrap();
    chipset.add_usb_host(Bdf::new(0, 0x10, 0), UsbHost::Xhci(Box::new(xhci)));
    chipset
}

fn build_xhci_pcie_external(clock: Clock) -> UsbTestChipset {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    chipset.add_pcie_bridge(Bdf::new(0, 0x1c, 0), 1, 1);
    let mut xhci = XhciController::new(XhciConfig::renesas_upd720201(2, 2), clock);
    xhci.bus
        .attach(
            &PortPath::root(1),
            Box::new(HidKeyboard::new(KeyboardProfile::default())),
        )
        .unwrap();
    xhci.bus
        .attach(
            &PortPath::root(3),
            Box::new(MassStorage::new(UsbSpeed::Super, vec![0u8; 64 * 1024])),
        )
        .unwrap();
    chipset.add_usb_host(Bdf::new(1, 0x00, 0), UsbHost::Xhci(Box::new(xhci)));
    chipset
}

fn build_ehci_amd_ohci_and_uhci(clock: Clock) -> UsbTestChipset {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    let ehci = EhciController::new(EhciConfig::amd_fch(4, 1), clock.clone());
    let mut ohci = OhciController::amd_fch(4, clock.clone());
    ohci.bus
        .attach(
            &PortPath::root(1),
            Box::new(HidKeyboard::new(KeyboardProfile::default())),
        )
        .unwrap();
    let mut uhci = UhciController::intel_ich9(clock);
    uhci.bus
        .attach(
            &PortPath::root(1),
            Box::new(MassStorage::new(UsbSpeed::Full, vec![0u8; 64 * 1024])),
        )
        .unwrap();
    chipset.add_usb_host(Bdf::new(0, 0x12, 2), UsbHost::Ehci(ehci));
    chipset.add_usb_host(Bdf::new(0, 0x12, 0), UsbHost::Ohci(ohci));
    chipset.add_usb_host(Bdf::new(0, 0x1d, 0), UsbHost::Uhci(uhci));
    chipset
}

fn build_xhci_pcie_asmedia_via_faults(clock: Clock) -> UsbTestChipset {
    let mut chipset = UsbTestChipset::new(RAM_BYTES);
    chipset.add_pcie_bridge(Bdf::new(0, 0x1c, 0), 1, 2);
    let mut asm = XhciController::new(XhciConfig::asmedia_asm2142(2, 2), clock.clone());
    // Scripted late hotplug attach at 50 ms virtual time.
    asm.bus.script_mut().schedule(
        50_000_000,
        FaultEvent::Attach {
            path: PortPath::root(1),
            device: Box::new(HidKeyboard::new(KeyboardProfile {
                speed: UsbSpeed::Full,
                failing_extra_interface: false,
                stall_boot_protocol: true,
            })),
        },
    );
    let mut via = XhciController::new(XhciConfig::via_vl805(2, 2), clock);
    let mut msc = MassStorage::new(UsbSpeed::Super, vec![0u8; 64 * 1024]);
    msc.faults.unit_attention_count = 1;
    via.bus.attach(&PortPath::root(3), Box::new(msc)).unwrap();
    chipset.add_usb_host(Bdf::new(1, 0x00, 0), UsbHost::Xhci(Box::new(asm)));
    chipset.add_usb_host(Bdf::new(2, 0x00, 0), UsbHost::Xhci(Box::new(via)));
    chipset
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
        build: build_xhci_pcie_asmedia_via_faults,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
    Profile {
        name: "ehci-amd-ohci-uhci",
        build: build_ehci_amd_ohci_and_uhci,
        required_markers: &["USB: attached keyboard", "USB: attached storage"],
    },
];

fn run_profile(profile: &Profile, segments: &[LoadSegment<'_>], entry: u64) -> Result<()> {
    let started = Instant::now();
    let clock = Clock::new();
    let chipset = (profile.build)(clock.clone());
    let serial = chipset.serial.clone();
    let mut machine = build_coreboot_machine(chipset, clock.clone(), segments, entry);

    let mut stop_reason = None;
    while machine.system.instructions < MAX_INSTRUCTIONS {
        if let Err(stop) = machine.step() {
            stop_reason = Some(stop);
            break;
        }
        if machine.system.instructions.is_multiple_of(8192) {
            let text = serial.text();
            if text.contains("Showing boot menu")
                || text.contains("No bootable")
                || text.contains("Found 0 boot entries")
            {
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

    let wall_ms = started.elapsed().as_millis();
    let virt_ms = clock.now() / 1_000_000;
    let insns = machine.system.instructions;

    if violations.is_empty() && missing.is_empty() && stop_reason.is_none() {
        println!(
            "[PASS] usb-femu {:24} wall={wall_ms}ms virt={virt_ms}ms insns={insns}",
            profile.name
        );
        Ok(())
    } else {
        eprintln!(
            "[FAIL] usb-femu {:24} wall={wall_ms}ms virt={virt_ms}ms insns={insns} stop={stop_reason:?}",
            profile.name
        );
        for v in &violations {
            eprintln!("  VIOLATION: {v}");
        }
        if !missing.is_empty() {
            eprintln!("  MISSING MARKERS: {missing:?}");
        }
        eprintln!("--- serial tail ---");
        for line in text.lines().rev().take(35).collect::<Vec<_>>().into_iter().rev() {
            eprintln!("  {line}");
        }
        bail!("{} failed", profile.name)
    }
}

pub(crate) fn run(root: &Path, elf_override: Option<&Path>, only_profile: Option<&str>) -> Result<()> {
    let default_elf = root.join("target/x86_64-unknown-none/release/crabefi");
    let elf_path = elf_override.unwrap_or(&default_elf);
    let elf = LoadedElf::load(elf_path)?;
    let segments = elf.segments()?;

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
