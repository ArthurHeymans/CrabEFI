//! Boot a real GRUB twice. Only the backing image survives the first machine.

use super::{
    Clock, IncrementalScanner, LoadedElf, SerialWatcher, TestBoard,
    build_coreboot_machine_with_config,
};
use crate::disk::{create_test_disk, mtools_esp_image};
use crate::femu::SharedMmio;
use crate::femu::suites::sdhci::{AMD_FCH_EMMC_BASE, install_emmc_acpi};
use anyhow::{Result, ensure};
use femu_ahci::{AhciConfig, AhciController, AhciDevice, SataDisk};
use femu_nvme::Nvme;
use femu_pc::coreboot::CorebootConfig;
use femu_pci::Bdf;
use femu_sdhci::{Card, EmmcCard, SDHCI_MMIO_LEN, SdCard, SdhciConfig, SdhciController};
use femu_usb::{MassStorage, PortPath, UsbSpeed, XhciConfig, XhciController};
use std::{cell::RefCell, fs, path::Path, process::Command, rc::Rc};

#[derive(Clone, Copy, Debug)]
enum Medium {
    Nvme,
    Sata,
    Sd,
    Emmc,
    Usb,
    ProtectedUsb,
}

type Snapshot = Box<dyn FnOnce(&TestBoard) -> Vec<u8>>;

fn boot(elf: &LoadedElf, medium: Medium, disk: Vec<u8>, marker: &str) -> Result<(String, Vec<u8>)> {
    let clock = Clock::new();
    let mut board = TestBoard::new(128 * 1024 * 1024, clock.clone());
    let mut config = CorebootConfig::default();
    let bdf = Bdf::new(0, 0x11, 0);
    let snapshot: Snapshot = match medium {
        Medium::Nvme => {
            board.pci.add_endpoint(bdf, Box::new(Nvme::new(disk)));
            Box::new(move |b| {
                b.pci
                    .endpoint(bdf)
                    .unwrap()
                    .as_any()
                    .downcast_ref::<Nvme>()
                    .unwrap()
                    .disk_bytes()
            })
        }
        Medium::Sata => {
            let mut host = AhciController::new(AhciConfig::legacy_32bit(2), clock.clone());
            host.attach(0, AhciDevice::Sata(SataDisk::new("FEMU SSD", disk)));
            board.pci.add_endpoint(bdf, Box::new(host));
            Box::new(move |b| {
                b.pci
                    .endpoint(bdf)
                    .unwrap()
                    .as_any()
                    .downcast_ref::<AhciController>()
                    .unwrap()
                    .port_disk_bytes(0)
                    .unwrap()
                    .to_vec()
            })
        }
        Medium::Sd => {
            let host = SdhciController::new(
                SdhciConfig::pci_v3(),
                clock.clone(),
                Some(Card::Sd(SdCard::sdhc(disk))),
            );
            board.pci.add_endpoint(bdf, Box::new(host));
            Box::new(move |b| {
                let host = b
                    .pci
                    .endpoint(bdf)
                    .unwrap()
                    .as_any()
                    .downcast_ref::<SdhciController>()
                    .unwrap();
                let Some(Card::Sd(card)) = host.card() else {
                    unreachable!()
                };
                card.data().to_vec()
            })
        }
        Medium::Emmc => {
            let host = Rc::new(RefCell::new(SdhciController::new(
                SdhciConfig::amd_fch_emmc(),
                clock.clone(),
                Some(Card::Emmc(EmmcCard::new(disk))),
            )));
            board
                .add_mmio(
                    AMD_FCH_EMMC_BASE..AMD_FCH_EMMC_BASE + SDHCI_MMIO_LEN,
                    Box::new(SharedMmio(host.clone())),
                )
                .unwrap();
            config = install_emmc_acpi(&mut board, "AMDI0041", AMD_FCH_EMMC_BASE);
            Box::new(move |_| {
                let host = host.borrow();
                let Some(Card::Emmc(card)) = host.card() else {
                    unreachable!()
                };
                card.data().to_vec()
            })
        }
        Medium::Usb | Medium::ProtectedUsb => {
            let mut msc = MassStorage::new(UsbSpeed::Super, disk);
            msc.faults.write_protected = matches!(medium, Medium::ProtectedUsb);
            let readback = msc.snapshot_reader();
            let host = XhciController::new(XhciConfig::amd_fch(4, 4), clock.clone());
            host.bus
                .borrow_mut()
                .attach(&PortPath::root(5), Box::new(msc))
                .unwrap();
            board.pci.add_endpoint(Bdf::new(0, 0x14, 0), Box::new(host));
            Box::new(move |_| readback())
        }
    };
    let serial = SerialWatcher::attach(&mut board, false);
    let mut machine = build_coreboot_machine_with_config(
        board,
        |board| &mut board.ram,
        clock,
        &elf.as_load_segments(),
        elf.entry(),
        &config,
    )?;
    let mut scanner = IncrementalScanner::new();
    while machine.system.instructions < 300_000_000 {
        if let Err(stop) = machine.step() {
            anyhow::bail!("{medium:?}: {stop:?}\n{}", serial.text());
        }
        if machine.system.instructions.is_multiple_of(8192)
            && scanner
                .find_any(&serial, &[marker, "No bootable media"])
                .is_some()
        {
            break;
        }
    }
    let text = serial.text();
    ensure!(
        text.contains(marker),
        "{medium:?}: missing {marker}\n{text}"
    );
    let violations = machine.system.chipset.take_violations();
    ensure!(violations.is_empty(), "{medium:?}: {violations:?}");
    Ok((text, snapshot(&machine.system.chipset)))
}

fn grub_disk() -> Result<Vec<u8>> {
    let dir = tempfile::tempdir()?;
    let run = |program: &str, args: &[&str]| -> Result<()> {
        let status = Command::new(program)
            .args(args)
            .current_dir(dir.path())
            .status()?;
        ensure!(status.success(), "{program}: {status}");
        Ok(())
    };
    fs::write(
        dir.path().join("early.cfg"),
        r#"serial --unit=0 --speed=115200
terminal_output serial
search --no-floppy --set=root --file /grubenv
load_env -f /grubenv
echo before=$recordfail
set recordfail=1
save_env -f /grubenv recordfail
unset recordfail
load_env -f /grubenv
echo after=$recordfail
"#,
    )?;
    run(
        "grub-mkimage",
        &[
            "-O",
            "x86_64-efi",
            "-o",
            "boot.efi",
            "-p",
            "",
            "-c",
            "early.cfg",
            "serial",
            "terminal",
            "part_gpt",
            "fat",
            "search",
            "search_fs_file",
            "loadenv",
            "echo",
        ],
    )?;
    run("grub-editenv", &["grubenv", "create"])?;
    run("grub-editenv", &["grubenv", "set", "recordfail=0"])?;
    let disk = dir.path().join("esp.img");
    create_test_disk(
        disk.to_str().unwrap(),
        dir.path().join("boot.efi").to_str(),
        crate::Arch::X86_64,
    )?;
    run(
        "mcopy",
        &["-i", &mtools_esp_image(&disk), "grubenv", "::/grubenv"],
    )?;
    Ok(fs::read(disk)?)
}

fn check_grub(medium: Medium) -> Result<()> {
    let path = std::env::var_os("CRABEFI_ELF")
        .unwrap_or_else(|| "../target/x86_64-unknown-none/release/crabefi".into());
    let elf = LoadedElf::load(Path::new(&path))?;
    let original = grub_disk()?;
    let mut expected = original.clone();
    let offset = original
        .windows(b"recordfail=0\n".len())
        .position(|w| w == b"recordfail=0\n")
        .unwrap();
    expected[offset + b"recordfail=".len()] = b'1';
    let protected = matches!(medium, Medium::ProtectedUsb);
    let marker = if protected { "after=0" } else { "after=1" };
    let (log, changed) = boot(&elf, medium, original.clone(), marker)?;
    ensure!(log.contains("before=0"), "{medium:?}: {log}");
    if protected {
        ensure!(
            changed == original && log.contains("failure writing sector"),
            "protected disk: {log}"
        );
        return Ok(());
    }
    ensure!(
        changed == expected && !log.contains("failure writing sector"),
        "{medium:?}: {log}"
    );
    boot(&elf, medium, changed, "before=1")?;
    Ok(())
}

macro_rules! grub_recordfail {
    ($($name:ident: $medium:ident),* $(,)?) => {$(
        #[test]
        #[ignore = "requires the x86_64 payload, GRUB EFI tools, dosfstools and mtools"]
        fn $name() -> Result<()> { check_grub(Medium::$medium) }
    )*};
}

grub_recordfail! {
    grub_recordfail_nvme: Nvme,
    grub_recordfail_sata: Sata,
    grub_recordfail_sd: Sd,
    grub_recordfail_emmc: Emmc,
    grub_recordfail_usb: Usb,
    grub_recordfail_usb_protected: ProtectedUsb,
}
