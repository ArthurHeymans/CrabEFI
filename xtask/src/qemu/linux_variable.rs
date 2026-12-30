//! Linux sets a UEFI variable that has to outlast the machine being off.

use super::*;
use std::path::PathBuf;

/// QEMU's `virt` machine has two flash banks of this size.
const BANK_SIZE: usize = 64 * 1024 * 1024;
const DONE: &str = "COUNT OK ";
/// EINVAL, which Linux makes of EFI_UNSUPPORTED.
const REFUSED: &str = "WRITE FAILED 022";
/// The last line of a kernel that turns the machine off.
const OFF: &str = "reboot: Power down";

fn boot(config: &QemuConfig, disk: &Path, flash: &Path) -> Result<String> {
    let config = QemuConfig {
        virt_flash: Some(PathBuf::from(flash)),
        ..config.clone()
    };
    let stop = [StopMarker::Substring(OFF)];
    let result = run_qemu_with_capture(&config, disk, CaptureScenario::BootSmoke, &stop)?;
    if !result.output.contains(OFF) {
        println!("{}", result.output);
        bail!("Linux did not turn the machine off");
    }
    Ok(result.output)
}

pub fn run(config: &QemuConfig, disk: &Path) -> Result<()> {
    anyhow::ensure!(
        config.arch == Arch::Aarch64 && config.machine == Machine::Virt,
        "linux-variable-test needs --arch aarch64 --machine virt"
    );
    let flash = tempfile::NamedTempFile::new()?;
    fs::write(flash.path(), vec![0xff; BANK_SIZE])?;
    for count in 1..=3 {
        let output = boot(config, disk, flash.path())?;
        let expected = format!("{DONE}{count:03}");
        if !output.contains(&expected) {
            println!("{output}");
            bail!("boot {count}: no {expected:?}");
        }
        println!("[PASS] boot {count}: Linux read what the boot before it wrote");
    }

    // A damaged store costs the variables, not the boot.
    let mut contents = fs::read(flash.path())?;
    contents[..64].fill(0);
    fs::write(flash.path(), &contents)?;
    let output = boot(config, disk, flash.path())?;
    if !output.contains(REFUSED) || fs::read(flash.path())? != contents {
        println!("{output}");
        bail!("damaged store: Linux did not boot, or something wrote to the flash");
    }
    println!("[PASS] damaged store: Linux boots, its write fails, the flash is untouched");
    Ok(())
}
