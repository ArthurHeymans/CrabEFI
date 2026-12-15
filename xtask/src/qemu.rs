//! QEMU Runner
//!
//! This module provides functionality to run CrabEFI in QEMU with various
//! storage configurations and parse serial output for test results.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::{Arch, Machine};

pub(crate) mod ab_update;
mod boot_events;
pub(crate) mod boot_policy;
mod filesystem;
mod fwui;
mod native_fat;
pub(crate) mod sct;
mod secure_boot_auth;
mod usb_hotplug;

pub(crate) use usb_hotplug::run as run_usb_hotplug_tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptureScenario {
    BootSmoke,
    Integration,
    RuntimeImageReplay,
    /// capsule-test with capsule-on-disk-only: the firmware applies the
    /// capsule and resets once.
    CapsuleOnDiskReplay,
    /// boot-events-test: 33 boots with resets in one QEMU process.
    BootEventLog,
}

impl CaptureScenario {
    fn for_test_app(app: &str) -> Self {
        if app == "runtime-image-test" || app == "runtime-replay-interrupt-test" {
            Self::RuntimeImageReplay
        } else if app == "capsule-test" && crate::capsule_on_disk_only() {
            Self::CapsuleOnDiskReplay
        } else {
            Self::Integration
        }
    }

    /// Integration runs use snapshot pflash so variable persistence works
    /// without changing the ROM. The replay test also permits a warm reset.
    fn writable_flash(self) -> bool {
        self != Self::BootSmoke
    }

    fn allows_reboot(self) -> bool {
        matches!(
            self,
            Self::RuntimeImageReplay | Self::CapsuleOnDiskReplay | Self::BootEventLog
        )
    }
}

fn add_x86_boot_args(cmd: &mut Command, firmware: &str, scenario: CaptureScenario) {
    // Payload MM runs: like AMD ROM Armor 3, the flash only accepts writes from SMM.
    if std::env::var_os("CRABEFI_PAYLOAD_MM").is_some() {
        cmd.args(["-global", "driver=cfi.pflash01,property=secure,value=on"]);
        cmd.args([
            "-drive",
            &format!("if=pflash,format=raw,file={firmware},snapshot=on"),
        ]);
    } else if scenario.writable_flash() {
        cmd.args([
            "-drive",
            &format!("if=pflash,format=raw,file={firmware},snapshot=on"),
        ]);
    } else {
        cmd.args(["-bios", firmware]);
    }
    if scenario.allows_reboot() {
        cmd.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    } else {
        cmd.arg("-no-reboot");
    }
}

const FMAP_HEADER_SIZE: usize = 56;
const FMAP_AREA_SIZE: usize = 42;

/// Location of the FMAP area table and of the SMMSTORE area, if any.
struct FmapAreas {
    count_offset: usize,
    count: u16,
    areas: usize,
    smmstore: Option<(usize, usize)>,
}

fn fmap_smmstore(bytes: &[u8]) -> Result<FmapAreas> {
    const FMAP_SIGNATURE: &[u8; 8] = b"__FMAP__";

    let fmap = bytes
        .windows(FMAP_SIGNATURE.len())
        .position(|window| window == FMAP_SIGNATURE)
        .context("runtime test flash has no FMAP")?;
    let count_offset = fmap + 54;
    let count = u16::from_le_bytes(
        bytes
            .get(count_offset..count_offset + 2)
            .context("truncated FMAP header")?
            .try_into()
            .unwrap(),
    );
    let areas = fmap
        .checked_add(FMAP_HEADER_SIZE)
        .context("FMAP areas offset overflow")?;
    let smmstore = (0..usize::from(count)).find_map(|index| {
        let entry = areas.checked_add(index.checked_mul(FMAP_AREA_SIZE)?)?;
        let bytes = bytes.get(entry..entry + FMAP_AREA_SIZE)?;
        let name = &bytes[8..40];
        let name_len = name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name.len());
        (name.get(..name_len)? == b"SMMSTORE").then(|| {
            (
                u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize,
                u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize,
            )
        })
    });
    Ok(FmapAreas {
        count_offset,
        count,
        areas,
        smmstore,
    })
}

fn prepare_runtime_test_flash(source: &Path) -> Result<tempfile::NamedTempFile> {
    const SMMSTORE_SIZE: usize = 64 * 1024;
    const SMMSTORE_TRAILING_GUARD: usize = 64 * 1024;

    let mut bytes = fs::read(source)
        .with_context(|| format!("failed to read runtime test flash {}", source.display()))?;
    let FmapAreas {
        count_offset,
        count,
        areas,
        smmstore,
    } = fmap_smmstore(&bytes)?;
    if let Some((offset, size)) = smmstore {
        let end = offset
            .checked_add(size)
            .context("existing SMMSTORE range overflow")?;
        bytes
            .get_mut(offset..end)
            .context("existing SMMSTORE lies outside flash")?
            .fill(0xff);
    } else {
        let next_count = count.checked_add(1).context("FMAP area count overflow")?;
        let entry = areas
            .checked_add(usize::from(count) * FMAP_AREA_SIZE)
            .context("FMAP entry offset overflow")?;
        if !bytes
            .get(entry..entry + FMAP_AREA_SIZE)
            .context("no room for runtime test SMMSTORE FMAP entry")?
            .iter()
            .all(|byte| *byte == 0xff)
        {
            bail!("runtime test flash FMAP has no empty area slot");
        }

        let smmstore_offset = bytes
            .len()
            .checked_sub(SMMSTORE_SIZE + SMMSTORE_TRAILING_GUARD)
            .context("runtime test flash is too small for SMMSTORE")?;
        let smmstore_end = smmstore_offset + SMMSTORE_SIZE;
        if !bytes[smmstore_offset..smmstore_end]
            .iter()
            .all(|byte| *byte == 0xff)
        {
            bail!("runtime test flash has no erased SMMSTORE range");
        }
        let offset = u32::try_from(smmstore_offset).context("SMMSTORE offset exceeds FMAP")?;
        let size = u32::try_from(SMMSTORE_SIZE).unwrap();
        let entry_bytes = &mut bytes[entry..entry + FMAP_AREA_SIZE];
        entry_bytes[..4].copy_from_slice(&offset.to_le_bytes());
        entry_bytes[4..8].copy_from_slice(&size.to_le_bytes());
        entry_bytes[8..40].fill(0);
        entry_bytes[8..8 + b"SMMSTORE".len()].copy_from_slice(b"SMMSTORE");
        entry_bytes[40..42].copy_from_slice(&0u16.to_le_bytes());
        bytes[count_offset..count_offset + 2].copy_from_slice(&next_count.to_le_bytes());
    }

    let flash = tempfile::NamedTempFile::new().context("failed to create runtime test flash")?;
    fs::write(flash.path(), bytes).context("failed to write runtime test flash")?;
    Ok(flash)
}

/// Storage type for QEMU
#[derive(Debug, Clone, Copy)]
pub enum StorageType {
    /// USB mass storage via xHCI
    Usb,
    /// AHCI/SATA storage
    Ahci,
    /// NVMe storage
    Nvme,
    /// SDHCI (SD card)
    Sdhci,
}

/// QEMU configuration
pub struct QemuConfig {
    /// Path to coreboot ROM with CrabEFI payload
    pub coreboot_rom: String,
    /// Path to TF-A flash image (aarch64 only, used as pflash0)
    pub tfa_flash: Option<String>,
    /// Storage type to use
    pub storage: StorageType,
    /// Run without graphical display
    pub headless: bool,
    /// Disable KVM acceleration
    pub disable_kvm: bool,
    /// Timeout in seconds (None = no timeout)
    pub timeout_secs: Option<u64>,
    /// Target architecture
    pub arch: Arch,
    /// QEMU machine type (aarch64 only)
    pub machine: Machine,
    /// Extra QEMU device arguments (e.g., USB mouse for UI testing)
    pub extra_devices: Vec<String>,
    /// Enable TPM 2.0 emulation via swtpm (x86_64 only).
    pub enable_tpm: bool,
}

/// Manages a swtpm process lifetime for TPM emulation.
///
/// The swtpm process is killed when this struct is dropped.
pub struct SwtpmProcess {
    child: Child,
    _state_dir: tempfile::TempDir,
}

impl Drop for SwtpmProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn cleanup_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Spawn a swtpm process and return the QEMU arguments to connect to it.
fn spawn_swtpm() -> Result<(SwtpmProcess, Vec<String>)> {
    // CRABEFI_TPM=crb: the CRB interface of firmware TPMs instead of TIS.
    let interface = match std::env::var("CRABEFI_TPM").as_deref() {
        Ok("crb") => "tpm-crb",
        Ok("tis") | Err(_) => "tpm-tis",
        Ok(other) => bail!("CRABEFI_TPM must be tis or crb, not {other}"),
    };
    let state_dir = tempfile::tempdir().context("failed to create swtpm state dir")?;
    let sock_path = state_dir.path().join("swtpm-sock");

    let mut child = Command::new("swtpm")
        .args([
            "socket",
            "--tpmstate",
            &format!("dir={}", state_dir.path().display()),
            "--ctrl",
            &format!("type=unixio,path={}", sock_path.display()),
            "--tpm2",
            "--log",
            "level=0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("failed to start swtpm (is it installed?)")?;

    // Wait for the control socket. CI hosts can be slow immediately after
    // process spawn, so poll instead of sleeping for a fixed short interval.
    for _ in 0..40 {
        if sock_path.exists() {
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = child.wait();
                bail!("swtpm exited before creating socket: {}", status);
            }
            Ok(None) => {}
            Err(e) => {
                cleanup_child(&mut child);
                return Err(e).context("failed to poll swtpm");
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    if !sock_path.exists() {
        cleanup_child(&mut child);
        bail!("swtpm socket not created at {}", sock_path.display());
    }

    let qemu_args = vec![
        "-chardev".into(),
        format!("socket,id=chrtpm,path={}", sock_path.display()),
        "-tpmdev".into(),
        "emulator,id=tpm0,chardev=chrtpm".into(),
        "-device".into(),
        format!("{interface},tpmdev=tpm0"),
    ];
    println!("TPM 2.0 interface: {interface}");

    Ok((
        SwtpmProcess {
            child,
            _state_dir: state_dir,
        },
        qemu_args,
    ))
}

/// Test result from QEMU run
#[derive(Debug)]
pub struct TestResult {
    /// Captured serial output
    pub output: String,
    /// QEMU exited by itself with status 0, not killed by the timeout
    pub exited_cleanly: bool,
}

/// Build QEMU command with the given configuration
fn build_qemu_command(
    config: &QemuConfig,
    disk_path: &Path,
    runtime_replay: bool,
) -> Result<(Command, Option<tempfile::NamedTempFile>)> {
    // Check that coreboot ROM exists
    if !Path::new(&config.coreboot_rom).exists() {
        bail!(
            "coreboot ROM not found: {}\n\n\
            Build coreboot with CrabEFI payload:\n\
            1. cargo build --release\n\
            2. Use ./x build to prepare the ROM",
            config.coreboot_rom
        );
    }

    if runtime_replay {
        anyhow::ensure!(
            config.arch == Arch::X86_64,
            "runtime replay requires x86-64"
        );
        let flash = prepare_runtime_test_flash(Path::new(&config.coreboot_rom))?;
        let firmware = flash
            .path()
            .to_str()
            .context("temporary flash path is not UTF-8")?;
        let command = build_qemu_command_x86_64(
            config,
            disk_path,
            firmware,
            CaptureScenario::RuntimeImageReplay,
        )?;
        return Ok((command, Some(flash)));
    }
    let command = match (config.arch, config.machine) {
        (Arch::X86_64, _) => build_qemu_command_x86_64(
            config,
            disk_path,
            &config.coreboot_rom,
            CaptureScenario::BootSmoke,
        ),
        (Arch::Aarch64, Machine::Sbsa) => build_qemu_command_aarch64_sbsa(config, disk_path),
        (Arch::Aarch64, Machine::Virt) => build_qemu_command_aarch64_virt(config, disk_path),
        (Arch::Riscv64, _) => build_qemu_command_riscv64(config, disk_path),
    }?;
    Ok((command, None))
}

/// Build QEMU command for x86_64 (Q35)
fn build_qemu_command_x86_64(
    config: &QemuConfig,
    disk_path: &Path,
    firmware: &str,
    scenario: CaptureScenario,
) -> Result<Command> {
    let mut cmd = Command::new("qemu-system-x86_64");

    // Basic machine setup
    cmd.args(["-machine", "q35"]);
    add_x86_boot_args(&mut cmd, firmware, scenario);
    cmd.args(["-m", "512M"]);

    // Display and serial settings
    if config.headless {
        // Use chardev for proper serial output capture
        cmd.args(["-display", "none"]);
        cmd.args(["-chardev", "stdio,id=char0,mux=on,signal=off"]);
        cmd.args(["-serial", "chardev:char0"]);
        cmd.args(["-mon", "chardev=char0,mode=readline"]);
    } else {
        cmd.args(["-serial", "stdio"]);
    }

    // Storage configuration
    add_storage_args_x86_64(&mut cmd, config, disk_path, false);

    // KVM acceleration
    if !config.disable_kvm && is_kvm_available() {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        // Use `-cpu max` so TCG emulates all available features (e.g. RDRAND)
        cmd.args(["-cpu", "max"]);
    }

    // Debug options
    cmd.args(["-d", "guest_errors"]);

    // Extra devices (e.g., USB mouse for UI testing)
    for arg in &config.extra_devices {
        cmd.arg(arg);
    }

    // Capture stderr for QEMU errors
    cmd.stderr(Stdio::piped());
    cmd.stdout(Stdio::piped());

    Ok(cmd)
}

/// Build QEMU command for aarch64 (SBSA)
fn build_qemu_command_aarch64_sbsa(config: &QemuConfig, disk_path: &Path) -> Result<Command> {
    // Validate: no SDHCI on SBSA
    if matches!(config.storage, StorageType::Sdhci) {
        bail!("SDHCI storage is not supported on SBSA (aarch64)");
    }

    let tfa_flash = config
        .tfa_flash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("TF-A flash path is required for aarch64 SBSA"))?;

    if !Path::new(tfa_flash).exists() {
        bail!("TF-A flash not found: {}", tfa_flash);
    }

    let mut cmd = Command::new("qemu-system-aarch64");

    // Basic machine setup
    cmd.args(["-machine", "sbsa-ref"]);
    cmd.args(["-m", "1G"]);
    cmd.arg("-no-reboot");

    // pflash drives: pflash0 = TF-A, pflash1 = coreboot ROM
    // Use snapshot=on to avoid corrupting the images
    cmd.args([
        "-drive",
        &format!("if=pflash,format=raw,file={},snapshot=on", tfa_flash),
    ]);
    cmd.args([
        "-drive",
        &format!(
            "if=pflash,format=raw,file={},snapshot=on",
            config.coreboot_rom
        ),
    ]);

    // Display and serial settings
    // SBSA uses PL011 UART — -nographic sends serial to stdio
    cmd.arg("-nographic");
    // SBSA machine includes bochs-display which needs a VGA BIOS ROM.
    // Suppress loading it — we're headless and the ROM may not be installed
    // (qemu-system-arm on Ubuntu doesn't ship x86 VGA ROMs).
    cmd.args(["-global", "bochs-display.romfile="]);

    // Storage configuration
    add_storage_args_aarch64(&mut cmd, config, disk_path);

    // CPU: use Neoverse V1 (ARMv8.4-A with RNDR).  The "max" model
    // advertises features (e.g. FEAT_GCS) whose system registers QEMU
    // doesn't fully implement, causing undefined-instruction faults in
    // early Linux boot code that probes ID registers.
    cmd.args(["-cpu", "neoverse-v1"]);

    // Debug options
    cmd.args(["-d", "guest_errors"]);

    // Capture stderr for QEMU errors
    cmd.stderr(Stdio::piped());
    cmd.stdout(Stdio::piped());

    Ok(cmd)
}

/// Build QEMU command for aarch64 (virt — FDT-based, single ROM)
fn build_qemu_command_aarch64_virt(config: &QemuConfig, disk_path: &Path) -> Result<Command> {
    // Validate: no SDHCI on virt (no built-in SDHCI controller)
    if matches!(config.storage, StorageType::Sdhci) {
        bail!("SDHCI storage is not supported on aarch64 virt");
    }

    let mut cmd = Command::new("qemu-system-aarch64");

    // Basic machine setup
    // secure=on enables TrustZone so TF-A (BL31) can run at EL3.
    // virtualization=on enables EL2 so coreboot's payload runs at EL2.
    cmd.args(["-machine", "virt,secure=on,virtualization=on"]);
    cmd.args(["-m", "1G"]);
    cmd.arg("-no-reboot");
    cmd.args(["-cpu", "cortex-a53"]);

    // Flash: single coreboot ROM loaded as pflash (read-only).
    // The virt machine ROM starts at address 0x0.
    cmd.args([
        "-drive",
        &format!(
            "if=pflash,format=raw,file={},readonly=on",
            config.coreboot_rom
        ),
    ]);

    // Display and serial: PL011 UART to stdio
    cmd.arg("-nographic");

    // Storage configuration (same as SBSA, minus SDHCI)
    add_storage_args_aarch64(&mut cmd, config, disk_path);

    // Debug options
    cmd.args(["-d", "guest_errors"]);

    // Capture stderr for QEMU errors
    cmd.stderr(Stdio::piped());
    cmd.stdout(Stdio::piped());

    Ok(cmd)
}

/// Add storage arguments for x86_64
fn add_storage_args_x86_64(
    cmd: &mut Command,
    config: &QemuConfig,
    disk_path: &Path,
    snapshot: bool,
) {
    let disk_path_str = disk_path.to_string_lossy();
    let snapshot_arg = if snapshot { ",snapshot=on" } else { "" };
    match config.storage {
        StorageType::Usb => {
            cmd.args(["-device", "qemu-xhci,id=xhci"]);
            cmd.args([
                "-drive",
                &format!(
                    "file={},if=none,id=usbdisk,format=raw{}",
                    disk_path_str, snapshot_arg
                ),
            ]);
            cmd.args(["-device", "usb-storage,drive=usbdisk,bus=xhci.0"]);
        }
        StorageType::Ahci => {
            cmd.args([
                "-drive",
                &format!(
                    "file={},if=none,id=disk0,format=raw{}",
                    disk_path_str, snapshot_arg
                ),
            ]);
            cmd.args(["-device", "ide-hd,drive=disk0,bus=ide.0"]);
        }
        StorageType::Nvme => {
            add_extra_nvme_args(cmd);
            cmd.args([
                "-drive",
                &format!(
                    "file={},if=none,id=nvme0,format=raw{}",
                    disk_path_str, snapshot_arg
                ),
            ]);
            cmd.args(["-device", "nvme,serial=deadbeef,drive=nvme0"]);
        }
        StorageType::Sdhci => {
            cmd.args(["-device", "sdhci-pci"]);
            cmd.args([
                "-drive",
                &format!(
                    "file={},if=none,id=sddrive0,format=raw{}",
                    disk_path_str, snapshot_arg
                ),
            ]);
            cmd.args(["-device", "sd-card,drive=sddrive0"]);
        }
    }
}

/// With `CRABEFI_MULTI_NS_NVME=1`, the first extra controller has ten namespaces.
const EXTRA_NVME_NAMESPACES: u32 = 10;

/// `CRABEFI_EXTRA_NVME=N`: N blank NVMe controllers, enumerated before the boot disk.
fn extra_nvme_controllers() -> u32 {
    std::env::var("CRABEFI_EXTRA_NVME")
        .ok()
        .and_then(|count| count.parse().ok())
        .unwrap_or(0)
}

fn multi_namespace_nvme() -> bool {
    std::env::var("CRABEFI_MULTI_NS_NVME").as_deref() == Ok("1")
}

/// Put single-namespace controllers ahead of the only bootable disk on the PCI bus.
/// The separate namespace-growth test adds ten namespaces to the first controller.
fn add_extra_nvme_args(cmd: &mut Command) {
    for controller in 0..extra_nvme_controllers() {
        let id = format!("extra-nvme{controller}");
        if controller != 0 || !multi_namespace_nvme() {
            cmd.args([
                "-blockdev",
                &format!("driver=null-co,node-name={id},size=67108864,read-zeroes=on"),
            ]);
            cmd.args([
                "-device",
                &format!("nvme,serial=extra{controller},drive={id}"),
            ]);
            continue;
        }

        cmd.args(["-device", &format!("nvme,serial=extra{controller},id={id}")]);
        for nsid in 1..=EXTRA_NVME_NAMESPACES {
            let node = format!("{id}-ns{nsid}");
            cmd.args([
                "-blockdev",
                &format!("driver=null-co,node-name={node},size=67108864,read-zeroes=on"),
            ]);
            cmd.args([
                "-device",
                &format!("nvme-ns,drive={node},bus={id},nsid={nsid}"),
            ]);
        }
    }
}

/// In addition to booting, require successful registration of every controller.
fn check_nvme_controller_count(output: &str, extra: u32) -> Result<(), String> {
    let controllers = extra as usize + 1;
    let registered = output
        .lines()
        .filter(|line| line.contains("NVMe controller at") && line.contains("initialized"))
        .count();
    if registered != controllers {
        return Err(format!(
            "{registered} of {controllers} NVMe controllers registered"
        ));
    }

    Ok(())
}

fn check_nvme_namespace_publication(output: &str, extra: u32) -> Result<(), String> {
    let controllers = extra as usize + 1;
    // Check each namespace, not just the total: two installs for one NSID
    // must not conceal a missing NSID, or an unsuccessful installation.
    let mut installed = std::collections::BTreeSet::new();
    for line in output.lines() {
        let Some((_, marker)) = line.split_once("NVMe StorageSecurity installed: controller ")
        else {
            continue;
        };
        let (controller, nsid) = marker
            .trim()
            .split_once(", namespace ")
            .and_then(|(c, n)| Some((c.parse::<usize>().ok()?, n.parse::<u32>().ok()?)))
            .ok_or_else(|| format!("invalid NVMe namespace marker: {marker}"))?;
        if !installed.insert((controller, nsid)) {
            return Err(format!("duplicate NVMe namespace marker: {marker}"));
        }
    }
    for controller in 0..controllers {
        let count = if controller == 0 {
            EXTRA_NVME_NAMESPACES
        } else {
            1
        };
        for nsid in 1..=count {
            if !installed.remove(&(controller, nsid)) {
                return Err(format!(
                    "NVMe controller {controller}, namespace {nsid} not published"
                ));
            }
        }
    }
    if !installed.is_empty() {
        return Err(format!("unexpected NVMe namespaces: {installed:?}"));
    }
    Ok(())
}

/// Add storage arguments for aarch64 (SBSA)
fn add_storage_args_aarch64(cmd: &mut Command, config: &QemuConfig, disk_path: &Path) {
    let disk_path_str = disk_path.to_string_lossy();
    match config.storage {
        StorageType::Usb => {
            cmd.args(["-device", "qemu-xhci,id=xhci"]);
            cmd.args([
                "-drive",
                &format!("file={},if=none,id=usbdisk,format=raw", disk_path_str),
            ]);
            cmd.args(["-device", "usb-storage,drive=usbdisk,bus=xhci.0"]);
        }
        StorageType::Ahci => {
            cmd.args([
                "-drive",
                &format!("file={},if=none,id=disk0,format=raw", disk_path_str),
            ]);
            cmd.args(["-device", "ide-hd,drive=disk0,bus=ide.0"]);
        }
        StorageType::Nvme => {
            cmd.args([
                "-drive",
                &format!(
                    "file={},if=none,id=nvme0,format=raw,media=disk",
                    disk_path_str
                ),
            ]);
            cmd.args(["-device", "nvme,serial=deadbeef,drive=nvme0"]);
        }
        StorageType::Sdhci => {
            // This shouldn't be reached due to validation in build_qemu_command_aarch64,
            // but handle gracefully
            unreachable!("SDHCI is not supported on SBSA");
        }
    }
}

/// Check if KVM is available
fn is_kvm_available() -> bool {
    Path::new("/dev/kvm").exists()
        && std::fs::metadata("/dev/kvm")
            .map(|m| !m.permissions().readonly())
            .unwrap_or(false)
}

/// Run QEMU interactively (for `xtask run`)
pub fn run_qemu(config: &QemuConfig, disk_path: Option<&Path>, runtime_replay: bool) -> Result<()> {
    // Create a temporary disk if none provided
    let temp_disk;
    let disk = if let Some(path) = disk_path {
        path.to_path_buf()
    } else {
        temp_disk = tempfile::NamedTempFile::new()?;
        // Create a minimal test disk
        crate::disk::create_test_disk(
            temp_disk.path().to_string_lossy().as_ref(),
            None,
            config.arch,
        )?;
        temp_disk.path().to_path_buf()
    };

    let (mut cmd, _runtime_flash) = build_qemu_command(config, &disk, runtime_replay)?;

    // Start swtpm for TPM emulation if requested.
    let _swtpm = if config.enable_tpm {
        match spawn_swtpm() {
            Ok((swtpm, tpm_args)) => {
                for arg in &tpm_args {
                    cmd.arg(arg);
                }
                println!("TPM 2.0 emulation enabled via swtpm");
                Some(swtpm)
            }
            Err(e) => {
                eprintln!("Warning: failed to start swtpm: {}", e);
                None
            }
        }
    } else {
        None
    };

    // For interactive mode, use inherited stdio
    cmd.stdin(Stdio::inherit());
    cmd.stdout(Stdio::inherit());
    cmd.stderr(Stdio::inherit());

    println!(
        "=== CrabEFI QEMU ({:?}, {:?}) ===",
        config.arch, config.storage
    );
    println!("coreboot ROM: {}", config.coreboot_rom);
    if let Some(ref tfa) = config.tfa_flash {
        println!("TF-A flash: {}", tfa);
    }
    println!("Press Ctrl+A X to exit QEMU");
    println!("==========================================\n");

    let status = cmd.status().context("failed to run QEMU")?;
    // _swtpm dropped here

    // isa-debug-exit encodes the runtime test's success byte (0x10) as 33.
    if !status.success() && !(runtime_replay && status.code() == Some(33)) {
        bail!("QEMU exited with status: {:?}", status.code());
    }

    Ok(())
}

/// Boot headless QEMU and capture the emulated display once the UI is up.
///
/// Uses the QEMU human monitor over a unix socket: `screendump` works with
/// `-display none`, so no compositor or windowing system is needed.  The
/// moment to capture is detected by watching the serial log for the boot
/// manager's menu messages.
pub fn run_screenshot(
    config: &QemuConfig,
    disk_path: Option<&Path>,
    out: &Path,
    timeout_secs: u64,
) -> Result<()> {
    use std::time::Duration;

    if !matches!(config.arch, Arch::X86_64) {
        bail!("screenshot is currently only supported on x86_64");
    }

    let extension = out
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    if !matches!(extension.as_deref(), Some("png" | "ppm")) {
        bail!("screenshot output must have a .png or .ppm extension");
    }

    // Create a temporary disk if none provided (same default as run_qemu)
    let temp_disk;
    let disk = if let Some(path) = disk_path {
        path.to_path_buf()
    } else {
        temp_disk = tempfile::NamedTempFile::new()?;
        crate::disk::create_test_disk(
            temp_disk.path().to_string_lossy().as_ref(),
            None,
            config.arch,
        )?;
        temp_disk.path().to_path_buf()
    };

    let temp_dir = tempfile::tempdir()?;
    let serial_log = temp_dir.path().join("serial.log");
    let mon_sock = temp_dir.path().join("monitor.sock");
    let ppm = temp_dir.path().join("capture.ppm");

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args(["-machine", "q35"]);
    cmd.args(["-bios", &config.coreboot_rom]);
    cmd.args(["-m", "512M"]);
    cmd.arg("-no-reboot");
    // No display backend at all — the emulated VGA still exists and the
    // monitor can screendump it.
    cmd.args(["-display", "none"]);
    // Serial to a file so we can watch for the menu marker.
    cmd.args(["-serial", &format!("file:{}", serial_log.display())]);
    // Human monitor on a unix socket for screendump.
    cmd.args([
        "-monitor",
        &format!("unix:{},server,nowait", mon_sock.display()),
    ]);
    add_storage_args_x86_64(&mut cmd, config, &disk, disk_path.is_some());
    if !config.disable_kvm && is_kvm_available() {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        cmd.args(["-cpu", "max"]);
    }
    for arg in &config.extra_devices {
        cmd.arg(arg);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());

    let mut child = cmd.spawn().context("failed to start QEMU")?;

    let result = capture_when_ready(
        &mut child,
        &serial_log,
        &mon_sock,
        &ppm,
        out,
        Duration::from_secs(timeout_secs),
    );
    cleanup_child(&mut child);
    result
}

/// Wait for the UI marker on serial, then trigger `screendump` via the
/// monitor socket and move the result to `out`.
fn capture_when_ready(
    child: &mut Child,
    serial_log: &Path,
    mon_sock: &Path,
    ppm: &Path,
    out: &Path,
    timeout: std::time::Duration,
) -> Result<()> {
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() > deadline {
            bail!("timed out waiting for the UI (no menu marker on serial)");
        }
        if let Some(status) = child.try_wait()? {
            bail!("QEMU exited before the UI appeared: {}", status);
        }
        if let Ok(text) = std::fs::read_to_string(serial_log) {
            // ponytail: these two markers cover the boot menu and the
            // no-media screen; add more markers for other screens.
            if text.contains("Showing boot menu...") || text.contains("No bootable media found!") {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    // Let the UI finish its first full paint (the boot menu has a 5s
    // countdown by default, so don't dawdle).
    std::thread::sleep(std::time::Duration::from_millis(700));

    let mut mon = UnixStream::connect(mon_sock).context("failed to connect QEMU monitor socket")?;
    mon.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;

    let mut response = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !response.ends_with(b"(qemu) ") {
        match mon.read(&mut buffer) {
            Ok(0) => bail!("QEMU monitor closed before becoming ready"),
            Ok(count) => response.extend_from_slice(&buffer[..count]),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                bail!("timed out waiting for the QEMU monitor prompt")
            }
            Err(error) => return Err(error.into()),
        }
    }

    writeln!(mon, "screendump {}", ppm.display())?;
    mon.flush()?;

    response.clear();
    while !response.ends_with(b"(qemu) ") {
        match mon.read(&mut buffer) {
            Ok(0) => bail!("QEMU monitor closed before screendump completed"),
            Ok(count) => response.extend_from_slice(&buffer[..count]),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                bail!("timed out waiting for screendump to complete")
            }
            Err(error) => return Err(error.into()),
        }
    }
    if !ppm.is_file() || ppm.metadata()?.len() == 0 {
        bail!("screendump produced no image data");
    }

    let extension = out
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase);
    if extension.as_deref() == Some("png") {
        match Command::new("magick").arg(ppm).arg(out).status() {
            Ok(s) if s.success() => {}
            _ => {
                std::fs::copy(ppm, out.with_extension("ppm"))?;
                bail!(
                    "ImageMagick 'magick' not found; wrote {} instead",
                    out.with_extension("ppm").display()
                );
            }
        }
    } else if extension.as_deref() == Some("ppm") {
        std::fs::copy(ppm, out)?;
    } else {
        bail!("screenshot output must have a .png or .ppm extension");
    }
    println!("Screenshot written to {}", out.display());
    Ok(())
}

fn storage_security_test_passed(output: &str) -> bool {
    output.contains("STORAGE SECURITY TEST COMPLETED")
        && output.contains("STORAGE SECURITY TEST PASSED")
        && !output.contains("[FAIL]")
}

/// How an early-stop marker is matched against captured QEMU output.
#[derive(Clone, Copy, Debug)]
enum StopMarker<'a> {
    /// Match anywhere in the captured output.
    Substring(&'a str),
    /// Match only as a standalone trimmed line (e.g. to ignore kernel cmdline).
    ExactLine(&'a str),
}

impl StopMarker<'_> {
    fn matches(self, output: &str) -> bool {
        match self {
            Self::Substring(needle) => output.contains(needle),
            Self::ExactLine(needle) => output.lines().any(|line| line.trim() == needle),
        }
    }
}

/// Serial markers that indicate a test app has finished and QEMU can be stopped
/// early instead of waiting out the full timeout.
///
/// Apps that exit QEMU themselves (such as `image-exit-test`, `directory-test`,
/// and `runtime-image-test`) return an empty slice so QEMU is allowed to exit
/// cleanly on its own.
fn early_stop_markers(app_name: &str) -> &'static [StopMarker<'static>] {
    match app_name {
        "hello" => &[StopMarker::Substring("EFI app executed successfully!")],
        "mm-gate-test" => &[StopMarker::Substring("MMGATE DONE")],
        "mm-seal-test" => &[StopMarker::Substring(
            "payload MM did not end the firmware phase",
        )],
        "storage-security-test" => &[StopMarker::Substring("STORAGE SECURITY TEST COMPLETED")],
        "secure-boot-test" => &[
            StopMarker::Substring("All Secure Boot tests passed!"),
            StopMarker::Substring("Some Secure Boot tests failed!"),
        ],
        "rng-test" => &[
            StopMarker::Substring("All RNG tests passed!"),
            StopMarker::Substring("Some RNG tests FAILED!"),
        ],
        "protocol-notify-test" => &[
            StopMarker::Substring("All protocol notify tests passed!"),
            StopMarker::Substring("Some protocol notify tests FAILED!"),
        ],
        "tcg-test" => &[
            StopMarker::Substring("All TCG tests passed!"),
            StopMarker::Substring("Some TCG tests failed!"),
        ],
        "device-path-test" => &[
            StopMarker::Substring("All device path tests passed!"),
            StopMarker::Substring("Some device path tests FAILED!"),
        ],
        "capsule-test" => &[
            StopMarker::Substring("All capsule tests passed!"),
            StopMarker::Substring("Some capsule tests failed!"),
        ],
        "grub-linux" => &[StopMarker::Substring("UROOT_BOOT_SUCCESS")],
        app if crate::ext_linux_filesystem(app).is_some() => {
            &[StopMarker::ExactLine(crate::disk::EXT_BOOT_SUCCESS)]
        }
        _ => &[],
    }
}

/// Run integration tests in QEMU
pub fn run_tests(config: &QemuConfig, disk_path: &Path, app_name: &str) -> Result<()> {
    if app_name == "fwui-test" {
        return fwui::run(config, disk_path);
    }
    if app_name == "native-only-fat-linux" {
        return native_fat::run(config, disk_path);
    }
    if app_name == "boot-policy-test" {
        return boot_policy::run(config, disk_path);
    }
    if app_name == "ab-update-test" {
        return ab_update::run(config, disk_path);
    }
    if app_name == "boot-events-test" {
        return boot_events::run(config, disk_path);
    }
    if app_name == "secure-boot-auth-test" {
        return secure_boot_auth::run(config, disk_path);
    }
    let scenario = CaptureScenario::for_test_app(app_name);
    println!(
        "=== CrabEFI Integration Tests ({}, {:?}) ===\n",
        app_name, config.arch
    );

    // Run QEMU and capture output
    println!("Running tests in QEMU...\n");
    let stop_markers = early_stop_markers(app_name);
    let result = run_qemu_with_capture(config, disk_path, scenario, stop_markers)?;

    // Keep firmware memory metrics visible in successful CI runs.
    for line in result
        .output
        .lines()
        .filter(|line| line.contains("MEMORY_REPORT"))
    {
        println!("{line}");
    }

    // Analyze results
    println!("\n=== Test Results ===");
    println!("Output captured: {} bytes", result.output.len());

    // Check for expected output based on app
    let mut passed = 0;
    let mut failed = 0;

    match app_name {
        "mm-gate-test" => {
            let fails = result
                .output
                .lines()
                .filter(|l| l.contains("MMGATE FAIL"))
                .count();
            let passes = result
                .output
                .lines()
                .filter(|l| l.contains("MMGATE PASS"))
                .count();
            for line in result.output.lines().filter(|l| l.contains("MMGATE ")) {
                println!("  {}", line.trim());
            }
            // Every gate must have been checked; a skipped run proves nothing.
            const GATES: [&str; 7] = [
                "ping",
                "ring0-flash-write-blocked",
                "firmware-write-denied",
                "firmware-variable-denied",
                "setup-authorize-denied",
                "second-load-refused",
                "mm-still-answers",
            ];
            let missing: Vec<_> = GATES
                .iter()
                .filter(|gate| {
                    !result
                        .output
                        .lines()
                        .any(|line| line.trim_end().ends_with(&format!("MMGATE PASS {gate}")))
                })
                .collect();
            for gate in &missing {
                println!("  missing MMGATE PASS {gate}");
            }
            if result.output.contains("MMGATE DONE")
                && fails == 0
                && missing.is_empty()
                && !result.output.contains("MMGATE SKIP")
            {
                println!("[PASS] mm_gate: {passes} checks passed");
                passed += 1;
            } else {
                println!("[FAIL] mm_gate: {fails} failed checks or no MMGATE DONE");
                failed += 1;
            }
        }
        "mm-seal-test" => {
            if std::env::var_os("CRABEFI_PAYLOAD_MM").is_none() {
                bail!("mm-seal-test needs CRABEFI_PAYLOAD_MM=1");
            }
            if result
                .output
                .contains("payload MM did not end the firmware phase")
            {
                println!(
                    "[PASS] mm_seal_refused: the boot stopped when MM did not confirm READY_TO_BOOT"
                );
                passed += 1;
            } else {
                println!("[FAIL] mm_seal_refused: no refusal logged");
                failed += 1;
            }
            if result.output.contains("Hello from CrabEFI!") {
                println!(
                    "[FAIL] mm_seal_no_app: the boot option ran with MM's firmware phase open"
                );
                failed += 1;
            } else {
                println!("[PASS] mm_seal_no_app: no boot option ran");
                passed += 1;
            }
        }
        "hello" => {
            // Test 1: Check if "Hello from CrabEFI!" appears
            if result.output.contains("Hello from CrabEFI!") {
                println!("[PASS] hello_output: Hello message printed");
                passed += 1;
            } else {
                println!("[FAIL] hello_output: Expected 'Hello from CrabEFI!' in output");
                failed += 1;
            }

            // Test 2: Check if EFI app executed successfully
            if result.output.contains("EFI app executed successfully!") {
                println!("[PASS] efi_app_executed: EFI application ran successfully");
                passed += 1;
            } else {
                println!("[FAIL] efi_app_executed: EFI application did not complete");
                failed += 1;
            }

            let extra = extra_nvme_controllers();
            if config.arch == Arch::X86_64
                && matches!(config.storage, StorageType::Nvme)
                && extra != 0
            {
                match check_nvme_controller_count(&result.output, extra) {
                    Ok(()) => {
                        println!("[PASS] extra_nvme: every controller registered");
                        passed += 1;
                    }
                    Err(reason) => {
                        println!("[FAIL] extra_nvme: {reason}");
                        failed += 1;
                    }
                }
                if multi_namespace_nvme() {
                    match check_nvme_namespace_publication(&result.output, extra) {
                        Ok(()) => {
                            println!("[PASS] multi_namespace_nvme: every namespace published");
                            passed += 1;
                        }
                        Err(reason) => {
                            println!("[FAIL] multi_namespace_nvme: {reason}");
                            failed += 1;
                        }
                    }
                }
            }
        }
        "storage-security-test" => {
            // Check for storage security test markers
            if result.output.contains("Storage Security Protocol Test") {
                println!("[PASS] test_started: Storage security test started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: Test did not start");
                failed += 1;
            }

            // All probes may skip, but an operation error must fail the run.
            if storage_security_test_passed(&result.output) {
                println!("[PASS] completed: Storage security test completed without failures");
                passed += 1;
            } else {
                println!("[FAIL] completed: Storage security test failed or did not finish");
                failed += 1;
            }
        }
        "secure-boot-test" => {
            // Check for Secure Boot test markers
            if result.output.contains("Secure Boot Test Suite") {
                println!("[PASS] test_started: Secure Boot test suite started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: Secure Boot test did not start");
                failed += 1;
            }

            // Check for passing tests section
            if result.output.contains("Passing Tests") {
                println!("[PASS] passing_tests_section: Passing tests section found");
                passed += 1;
            } else {
                println!("[FAIL] passing_tests_section: Missing passing tests section");
                failed += 1;
            }

            // Check for failing tests section
            if result.output.contains("Failing Tests") {
                println!("[PASS] failing_tests_section: Failing tests section found");
                passed += 1;
            } else {
                println!("[FAIL] failing_tests_section: Missing failing tests section");
                failed += 1;
            }

            // Check for results summary
            if result.output.contains("Results:") {
                println!("[PASS] results_summary: Test results summary found");
                passed += 1;
            } else {
                println!("[FAIL] results_summary: Missing results summary");
                failed += 1;
            }

            // Check for specific SecureBoot tests
            if result.output.contains("read_secure_boot") {
                println!("[PASS] sb_read_test: SecureBoot read test executed");
                passed += 1;
            }

            if result.output.contains("read_setup_mode") {
                println!("[PASS] sm_read_test: SetupMode read test executed");
                passed += 1;
            }

            if result.output.contains("mode_consistency") {
                println!("[PASS] consistency_test: Mode consistency test executed");
                passed += 1;
            }

            // Check for any failed tests in output
            // Count [FAIL] occurrences in the actual test output
            let fail_count = result.output.matches("[FAIL]").count();
            if fail_count == 0 {
                println!("[PASS] no_internal_failures: No test failures detected");
                passed += 1;
            } else {
                println!(
                    "[WARN] internal_failures: {} test failures detected",
                    fail_count
                );
                // Don't count this as a framework failure - the tests themselves report status
            }

            // Final check: did all tests pass?
            if result.output.contains("All Secure Boot tests passed!") {
                println!("[PASS] all_tests_passed: All Secure Boot tests passed");
                passed += 1;
            } else {
                println!("[FAIL] all_tests_passed: Secure Boot tests failed or did not finish");
                failed += 1;
            }
        }
        "rng-test" => {
            // Check that the test app started
            if result.output.contains("RNG Protocol Test") {
                println!("[PASS] test_started: RNG protocol test started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: RNG protocol test did not start");
                failed += 1;
            }

            // Check protocol was located
            if result.output.contains("[PASS] locate_protocol") {
                println!("[PASS] locate_protocol: RNG protocol found");
                passed += 1;
            } else {
                println!("[FAIL] locate_protocol: RNG protocol not found");
                failed += 1;
            }

            // Check GetInfo works
            if result.output.contains("[PASS] get_info") {
                println!("[PASS] get_info: Algorithm enumeration succeeded");
                passed += 1;
            } else {
                println!("[FAIL] get_info: Algorithm enumeration failed");
                failed += 1;
            }

            // Check random byte generation
            if result.output.contains("[PASS] get_rng_default") {
                println!("[PASS] get_rng_default: Default algorithm produced random bytes");
                passed += 1;
            } else {
                println!("[FAIL] get_rng_default: Default algorithm failed");
                failed += 1;
            }

            // Check uniqueness
            if result.output.contains("[PASS] uniqueness") {
                println!("[PASS] uniqueness: Multiple calls return different data");
                passed += 1;
            } else {
                println!("[FAIL] uniqueness: Multiple calls returned identical data");
                failed += 1;
            }

            // Check all tests passed
            if result.output.contains("All RNG tests passed!") {
                println!("[PASS] all_passed: All RNG tests passed");
                passed += 1;
            } else {
                println!("[FAIL] all_passed: Not all RNG tests passed");
                failed += 1;
            }
        }
        "image-exit-test" => {
            // On x86-64 the test also exits Boot Services from an image whose
            // notify function writes to the console, then resets, which ends
            // QEMU before the timeout.
            let exit_notified = config.arch != Arch::X86_64
                || (result
                    .output
                    .contains("ExitBootServices notify wrote to the console")
                    && result.exited_cleanly);
            if result.output.contains("All image exit tests passed!")
                && !result.output.contains("[FAIL] image_exit")
                && exit_notified
            {
                println!("[PASS] image_exit: Nested Exit, exit data, and image cleanup");
                passed += 1;
            } else {
                println!("[FAIL] image_exit: Image lifecycle test did not pass");
                failed += 1;
            }
        }
        "protocol-notify-test" => {
            if result.output.contains("RegisterProtocolNotify Test") {
                println!("[PASS] test_started: protocol notify test started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: protocol notify test did not start");
                failed += 1;
            }

            // Each check is asserted individually so a regression names itself
            // instead of only collapsing the final summary line.
            for (marker, label) in [
                ("[PASS] timer notification", "timer_notification"),
                ("[PASS] register_notify", "register_notify"),
                ("[PASS] empty_queue", "empty_queue"),
                ("[PASS] install_signals", "install_signals"),
                ("[PASS] drain_once", "drain_once"),
                ("[PASS] locate_handle_buffer", "locate_handle_buffer"),
                ("[PASS] guid_scoping", "guid_scoping"),
                ("[PASS] unknown_registration", "unknown_registration"),
                ("[PASS] close_event", "close_event"),
                ("[PASS] transaction", "transaction"),
            ] {
                if result.output.contains(marker) {
                    println!("[PASS] {label}");
                    passed += 1;
                } else {
                    println!("[FAIL] {label}");
                    failed += 1;
                }
            }

            if result.output.contains("All protocol notify tests passed!") {
                println!("[PASS] all_passed: All protocol notify tests passed");
                passed += 1;
            } else {
                println!("[FAIL] all_passed: Not all protocol notify tests passed");
                failed += 1;
            }
        }
        "grub-linux" => {
            // ── GRUB + Linux + u-root boot-chain test ────────────────
            // Full boot path: CrabEFI -> GRUB -> Linux -> u-root init.
            // u-root prints UROOT_BOOT_SUCCESS from its -uinitcmd.

            // Check that Linux actually started
            if result.output.contains("Linux version") {
                println!("[PASS] linux_started: Linux kernel started (saw 'Linux version')");
                passed += 1;
            } else {
                println!("[FAIL] linux_started: 'Linux version' not found in output");
                failed += 1;
            }

            // Check that u-root userspace reached its init
            if result.output.contains("UROOT_BOOT_SUCCESS") {
                println!("[PASS] userspace: u-root init reached userspace");
                passed += 1;
            } else {
                println!("[FAIL] userspace: 'UROOT_BOOT_SUCCESS' not found in output");
                failed += 1;
            }
        }
        app if crate::ext_linux_filesystem(app).is_some() => {
            // The kernel logs its command line too. Only a standalone marker
            // line proves that /bbin/echo ran from the ext-backed initramfs.
            if result
                .output
                .lines()
                .any(|line| line.trim() == crate::disk::EXT_BOOT_SUCCESS)
            {
                println!("[PASS] ext_userspace: Linux ran the initramfs from the ext volume");
                passed += 1;
            } else {
                println!("[FAIL] ext_userspace: Initramfs marker not found in output");
                failed += 1;
            }
            if app == "native-only-linux" {
                if result
                    .output
                    .contains("Native-only boot: UEFI services are disabled")
                    && !result.output.contains("EFI System Table at:")
                {
                    println!("[PASS] native_only: Booted without publishing EFI services");
                    passed += 1;
                } else {
                    println!("[FAIL] native_only: Expected a native-only payload");
                    failed += 1;
                }
            }
        }
        "tcg-test" => {
            // TCG (TPM 1.2) and TCG2 (TPM 2.0) protocol tests
            if result.output.contains("TCG Protocol Test") {
                println!("[PASS] test_started: TCG protocol test started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: TCG protocol test did not start");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_locate") {
                println!("[PASS] tcg2_locate: TCG2 protocol found");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_locate: TCG2 protocol not found");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_get_capability") {
                println!("[PASS] tcg2_get_capability: GetCapability succeeded");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_get_capability: GetCapability failed");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_hardware_tpm") {
                println!("[PASS] tcg2_hardware_tpm: Hardware TPM via swtpm is active");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_hardware_tpm: Hardware TPM via swtpm was not active");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_get_event_log") {
                println!("[PASS] tcg2_get_event_log: Event log available");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_get_event_log: Event log unavailable");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_hash_log_extend") {
                println!("[PASS] tcg2_hash_log_extend: HashLogExtendEvent succeeded");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_hash_log_extend: HashLogExtendEvent failed");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_get_active_pcr_banks") {
                println!("[PASS] tcg2_get_active_pcr_banks: active banks reported correctly");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_get_active_pcr_banks: active banks not reported correctly");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_set_active_pcr_banks") {
                println!("[PASS] tcg2_set_active_pcr_banks: current bank set accepted");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_set_active_pcr_banks: current bank set rejected");
                failed += 1;
            }

            if result
                .output
                .contains("[PASS] tcg2_get_result_of_set_active_pcr_banks")
            {
                println!("[PASS] tcg2_get_result_of_set_active_pcr_banks: no pending operation");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_get_result_of_set_active_pcr_banks: unexpected result");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_submit_command") {
                println!("[PASS] tcg2_submit_command: SubmitCommand returned an expected status");
                passed += 1;
            } else {
                println!(
                    "[FAIL] tcg2_submit_command: SubmitCommand did not return an expected status"
                );
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_log_replay") {
                println!("[PASS] tcg2_log_replay: event log replays TPM PCRs 0-7");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_log_replay: event log does not match TPM PCRs 0-7");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_boot_measurements") {
                println!("[PASS] tcg2_boot_measurements: firmware boot events measured");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_boot_measurements: firmware boot events missing");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg2_acpi_log") {
                println!("[PASS] tcg2_acpi_log: ACPI TPM2 log area holds the event log");
                passed += 1;
            } else {
                println!("[FAIL] tcg2_acpi_log: ACPI TPM2 log area is not the event log");
                failed += 1;
            }

            if result.output.contains("[PASS] tcg1_locate") {
                println!("[PASS] tcg1_locate: TCG (TPM 1.2) protocol found");
                passed += 1;
            } else {
                println!("[FAIL] tcg1_locate: TCG (TPM 1.2) protocol not found");
                failed += 1;
            }

            if result.output.contains("All TCG tests passed!") {
                println!("[PASS] all_passed: All TCG tests passed");
                passed += 1;
            } else {
                println!("[FAIL] all_passed: Not all TCG tests passed");
                failed += 1;
            }
        }
        "directory-test" => {
            match filesystem::validate(&result.output, matches!(config.storage, StorageType::Usb)) {
                Ok(()) => {
                    println!("[PASS] filesystem: directory and mutation/protection checks passed");
                    passed += 1;
                }
                Err(error) => {
                    println!("[FAIL] filesystem: {error}");
                    failed += 1;
                }
            }
        }
        "device-path-test" => {
            // Check that the test app started
            if result.output.contains("Device Path Protocol Test Suite") {
                println!("[PASS] test_started: Device Path test suite started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: Device Path test did not start");
                failed += 1;
            }

            // Check protocol discovery
            for (tag, label) in [
                ("locate_utilities", "Device Path Utilities"),
                ("locate_to_text", "Device Path To Text"),
                ("locate_from_text", "Device Path From Text"),
            ] {
                let pattern = format!("[PASS] {}", tag);
                if result.output.contains(&pattern) {
                    println!("[PASS] {}: {} protocol found", tag, label);
                    passed += 1;
                } else {
                    println!("[FAIL] {}: {} protocol not found", tag, label);
                    failed += 1;
                }
            }

            // Check key functional tests
            for tag in [
                "create_device_node",
                "get_size",
                "duplicate",
                "append_device_path",
                "append_both_null",
                "is_multi_instance_multi",
                "get_next_instance_1",
                "get_next_instance_2",
                "node_to_text_pci",
                "path_to_text_pci_root",
                "node_to_text_acpi_pnp",
                "text_to_node_pci_root",
                "text_to_node_acpi_pnp",
                "text_to_path_pci",
                "round_trip",
            ] {
                let pattern = format!("[PASS] {}", tag);
                if result.output.contains(&pattern) {
                    println!("[PASS] {}", tag);
                    passed += 1;
                } else if result.output.contains(&format!("[FAIL] {}", tag)) {
                    println!("[FAIL] {}", tag);
                    failed += 1;
                } else {
                    println!("[FAIL] {}: no result reported", tag);
                    failed += 1;
                }
            }

            // Check overall result
            if result.output.contains("All device path tests passed!") {
                println!("[PASS] all_passed: All device path tests passed");
                passed += 1;
            } else {
                println!("[FAIL] all_passed: device path tests failed or did not finish");
                failed += 1;
            }
        }
        "capsule-test" => {
            // Check that the test app started
            if result.output.contains("Capsule Update Test Suite") {
                println!("[PASS] test_started: Capsule test suite started");
                passed += 1;
            } else {
                println!("[FAIL] test_started: Capsule test suite did not start");
                failed += 1;
            }

            // Check OsIndicationsSupported was set by firmware (as read by
            // the app; the firmware's own Info message is off by default)
            if result.output.contains("OsIndicationsSupported = ") {
                println!("[PASS] firmware_os_ind: Firmware set OsIndicationsSupported");
                passed += 1;
            } else {
                println!("[FAIL] firmware_os_ind: Firmware did not set OsIndicationsSupported");
                failed += 1;
            }

            // Check individual test results from the EFI app
            let test_names: &[&str] = if crate::capsule_on_disk_only() {
                &[
                    "os_ind_supported_read",
                    "os_ind_fmp_capsule_bit",
                    "os_ind_file_capsule_bit",
                    "query_caps_persist_unsupported",
                    "update_capsule_null_rejected",
                    "update_capsule_runtime_unsupported",
                    "query_caps_runtime_unsupported",
                    "capsule_update_data_deleted",
                ]
            } else {
                &[
                    "os_ind_supported_read",
                    "os_ind_fmp_capsule_bit",
                    "os_ind_file_capsule_bit",
                    "query_caps_call",
                    "query_caps_max_size",
                    "update_capsule_null_rejected",
                ]
            };
            for test_name in test_names {
                let pass_marker = format!("[PASS] {}", test_name);
                let fail_marker = format!("[FAIL] {}", test_name);
                if result.output.contains(&pass_marker) {
                    println!("[PASS] {}: Test passed", test_name);
                    passed += 1;
                } else if result.output.contains(&fail_marker) {
                    println!("[FAIL] {}: Test failed", test_name);
                    failed += 1;
                } else {
                    println!("[FAIL] {}: Test not executed", test_name);
                    failed += 1;
                }
            }

            // Check for UpdateCapsule/QueryCapsuleCapabilities in RT properties
            if result.output.contains("UpdateCapsule") || result.output.contains("query_caps_call")
            {
                // At least one capsule runtime service was exercised
            }

            // Overall result
            if result.output.contains("All capsule tests passed!") {
                println!("[PASS] all_passed: All capsule tests passed");
                passed += 1;
            } else if result.output.contains("Some capsule tests failed!") {
                println!("[FAIL] all_passed: Some capsule tests failed");
                failed += 1;
            }
        }
        "runtime-image-test" | "runtime-replay-interrupt-test" => {
            if app_name == "runtime-replay-interrupt-test" {
                if result
                    .output
                    .contains("replay fault injection: reset before the journal acknowledgement")
                {
                    println!("[PASS] replay_interrupted: replay reset after persisting a record");
                    passed += 1;
                } else {
                    println!("[FAIL] replay_interrupted: the fault was not injected");
                    failed += 1;
                }
            }
            if result.output.contains("RUNTIME IMAGE TEST PASSED") {
                println!(
                    "[PASS] runtime_image_boundary: all Runtime Services entries are image code"
                );
                passed += 1;
            } else {
                println!("[FAIL] runtime_image_boundary: runtime image marker missing");
                failed += 1;
            }
            if !matches!(config.arch, Arch::X86_64)
                || result.output.contains("RUNTIME POST SVAM PASSED")
            {
                println!(
                    "[PASS] runtime_post_svam: variable, conversion, and reset paths survived SVAM"
                );
                passed += 1;
            } else {
                println!("[FAIL] runtime_post_svam: post-SVAM marker missing");
                failed += 1;
            }
            // A reset in the middle of the boot loses the capsule staged at
            // runtime, so the interrupted run only checks the variables.
            if !matches!(config.arch, Arch::X86_64)
                || (result
                    .output
                    .contains("RUNTIME DEFERRED VARIABLE REPLAY PASSED")
                    && (app_name == "runtime-replay-interrupt-test"
                        || result.output.contains("RUNTIME CAPSULE CONSUMPTION PASSED")))
            {
                println!(
                    "[PASS] runtime_two_boot_replay: deferred variable replayed and capsule consumed"
                );
                passed += 1;
            } else {
                println!("[FAIL] runtime_two_boot_replay: second-boot replay markers missing");
                failed += 1;
            }
        }
        _ => {
            // Generic test: just check if CrabEFI booted
            if result.output.contains("CrabEFI") {
                println!("[PASS] crabefi_boot: CrabEFI initialized");
                passed += 1;
            } else {
                println!("[FAIL] crabefi_boot: CrabEFI did not initialize");
                failed += 1;
            }
        }
    }

    // Always check CrabEFI initialized
    if result.output.contains("CrabEFI") {
        println!("[PASS] crabefi_init: CrabEFI initialized");
        passed += 1;
    } else {
        println!("[FAIL] crabefi_init: CrabEFI did not initialize");
        failed += 1;
    }

    println!("\n=== Summary ===");
    println!("Passed: {}", passed);
    println!("Failed: {}", failed);

    if failed > 0 {
        println!("\n--- Captured Output ---");
        println!("{}", result.output);
        bail!("{} test(s) failed", failed);
    }

    if app_name == "directory-test" {
        crate::disk::check_test_filesystem(disk_path)?;
        if matches!(config.storage, StorageType::Usb) {
            filesystem::verify_persisted_write(disk_path)?;
            println!("[PASS] filesystem_persistence: independent payload readback passed");
        }
    }
    Ok(())
}

/// Run the UEFI SCT smoke subset and parse its serial/log output.
///
/// # Arguments
/// * `config` - QEMU configuration
/// * `disk_path` - Disk image containing the UEFI Shell and SCT package
///
/// # Returns
/// `Ok(())` only if every selected test has an explicit successful result and
/// complete assertion counters, with no errors or warnings.
pub fn run_uefi_sct_smoke_tests(
    config: &QemuConfig,
    disk_path: &Path,
    sequence: &sct::Sequence,
    report_dir: &Path,
) -> Result<()> {
    println!(
        "=== UEFI SCT Tests ({:?}, {} cases) ===\n",
        config.arch,
        sequence.names.len()
    );
    fs::create_dir_all(report_dir)?;
    // Fresh evidence for every run, without deleting a caller-supplied directory.
    let report_dir = tempfile::Builder::new()
        .prefix("sct-")
        .tempdir_in(report_dir)?
        .keep();
    fs::write(report_dir.join("sequence.seq"), &sequence.text)?;
    println!("SCT reports: {}", report_dir.display());
    println!("Running SCT sequence in QEMU...\n");

    let result = run_qemu_with_capture(config, disk_path, CaptureScenario::BootSmoke, &[])?;
    fs::write(report_dir.join("serial.log"), &result.output)?;
    let image = crate::disk::mtools_esp_image(disk_path);
    for directory in ["::/Sct/Overall", "::/Sct/Log", "::/Sct/Report"] {
        let status = Command::new("mcopy")
            .args(["-s", "-i", &image, directory])
            .arg(&report_dir)
            .status()
            .context("copying SCT reports")?;
        if !status.success() {
            println!("Could not copy {directory}; serial output retained");
        }
    }
    let summary_log = extract_sct_log(disk_path, "::/Sct/Overall/Summary.log")?;
    if let Some(ref summary) = summary_log {
        fs::write(report_dir.join("summary.log"), summary)?;
    }

    println!("\n=== SCT Smoke Results ===");
    println!("Serial output captured: {} bytes", result.output.len());
    if let Some(ref summary) = summary_log {
        println!("SCT Summary.log captured: {} bytes", summary.len());
        println!("\n--- SCT Summary.log ---\n{}", summary);
    } else {
        println!("SCT Summary.log was not produced or could not be copied");
    }

    let validated = summary_log
        .as_deref()
        .context("SCT Summary.log was not produced")
        .and_then(|summary| sct::validate(&result.output, summary, sequence));
    use sha2::Digest;
    let firmware_sha256 =
        crate::runtime::hex(&sha2::Sha256::digest(fs::read(&config.coreboot_rom)?));
    fs::write(
        report_dir.join("result.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "architecture": format!("{:?}", config.arch),
            "machine": "q35",
            "storage": format!("{:?}", config.storage),
            "coreboot_rom_sha256": firmware_sha256,
            "ci_revision": std::env::var("GITHUB_SHA").ok(),
            "selected_cases": sequence.names,
            "passed": validated.is_ok(),
            "verified_instances": validated.as_ref().ok(),
            "failure": validated.as_ref().err().map(|error| format!("{error:#}")),
        }))?,
    )?;
    let instances = match validated {
        Ok(instances) => instances,
        Err(error) => {
            println!("[FAIL] SCT: {error:#}");
            println!("\n--- Captured Output ---\n{}", result.output);
            return Err(error).context("UEFI SCT validation failed");
        }
    };
    println!(
        "[PASS] SCT: all {} selected cases across {} instances explicitly passed with zero errors or warnings",
        sequence.names.len(),
        instances
    );
    Ok(())
}

/// Run a Windows Boot Manager smoke test and parse its serial output.
///
/// The disk image is supplied by the caller because Windows and WinPE binaries
/// are not redistributable by CrabEFI. The image should be configured to print
/// a deterministic marker to COM1 after Windows or WinPE reaches userspace.
///
/// # Arguments
/// * `config` - QEMU configuration
/// * `disk_path` - Raw Windows/WinPE disk image
/// * `success_markers` - Serial markers; any one marker indicates success
///
/// # Returns
/// `Ok(())` if Windows reaches one of the configured markers without obvious
/// boot-manager or loader failures.
pub fn run_windows_boot_smoke_test(
    config: &QemuConfig,
    disk_path: &Path,
    success_markers: &[String],
) -> Result<()> {
    println!("=== Windows Boot Smoke Test ({:?}) ===\n", config.arch);
    println!("Running Windows/WinPE disk image in QEMU...\n");

    let failure_markers = [
        "No bootable device",
        "BOOTMGR is missing",
        "Windows failed to start",
        "Recovery",
        "Status: 0xc000",
        "0xc000000f",
        "0xc0000225",
        "Access Denied",
        "StartImage failed",
        "Error loading image",
        "CRABEFI: boot failed",
    ];
    validate_windows_markers(success_markers, &failure_markers)?;
    let stop_refs: Vec<StopMarker<'_>> = success_markers
        .iter()
        .map(|marker| StopMarker::Substring(marker.as_str()))
        .collect();
    let result = run_qemu_with_capture(config, disk_path, CaptureScenario::BootSmoke, &stop_refs)?;

    println!("\n=== Windows Boot Smoke Results ===");
    println!("Serial output captured: {} bytes", result.output.len());

    let mut passed = 0;
    let mut failed = 0;

    if result.output.contains("CrabEFI") {
        println!("[PASS] crabefi_started: CrabEFI produced serial output");
        passed += 1;
    } else {
        println!("[FAIL] crabefi_started: CrabEFI serial output was not observed");
        failed += 1;
    }

    let matched_markers = success_markers
        .iter()
        .filter(|marker| result.output.contains(marker.as_str()))
        .collect::<Vec<_>>();
    if matched_markers.is_empty() {
        println!(
            "[FAIL] windows_success_marker: none of {:?} appeared on serial",
            success_markers
        );
        failed += 1;
    } else {
        println!(
            "[PASS] windows_success_marker: matched {:?}",
            matched_markers
        );
        passed += 1;
    }

    let found_failures = failure_markers
        .iter()
        .filter(|marker| result.output.contains(**marker))
        .copied()
        .collect::<Vec<_>>();
    if found_failures.is_empty() {
        println!("[PASS] no_windows_failure_markers: no failure markers found");
        passed += 1;
    } else {
        println!(
            "[FAIL] no_windows_failure_markers: found markers {:?}",
            found_failures
        );
        failed += 1;
    }

    println!("\n=== Summary ===");
    println!("Passed: {}", passed);
    println!("Failed: {}", failed);

    if failed > 0 {
        println!("\n--- Captured Output ---");
        println!("{}", result.output);
        bail!("{} Windows boot smoke check(s) failed", failed);
    }

    Ok(())
}

fn validate_windows_markers(success: &[String], failure: &[&str]) -> Result<()> {
    if success.is_empty() || success.iter().any(|marker| marker.trim().is_empty()) {
        bail!("Windows success markers must not be empty");
    }
    if success
        .iter()
        .any(|success| failure.iter().any(|failure| success.contains(failure)))
    {
        bail!("Windows success marker overlaps a failure marker");
    }
    Ok(())
}

fn extract_sct_log(disk_path: &Path, src: &str) -> Result<Option<String>> {
    let temp_dir = tempfile::tempdir()?;
    let dest = temp_dir.path().join("sct.log");
    let image = crate::disk::mtools_esp_image(disk_path);
    let status = Command::new("mcopy")
        .args(["-i", &image, src])
        .arg(&dest)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("failed to run mcopy to extract SCT log")?;

    if !status.success() || !dest.exists() {
        return Ok(None);
    }

    let bytes = fs::read(dest)?;
    let utf16_le = bytes.starts_with(&[0xff, 0xfe])
        || bytes
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|byte| **byte == 0)
            .count()
            > bytes.len() / 8;
    let text = if utf16_le {
        let start = if bytes.starts_with(&[0xff, 0xfe]) {
            2
        } else {
            0
        };
        String::from_utf16_lossy(
            &bytes[start..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Ok(Some(text))
}

/// Run QEMU and capture serial output
fn run_qemu_with_capture(
    config: &QemuConfig,
    disk_path: &Path,
    scenario: CaptureScenario,
    stop_markers: &[StopMarker<'_>],
) -> Result<TestResult> {
    let timeout = config.timeout_secs.unwrap_or(60);

    match (config.arch, config.machine) {
        (Arch::X86_64, _) => {
            run_qemu_with_capture_x86_64(config, disk_path, timeout, scenario, stop_markers)
        }
        (Arch::Aarch64, Machine::Sbsa) => {
            run_qemu_with_capture_aarch64_sbsa(config, disk_path, timeout, stop_markers)
        }
        (Arch::Aarch64, Machine::Virt) => {
            run_qemu_with_capture_aarch64_virt(config, disk_path, timeout, stop_markers)
        }
        (Arch::Riscv64, _) => {
            run_qemu_with_capture_riscv64(config, disk_path, timeout, stop_markers)
        }
    }
}

/// Run a QEMU command while supervising its output, stopping early once any
/// marker in `stop_markers` has appeared and output has been quiet briefly.
fn run_qemu_supervised(
    cmd: &mut Command,
    timeout_secs: u64,
    stop_markers: &[StopMarker<'_>],
) -> Result<TestResult> {
    use std::io::Read;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("failed to execute QEMU")?;
    let stdout_pipe = child.stdout.take().expect("stdout piped");
    let stderr_pipe = child.stderr.take().expect("stderr piped");

    let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
    let spawn_reader = |mut pipe: Box<dyn Read + Send>, is_stderr: bool, tx: mpsc::Sender<_>| {
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match pipe.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.send((is_stderr, buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                }
            }
        })
    };
    let stdout_thread = spawn_reader(Box::new(stdout_pipe), false, tx.clone());
    let stderr_thread = spawn_reader(Box::new(stderr_pipe), true, tx);

    // Match GNU `timeout 0s`: zero disables the deadline.
    let deadline = (timeout_secs > 0).then(|| Instant::now() + Duration::from_secs(timeout_secs));
    let quiet_grace = Duration::from_secs(1);
    let max_post_marker = Duration::from_secs(3);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut last_output = Instant::now();
    let mut marker_seen_at: Option<Instant> = None;
    let mut exited_cleanly = false;

    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((is_stderr, chunk)) => {
                if is_stderr {
                    stderr.extend_from_slice(&chunk);
                } else {
                    stdout.extend_from_slice(&chunk);
                }
                last_output = Instant::now();
                // Drain any additional buffered chunks without blocking.
                while let Ok((is_stderr, chunk)) = rx.try_recv() {
                    if is_stderr {
                        stderr.extend_from_slice(&chunk);
                    } else {
                        stdout.extend_from_slice(&chunk);
                    }
                    last_output = Instant::now();
                }
                if !stop_markers.is_empty() && marker_seen_at.is_none() {
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&stdout),
                        String::from_utf8_lossy(&stderr)
                    );
                    if stop_markers.iter().any(|m| m.matches(&combined)) {
                        marker_seen_at = Some(Instant::now());
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Ok(status) = child.wait() {
                    exited_cleanly = status.success();
                }
                break;
            }
        }

        if let Some(status) = child.try_wait()? {
            exited_cleanly = status.success();
            break;
        }

        let now = Instant::now();
        if let Some(seen) = marker_seen_at
            && (now.duration_since(last_output) >= quiet_grace
                || now.duration_since(seen) >= max_post_marker)
        {
            cleanup_child(&mut child);
            break;
        }
        if deadline.is_some_and(|d| now >= d) {
            cleanup_child(&mut child);
            break;
        }
    }

    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    while let Ok((is_stderr, chunk)) = rx.try_recv() {
        if is_stderr {
            stderr.extend_from_slice(&chunk);
        } else {
            stdout.extend_from_slice(&chunk);
        }
    }

    Ok(format_captured_output(&stdout, &stderr, exited_cleanly))
}

/// Run QEMU with capture for x86_64
fn run_qemu_with_capture_x86_64(
    config: &QemuConfig,
    disk_path: &Path,
    timeout: u64,
    scenario: CaptureScenario,
    stop_markers: &[StopMarker<'_>],
) -> Result<TestResult> {
    let mut cmd = Command::new("qemu-system-x86_64");

    // Build the rest of QEMU args
    cmd.args(["-machine", "q35"]);
    let writable_flash = scenario.writable_flash();
    let runtime_flash = if writable_flash {
        Some(prepare_runtime_test_flash(Path::new(&config.coreboot_rom))?)
    } else {
        None
    };
    let firmware = runtime_flash
        .as_ref()
        .map_or(config.coreboot_rom.as_str(), |flash| {
            flash
                .path()
                .to_str()
                .expect("temporary flash path is not UTF-8")
        });
    add_x86_boot_args(&mut cmd, firmware, scenario);
    cmd.args(["-m", "2G"]);

    // Serial settings for capture
    cmd.args(["-display", "none"]);
    cmd.args(["-chardev", "stdio,id=char0,mux=on,signal=off"]);
    cmd.args(["-serial", "chardev:char0"]);
    cmd.args(["-mon", "chardev=char0,mode=readline"]);

    // Storage configuration
    add_storage_args_x86_64(&mut cmd, config, disk_path, false);

    // KVM acceleration
    if !config.disable_kvm && is_kvm_available() {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        cmd.args(["-cpu", "max"]);
    }

    cmd.args(["-d", "guest_errors"]);

    // Extra devices
    for arg in &config.extra_devices {
        cmd.arg(arg);
    }

    // TPM emulation via swtpm. Capture-mode tests that request TPM must fail
    // early if swtpm cannot start; otherwise the TCG test could silently pass
    // in software-only mode and never exercise the TIS/SubmitCommand path.
    let _swtpm = if config.enable_tpm {
        let (swtpm, tpm_args) = spawn_swtpm()?;
        for arg in &tpm_args {
            cmd.arg(arg);
        }
        Some(swtpm)
    } else {
        None
    };

    // _swtpm is dropped after QEMU exits, killing the swtpm process
    run_qemu_supervised(&mut cmd, timeout, stop_markers)
}

/// Run QEMU with capture for aarch64 (SBSA)
fn run_qemu_with_capture_aarch64_sbsa(
    config: &QemuConfig,
    disk_path: &Path,
    timeout: u64,
    stop_markers: &[StopMarker<'_>],
) -> Result<TestResult> {
    // Validate: no SDHCI on SBSA
    if matches!(config.storage, StorageType::Sdhci) {
        bail!("SDHCI storage is not supported on SBSA (aarch64)");
    }

    let tfa_flash = config
        .tfa_flash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("TF-A flash path is required for aarch64 SBSA"))?;

    let mut cmd = Command::new("qemu-system-aarch64");

    // Machine setup
    cmd.args(["-machine", "sbsa-ref"]);
    cmd.args(["-m", "1G"]);
    cmd.arg("-no-reboot");

    // pflash drives
    cmd.args([
        "-drive",
        &format!("if=pflash,format=raw,file={},snapshot=on", tfa_flash),
    ]);
    cmd.args([
        "-drive",
        &format!(
            "if=pflash,format=raw,file={},snapshot=on",
            config.coreboot_rom
        ),
    ]);

    // Serial: -nographic for PL011 to stdio
    cmd.arg("-nographic");
    // Suppress bochs-display VGA BIOS ROM (not shipped with qemu-system-arm)
    cmd.args(["-global", "bochs-display.romfile="]);

    // Storage configuration
    add_storage_args_aarch64(&mut cmd, config, disk_path);

    // CPU: use Neoverse V1 (see above)
    cmd.args(["-cpu", "neoverse-v1"]);

    cmd.args(["-d", "guest_errors"]);

    run_qemu_supervised(&mut cmd, timeout, stop_markers)
}

/// Run QEMU with capture for aarch64 (virt — FDT-based, single ROM)
fn run_qemu_with_capture_aarch64_virt(
    config: &QemuConfig,
    disk_path: &Path,
    timeout: u64,
    stop_markers: &[StopMarker<'_>],
) -> Result<TestResult> {
    if matches!(config.storage, StorageType::Sdhci) {
        bail!("SDHCI storage is not supported on aarch64 virt");
    }

    let mut cmd = Command::new("qemu-system-aarch64");

    // Machine setup
    cmd.args(["-machine", "virt,secure=on,virtualization=on"]);
    cmd.args(["-m", "1G"]);
    cmd.arg("-no-reboot");
    cmd.args(["-cpu", "cortex-a53"]);

    // Flash: single coreboot ROM
    cmd.args([
        "-drive",
        &format!(
            "if=pflash,format=raw,file={},readonly=on",
            config.coreboot_rom
        ),
    ]);

    // Serial: -nographic for PL011 to stdio
    cmd.arg("-nographic");

    // Storage configuration
    add_storage_args_aarch64(&mut cmd, config, disk_path);

    cmd.args(["-d", "guest_errors"]);

    run_qemu_supervised(&mut cmd, timeout, stop_markers)
}

/// Build QEMU command for riscv64 (QEMU virt)
fn build_qemu_command_riscv64(config: &QemuConfig, disk_path: &Path) -> Result<Command> {
    if matches!(config.storage, StorageType::Sdhci) {
        bail!("SDHCI storage is not supported on riscv64 virt");
    }

    let mut cmd = Command::new("qemu-system-riscv64");

    // Basic machine setup
    cmd.args(["-machine", "virt"]);
    cmd.args(["-m", "1024M"]);
    cmd.arg("-no-reboot");

    // coreboot ROM: -bios loads bootblock into DRAM at reset vector,
    // -drive if=pflash maps the ROM as SPI flash for CBFS access.
    cmd.args(["-bios", &config.coreboot_rom]);
    cmd.args([
        "-drive",
        &format!(
            "if=pflash,file={},format=raw,readonly=on",
            config.coreboot_rom
        ),
    ]);

    // Serial: 16550 UART to stdio via -nographic
    cmd.arg("-nographic");

    // Storage configuration
    add_storage_args_riscv64(&mut cmd, config, disk_path);

    // Debug options
    cmd.args(["-d", "guest_errors"]);

    // Capture output
    cmd.stderr(Stdio::piped());
    cmd.stdout(Stdio::piped());

    Ok(cmd)
}

/// Add storage arguments for riscv64 (virtio-based)
fn add_storage_args_riscv64(cmd: &mut Command, config: &QemuConfig, disk_path: &Path) {
    let disk_path_str = disk_path.to_string_lossy();
    match config.storage {
        StorageType::Usb => {
            cmd.args(["-device", "qemu-xhci,id=xhci"]);
            cmd.args([
                "-drive",
                &format!("file={},if=none,id=usbdisk,format=raw", disk_path_str),
            ]);
            cmd.args(["-device", "usb-storage,drive=usbdisk,bus=xhci.0"]);
        }
        StorageType::Nvme => {
            cmd.args([
                "-drive",
                &format!(
                    "file={},if=none,id=nvme0,format=raw,media=disk",
                    disk_path_str
                ),
            ]);
            cmd.args(["-device", "nvme,serial=deadbeef,drive=nvme0"]);
        }
        StorageType::Ahci => {
            // QEMU virt has no native AHCI; attach via PCI
            cmd.args(["-device", "ahci,id=ahci0"]);
            cmd.args([
                "-drive",
                &format!("file={},if=none,id=disk0,format=raw", disk_path_str),
            ]);
            cmd.args(["-device", "ide-hd,drive=disk0,bus=ahci0.0"]);
        }
        StorageType::Sdhci => {
            unreachable!("SDHCI is not supported on riscv64 virt");
        }
    }
}

/// Run QEMU with capture for riscv64 (QEMU virt)
fn run_qemu_with_capture_riscv64(
    config: &QemuConfig,
    disk_path: &Path,
    timeout: u64,
    stop_markers: &[StopMarker<'_>],
) -> Result<TestResult> {
    if matches!(config.storage, StorageType::Sdhci) {
        bail!("SDHCI storage is not supported on riscv64 virt");
    }

    let mut cmd = Command::new("qemu-system-riscv64");

    // Machine setup
    cmd.args(["-machine", "virt"]);
    cmd.args(["-m", "1024M"]);
    cmd.arg("-no-reboot");

    // coreboot ROM: -bios + pflash
    cmd.args(["-bios", &config.coreboot_rom]);
    cmd.args([
        "-drive",
        &format!(
            "if=pflash,file={},format=raw,readonly=on",
            config.coreboot_rom
        ),
    ]);

    // Serial: -nographic for 16550 UART to stdio
    cmd.arg("-nographic");

    // Storage configuration
    add_storage_args_riscv64(&mut cmd, config, disk_path);

    cmd.args(["-d", "guest_errors"]);

    run_qemu_supervised(&mut cmd, timeout, stop_markers)
}

/// Format captured QEMU stdout/stderr into a TestResult
fn format_captured_output(stdout: &[u8], stderr: &[u8], exited_cleanly: bool) -> TestResult {
    let stdout = String::from_utf8_lossy(stdout);
    let stderr = String::from_utf8_lossy(stderr);

    // Combine stdout and stderr
    let combined = format!("{stdout}\n{stderr}");

    // Strip ANSI escape codes
    let ansi_re =
        Regex::new(r"\x1b\[[0-9;]*[mHJK]|\x1b\[\?[0-9]*[hl]|\x1b\[2J|\x1b\[\?25[hl]").unwrap();
    let clean_output = ansi_re.replace_all(&combined, "").to_string();

    TestResult {
        output: clean_output,
        exited_cleanly,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn extra_nvme_requires_successful_distinct_installs() {
        let mut output = String::new();
        for nsid in 1..=EXTRA_NVME_NAMESPACES {
            writeln!(
                output,
                "NVMe StorageSecurity installed: controller 0, namespace {nsid}"
            )
            .unwrap();
        }
        let created_only =
            format!("{output}StorageSecurity: created protocol (media=1, type=Nvme)\n");
        assert!(check_nvme_namespace_publication(&created_only, 1).is_err());
        writeln!(
            output,
            "NVMe StorageSecurity installed: controller 1, namespace 1"
        )
        .unwrap();
        assert!(check_nvme_namespace_publication(&output, 1).is_ok());

        // Start with a passing fixture so missing IDs can't mask this check.
        let duplicate =
            format!("{output}NVMe StorageSecurity installed: controller 0, namespace 1\n");
        assert!(
            check_nvme_namespace_publication(&duplicate, 1)
                .unwrap_err()
                .starts_with("duplicate NVMe namespace marker")
        );
    }

    #[test]
    fn x86_replay_is_selected_by_scenario_not_by_disk_name_or_prior_run() {
        let args = |scenario| {
            let mut command = Command::new("qemu-system-x86_64");
            add_x86_boot_args(&mut command, "test.rom", scenario);
            command
                .get_args()
                .map(|arg| arg.to_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let replay = args(CaptureScenario::for_test_app("runtime-image-test"));
        assert_eq!(
            replay,
            [
                "-drive",
                "if=pflash,format=raw,file=test.rom,snapshot=on",
                "-device",
                "isa-debug-exit,iobase=0xf4,iosize=0x04"
            ]
        );
        let ordinary = args(CaptureScenario::for_test_app("hello"));
        assert_eq!(
            ordinary,
            [
                "-drive",
                "if=pflash,format=raw,file=test.rom,snapshot=on",
                "-no-reboot"
            ]
        );
        let smoke = args(CaptureScenario::BootSmoke);
        assert_eq!(smoke, ["-bios", "test.rom", "-no-reboot"]);
    }

    #[test]
    fn interactive_replay_uses_explicit_option_and_owns_temporary_flash() {
        let rom = fmap_flash(0, 256 * 1024);
        let original = fs::read(rom.path()).unwrap();
        let config = QemuConfig {
            coreboot_rom: rom.path().to_str().unwrap().to_owned(),
            tfa_flash: None,
            storage: StorageType::Usb,
            headless: true,
            disable_kvm: true,
            timeout_secs: None,
            arch: Arch::X86_64,
            machine: Machine::Sbsa,
            extra_devices: Vec::new(),
            enable_tpm: false,
        };
        let (default, flash) =
            build_qemu_command(&config, Path::new("runtime-image-test.img"), false).unwrap();
        assert!(flash.is_none());
        assert!(default.get_args().any(|arg| arg == "-no-reboot"));
        assert!(default.get_args().any(|arg| arg == "-bios"));

        let (replay, flash) = build_qemu_command(&config, Path::new("test.img"), true).unwrap();
        let flash = flash.unwrap();
        let path = flash.path().to_owned();
        let pflash = format!("if=pflash,format=raw,file={},snapshot=on", path.display());
        assert!(replay.get_args().any(|arg| arg == pflash.as_str()));
        assert!(
            replay
                .get_args()
                .any(|arg| arg == "isa-debug-exit,iobase=0xf4,iosize=0x04")
        );
        assert!(!replay.get_args().any(|arg| arg == "-no-reboot"));
        assert_eq!(fs::read(rom.path()).unwrap(), original);
        drop(flash);
        assert!(!path.exists());
    }

    #[test]
    fn storage_security_results_require_completion_and_no_failures() {
        for outcome in ["[PASS] Protocol", "[SKIP] No hardware"] {
            let output =
                format!("{outcome}\nSTORAGE SECURITY TEST COMPLETED\nSTORAGE SECURITY TEST PASSED");
            assert!(storage_security_test_passed(&output));
            assert!(!storage_security_test_passed(&format!(
                "[FAIL] Operation\n{output}"
            )));
        }
        for output in [
            "Storage Security Protocol Test\nTests: 0 passed / 5 total",
            "[PASS] Protocol\nSTORAGE SECURITY TEST PASSED",
            "[FAIL] Operation\nSTORAGE SECURITY TEST COMPLETED",
            "STORAGE SECURITY TEST COMPLETED",
        ] {
            assert!(!storage_security_test_passed(output));
        }
    }

    #[test]
    fn windows_markers_reject_empty_and_failure_collisions() {
        let failures = ["Recovery", "Status: 0xc000", "Access Denied"];
        assert!(validate_windows_markers(&[], &failures).is_err());
        for marker in [
            "",
            "  ",
            "Recovery",
            "OK: Access Denied",
            "Status: 0xc000000f",
        ] {
            assert!(validate_windows_markers(&[marker.to_string()], &failures).is_err());
        }
        assert!(
            validate_windows_markers(&["CRABEFI_WINDOWS_BOOT_SMOKE_SUCCESS".into()], &failures)
                .is_ok()
        );
    }

    fn fmap_flash(count: u16, extra_bytes: usize) -> tempfile::NamedTempFile {
        const HEADER: usize = 56;
        const AREA: usize = 42;
        let area_bytes = usize::from(count).saturating_mul(AREA);
        let mut bytes = vec![0xff; HEADER + area_bytes + extra_bytes];
        bytes[..8].copy_from_slice(b"__FMAP__");
        bytes[54..56].copy_from_slice(&count.to_le_bytes());
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), bytes).unwrap();
        file
    }

    #[test]
    fn runtime_flash_rejects_fmap_count_overflow_before_mutation() {
        let source = fmap_flash(u16::MAX, 256 * 1024);
        let original = fs::read(source.path()).unwrap();
        let error = prepare_runtime_test_flash(source.path()).unwrap_err();
        assert!(error.to_string().contains("FMAP area count overflow"));
        assert_eq!(fs::read(source.path()).unwrap(), original);
    }

    #[test]
    fn runtime_flash_accepts_last_available_fmap_count() {
        let source = fmap_flash(u16::MAX - 1, 256 * 1024);
        let flash = prepare_runtime_test_flash(source.path()).unwrap();
        let bytes = fs::read(flash.path()).unwrap();
        assert_eq!(
            u16::from_le_bytes(bytes[54..56].try_into().unwrap()),
            u16::MAX
        );
    }

    #[test]
    fn runtime_flash_reuses_existing_smmstore_at_max_count() {
        let source = fmap_flash(u16::MAX, 256 * 1024);
        let mut bytes = fs::read(source.path()).unwrap();
        let smmstore_offset = bytes.len() - 128 * 1024;
        bytes[56..60].copy_from_slice(&(smmstore_offset as u32).to_le_bytes());
        bytes[60..64].copy_from_slice(&(64 * 1024u32).to_le_bytes());
        bytes[64..96].fill(0);
        bytes[64..72].copy_from_slice(b"SMMSTORE");
        bytes[smmstore_offset..smmstore_offset + 64 * 1024].fill(0);
        fs::write(source.path(), bytes).unwrap();

        let flash = prepare_runtime_test_flash(source.path()).unwrap();
        let bytes = fs::read(flash.path()).unwrap();
        assert!(
            bytes[smmstore_offset..smmstore_offset + 64 * 1024]
                .iter()
                .all(|byte| *byte == 0xff)
        );
        assert_eq!(
            u16::from_le_bytes(bytes[54..56].try_into().unwrap()),
            u16::MAX
        );
    }

    #[test]
    fn runtime_flash_rejects_truncated_fmap_area_table() {
        let source = fmap_flash(2, 0);
        assert!(prepare_runtime_test_flash(source.path()).is_err());
    }
}
