use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

use crate::{
    Arch, Machine, StorageArgs, build_test_app, cmd_build_payload, cmd_build_test_app, disk,
    ext_linux_filesystem, find_test_app_efi, payload_target_dir, project_root, qemu,
    resolve_project_path, rom, test_payload_features,
};

#[derive(clap::Args)]
pub(crate) struct TestArgs {
    /// Path to coreboot ROM
    #[arg(long)]
    coreboot_rom: Option<String>,

    /// Path to a prebuilt CrabEFI ELF (skips rebuilding CrabEFI and its runtime image)
    #[arg(long, conflicts_with = "coreboot_rom")]
    elf: Option<PathBuf>,

    /// Test app to run (default: hello)
    ///
    /// Use "grub-linux" for the GRUB + Linux boot-chain test.
    /// Use "linux-variable-test" to set a variable from Linux (aarch64 virt).
    /// Use "ext4-linux" (also "ext2-linux" or "ext3-linux") for native Linux boot.
    /// Use "native-only-linux" or "native-only-fat-linux" to test without UEFI.
    /// Use "uefi-sct-smoke" for the UEFI SCT smoke subset.
    /// Use "windows-boot-smoke" for a Windows Boot Manager smoke test.
    #[arg(long, default_value = "hello")]
    app: String,

    #[command(flatten)]
    storage: StorageArgs,

    /// Disable KVM acceleration
    #[arg(long)]
    disable_kvm: bool,

    /// Timeout in seconds (default: 60)
    #[arg(long, default_value_t = 60)]
    timeout: u64,

    /// Enable graphical UI with mouse support
    #[arg(long)]
    ui: bool,

    /// Directory containing pre-built Linux boot assets (default: boot-assets/<arch>).
    #[arg(long)]
    boot_assets_dir: Option<PathBuf>,

    /// Directory containing pre-built UEFI SCT assets.
    /// Required when --app uefi-sct-smoke is used unless sct-assets/<arch> exists.
    #[arg(long)]
    sct_assets_dir: Option<PathBuf>,

    /// SCT sequence to run instead of ci/sct/smoke.seq.
    #[arg(long, requires = "sct_report_dir")]
    sct_sequence: Option<PathBuf>,

    /// Directory for SCT serial output, summary, and detailed reports.
    #[arg(long)]
    sct_report_dir: Option<PathBuf>,

    /// Raw Windows/WinPE disk image for --app windows-boot-smoke.
    /// Defaults to windows-assets/<arch>/windows-smoke.img.
    #[arg(long)]
    windows_disk: Option<PathBuf>,

    /// Windows/WinPE boot media directory for --app windows-boot-smoke.
    /// Defaults to windows-assets/<arch>/media if present.
    #[arg(long)]
    windows_media_dir: Option<PathBuf>,

    /// Serial output marker that indicates a successful Windows smoke boot.
    /// May be passed multiple times; any matching marker passes the test.
    #[arg(long = "windows-success-marker")]
    windows_success_markers: Vec<String>,
}

/// An initramfs with nothing but `ci/fixtures/linux-variable-test`.
fn write_variable_test_initramfs(file: &fs::File) -> Result<()> {
    // The GRUB of the boot assets has its command line built in, which starts
    // this program.
    const INIT: &str = "bbin/echo";
    const TARGET: &str = "aarch64-unknown-none";
    let directory = project_root()
        .join("ci/fixtures")
        .join(qemu::LINUX_VARIABLE_TEST);
    let target_dir = directory.join("target");
    let status = std::process::Command::new("cargo")
        .args(["build", "--locked", "--release", "--target", TARGET])
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(&directory)
        .env_remove("RUSTUP_TOOLCHAIN")
        .status()?;
    if !status.success() {
        bail!("cannot build {}", qemu::LINUX_VARIABLE_TEST);
    }
    let program = fs::read(
        target_dir
            .join(TARGET)
            .join("release")
            .join(qemu::LINUX_VARIABLE_TEST),
    )?;

    const DIRECTORY: u32 = 0o40755;
    const PROGRAM: u32 = 0o100755;
    const CONSOLE: u32 = 0o20600;
    let entry = |name: &str, mode| cpio::newc::Builder::new(name).mode(mode);
    let mut file = file;
    for (entry, contents) in [
        (entry("dev", DIRECTORY), &[][..]),
        (
            entry("dev/console", CONSOLE).rdev_major(5).rdev_minor(1),
            &[],
        ),
        (entry("bbin", DIRECTORY), &[]),
        (entry(INIT, PROGRAM), &program),
    ] {
        let mut writer = entry.write(&mut file, u32::try_from(contents.len())?);
        std::io::Write::write_all(&mut writer, contents)?;
        writer.finish()?;
    }
    cpio::newc::trailer(&mut file)?;
    Ok(())
}

impl TestArgs {
    pub(crate) fn run(self, arch: Arch, machine: Machine) -> Result<()> {
        let app = self.app.as_str();
        let storage = self.check_app_requirements(arch)?;
        let sequence = self.sct_sequence()?;

        let temp_dir = tempfile::tempdir()?;

        if app == "ab-update-test" {
            qemu::ab_update::prepare_trust_root()?;
        }

        let firmware = self.prepare_firmware(temp_dir.path(), arch, machine)?;
        let config = qemu::QemuConfig {
            coreboot_rom: firmware.coreboot_rom.to_string_lossy().to_string(),
            tfa_flash: firmware.tfa_flash.map(|p| p.to_string_lossy().to_string()),
            storage,
            headless: true,
            disable_kvm: self.disable_kvm,
            timeout_secs: Some(self.timeout),
            arch,
            machine,
            virt_flash: None,
            extra_devices: Vec::new(),
            enable_tpm: app == "tcg-test" && matches!(arch, Arch::X86_64),
        };

        let disk_path = temp_dir.path().join("test.img");
        self.create_disk(&disk_path, arch, &sequence)?;

        match app {
            "usb-hotplug-test" => qemu::run_usb_hotplug_tests(&config, &disk_path),
            "uefi-sct-smoke" => {
                let report_dir = self
                    .sct_report_dir
                    .as_deref()
                    .map(resolve_project_path)
                    .unwrap_or_else(|| project_root().join("target/sct-reports/smoke"));
                qemu::run_uefi_sct_smoke_tests(&config, &disk_path, &sequence, &report_dir)
            }
            "windows-boot-smoke" => {
                let markers = if self.windows_success_markers.is_empty() {
                    vec!["CRABEFI_WINDOWS_BOOT_SMOKE_SUCCESS".to_string()]
                } else {
                    self.windows_success_markers
                };
                qemu::run_windows_boot_smoke_test(&config, &disk_path, &markers)
            }
            app => qemu::run_tests(&config, &disk_path, app),
        }
    }

    fn check_app_requirements(&self, arch: Arch) -> Result<qemu::StorageType> {
        let app = self.app.as_str();
        let storage = self.storage.storage_type();
        if app == "usb-hotplug-test" && (arch != Arch::X86_64 || storage.is_some()) {
            bail!("usb-hotplug-test needs x86-64 USB storage");
        }
        if app == "runtime-replay-interrupt-test"
            && std::env::var_os("CRABEFI_PAYLOAD_MM").is_some()
        {
            bail!("runtime-replay-interrupt-test needs the retained journal, not payload MM");
        }
        if app == "mm-seal-test" && std::env::var_os("CRABEFI_PAYLOAD_MM").is_none() {
            bail!("mm-seal-test needs CRABEFI_PAYLOAD_MM=1");
        }
        let native_fat = app == "native-only-fat-linux";
        if (app == "native-only-linux" || native_fat) && self.ui {
            bail!("{app} uses the text menu; omit --ui");
        }
        let ext_filesystem = ext_linux_filesystem(app);
        if native_fat && arch != Arch::X86_64 {
            bail!("{app} needs x86-64");
        }
        if ext_filesystem.is_some()
            && (arch != Arch::X86_64
                || !matches!(
                    storage,
                    None | Some(qemu::StorageType::Ahci | qemu::StorageType::Nvme)
                ))
        {
            bail!("{app} needs x86-64 with AHCI or NVMe storage");
        }
        if app != "uefi-sct-smoke" && (self.sct_sequence.is_some() || self.sct_report_dir.is_some())
        {
            bail!("SCT sequence/report options require --app uefi-sct-smoke");
        }
        Ok(match storage {
            Some(storage) => storage,
            None if ext_filesystem.is_some() => qemu::StorageType::Ahci,
            None => qemu::StorageType::Usb,
        })
    }

    fn sct_sequence(&self) -> Result<qemu::sct::Sequence> {
        let sequence = self
            .sct_sequence
            .as_deref()
            .map(resolve_project_path)
            .map(fs::read_to_string)
            .transpose()?
            .unwrap_or_else(|| qemu::sct::SMOKE_SEQUENCE.to_owned());
        qemu::sct::Sequence::parse(&sequence)
    }

    fn prepare_firmware(
        &self,
        temp_dir: &Path,
        arch: Arch,
        machine: Machine,
    ) -> Result<rom::PreparedFirmware> {
        if let Some(rom) = &self.coreboot_rom {
            return Ok(rom::PreparedFirmware {
                coreboot_rom: PathBuf::from(rom),
                tfa_flash: None,
            });
        }
        let crabefi_elf = if let Some(elf) = &self.elf {
            let elf = resolve_project_path(elf);
            if !elf.is_file() {
                bail!("prebuilt CrabEFI ELF not found: {}", elf.display());
            }
            elf
        } else {
            let features = test_payload_features(&self.app);
            cmd_build_payload(
                true,
                self.ui || self.app == "usb-hotplug-test",
                arch,
                machine,
                false,
                &features,
            )?;
            rom::get_crabefi_elf_in(&payload_target_dir(false, &features), arch)
        };
        rom::prepare_rom(&crabefi_elf, temp_dir, arch, machine)
    }

    fn create_disk(
        &self,
        disk_path: &Path,
        arch: Arch,
        sequence: &qemu::sct::Sequence,
    ) -> Result<()> {
        match self.app.as_str() {
            "native-only-fat-linux" => {
                let assets_dir = self.boot_assets_dir(arch);
                let kernel = assets_dir.join("vmlinuz");
                require_boot_assets(arch, &assets_dir, &[("vmlinuz", &kernel)])?;
                cmd_build_test_app("hello", arch)?;
                let efi_app = find_test_app_efi("hello", arch)?;
                disk::create_native_fat_disk(disk_path, &efi_app, &kernel)
            }
            "grub-linux" => {
                let initramfs = self.boot_assets_dir(arch).join("initramfs.cpio");
                self.create_grub_disk(disk_path, arch, &initramfs)
            }
            qemu::LINUX_VARIABLE_TEST => {
                let initramfs = tempfile::NamedTempFile::new()?;
                write_variable_test_initramfs(initramfs.as_file())?;
                self.create_grub_disk(disk_path, arch, initramfs.path())
            }
            "uefi-sct-smoke" => self.create_sct_disk(disk_path, arch, sequence),
            "windows-boot-smoke" => self.create_windows_disk(disk_path, arch),
            app => match ext_linux_filesystem(app) {
                Some(filesystem) => {
                    let assets_dir = self.boot_assets_dir(arch);
                    let kernel = assets_dir.join("vmlinuz");
                    let initramfs = assets_dir.join("initramfs.cpio");
                    require_boot_assets(
                        arch,
                        &assets_dir,
                        &[("vmlinuz", &kernel), ("initramfs.cpio", &initramfs)],
                    )?;
                    disk::create_ext_linux_disk(disk_path, &kernel, &initramfs, filesystem)
                }
                None => create_app_disk(disk_path, app, arch),
            },
        }
    }

    fn boot_assets_dir(&self, arch: Arch) -> PathBuf {
        self.boot_assets_dir
            .as_deref()
            .map(resolve_project_path)
            .unwrap_or_else(|| project_root().join("boot-assets").join(arch.dir_name()))
    }

    fn create_grub_disk(&self, disk_path: &Path, arch: Arch, initramfs: &Path) -> Result<()> {
        let assets_dir = self.boot_assets_dir(arch);
        let grub_efi_name = match arch {
            Arch::X86_64 => "grubx64.efi",
            Arch::Aarch64 => "grubaa64.efi",
            Arch::Riscv64 => "grubriscv64.efi",
        };
        let grub_efi = assets_dir.join(grub_efi_name);
        let kernel = assets_dir.join("vmlinuz");
        let grub_cfg = assets_dir.join("grub.cfg");

        require_boot_assets(
            arch,
            &assets_dir,
            &[
                (grub_efi_name, &grub_efi),
                ("vmlinuz", &kernel),
                ("initramfs.cpio", initramfs),
                ("grub.cfg", &grub_cfg),
            ],
        )?;

        disk::create_grub_linux_disk(
            &disk_path.to_string_lossy(),
            grub_efi.to_string_lossy().as_ref(),
            kernel.to_string_lossy().as_ref(),
            initramfs.to_string_lossy().as_ref(),
            grub_cfg.to_string_lossy().as_ref(),
            arch,
        )
    }

    fn create_sct_disk(
        &self,
        disk_path: &Path,
        arch: Arch,
        sequence: &qemu::sct::Sequence,
    ) -> Result<()> {
        if arch != Arch::X86_64 {
            bail!("UEFI SCT smoke is currently wired for x86_64 only");
        }
        let assets_dir = self
            .sct_assets_dir
            .as_deref()
            .map(resolve_project_path)
            .unwrap_or_else(|| project_root().join("sct-assets").join(arch.dir_name()));
        let shell_efi = assets_dir.join("shellx64.efi");
        let sct_dir = assets_dir.join("SctPackageX64").join("X64");

        for (label, path) in [
            ("shellx64.efi", &shell_efi),
            ("SctPackageX64/X64", &sct_dir),
        ] {
            if !path.exists() {
                bail!(
                    "SCT asset not found: {} (looked in {})\n\
                     Run ci/build-sct-assets.sh --arch x86_64 to build assets, \
                     or pass --sct-assets-dir",
                    label,
                    assets_dir.display(),
                );
            }
        }

        disk::create_uefi_sct_smoke_disk(
            &disk_path.to_string_lossy(),
            shell_efi.to_string_lossy().as_ref(),
            &sct_dir,
            arch,
            &sequence.text,
        )
    }

    fn create_windows_disk(&self, disk_path: &Path, arch: Arch) -> Result<()> {
        if arch != Arch::X86_64 {
            bail!("Windows boot smoke is currently wired for x86_64 only");
        }
        let default_assets_dir = project_root().join("windows-assets").join(arch.dir_name());
        let source_media_dir = windows_source_media_dir(
            self.windows_disk.as_deref(),
            self.windows_media_dir.as_deref(),
            &default_assets_dir,
        );
        let source_disk = self
            .windows_disk
            .as_deref()
            .map(resolve_project_path)
            .unwrap_or_else(|| default_assets_dir.join("windows-smoke.img"));

        if let Some(media_dir) = source_media_dir {
            disk::create_windows_media_disk(&disk_path.to_string_lossy(), &media_dir, arch)?;
        } else if source_disk.exists() {
            println!("Copying Windows smoke disk: {}", source_disk.display());
            fs::copy(&source_disk, disk_path).with_context(|| {
                format!(
                    "failed to copy Windows smoke disk {} to {}",
                    source_disk.display(),
                    disk_path.display()
                )
            })?;
        } else {
            bail!(
                "Windows smoke assets not found.\n\
                 Provide --windows-media-dir, provide --windows-disk, \
                 or place assets at windows-assets/{}/media or windows-assets/{}/windows-smoke.img",
                arch.dir_name(),
                arch.dir_name(),
            );
        }
        Ok(())
    }
}

fn create_app_disk(disk_path: &Path, app: &str, arch: Arch) -> Result<()> {
    let efi_app = match app {
        "mm-seal-test" | "usb-hotplug-test" | "basic-data-test" => "hello",
        "runtime-replay-interrupt-test" => "runtime-image-test",
        app => app,
    };
    println!("Building test app: {}", efi_app);
    if app == "usb-hotplug-test" {
        build_test_app(efi_app, arch, Some("hotplug-input"))?;
    } else {
        cmd_build_test_app(efi_app, arch)?;
    }

    let efi_path = find_test_app_efi(efi_app, arch)?;

    if app == "directory-test" {
        disk::create_directory_test_disk(&disk_path.to_string_lossy(), &efi_path, arch)?;
    } else if app == "basic-data-test" {
        disk::create_basic_data_test_disk(&disk_path.to_string_lossy(), &efi_path, arch)?;
    } else if matches!(app, "boot-policy-test" | "usb-hotplug-test") {
        disk::create_boot_policy_disks(
            disk_path,
            &qemu::boot_policy::usb_disk_path(disk_path),
            &efi_path,
            arch,
        )?;
    } else if app == "secure-boot-auth-test" {
        disk::create_secure_boot_auth_disk(
            &disk_path.to_string_lossy(),
            &efi_path,
            &project_root().join("test-apps/secure-boot-auth-test/fixtures"),
            arch,
        )?;
    } else {
        disk::create_test_disk(&disk_path.to_string_lossy(), Some(&efi_path), arch)?;
    }
    Ok(())
}

fn windows_source_media_dir(
    disk: Option<&Path>,
    media: Option<&Path>,
    default_assets: &Path,
) -> Option<PathBuf> {
    media.map(resolve_project_path).or_else(|| {
        if disk.is_some() {
            return None;
        }
        let path = default_assets.join("media");
        path.exists().then_some(path)
    })
}

fn require_boot_assets(arch: Arch, dir: &Path, assets: &[(&str, &Path)]) -> Result<()> {
    for (label, path) in assets {
        if !path.is_file() {
            bail!(
                "Boot asset not found: {label} (looked in {})\n\
                 Run ci/build-boot-assets.sh --arch {} to build them, or pass --boot-assets-dir",
                dir.display(),
                arch.dir_name(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_disk_precedes_default_media_but_not_explicit_media() {
        let assets = tempfile::tempdir().unwrap();
        let media = assets.path().join("media");
        fs::create_dir(&media).unwrap();
        let disk = Path::new("custom.img");
        assert_eq!(
            windows_source_media_dir(None, None, assets.path()),
            Some(media)
        );
        assert_eq!(
            windows_source_media_dir(Some(disk), None, assets.path()),
            None
        );
        let explicit_media = assets.path().join("custom-media");
        assert_eq!(
            windows_source_media_dir(Some(disk), Some(&explicit_media), assets.path()),
            Some(explicit_media)
        );
    }
}
