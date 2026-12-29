use anyhow::{Context, Result, bail};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::Command;

use crate::Arch;

const DEFAULT_DISK_SIZE: u64 = 64 * 1024 * 1024;
const WINDOWS_MEDIA_DISK_SIZE: u64 = 1024 * 1024 * 1024;
const SECTOR_SIZE: u64 = 512;
const PARTITION_START_SECTOR: u64 = 2048;

const GPT_SIGNATURE: u64 = 0x5452415020494645;
const GPT_HEADER_SIZE: u32 = 92;
const GPT_ENTRY_SIZE: u32 = 128;
const GPT_NUM_ENTRIES: u32 = 128;

const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
const BASIC_DATA_TYPE_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];
const LINUX_TYPE_GUID: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];

pub const EXT_BOOT_SUCCESS: &str = "CRABEFI_EXT_BOOT_SMOKE_OK";
pub const NATIVE_FAT_SUCCESS: &str = "CRABEFI_NATIVE_FAT_NO_EFI_OK";

#[derive(Clone, Copy, Debug)]
struct DiskGeometry {
    disk_size: u64,
    total_sectors: u64,
    partition_end_sector: u64,
}

impl DiskGeometry {
    fn new(disk_size: u64) -> Self {
        let total_sectors = disk_size / SECTOR_SIZE;
        Self {
            disk_size,
            total_sectors,
            partition_end_sector: total_sectors - 34,
        }
    }
}

pub fn mtools_esp_image(disk_path: &Path) -> String {
    format!(
        "{}@@{}",
        disk_path.to_string_lossy(),
        PARTITION_START_SECTOR * SECTOR_SIZE
    )
}

pub fn check_test_filesystem(disk_path: &Path) -> Result<()> {
    let mut disk = File::open(disk_path)?;
    let geometry = DiskGeometry::new(disk.metadata()?.len());
    let length = (geometry.partition_end_sector - PARTITION_START_SECTOR + 1) * SECTOR_SIZE;
    disk.seek(SeekFrom::Start(PARTITION_START_SECTOR * SECTOR_SIZE))?;
    let mut partition = tempfile::NamedTempFile::new()?;
    let copied = std::io::copy(&mut disk.take(length), &mut partition)?;
    anyhow::ensure!(copied == length, "truncated test ESP");
    partition.flush()?;
    let output = Command::new("fsck.fat")
        .arg("-n")
        .arg(partition.path())
        .output()
        .context("failed to run fsck.fat on the test ESP")?;
    anyhow::ensure!(
        output.status.success(),
        "test ESP failed fsck.fat ({}):\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    println!("[PASS] filesystem_check: fsck.fat found no errors");
    Ok(())
}

pub fn create_test_disk(output: &str, efi_app: Option<&str>, arch: Arch) -> Result<()> {
    create_test_disk_with_size(output, efi_app, arch, DEFAULT_DISK_SIZE)
}

fn create_test_disk_with_size(
    output: &str,
    efi_app: Option<&str>,
    arch: Arch,
    disk_size: u64,
) -> Result<()> {
    println!("Creating test disk: {}", output);
    let geometry = DiskGeometry::new(disk_size);

    create_partitioned_disk(Path::new(output), geometry, ESP_TYPE_GUID, "EFI System")?;
    create_fat32_in_partition(
        output,
        PARTITION_START_SECTOR,
        geometry.partition_end_sector,
    )?;

    if let Some(app_path) = efi_app {
        install_efi_app(output, app_path, arch)?;
    }

    println!("Created: {}", output);
    Ok(())
}

pub fn create_basic_data_test_disk(output: &str, efi_app: &str, arch: Arch) -> Result<()> {
    let geometry = DiskGeometry::new(WINDOWS_MEDIA_DISK_SIZE);
    create_partitioned_disk(
        Path::new(output),
        geometry,
        BASIC_DATA_TYPE_GUID,
        "Basic data",
    )?;
    create_fat32_in_partition(
        output,
        PARTITION_START_SECTOR,
        geometry.partition_end_sector,
    )?;
    install_efi_app(output, efi_app, arch)
}

fn create_partitioned_disk(
    output: &Path,
    geometry: DiskGeometry,
    type_guid: [u8; 16],
    name: &str,
) -> Result<()> {
    let mut file = File::create(output).context("failed to create disk image")?;
    file.set_len(geometry.disk_size)?;
    write_protective_mbr(&mut file, geometry)?;

    let entries = gpt_partition_entries(geometry, type_guid, name);
    let entries_crc = crc32(&entries);
    for (primary, entries_lba) in [(true, 2), (false, geometry.total_sectors - 33)] {
        file.seek(SeekFrom::Start(entries_lba * SECTOR_SIZE))?;
        file.write_all(&entries)?;
        write_gpt_header(&mut file, primary, geometry, entries_lba, entries_crc)?;
    }
    file.flush()?;
    Ok(())
}

fn write_protective_mbr(file: &mut File, geometry: DiskGeometry) -> Result<()> {
    let mut mbr = [0u8; 512];

    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    mbr[446] = 0x00;
    // CHS start: 0x000200 (head=0, sector=2, cylinder=0)
    mbr[447] = 0x00;
    mbr[448] = 0x02;
    mbr[449] = 0x00;
    // Type: 0xEE (GPT protective)
    mbr[450] = 0xEE;
    // CHS end: 0xFFFFFF (max CHS)
    mbr[451] = 0xFF;
    mbr[452] = 0xFF;
    mbr[453] = 0xFF;
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    let sectors = (geometry.total_sectors - 1).min(0xFFFFFFFF) as u32;
    mbr[458..462].copy_from_slice(&sectors.to_le_bytes());

    file.seek(SeekFrom::Start(0))?;
    file.write_all(&mbr)?;
    Ok(())
}

fn write_gpt_header(
    file: &mut File,
    primary: bool,
    geometry: DiskGeometry,
    entries_lba: u64,
    entries_crc: u32,
) -> Result<()> {
    let mut header = [0u8; 512];

    header[0..8].copy_from_slice(&GPT_SIGNATURE.to_le_bytes());

    header[8..12].copy_from_slice(&0x00010000u32.to_le_bytes());

    header[12..16].copy_from_slice(&GPT_HEADER_SIZE.to_le_bytes());

    header[20..24].copy_from_slice(&0u32.to_le_bytes());

    let current_lba = if primary {
        1
    } else {
        geometry.total_sectors - 1
    };
    header[24..32].copy_from_slice(&current_lba.to_le_bytes());

    let backup_lba = if primary {
        geometry.total_sectors - 1
    } else {
        1
    };
    header[32..40].copy_from_slice(&backup_lba.to_le_bytes());

    let first_usable = 34u64;
    header[40..48].copy_from_slice(&first_usable.to_le_bytes());

    let last_usable = geometry.partition_end_sector;
    header[48..56].copy_from_slice(&last_usable.to_le_bytes());

    let disk_guid: [u8; 16] = [
        0xCA, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE,
        0xF0,
    ];
    header[56..72].copy_from_slice(&disk_guid);

    header[72..80].copy_from_slice(&entries_lba.to_le_bytes());

    header[80..84].copy_from_slice(&GPT_NUM_ENTRIES.to_le_bytes());

    header[84..88].copy_from_slice(&GPT_ENTRY_SIZE.to_le_bytes());

    header[88..92].copy_from_slice(&entries_crc.to_le_bytes());

    let header_crc = crc32(&header[0..GPT_HEADER_SIZE as usize]);
    header[16..20].copy_from_slice(&header_crc.to_le_bytes());

    let offset = current_lba * SECTOR_SIZE;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&header)?;

    Ok(())
}

fn gpt_partition_entries(geometry: DiskGeometry, type_guid: [u8; 16], name: &str) -> Vec<u8> {
    let entries_size = (GPT_NUM_ENTRIES * GPT_ENTRY_SIZE) as usize;
    let mut entries = vec![0u8; entries_size];

    let entry = &mut entries[0..128];
    entry[0..16].copy_from_slice(&type_guid);

    let part_guid: [u8; 16] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10,
    ];
    entry[16..32].copy_from_slice(&part_guid);

    entry[32..40].copy_from_slice(&PARTITION_START_SECTOR.to_le_bytes());
    entry[40..48].copy_from_slice(&geometry.partition_end_sector.to_le_bytes());

    entry[48..56].copy_from_slice(&0u64.to_le_bytes());

    for (field, unit) in entry[56..]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(name.encode_utf16())
    {
        *field = unit.to_le_bytes();
    }
    entries
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFFFFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB88320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn create_fat32_in_partition(disk_path: &str, start_sector: u64, end_sector: u64) -> Result<()> {
    let partition_sectors = end_sector - start_sector + 1;
    let partition_size = partition_sectors * SECTOR_SIZE;

    let fat_temp = format!("{}.fat", disk_path);

    let mut fat_file = File::create(&fat_temp)?;
    fat_file.set_len(partition_size)?;
    fat_file.flush()?;
    drop(fat_file);

    let status = Command::new("mkfs.fat")
        .args(["-F", "32", "-n", "ESP", &fat_temp])
        .status()
        .context("Failed to run mkfs.fat")?;

    if !status.success() {
        let _ = std::fs::remove_file(&fat_temp);
        bail!("mkfs.fat failed");
    }

    let mut fat_file = File::open(&fat_temp)?;
    let mut disk_file = OpenOptions::new().write(true).open(disk_path)?;

    let offset = start_sector * SECTOR_SIZE;
    disk_file.seek(SeekFrom::Start(offset))?;

    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let bytes_read = fat_file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        disk_file.write_all(&buffer[..bytes_read])?;
    }

    disk_file.flush()?;

    let _ = std::fs::remove_file(&fat_temp);

    Ok(())
}

fn efi_boot_filename(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "BOOTX64.EFI",
        Arch::Aarch64 => "BOOTAA64.EFI",
        Arch::Riscv64 => "BOOTRISCV64.EFI",
    }
}

fn install_efi_app(disk_path: &str, app_path: &str, arch: Arch) -> Result<()> {
    if !Path::new(app_path).exists() {
        bail!("EFI application not found: {}", app_path);
    }

    let disk_with_offset = mtools_esp_image(Path::new(disk_path));

    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/EFI"])
        .status();

    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/EFI/BOOT"])
        .status();

    let boot_filename = efi_boot_filename(arch);
    let dest = format!("::/EFI/BOOT/{}", boot_filename);
    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, app_path, &dest])
        .status()
        .context("Failed to run mcopy")?;

    if status.success() {
        println!("Installed {} as {}", app_path, boot_filename);
    } else {
        bail!("Failed to install EFI application");
    }

    Ok(())
}

pub fn create_directory_test_disk(output: &str, efi_app: &str, arch: Arch) -> Result<()> {
    create_test_disk(output, Some(efi_app), arch)?;

    let disk_with_offset = mtools_esp_image(Path::new(output));

    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/EFI/Linux"])
        .status();

    let fake_efi = tempfile::NamedTempFile::new()?;
    {
        let mut f = std::io::BufWriter::new(fake_efi.as_file());
        let mut pe = vec![0u8; 4096];
        pe[0] = b'M';
        pe[1] = b'Z';
        f.write_all(&pe)?;
        f.flush()?;
    }
    let fake_path = fake_efi.path().to_string_lossy().to_string();

    let long_name = "nixos-kernel-6.12.9-linux-x86_64-5kg0k0b55f3mz75b7bl2fvkl0cqkzmam.efi";
    let long_dest = format!("::/EFI/Linux/{}", long_name);
    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, &fake_path, &long_dest])
        .status()
        .context("Failed to copy long-name file")?;
    if !status.success() {
        bail!("Failed to install long-name file");
    }
    println!("Installed {} (len={})", long_name, long_name.len());

    let short_name = "nixos-6.6.0.efi";
    let short_dest = format!("::/EFI/Linux/{}", short_name);
    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, &fake_path, &short_dest])
        .status()
        .context("Failed to copy short-name file")?;
    if !status.success() {
        bail!("Failed to install short-name file");
    }
    println!("Installed {}", short_name);

    Ok(())
}

pub fn create_boot_policy_disks(
    internal: &Path,
    external: &Path,
    efi_app: &str,
    arch: Arch,
) -> Result<()> {
    let broken = tempfile::NamedTempFile::new()?;
    std::fs::write(broken.path(), b"not a PE image")?;
    for disk in [internal, external] {
        create_test_disk(&disk.to_string_lossy(), Some(efi_app), arch)?;
        create_mtools_dir(&mtools_esp_image(disk), "::/EFI/POLICY")?;
    }
    let long_name = format!("{}.EFI", "L".repeat(100));
    for (disk, extra, name) in [
        (internal, broken.path(), "BROKEN.EFI"),
        (external, Path::new(efi_app), "USB.EFI"),
        (external, Path::new(efi_app), &long_name),
    ] {
        let status = Command::new("mcopy")
            .args(["-i", &mtools_esp_image(disk)])
            .arg(extra)
            .arg(format!("::/EFI/POLICY/{name}"))
            .status()
            .context("Failed to run mcopy")?;
        if !status.success() {
            bail!("Failed to install {name}");
        }
    }
    Ok(())
}

pub fn create_secure_boot_auth_disk(
    output: &str,
    efi_app: &str,
    fixtures: &Path,
    arch: Arch,
) -> Result<()> {
    let signed = tempfile::NamedTempFile::new()?;
    let status = Command::new("sbsign")
        .arg("--key")
        .arg(fixtures.join("keys/test-only-db-signer.key.pem"))
        .arg("--cert")
        .arg(fixtures.join("certs/db-signer.pem"))
        .arg("--output")
        .arg(signed.path())
        .arg(efi_app)
        .status()
        .context("failed to run sbsign (sbsigntool)")?;
    if !status.success() {
        bail!("sbsign failed for {efi_app}");
    }
    create_test_disk(output, Some(&signed.path().to_string_lossy()), arch)?;
    let image = mtools_esp_image(Path::new(output));
    copy_tree_to_esp(&image, &fixtures.join("esp"), "::")?;
    if let Some(shim) = std::env::var_os("CRABEFI_SB_SHIM_DIR") {
        copy_tree_to_esp(&image, Path::new(&shim), "::/sbtest/ubuntu")?;
    }
    Ok(())
}

pub fn create_grub_linux_disk(
    output: &str,
    grub_efi: &str,
    kernel: &str,
    initramfs: &str,
    grub_cfg: &str,
    arch: Arch,
) -> Result<()> {
    for (label, path) in [
        ("GRUB EFI", grub_efi),
        ("kernel", kernel),
        ("initramfs", initramfs),
        ("grub.cfg", grub_cfg),
    ] {
        if !Path::new(path).exists() {
            bail!("{} not found: {}", label, path);
        }
    }

    println!("Creating GRUB+Linux test disk: {}", output);

    create_test_disk(output, None, arch)?;

    let disk_with_offset = mtools_esp_image(Path::new(output));

    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/EFI"])
        .status();
    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/EFI/BOOT"])
        .status();

    let boot_filename = efi_boot_filename(arch);
    let dest = format!("::/EFI/BOOT/{}", boot_filename);
    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, grub_efi, &dest])
        .status()
        .context("mcopy GRUB EFI")?;
    if !status.success() {
        bail!("Failed to install GRUB EFI binary");
    }
    println!("  Installed GRUB as EFI/BOOT/{}", boot_filename);

    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/boot"])
        .status();
    let _ = Command::new("mmd")
        .args(["-i", &disk_with_offset, "::/boot/grub"])
        .status();

    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, grub_cfg, "::/boot/grub/grub.cfg"])
        .status()
        .context("mcopy grub.cfg")?;
    if !status.success() {
        bail!("Failed to install grub.cfg");
    }
    println!("  Installed boot/grub/grub.cfg");

    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, kernel, "::/vmlinuz"])
        .status()
        .context("mcopy vmlinuz")?;
    if !status.success() {
        bail!("Failed to install vmlinuz");
    }
    println!("  Installed vmlinuz");

    let status = Command::new("mcopy")
        .args(["-i", &disk_with_offset, initramfs, "::/initramfs.cpio"])
        .status()
        .context("mcopy initramfs")?;
    if !status.success() {
        bail!("Failed to install initramfs");
    }
    println!("  Installed initramfs.cpio");

    println!("Created: {}", output);
    Ok(())
}

pub fn create_native_fat_disk(output: &Path, efi_app: &str, kernel: &Path) -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let root = fixture.path().join("root");
    std::fs::create_dir_all(root.join("sys"))?;
    let busybox = Command::new("busybox")
        .args(["which", "busybox"])
        .output()
        .context("run busybox (install busybox-static)")?;
    anyhow::ensure!(busybox.status.success(), "could not locate busybox-static");
    std::fs::copy(
        std::str::from_utf8(&busybox.stdout)?.trim(),
        root.join("busybox"),
    )?;
    let script = format!(
        "#!/busybox sh\n\
         /busybox mount -t sysfs sysfs /sys || exit 1\n\
         [ -d /sys/firmware/acpi/tables ] || exit 1\n\
         [ ! -e /sys/firmware/efi ] || exit 1\n\
         echo {NATIVE_FAT_SUCCESS}\n\
         /busybox poweroff -f\n"
    );
    let init = root.join("init");
    std::fs::write(&init, script)?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&init, std::fs::Permissions::from_mode(0o755))?;
    let initramfs = fixture.path().join("initramfs.cpio");
    let mut cpio = Command::new("cpio")
        .args(["-o", "-H", "newc", "--quiet"])
        .current_dir(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(File::create(&initramfs)?)
        .spawn()
        .context("run cpio")?;
    let input_result = cpio
        .stdin
        .take()
        .unwrap()
        .write_all(b"sys\nbusybox\ninit\n");
    let status = cpio.wait()?;
    input_result?;
    anyhow::ensure!(status.success(), "cpio exited with {status}");

    let grub_cfg = fixture.path().join("grub.cfg");
    std::fs::write(
        &grub_cfg,
        "menuentry 'Working native GRUB entry' {\n\
          linux /vmlinuz console=ttyS0,115200 rdinit=/init nokaslr panic=1\n\
          initrd /initramfs.cpio\n\
         }\n",
    )?;
    create_grub_linux_disk(
        output.to_str().context("non-UTF8 test disk path")?,
        efi_app,
        kernel.to_str().context("non-UTF8 kernel path")?,
        initramfs.to_str().context("non-UTF8 initramfs path")?,
        grub_cfg.to_str().context("non-UTF8 GRUB config path")?,
        Arch::X86_64,
    )?;
    let esp = mtools_esp_image(output);
    create_mtools_dir(&esp, "::/loader")?;
    create_mtools_dir(&esp, "::/loader/entries")?;
    write_text_file_to_esp(&esp, "::/loader/loader.conf", "default broken\n")?;
    write_text_file_to_esp(
        &esp,
        "::/loader/entries/broken.conf",
        "title Broken native BLS default\nlinux /broken.bin\n",
    )?;
    write_text_file_to_esp(&esp, "::/broken.bin", &"not a bzImage\n".repeat(80))?;
    Ok(())
}

pub fn create_ext_linux_disk(
    output: &Path,
    kernel: &Path,
    initramfs: &Path,
    filesystem: &str,
) -> Result<()> {
    let root = tempfile::tempdir().context("create ext test filesystem tree")?;
    let boot = root.path().join("boot");
    let entries = boot.join("loader/entries");
    std::fs::create_dir_all(&entries)?;
    std::fs::copy(kernel, boot.join("vmlinuz")).context("copy vmlinuz to ext tree")?;
    std::fs::copy(initramfs, boot.join("initramfs.cpio")).context("copy initramfs to ext tree")?;
    std::fs::write(
        entries.join("native.conf"),
        format!(
            "title Native ext boot smoke\nlinux /vmlinuz\ninitrd /initramfs.cpio\noptions console=ttyS0,115200 nokaslr panic=1 rdinit=/bbin/echo {EXT_BOOT_SUCCESS}\n"
        ),
    )?;

    let loader = root.path().join("loader");
    std::fs::create_dir_all(loader.join("entries"))?;
    std::fs::write(loader.join("loader.conf"), "default stale\n")?;
    std::fs::write(
        loader.join("entries/stale.conf"),
        "title Stale entry\nlinux /boot/vmlinuz\ninitrd /missing.cpio\n",
    )?;

    const BLOCK_SIZE: u64 = 4096;
    let geometry = DiskGeometry::new(546 * 1024 * 1024);
    create_partitioned_disk(output, geometry, LINUX_TYPE_GUID, "Linux filesystem")?;
    let offset = PARTITION_START_SECTOR * SECTOR_SIZE;
    let blocks =
        (geometry.partition_end_sector - PARTITION_START_SECTOR + 1) * SECTOR_SIZE / BLOCK_SIZE;
    let status = Command::new("mke2fs")
        .args(["-q", "-F", "-t", filesystem, "-b"])
        .arg(BLOCK_SIZE.to_string())
        .arg("-d")
        .arg(root.path())
        .arg("-E")
        .arg(format!("offset={offset},nodiscard"))
        .arg(output)
        .arg(blocks.to_string())
        .status()
        .context("run mke2fs (install e2fsprogs)")?;
    anyhow::ensure!(status.success(), "mke2fs exited with {status}");
    Ok(())
}

pub fn create_uefi_sct_smoke_disk(
    output: &str,
    shell_efi: &str,
    sct_dir: &Path,
    arch: Arch,
    sequence: &str,
) -> Result<()> {
    if !Path::new(shell_efi).exists() {
        bail!("UEFI Shell binary not found: {}", shell_efi);
    }
    if !sct_dir.join("SCT.efi").exists() {
        bail!(
            "SCT.efi not found in {}. Pass the architecture directory, e.g. SctPackageX64/X64",
            sct_dir.display()
        );
    }

    println!("Creating UEFI SCT smoke test disk: {}", output);
    create_test_disk(output, Some(shell_efi), arch)?;

    let disk_with_offset = mtools_esp_image(Path::new(output));

    write_text_file_to_esp(
        &disk_with_offset,
        "::/startup.nsh",
        r#"echo -off
echo CRABEFI_SCT_SMOKE_START

for %i in 0 1 2 3 4 5 6 7 8 9 A B C D E F
  if exist FS%i:\Sct\SCT.efi then
    FS%i:
    cd Sct
    Sct -s smoke.seq -v
    echo CRABEFI_SCT_SMOKE_DONE
    reset -s
    goto Done
  endif
endfor

echo CRABEFI_SCT_SMOKE_NOT_FOUND
reset -s

:Done
"#,
    )?;

    create_mtools_dir(&disk_with_offset, "::/Sct")?;
    copy_tree_to_esp(&disk_with_offset, sct_dir, "::/Sct")?;
    write_text_file_to_esp(&disk_with_offset, "::/Sct/.passive.mode", "\n")?;

    for dir in ["Application", "Proxy", "Report", "Sequence"] {
        create_mtools_dir(&disk_with_offset, &format!("::/Sct/{dir}"))?;
    }

    write_text_file_to_esp(&disk_with_offset, "::/Sct/Sequence/smoke.seq", sequence)?;

    println!("Installed UEFI Shell and SCT smoke sequence");
    Ok(())
}

pub fn create_windows_media_disk(output: &str, media_dir: &Path, arch: Arch) -> Result<()> {
    if !media_dir.is_dir() {
        bail!(
            "Windows boot media directory not found: {}",
            media_dir.display()
        );
    }

    println!("Creating Windows boot media disk: {}", output);
    create_test_disk_with_size(output, None, arch, WINDOWS_MEDIA_DISK_SIZE)?;

    let disk_with_offset = mtools_esp_image(Path::new(output));
    copy_tree_to_esp(&disk_with_offset, media_dir, "::")?;

    println!(
        "Installed Windows/WinPE boot media from {}",
        media_dir.display()
    );
    Ok(())
}

fn mtools_dir_exists(disk_with_offset: &str, path: &str) -> Result<bool> {
    let output = Command::new("mdir")
        .args(["-i", disk_with_offset, "-b", path])
        .output()
        .context("Failed to run mdir")?;
    Ok(output.status.success())
}

pub(crate) fn create_mtools_dir(disk_with_offset: &str, path: &str) -> Result<()> {
    if mtools_dir_exists(disk_with_offset, path)? {
        return Ok(());
    }

    let status = Command::new("mmd")
        .args(["-i", disk_with_offset, path])
        .status()
        .context("Failed to run mmd")?;

    if !status.success() {
        if mtools_dir_exists(disk_with_offset, path)? {
            return Ok(());
        }
        anyhow::bail!("mmd failed to create {path} ({status})");
    }

    Ok(())
}

fn copy_tree_to_esp(disk_with_offset: &str, source_dir: &Path, dest_dir: &str) -> Result<()> {
    for entry in walkdir(source_dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(source_dir)?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        let rel_mtools = rel
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let dest = format!("{}/{}", dest_dir, rel_mtools);

        if path.is_dir() {
            create_mtools_dir(disk_with_offset, &dest)?;
        } else if path.is_file() {
            if let Some(parent) = dest.rsplit_once('/') {
                create_mtools_dir(disk_with_offset, parent.0)?;
            }
            let status = Command::new("mcopy")
                .args(["-o", "-i", disk_with_offset])
                .arg(&path)
                .arg(&dest)
                .status()
                .context("Failed to run mcopy")?;
            if !status.success() {
                bail!("Failed to copy {} to {}", path.display(), dest);
            }
        }
    }

    Ok(())
}

fn write_text_file_to_esp(disk_with_offset: &str, dest: &str, contents: &str) -> Result<()> {
    let temp = tempfile::NamedTempFile::new()?;
    {
        let mut f = std::io::BufWriter::new(temp.as_file());
        f.write_all(contents.as_bytes())?;
        f.flush()?;
    }

    let status = Command::new("mcopy")
        .args(["-o", "-i", disk_with_offset])
        .arg(temp.path())
        .arg(dest)
        .status()
        .context("Failed to run mcopy")?;
    if !status.success() {
        bail!("Failed to write {}", dest);
    }

    Ok(())
}

fn walkdir(root: &Path) -> Result<Vec<Result<std::fs::DirEntry, std::io::Error>>> {
    let mut entries = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let mut children = std::fs::read_dir(&dir)
            .with_context(|| format!("Failed to read directory {}", dir.display()))?
            .collect::<Vec<_>>();
        children.sort_by_key(|entry| {
            entry
                .as_ref()
                .map(|e| e.path())
                .unwrap_or_else(|_| Path::new("").to_path_buf())
        });

        for child in children {
            if let Ok(ref entry) = child
                && entry.path().is_dir()
            {
                stack.push(entry.path());
            }
            entries.push(child);
        }
    }

    Ok(entries)
}
