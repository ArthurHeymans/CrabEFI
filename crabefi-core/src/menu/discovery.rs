//! Discover bootable entries on storage devices.

use super::uki::UkiEntry;
use super::{BootCategory, BootEntry, BootEntryKind, BootMenu, EFI_BOOT_PATH};
use crate::bls::{BlsEntry, BlsOrderKey, compare_bls_keys};
use crate::drivers::block::BlockDevice;
use crate::drivers::storage::{self, StorageDevice};
use crate::fs::boot::{self as boot_fs, BootFilesystem, Kind as FilesystemKind};
use crate::fs::{fat::FatFilesystem, gpt, iso9660};
use crate::grub::{GrubConfig, GrubConfigRef, GrubEntry, SearchTarget, Volume};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// A deferred `configfile` stub reference waiting for its target volume.
#[cfg_attr(
    not(all(feature = "ext4", target_arch = "x86_64")),
    expect(dead_code, reason = "only used with ext4 on x86_64")
)]
struct PendingConfigRef {
    cfg_ref: GrubConfigRef,
    consumed: bool,
}

/// A deferred cross-partition GRUB entry carrying its default status.
#[cfg_attr(
    not(all(feature = "ext4", target_arch = "x86_64")),
    expect(dead_code, reason = "only used with ext4 on x86_64")
)]
struct PendingGrubEntry {
    entry: GrubEntry,
    is_default: bool,
}

/// Pending cross-partition GRUB references collected while scanning ESPs
/// (e.g. `EFI/ubuntu/grub.cfg` stubs pointing at an ext4 `/boot` or `/` volume).
#[derive(Default)]
struct PendingGrub {
    configfiles: Vec<PendingConfigRef>,
    entries: Vec<PendingGrubEntry>,
}

/// A unified BLS candidate (Type #1 `.conf` or Type #2 UKI) sorted together
/// per the UAPI Boot Loader Specification.
enum EspBlsCandidate {
    Type1 {
        entry: BlsEntry,
        linux_path: String,
        initrd_paths: crate::bls::Initrds,
        scan_order: usize,
    },
    Uki {
        uki: UkiEntry,
        scan_order: usize,
    },
}

impl EspBlsCandidate {
    fn order_key(&self) -> BlsOrderKey<'_> {
        match self {
            Self::Type1 {
                entry, scan_order, ..
            } => BlsOrderKey {
                sort_key: &entry.sort_key,
                machine_id: &entry.machine_id,
                version: &entry.version,
                id: &entry.id,
                scan_order: *scan_order,
            },
            Self::Uki { uki, scan_order } => BlsOrderKey {
                sort_key: &uki.sort_key,
                machine_id: "",
                version: &uki.version,
                id: &uki.id,
                scan_order: *scan_order,
            },
        }
    }

    fn matches_default(&self, pattern: &str) -> bool {
        match self {
            Self::Type1 { entry, .. } => crate::bls::matches_type1_default(pattern, &entry.id),
            Self::Uki { uki, .. } => {
                crate::bls::matches_uki_default(pattern, &uki.filename, &uki.id)
            }
        }
    }
}

/// Discover boot entries from all storage devices.
///
/// Scans every storage device for ESPs containing the arch-specific EFI
/// bootloader, BLS Type #2 UKIs, BLS Type #1 entries, and GRUB configs,
/// falling back to El Torito on disks without a partition table.
pub fn discover_boot_entries() -> BootMenu {
    discover_entries::<false>()
}

pub(crate) fn discover_entries<const NATIVE: bool>() -> BootMenu {
    let mut menu = BootMenu::new();
    let mut pending_grub = PendingGrub::default();

    log::info!("Discovering boot entries...");

    let mut devices = storage::devices();
    devices.retain(crate::boot_policy::menu_boot_allowed);
    if !crate::boot_policy::automatic_external_allowed() {
        // Internal entries first, so the default entry is internal.
        crate::sort::sort_by_key(&mut devices, crate::boot_policy::device_is_external);
    }
    for device in &devices {
        match storage::with_disk(device.id, gpt::read_partitions_auto) {
            Ok(Ok(partitions)) => discover_entries_on_disk::<NATIVE>(
                device,
                &partitions,
                &mut menu,
                &mut pending_grub,
            ),
            Ok(Err(gpt::GptError::OutOfMemory)) => {
                log::error!(
                    "Boot menu: out of heap scanning partitions on {}",
                    device.label
                );
            }
            _ if !NATIVE => try_el_torito_fallback(device, &mut menu),
            _ => {}
        }
    }

    // Keep FAT volumes and El Torito images ahead of ext boot entries.
    #[cfg(all(feature = "ext4", target_arch = "x86_64"))]
    if NATIVE || !crate::efi::auth::is_secure_boot_enabled() {
        discover_ext_entries(&devices, &mut menu, &mut pending_grub);
    }
    #[cfg(not(all(feature = "ext4", target_arch = "x86_64")))]
    let _ = &pending_grub;

    log::info!("Found {} boot entries", menu.entry_count());

    menu
}

/// Discover boot entries on the partitions of one disk.
///
/// Check ESP candidates for UEFI, UKI, BLS, and GRUB boot entries.
fn discover_entries_on_disk<const NATIVE: bool>(
    device: &StorageDevice,
    partitions: &[gpt::Partition],
    menu: &mut BootMenu,
    pending_grub: &mut PendingGrub,
) {
    // Read the policy before borrowing the disk: the variable read calls into
    // the runtime image, and no firmware borrow may be live across it.
    // Direct Linux boot (bzImage) is x86_64-only; UKIs still work on all arches via UEFI.
    let direct_linux =
        cfg!(target_arch = "x86_64") && (NATIVE || !crate::efi::auth::is_secure_boot_enabled());
    if !direct_linux {
        log::debug!(
            "Skipping direct Linux boot entry discovery (non-x86_64 or Secure Boot active)"
        );
    }
    for partition in partitions {
        let partition_num = partition.number;

        if partition.is_esp || is_potential_esp(partition) {
            boot_fs::with_filesystem(device.id, partition, FilesystemKind::Fat, |fs| {
                // An empty file cannot be a bootloader.
                if !NATIVE && matches!(fs.file_size(EFI_BOOT_PATH), Ok(1..)) {
                    let mut name = String::new();
                    let _ = write!(name, "Boot Entry ({})", device.label);
                    if !menu.add_entry(BootEntry::new(
                        &name,
                        EFI_BOOT_PATH,
                        device,
                        partition_num,
                        partition.clone(),
                    )) {
                        return;
                    }
                }
                // Unified ESP BLS pass: reads `loader.conf` once, sorts Type #1
                // (when direct Linux is allowed) and Type #2 UKIs (always in UEFI mode)
                // together per the UAPI BLS specification.
                scan_esp_bls_and_ukis::<NATIVE>(fs, direct_linux, device, partition, menu);

                if direct_linux {
                    scan_grub_on_esp(
                        fs,
                        FilesystemKind::Fat,
                        device,
                        partition,
                        menu,
                        pending_grub,
                    );
                }
            });
        }
    }
}

/// Scan an ESP for BLS Type #2 UKIs (in UEFI mode, preserving Secure Boot) and
/// BLS Type #1 `.conf` entries (when `direct_linux`), sorting both together
/// using a single `loader.conf` read.
fn scan_esp_bls_and_ukis<const NATIVE: bool>(
    fs: &mut dyn BootFilesystem,
    direct_linux: bool,
    device: &StorageDevice,
    partition: &gpt::Partition,
    menu: &mut BootMenu,
) {
    let loader_conf = crate::bls::read_loader_conf(fs, "");
    let mut candidates: Vec<EspBlsCandidate> = Vec::new();

    if !NATIVE {
        for uki in super::uki::discover_ukis(fs) {
            if candidates.try_reserve(1).is_err() {
                break;
            }
            let scan_order = candidates.len();
            candidates.push(EspBlsCandidate::Uki { uki, scan_order });
        }
    }

    if direct_linux
        && let Ok(discovery) = crate::bls::discover_entries_with_conf(fs, "", loader_conf.clone())
    {
        for entry in discovery.entries {
            let Some((linux_path, initrd_paths)) = validate_bls_files(fs, "", &entry) else {
                continue;
            };
            if candidates.try_reserve(1).is_err() {
                break;
            }
            let scan_order = candidates.len();
            candidates.push(EspBlsCandidate::Type1 {
                entry,
                linux_path,
                initrd_paths,
                scan_order,
            });
        }
    }

    if candidates.is_empty() {
        return;
    }

    crate::sort::sort_by(&mut candidates, |a, b| {
        compare_bls_keys(a.order_key(), b.order_key())
    });

    // Only accept `loader.conf` timeout from internal media so a removable USB
    // stick with `timeout menu-force` cannot stall an unattended headless boot.
    if menu.discovered_timeout.is_none()
        && !crate::boot_policy::device_is_external(device)
        && let Some(timeout) = loader_conf.as_ref().and_then(|c| c.timeout)
    {
        menu.discovered_timeout = Some(timeout);
    }

    for candidate in candidates {
        let is_default = !menu.default_chosen
            && loader_conf
                .as_ref()
                .is_some_and(|conf| candidate.matches_default(&conf.default));

        let (boot_entry, label) = match candidate {
            EspBlsCandidate::Uki { uki, .. } => {
                let label = uki.title.clone();
                let entry = BootEntry::new_with_kind(
                    &uki.title,
                    &uki.efi_path,
                    device,
                    partition.number,
                    partition.clone(),
                    BootEntryKind::BlsUki,
                    BootCategory::Bls,
                );
                (entry, label)
            }
            EspBlsCandidate::Type1 {
                entry,
                linux_path,
                initrd_paths,
                ..
            } => {
                let label = String::from(entry.display_title());
                let mut boot_entry = BootEntry::new_with_kind(
                    &label,
                    &linux_path,
                    device,
                    partition.number,
                    partition.clone(),
                    BootEntryKind::BlsLinux {
                        linux_path: linux_path.clone(),
                        initrd_paths,
                        cmdline: entry.options,
                    },
                    BootCategory::Bls,
                );
                boot_entry.filesystem = FilesystemKind::Fat;
                (boot_entry, label)
            }
        };

        if !menu.add_entry(boot_entry) {
            break;
        }
        if is_default {
            menu.selected = menu.entry_count() - 1;
            menu.default_chosen = true;
            log::info!("loader.conf default: '{}'", label);
        }
    }
}

#[cfg(all(feature = "ext4", target_arch = "x86_64"))]
fn discover_ext_entries(
    devices: &[StorageDevice],
    menu: &mut BootMenu,
    pending_grub: &mut PendingGrub,
) {
    for device in devices.iter().filter(|device| !device.info.removable) {
        let partitions = match storage::with_disk(device.id, gpt::read_partitions_auto) {
            Ok(Ok(partitions)) => partitions,
            Ok(Err(gpt::GptError::OutOfMemory)) => {
                log::error!(
                    "Boot menu: out of heap scanning ext partitions on {}",
                    device.label
                );
                continue;
            }
            _ => continue,
        };
        let kind = FilesystemKind::Ext {
            media: device.info,
            discovery: true,
        };
        for partition in partitions.iter().filter(|partition| !partition.is_esp) {
            boot_fs::with_filesystem(device.id, partition, kind, |fs| {
                if !scan_bls_from(fs, kind, device, partition, "", menu) {
                    // On a root volume, BLS paths are relative to /boot.
                    scan_bls_from(fs, kind, device, partition, "boot/", menu);
                }

                // Follow ESP stub `configfile` references that explicitly target this ext volume.
                let mut grub_loaded = false;
                for pending_ref in &mut pending_grub.configfiles {
                    if pending_ref.consumed
                        || !fs_matches_cross_volume(fs, &pending_ref.cfg_ref.volume)
                    {
                        continue;
                    }
                    if let Ok(grub_config) =
                        crate::grub::parse_config_file(fs, &pending_ref.cfg_ref.path)
                        && add_grub_entries_on_fs(
                            fs,
                            kind.for_boot(),
                            device,
                            partition,
                            &grub_config,
                            menu,
                            None,
                        )
                    {
                        pending_ref.consumed = true;
                        grub_loaded = true;
                        break;
                    }
                }

                // Otherwise probe standard GRUB config locations on the ext partition.
                if !grub_loaded && let Ok(grub_config) = crate::grub::parse_config(fs) {
                    add_grub_entries_on_fs(
                        fs,
                        kind.for_boot(),
                        device,
                        partition,
                        &grub_config,
                        menu,
                        None,
                    );
                }

                // Finally resolve any deferred cross-partition GRUB menuentries targeting this fs.
                for pending in &pending_grub.entries {
                    if !fs_matches_cross_volume(fs, &pending.entry.volume) {
                        continue;
                    }
                    if try_add_grub_entry(
                        fs,
                        kind.for_boot(),
                        device,
                        partition,
                        &pending.entry,
                        menu,
                    ) && pending.is_default
                        && !menu.default_chosen
                    {
                        menu.selected = menu.entry_count() - 1;
                        menu.default_chosen = true;
                        log::info!("grub.cfg default: '{}'", pending.entry.title);
                    }
                }
            });
        }
    }
}

/// Same-volume check: `Volume::Current` matches the current volume;
/// `Volume::Search(target)` must match `fs`; `Volume::Unresolved` never matches.
fn fs_matches_same_volume(fs: &dyn BootFilesystem, volume: &Volume) -> bool {
    match volume {
        Volume::Current => true,
        Volume::Search(target) => fs_matches_explicit_target(fs, target),
        Volume::Unresolved => false,
    }
}

/// Cross-volume check: requires an explicit `Volume::Search(target)` matching `fs`.
#[cfg(all(feature = "ext4", target_arch = "x86_64"))]
fn fs_matches_cross_volume(fs: &dyn BootFilesystem, volume: &Volume) -> bool {
    match volume {
        Volume::Search(target) => fs_matches_explicit_target(fs, target),
        Volume::Current | Volume::Unresolved => false,
    }
}

fn fs_matches_explicit_target(fs: &dyn BootFilesystem, target: &SearchTarget) -> bool {
    match target {
        SearchTarget::FsUuid(wanted) => fs
            .fs_uuid()
            .is_some_and(|uuid| uuid.eq_ignore_ascii_case(wanted)),
        SearchTarget::Label(wanted) => fs.fs_label().is_some_and(|label| label == *wanted),
    }
}

/// Try El Torito (ISO9660) boot on a disk without a partition table.
fn try_el_torito_fallback(device: &StorageDevice, menu: &mut BootMenu) {
    let _ = storage::with_disk(device.id, |disk| {
        let efi_image = match iso9660::find_efi_boot_image(disk) {
            Ok(img) => img,
            Err(_) => return,
        };

        if efi_image.sector_count == 0 {
            log::warn!("El Torito: EFI image has unknown size, skipping");
            return;
        }

        log::info!(
            "El Torito: boot image start_sector={}, sector_count={}, size_bytes={}",
            efi_image.start_sector,
            efi_image.sector_count,
            efi_image.size_bytes
        );

        let block_size = disk.info().block_size;
        let partition = gpt::Partition {
            type_guid: [0u8; 16],
            partition_guid: [0u8; 16],
            first_lba: efi_image.start_sector,
            last_lba: efi_image.start_sector + efi_image.sector_count as u64 - 1,
            attributes: 0,
            is_esp: true,
            block_size,
            mbr_disk_signature: None,
            number: 0,
        };

        if !check_bootloader_exists(disk, efi_image.start_sector) {
            return;
        }

        let mut name = String::new();
        let _ = write!(name, "ISO Boot ({})", device.label);

        let entry = BootEntry::new(
            &name,
            EFI_BOOT_PATH,
            device,
            0, // No partition number for El Torito
            partition,
        );

        menu.add_entry(entry);
    });
}

/// Check if a partition might be an ESP (fallback heuristic): a small
/// partition, or a basic data partition as on Windows installation media.
fn is_potential_esp(partition: &gpt::Partition) -> bool {
    let size_mb = partition.size_bytes() / (1024 * 1024);
    partition.type_guid == gpt::BASIC_DATA_TYPE_GUID
        || (size_mb > 0 && size_mb < 512 && partition.first_lba > 0)
}

/// Resolve a configured path relative to the boot directory without truncating it.
fn boot_path(prefix: &str, path: &str) -> Option<String> {
    boot_fs::check_path(path).ok()?;
    let relative = path.trim_start_matches(['/', '\\']);
    if relative.is_empty() {
        return None;
    }
    let total = prefix.len().checked_add(relative.len())?;
    let mut result = String::new();
    result.try_reserve(total).ok()?;
    result.push_str(prefix);
    for c in relative.chars() {
        result.push(if c == '\\' { '/' } else { c });
    }
    Some(result)
}

/// Check if a bootloader exists on the given partition.
fn check_bootloader_exists(disk: &mut dyn BlockDevice, partition_start: u64) -> bool {
    match FatFilesystem::new(disk, partition_start) {
        Ok(mut fat) => match fat.file_size(EFI_BOOT_PATH) {
            Ok(size) => {
                log::info!(
                    "Found {} ({} bytes) at LBA {}",
                    EFI_BOOT_PATH,
                    size,
                    partition_start
                );
                size > 0
            }
            Err(e) => {
                log::debug!("Bootloader not found at LBA {}: {:?}", partition_start, e);
                false
            }
        },
        Err(e) => {
            log::debug!("FAT mount failed at LBA {}: {:?}", partition_start, e);
            false
        }
    }
}

/// Scan a mounted ESP for GRUB configs, queuing any cross-partition `configfile`
/// stubs or `search`-targeted entries for ext4 resolution.
fn scan_grub_on_esp(
    fs: &mut dyn BootFilesystem,
    filesystem: FilesystemKind,
    device: &StorageDevice,
    partition: &gpt::Partition,
    menu: &mut BootMenu,
    pending_grub: &mut PendingGrub,
) {
    if let Ok(grub_config) = crate::grub::parse_config(fs) {
        add_grub_entries_on_fs(
            fs,
            filesystem.for_boot(),
            device,
            partition,
            &grub_config,
            menu,
            Some(pending_grub),
        );
        for cfg_ref in grub_config.configfiles {
            if matches!(cfg_ref.volume, Volume::Search(_))
                && pending_grub.configfiles.try_reserve(1).is_ok()
            {
                pending_grub.configfiles.push(PendingConfigRef {
                    cfg_ref,
                    consumed: false,
                });
            }
        }
    }
}

/// Add GRUB entries whose target matches `fs` and whose kernel + initrds exist
/// on `fs`; defer any entries targeting another volume to `pending_grub`.
/// Returns whether at least one entry was added on `fs`.
fn add_grub_entries_on_fs(
    fs: &mut dyn BootFilesystem,
    filesystem: FilesystemKind,
    device: &StorageDevice,
    partition: &gpt::Partition,
    grub_config: &GrubConfig,
    menu: &mut BootMenu,
    mut pending_grub: Option<&mut PendingGrub>,
) -> bool {
    let default_idx = grub_config.default_index();
    let mut added_any = false;
    for (idx, grub_entry) in grub_config.entries.iter().enumerate() {
        if grub_entry.linux.is_empty() {
            continue;
        }
        let is_default = default_idx == Some(idx);
        if fs_matches_same_volume(fs, &grub_entry.volume)
            && try_add_grub_entry(fs, filesystem, device, partition, grub_entry, menu)
        {
            added_any = true;
            if is_default && !menu.default_chosen {
                menu.selected = menu.entry_count() - 1;
                menu.default_chosen = true;
                log::info!("grub.cfg default: '{}'", grub_entry.title);
            }
        } else if matches!(grub_entry.volume, Volume::Search(_))
            && let Some(pending) = pending_grub.as_deref_mut()
            && pending.entries.try_reserve(1).is_ok()
        {
            pending.entries.push(PendingGrubEntry {
                entry: grub_entry.clone(),
                is_default,
            });
        }
    }
    added_any
}

/// Add a single GRUB entry if its kernel and every initrd exist on `fs`.
fn try_add_grub_entry(
    fs: &mut dyn BootFilesystem,
    filesystem: FilesystemKind,
    device: &StorageDevice,
    partition: &gpt::Partition,
    grub_entry: &GrubEntry,
    menu: &mut BootMenu,
) -> bool {
    let Some(path) = boot_path("", &grub_entry.linux) else {
        return false;
    };
    let Some(initrd_paths) = grub_entry
        .initrds
        .iter()
        .map(|p| boot_path("", p))
        .collect::<Option<crate::bls::Initrds>>()
    else {
        return false;
    };

    if core::iter::once(&path)
        .chain(&initrd_paths)
        .any(|p| !matches!(fs.file_size(p), Ok(1..)))
    {
        log::debug!(
            "Skipping GRUB entry '{}' (kernel/initrd '{}' not found on this partition)",
            grub_entry.title,
            path
        );
        return false;
    }

    let mut entry = BootEntry::new_with_kind(
        &grub_entry.title,
        &path,
        device,
        partition.number,
        partition.clone(),
        BootEntryKind::GrubLinux {
            linux_path: path.clone(),
            initrd_paths,
            cmdline: grub_entry.options.clone(),
        },
        BootCategory::Grub,
    );
    entry.filesystem = filesystem;

    if !menu.add_entry(entry) {
        return false;
    }

    log::debug!(
        "Added GRUB entry '{}' (kernel exists on partition)",
        grub_entry.title
    );
    true
}

/// Resolve and verify that a BLS Type #1 entry's kernel and every initrd exist on `fs`.
fn validate_bls_files(
    fs: &mut dyn BootFilesystem,
    prefix: &str,
    config: &BlsEntry,
) -> Option<(String, crate::bls::Initrds)> {
    let path = boot_path(prefix, &config.linux)?;
    let initrd_paths = config
        .initrds
        .iter()
        .map(|p| boot_path(prefix, p))
        .collect::<Option<crate::bls::Initrds>>()?;
    if core::iter::once(&path)
        .chain(&initrd_paths)
        .any(|p| !matches!(fs.file_size(p), Ok(1..)))
    {
        return None;
    }
    Some((path, initrd_paths))
}

/// Add only usable BLS Type #1 entries (used for ext4 partitions). Return whether
/// this location yielded an entry.
#[cfg(all(feature = "ext4", target_arch = "x86_64"))]
fn scan_bls_from(
    fs: &mut dyn BootFilesystem,
    filesystem: FilesystemKind,
    device: &StorageDevice,
    partition: &gpt::Partition,
    prefix: &str,
    menu: &mut BootMenu,
) -> bool {
    let Ok(discovery) = crate::bls::discover_entries_at(fs, prefix) else {
        return false;
    };
    let mut added = false;
    for config in &discovery.entries {
        let Some((path, initrd_paths)) = validate_bls_files(fs, prefix, config) else {
            continue;
        };
        let mut entry = BootEntry::new_with_kind(
            config.display_title(),
            &path,
            device,
            partition.number,
            partition.clone(),
            BootEntryKind::BlsLinux {
                linux_path: path.clone(),
                initrd_paths,
                cmdline: config.options.clone(),
            },
            BootCategory::Bls,
        );
        entry.filesystem = filesystem.for_boot();
        if !menu.add_entry(entry) {
            break;
        }
        added = true;
        if !menu.default_chosen && discovery.is_default(config) {
            menu.selected = menu.entry_count() - 1;
            menu.default_chosen = true;
            log::info!("loader.conf default: '{}'", config.display_title());
        }
    }
    if added
        && menu.discovered_timeout.is_none()
        && let Some(timeout) = discovery.timeout()
    {
        menu.discovered_timeout = Some(timeout);
    }
    added
}
