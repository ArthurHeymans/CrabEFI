use crate::boot_policy;
use crate::boot_vars;
use crate::cell::LocalCell;
use crate::drivers;
use crate::drivers::pci::PciDevice;
use crate::drivers::storage::{StorageDevice, StorageId};
use crate::efi;
use crate::firmware_phase::{FirmwareLock, ReadyToBoot};
use crate::menu;
use crate::timestamp;

const NATIVE_BOOT_TIMEOUT_SECONDS: u32 = 5;

static USB_READY: LocalCell<bool> = LocalCell::new(false);

pub(crate) fn init_storage_subsystem<const NATIVE: bool>(with_usb: bool) {
    log::info!("Initializing storage subsystem...");
    timestamp::record(timestamp::TS_CRABEFI_STORAGE_INIT_START);

    drivers::pci::print_devices();

    drivers::pci::bind_drivers(|device| {
        (with_usb || !device.is_usb_controller())
            && (!NATIVE || device.class_code != drivers::pci::CLASS_NETWORK)
    });
    if with_usb {
        USB_READY.set(true);
        init_usb_devices();
    } else {
        log::info!("USB: initialization deferred");
    }

    if !NATIVE {
        efi::protocols::pass_thru_init::init();
        #[cfg(feature = "net")]
        efi::protocols::simple_network::init();
    }

    log::info!("Storage subsystem initialized");
    timestamp::record(timestamp::TS_CRABEFI_STORAGE_INIT_DONE);
}

fn init_usb_devices() {
    // Start polling only after EHCI has configured companion routing.
    drivers::usb::settle_buses();
}

pub(crate) fn usb_ready() -> bool {
    USB_READY.get()
}

pub(crate) fn usb_deferred() -> bool {
    !usb_ready()
        && drivers::pci::with_devices(|devices| devices.iter().any(PciDevice::is_usb_controller))
}

pub(crate) fn ensure_usb(reason: &str) {
    if usb_ready() {
        return;
    }
    USB_READY.set(true);
    log::info!("USB: initializing on demand ({})", reason);
    drivers::pci::bind_drivers(PciDevice::is_usb_controller);
    init_usb_devices();
    efi::protocols::pass_thru_init::update_usb_pass_thru();
}

const SHIM_MOK_REQUESTS: [&str; 10] = [
    "MokNew",
    "MokDel",
    "MokSB",
    "MokPW",
    "MokAuth",
    "MokDB",
    "MokXNew",
    "MokXDel",
    "MokXAuth",
    "MokListTrustedNew",
];

fn shim_mok_request_pending() -> bool {
    use crate::efi::runtime_image::client::variables;

    let shim_lock = r_efi::efi::Guid::from_fields(
        0x605dab50,
        0xe046,
        0x4300,
        0xab,
        0xb6,
        &[0x3d, 0xd8, 0x10, 0xdd, 0x8b, 0x23],
    );
    SHIM_MOK_REQUESTS.iter().any(|name| {
        let name: alloc::vec::Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
        variables::get(&shim_lock, &name).is_some()
    })
}

#[derive(Clone, Copy)]
enum Scope {
    Available,
    Usb,
}

impl Scope {
    fn includes(self, device: &StorageDevice) -> bool {
        let in_scope = match self {
            Scope::Available => true,
            Scope::Usb => matches!(device.id, StorageId::Usb { .. }),
        };
        in_scope && boot_policy::automatic_boot_allowed(device)
    }
}

fn menu_configuration(
    ui: bool,
    framebuffer: bool,
    timeout: u32,
    firmware_ui_requested: bool,
) -> (bool, u32) {
    let timeout = if firmware_ui_requested {
        0
    } else if !framebuffer && timeout == 0 {
        5
    } else {
        timeout
    };
    (ui && framebuffer, timeout)
}

pub(crate) fn run(ready: ReadyToBoot) {
    let firmware_ui_requested = ready.firmware_ui_requested();
    let boot_var_state = boot_vars::read_boot_var_state();
    let timeout_seconds = boot_var_state.timeout.unwrap_or(5) as u32;

    if !firmware_ui_requested {
        if !usb_ready() && shim_mok_request_pending() {
            ensure_usb("shim MokManager request pending");
        }
        try_automatic_boot(&boot_var_state);
    }

    ensure_usb(if firmware_ui_requested {
        "firmware UI requested"
    } else {
        "no boot option started"
    });
    show_boot_menu::<false>(timeout_seconds, firmware_ui_requested);
}

pub(crate) fn run_native(_lock: FirmwareLock) {
    init_storage_subsystem::<true>(true);
    show_boot_menu::<true>(NATIVE_BOOT_TIMEOUT_SECONDS, false);
}

fn try_automatic_boot(boot_var_state: &boot_vars::BootVarState) {
    if let Some(boot_next_num) = boot_var_state.boot_next {
        log::info!("=== BootNext: attempting Boot{:04X} ===", boot_next_num);

        boot_vars::delete_boot_next();

        if let Some(load_option) = boot_vars::read_boot_option(boot_next_num) {
            if !load_option.should_boot() {
                log::warn!(
                    "BootNext Boot{:04X}: skipped (active={}, category_boot={})",
                    boot_next_num,
                    load_option.is_active(),
                    load_option.is_boot_category()
                );
            } else if let Some(file_path) = boot_vars::extract_file_path(&load_option) {
                log::info!("BootNext: '{}' -> {}", load_option.description, file_path);
                let result = try_boot_option_resolving_usb(&load_option, &file_path);
                if result == boot_vars::BootAttemptResult::Success {
                    log::info!("BootNext succeeded, returning to boot manager");
                }
            } else {
                log::warn!(
                    "BootNext Boot{:04X}: no file path found in device path list",
                    boot_next_num
                );
            }
        } else {
            log::warn!("BootNext Boot{:04X}: variable not found", boot_next_num);
        }
    }

    if boot_var_state.boot_order.is_empty() {
        return;
    }
    log::info!(
        "=== BootOrder: trying {} entries ===",
        boot_var_state.boot_order.len()
    );
    try_boot_order(boot_var_state);
}

fn try_boot_option_resolving_usb(
    load_option: &boot_vars::LoadOption,
    file_path: &str,
) -> boot_vars::BootAttemptResult {
    let result = try_boot_load_option(load_option, file_path, Scope::Available);
    let unbound = boot_vars::partition_target(load_option) == boot_vars::PartitionTarget::Any;
    let look_on_usb = match result {
        boot_vars::BootAttemptResult::Success | boot_vars::BootAttemptResult::Skipped => false,
        boot_vars::BootAttemptResult::Failed => unbound,
        boot_vars::BootAttemptResult::NotFound => true,
    };
    if !look_on_usb || usb_ready() {
        return result;
    }
    if !boot_policy::automatic_external_allowed() {
        log::info!(
            "Boot policy: not looking for Boot{:04X} on USB",
            load_option.option_number
        );
        return result;
    }
    ensure_usb("a boot option did not start without USB");
    log::info!("Boot{:04X}: retrying on USB", load_option.option_number);
    try_boot_load_option(load_option, file_path, Scope::Usb)
}

fn try_boot_order(boot_var_state: &boot_vars::BootVarState) -> bool {
    for &option_num in boot_var_state.boot_order.iter() {
        let Some(load_option) = boot_vars::read_boot_option(option_num) else {
            log::debug!("Boot{:04X}: not found, skipping", option_num);
            continue;
        };

        if !load_option.should_boot() {
            log::debug!(
                "Boot{:04X}: skipped (active={}, category_boot={})",
                option_num,
                load_option.is_active(),
                load_option.is_boot_category()
            );
            continue;
        }

        let Some(file_path) = boot_vars::extract_file_path(&load_option) else {
            log::debug!("Boot{:04X}: no file path, skipping", option_num);
            continue;
        };

        log::info!(
            "BootOrder: trying Boot{:04X} '{}' -> {}",
            option_num,
            load_option.description,
            file_path
        );

        let result = try_boot_option_resolving_usb(&load_option, &file_path);
        match result {
            boot_vars::BootAttemptResult::Success => {
                log::info!("Boot{:04X} succeeded", option_num);
                return true;
            }
            boot_vars::BootAttemptResult::Failed | boot_vars::BootAttemptResult::NotFound => {
                log::warn!(
                    "Boot{:04X} '{}' failed, trying next",
                    option_num,
                    load_option.description
                );
            }
            boot_vars::BootAttemptResult::Skipped => {}
        }
    }
    false
}

fn show_boot_menu<const NATIVE: bool>(timeout_seconds: u32, firmware_ui_requested: bool) {
    let mut countdown = Some(timeout_seconds);
    loop {
        let outcome = show_boot_menu_once::<NATIVE>(countdown, firmware_ui_requested);
        if outcome == MenuOutcome::Done {
            break;
        }
        countdown = countdown_after_rebuild(countdown, outcome);
    }
}

#[derive(PartialEq, Eq)]
enum MenuOutcome {
    Done,
    RetryWithoutAutoboot,
    Refresh { interacted: bool },
}

fn countdown_after_rebuild(configured: Option<u32>, outcome: MenuOutcome) -> Option<u32> {
    match outcome {
        MenuOutcome::Refresh { interacted: false } => configured,
        _ => None,
    }
}

fn may_start_automatically<const NATIVE: bool>(entry: &menu::BootEntry) -> bool {
    (NATIVE || !entry.is_linux_boot() || boot_policy::direct_linux_autoboot())
        && boot_policy::dispatch_allowed(entry.storage, true)
}

fn automatic_entry<const NATIVE: bool>(boot_menu: &menu::BootMenu) -> Option<usize> {
    let default = boot_menu.get_entry(boot_menu.selected)?;
    if may_start_automatically::<NATIVE>(default) {
        return Some(boot_menu.selected);
    }
    let keep_disk = boot_policy::dispatch_allowed(default.storage, true);
    boot_menu
        .entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| !keep_disk || entry.storage == default.storage)
        .filter(|(_, entry)| may_start_automatically::<NATIVE>(entry))
        .min_by_key(|(_, entry)| entry.partition.first_lba != default.partition.first_lba)
        .map(|(index, _)| index)
}

fn show_boot_menu_once<const NATIVE: bool>(
    countdown: Option<u32>,
    firmware_ui_requested: bool,
) -> MenuOutcome {
    log::info!("=== Fallback: discovering boot entries from storage ===");

    let mut boot_menu = menu::discover_entries::<NATIVE>();
    let keep_menu = firmware_ui_requested
        || countdown.is_none()
        || (usb_ready() && drivers::usb::controller_count() != 0);

    if boot_menu.entry_count() == 0 {
        #[cfg(feature = "net-boot")]
        if !NATIVE
            && !firmware_ui_requested
            && countdown.is_some()
            && boot_policy::automatic_external_allowed()
            && crate::net_boot::try_net_boot_all()
        {
            return MenuOutcome::Done;
        }
    }

    if boot_menu.entry_count() == 0 && !keep_menu {
        log::warn!("No bootable media found!");

        #[cfg(feature = "ui")]
        if !NATIVE
            && let menu::MenuAction::Refresh { interacted } = crate::ui::show_no_media_screen()
        {
            return MenuOutcome::Refresh { interacted };
        }

        return MenuOutcome::Done;
    }

    let (graphical, timeout_seconds) = menu_configuration(
        !NATIVE && cfg!(feature = "ui"),
        crate::handoff::framebuffer().is_some(),
        countdown.unwrap_or(0),
        firmware_ui_requested,
    );
    let timeout_seconds = if countdown.is_none() || firmware_ui_requested {
        0
    } else {
        match boot_menu.discovered_timeout {
            Some(crate::bls::LoaderTimeout::MenuForce) => 0,
            Some(crate::bls::LoaderTimeout::MenuHidden | crate::bls::LoaderTimeout::Seconds(0)) => {
                1
            }
            Some(crate::bls::LoaderTimeout::Seconds(secs)) => secs,
            None => timeout_seconds,
        }
    };
    boot_menu.set_timeout(timeout_seconds);
    if timeout_seconds != 0 && boot_menu.entry_count() != 0 {
        match automatic_entry::<NATIVE>(&boot_menu) {
            Some(index) if index == boot_menu.selected => {}
            Some(index) => {
                log::info!("Boot policy: the default entry needs the user; defaulting to another");
                boot_menu.selected = index;
            }
            None => {
                log::info!("Boot policy: every entry needs the user; disabling the menu timeout");
                boot_menu.set_timeout(0);
            }
        }
    }

    log::info!(
        "Showing {}boot menu (autoboot timeout: {}s)",
        if firmware_ui_requested {
            "firmware UI: "
        } else {
            ""
        },
        boot_menu.timeout_seconds
    );
    if keep_menu && boot_menu.entry_count() == 0 {
        #[cfg(feature = "ui")]
        if graphical {
            return match crate::ui::show_no_media_screen() {
                menu::MenuAction::Refresh { interacted } => MenuOutcome::Refresh { interacted },
                _ => MenuOutcome::Done,
            };
        }
    }

    log::debug!("Showing boot menu...");

    #[cfg(feature = "ui")]
    let action = if graphical {
        crate::ui::show_graphical_menu_action(&mut boot_menu)
    } else {
        menu::show_menu_for_mode::<NATIVE>(&mut boot_menu)
    };
    #[cfg(not(feature = "ui"))]
    let action = {
        let _ = graphical;
        menu::show_menu_for_mode::<NATIVE>(&mut boot_menu)
    };
    log::info!("Menu returned: {:?}", action);

    let selected = match action {
        menu::MenuAction::Selected(index) => Some(index),
        menu::MenuAction::Refresh { interacted } => return MenuOutcome::Refresh { interacted },
        menu::MenuAction::Exit => None,
    };

    if let Some(selected_index) = selected {
        log::info!("Selected index: {}", selected_index);
        if let Some(entry) = boot_menu.entry_for_boot(selected_index) {
            let automatic = boot_menu.timeout_seconds != 0;
            let allowed = if automatic {
                may_start_automatically::<NATIVE>(&entry)
            } else {
                boot_policy::dispatch_allowed(entry.storage, false)
            };
            if !allowed {
                log::warn!(
                    "Boot policy: refusing entry '{}'{}",
                    entry.name,
                    if automatic { " on timeout" } else { "" }
                );
                return MenuOutcome::RetryWithoutAutoboot;
            }
            log::info!("Booting: {} from {}", entry.name, entry.path);
            log::info!("Entry kind: {:?}", entry.kind);
            log::info!("Storage: {:?}", entry.storage);
            boot_selected_entry::<NATIVE>(&entry);
            log::warn!("boot_selected_entry returned - boot failed!");
            if NATIVE {
                log::info!("Returning to native boot menu without autoboot");
                return MenuOutcome::RetryWithoutAutoboot;
            }
        } else {
            log::error!("Failed to get entry at index {}", selected_index);
        }
    } else {
        log::warn!("No entry selected from menu");
    }

    log::info!("Boot manager finished");
    MenuOutcome::Done
}

#[cfg(test)]
mod menu_configuration_tests {
    use super::menu_configuration;

    #[test]
    fn refresh_only_restarts_an_uninterrupted_countdown() {
        use super::{MenuOutcome, countdown_after_rebuild};
        assert_eq!(
            countdown_after_rebuild(Some(7), MenuOutcome::Refresh { interacted: false }),
            Some(7)
        );
        assert_eq!(
            countdown_after_rebuild(Some(7), MenuOutcome::Refresh { interacted: true }),
            None
        );
        assert_eq!(
            countdown_after_rebuild(None, MenuOutcome::Refresh { interacted: false }),
            None
        );
        assert_eq!(
            countdown_after_rebuild(Some(7), MenuOutcome::RetryWithoutAutoboot),
            None
        );
    }

    #[test]
    fn explicit_setup_never_autoboots() {
        for ui in [false, true] {
            for framebuffer in [false, true] {
                for timeout in [0, 2, 5, 65535] {
                    assert_eq!(
                        menu_configuration(ui, framebuffer, timeout, true),
                        (ui && framebuffer, 0)
                    );
                }
            }
        }
    }

    #[test]
    fn ordinary_headless_menu_never_waits_indefinitely() {
        assert_eq!(menu_configuration(true, false, 0, false), (false, 5));
        assert_eq!(menu_configuration(false, false, 0, false), (false, 5));
        assert_eq!(menu_configuration(true, false, 12, false), (false, 12));
    }
}

fn try_boot_load_option(
    load_option: &boot_vars::LoadOption,
    file_path: &str,
    scope: Scope,
) -> boot_vars::BootAttemptResult {
    boot_vars::set_boot_current(load_option.option_number);

    let target = boot_vars::partition_target(load_option);
    let result = if target == boot_vars::PartitionTarget::Unsupported {
        log::warn!(
            "Boot{:04X}: its device path cannot be matched; not booting it",
            load_option.option_number
        );
        boot_vars::BootAttemptResult::Skipped
    } else {
        try_boot_file_from_esps(file_path, target, &load_option.optional_data, scope)
    };

    boot_vars::clear_boot_current();

    result
}

fn try_boot_file_from_esps(
    file_path: &str,
    target: boot_vars::PartitionTarget,
    load_options: &[u8],
    scope: Scope,
) -> boot_vars::BootAttemptResult {
    let Ok(fat_path) = crate::fs::linux_path_to_fat(file_path) else {
        log::warn!("Not booting '{}': not a usable path", file_path);
        return boot_vars::BootAttemptResult::Skipped;
    };

    let mut devices = crate::drivers::storage::devices();
    devices.retain(|device| scope.includes(device));
    crate::sort::sort_by_key(&mut devices, |device| {
        (
            device.external,
            matches!(device.id, crate::drivers::storage::StorageId::Usb { .. }),
        )
    });
    let mut result = boot_vars::BootAttemptResult::NotFound;
    for device in &devices {
        match try_boot_file_on_device(device, &fat_path, target, load_options) {
            boot_vars::BootAttemptResult::NotFound => {}
            boot_vars::BootAttemptResult::Success => {
                return boot_vars::BootAttemptResult::Success;
            }
            other => result = other,
        }
    }
    result
}

fn try_boot_file_on_device(
    device: &crate::drivers::storage::StorageDevice,
    file_path: &str,
    target: boot_vars::PartitionTarget,
    load_options: &[u8],
) -> boot_vars::BootAttemptResult {
    use crate::drivers::storage;
    use crate::fs::{fat::FatFilesystem, gpt};
    use boot_vars::{BootAttemptResult, PartitionTarget};

    let partitions = storage::with_disk(device.id, |disk| match target {
        PartitionTarget::Mbr { .. } => gpt::read_mbr_partitions(disk).ok(),
        _ => gpt::read_partitions_auto(disk).ok(),
    })
    .ok()
    .flatten();
    let Some(partitions) = partitions else {
        return BootAttemptResult::NotFound;
    };

    for partition in partitions.iter() {
        let bound = match target {
            PartitionTarget::Any => false,
            PartitionTarget::Gpt(guid) => {
                if guid != partition.partition_guid {
                    continue;
                }
                true
            }
            PartitionTarget::Mbr {
                number,
                disk_signature,
                start_lba,
            } => {
                if partition.mbr_disk_signature != Some(disk_signature)
                    || partition.first_lba != start_lba
                    || number != partition.number
                {
                    continue;
                }
                true
            }
            PartitionTarget::Unsupported => return BootAttemptResult::NotFound,
        };
        if !partition.is_esp && !bound {
            continue;
        }

        let partition_num = partition.number;

        let found = storage::with_disk(device.id, |disk| {
            FatFilesystem::new(disk, partition.first_lba)
                .is_ok_and(|mut fat| fat.file_size(file_path).is_ok())
        })
        .unwrap_or(false);

        if !found {
            if bound {
                log::warn!(
                    "'{}' is not readable on the partition {} names",
                    file_path,
                    device.id.description()
                );
                return BootAttemptResult::Failed;
            }
            continue;
        }

        log::info!(
            "Found '{}' on {} partition {}",
            file_path,
            device.id.description(),
            partition_num
        );

        let entry = menu::BootEntry::new(
            file_path,
            file_path,
            device,
            partition_num,
            partition.clone(),
        );

        return if boot_uefi_path(&entry, &entry.path, load_options) {
            BootAttemptResult::Success
        } else {
            BootAttemptResult::Failed
        };
    }

    BootAttemptResult::NotFound
}

fn boot_selected_entry<const NATIVE: bool>(entry: &menu::BootEntry) {
    log::info!("boot_selected_entry called");

    match &entry.kind {
        menu::BootEntryKind::Uefi | menu::BootEntryKind::BlsUki => {
            if !NATIVE {
                log::info!("Dispatching to UEFI boot path");
                boot_uefi_entry(entry);
            }
        }

        menu::BootEntryKind::BlsLinux {
            linux_path,
            initrd_paths,
            cmdline,
        }
        | menu::BootEntryKind::GrubLinux {
            linux_path,
            initrd_paths,
            cmdline,
        } => {
            #[cfg(target_arch = "x86_64")]
            {
                log::info!("Dispatching to direct Linux boot");
                boot_linux_entry::<NATIVE>(entry, linux_path, initrd_paths, cmdline);
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = (linux_path, initrd_paths, cmdline);
                log::warn!("Direct Linux boot not supported on this architecture");
            }
        }
    }
}

fn boot_uefi_entry(entry: &menu::BootEntry) -> bool {
    boot_uefi_path(entry, &entry.path, &[])
}

fn boot_uefi_path(entry: &menu::BootEntry, path: &str, load_options: &[u8]) -> bool {
    use crate::boot;
    use crate::drivers::storage;

    let Some(path_info) = boot::device_path_info_from_entry(entry) else {
        log::error!("{:?} is gone", entry.storage);
        return false;
    };

    let info = match storage::with_disk(entry.storage, |disk| disk.info()) {
        Ok(info) => info,
        Err(error) => {
            log::error!("Failed to access {:?}: {}", entry.storage, error);
            return false;
        }
    };
    boot::retire_block_devices();
    efi::protocols::pass_thru_init::update_usb_pass_thru();
    let device = boot::publish_disks(entry.storage, info, &path_info, &entry.partition);
    if device.is_some_and(|device| {
        boot::try_boot_path_from_esp(device, &entry.partition, entry.storage, path, load_options)
    }) {
        return true;
    }
    log::error!("Failed to boot UEFI entry");
    false
}

#[cfg(target_arch = "x86_64")]
fn boot_linux_entry<const NATIVE: bool>(
    entry: &menu::BootEntry,
    linux_path: &str,
    initrd_paths: &[alloc::string::String],
    cmdline: &str,
) {
    if !NATIVE && (cfg!(feature = "secure-boot-enforced") || efi::auth::is_secure_boot_enabled()) {
        log::warn!("Direct Linux boot disabled: Secure Boot is active");
        if matches!(entry.filesystem, crate::fs::boot::Kind::Fat) {
            log::info!("Falling back to UEFI boot path for secure verification");
            boot_uefi_path(entry, menu::EFI_BOOT_PATH, &[]);
        }
        return;
    }

    log::info!("Direct Linux boot: {}", entry.name);
    log::info!("  Kernel: {}", linux_path);
    for initrd_path in initrd_paths {
        log::info!("  Initrd: {}", initrd_path);
    }
    log::info!("  Cmdline: {}", cmdline);

    let acpi_rsdp = crate::handoff::get().acpi_rsdp;
    let framebuffer = crate::handoff::framebuffer();

    log::debug!(
        "ACPI RSDP: {:?}, Framebuffer: {}",
        acpi_rsdp,
        if framebuffer.is_some() { "yes" } else { "no" }
    );

    let paths: alloc::vec::Vec<&str> = initrd_paths.iter().map(|p| p.as_str()).collect();
    let loaded =
        crate::fs::boot::with_filesystem(entry.storage, &entry.partition, entry.filesystem, |fs| {
            crate::linux_boot::load_linux_from_fs::<NATIVE>(
                fs,
                crate::efi::dma::linux_memory_backend(),
                linux_path,
                &paths,
                cmdline,
                acpi_rsdp,
                framebuffer.as_ref(),
                false,
            )
        });

    match loaded {
        Some(Ok(mut loaded)) => {
            log::info!("Linux loaded successfully, booting...");
            if !NATIVE {
                crate::efi::dma::measure_linux_start(&loaded, cmdline);
            }
            if !NATIVE {
                crate::efi::payload_mm::enter_runtime();
            }
            unsafe {
                loaded.boot_direct_with_platform_quiesce(crate::drivers::quiesce_platform_dma);
            }
        }
        Some(Err(e)) => log::error!("Failed to load Linux: {:?}", e),
        None => log::error!(
            "Failed to mount {:?} volume for Linux boot",
            entry.filesystem
        ),
    }

    log::error!("Direct Linux boot failed - returning to menu");
}
