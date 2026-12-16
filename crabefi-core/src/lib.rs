//! CrabEFI - A minimal UEFI implementation as a coreboot payload
//!
//! This library provides the core functionality for a minimal UEFI environment
//! that can boot Linux via shim+GRUB2 or systemd-boot on real laptop hardware.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

// Enable alloc crate for heap allocations (needed for RustCrypto)
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod arch;
pub(crate) use crabefi_boot::bls;
#[allow(unused_imports)]
pub(crate) use crabefi_drivers::barrier;
#[allow(
    dead_code,
    reason = "the boot manager selects an explicit path rather than the ESP fallback"
)]
pub(crate) mod boot;
pub mod boot_event_log;
mod boot_manager;
pub mod boot_policy;
#[allow(
    dead_code,
    reason = "not all load-option attributes and variable helpers are used"
)]
pub(crate) mod boot_vars;
#[cfg(feature = "bundled-runtime-image")]
mod bundled_runtime;
pub use crabefi_drivers::cell;
#[cfg(feature = "cfr")]
pub mod cfr;
#[cfg(feature = "cfr")]
pub mod cfr_menu;
#[cfg(feature = "ui")]
pub(crate) mod cursor;
pub mod drivers;
pub mod efi;
pub use crabefi_drivers::exec;
#[cfg(feature = "fb-log")]
pub(crate) mod fb_log;
pub mod fdt;
#[allow(
    dead_code,
    reason = "menus use a subset of the text drawing primitives"
)]
pub(crate) mod framebuffer_console;
pub use crabefi_boot::fs;
#[cfg(test)]
#[path = "fs/fat_efi_tests.rs"]
mod fat_efi_tests;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
#[cfg(test)]
#[path = "fs/gpt_tests.rs"]
mod gpt_tests;
pub(crate) use crabefi_boot::grub;
pub mod handoff;
pub mod heap;
#[cfg(target_arch = "x86_64")]
pub(crate) use crabefi_boot::linux_boot;
pub mod logger;
mod memory_boot;
pub use memory_boot::{StagedImage, StagedImageError};
pub mod menu;
#[allow(
    dead_code,
    reason = "dialog and line helpers depend on the enabled settings menus"
)]
pub(crate) mod menu_common;
#[cfg(feature = "net-boot")]
pub mod net_boot;
mod os_indications;
#[allow(
    dead_code,
    reason = "payload discovery and chainloading are not enabled"
)]
pub(crate) mod payload;
#[allow(
    dead_code,
    reason = "the loader uses a subset of the PE header metadata"
)]
pub(crate) mod pe;
pub mod peripheral;
pub mod platform;
#[cfg(feature = "secure-boot")]
pub(crate) mod secure_boot_menu;
pub use crabefi_boot::sort;
#[cfg(test)]
mod test_allocator;
pub use crabefi_drivers::{acpi, time};
pub use crabefi_drivers::{serial_print, serial_println};
pub mod timestamp;
#[cfg(feature = "ui")]
pub mod ui;

/// Perform a system reset using the platform handler when available.
pub fn reset_system() -> ! {
    log::info!("System reset requested");

    if let Some(reset) = handoff::callbacks().reset {
        reset.reset(ResetType::Cold);
    }

    arch::reset::keyboard_controller_reset();
    time::delay_ms(100);
    arch::reset::triple_fault();
}

// Re-export the public platform API at the crate root for ergonomic access.
pub use boot_policy::{BootPolicy, ExternalBoot, UsbInit};
#[cfg(feature = "bundled-runtime-image")]
pub use bundled_runtime::BUNDLED_RUNTIME_IMAGE;
pub use crabefi_runtime_abi::{
    MmProxyConfig, RuntimeExternalRange, RuntimeResetConfig, RuntimeTimeConfig, reset_mechanism,
    time_mechanism,
};
pub use platform::{
    BlockDevice, BlockDeviceInfo, BlockError, BootResult, CapsuleBackend, CapsuleRegion,
    ConsoleInput, CrbStart, DebugOutput, DeferredBufferConfig, FirmwareInfo, FirmwareSlots,
    FmapRegion, FramebufferConfig, Key, KeyState, MemoryRegion, MemoryType, PciEcamRegion,
    PlatformConfig, PlatformConfigBuilder, PlatformEventLog, PlatformHooks, ResetHandler,
    ResetType, Rng, RngError, RuntimeImageSource, RuntimePlatformConfig, StorageBackend,
    StorageError, Timer, TimestampRecorder, Tpm2Device, Tpm2DeviceConfig, TpmDigest, TpmError,
    TpmEventLogConfig, TpmLogFormat, TpmPcrBanks, VariableStorage,
};
#[cfg(feature = "spi-flash")]
pub use platform::{
    FirmwareMmapWindow, FirmwareStorage, FirmwareStorageLocation, FirmwareStorageRegion,
    VariableStoreLocator, VariableStoreRegion,
};

/// Display a Secure Boot violation error on screen
///
/// This function displays a prominent red error message in the center of the screen
/// when Secure Boot verification fails. It also outputs to the serial console.
/// The display persists for a few seconds so the user can see it.
#[cfg(feature = "secure-boot")]
pub fn display_secure_boot_error() {
    use framebuffer_console::{Color, DEFAULT_BG, FramebufferConsole};

    const ERROR_MESSAGE: &str = "SECURE BOOT VIOLATION: Image not authorized";

    // Output to serial console with red color (ANSI escape codes)
    drivers::serial::write_str("\r\n\x1b[1;31m"); // Bold red
    drivers::serial::write_str(
        "================================================================================\r\n",
    );
    drivers::serial::write_str(
        "                    SECURE BOOT VIOLATION: Image not authorized                 \r\n",
    );
    drivers::serial::write_str(
        "================================================================================\r\n",
    );
    drivers::serial::write_str("\x1b[0m\r\n"); // Reset color

    // Output to framebuffer if available
    if let Some(fb_info) = handoff::framebuffer() {
        let mut console = FramebufferConsole::new(&fb_info);

        // Calculate center position
        let rows = console.rows();
        let center_row = rows / 2;

        // Set red foreground color
        let error_color = Color::new(255, 0, 0); // Bright red

        // Draw a border above the message
        console.set_colors(error_color, DEFAULT_BG);
        console.write_centered(center_row - 2, "========================================");

        // Draw the error message
        console.write_centered(center_row, ERROR_MESSAGE);

        // Draw a border below the message
        console.write_centered(center_row + 2, "========================================");

        console.reset_colors();
    }

    // Wait 3 seconds so the user can see the message
    time::delay_ms(3000);
}

#[cfg(all(feature = "platform-entry", target_arch = "x86_64"))]
fn log_stack_usage(phase: &str) {
    unsafe extern "C" {
        static _stack_bottom: u8;
        static _stack_top: u8;
    }

    let bottom = &raw const _stack_bottom;
    let top = &raw const _stack_top;
    let bottom_address = bottom as usize;
    let total = checked_linker_range_size(bottom_address, top as usize)
        .expect("stack linker symbols are reversed");
    assert!(total != 0, "stack linker range must be nonzero");
    // SAFETY: platform-entry's x86_64 linker script defines this complete
    // integer-checked stack range and assembly fills it with 0xA5 first.
    let stack = unsafe { core::slice::from_raw_parts(bottom, total) };
    let used = stack
        .iter()
        .position(|&byte| byte != 0xA5)
        .map_or(0, |first_used| total - first_used);

    log::info!(
        "MEMORY_REPORT stack_phase={} stack_used={} stack_total={} stack_free={}",
        phase,
        used,
        total,
        total - used,
    );
}

#[cfg(any(all(feature = "platform-entry", target_arch = "x86_64"), test))]
const fn checked_linker_range_size(start: usize, end: usize) -> Option<usize> {
    end.checked_sub(start)
}

const fn supports_capsule_delivery(
    writable_persistence: bool,
    retained_staging_ready: bool,
    backend_available: bool,
) -> bool {
    writable_persistence && retained_staging_ready && backend_available
}

/// Common boot tail: variable persistence, Secure Boot, and boot manager.
///
/// This is the shared sequence executed by both [`init_platform()`] and
/// [`init()`] after architecture/platform-specific initialization is done.
/// Extracting it eliminates ~40 lines of near-identical code between the
/// two entry points.
fn init_persistence_and_boot(
    variable_storage: platform::VariableStorage<'_>,
    capsule_backend: Option<&mut dyn platform::CapsuleBackend>,
    retained_staging: bool,
    mm_variables: bool,
    capsule_on_disk_only: bool,
) -> ! {
    // ---- Variable persistence ----
    // SAFETY: init_platform and this tail never return, so the caller's borrowed
    // backend stays live throughout boot. The runtime never receives its vtable:
    // it uses the boot bridge only while BootActive, erases that bridge on seal,
    // and ExitBootServices then detaches this boot-owned reference.
    #[cfg(feature = "variable-store")]
    let variable_storage = unsafe {
        core::mem::transmute::<platform::VariableStorage<'_>, platform::VariableStorage<'static>>(
            variable_storage,
        )
    };
    // A configured but unusable store (corrupted contents, protected media,
    // I/O errors) never halts the boot: log the failure and continue with
    // volatile variables.
    let persistence_available = match variable_storage {
        platform::VariableStorage::None if mm_variables => false,
        platform::VariableStorage::None => {
            log::info!("No persistent variable store configured; variables will be volatile");
            false
        }
        #[cfg(feature = "variable-store")]
        storage => match efi::varstore::init_persistence(storage) {
            Err(_) if mm_variables => false,
            Ok(()) => {
                log::info!("Variable store persistence initialized");
                true
            }
            Err(e) => {
                log::error!(
                    "Variable persistence unavailable ({:?}); variables will be volatile",
                    e
                );
                false
            }
        },
    };

    let persistence_writable = persistence_available && efi::varstore::is_varstore_writable();
    // Payload MM owns a writable store: everything below (retained capsule
    // staging, Secure Boot, capsules) persists through it.
    let (persistence_available, persistence_writable) = if mm_variables {
        (true, true)
    } else {
        (persistence_available, persistence_writable)
    };
    if persistence_available && !persistence_writable {
        log::warn!("Variable store is preserved read-only; capsule updates are disabled");
    }

    let runtime = crate::efi::runtime_image::installed()
        .expect("runtime image missing before deferred replay");
    let capsule_backend_available = cfg!(feature = "capsule-update") && capsule_backend.is_some();
    let mut capsule_delivery_usable = false;
    let mut retained_staging_ready = false;
    // Runtime writes the OS made last session were replayed (or there were
    // none to replay).
    let mut journal_drained = true;
    if persistence_available && persistence_writable && retained_staging {
        match runtime.prepare_retained_staging() {
            Ok(()) => {
                retained_staging_ready = true;
                let boot_consumer_ready = supports_capsule_delivery(
                    persistence_writable,
                    true,
                    capsule_backend_available,
                );
                if boot_consumer_ready {
                    match runtime.enable_capsule_delivery() {
                        Ok(()) => capsule_delivery_usable = true,
                        Err(status) => {
                            log::warn!("Runtime capsule delivery setup failed: {:?}", status)
                        }
                    }
                }
            }
            Err(status) => {
                log::warn!("Runtime image retained staging setup failed: {:?}", status)
            }
        }
        // With payload MM the local store never imported MM's variables, so
        // replaying against it could acknowledge a record that did nothing:
        // leave any journal untouched.
        #[cfg(target_arch = "x86_64")]
        let mm_owns_variables = efi::payload_mm::active();
        #[cfg(not(target_arch = "x86_64"))]
        let mm_owns_variables = false;
        if mm_owns_variables {
            log::info!("Payload MM owns the variables; the retained journal is not replayed");
        } else if let Err(status) = runtime.replay_deferred() {
            retained_staging_ready = false;
            journal_drained = false;
            log::warn!("Runtime image deferred replay failed: {:?}", status);
        }
    }
    // Capsule-on-disk does not need retained staging.
    let file_capsules_usable = if capsule_on_disk_only {
        persistence_writable && capsule_backend_available
    } else {
        capsule_delivery_usable
    };
    if capsule_on_disk_only && persistence_writable {
        efi::capsule::delete_capsule_update_data();
    }

    // Only capsule processing below waits for the journal.
    #[cfg(not(feature = "capsule-update"))]
    let _ = journal_drained;

    if persistence_available {
        logger::apply_persisted_level();
    }
    // Also record boots that apply a capsule and reset below.
    if cfg!(feature = "boot-event-log") && persistence_writable {
        boot_event_log::record_boot();
    }

    // Bring up storage (and input devices, before any indefinite setup session)
    // before Secure Boot init and capsule-on-disk look for files on the ESP.
    boot_policy::apply_variable();
    let usb_init = boot_policy::get().usb_init;
    boot_manager::init_storage_subsystem::<false>(usb_init == boot_policy::UsbInit::Always);

    if persistence_available {
        #[cfg(feature = "secure-boot")]
        match efi::auth::boot::init_secure_boot_default() {
            Ok(status) => log::info!(
                "Secure Boot: mode={}, enabled={}",
                if status.setup_mode { "Setup" } else { "User" },
                status.secure_boot_enabled
            ),
            Err(e) => log::warn!("Secure Boot init failed: {:?}", e),
        }
    }

    // A firmware update must not run before the journal was replayed: the
    // new firmware may not replay it (payload MM does not), and the OS was
    // told those writes succeeded.
    #[cfg(feature = "capsule-update")]
    if persistence_writable && !journal_drained {
        log::error!("Skipping pending capsules: the runtime variable journal was not replayed");
    } else if persistence_writable {
        if let Some(backend) = capsule_backend {
            efi::capsule::latch_update_boot();
            // Before any capsule: a rollback boot must not re-apply one.
            if efi::capsule::trial::check(backend) {
                reset_system();
            }
            // A capsule file may sit on a USB ESP; scanning without USB would
            // consume the request without finding it.
            if !boot_manager::usb_ready()
                && efi::capsule::disk::is_file_capsule_delivery_requested()
            {
                boot_manager::ensure_usb("capsule-on-disk request pending");
            }
            let applied = efi::capsule::process_pending_capsules(backend);
            if applied != 0 {
                log::info!("Applied {} pending firmware capsule(s)", applied);
                // Run the new firmware; the OS must not boot on the old one.
                reset_system();
            }
        }
    } else if capsule_backend_available {
        log::warn!("Skipping pending capsules because writable result persistence is unavailable");
    }

    // Reinstall ESRT after persistent variables and this boot's capsule attempts
    // are visible so its last-attempt fields are authoritative across reboots.
    let firmware_info = handoff::get().efi_fw_info;
    if let Some(firmware) = firmware_info {
        efi::esrt::install_esrt(&firmware, capsule_delivery_usable);
    }
    // Persistent records and firmware-created status values have now been
    // copied into the authoritative Runtime Services store.
    runtime
        .complete_import()
        .expect("runtime image rejected variable import completion");
    timestamp::record(timestamp::TS_CRABEFI_VARSTORE_INIT);

    // TCG protocols are installed during EFI initialization, but initial
    // measurements must wait until persistent variables and Secure Boot state
    // have been loaded so PCR7 reflects the actual PK/KEK/db/dbx contents.
    #[cfg(feature = "tpm")]
    efi::measure_initial_boot();

    // ---- Boot manager ----
    #[cfg(all(feature = "platform-entry", target_arch = "x86_64"))]
    log_stack_usage("before_boot_manager");

    let firmware_ui_pending = os_indications::firmware_ui_request_pending();
    if !boot_manager::usb_ready() && firmware_ui_pending {
        boot_manager::ensure_usb("firmware UI requested");
    }
    #[cfg(feature = "ui")]
    let graphical_pointer =
        drivers::mouse_cursor::is_initialized() && drivers::pointer::is_available();
    #[cfg(not(feature = "ui"))]
    let graphical_pointer = false;
    if firmware_ui_pending
        && handoff::framebuffer().is_some()
        && !drivers::serial::supports_console_input()
        && !graphical_pointer
        && !drivers::keyboard_common::is_available()
    {
        drivers::keyboard_common::wait_until_settled();
    }
    let firmware_ui_supported = os_indications::firmware_ui_supported(
        persistence_writable,
        // Payload MM persists OS runtime writes without the retained journal.
        retained_staging_ready || mm_variables,
        handoff::framebuffer().is_some(),
        // Deferred USB and pending PS/2 BAT settle before a requested setup session.
        drivers::keyboard_common::is_available()
            || drivers::keyboard_common::is_pending()
            || boot_manager::usb_deferred(),
        graphical_pointer,
        drivers::serial::supports_console_input(),
    );
    efi::capsule::disk::install_os_indications_supported(
        file_capsules_usable,
        firmware_ui_supported,
    );
    let boot_var_state = boot_vars::read_boot_var_state();
    let firmware_ui_requested = os_indications::take_firmware_ui_request(firmware_ui_supported);
    boot_manager::run(boot_var_state, firmware_ui_requested);

    #[cfg(all(feature = "platform-entry", target_arch = "x86_64"))]
    log_stack_usage("after_boot_manager");

    log::info!("Boot manager finished — halting");

    loop {
        arch::halt();
    }
}

#[cfg(test)]
mod linker_range_tests {
    use super::{checked_linker_range_size, supports_capsule_delivery};

    #[test]
    fn checked_linker_range_rejects_reversed_symbols() {
        assert_eq!(checked_linker_range_size(0x1000, 0x2000), Some(0x1000));
        assert_eq!(checked_linker_range_size(0x2000, 0x1000), None);
    }

    #[test]
    fn capsule_delivery_requires_writable_staging_and_an_applying_backend() {
        assert!(!supports_capsule_delivery(false, true, true));
        assert!(!supports_capsule_delivery(true, false, true));
        assert!(!supports_capsule_delivery(true, true, false));
        assert!(supports_capsule_delivery(true, true, true));
    }
}

/// Initialize CrabEFI with a platform configuration.
///
/// This is the primary entry point for the CrabEFI library. External firmware
/// builds a [`PlatformConfig`] with platform-specific trait implementations
/// and calls this function to start the UEFI boot manager.
///
/// # Never returns
///
/// This function never returns (`-> !`). When a UEFI application calls
/// `ExitBootServices`, the OS takes control. If no boot device is found or
/// all boot attempts fail, CrabEFI halts the CPU.
///
/// Because `init_platform` never returns, all references in [`PlatformConfig`]
/// remain valid for the entire firmware lifetime. This allows CrabEFI to use
/// platform-provided drivers (e.g., `debug_output`) directly — no `'static`
/// bounds required at the call site.
///
/// # Example
///
/// ```ignore
/// let config = crabefi::PlatformConfig {
///     memory_map: &memory_regions,
///     timer: &my_timer,
///     timestamp_recorder: None,
///     reset: &my_reset,
///     block_devices: &mut [],
///     debug_output: Some(&mut my_uart),
///     // ...remaining fields..
/// };
/// crabefi::init_platform(config); // never returns
/// ```
pub fn init_platform(config: PlatformConfig) -> ! {
    init_platform_inner(config, BootManager::<false>)
}

/// Initialize UEFI and dispatch a single caller-staged image, without driving hardware.
pub fn init_memory_boot<'a>(config: PlatformConfig<'a>, image: StagedImage<'a>) -> ! {
    assert!(config.peripherals.is_empty() && config.block_devices.is_empty());
    assert!(config.console_input.is_none());
    init_platform_inner(config, image)
}

/// What the shared setup prepares for.
#[derive(PartialEq, Eq)]
enum Mode {
    /// EFI services and the boot manager.
    Uefi,
    /// Native Linux boot without EFI services.
    Native,
    /// EFI services for one staged application; no keyboards, no hardware.
    Staged,
}

/// What a boot sets up and runs once the shared environment is up. Each
/// public entry point uses one, so a memory boot links no boot manager.
trait BootTail {
    const MODE: Mode;
    fn run(self, config: PlatformConfig<'_>) -> !;
}

/// Discover hardware and boot devices, then run the boot manager: the
/// UEFI one, or the native Linux one if `NATIVE`.
struct BootManager<const NATIVE: bool>;

impl<const NATIVE: bool> BootTail for BootManager<NATIVE> {
    const MODE: Mode = if NATIVE { Mode::Native } else { Mode::Uefi };
    fn run(self, config: PlatformConfig<'_>) -> ! {
        finish_platform_boot::<NATIVE>(config)
    }
}

impl BootTail for StagedImage<'_> {
    const MODE: Mode = Mode::Staged;
    fn run(self, _: PlatformConfig<'_>) -> ! {
        memory_boot::run(self)
    }
}

/// Start the x86-64 native Linux boot menu without publishing EFI services.
/// EFI-only configuration fields (including the runtime image) are unused.
/// Call [`prepare_native_memory`] first only if the platform needs to allocate
/// before entry. This entry point is not available with `secure-boot-enforced`.
#[cfg(all(
    feature = "native-boot",
    target_arch = "x86_64",
    not(feature = "secure-boot-enforced")
))]
pub fn init_native_platform(config: PlatformConfig) -> ! {
    init_platform_inner(config, BootManager::<true>)
}

/// Initialize native boot memory before optional platform discovery.
///
/// The allocator and heap are normally initialized by [`init_native_platform`].
/// Platforms that need to allocate earlier should call this instead of bootstrapping
/// the heap directly, so ACPI and the linked payload are protected before use.
#[cfg(all(
    feature = "native-boot",
    target_arch = "x86_64",
    not(feature = "secure-boot-enforced")
))]
pub fn prepare_native_memory(config: &mut PlatformConfig<'_>) {
    prepare_native_memory_inner(config);
}

fn prepare_native_memory_inner(config: &mut PlatformConfig<'_>) {
    efi::allocator::init_from_platform(config.memory_map);
    crabefi_drivers::hooks::set_internal_hot_plug_sata(config.boot_policy.internal_hot_plug_sata);
    if let Some(rsdp) = config.acpi_rsdp {
        efi::system_table::reserve_native_acpi_ram(rsdp);
    }
    #[cfg(feature = "platform-entry")]
    efi::allocator::reserve_native_boot_image();
    if config.heap_init == platform::HeapInit::Managed {
        heap::init().unwrap_or_else(|e| panic!("Failed to initialize heap allocator: {e}"));
        config.heap_init = platform::HeapInit::PreInitialized;
    }
    assert!(
        heap::is_initialized(),
        "Failed to initialize heap allocator"
    );
}

fn init_platform_inner<T: BootTail>(mut config: PlatformConfig, tail: T) -> ! {
    // ---- 1. Install exception / interrupt vectors ----
    //
    // On aarch64: without this, VBAR_ELx defaults to 0x0 and any exception
    // during shim/GRUB execution would vector to address 0x0 (fstart's
    // _start), causing silent infinite loops instead of a diagnostic halt.
    //
    // On x86_64: install the IDT for exception handling.
    //
    // On riscv64: install CrabEFI's handler to ensure proper interrupt
    // masking and exception diagnostics during UEFI app execution.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        arch::aarch64::exceptions::install_exception_vectors_auto();
    }
    #[cfg(target_arch = "x86_64")]
    arch::x86_64::idt::init();
    #[cfg(target_arch = "riscv64")]
    arch::riscv64::trap::install_trap_vectors();

    // ---- 2. Initialize serial output from platform debug_output ----
    //
    // Store the platform's DebugOutput in CrabEFI's serial subsystem so the
    // logger (a 'static global) can access it. This requires erasing the 'a
    // lifetime on the trait object reference.
    //
    // SAFETY: init_platform() is -> ! (never returns). The caller's stack
    // frame — where the DebugOutput lives — is never unwound, so the
    // reference remains valid for the entire firmware lifetime.
    //
    // We need to convert &'a mut dyn DebugOutput → *mut dyn DebugOutput
    // (erasing lifetime 'a). A plain `as` cast does not compile because
    // the borrow checker requires 'a: 'static for the coercion. The
    // transmute preserves the fat pointer (data + vtable) identically
    // and is sound because 'a is effectively 'static (-> !).
    if let Some(ref mut debug_out) = config.debug_output {
        let raw: *mut dyn crate::platform::DebugOutput = unsafe {
            core::mem::transmute::<
                &mut dyn crate::platform::DebugOutput,
                *mut dyn crate::platform::DebugOutput,
            >(*debug_out)
        };
        unsafe {
            drivers::serial::init_from_platform_raw(raw);
        }
    }

    // ---- 3. Initialize logging ----
    //
    // Idempotent: safe even if the caller already called logger::init()
    // for early debug output.
    logger::init();

    log::info!(
        "CrabEFI v{} starting (platform path)...",
        env!("CARGO_PKG_VERSION")
    );

    // ---- 4. Store ACPI RSDP in driver state ----
    if let Some(rsdp) = config.acpi_rsdp {
        handoff::with_mut(|h| h.acpi_rsdp = Some(rsdp));
        log::info!("ACPI RSDP: {:#x}", rsdp);
    }

    // ---- 5. Parse FDT if provided ----
    //
    // Must happen before efi::init_from_platform() which uses fdt_info for
    // MMIO regions on aarch64 (GIC, PCIe windows, UART).
    if let Some(fdt_bytes) = config.fdt {
        let fdt_addr = fdt_bytes.as_ptr() as u64;
        let fdt_size = fdt_bytes.len() as u32;
        log::info!("FDT: {:#x} ({} bytes)", fdt_addr, fdt_size);

        if let Some(plat) = unsafe { fdt::parse(fdt_addr, fdt_size) } {
            log::info!(
                "FDT parsed: ECAM regions={}, interrupt controller={:?}, UART={:?}",
                plat.ecam_regions.len(),
                plat.interrupt_controller,
                plat.uart_base
            );
            handoff::with_mut(|h| h.fdt_info = plat);
        }
    }

    // ---- 6. Store platform-provided firmware metadata ----
    let hooks: Option<&'static dyn crate::platform::PlatformHooks> = config.hooks.map(|hooks| {
        // SAFETY: init_platform() is -> !, so platform hook references live for
        // the entire firmware lifetime.
        unsafe {
            core::mem::transmute::<
                &dyn crate::platform::PlatformHooks,
                &'static dyn crate::platform::PlatformHooks,
            >(hooks)
        }
    });
    let timestamp_recorder: Option<&'static dyn crate::platform::TimestampRecorder> =
        config.timestamp_recorder.map(|recorder| {
            // SAFETY: init_platform() is -> !, so platform recorder references
            // live for the entire firmware lifetime.
            unsafe {
                core::mem::transmute::<
                    &dyn crate::platform::TimestampRecorder,
                    &'static dyn crate::platform::TimestampRecorder,
                >(recorder)
            }
        });
    let reset: &'static dyn crate::platform::ResetHandler = unsafe {
        // SAFETY: init_platform() is -> !, so the platform reset handler
        // reference lives for the entire firmware lifetime.
        core::mem::transmute::<
            &dyn crate::platform::ResetHandler,
            &'static dyn crate::platform::ResetHandler,
        >(config.reset)
    };
    handoff::set_callbacks(handoff::Callbacks {
        hooks,
        reset: Some(reset),
        timestamp_recorder,
    });
    handoff::with_mut(|h| {
        h.efi_fw_info = config.firmware_info;
        h.acpi_info = config.acpi_info.clone().unwrap_or_default();
        // Direct Linux boot consumes the same finalized map as the EFI allocator.
        h.memory_regions.clear();
        if config.memory_map.len() <= h.memory_regions.capacity() {
            for region in config.memory_map {
                // Capacity was checked for the entire map above.
                let _ = h.memory_regions.push(*region);
            }
        } else {
            log::warn!("Platform memory map exceeds direct-Linux handoff capacity");
        }
        h.boot_events.clear();
        if let Some(events) = config.boot_events {
            let events = boot_event_log::platform_events(events);
            // platform_events() stays within the capacity.
            let _ = h.boot_events.extend_from_slice(&events);
        }
        h.capsule_regions.clear();
        for region in config.capsule_regions {
            if h.capsule_regions.push(*region).is_err() {
                log::warn!("Too many platform capsule regions for state storage");
                break;
            }
        }
    });

    // ---- 7. Initialize timing subsystem from platform timer ----
    //
    // In library mode the platform-provided Timer is the source of truth.
    // This works on any architecture (x86, aarch64, riscv64) without
    // architecture-specific hardware detection inside the library.
    // SAFETY: this entry point never returns. The caller keeps the timer
    // alive throughout boot, just like the reset handler above.
    let timer = unsafe { core::mem::transmute::<&dyn Timer, &'static dyn Timer>(config.timer) };
    time::init_from_platform(timer);
    timestamp::record(timestamp::TS_CRABEFI_COUNTER_CALIBRATED);

    // Print memory summary
    let total_ram: u64 = config
        .memory_map
        .iter()
        .filter(|r| r.region_type == MemoryType::Ram)
        .map(|r| r.size)
        .sum();
    log::info!("Total RAM: {} MB", total_ram / (1024 * 1024));

    boot_policy::configure(config.boot_policy);

    if config.capsule_on_disk_only {
        // coreboot retains this buffer only as a capsule in CapsuleUpdateData.
        config.runtime.deferred_buffer = DeferredBufferConfig::disabled();
    }

    // Native keyboard registration allocates, even without a platform keyboard.
    if T::MODE == Mode::Native {
        prepare_native_memory_inner(&mut config);
    }

    // ---- 8. Initialize keyboard subsystem ----
    if T::MODE != Mode::Staged {
        drivers::keyboard_common::init();
    }
    if let Some(input) = config.console_input.take() {
        // SAFETY: init_platform() is -> !, so the platform's console input
        // lives for the entire firmware lifetime.
        let input = unsafe {
            core::mem::transmute::<
                &mut dyn crate::platform::ConsoleInput,
                &'static mut dyn crate::platform::ConsoleInput,
            >(input)
        };
        drivers::keyboard_common::register(alloc::boxed::Box::new(
            drivers::keyboard_common::PlatformKeyboard(input),
        ));
    }

    // ---- 9. Initialize the boot environment ----
    // Both modes need the allocator for DMA and Linux's E820 map. Only
    // UEFI mode installs system tables, protocols and a runtime image.
    if T::MODE == Mode::Native {
        if let Some(fb) = config.framebuffer {
            handoff::store_framebuffer(fb);
        }
        peripheral::bind(core::mem::take(&mut config.peripherals));
    } else {
        efi::init_from_platform(&mut config);
        timestamp::record(timestamp::TS_CRABEFI_EFI_INIT);
    }

    // Initialize mouse cursor system (ui feature only).
    // The boot environment stores the framebuffer in global state above.
    #[cfg(feature = "ui")]
    {
        drivers::pointer::init();
        if let Some(fb) = handoff::framebuffer() {
            drivers::mouse_cursor::init(fb.width, fb.height);
        }
    }

    // ---- 9b. Install the initial ESRT ----
    //
    // The ESRT is built from platform-provided firmware info and installed as
    // an EFI Configuration Table for fwupd/LVFS discovery. Delivery flags and
    // OsIndicationsSupported are finalized after persistence is initialized.
    let firmware_info = handoff::get().efi_fw_info;
    if T::MODE != Mode::Native {
        if let Some(fw_info) = firmware_info {
            efi::esrt::install_esrt(&fw_info, false);
            log::info!("ESRT installed for firmware updates");
        }
        log::info!("CrabEFI initialized successfully!");
        log::info!("EFI System Table at: {:p}", efi::get_system_table());
    }

    tail.run(config)
}

fn finish_platform_boot<const NATIVE: bool>(config: PlatformConfig<'_>) -> ! {
    // ---- 12. Discover PCI ECAM and initialize PCI ----
    //
    // Priority: explicit platform regions, then all ACPI MCFG allocations,
    // then the FDT host bridge. Absence is explicit off x86.
    if !config.ecam_regions.is_empty() {
        log::info!(
            "PCI ECAM regions from platform: {}",
            config.ecam_regions.len()
        );
        if let Err(error) = drivers::pci::set_ecam_regions(config.ecam_regions) {
            log::error!("PCI ECAM regions from platform rejected: {:?}", error);
        }
    } else {
        let acpi_info = handoff::get().acpi_info.clone();
        let fdt_info = handoff::get().fdt_info.clone();
        if !acpi_info.ecam_regions().is_empty() {
            log::info!(
                "PCI ECAM regions from ACPI MCFG: {}",
                acpi_info.ecam_regions.len()
            );
            if let Err(error) = drivers::pci::set_ecam_regions(acpi_info.ecam_regions()) {
                log::error!("PCI ECAM regions from ACPI MCFG rejected: {:?}", error);
            }
        } else if !fdt_info.ecam_regions().is_empty() {
            log::info!(
                "PCI ECAM regions from FDT: {}",
                fdt_info.ecam_regions().len()
            );
            if let Err(error) = drivers::pci::set_ecam_regions(fdt_info.ecam_regions()) {
                log::error!("PCI ECAM regions from FDT rejected: {:?}", error);
            }
        }
    }

    drivers::pci::init();
    timestamp::record(timestamp::TS_CRABEFI_PCI_INIT);

    // ---- 14. Register platform block devices ----
    if !config.block_devices.is_empty() {
        // SAFETY: init_platform() is -> !, so the block device references in
        // config.block_devices live forever.
        unsafe {
            drivers::storage::register_platform_block_devices(config.block_devices);
        }
    }

    if NATIVE {
        log::info!("Native-only boot: UEFI services are disabled");
        boot_manager::run_native();
        log::info!("Boot manager finished — halting");
        loop {
            arch::halt();
        }
    }

    // ---- 16. Variable persistence, Secure Boot, and boot manager ----
    // With payload MM the SMM image owns the flash store; boot code only
    // forwards variable services to it.
    let mm_variables = config.runtime.mm_proxy.enabled != 0;
    if mm_variables {
        log::info!("Variables are served by payload MM");
        #[cfg(target_arch = "x86_64")]
        efi::payload_mm::configure(config.runtime.mm_proxy);
    }
    init_persistence_and_boot(
        if mm_variables {
            platform::VariableStorage::None
        } else {
            config.variable_storage
        },
        config.capsule_backend,
        config.runtime.deferred_buffer.size != 0,
        mm_variables,
        config.capsule_on_disk_only,
    );
}
