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
#[cfg_attr(
    not(target_arch = "riscv64"),
    expect(unused_imports, reason = "only used by arch/riscv64")
)]
pub(crate) use crabefi_drivers::barrier;
pub(crate) mod boot;
pub mod boot_event_log;
mod boot_manager;
pub mod boot_policy;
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
mod firmware_phase;
pub(crate) mod framebuffer_console;
pub use crabefi_boot::fs;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
pub(crate) use crabefi_boot::grub;
pub mod handoff;
pub mod heap;
#[cfg(target_arch = "x86_64")]
pub(crate) use crabefi_boot::linux_boot;
pub mod logger;
mod memory_boot;
pub use memory_boot::{StagedImage, StagedImageError};
pub mod menu;
pub(crate) mod menu_common;
#[cfg(feature = "net-boot")]
pub mod net_boot;
mod os_indications;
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

use firmware_phase::{FirmwareLock, ReadyToBoot};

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
pub use boot_policy::{BootPolicy, DirectLinux, ExternalBoot, UsbInit};
#[cfg(feature = "bundled-runtime-image")]
pub use bundled_runtime::BUNDLED_RUNTIME_IMAGE;
pub use crabefi_runtime_abi::{
    MmProxyConfig, RuntimeExternalRange, RuntimeResetConfig, RuntimeTimeConfig, reset_mechanism,
    time_mechanism,
};
#[expect(deprecated, reason = "existing integrations still use the builder")]
pub use platform::PlatformConfigBuilder;
pub use platform::{
    BlockDevice, BlockDeviceInfo, BlockError, CapsuleBackend, CapsuleDelivery, CapsuleFileTrigger,
    CapsuleRegion, ConsoleInput, CrbStart, DebugOutput, DeferredBufferConfig, EcamReadWidth,
    FirmwareInfo, FirmwareSlots, FmapRegion, FramebufferConfig, Key, KeyState, MemoryRegion,
    MemoryType, PciEcamRegion, PlatformConfig, PlatformEventLog, PlatformHooks, ResetHandler,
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

#[cfg(all(feature = "platform-entry", target_arch = "x86_64"))]
const fn checked_linker_range_size(start: usize, end: usize) -> Option<usize> {
    end.checked_sub(start)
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
/// let mut config = crabefi::PlatformConfig::new(
///     &memory_regions,
///     &my_timer,
///     &my_reset,
///     &mut [],
///     crabefi::BUNDLED_RUNTIME_IMAGE,
///     runtime,
/// );
/// config.debug_output = Some(&mut my_uart);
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
    fn run(self, config: PlatformConfig<'static>) -> !;
}

/// Discover hardware and boot devices, then run the boot manager: the
/// UEFI one, or the native Linux one if `NATIVE`.
struct BootManager<const NATIVE: bool>;

impl<const NATIVE: bool> BootTail for BootManager<NATIVE> {
    const MODE: Mode = if NATIVE { Mode::Native } else { Mode::Uefi };
    fn run(self, config: PlatformConfig<'static>) -> ! {
        finish_platform_boot::<NATIVE>(config)
    }
}

impl BootTail for StagedImage<'_> {
    const MODE: Mode = Mode::Staged;
    fn run(self, config: PlatformConfig<'static>) -> ! {
        memory_boot::run(self, ReadyToBoot::for_staged_image(config.capsule_backend))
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

fn prepare_native_memory_inner(config: &mut PlatformConfig<'_>) -> heap::HeapReady {
    efi::allocator::init_from_platform(config.memory_map);
    crabefi_drivers::hooks::set_internal_hot_plug_sata(config.boot_policy.internal_hot_plug_sata);
    if let Some(rsdp) = config.acpi_rsdp {
        efi::system_table::reserve_native_acpi_ram(rsdp);
    }
    #[cfg(feature = "platform-entry")]
    efi::allocator::reserve_native_boot_image();
    heap::ensure(&mut config.heap_init)
}

/// Extend the borrows in `config` to the rest of the firmware's life, so the
/// logger, timer, callbacks and storage can keep them in statics.
///
/// # Safety
///
/// Everything `config` borrows must stay valid and otherwise unused until the
/// machine leaves the firmware. A caller that never returns guarantees this:
/// the frames that own the borrowed values are never unwound.
unsafe fn assume_static(config: PlatformConfig<'_>) -> PlatformConfig<'static> {
    // SAFETY: only the lifetime changes; the caller upholds it.
    unsafe { core::mem::transmute::<PlatformConfig<'_>, PlatformConfig<'static>>(config) }
}

/// Register the PS/2 keyboard and the platform's console input. The keyboard
/// list is on the heap.
fn register_keyboards(
    console_input: Option<&'static mut dyn ConsoleInput>,
    _heap: &heap::HeapReady,
) {
    drivers::keyboard_common::init();
    if let Some(input) = console_input {
        drivers::keyboard_common::register(alloc::boxed::Box::new(
            drivers::keyboard_common::PlatformKeyboard(input),
        ));
    }
}

fn init_platform_inner<T: BootTail>(config: PlatformConfig<'_>, tail: T) -> ! {
    // SAFETY: this function never returns, and it owns `config`.
    let mut config = unsafe { assume_static(config) };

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
    // The logger is a static, so the serial subsystem keeps the reference.
    if let Some(debug_output) = config.debug_output.take() {
        // SAFETY: the 'static reference is handed over and not used again.
        unsafe { drivers::serial::init_from_platform_raw(debug_output) };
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
    // Must happen before efi::prepare_memory() which uses fdt_info for
    // MMIO regions on aarch64 (GIC, PCIe windows, UART).
    if let Some(fdt_bytes) = config.fdt {
        let fdt_addr = fdt_bytes.as_ptr() as u64;
        log::info!("FDT: {:#x} ({} bytes)", fdt_addr, fdt_bytes.len());

        if let Some(plat) = u32::try_from(fdt_bytes.len())
            .ok()
            .and_then(|size| unsafe { fdt::parse(fdt_addr, size) })
        {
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
    handoff::set_callbacks(handoff::Callbacks {
        hooks: config.hooks,
        reset: Some(config.reset),
        timestamp_recorder: config.timestamp_recorder,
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
    });

    // ---- 7. Initialize timing subsystem from platform timer ----
    //
    // In library mode the platform-provided Timer is the source of truth.
    // This works on any architecture (x86, aarch64, riscv64) without
    // architecture-specific hardware detection inside the library.
    time::init_from_platform(config.timer);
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

    // Everything from here on may allocate.
    let heap = if T::MODE == Mode::Native {
        prepare_native_memory_inner(&mut config)
    } else {
        efi::prepare_memory(&mut config)
    };

    // ---- 8. Initialize keyboard subsystem ----
    if T::MODE != Mode::Staged {
        register_keyboards(config.console_input.take(), &heap);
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
        efi::init_from_platform(&mut config, &heap);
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

fn finish_platform_boot<const NATIVE: bool>(config: PlatformConfig<'static>) -> ! {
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
        boot_manager::run_native(FirmwareLock::take(config.capsule_backend));
        log::info!("Boot manager finished — halting");
        loop {
            arch::halt();
        }
    }

    // ---- 16. Variable persistence, Secure Boot, and boot manager ----
    let ready = firmware_phase::Variables::load(
        config.runtime,
        config.variable_storage,
        config.capsule_backend,
        config.capsule_delivery,
    )
    .start_storage()
    .update_firmware(config.capsule_file_trigger)
    .finish();

    #[cfg(all(feature = "platform-entry", target_arch = "x86_64"))]
    log_stack_usage("before_boot_manager");
    boot_manager::run(ready);
    #[cfg(all(feature = "platform-entry", target_arch = "x86_64"))]
    log_stack_usage("after_boot_manager");

    log::info!("Boot manager finished — halting");
    loop {
        arch::halt();
    }
}

/// The runtime image, which every EFI boot loads during setup.
fn installed_runtime() -> efi::runtime_image::client::RuntimeImageClient {
    efi::runtime_image::installed().expect("EFI setup loads the runtime image")
}
