pub mod allocator;
pub mod auth;
pub mod boot_services;
pub mod capsule;
#[cfg(any(feature = "secure-boot", feature = "tpm"))]
pub mod digest;
pub mod dma;
pub mod esrt;
pub mod guid_fmt;
pub mod image_loader;
#[cfg(target_arch = "x86_64")]
pub mod payload_mm;
pub mod protocols;
pub mod runtime_image;
pub mod system_table;
pub mod tables;
#[cfg(feature = "tpm")]
pub mod tcg;
pub mod utils;
pub mod varstore;

#[cfg(target_arch = "riscv64")]
use r_efi::efi::Guid;
use r_efi::efi::{self, Status};

fn poll_idle() {
    crate::exec::poll_background();
    boot_services::poll_signal_timers();
}

pub(crate) fn prepare_memory(
    config: &mut crate::platform::PlatformConfig,
) -> crate::heap::HeapReady {
    allocator::init_from_platform(config.memory_map);
    dma::register_efi_hooks();
    crabefi_drivers::hooks::set_internal_hot_plug_sata(config.boot_policy.internal_hot_plug_sata);

    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    if config.discover_mmio {
        add_platform_mmio_regions(config.hooks);
    }

    #[cfg(target_arch = "aarch64")]
    {
        let current_el: u64;
        unsafe {
            core::arch::asm!(
                "mrs {}, CurrentEL",
                out(reg) current_el,
                options(nomem, nostack, preserves_flags)
            );
        }
        let el = (current_el >> 2) & 0x3;
        if el >= 2 {
            reserve_el2_page_tables();
        } else {
            log::info!("Running at EL{} — skipping EL2 page table reservation", el);
        }
    }

    #[cfg(feature = "platform-entry")]
    allocator::reserve_boot_image_region();

    crate::heap::ensure(&mut config.heap_init)
}

pub(crate) fn init_from_platform(
    config: &mut crate::platform::PlatformConfig,
    _heap: &crate::heap::HeapReady,
) {
    log::info!("Initializing EFI environment (platform path)...");

    let (heap_before, heap_total) = crate::heap::stats();
    tables::init_caches().unwrap_or_else(|e| panic!("Failed to initialize EFI state tables: {e}"));
    let (heap_after, _) = crate::heap::stats();
    log::info!(
        "MEMORY_REPORT heap_before_efi_tables={} heap_after_efi_tables={} heap_delta={} heap_total={}",
        heap_before,
        heap_after,
        heap_after.saturating_sub(heap_before),
        heap_total,
    );

    let runtime_client = runtime_image::load(config.runtime_image, config.runtime)
        .unwrap_or_else(|error| panic!("mandatory runtime image failed to load: {:?}", error));
    runtime_image::install(runtime_client);

    system_table::init();

    if let Some(rsdp) = config.acpi_rsdp {
        system_table::install_acpi_tables(rsdp);
    } else {
        log::info!("No ACPI RSDP from platform");
    }
    if let Some(smbios) = config.smbios {
        system_table::install_smbios_tables(smbios);
    }
    if let Some(fdt_bytes) = config.fdt {
        let fdt_addr = fdt_bytes.as_ptr() as u64;
        let fdt_size = fdt_bytes.len() as u32;
        system_table::install_devicetree(fdt_addr, fdt_size);
    }

    let console_handle = init_console();

    if let Some(fb) = config.framebuffer {
        crate::handoff::store_framebuffer(fb);
        if let Some(handle) = console_handle {
            use protocols::graphics_output::{GRAPHICS_OUTPUT_GUID, create_gop};
            install(
                "Graphics Output",
                handle,
                &GRAPHICS_OUTPUT_GUID,
                create_gop(&fb).cast(),
            );
        }
        protocols::console::init_framebuffer(fb);
    }

    install_standard_protocols_and_finalize();

    crate::peripheral::bind(core::mem::take(&mut config.peripherals));

    #[cfg(feature = "tpm")]
    if let Some(tpm) = crate::peripheral::take_tpm() {
        let tpm_config = config
            .tpm_event_log
            .get_or_insert(crate::platform::TpmEventLogConfig {
                existing_log: None,
                log_area: None,
                format: crate::platform::TpmLogFormat::CryptoAgile,
                tpm2_device: crate::platform::Tpm2DeviceConfig::None,
                tpm1_tis_base: None,
            });
        if tpm_config.tpm2_device.is_some() {
            log::warn!("Platform TPM configured; ignoring the TPM peripheral");
        } else {
            tpm_config.tpm2_device = crate::platform::Tpm2DeviceConfig::Driver(tpm);
        }
    }

    #[cfg(feature = "tpm")]
    if let Some(ref mut tpm_config) = config.tpm_event_log {
        init_tcg_protocols(tpm_config);
        system_table::update_crc32();
    }

    allocator::dump_memory_map();

    log::info!("EFI environment initialized (platform path)");
}

fn install_standard_protocols_and_finalize() {
    init_hii();
    init_unicode_collation();
    init_serial_io();
    init_rng();
    init_console_control();
    init_device_path_protocols();
    #[cfg(target_arch = "riscv64")]
    init_riscv_boot_protocol();
    system_table::dump_configuration_tables();
    system_table::update_crc32();
}

#[cfg(feature = "tpm")]
fn init_tcg_protocols(config: &mut crate::platform::TpmEventLogConfig) {
    use crate::platform::{Tpm2DeviceConfig, TpmLogFormat};
    use protocols::tcg2;

    let install_tcg2 = matches!(
        config.format,
        TpmLogFormat::CryptoAgile | TpmLogFormat::Both
    );
    let install_tcg1 = matches!(config.format, TpmLogFormat::Sha1Only | TpmLogFormat::Both);

    let mut log_area = config.log_area.take();
    if let Some(log) = log_area.as_ref().filter(|log| log.used >= log.area.len()) {
        log::error!(
            "Platform event log area invalid ({} bytes used of {}); measured boot not continued",
            log.used,
            log.area.len()
        );
        return;
    }
    let area_log = log_area
        .as_ref()
        .filter(|log| log.used != 0)
        .map(|log| log.area[..log.used].to_vec());
    let existing_log = area_log.as_deref().or(config.existing_log);
    PLATFORM_MEASURED.store(
        existing_log.is_some(),
        core::sync::atomic::Ordering::Relaxed,
    );

    if install_tcg2 {
        let enable_sha1 = matches!(config.format, TpmLogFormat::Both);
        let tpm2_device = core::mem::replace(&mut config.tpm2_device, Tpm2DeviceConfig::None);
        let has_hardware_tpm = tpm2_device.is_some();
        let mut area = log_area.take().map(|log| log.area);
        let area_span = area.as_ref().map(|buf| (buf.as_ptr() as u64, buf.len()));
        let had_area = area.is_some();
        let tcg2_result = match tpm2_device {
            Tpm2DeviceConfig::None => init_tcg2_protocol(area.take(), |buffer| {
                tcg2::init_state(buffer, existing_log, enable_sha1)
            }),
            Tpm2DeviceConfig::TisMmio { base } => init_tcg2_protocol(area.take(), |buffer| {
                // SAFETY: the platform describes a TIS TPM at this address.
                unsafe { tcg2::init_state_with_hardware(buffer, existing_log, base) }
            }),
            Tpm2DeviceConfig::Crb {
                control_area,
                start,
            } => {
                // SAFETY: the platform describes a CRB TPM no one else drives
                // during boot services.
                match unsafe { tcg::tpm_crb::TpmCrb::probe(control_area, start) } {
                    Ok(tpm) => {
                        let tpm = alloc::boxed::Box::leak(alloc::boxed::Box::new(tpm));
                        init_tcg2_protocol(area.take(), |buffer| {
                            tcg2::init_state_with_platform_tpm(buffer, existing_log, tpm)
                        })
                    }
                    Err(_) => Err("CRB TPM probe failed"),
                }
            }
            Tpm2DeviceConfig::Driver(tpm) => init_tcg2_protocol(area.take(), |buffer| {
                tcg2::init_state_with_platform_tpm(buffer, existing_log, tpm)
            }),
        };

        if tcg2_result.is_ok()
            && has_hardware_tpm
            && let Some((address, size)) = area_span
            && let Some(hooks) = crate::handoff::callbacks().hooks
        {
            hooks.on_tpm2_log_area_ready(address, size);
        }

        if let Err(e) = tcg2_result {
            if has_hardware_tpm {
                log::warn!(
                    "Hardware TPM not available: {}; installing TCG2 log-only protocol",
                    e
                );
                if had_area && area.is_none() {
                    log::error!(
                        "Platform event log area abandoned; ACPI log readers miss later events"
                    );
                }
                if let Err(e2) = init_tcg2_protocol(area.take(), |buffer| {
                    tcg2::init_state(buffer, existing_log, enable_sha1)
                }) {
                    log::error!("TCG2 log-only fallback failed: {}", e2);
                }
            } else {
                log::error!("TCG2 protocol init failed: {}", e);
            }
        }
    }

    if install_tcg1 {
        let (existing, area) = if config.format == TpmLogFormat::Sha1Only {
            (existing_log, log_area.take().map(|log| log.area))
        } else {
            (None, None)
        };
        if let Err(e) = init_tcg1_protocol(existing, area, config.tpm1_tis_base) {
            log::error!("TCG protocol init failed: {}", e);
        }
    }
}

#[cfg(feature = "tpm")]
static PLATFORM_MEASURED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "tpm")]
fn event_log_buffer(area: Option<&'static mut [u8]>) -> Result<&'static mut [u8], &'static str> {
    use tcg::event_log::DEFAULT_EVENT_LOG_SIZE;

    if let Some(area) = area {
        return Ok(area);
    }
    let log_pages = (DEFAULT_EVENT_LOG_SIZE as u64).div_ceil(allocator::PAGE_SIZE);
    allocate_pages(log_pages)
        .map(|buf| &mut buf[..DEFAULT_EVENT_LOG_SIZE])
        .ok_or("failed to allocate the event log buffer")
}

#[cfg(feature = "tpm")]
fn init_tcg2_protocol(
    area: Option<&'static mut [u8]>,
    init: impl FnOnce(&'static mut [u8]) -> Result<(), tcg::types::TcgError>,
) -> Result<(), &'static str> {
    init(event_log_buffer(area)?).map_err(|_| "failed to initialize TCG2 state")?;
    install_tpm_protocol(
        &tcg::types::TCG2_PROTOCOL_GUID,
        protocols::tcg2::create_protocol(),
        "TCG2",
    )?;
    system_table::install_tpm_event_log();
    Ok(())
}

#[cfg(feature = "tpm")]
fn install_tpm_protocol(
    guid: &efi::Guid,
    protocol: *mut core::ffi::c_void,
    name: &str,
) -> Result<(), &'static str> {
    if protocol.is_null() {
        return Err("failed to create the protocol");
    }
    let handle = boot_services::create_handle().ok_or("failed to create a handle")?;
    if boot_services::install_protocol(handle, guid, protocol) != Status::SUCCESS {
        return Err("failed to install the protocol");
    }
    log::info!("EFI_{}_PROTOCOL installed on handle {:?}", name, handle);
    Ok(())
}

#[cfg(feature = "tpm")]
pub(crate) fn measure_initial_boot() {
    if !PLATFORM_MEASURED.load(core::sync::atomic::Ordering::Relaxed) {
        tcg::measured_boot::measure_s_crtm_version_all(env!("CRABEFI_SCRTM_VERSION"));
    }

    tcg::measured_boot::measure_secure_boot_variables_all();
}

#[cfg(feature = "tpm")]
fn init_tcg1_protocol(
    existing_log: Option<&[u8]>,
    area: Option<&'static mut [u8]>,
    tpm_base: Option<u64>,
) -> Result<(), &'static str> {
    use tcg::event_log::DEFAULT_EVENT_LOG_SIZE;

    let log_pages = (DEFAULT_EVENT_LOG_SIZE as u64).div_ceil(allocator::PAGE_SIZE);
    let tcg1_buffer = event_log_buffer(area)?;

    if let Some(base) = tpm_base {
        let hardware_result =
            unsafe { protocols::tcg::init_state_with_hardware(tcg1_buffer, existing_log, base) };
        if hardware_result.is_err() {
            log::warn!("TPM 1.2 hardware initialization failed; installing log-only TCG protocol");
            let fallback_buffer = allocate_pages(log_pages)
                .map(|buf| &mut buf[..DEFAULT_EVENT_LOG_SIZE])
                .ok_or("failed to allocate fallback TCG event log buffer")?;
            protocols::tcg::init_state(fallback_buffer, existing_log)
                .map_err(|_| "failed to initialize fallback TCG state")?;
        }
    } else {
        protocols::tcg::init_state(tcg1_buffer, existing_log)
            .map_err(|_| "failed to initialize TCG state")?;
    }

    install_tpm_protocol(
        &tcg::types::TCG_PROTOCOL_GUID,
        protocols::tcg::create_protocol(),
        "TCG",
    )
}

pub(crate) fn install(
    name: &str,
    handle: efi::Handle,
    guid: &efi::Guid,
    interface: *mut core::ffi::c_void,
) -> bool {
    if interface.is_null() {
        log::error!("Failed to create {name} protocol");
        return false;
    }
    let status = boot_services::install_protocol(handle, guid, interface);
    if status != Status::SUCCESS {
        log::error!("Failed to install {name} protocol: {status:?}");
        return false;
    }
    log::debug!("{name} protocol installed on handle {handle:?}");
    true
}

fn new_handle(name: &str) -> Option<efi::Handle> {
    let handle = boot_services::create_handle();
    if handle.is_none() {
        log::error!("Failed to create {name} handle");
    }
    handle
}

fn init_console() -> Option<efi::Handle> {
    use protocols::console::{
        SIMPLE_TEXT_INPUT_PROTOCOL_GUID, SIMPLE_TEXT_OUTPUT_PROTOCOL_GUID, get_text_input_protocol,
        get_text_output_protocol,
    };
    use protocols::device_path::{DEVICE_PATH_PROTOCOL_GUID, create_video_device_path};
    use protocols::simple_text_input_ex::{SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID, create_protocol};

    let handle = new_handle("console")?;

    install(
        "console device path",
        handle,
        &DEVICE_PATH_PROTOCOL_GUID,
        create_video_device_path().cast(),
    );
    let input = get_text_input_protocol();
    install(
        "SimpleTextInput",
        handle,
        &SIMPLE_TEXT_INPUT_PROTOCOL_GUID,
        input.cast(),
    );
    install(
        "SimpleTextInputEx",
        handle,
        &SIMPLE_TEXT_INPUT_EX_PROTOCOL_GUID,
        create_protocol(),
    );
    let output = get_text_output_protocol();
    install(
        "SimpleTextOutput",
        handle,
        &SIMPLE_TEXT_OUTPUT_PROTOCOL_GUID,
        output.cast(),
    );

    system_table::set_console_in(handle, input);
    system_table::set_console_out(handle, output);
    system_table::set_std_err(handle, output);

    Some(handle)
}

fn init_hii() {
    use r_efi::protocols::{hii_database, hii_string};

    let Some(handle) = new_handle("HII") else {
        return;
    };
    let database = protocols::hii::database_protocol();
    if install(
        "HII Database",
        handle,
        &hii_database::PROTOCOL_GUID,
        database,
    ) {
        install(
            "HII String",
            handle,
            &hii_string::PROTOCOL_GUID,
            protocols::hii::string_protocol(),
        );
    }
}

fn init_unicode_collation() {
    use protocols::unicode_collation::{
        UNICODE_COLLATION_PROTOCOL_GUID, UNICODE_COLLATION_PROTOCOL2_GUID, get_protocol_void,
        get_protocol2_void,
    };

    if let Some(handle) = new_handle("Unicode Collation") {
        install(
            "Unicode Collation v1",
            handle,
            &UNICODE_COLLATION_PROTOCOL_GUID,
            get_protocol_void(),
        );
        install(
            "Unicode Collation v2",
            handle,
            &UNICODE_COLLATION_PROTOCOL2_GUID,
            get_protocol2_void(),
        );
    }
}

fn init_serial_io() {
    use protocols::serial_io::{SERIAL_IO_PROTOCOL_GUID, create_protocol};

    if let Some(handle) = new_handle("Serial IO") {
        install(
            "Serial IO",
            handle,
            &SERIAL_IO_PROTOCOL_GUID,
            create_protocol().cast(),
        );
    }
}

fn init_rng() {
    use protocols::rng::{RNG_PROTOCOL_GUID, create_protocol, init, is_supported};

    init();
    if is_supported()
        && let Some(handle) = new_handle("RNG")
    {
        install("RNG", handle, &RNG_PROTOCOL_GUID, create_protocol().cast());
    }
}

fn init_console_control() {
    use protocols::console_control::{CONSOLE_CONTROL_PROTOCOL_GUID, create_protocol};

    if let Some(handle) = new_handle("Console Control") {
        install(
            "Console Control",
            handle,
            &CONSOLE_CONTROL_PROTOCOL_GUID,
            create_protocol(),
        );
    }
}

fn init_device_path_protocols() {
    use protocols::{device_path_from_text, device_path_to_text, device_path_utilities};

    let Some(handle) = new_handle("Device Path Utilities") else {
        return;
    };
    let _ = install(
        "Device Path Utilities",
        handle,
        &device_path_utilities::DEVICE_PATH_UTILITIES_GUID,
        device_path_utilities::create_protocol(),
    ) && install(
        "Device Path To Text",
        handle,
        &device_path_to_text::DEVICE_PATH_TO_TEXT_GUID,
        device_path_to_text::create_protocol(),
    ) && install(
        "Device Path From Text",
        handle,
        &device_path_from_text::DEVICE_PATH_FROM_TEXT_GUID,
        device_path_from_text::create_protocol(),
    );
}

#[cfg(target_arch = "riscv64")]
static RISCV_BOOT_HARTID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(target_arch = "riscv64")]
pub fn set_boot_hartid(hartid: u64) {
    RISCV_BOOT_HARTID.store(hartid, core::sync::atomic::Ordering::Relaxed);
}

#[cfg(target_arch = "riscv64")]
const RISCV_EFI_BOOT_PROTOCOL_GUID: Guid = Guid::from_fields(
    0xccd15fec,
    0x6f73,
    0x4eec,
    0x83,
    0x95,
    &[0x3e, 0x69, 0xe4, 0xb9, 0x40, 0xbf],
);

#[cfg(target_arch = "riscv64")]
#[repr(C)]
struct RiscvEfiBootProtocol {
    revision: u64,
    get_boot_hartid:
        extern "efiapi" fn(this: *const RiscvEfiBootProtocol, boot_hartid: *mut u64) -> Status,
}

#[cfg(target_arch = "riscv64")]
extern "efiapi" fn riscv_get_boot_hartid(
    _this: *const RiscvEfiBootProtocol,
    boot_hartid: *mut u64,
) -> Status {
    if boot_hartid.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: caller guarantees boot_hartid is a valid pointer.
    unsafe {
        *boot_hartid = RISCV_BOOT_HARTID.load(core::sync::atomic::Ordering::Relaxed);
    }
    Status::SUCCESS
}

#[cfg(target_arch = "riscv64")]
static RISCV_BOOT_PROTOCOL: RiscvEfiBootProtocol = RiscvEfiBootProtocol {
    revision: 1,
    get_boot_hartid: riscv_get_boot_hartid,
};

#[cfg(target_arch = "riscv64")]
fn init_riscv_boot_protocol() {
    let protocol = core::ptr::from_ref(&RISCV_BOOT_PROTOCOL).cast_mut().cast();
    if let Some(handle) = new_handle("RISC-V EFI Boot")
        && install(
            "RISC-V EFI Boot",
            handle,
            &RISCV_EFI_BOOT_PROTOCOL_GUID,
            protocol,
        )
    {
        log::info!(
            "RISC-V boot hart: {}",
            RISCV_BOOT_HARTID.load(core::sync::atomic::Ordering::Relaxed)
        );
    }
}

pub fn get_system_table() -> *mut efi::SystemTable {
    system_table::get_system_table_efi()
}

pub fn get_firmware_handle() -> efi::Handle {
    FIRMWARE_HANDLE as *mut core::ffi::c_void
}

const FIRMWARE_HANDLE: usize = 0xF1F1_F1F1;

pub fn allocate_pages(num_pages: u64) -> Option<&'static mut [u8]> {
    let mut addr = 0u64;
    let status = allocator::allocate_pages(
        allocator::AllocateType::AllocateAnyPages,
        allocator::MemoryType::BootServicesData,
        num_pages,
        &mut addr,
    );
    if status == Status::SUCCESS {
        let size = (num_pages as usize) * allocator::PAGE_SIZE_USIZE;
        // Safety: allocate_pages returns a valid, aligned address for the requested
        // number of pages. The memory is exclusively owned until freed.
        Some(unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, size) })
    } else {
        None
    }
}

pub fn free_pages(memory: &mut [u8], num_pages: u64) {
    let addr = memory.as_ptr() as u64;
    let _ = allocator::free_pages(addr, num_pages);
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn add_platform_mmio_regions(hooks: Option<&dyn crate::platform::PlatformHooks>) {
    let add = |base: u64, size: u64| {
        if let Err(status) = allocator::add_unmapped_mmio(base, size) {
            log::error!("Cannot map MMIO at {base:#x}, size {size:#x}: {status:?}");
        }
    };
    let info = crate::handoff::get().fdt_info.clone();
    for (base, size) in [info.interrupt_controller, info.gicr].into_iter().flatten() {
        add(base, size);
    }
    for window in &info.pci_windows {
        if hooks.is_none_or(|platform| platform.pci_window_accessible(window)) {
            add(window.base, window.size);
        }
    }
    for region in info.ecam_regions() {
        if let Some(size) = region.byte_len() {
            add(region.base, size);
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn reserve_el2_page_tables() {
    let (sctlr, tcr, ttbr0): (u64, u64, u64);
    // SAFETY: reads system registers that exist at EL2, where this runs.
    unsafe {
        core::arch::asm!(
            "mrs {}, SCTLR_EL2",
            "mrs {}, TCR_EL2",
            "mrs {}, TTBR0_EL2",
            out(reg) sctlr,
            out(reg) tcr,
            out(reg) ttbr0,
            options(nomem, nostack, preserves_flags)
        );
    }
    const MMU_ENABLED: u64 = 1;
    if sctlr & MMU_ENABLED == 0 {
        log::warn!("The EL2 MMU is off, no page tables to reserve");
        return;
    }
    let Some(root) = RootTable::from_tcr(tcr) else {
        log::error!("Cannot reserve the EL2 page tables: unknown layout, TCR_EL2={tcr:#x}");
        return;
    };
    let address = ttbr0 & 0x0000_FFFF_FFFF_FFFE & !(root.entries as u64 * 8 - 1);
    let tables = reserve_page_table(address, root.entries, root.levels);
    log::info!("Reserved {tables} EL2 page tables, root at {address:#x}");
}

#[cfg(any(target_arch = "aarch64", test))]
#[derive(Debug, PartialEq, Eq)]
struct RootTable {
    levels: u32,
    entries: usize,
}

#[cfg(any(target_arch = "aarch64", test))]
impl RootTable {
    fn from_tcr(tcr: u64) -> Option<Self> {
        const PAGE_BITS: u32 = 12;
        const BITS_PER_LEVEL: u32 = 9;
        let t0sz = (tcr & 0x3f) as u32;
        let granule = (tcr >> 14) & 0b11;
        if granule != 0 || !(16..=39).contains(&t0sz) {
            return None;
        }
        let bits = 64 - t0sz - PAGE_BITS;
        let levels = bits.div_ceil(BITS_PER_LEVEL);
        Some(Self {
            levels,
            entries: 1 << (bits - (levels - 1) * BITS_PER_LEVEL),
        })
    }
}

#[cfg(target_arch = "aarch64")]
fn reserve_page_table(table: u64, entries: usize, levels: u32) -> usize {
    use allocator::PAGE_SIZE;

    const DESCRIPTOR_TYPE: u64 = 0b11;
    const TABLE: u64 = 0b11;
    const TABLE_ADDRESS: u64 = 0x0000_FFFF_FFFF_F000;

    if let Err(e) = allocator::mark_as_reserved(table & !(PAGE_SIZE - 1), 1) {
        log::error!("Failed to reserve the EL2 page table at {table:#x}: {e:?}");
    }
    if levels == 1 {
        return 1;
    }
    // SAFETY: the MMU uses this identity-mapped memory as a table of
    // `entries` descriptors.
    let entries = unsafe { core::slice::from_raw_parts(table as *const u64, entries) };
    let below = entries
        .iter()
        .filter(|&entry| entry & DESCRIPTOR_TYPE == TABLE)
        .map(|entry| reserve_page_table(entry & TABLE_ADDRESS, 512, levels - 1));
    1 + below.sum::<usize>()
}

#[cfg(test)]
mod page_table_tests {
    use super::RootTable;

    #[test]
    fn the_root_table_follows_the_address_size() {
        let root = |tcr| RootTable::from_tcr(tcr).map(|root| (root.levels, root.entries));
        assert_eq!(root(0x8084_3510), Some((4, 512)));
        assert_eq!(root(25), Some((3, 512)));
        assert_eq!(root(32), Some((3, 4)));
        assert_eq!(root(16 | 1 << 14), None);
    }
}
