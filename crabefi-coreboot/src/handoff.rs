//! Assemble the native or EFI configuration and enter the core library.
//! Configuration borrows boot-lifetime storage kept in this non-returning frame.

use crate::platform::{CorebootReset, CorebootTimer};
use crate::tables;
#[cfg(not(feature = "memory-boot"))]
use crate::{discovery, platform::boot_policy};

/// Table-derived settings every profile hands to CrabEFI.
fn apply_tables<'a>(
    config: &mut crabefi::PlatformConfig<'a>,
    cb_info: &tables::CorebootInfo,
    framebuffer: Option<crabefi::FramebufferConfig>,
    timestamp_recorder: Option<&'a dyn crabefi::TimestampRecorder>,
) {
    config.acpi_rsdp = cb_info.acpi_rsdp;
    config.smbios = cb_info.smbios;
    config.framebuffer = framebuffer;
    config.timestamp_recorder = timestamp_recorder;
}

#[cfg(feature = "native-only")]
pub(crate) fn boot(
    cb_info: &tables::CorebootInfo,
    memory_map: &[crabefi::MemoryRegion],
    framebuffer: Option<crabefi::FramebufferConfig>,
    timestamp_recorder: Option<&dyn crabefi::TimestampRecorder>,
) -> ! {
    // Create timer backed by the calibrated arch counter.
    let timer = CorebootTimer {
        freq_hz: crabefi::time::counter_frequency(),
    };

    let reset = CorebootReset;
    let mut config =
        crabefi::PlatformConfigBuilder::new_native(memory_map, &timer, &reset, &mut [])
            .boot_policy(boot_policy())
            .build();
    apply_tables(&mut config, cb_info, framebuffer, timestamp_recorder);
    config.fdt = discovery::fdt(cb_info);

    crabefi::prepare_native_memory(&mut config);
    discovery::discover_acpi(&mut config);
    crabefi::init_native_platform(config)
}

#[cfg(not(any(feature = "native-only", feature = "memory-boot")))]
pub(crate) fn boot(
    cb_info: &tables::CorebootInfo,
    memory_map: &[crabefi::MemoryRegion],
    framebuffer: Option<crabefi::FramebufferConfig>,
    timestamp_recorder: Option<&dyn crabefi::TimestampRecorder>,
) -> ! {
    use crate::boot_memory::in_table_memory;
    use crate::capsule::CorebootCapsuleBackend;
    use crate::platform::CorebootHooks;
    use crate::runtime::{runtime_image_source, runtime_platform_config};
    use crate::varstore::CorebootVariableStoreLocator;

    // Create timer backed by the calibrated arch counter.
    let timer = CorebootTimer {
        freq_hz: crabefi::time::counter_frequency(),
    };

    let reset = CorebootReset;
    let hooks = CorebootHooks::new(cb_info.acpi_rsdp);
    let variable_store_locator = CorebootVariableStoreLocator::new(cb_info);
    let fdt_slice = discovery::fdt(cb_info);
    let firmware_info = cb_info.efi_fw_info.map(|fw_info| crabefi::FirmwareInfo {
        guid: fw_info.guid,
        version: fw_info.version,
        lowest_supported_version: fw_info.lowest_supported_version,
        fw_size: fw_info.fw_size,
    });

    let mut capsule_regions =
        [crabefi::CapsuleRegion { base: 0, size: 0 }; crabefi::handoff::MAX_CAPSULES];
    let mut capsule_count = 0;
    for capsule in cb_info.capsules.iter() {
        if capsule_count >= capsule_regions.len() {
            break;
        }
        capsule_regions[capsule_count] = crabefi::CapsuleRegion {
            base: capsule.base,
            size: capsule.size,
        };
        capsule_count += 1;
    }

    let mut capsule_backend = CorebootCapsuleBackend::new(firmware_info, cb_info.boot_media);

    // Serial output is already set up; ACPI/FDT discovery below supplies
    // the ECAM regions.
    let mut config = crabefi::PlatformConfigBuilder::new(
        memory_map,
        &timer,
        &reset,
        &mut [],
        runtime_image_source(),
        runtime_platform_config(),
    )
    .variable_store_locator(&variable_store_locator)
    .discover_mmio(cfg!(any(target_arch = "aarch64", target_arch = "riscv64")))
    .capsule_regions(&capsule_regions[..capsule_count])
    .capsule_backend(&mut capsule_backend)
    .capsule_on_disk_only(cfg!(feature = "capsule-on-disk-only"))
    .hooks(&hooks)
    .tpm_event_log(crate::measured_boot::event_log(cb_info))
    .boot_policy(boot_policy())
    .build();
    apply_tables(&mut config, cb_info, framebuffer, timestamp_recorder);
    config.fdt = fdt_slice;
    config.firmware_info = firmware_info;
    // SAFETY: the record lies in coreboot-reserved memory, which persists
    // for the entire boot (checked against the memory map).
    config.boot_events = cb_info
        .boot_events
        .filter(|_| cfg!(feature = "boot-event-log"))
        .filter(|&(address, size)| {
            address != 0 && in_table_memory(&cb_info.memory_map, address, u64::from(size))
        })
        .map(|(address, size)| unsafe {
            core::slice::from_raw_parts(address as *const u8, size as usize)
        });

    // Bootstrap the heap for AML and CFR; init_platform reuses it.
    crabefi::efi::allocator::init_from_platform(config.memory_map);
    #[cfg(feature = "payload-mm")]
    crate::payload_mm::reserve_buffer();
    match crabefi::heap::init() {
        Ok(()) | Err(crabefi::heap::HeapInitError::AlreadyInitialized) => {
            config.heap_init = crabefi::platform::HeapInit::PreInitialized;
        }
        Err(e) => {
            panic!("Failed to initialize heap allocator: {e}");
        }
    }

    #[cfg(not(target_arch = "riscv64"))]
    discovery::discover_acpi(&mut config);
    if let Some(cfr_raw) = cb_info.cfr_raw
        && let Some(cfr) = crabefi::cfr::parse_cfr(cfr_raw)
    {
        log::info!(
            "CFR: {} forms, {} options",
            cfr.forms.len(),
            cfr.total_options()
        );
        crabefi::cfr::store_cfr(cfr);
    }

    crabefi::init_platform(config)
}

#[cfg(feature = "memory-boot")]
pub(crate) fn boot(
    cb_info: &tables::CorebootInfo,
    memory_map: &[crabefi::MemoryRegion],
    framebuffer: Option<crabefi::FramebufferConfig>,
    timestamp_recorder: Option<&dyn crabefi::TimestampRecorder>,
) -> ! {
    // SAFETY: the entry64 caller reserved the CEFI record for this boot and
    // keeps it unchanged (docs/X86_ENTRY_ABI.md).
    let image = unsafe { crate::memory_boot::image(cb_info) }
        .unwrap_or_else(|error| panic!("Invalid LinuxBoot EFI handoff: {error}"));
    // EFI applications can allocate from any conventional range, including
    // explicit AllocateAddress requests. Never advertise unmapped RAM to them.
    assert!(
        memory_map.iter().all(|region| {
            region.region_type != crabefi::MemoryType::Ram
                || region
                    .base
                    .checked_add(region.size)
                    .is_some_and(|end| end <= crate::arch_entry::IDENTITY_LIMIT)
        }),
        "Memory boot RAM exceeds the x86 identity map"
    );
    let timer = CorebootTimer {
        freq_hz: crabefi::time::counter_frequency(),
    };
    let reset = CorebootReset;
    let mut devices = [];
    let mut runtime = crate::runtime::runtime_platform_config();
    runtime.deferred_buffer = crabefi::DeferredBufferConfig::disabled();
    let mut config = crabefi::PlatformConfigBuilder::new(
        memory_map,
        &timer,
        &reset,
        &mut devices,
        crate::runtime::runtime_image_source(),
        runtime,
    )
    .hooks(&crate::platform::MemoryBootHooks)
    .build();
    apply_tables(&mut config, cb_info, framebuffer, timestamp_recorder);
    crabefi::init_memory_boot(config, image)
}
