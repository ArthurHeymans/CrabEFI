#![no_std]
#![no_main]

extern crate alloc;

#[cfg(not(target_os = "none"))]
#[global_allocator]
static HOST_CHECK_ALLOCATOR: linked_list_allocator::LockedHeap =
    linked_list_allocator::LockedHeap::empty();

#[cfg(not(target_arch = "riscv64"))]
mod acpi;
#[cfg(all(feature = "payload-mm", not(feature = "ab-test-slots")))]
mod amd_ab;
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/entry.rs"]
mod arch_entry;
#[cfg(target_arch = "riscv64")]
#[path = "arch/riscv64/entry.rs"]
mod arch_entry;
#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/entry.rs"]
mod arch_entry;
mod boot_memory;
#[cfg(feature = "firmware")]
mod capsule;
mod cbmem_console;
#[cfg(feature = "discovery")]
mod discovery;
#[cfg(feature = "firmware")]
mod fmap;
mod framebuffer;
mod handoff;
mod logging;
#[cfg(feature = "firmware")]
mod measured_boot;
mod memory;
#[cfg(feature = "memory-boot")]
mod memory_boot;
mod memory_map;
#[cfg(feature = "payload-mm")]
mod payload_mm;
mod platform;
#[cfg(target_arch = "riscv64")]
#[path = "arch/riscv64/boot.rs"]
mod riscv_boot;
#[cfg(feature = "efi")]
mod runtime;
#[cfg(feature = "external-runtime-image")]
mod runtime_blob;
mod tables;
#[cfg(target_arch = "x86_64")]
mod timestamps;
#[cfg(feature = "firmware")]
mod varstore;

use core::panic::PanicInfo;

/// # Arguments
///
/// * `coreboot_table_ptr` - Physical pointer to the coreboot tables
///   (passed in RDI on x86_64, X0 on aarch64).
#[unsafe(no_mangle)]
pub extern "C" fn rust_main(coreboot_table_ptr: u64) -> ! {
    #[cfg(target_arch = "x86_64")]
    let entry_counter = crabefi::time::read_counter();

    let mut cbmem_output = cbmem_console::CbmemConsole::new();

    #[cfg(target_arch = "riscv64")]
    riscv_boot::restore_timer_frequency();

    // SAFETY: The parser first tries the payload entry argument and falls back
    // to scanning the standard coreboot table locations if it is not valid.
    let cb_info = unsafe { tables::parse(coreboot_table_ptr as *const u8) };

    let cbmem_console_available = cb_info.cbmem_console.is_some_and(cbmem_console::init);

    #[cfg(target_arch = "x86_64")]
    let recorder = platform::start_timestamps(&cb_info, entry_counter);
    #[cfg(target_arch = "x86_64")]
    let timestamp_recorder = recorder
        .as_ref()
        .map(|r| r as &dyn crabefi::TimestampRecorder);
    #[cfg(not(target_arch = "x86_64"))]
    let timestamp_recorder = None;

    let framebuffer = cb_info
        .framebuffer
        .map(crabefi::FramebufferConfig::from)
        .filter(|fb| fb.size() != 0 && fb.physical_address != 0);
    #[cfg(feature = "efi")]
    if let Some(record) = cb_info.framebuffer_record {
        framebuffer::store_framebuffer_record(record);
    }
    #[cfg(feature = "firmware")]
    varstore::configure_spi(&cb_info);

    logging::init_serial(&cb_info);
    if cbmem_console_available {
        // SAFETY: this frame never returns; the sink has exclusive access to
        // cbmem_output from now on. CBMEM disables itself before runtime.
        unsafe { crabefi::drivers::serial::add_platform_debug_sink_raw(&raw mut cbmem_output) };
    }
    logging::start(&cb_info, framebuffer, coreboot_table_ptr);
    platform::calibrate_timer(&cb_info);

    #[cfg(feature = "payload-mm")]
    payload_mm::load_or_halt(&cb_info);

    #[cfg(target_arch = "x86_64")]
    let mapped = arch_entry::extend_identity_map(
        &cb_info.memory_map,
        cb_info
            .memory_map
            .iter()
            .map(|region| region.start.saturating_add(region.size))
            .chain(framebuffer.map(|fb| fb.physical_address.saturating_add(fb.size())))
            .max()
            .unwrap_or(0),
    );
    #[cfg(not(target_arch = "x86_64"))]
    let mapped = boot_memory::MappedMemory::ALL;
    let published = if cfg!(feature = "native-only") {
        boot_memory::MappedMemory {
            end: u64::MAX,
            ..mapped
        }
    } else {
        mapped
    };
    let mut regions = boot_memory::EMPTY_MAP;
    let memory_map =
        boot_memory::platform_map(&cb_info.memory_map, &published, framebuffer, &mut regions);
    handoff::boot(&cb_info, memory_map, framebuffer, timestamp_recorder)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    if let Some(location) = info.location() {
        log::error!(
            "PANIC at {}:{}: {}",
            location.file(),
            location.line(),
            info.message()
        );
    } else {
        log::error!("PANIC: {}", info.message());
    }

    loop {
        crabefi::arch::halt();
    }
}
