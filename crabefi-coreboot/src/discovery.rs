//! Platform tables and peripherals passed to CrabEFI.

use crate::tables;

pub(crate) fn fdt(cb_info: &tables::CorebootInfo) -> Option<&[u8]> {
    #[cfg(target_arch = "riscv64")]
    if let Some(fdt) = crate::riscv_boot::saved_fdt() {
        return Some(fdt);
    }
    cb_info.devicetree.map(|(addr, size)| {
        // SAFETY: coreboot's devicetree pointer and size are valid.
        unsafe { core::slice::from_raw_parts(addr as *const u8, size as usize) }
    })
}

/// The AML namespace walk was left for [`take_deferred_acpi`].
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
static DEFERRED_ACPI: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the namespace walk was deferred and still has to run; true once.
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
pub(crate) fn take_deferred_acpi() -> bool {
    DEFERRED_ACPI.swap(false, core::sync::atomic::Ordering::Relaxed)
}

/// The AML interpreter allocates, so discovery must follow heap initialization.
#[cfg(not(target_arch = "riscv64"))]
pub(crate) fn discover_acpi(config: &mut crabefi::PlatformConfig<'_>) {
    use crate::acpi;
    if let Some(rsdp) = config.acpi_rsdp {
        // The namespace walk is the slowest part of startup (about 21 ms on an
        // AMD Krackan board) and only finds peripherals and TIS or I2C TPMs.
        // With a CRB TPM from the TPM2 table the fast path defers it.
        #[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
        let defer = cfg!(feature = "fast-path") && crate::measured_boot::tpm2_table_has_crb(rsdp);
        #[cfg(not(all(target_arch = "x86_64", not(feature = "native-only"))))]
        let defer = false;
        #[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
        DEFERRED_ACPI.store(defer, core::sync::atomic::Ordering::Relaxed);
        // SAFETY: coreboot identity maps ACPI tables and device MMIO; no other
        // CrabEFI driver uses the controllers of described peripherals.
        let acpi::Discovery {
            info: acpi_info,
            peripherals,
        } = unsafe { acpi::discover_platform(rsdp, !defer) };
        config.peripherals = peripherals;
        #[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
        crate::measured_boot::discover_tpm(rsdp, &acpi_info, config);
        config.acpi_info = Some(acpi_info);
    }
}
