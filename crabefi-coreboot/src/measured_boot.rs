//! Select the TPM event log family and continue the firmware's log.

#[cfg(target_arch = "x86_64")]
use crate::acpi;
use crate::tables;

pub(crate) fn event_log(cb_info: &tables::CorebootInfo) -> crabefi::TpmEventLogConfig<'_> {
    let (existing_log, format) = match cb_info.tpm_log {
        Some(ref tpm_log) => match tpm_log.cbmem_id {
            // TCG 2.0 crypto-agile log — continue with EFI_TCG2_PROTOCOL.
            0x54504d32 => {
                // SAFETY: coreboot's CBMEM region persists for the entire boot.
                let log_data = unsafe {
                    core::slice::from_raw_parts(tpm_log.address as *const u8, tpm_log.size as usize)
                };
                (Some(log_data), crabefi::TpmLogFormat::CryptoAgile)
            }
            // TCG 1.2 SHA1-only log — continue with EFI_TCG_PROTOCOL.
            0x54445041 => {
                // SAFETY: coreboot's CBMEM region persists for the entire boot.
                let log_data = unsafe {
                    core::slice::from_raw_parts(tpm_log.address as *const u8, tpm_log.size as usize)
                };
                (Some(log_data), crabefi::TpmLogFormat::Sha1Only)
            }
            // coreboot-specific format — start fresh (not directly
            // compatible with either TCG log format).
            _ => {
                log::info!("Coreboot TPM log is in CB-specific format, starting fresh");
                (None, crabefi::TpmLogFormat::Both)
            }
        },
        None => (None, crabefi::TpmLogFormat::Both),
    };
    crabefi::TpmEventLogConfig {
        existing_log,
        log_area: None,
        format,
        // Hardware TPM transport is selected after ACPI namespace discovery.
        // Coreboot's TPM log record does not describe the transport.
        tpm2_device: crabefi::Tpm2DeviceConfig::None,
        tpm1_tis_base: None,
    }
}

#[cfg(target_arch = "x86_64")]
enum DiscoveredTpm {
    /// TPM 2.0 over CRB described by the ACPI `TPM2` table.
    Crb {
        control_area: u64,
        start: crabefi::CrbStart,
    },
    /// TPM 2.0 over MMIO TIS (`MSFT0101`).
    Tis20 { base: u64 },
    /// TPM 1.2 over MMIO TIS (`PNP0C31`).
    Tis12 { base: u64 },
    /// TPM 2.0 peripheral (e.g. I2C GSC) that binds later during EFI init.
    Peripheral,
}

#[cfg(target_arch = "x86_64")]
impl DiscoveredTpm {
    fn is_tpm2(&self) -> bool {
        matches!(
            self,
            Self::Crb { .. } | Self::Tis20 { .. } | Self::Peripheral
        )
    }
}

/// Whether the TPM2 table alone describes the TPM (a CRB TPM, such as an AMD
/// fTPM), so finding it needs no AML.
#[cfg(target_arch = "x86_64")]
pub(crate) fn tpm2_table_has_crb(rsdp: u64) -> bool {
    crb_from_tpm2_table(rsdp).is_some()
}

/// A CRB TPM, such as an AMD fTPM, is described by the TPM2 table: its _CRS
/// names the command buffers, not the registers.
#[cfg(target_arch = "x86_64")]
fn crb_from_tpm2_table(rsdp: u64) -> Option<DiscoveredTpm> {
    // SAFETY: coreboot identity maps its ACPI tables.
    let tpm2 = unsafe { acpi::find_tpm2_table(rsdp) }?;
    let start = match tpm2.start_method {
        7 => Some(crabefi::CrbStart::Crb),
        2 | 8 => Some(crabefi::CrbStart::Acpi),
        _ => None,
    }?;
    (tpm2.control_area != 0).then_some(DiscoveredTpm::Crb {
        control_area: tpm2.control_area,
        start,
    })
}

#[cfg(target_arch = "x86_64")]
fn detect_tpm(
    rsdp: u64,
    acpi_info: &crabefi::fdt::PlatformInfo,
    peripherals: &[crabefi::peripheral::Peripheral],
) -> Option<DiscoveredTpm> {
    if let Some(tpm) = crb_from_tpm2_table(rsdp) {
        return Some(tpm);
    }

    if let Some((tpm_hid, device)) = ["MSFT0101", "PNP0C31"]
        .iter()
        .find_map(|hid| acpi_info.find_device(hid).map(|device| (*hid, device)))
        && device.mmio_base <= 0xfed4_0000
        && device.mmio_base.saturating_add(device.mmio_size) > 0xfed4_0000
    {
        return match tpm_hid {
            "MSFT0101" => Some(DiscoveredTpm::Tis20 { base: 0xfed4_0000 }),
            "PNP0C31" => Some(DiscoveredTpm::Tis12 { base: 0xfed4_0000 }),
            _ => unreachable!(),
        };
    }

    if peripherals
        .iter()
        .any(crabefi::peripheral::Peripheral::is_tpm2)
    {
        return Some(DiscoveredTpm::Peripheral);
    }

    None
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn discover_tpm(
    rsdp: u64,
    acpi_info: &crabefi::fdt::PlatformInfo,
    config: &mut crabefi::PlatformConfig<'_>,
) {
    let discovered = detect_tpm(rsdp, acpi_info, &config.peripherals);
    match discovered {
        Some(DiscoveredTpm::Crb {
            control_area,
            start,
        }) => {
            log::info!("ACPI TPM2 table describes a CRB TPM at {:#x}", control_area);
            if let Some(ref mut tpm) = config.tpm_event_log {
                tpm.tpm2_device = crabefi::Tpm2DeviceConfig::Crb {
                    control_area,
                    start,
                };
            }
        }
        Some(DiscoveredTpm::Tis20 { base }) => {
            log::info!("ACPI exposes an MMIO TIS TPM at {:#x} (MSFT0101)", base);
            if let Some(ref mut tpm) = config.tpm_event_log {
                tpm.tpm2_device = crabefi::Tpm2DeviceConfig::TisMmio { base };
            }
        }
        Some(DiscoveredTpm::Tis12 { base }) => {
            log::info!("ACPI exposes an MMIO TIS TPM at {:#x} (PNP0C31)", base);
            if let Some(ref mut tpm) = config.tpm_event_log {
                // A TPM 1.2 platform must not expose EFI_TCG2_PROTOCOL:
                // Linux otherwise selects it and receives DEVICE_ERROR
                // for every attempted measurement.
                if tpm.format != crabefi::TpmLogFormat::Sha1Only {
                    tpm.existing_log = None;
                }
                tpm.format = crabefi::TpmLogFormat::Sha1Only;
                if tpm.existing_log.is_none() {
                    // SAFETY: coreboot maps the TCPA table and its log for the boot.
                    tpm.existing_log = unsafe { acpi::find_tcpa_event_log(rsdp) };
                }
                tpm.tpm1_tis_base = Some(base);
                tpm.tpm2_device = crabefi::Tpm2DeviceConfig::None;
            }
        }
        Some(DiscoveredTpm::Peripheral) => {
            log::info!("ACPI exposes a TPM 2.0 peripheral (deferred binding)");
        }
        None => {
            log::info!("No ACPI TPM resource; skipping unsafe probe");
        }
    }

    // Linux reads the TPM2 table's log area before the EFI log. Fall back to
    // any pre-populated ACPI TPM2 log when CBMEM CBT2 is absent, then allocate
    // a replacement AcpiMemoryNvs buffer without modifying the ACPI TPM2 table
    // until a hardware TPM 2.0 actually binds and populates it.
    let has_tpm2 = discovered.as_ref().is_some_and(DiscoveredTpm::is_tpm2);
    if let Some(ref mut tpm) = config.tpm_event_log
        && (has_tpm2 || tpm.tpm2_device.is_some())
    {
        if tpm.existing_log.is_none()
            && tpm.format != crabefi::TpmLogFormat::Sha1Only
            // SAFETY: coreboot maps the TPM2 table and its log for the boot.
            && let Some(log) = unsafe { acpi::find_tpm2_event_log(rsdp) }
        {
            tpm.existing_log = Some(log);
            tpm.format = crabefi::TpmLogFormat::CryptoAgile;
        }
        if tpm.log_area.is_none() {
            // SAFETY: coreboot's ACPI tables are identity mapped RAM.
            tpm.log_area = unsafe {
                acpi::allocate_tpm2_log_area(
                    rsdp,
                    crabefi::efi::tcg::event_log::DEFAULT_EVENT_LOG_SIZE,
                )
            }
            .map(|area| crabefi::PlatformEventLog { area, used: 0 });
        }
    }
}
