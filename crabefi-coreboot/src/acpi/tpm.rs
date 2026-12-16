//! TPM tables and event logs coreboot describes in ACPI, for measured boot.

use super::{SdtHeader, find_table};
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    little_endian::{U16, U32, U64},
};

#[cfg(test)]
#[path = "tpm_tests.rs"]
mod tests;

#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct TcpaClientTable {
    header: SdtHeader,
    platform_class: U16,
    log_area_minimum_length: U32,
    log_area_start_address: U64,
}

#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct Tpm2Prefix {
    header: SdtHeader,
    platform_class: U16,
    reserved: U16,
    control_area: U64,
    start_method: U32,
}

#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct Tpm2WithLogArea {
    prefix: Tpm2Prefix,
    start_method_parameters: [u8; 12],
    log_area_minimum_length: U32,
    log_area_start_address: U64,
}

/// ACPI `_HID`s used for x86 TIS TPM devices in DSDT/SSDT.
pub(crate) const TIS_TPM_IDS: &[&str] = &["MSFT0101", "PNP0C31"];

/// Locate a TPM 1.2 event log described by the ACPI TCPA table.
///
/// Some coreboot platforms publish the log through ACPI but do not export the
/// corresponding standard-log CBMEM entry in the coreboot table. Copying this
/// log into CrabEFI's EFI_TCG_PROTOCOL log keeps the log replayable against the
/// PCR values coreboot extended before entering the payload.
///
/// # Safety
/// `rsdp_addr` and all referenced ACPI/log memory must be identity mapped and
/// remain valid for the firmware boot-services lifetime.
pub unsafe fn find_tcpa_event_log(rsdp_addr: u64) -> Option<&'static [u8]> {
    let (address, length) = unsafe { find_table(rsdp_addr, b"TCPA") }?;
    if length < size_of::<TcpaClientTable>() {
        return None;
    }
    let table = TcpaClientTable::ref_from_bytes(unsafe {
        core::slice::from_raw_parts(address as *const u8, size_of::<TcpaClientTable>())
    })
    .ok()?;
    let maximum_length = table.log_area_minimum_length.get() as usize;
    let log_address = table.log_area_start_address.get();
    if maximum_length == 0 || log_address == 0 {
        return None;
    }

    let allocation =
        unsafe { core::slice::from_raw_parts(log_address as *const u8, maximum_length) };
    let used = tcpa_log_used_length(allocation)?;
    log::info!(
        "ACPI TCPA event log found at {:#x} ({} used of {} bytes)",
        log_address,
        used,
        maximum_length
    );
    Some(&allocation[..used])
}

/// The TPM interface the ACPI TPM2 table describes.
pub struct Tpm2Table {
    pub start_method: u32,
    pub control_area: u64,
}

/// Read the ACPI TPM2 table.
///
/// # Safety
/// The RSDP, root table, and referenced SDT headers must be readable and
/// identity mapped. The root table and TPM2 table must be readable for their
/// advertised lengths.
pub unsafe fn find_tpm2_table(rsdp_addr: u64) -> Option<Tpm2Table> {
    let (address, length) = unsafe { find_table(rsdp_addr, b"TPM2") }?;
    if length < size_of::<Tpm2Prefix>() {
        return None;
    }
    let table = Tpm2Prefix::ref_from_bytes(unsafe {
        core::slice::from_raw_parts(address as *const u8, size_of::<Tpm2Prefix>())
    })
    .ok()?;
    Some(Tpm2Table {
        start_method: table.start_method.get(),
        control_area: table.control_area.get(),
    })
}

impl Tpm2Table {
    /// Return the CRB start method if this `TPM2` table describes a usable CRB
    /// TPM (such as an AMD fTPM or Intel PTT).
    pub fn crb_start(&self) -> Option<crabefi::CrbStart> {
        if self.control_area == 0 {
            return None;
        }
        match self.start_method {
            7 => Some(crabefi::CrbStart::Crb),
            2 | 8 => Some(crabefi::CrbStart::Acpi),
            _ => None,
        }
    }
}

/// Whether the ACPI `TPM2` table alone describes a CRB TPM, so finding it needs
/// no AML namespace walk.
///
/// # Safety
/// Same requirements as [`find_tpm2_table`].
pub(crate) unsafe fn tpm2_table_has_crb(rsdp_addr: u64) -> bool {
    unsafe { find_tpm2_table(rsdp_addr) }.is_some_and(|tpm2| tpm2.crb_start().is_some())
}

/// Locate a pre-populated TPM 2.0 crypto-agile event log described by the ACPI
/// `TPM2` table's LASA/LAML fields.
///
/// Used as a fallback when CBMEM `CBT2` is absent so existing firmware
/// measurements are preserved before CrabEFI replaces the ACPI log area.
///
/// # Safety
/// `rsdp_addr` and all referenced ACPI/log memory must be identity mapped and
/// remain valid for the firmware boot-services lifetime.
pub unsafe fn find_tpm2_event_log(rsdp_addr: u64) -> Option<&'static [u8]> {
    let (address, length) = unsafe { find_table(rsdp_addr, b"TPM2") }?;
    if length < size_of::<Tpm2WithLogArea>() {
        return None;
    }
    let table = Tpm2WithLogArea::ref_from_bytes(unsafe {
        core::slice::from_raw_parts(address as *const u8, size_of::<Tpm2WithLogArea>())
    })
    .ok()?;
    let maximum_length = table.log_area_minimum_length.get() as usize;
    let log_address = table.log_area_start_address.get();
    if maximum_length == 0 || log_address == 0 {
        return None;
    }

    let allocation =
        unsafe { core::slice::from_raw_parts(log_address as *const u8, maximum_length) };
    let used = tpm2_log_used_length(allocation)?;
    log::info!(
        "ACPI TPM2 event log found at {:#x} ({} used of {} bytes)",
        log_address,
        used,
        maximum_length
    );
    Some(&allocation[..used])
}

/// Allocate a zeroed `AcpiMemoryNvs` buffer of `size` bytes to replace the
/// ACPI `TPM2` table's log area, without modifying the ACPI `TPM2` table yet.
///
/// Call [`publish_tpm2_log_area`] once a hardware TPM 2.0 has bound and a valid
/// log has been written into the buffer so bind failures leave the original
/// ACPI `TPM2` LASA/LAML pointer intact.
///
/// # Safety
/// The RSDP, root table, and referenced SDT headers must be readable and
/// identity mapped. The root table must be readable for its advertised length.
pub unsafe fn allocate_tpm2_log_area(rsdp_addr: u64, size: usize) -> Option<&'static mut [u8]> {
    use crabefi::efi::allocator::{AllocateType, MemoryType, allocate_pages};

    let (_, length) = unsafe { find_table(rsdp_addr, b"TPM2") }?;
    if length < size_of::<Tpm2WithLogArea>() {
        return None;
    }
    let log_length = u32::try_from(size).ok()?;
    if log_length == 0 {
        return None;
    }
    let mut address = 0;
    let pages = size.div_ceil(4096) as u64;
    if allocate_pages(
        AllocateType::AllocateAnyPages,
        MemoryType::AcpiMemoryNvs,
        pages,
        &mut address,
    ) != r_efi::efi::Status::SUCCESS
    {
        log::warn!("No memory for the ACPI TPM2 log area");
        return None;
    }
    // SAFETY: freshly allocated pages, owned from here on.
    let area = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, size) };
    area.fill(0);
    Some(area)
}

/// Point the ACPI `TPM2` table's LASA/LAML fields at a populated replacement
/// log area and recompute the table checksum.
///
/// Linux reads the log there before the EFI one. An area coreboot described
/// holds only its own events, which the payload continues from CBMEM or ACPI,
/// and has no room for the payload's.
///
/// # Safety
/// The RSDP, root table, and referenced SDT headers must be readable and
/// identity mapped. The root table must be readable for its advertised
/// length, and the TPM2 table must be exclusively accessible and writable
/// for its advertised length while this function runs.
pub unsafe fn publish_tpm2_log_area(rsdp_addr: u64, address: u64, size: usize) -> Option<()> {
    let (table, length) = unsafe { find_table(rsdp_addr, b"TPM2") }?;
    if length < size_of::<Tpm2WithLogArea>() {
        return None;
    }
    let log_length = u32::try_from(size).ok()?;
    if log_length == 0 || address == 0 {
        return None;
    }
    // SAFETY: the caller's contract; `length` bytes are the table.
    let table = unsafe { core::slice::from_raw_parts_mut(table as *mut u8, length) };
    set_tpm2_log_area(table, log_length, address)?;
    log::info!(
        "ACPI TPM2 log area moved to {:#x} ({} bytes)",
        address,
        size
    );
    Some(())
}

fn set_tpm2_log_area(table: &mut [u8], length: u32, address: u64) -> Option<()> {
    let (fields, tail) = Tpm2WithLogArea::mut_from_prefix(table).ok()?;
    fields.log_area_minimum_length.set(length);
    fields.log_area_start_address.set(address);
    fields.prefix.header.checksum = 0;
    let sum = fields
        .as_bytes()
        .iter()
        .chain(tail.iter())
        .copied()
        .fold(0u8, u8::wrapping_add);
    fields.prefix.header.checksum = sum.wrapping_neg();
    Some(())
}

fn tpm2_log_used_length(log: &[u8]) -> Option<usize> {
    const LEGACY_HEADER_SIZE: usize = 4 + 4 + 20 + 4;
    const EVENT2_PREFIX_SIZE: usize = 4 + 4 + 4;

    if log.len() < LEGACY_HEADER_SIZE {
        return None;
    }
    let spec_hdr = &log[..LEGACY_HEADER_SIZE];
    if spec_hdr.iter().all(|byte| *byte == 0) || spec_hdr.iter().all(|byte| *byte == 0xff) {
        return None;
    }
    let spec_event_size = u32::from_le_bytes(spec_hdr[28..32].try_into().ok()?) as usize;
    let mut offset = LEGACY_HEADER_SIZE.checked_add(spec_event_size)?;
    if offset > log.len() {
        return None;
    }

    while offset + EVENT2_PREFIX_SIZE <= log.len() {
        let prefix = &log[offset..offset + EVENT2_PREFIX_SIZE];
        if prefix.iter().all(|byte| *byte == 0) || prefix.iter().all(|byte| *byte == 0xff) {
            break;
        }
        let digest_count = u32::from_le_bytes(prefix[8..12].try_into().ok()?) as usize;
        let mut cursor = offset + EVENT2_PREFIX_SIZE;
        for _ in 0..digest_count {
            let alg_bytes: [u8; 2] = log.get(cursor..cursor + 2)?.try_into().ok()?;
            let digest_size =
                crabefi::efi::tcg::types::digest_size_for_algorithm(u16::from_le_bytes(alg_bytes))?;
            cursor = cursor.checked_add(2)?.checked_add(digest_size)?;
            if cursor > log.len() {
                return None;
            }
        }
        let size_bytes: [u8; 4] = log.get(cursor..cursor + 4)?.try_into().ok()?;
        let event_size = u32::from_le_bytes(size_bytes) as usize;
        cursor = cursor.checked_add(4)?.checked_add(event_size)?;
        if cursor > log.len() {
            return None;
        }
        offset = cursor;
    }

    Some(offset)
}

fn tcpa_log_used_length(log: &[u8]) -> Option<usize> {
    const HEADER_SIZE: usize = 4 + 4 + 20 + 4;
    let mut offset = 0usize;
    while offset + HEADER_SIZE <= log.len() {
        let header = &log[offset..offset + HEADER_SIZE];
        if header.iter().all(|byte| *byte == 0) || header.iter().all(|byte| *byte == 0xff) {
            break;
        }
        let event_size = u32::from_le_bytes(header[28..32].try_into().ok()?) as usize;
        let next = offset.checked_add(HEADER_SIZE)?.checked_add(event_size)?;
        if next > log.len() {
            return None;
        }
        offset = next;
    }
    (offset != 0).then_some(offset)
}
