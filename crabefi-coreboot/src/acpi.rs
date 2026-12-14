//! ACPI table platform discovery
//!
//! Uses the [`acpi`] crate (with `alloc` + `aml` features) for:
//! - **Table walking** — RSDP → XSDT/RSDT → typed table access
//! - **MADT** — GIC distributor and redistributor base addresses (aarch64)
//! - **MCFG** — PCIe ECAM configuration space base and size
//! - **SPCR** — Serial port (UART) base address
//! - **FADT → DSDT** — Full AML interpreter for platform device discovery
//!   (`_HID`, `_CRS` resource templates with all memory descriptor types)
//!   and I2C peripherals for CrabEFI's drivers

use acpi::{AcpiTables, Handle, Handler, PciAddress, PhysicalMapping};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ptr::NonNull;
use crabefi::PciEcamRegion;
#[cfg(target_arch = "aarch64")]
use crabefi::fdt::PciDmaDomain;
use crabefi::fdt::{DsdtDevice, MAX_ECAM_REGIONS, PlatformInfo};
use crabefi::peripheral::Peripheral;
#[cfg(target_arch = "x86_64")]
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    little_endian::{U16, U32, U64},
};

mod connections;
mod peripherals;
#[cfg(test)]
#[path = "acpi/tests.rs"]
mod tests;

/// What ACPI describes for `init_platform()`.
pub struct Discovery {
    pub info: PlatformInfo,
    pub peripherals: Vec<Peripheral>,
}

// ---------------------------------------------------------------------------
// Handler — bridges the `acpi` crate to CrabEFI's hardware
// ---------------------------------------------------------------------------

/// ACPI handler for a firmware environment with identity-mapped physical memory.
#[derive(Clone)]
struct CrabEfiHandler {
    ecam_regions: Rc<RefCell<heapless::Vec<PciEcamRegion, MAX_ECAM_REGIONS>>>,
}

impl CrabEfiHandler {
    fn new() -> Self {
        Self {
            ecam_regions: Rc::new(RefCell::new(heapless::Vec::new())),
        }
    }

    fn set_ecam_regions(&self, regions: &[PciEcamRegion]) {
        let mut owned = self.ecam_regions.borrow_mut();
        owned.clear();
        for region in regions {
            if owned.push(*region).is_err() {
                log::warn!("ACPI AML: ECAM region capacity exhausted");
                break;
            }
        }
    }

    fn ecam_address(&self, address: PciAddress, offset: u16, width: u16) -> Option<usize> {
        if width == 0
            || !width.is_power_of_two()
            || !offset.is_multiple_of(width)
            || offset.checked_add(width - 1)? > 4095
        {
            return None;
        }
        self.ecam_regions.borrow().iter().find_map(|region| {
            if address.segment() != region.segment
                || address.bus() < region.bus_start
                || address.bus() > region.bus_end
            {
                return None;
            }
            let relative = ((address.bus() - region.bus_start) as u64) << 20
                | (address.device() as u64) << 15
                | (address.function() as u64) << 12
                | offset as u64;
            region
                .base
                .checked_add(relative)
                .and_then(|value| usize::try_from(value).ok())
        })
    }
}

impl Handler for CrabEfiHandler {
    // --- Physical memory mapping (identity-mapped) ---

    unsafe fn map_physical_region<T>(
        &self,
        physical_address: usize,
        size: usize,
    ) -> PhysicalMapping<Self, T> {
        PhysicalMapping {
            physical_start: physical_address,
            virtual_start: NonNull::new(physical_address as *mut T).unwrap(),
            region_length: size,
            mapped_length: size,
            handler: self.clone(),
        }
    }

    fn unmap_physical_region<T>(_region: &PhysicalMapping<Self, T>) {
        // Identity-mapped: nothing to unmap.
    }

    // --- MMIO reads/writes (volatile) ---

    fn read_u8(&self, address: usize) -> u8 {
        unsafe { core::ptr::read_volatile(address as *const u8) }
    }
    fn read_u16(&self, address: usize) -> u16 {
        unsafe { core::ptr::read_volatile(address as *const u16) }
    }
    fn read_u32(&self, address: usize) -> u32 {
        unsafe { core::ptr::read_volatile(address as *const u32) }
    }
    fn read_u64(&self, address: usize) -> u64 {
        unsafe { core::ptr::read_volatile(address as *const u64) }
    }
    fn write_u8(&self, address: usize, value: u8) {
        unsafe { core::ptr::write_volatile(address as *mut u8, value) }
    }
    fn write_u16(&self, address: usize, value: u16) {
        unsafe { core::ptr::write_volatile(address as *mut u16, value) }
    }
    fn write_u32(&self, address: usize, value: u32) {
        unsafe { core::ptr::write_volatile(address as *mut u32, value) }
    }
    fn write_u64(&self, address: usize, value: u64) {
        unsafe { core::ptr::write_volatile(address as *mut u64, value) }
    }

    // --- Port I/O ---

    fn read_io_u8(&self, port: u16) -> u8 {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { crabefi::arch::x86_64::io::inb(port) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            0
        }
    }
    fn read_io_u16(&self, port: u16) -> u16 {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { crabefi::arch::x86_64::io::inw(port) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            0
        }
    }
    fn read_io_u32(&self, port: u16) -> u32 {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { crabefi::arch::x86_64::io::inl(port) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = port;
            0
        }
    }
    fn write_io_u8(&self, port: u16, value: u8) {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { crabefi::arch::x86_64::io::outb(port, value) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (port, value);
        }
    }
    fn write_io_u16(&self, port: u16, value: u16) {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { crabefi::arch::x86_64::io::outw(port, value) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (port, value);
        }
    }
    fn write_io_u32(&self, port: u16, value: u32) {
        #[cfg(target_arch = "x86_64")]
        {
            unsafe { crabefi::arch::x86_64::io::outl(port, value) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (port, value);
        }
    }

    // --- PCI configuration space (ECAM on aarch64, I/O CAM on x86) ---

    fn read_pci_u8(&self, address: PciAddress, offset: u16) -> u8 {
        self.ecam_address(address, offset, 1)
            .map_or(u8::MAX, |address| self.read_u8(address))
    }
    fn read_pci_u16(&self, address: PciAddress, offset: u16) -> u16 {
        self.ecam_address(address, offset, 2)
            .map_or(u16::MAX, |address| self.read_u16(address))
    }
    fn read_pci_u32(&self, address: PciAddress, offset: u16) -> u32 {
        self.ecam_address(address, offset, 4)
            .map_or(u32::MAX, |address| self.read_u32(address))
    }
    fn write_pci_u8(&self, address: PciAddress, offset: u16, value: u8) {
        if let Some(address) = self.ecam_address(address, offset, 1) {
            self.write_u8(address, value);
        }
    }
    fn write_pci_u16(&self, address: PciAddress, offset: u16, value: u16) {
        if let Some(address) = self.ecam_address(address, offset, 2) {
            self.write_u16(address, value);
        }
    }
    fn write_pci_u32(&self, address: PciAddress, offset: u16, value: u32) {
        if let Some(address) = self.ecam_address(address, offset, 4) {
            self.write_u32(address, value);
        }
    }

    // --- Timing ---

    fn nanos_since_boot(&self) -> u64 {
        let cnt = crabefi::time::read_counter();
        let freq = crabefi::time::counter_frequency();
        if freq == 0 {
            return 0;
        }
        // Avoid overflow: split into whole seconds + remainder.
        (cnt / freq) * 1_000_000_000 + (cnt % freq) * 1_000_000_000 / freq
    }

    fn stall(&self, microseconds: u64) {
        let freq = crabefi::time::counter_frequency();
        if freq == 0 {
            return;
        }
        let ticks = microseconds * freq / 1_000_000;
        let start = crabefi::time::read_counter();
        while crabefi::time::read_counter().wrapping_sub(start) < ticks {
            core::hint::spin_loop();
        }
    }

    fn sleep(&self, milliseconds: u64) {
        self.stall(milliseconds * 1000);
    }

    // --- AML mutexes (single-threaded firmware: no-ops) ---

    fn create_mutex(&self) -> Handle {
        Handle(0)
    }

    fn acquire(&self, _mutex: Handle, _timeout: u16) -> Result<(), acpi::aml::AmlError> {
        Ok(())
    }

    fn release(&self, _mutex: Handle) {}
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Discover platform hardware from ACPI tables.
///
/// Walks the RSDP at `rsdp_addr` and uses the `acpi` crate for typed table
/// access (MADT, MCFG, SPCR) and its AML interpreter for DSDT platform
/// device discovery.
///
/// # Safety
///
/// `rsdp_addr` must point to a valid ACPI RSDP in physical memory, and all
/// table pointers reachable from it must reside in mapped memory. Controller
/// MMIO of described peripherals is identity mapped and owned by no other
/// CrabEFI driver.
pub unsafe fn discover_platform(rsdp_addr: u64) -> Discovery {
    let mut info = PlatformInfo::new();
    let mut connections = Vec::new();
    let mut mmio = Vec::new();
    let handler = CrabEfiHandler::new();

    // 1. Parse the RSDP → XSDT/RSDT table chain.
    let tables = match unsafe { AcpiTables::from_rsdp(handler.clone(), rsdp_addr as usize) } {
        Ok(t) => t,
        Err(e) => {
            log::error!("ACPI: failed to parse tables: {:?}", e);
            return Discovery {
                info,
                peripherals: Vec::new(),
            };
        }
    };

    // 2. Extract info from individual tables (before AcpiPlatform takes ownership).
    parse_madt(&tables, &mut info);
    parse_mcfg(&tables, &mut info);
    parse_spcr(&tables, &mut info);

    // SBSA coreboot platforms expose coherent, identity-mapped PCI DMA but
    // ACPI MCFG itself carries no DMA translation metadata.
    #[cfg(target_arch = "aarch64")]
    for region in info.ecam_regions.clone() {
        let domain = crabefi::efi::dma::DmaDomain {
            cpu_base: 0,
            device_base: 0,
            size: u64::MAX,
            coherency: crabefi::efi::dma::DmaCoherency::Coherent,
        };
        if info
            .pci_dma_domains
            .push(PciDmaDomain {
                segment: region.segment,
                domain,
            })
            .is_err()
        {
            log::warn!("ACPI: PCI DMA-domain capacity exhausted");
            break;
        }
    }

    // Give the AML handler owned access to every validated MCFG allocation.
    handler.set_ecam_regions(info.ecam_regions());

    // 3. Only build the full AML interpreter when a DSDT or SSDT mentions at
    // least one device ID CrabEFI has a driver for (or a TIS TPM when the TPM2
    // table does not already describe a CRB TPM).
    #[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
    let need_tis_tpm = !unsafe { tpm2_table_has_crb(rsdp_addr) };
    #[cfg(not(all(target_arch = "x86_64", not(feature = "native-only"))))]
    let need_tis_tpm = false;

    if aml_tables_may_contain_supported_device(&tables, &handler, need_tis_tpm) {
        match acpi::platform::AcpiPlatform::new(tables, handler) {
            Ok(platform) => match acpi::aml::Interpreter::new_from_platform(&platform) {
                Ok(interpreter) => {
                    discover_namespace_devices(&interpreter, &mut info, &mut connections, &mut mmio)
                }
                Err(e) => log::warn!("ACPI: AML interpreter init failed: {:?}", e),
            },
            Err(e) => log::warn!("ACPI: platform init failed: {:?}", e),
        }
    } else {
        log::info!("ACPI: no DSDT/SSDT mentions a supported device ID; skipping AML interpreter");
    }

    // --- Log results ---
    log::info!("ACPI platform discovery:");
    if let Some((base, _)) = info.interrupt_controller {
        log::info!("  GICD: {:#x}", base);
    }
    if let Some((base, len)) = info.gicr {
        log::info!("  GICR: {:#x} (len {:#x})", base, len);
    }
    for region in info.ecam_regions() {
        log::info!(
            "  ECAM: segment {} buses {:02x}-{:02x} at {:#x}",
            region.segment,
            region.bus_start,
            region.bus_end,
            region.base
        );
    }
    if let Some(base) = info.uart_base {
        log::info!("  UART: {:#x}", base);
    }
    if !info.dsdt_devices.is_empty() {
        log::info!("  DSDT devices: {}", info.dsdt_devices.len());
        for dev in &info.dsdt_devices {
            if let Some(irq) = dev.irq {
                log::info!(
                    "    {} [{}] mmio={:#x}+{:#x} irq={}",
                    dev.name_str(),
                    dev.hid_str(),
                    dev.mmio_base,
                    dev.mmio_size,
                    irq,
                );
            } else {
                log::info!(
                    "    {} [{}] mmio={:#x}+{:#x}",
                    dev.name_str(),
                    dev.hid_str(),
                    dev.mmio_base,
                    dev.mmio_size,
                );
            }
        }
    }

    // SAFETY: the caller's controller contract.
    let mut peripherals = unsafe { peripherals::adopt(connections) };
    peripherals.append(&mut mmio);
    Discovery { info, peripherals }
}

#[cfg(target_arch = "x86_64")]
use crabefi::acpi::SdtHeader;

#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct TcpaClientTable {
    header: SdtHeader,
    platform_class: U16,
    log_area_minimum_length: U32,
    log_area_start_address: U64,
}

#[cfg(all(target_arch = "x86_64", any(test, not(feature = "native-only"))))]
#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct Tpm2Prefix {
    header: SdtHeader,
    platform_class: U16,
    reserved: U16,
    control_area: U64,
    start_method: U32,
}

#[cfg(all(target_arch = "x86_64", any(test, not(feature = "native-only"))))]
#[repr(C)]
#[derive(FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned)]
struct Tpm2WithLogArea {
    prefix: Tpm2Prefix,
    start_method_parameters: [u8; 12],
    log_area_minimum_length: U32,
    log_area_start_address: U64,
}

/// Locate the first ACPI table with `signature`, returning its address and length.
///
/// # Safety
/// The RSDP, root table, and each referenced SDT header must be readable and
/// identity mapped. The root table must be readable for its advertised length.
#[cfg(target_arch = "x86_64")]
unsafe fn find_table(rsdp_addr: u64, signature: &[u8; 4]) -> Option<(u64, usize)> {
    // SAFETY: the caller keeps the root and referenced headers mapped.
    let root = unsafe { crabefi::acpi::Root::from_rsdp(rsdp_addr) }?;
    let table = root.tables().find(|table| &table.signature == signature)?;
    Some((table.address, table.length))
}

/// ACPI FPDT performance record header (ACPI 6.5, 5.2.24.1).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct PerformanceRecordHeader {
    kind: U16,
    length: u8,
    revision: u8,
}

/// Firmware Basic Boot Performance Pointer Record (FPDT record type 0).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct FbptPointerRecord {
    header: PerformanceRecordHeader,
    reserved: U32,
    fbpt_address: U64,
}

/// Header of the Firmware Basic Boot Performance Table.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct FbptHeader {
    signature: [u8; 4],
    length: U32,
}

/// Firmware Basic Boot Performance Data Record (ACPI 6.5, 5.2.24.7), right
/// after the FBPT header.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct BasicBootRecord {
    header: PerformanceRecordHeader,
    reserved: U32,
    reset_end: U64,
    os_loader_load_image_start: U64,
    os_loader_start_image_start: U64,
    exit_boot_services_entry: U64,
    exit_boot_services_exit: U64,
}

#[cfg(target_arch = "x86_64")]
const BASIC_BOOT_RECORD_TYPE: u16 = 2;

/// The Firmware Basic Boot Performance Table that the FPDT points to, with
/// the bytes it spans. Its basic boot record is checked, so its fields lie at
/// the offsets the timestamp recorder writes.
///
/// `owned(start, length)` must say whether a span lies in memory the
/// producer reserved for tables; the FBPT is only read and returned if so.
///
/// # Safety
/// `rsdp_addr` and the tables it references must be identity mapped.
#[cfg(target_arch = "x86_64")]
pub unsafe fn find_fbpt(rsdp_addr: u64, owned: impl Fn(u64, u64) -> bool) -> Option<u64> {
    let (fpdt, length) = unsafe { find_table(rsdp_addr, b"FPDT") }?;
    let table = unsafe { core::slice::from_raw_parts(fpdt as *const u8, length) };
    let mut records = table.get(size_of::<SdtHeader>()..)?;
    while let Ok((header, _)) = PerformanceRecordHeader::ref_from_prefix(records) {
        let length = usize::from(header.length);
        if length < size_of::<PerformanceRecordHeader>() || length > records.len() {
            return None;
        }
        if header.kind.get() == 0 {
            let (pointer, _) = FbptPointerRecord::ref_from_prefix(&records[..length]).ok()?;
            let fbpt = pointer.fbpt_address.get();
            if fbpt == 0 {
                return None;
            }
            let span = size_of::<FbptHeader>() + size_of::<BasicBootRecord>();
            if !owned(fbpt, span as u64) {
                return None;
            }
            let bytes = unsafe { core::slice::from_raw_parts(fbpt as *const u8, span) };
            let (fbpt_header, rest) = FbptHeader::ref_from_prefix(bytes).ok()?;
            let (record, _) = BasicBootRecord::ref_from_prefix(rest).ok()?;
            let table_length = fbpt_header.length.get() as usize;
            let record_length = usize::from(record.header.length);
            let valid = &fbpt_header.signature == b"FBPT"
                && table_length >= span
                && record.header.kind.get() == BASIC_BOOT_RECORD_TYPE
                && record_length >= size_of::<BasicBootRecord>()
                && size_of::<FbptHeader>() + record_length <= table_length
                && owned(fbpt, table_length as u64);
            return valid.then_some(fbpt);
        }
        records = &records[length..];
    }
    None
}

/// Byte offsets of the basic boot record fields in the FBPT.
#[cfg(target_arch = "x86_64")]
pub mod fbpt_offsets {
    use super::{BasicBootRecord, FbptHeader};
    use core::mem::{offset_of, size_of};

    const RECORD: usize = size_of::<FbptHeader>();
    pub const OS_LOADER_LOAD_IMAGE_START: usize =
        RECORD + offset_of!(BasicBootRecord, os_loader_load_image_start);
    pub const OS_LOADER_START_IMAGE_START: usize =
        RECORD + offset_of!(BasicBootRecord, os_loader_start_image_start);
    pub const EXIT_BOOT_SERVICES_ENTRY: usize =
        RECORD + offset_of!(BasicBootRecord, exit_boot_services_entry);
    pub const EXIT_BOOT_SERVICES_EXIT: usize =
        RECORD + offset_of!(BasicBootRecord, exit_boot_services_exit);
    // timestamps.rs is also compiled alone, so it repeats these offsets.
    const _: () = assert!(
        OS_LOADER_LOAD_IMAGE_START == 24
            && OS_LOADER_START_IMAGE_START == 32
            && EXIT_BOOT_SERVICES_ENTRY == 40
            && EXIT_BOOT_SERVICES_EXIT == 48
    );
}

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
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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
#[cfg(all(target_arch = "x86_64", any(test, not(feature = "native-only"))))]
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
#[cfg(all(target_arch = "x86_64", any(test, not(feature = "native-only"))))]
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

#[cfg(all(target_arch = "x86_64", any(test, not(feature = "native-only"))))]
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
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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

#[cfg(all(target_arch = "x86_64", any(test, not(feature = "native-only"))))]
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

#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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

#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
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

// ---------------------------------------------------------------------------
// MADT — GIC distributor and redistributor (aarch64)
// ---------------------------------------------------------------------------

fn parse_madt(tables: &AcpiTables<CrabEfiHandler>, info: &mut PlatformInfo) {
    use acpi::sdt::madt::{Madt, MadtEntry};

    let Some(madt) = tables.find_table::<Madt>() else {
        return;
    };

    for entry in madt.get().entries() {
        match entry {
            MadtEntry::Gicd(gicd) => {
                let base = gicd.physical_base_address;
                if base != 0 {
                    info.interrupt_controller = Some((base, 0x10000));
                    log::debug!(
                        "ACPI MADT: GICD base={:#x} version={}",
                        base,
                        gicd.gic_version
                    );
                }
            }
            MadtEntry::GicRedistributor(gicr) => {
                let base = gicr.discovery_range_base_address;
                let len = gicr.discovery_range_length as u64;
                if base != 0 {
                    info.gicr = Some((base, len));
                    log::debug!("ACPI MADT: GICR base={:#x} len={:#x}", base, len);
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// MCFG — PCIe ECAM
// ---------------------------------------------------------------------------

fn parse_mcfg(tables: &AcpiTables<CrabEfiHandler>, info: &mut PlatformInfo) {
    use acpi::sdt::mcfg::Mcfg;

    let Some(mcfg) = tables.find_table::<Mcfg>() else {
        return;
    };

    for entry in mcfg.entries() {
        let region = PciEcamRegion {
            base: entry.base_address,
            segment: entry.pci_segment_group,
            bus_start: entry.bus_number_start,
            bus_end: entry.bus_number_end,
        };
        if info.push_ecam_region(region) {
            log::debug!(
                "ACPI MCFG: retained segment {} buses {:02x}-{:02x} at {:#x}",
                region.segment,
                region.bus_start,
                region.bus_end,
                region.base
            );
        } else {
            log::warn!("ACPI MCFG: skipped invalid/overlapping region {:?}", region);
        }
    }
}

// ---------------------------------------------------------------------------
// SPCR — Serial port UART
// ---------------------------------------------------------------------------

fn parse_spcr(tables: &AcpiTables<CrabEfiHandler>, info: &mut PlatformInfo) {
    use acpi::sdt::spcr::Spcr;

    let Some(spcr) = tables.find_table::<Spcr>() else {
        return;
    };

    if let Some(Ok(addr)) = spcr.base_address()
        && addr.address != 0
    {
        info.uart_base = Some(addr.address);
        log::debug!(
            "ACPI SPCR: UART base={:#x} type={:?}",
            addr.address,
            spcr.interface_type(),
        );
    }
}

// ---------------------------------------------------------------------------
// DSDT — platform device discovery via AML interpreter
// ---------------------------------------------------------------------------

/// ACPI `_HID`s used for x86 TIS TPM devices in DSDT/SSDT.
#[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
pub(crate) const TIS_TPM_IDS: &[&str] = &["MSFT0101", "PNP0C31"];

fn tis_tpm_ids() -> &'static [&'static str] {
    #[cfg(all(target_arch = "x86_64", not(feature = "native-only")))]
    {
        TIS_TPM_IDS
    }
    #[cfg(not(all(target_arch = "x86_64", not(feature = "native-only"))))]
    {
        &[]
    }
}

fn is_tis_tpm(ids: &[alloc::string::String]) -> bool {
    let tis = tis_tpm_ids();
    ids.iter().any(|id| tis.contains(&id.as_str()))
}

/// Returns `true` only when `_STA` evaluates cleanly to an integer with
/// present/enabled/functioning bits (`0x0b`) not all set. Evaluation errors
/// fall through so TIS TPM discovery matches pre-existing behavior.
fn is_explicitly_absent(
    interpreter: &acpi::aml::Interpreter<CrabEfiHandler>,
    path: &acpi::aml::namespace::AmlName,
) -> bool {
    use acpi::aml::namespace::AmlName;
    use acpi::aml::object::Object;
    use alloc::vec;
    use core::str::FromStr;

    let Ok(sta_path) = AmlName::from_str("_STA").and_then(|name| name.resolve(path)) else {
        return false;
    };
    matches!(
        interpreter.evaluate_if_present(sta_path, vec![]),
        Ok(Some(sta_obj)) if matches!(&*sta_obj, Object::Integer(sta) if (*sta & 0x0b) != 0x0b)
    )
}

/// Collect paths of `Device` nodes that define `_HID` without cloning the
/// entire AML namespace tree.
fn collect_hid_device_paths(
    interpreter: &acpi::aml::Interpreter<CrabEfiHandler>,
) -> Vec<acpi::aml::namespace::AmlName> {
    use acpi::aml::namespace::{NameSeg, NamespaceLevelKind};

    let Ok(hid_seg) = NameSeg::from_bytes(*b"_HID") else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    let mut ns = interpreter.namespace.lock();
    let result = ns.traverse(|path, level| {
        if level.kind == NamespaceLevelKind::Device && level.values.contains_key(&hid_seg) {
            paths.push(path.clone());
        }
        Ok(true)
    });
    if let Err(e) = result {
        log::warn!("ACPI: namespace traversal error: {:?}", e);
    }
    paths
}

/// Walk the AML namespace and extract platform devices with `_HID` + `_CRS`,
/// the MMIO devices and the connections of I2C devices that a CrabEFI driver
/// supports.
fn discover_namespace_devices(
    interpreter: &acpi::aml::Interpreter<CrabEfiHandler>,
    info: &mut PlatformInfo,
    connections: &mut Vec<peripherals::Connection>,
    mmio: &mut Vec<Peripheral>,
) {
    use acpi::aml::namespace::AmlName;
    use acpi::aml::resource::{
        AddressSpaceResourceType, MemoryRangeDescriptor, Resource, resource_descriptor_list,
    };
    use alloc::vec;
    use core::str::FromStr;

    let Ok(crs_name) = AmlName::from_str("_CRS") else {
        return;
    };

    for path in collect_hid_device_paths(interpreter) {
        let ids = peripherals::ids(interpreter, &path);
        if ids.is_empty() {
            continue;
        }

        let is_i2c = crabefi::peripheral::i2c_supported(ids.iter().map(String::as_str));
        let is_mmio = crabefi::peripheral::mmio_supported(ids.iter().map(String::as_str));
        let is_tpm = is_tis_tpm(&ids);
        if !is_i2c && !is_mmio && !is_tpm {
            continue;
        }

        if is_i2c {
            // `peripherals::connection` checks `_STA`, `_PSC`, `_PR0`, and `_CRS`.
            connections.extend(peripherals::connection(interpreter, &path, ids));
            continue;
        }

        // Honor _STA when it evaluates to an explicit absent/disabled integer.
        // Evaluation errors fall through for TIS TPMs; MMIO peripherals still
        // require `peripherals::present` below.
        if is_explicitly_absent(interpreter, &path) {
            continue;
        }

        // --- _CRS ---
        let Ok(crs_path) = crs_name.resolve(&path) else {
            continue;
        };
        let crs_obj = match interpreter.evaluate_if_present(crs_path, vec![]) {
            Ok(Some(obj)) => obj,
            Ok(None) => continue,
            Err(e) => {
                log::trace!("ACPI: _CRS eval failed for {}: {:?}", path, e);
                continue;
            }
        };

        let resources = match resource_descriptor_list(crs_obj) {
            Ok(r) => r,
            Err(e) => {
                log::trace!("ACPI: resource parse failed for {}: {:?}", path, e);
                continue;
            }
        };

        // Extract first MMIO region and first IRQ.
        let mut mmio_base = 0u64;
        let mut mmio_size = 0u64;
        let mut irq = None;

        for res in &resources {
            match res {
                Resource::MemoryRange(MemoryRangeDescriptor::FixedLocation {
                    base_address,
                    range_length,
                    ..
                }) if mmio_base == 0 && *base_address != 0 && *range_length != 0 => {
                    mmio_base = *base_address as u64;
                    mmio_size = *range_length as u64;
                }
                Resource::AddressSpace(desc)
                    if desc.resource_type == AddressSpaceResourceType::MemoryRange
                        && desc.is_minimum_address_fixed
                        && desc.is_maximum_address_fixed
                        && mmio_base == 0
                        && desc.address_range.0 != 0
                        && desc.length != 0 =>
                {
                    mmio_base = desc.address_range.0;
                    mmio_size = desc.length;
                }
                Resource::Irq(irq_desc) if irq.is_none() => {
                    irq = Some(irq_desc.irq);
                }
                _ => {}
            }
        }

        if mmio_base == 0 || mmio_size == 0 {
            continue;
        }

        // Only store MMIO devices. A full list must not stop the traversal,
        // which also finds I2C devices.
        if is_mmio
            && peripherals::present(interpreter, &path)
            && peripherals::powered(interpreter, &path)
        {
            mmio.push(Peripheral::Mmio(crabefi::peripheral::MmioPeripheral {
                ids: ids.clone(),
                base: mmio_base,
                size: mmio_size,
            }));
        }

        let mut hid_buf = [0u8; 16];
        let hid_bytes = ids[0].as_bytes();
        let hid_len = hid_bytes.len().min(15);
        hid_buf[..hid_len].copy_from_slice(&hid_bytes[..hid_len]);
        let name = extract_device_name(&path);
        let device = DsdtDevice {
            hid: hid_buf,
            hid_len: hid_len as u8,
            name,
            mmio_base,
            mmio_size,
            irq,
        };
        let _ = info.dsdt_devices.push(device);
    }
}

/// Encode a 7-character EISA ID string (e.g., `"PNP0C31"`) into the 4-byte
/// on-disk AML `DWordConst` byte order emitted by `iasl` (big-endian compressed
/// EISA ID, which `decode_eisaid_into` reverses via `swap_bytes`).
fn encode_eisaid(id: &str) -> Option<[u8; 4]> {
    let [c0, c1, c2, h0, h1, h2, h3] = *id.as_bytes() else {
        return None;
    };
    if !c0.is_ascii_uppercase() || !c1.is_ascii_uppercase() || !c2.is_ascii_uppercase() {
        return None;
    }
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        _ => None,
    };
    let be = (((c0 - 0x40) as u32) << 26)
        | (((c1 - 0x40) as u32) << 21)
        | (((c2 - 0x40) as u32) << 16)
        | (hex(h0)? << 12)
        | (hex(h1)? << 8)
        | (hex(h2)? << 4)
        | hex(h3)?;
    Some(be.to_be_bytes())
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    let Some((&first, _)) = needle.split_first() else {
        return true;
    };
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].iter().position(|&b| b == first) {
        let pos = offset + rel;
        if haystack[pos..].starts_with(needle) {
            return true;
        }
        offset = pos + 1;
    }
    false
}

/// Whether raw AML bytecode mentions `id` either as an ASCII string or as a
/// 4-byte `EisaId` integer constant.
fn aml_stream_mentions_id(stream: &[u8], id: &str) -> bool {
    contains_subslice(stream, id.as_bytes())
        || encode_eisaid(id).is_some_and(|eisa| contains_subslice(stream, &eisa))
}

/// Fast zero-allocation pre-scan over the DSDT and all SSDTs: returns `false`
/// when no table contains any supported peripheral or TIS TPM identifier,
/// allowing `discover_platform` to skip constructing the full AML interpreter.
///
/// Assumes firmware emits supported `_HID`/`_CID` values as literal ASCII
/// strings or 4-byte `EisaId` constants rather than computing them at runtime.
fn aml_tables_may_contain_supported_device(
    tables: &AcpiTables<CrabEfiHandler>,
    handler: &CrabEfiHandler,
    include_tis_tpm: bool,
) -> bool {
    let tis_ids: &[&str] = if include_tis_tpm { tis_tpm_ids() } else { &[] };

    let header_len = core::mem::size_of::<acpi::sdt::SdtHeader>();
    tables
        .dsdt()
        .ok()
        .into_iter()
        .chain(tables.ssdts())
        .any(|table| {
            let total_len = table.length as usize;
            if total_len <= header_len || table.phys_address.checked_add(total_len).is_none() {
                return false;
            }
            // SAFETY: coreboot identity maps all ACPI tables for their advertised lengths.
            let mapping = unsafe {
                handler.map_physical_region::<acpi::sdt::SdtHeader>(table.phys_address, total_len)
            };
            // SAFETY: mapping covers `total_len` readable bytes starting at `virtual_start`.
            let stream = unsafe {
                core::slice::from_raw_parts(
                    mapping.virtual_start.as_ptr().cast::<u8>().add(header_len),
                    total_len - header_len,
                )
            };
            crabefi::peripheral::supported_ids()
                .chain(tis_ids.iter().copied())
                .any(|id| aml_stream_mentions_id(stream, id))
        })
}

/// Decode an EISA ID integer (as stored in AML `_HID`) into a 7-char string
/// like `"PNP0D10"`. Returns the number of bytes written.
fn decode_eisaid_into(val: u64, buf: &mut [u8; 16]) -> usize {
    let id = (val as u32).swap_bytes();

    let c0 = ((id >> 26) & 0x1F) as u8 + 0x40;
    let c1 = ((id >> 21) & 0x1F) as u8 + 0x40;
    let c2 = ((id >> 16) & 0x1F) as u8 + 0x40;

    fn hex(v: u8) -> u8 {
        if v < 10 { b'0' + v } else { b'A' + v - 10 }
    }

    if c0.is_ascii_uppercase() && c1.is_ascii_uppercase() && c2.is_ascii_uppercase() {
        buf[0] = c0;
        buf[1] = c1;
        buf[2] = c2;
        buf[3] = hex((id >> 12) as u8 & 0x0F);
        buf[4] = hex((id >> 8) as u8 & 0x0F);
        buf[5] = hex((id >> 4) as u8 & 0x0F);
        buf[6] = hex(id as u8 & 0x0F);
        7
    } else {
        0
    }
}

/// Extract the last NameSeg from an AmlName as a 4-byte device name.
fn extract_device_name(path: &acpi::aml::namespace::AmlName) -> [u8; 4] {
    // AmlName::as_string() gives e.g. `\_SB.COM0`. Take the last 4 chars.
    let s = path.as_string();
    let last_seg = s.rsplit('.').next().unwrap_or(&s);
    // Strip leading backslash if it's a root-level device.
    let last_seg = last_seg.trim_start_matches('\\');
    let bytes = last_seg.as_bytes();
    let mut name = [b'_'; 4];
    let len = bytes.len().min(4);
    name[..len].copy_from_slice(&bytes[..len]);
    name
}
