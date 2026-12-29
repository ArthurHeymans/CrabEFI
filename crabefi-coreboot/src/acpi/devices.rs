use acpi::{AcpiTables, Handle, Handler, PciAddress, PhysicalMapping};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr::NonNull;
use crabefi::drivers::pci::access::{EcamAccess, PciAccess};
#[cfg(target_arch = "aarch64")]
use crabefi::fdt::PciDmaDomain;
use crabefi::fdt::{DsdtDevice, PlatformInfo};
use crabefi::peripheral::Peripheral;
use crabefi::platform::{EcamReadWidth, PciEcamRegion};

mod connections;
mod peripherals;
#[cfg(test)]
mod tests;

pub struct Discovery {
    pub info: PlatformInfo,
    pub peripherals: Vec<Peripheral>,
}

#[derive(Clone, Default)]
struct CrabEfiHandler {
    ecam: Option<Rc<EcamAccess>>,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the acpi crate's Handler is the accessor: AML picks address and width"
)]
impl Handler for CrabEfiHandler {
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

    fn unmap_physical_region<T>(_region: &PhysicalMapping<Self, T>) {}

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

    fn read_pci_u8(&self, address: PciAddress, offset: u16) -> u8 {
        self.ecam
            .as_ref()
            .and_then(|ecam| ecam.try_read8(address, offset).ok())
            .unwrap_or(u8::MAX)
    }
    fn read_pci_u16(&self, address: PciAddress, offset: u16) -> u16 {
        self.ecam
            .as_ref()
            .and_then(|ecam| ecam.try_read16(address, offset).ok())
            .unwrap_or(u16::MAX)
    }
    fn read_pci_u32(&self, address: PciAddress, offset: u16) -> u32 {
        self.ecam
            .as_ref()
            .and_then(|ecam| ecam.try_read32(address, offset).ok())
            .unwrap_or(u32::MAX)
    }
    fn write_pci_u8(&self, address: PciAddress, offset: u16, value: u8) {
        if let Some(ecam) = &self.ecam {
            let _ = ecam.try_write8(address, offset, value);
        }
    }
    fn write_pci_u16(&self, address: PciAddress, offset: u16, value: u16) {
        if let Some(ecam) = &self.ecam {
            let _ = ecam.try_write16(address, offset, value);
        }
    }
    fn write_pci_u32(&self, address: PciAddress, offset: u16, value: u32) {
        if let Some(ecam) = &self.ecam {
            let _ = ecam.try_write32(address, offset, value);
        }
    }

    fn nanos_since_boot(&self) -> u64 {
        let cnt = crabefi::time::read_counter();
        let freq = crabefi::time::counter_frequency();
        if freq == 0 {
            return 0;
        }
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

    fn create_mutex(&self) -> Handle {
        Handle(0)
    }

    fn acquire(&self, _mutex: Handle, _timeout: u16) -> Result<(), acpi::aml::AmlError> {
        Ok(())
    }

    fn release(&self, _mutex: Handle) {}
}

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
    let tables =
        match unsafe { AcpiTables::from_rsdp(CrabEfiHandler::default(), rsdp_addr as usize) } {
            Ok(t) => t,
            Err(e) => {
                log::error!("ACPI: failed to parse tables: {:?}", e);
                return Discovery {
                    info,
                    peripherals: Vec::new(),
                };
            }
        };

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

    let handler = CrabEfiHandler {
        ecam: EcamAccess::new(info.ecam_regions()).map(Rc::new),
    };

    // SAFETY: the caller's table contract.
    let need_tis_tpm = unsafe { need_tis_tpm(rsdp_addr) };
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

/// MCFG cannot say that a bridge departs from the specification, so go by the
/// SoC its OEM fields name, as Linux does.
fn ecam_read_width(oem_id: &[u8; 6], oem_table_id: &[u8; 8]) -> EcamReadWidth {
    match (oem_id, oem_table_id) {
        (b"Ampere", b"Altra   ") => EcamReadWidth::Dword,
        _ => EcamReadWidth::Native,
    }
}

fn parse_mcfg(tables: &AcpiTables<CrabEfiHandler>, info: &mut PlatformInfo) {
    use acpi::sdt::mcfg::Mcfg;

    let Some(mcfg) = tables.find_table::<Mcfg>() else {
        return;
    };

    let read_width = ecam_read_width(&mcfg.header.oem_id, &mcfg.header.oem_table_id);
    for entry in mcfg.entries() {
        let region = PciEcamRegion {
            base: entry.base_address,
            segment: entry.pci_segment_group,
            bus_start: entry.bus_number_start,
            bus_end: entry.bus_number_end,
            read_width,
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

#[cfg(all(target_arch = "x86_64", feature = "firmware"))]
use super::tpm::TIS_TPM_IDS;
#[cfg(not(all(target_arch = "x86_64", feature = "firmware")))]
const TIS_TPM_IDS: &[&str] = &[];

/// # Safety
/// `rsdp_addr` and the tables it references must be identity mapped.
unsafe fn need_tis_tpm(rsdp_addr: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", feature = "firmware"))]
    // SAFETY: the caller's contract.
    return !unsafe { super::tpm::tpm2_table_has_crb(rsdp_addr) };
    #[cfg(not(all(target_arch = "x86_64", feature = "firmware")))]
    {
        let _ = rsdp_addr;
        false
    }
}

fn is_tis_tpm(ids: &[alloc::string::String]) -> bool {
    ids.iter().any(|id| TIS_TPM_IDS.contains(&id.as_str()))
}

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
            connections.extend(peripherals::connection(interpreter, &path, ids));
            continue;
        }

        if is_explicitly_absent(interpreter, &path) {
            continue;
        }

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

fn aml_stream_mentions_id(stream: &[u8], id: &str) -> bool {
    contains_subslice(stream, id.as_bytes())
        || encode_eisaid(id).is_some_and(|eisa| contains_subslice(stream, &eisa))
}

fn aml_tables_may_contain_supported_device(
    tables: &AcpiTables<CrabEfiHandler>,
    handler: &CrabEfiHandler,
    include_tis_tpm: bool,
) -> bool {
    let tis_ids: &[&str] = if include_tis_tpm { TIS_TPM_IDS } else { &[] };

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

fn extract_device_name(path: &acpi::aml::namespace::AmlName) -> [u8; 4] {
    let s = path.as_string();
    let last_seg = s.rsplit('.').next().unwrap_or(&s);
    let last_seg = last_seg.trim_start_matches('\\');
    let bytes = last_seg.as_bytes();
    let mut name = [b'_'; 4];
    let len = bytes.len().min(4);
    name[..len].copy_from_slice(&bytes[..len]);
    name
}
