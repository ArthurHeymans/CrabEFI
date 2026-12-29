use crate::efi::dma::DmaDomain;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::platform::EcamReadWidth;
use crate::platform::PciEcamRegion;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use zerocopy::{
    FromBytes,
    big_endian::{U32, U64},
};

pub const MAX_DSDT_DEVICES: usize = 16;

#[derive(Clone, Copy)]
pub struct DsdtDevice {
    pub hid: [u8; 16],
    pub hid_len: u8,
    pub name: [u8; 4],
    pub mmio_base: u64,
    pub mmio_size: u64,
    pub irq: Option<u32>,
}

impl DsdtDevice {
    pub const fn empty() -> Self {
        Self {
            hid: [0; 16],
            hid_len: 0,
            name: [0; 4],
            mmio_base: 0,
            mmio_size: 0,
            irq: None,
        }
    }

    pub fn hid_str(&self) -> &str {
        core::str::from_utf8(&self.hid[..self.hid_len as usize]).unwrap_or("")
    }

    pub fn name_str(&self) -> &str {
        // ACPI pads short names with `_`.
        let end = self
            .name
            .iter()
            .rposition(|&b| b != b'_' && b != 0)
            .map_or(0, |i| i + 1);
        core::str::from_utf8(&self.name[..end]).unwrap_or("????")
    }
}

impl Default for DsdtDevice {
    fn default() -> Self {
        Self::empty()
    }
}

impl core::fmt::Debug for DsdtDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DsdtDevice")
            .field("name", &self.name_str())
            .field("hid", &self.hid_str())
            .field(
                "mmio",
                &format_args!("{:#x}+{:#x}", self.mmio_base, self.mmio_size),
            )
            .field("irq", &self.irq)
            .finish()
    }
}

pub const MAX_ECAM_REGIONS: usize = 8;
pub const MAX_PCI_WINDOWS: usize = 24;
pub const MAX_PCI_DMA_DOMAINS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PciWindowKind {
    Pio,
    Mmio32,
    Mmio64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciWindow {
    pub segment: u16,
    pub kind: PciWindowKind,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDmaDomain {
    pub segment: u16,
    pub domain: DmaDomain,
}

#[derive(Debug, Default, Clone)]
pub struct PlatformInfo {
    pub ecam_regions: heapless::Vec<PciEcamRegion, MAX_ECAM_REGIONS>,
    pub pci_windows: heapless::Vec<PciWindow, MAX_PCI_WINDOWS>,
    pub pci_dma_domains: heapless::Vec<PciDmaDomain, MAX_PCI_DMA_DOMAINS>,
    pub interrupt_controller: Option<(u64, u64)>,
    pub gicr: Option<(u64, u64)>,
    pub uart_base: Option<u64>,
    pub dsdt_devices: heapless::Vec<DsdtDevice, MAX_DSDT_DEVICES>,
}

impl PlatformInfo {
    pub const fn new() -> Self {
        Self {
            ecam_regions: heapless::Vec::new(),
            pci_windows: heapless::Vec::new(),
            pci_dma_domains: heapless::Vec::new(),
            interrupt_controller: None,
            gicr: None,
            uart_base: None,
            dsdt_devices: heapless::Vec::new(),
        }
    }

    pub fn ecam_regions(&self) -> &[PciEcamRegion] {
        self.ecam_regions.as_slice()
    }

    pub fn push_ecam_region(&mut self, region: PciEcamRegion) -> bool {
        if !region.is_valid()
            || self.ecam_regions().iter().any(|current| {
                current.segment == region.segment
                    && current.bus_start <= region.bus_end
                    && region.bus_start <= current.bus_end
            })
        {
            return false;
        }
        self.ecam_regions.push(region).is_ok()
    }

    pub fn pci_dma_domain(&self, segment: u16) -> Option<DmaDomain> {
        self.pci_dma_domains
            .iter()
            .find(|entry| entry.segment == segment)
            .map(|entry| entry.domain)
    }

    pub fn find_device(&self, hid: &str) -> Option<&DsdtDevice> {
        self.dsdt_devices.iter().find(|h| h.hid_str() == hid)
    }
}

/// # Safety
///
/// On AArch64 and RISC-V, a nonzero `fdt_addr` with `fdt_size >= 40` must
/// point to a readable FDT blob of at least `fdt_size` bytes.
pub unsafe fn parse(fdt_addr: u64, fdt_size: u32) -> Option<PlatformInfo> {
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    {
        if fdt_addr == 0 || fdt_size < 40 {
            return None;
        }
        // SAFETY: the caller guarantees the extent is readable.
        let blob = unsafe { core::slice::from_raw_parts(fdt_addr as *const u8, fdt_size as usize) };
        parse_blob(blob)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    {
        let _ = (fdt_addr, fdt_size);
        None
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn parse_blob(blob: &[u8]) -> Option<PlatformInfo> {
    let dt = match fdt::Fdt::new(blob) {
        Ok(dt) => dt,
        Err(e) => {
            log::error!("FDT: parse error: {:?}", e);
            return None;
        }
    };

    let mut info = PlatformInfo::default();

    extract_pcie(&dt, &mut info);
    extract_interrupt_controller(&dt, &mut info);
    extract_uart(&dt, &mut info);

    log::info!("FDT parsed:");
    for region in info.ecam_regions() {
        log::info!(
            "  ECAM: segment {} buses {:02x}-{:02x} at {:#x}",
            region.segment,
            region.bus_start,
            region.bus_end,
            region.base
        );
    }
    for dma in &info.pci_dma_domains {
        log::info!("  PCI segment {} DMA: {:?}", dma.segment, dma.domain);
    }
    for window in &info.pci_windows {
        log::info!(
            "  PCI segment {} {:?}: {:#x} size {:#x}",
            window.segment,
            window.kind,
            window.base,
            window.size
        );
    }
    if let Some((base, size)) = info.interrupt_controller {
        log::info!("  Interrupt controller: {:#x} size {:#x}", base, size);
    }
    if let Some((base, size)) = info.gicr {
        log::info!("  GICR: {:#x} size {:#x}", base, size);
    }
    if let Some(base) = info.uart_base {
        log::info!("  UART: {:#x}", base);
    }

    Some(info)
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn extract_pcie(dt: &fdt::Fdt, info: &mut PlatformInfo) {
    for node in dt.all_nodes().filter(|node| {
        node.compatible().is_some_and(|compatible| {
            compatible
                .all()
                .any(|value| value == "pci-host-ecam-generic")
        })
    }) {
        let segment = match node.property("linux,pci-domain") {
            None => 0,
            Some(property) => {
                let Some(segment) = (property.value.len() == 4)
                    .then(|| property.as_usize())
                    .flatten()
                    .and_then(|value| u16::try_from(value).ok())
                else {
                    log::warn!("FDT PCI: host {} has malformed linux,pci-domain", node.name);
                    continue;
                };
                segment
            }
        };

        let bus_range = match node.property("bus-range") {
            None => {
                log::warn!("FDT PCI: host {} has no bus-range; skipped", node.name);
                None
            }
            Some(property) => {
                let bytes = property.value;
                if bytes.len() != 8 {
                    None
                } else {
                    let start = u32::from_be_bytes(bytes[0..4].try_into().expect("four bytes"));
                    let end = u32::from_be_bytes(bytes[4..8].try_into().expect("four bytes"));
                    (start <= end && end <= u8::MAX as u32).then_some((start as u8, end as u8))
                }
            }
        };
        let Some((bus_start, bus_end)) = bus_range else {
            log::warn!("FDT PCI: malformed bus-range; ECAM region skipped");
            continue;
        };

        let Some(mut regs) = node.reg() else {
            log::warn!("FDT PCI: host {} has no ECAM reg", node.name);
            continue;
        };
        let Some(reg) = regs.next() else {
            continue;
        };
        if regs.next().is_some() {
            log::warn!(
                "FDT PCI: host {} has ambiguous multiple reg entries",
                node.name
            );
            continue;
        }
        let Some(declared_size) = reg.size.map(|size| size as u64) else {
            log::warn!("FDT PCI: host {} ECAM reg has no size", node.name);
            continue;
        };
        let region = PciEcamRegion {
            base: reg.starting_address as u64,
            segment,
            bus_start,
            bus_end,
            // The "pci-host-ecam-generic" binding is for compliant bridges.
            read_width: EcamReadWidth::Native,
        };
        if !region
            .byte_len()
            .is_some_and(|required| declared_size >= required)
            || !info.push_ecam_region(region)
        {
            log::warn!(
                "FDT PCI: invalid ECAM base/range/size ({:?}, size={:#x})",
                region,
                declared_size
            );
            continue;
        }
        log::debug!("FDT PCI: retained ECAM region {:?}", region);

        let child_ac = node.property("#address-cells").and_then(|p| p.as_usize());
        let child_sc = node.property("#size-cells").and_then(|p| p.as_usize());
        let parent_ac = dt
            .root()
            .property("#address-cells")
            .and_then(|p| p.as_usize());
        // Per Devicetree spec §2.3.9, an empty `dma-ranges` property denotes
        // 1:1 identity translation, so treat it the same as an omitted window.
        if let Some(dma_ranges) = node.property("dma-ranges").filter(|p| !p.value.is_empty()) {
            let data = dma_ranges.value;
            let shape = child_ac
                .zip(parent_ac)
                .zip(child_sc)
                .filter(|((child, parent), size)| {
                    *child == 3 && (1..=2).contains(parent) && (1..=2).contains(size)
                });
            if let Some(((_, parent), size_cells)) = shape {
                if let Some(PciRange {
                    kind,
                    device_base,
                    cpu_base,
                    size,
                }) = PciRange::parse(data, parent, size_cells)
                {
                    let domain = DmaDomain {
                        cpu_base,
                        device_base,
                        size,
                        coherency: if node.property("dma-coherent").is_some() {
                            crate::efi::dma::DmaCoherency::Coherent
                        } else {
                            crate::efi::dma::DmaCoherency::NonCoherent
                        },
                    };
                    if (kind == 0x02 || kind == 0x03)
                        && size != 0
                        && cpu_base.checked_add(size).is_some()
                        && device_base.checked_add(size).is_some()
                        && info
                            .pci_dma_domains
                            .push(PciDmaDomain { segment, domain })
                            .is_ok()
                    {
                        log::debug!("FDT PCI: retained DMA domain {:?}", domain);
                    } else {
                        log::warn!("FDT PCI: invalid DMA domain for host {}", node.name);
                    }
                } else {
                    log::warn!("FDT PCI: dma-ranges must contain exactly one complete window");
                }
            } else {
                log::warn!(
                    "FDT PCI: unsupported dma-ranges cell shape for host {}",
                    node.name
                );
            }
        } else if node.property("dma-coherent").is_some() {
            let domain = DmaDomain {
                cpu_base: 0,
                device_base: 0,
                size: u64::MAX,
                coherency: crate::efi::dma::DmaCoherency::Coherent,
            };
            if info
                .pci_dma_domains
                .push(PciDmaDomain { segment, domain })
                .is_ok()
            {
                log::debug!("FDT PCI: retained coherent identity DMA domain");
            } else {
                log::warn!("FDT PCI: DMA-domain capacity exhausted");
            }
        } else {
            log::warn!(
                "FDT PCI: host {} has no dma-ranges; PCI DMA disabled",
                node.name
            );
        }

        if let Some(ranges_raw) = node.property("ranges") {
            let data = ranges_raw.value;
            let Some(child_ac) = node.property("#address-cells").and_then(|p| p.as_usize()) else {
                log::warn!("FDT PCI: host {} has no #address-cells", node.name);
                continue;
            };
            let Some(child_sc) = node.property("#size-cells").and_then(|p| p.as_usize()) else {
                log::warn!("FDT PCI: host {} has no #size-cells", node.name);
                continue;
            };
            let Some(parent_ac) = dt
                .root()
                .property("#address-cells")
                .and_then(|p| p.as_usize())
            else {
                log::warn!("FDT PCI: root has no #address-cells");
                continue;
            };
            if child_ac != 3 || !(1..=2).contains(&child_sc) || !(1..=2).contains(&parent_ac) {
                log::warn!(
                    "FDT PCI: unsupported ranges cell shape for host {}",
                    node.name
                );
                continue;
            }
            let Some(entry_bytes) = (child_ac + parent_ac + child_sc).checked_mul(4) else {
                continue;
            };
            if entry_bytes == 0 || !data.len().is_multiple_of(entry_bytes) {
                log::warn!("FDT PCI: malformed ranges length for host {}", node.name);
                continue;
            }

            for entry in data.chunks_exact(entry_bytes) {
                let Some(range) = PciRange::parse(entry, parent_ac, child_sc) else {
                    continue;
                };
                let kind = match range.kind {
                    0x01 => PciWindowKind::Pio,
                    0x02 => PciWindowKind::Mmio32,
                    0x03 => PciWindowKind::Mmio64,
                    _ => continue,
                };
                let PciRange { cpu_base, size, .. } = range;
                if size == 0 || cpu_base.checked_add(size).is_none() {
                    log::warn!("FDT PCI: invalid {:?} window for host {}", kind, node.name);
                    continue;
                }
                if info
                    .pci_windows
                    .push(PciWindow {
                        segment,
                        kind,
                        base: cpu_base,
                        size,
                    })
                    .is_err()
                {
                    log::warn!("FDT PCI: address-window capacity exhausted");
                    break;
                }
            }
        }
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn extract_interrupt_controller(dt: &fdt::Fdt, info: &mut PlatformInfo) {
    let controller = dt.all_nodes().find(|n| {
        n.compatible().is_some_and(|c| {
            c.all().any(|s| {
                s.contains("arm,gic")
                    || (s.starts_with("arm,cortex") && s.ends_with("-gic"))
                    || s.contains("riscv,plic")
                    || s.contains("sifive,plic")
            })
        })
    });

    let node = match controller {
        Some(n) => n,
        None => return,
    };

    if let Some(mut regs) = node.reg() {
        // First register range: GIC distributor or PLIC.
        if let Some(primary) = regs.next() {
            info.interrupt_controller = Some((
                primary.starting_address as u64,
                primary.size.unwrap_or(0) as u64,
            ));
        }
        // Second reg entry: GICR (GICv3) or GICC (GICv2)
        if let Some(gicr) = regs.next() {
            info.gicr = Some((gicr.starting_address as u64, gicr.size.unwrap_or(0) as u64));
        }
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn extract_uart(dt: &fdt::Fdt, info: &mut PlatformInfo) {
    let uart_node = dt.all_nodes().find(|n| {
        n.compatible().is_some_and(|c| {
            c.all().any(|s| {
                s.contains("pl011") || s.contains("ns16550") || s == "uart8250" || s == "8250"
            })
        })
    });

    if let Some(node) = uart_node
        && let Some(mut regs) = node.reg()
        && let Some(reg) = regs.next()
    {
        info.uart_base = Some(reg.starting_address as u64);
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
struct PciRange {
    kind: u32,
    device_base: u64,
    cpu_base: u64,
    size: u64,
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
impl PciRange {
    fn parse(bytes: &[u8], parent_cells: usize, size_cells: usize) -> Option<Self> {
        // A PCI child address is three cells: flags followed by a 64-bit base.
        let (flags, tail) = U32::read_from_prefix(bytes).ok()?;
        let (device_base, tail) = U64::read_from_prefix(tail).ok()?;
        let (cpu_base, tail) = take_cells(tail, parent_cells)?;
        let (size, tail) = take_cells(tail, size_cells)?;
        tail.is_empty().then_some(Self {
            kind: (flags.get() >> 24) & 0x03,
            device_base: device_base.get(),
            cpu_base,
            size,
        })
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
fn take_cells(bytes: &[u8], count: usize) -> Option<(u64, &[u8])> {
    match count {
        1 => U32::read_from_prefix(bytes)
            .ok()
            .map(|(value, tail)| (u64::from(value.get()), tail)),
        2 => U64::read_from_prefix(bytes)
            .ok()
            .map(|(value, tail)| (value.get(), tail)),
        _ => None,
    }
}
