use crate::{memory, memory_map};
use crabefi::handoff::MAX_MEMORY_REGIONS;

pub(crate) const EMPTY_MAP: [crabefi::MemoryRegion; MAX_MEMORY_REGIONS] = [crabefi::MemoryRegion {
    base: 0,
    size: 0,
    region_type: crabefi::MemoryType::Reserved,
}; MAX_MEMORY_REGIONS];

impl memory_map::Region for crabefi::MemoryRegion {
    type Kind = crabefi::MemoryType;

    fn base(self) -> u64 {
        self.base
    }

    fn size(self) -> u64 {
        self.size
    }

    fn kind(self) -> Self::Kind {
        self.region_type
    }

    fn from_parts(base: u64, size: u64, region_type: Self::Kind) -> Self {
        Self {
            base,
            size,
            region_type,
        }
    }
}

#[derive(Clone)]
pub(crate) struct MappedMemory {
    pub(crate) end: u64,
    pub(crate) page_tables: Option<core::ops::Range<u64>>,
}

#[cfg(not(target_arch = "x86_64"))]
impl MappedMemory {
    pub(crate) const ALL: Self = Self {
        end: u64::MAX,
        page_tables: None,
    };
}

pub(crate) fn in_table_memory(map: &[memory::MemoryRegion], start: u64, length: u64) -> bool {
    let Some(end) = start.checked_add(length) else {
        return false;
    };
    map.iter().any(|region| {
        matches!(
            region.region_type,
            memory::MemoryType::Reserved | memory::MemoryType::Table
        ) && start >= region.start
            && end <= region.start.saturating_add(region.size)
    })
}

fn convert_memory_region(region: &memory::MemoryRegion) -> crabefi::MemoryRegion {
    let region_type = match region.region_type {
        memory::MemoryType::Ram => crabefi::MemoryType::Ram,
        memory::MemoryType::Reserved => crabefi::MemoryType::Reserved,
        memory::MemoryType::AcpiReclaimable => crabefi::MemoryType::AcpiReclaimable,
        memory::MemoryType::AcpiNvs => crabefi::MemoryType::AcpiNvs,
        _ => crabefi::MemoryType::Reserved,
    };
    crabefi::MemoryRegion {
        base: region.start,
        size: region.size,
        region_type,
    }
}

fn convert_memory_map(
    cb_map: &[memory::MemoryRegion],
    mapped: &MappedMemory,
    out: &mut [crabefi::MemoryRegion; MAX_MEMORY_REGIONS],
) -> usize {
    let mut count = 0;
    let mut push = |region: crabefi::MemoryRegion| {
        if region.size == 0 {
            return;
        }
        if count >= MAX_MEMORY_REGIONS {
            log::warn!(
                "Memory map has more than {} regions; dropping {:#x}+{:#x}",
                MAX_MEMORY_REGIONS,
                region.base,
                region.size
            );
            return;
        }
        out[count] = region;
        count += 1;
    };
    for region in cb_map {
        let mut converted = convert_memory_region(region);
        if converted.region_type != crabefi::MemoryType::Ram {
            push(converted);
            continue;
        }
        let end = converted.base.saturating_add(converted.size);
        if end > mapped.end {
            log::warn!(
                "RAM {:#x}..{:#x} is above the identity map; not publishing it",
                converted.base.max(mapped.end),
                end
            );
            converted.size = mapped.end.saturating_sub(converted.base);
        }
        let end = converted.base + converted.size;
        match &mapped.page_tables {
            Some(tables) if converted.base <= tables.start && tables.end <= end => {
                let part = |base: u64, end: u64, region_type| crabefi::MemoryRegion {
                    base,
                    size: end - base,
                    region_type,
                };
                push(part(converted.base, tables.start, crabefi::MemoryType::Ram));
                push(part(
                    tables.start,
                    tables.end,
                    crabefi::MemoryType::BootServicesData,
                ));
                push(part(tables.end, end, crabefi::MemoryType::Ram));
            }
            _ => push(converted),
        }
    }
    count
}

pub(crate) fn platform_map<'a>(
    cb_map: &[memory::MemoryRegion],
    mapped: &MappedMemory,
    framebuffer: Option<crabefi::FramebufferConfig>,
    out: &'a mut [crabefi::MemoryRegion; MAX_MEMORY_REGIONS],
) -> &'a [crabefi::MemoryRegion] {
    let region_count = convert_memory_map(cb_map, mapped, out);
    let region_count = match framebuffer {
        Some(framebuffer) => {
            match memory_map::overlay_framebuffer_region(
                out,
                region_count,
                framebuffer.physical_address,
                framebuffer.size(),
                crabefi::MemoryType::Mmio,
            ) {
                Ok(count) => {
                    log::info!(
                        "Reported framebuffer MMIO region at {:#x} ({} bytes)",
                        framebuffer.physical_address,
                        framebuffer.size()
                    );
                    count
                }
                Err(error) => panic!("Framebuffer MMIO overlay rejected: {error:?}"),
            }
        }
        None => region_count,
    };
    &out[..region_count]
}
