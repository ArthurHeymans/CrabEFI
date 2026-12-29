#[derive(Debug, Clone, Copy)]
pub struct MemoryRegion {
    pub base: u64,
    pub size: u64,
    pub region_type: RegionType,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegionType {
    Ram,
    Reserved,
    AcpiReclaimable,
    AcpiNvs,
    Mmio,
    BootServicesData,
}
