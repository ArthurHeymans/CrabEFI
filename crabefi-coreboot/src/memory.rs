#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum MemoryType {
    Ram = 1,
    Reserved = 2,
    AcpiReclaimable = 3,
    AcpiNvs = 4,
    Unusable = 5,
    Table = 16,
}

impl TryFrom<u32> for MemoryType {
    type Error = u32;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(MemoryType::Ram),
            2 => Ok(MemoryType::Reserved),
            3 => Ok(MemoryType::AcpiReclaimable),
            4 => Ok(MemoryType::AcpiNvs),
            5 => Ok(MemoryType::Unusable),
            16 => Ok(MemoryType::Table),
            other => Err(other),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct MemoryRegion {
    pub start: u64,
    pub size: u64,
    pub region_type: MemoryType,
}
