//! Select the payload entry at build time.
//!
//! Default builds retain coreboot's 32-bit protected-mode entry. The `entry64`
//! feature selects a separate long-mode entry for u-root/LinuxBoot. Exactly one
//! entry is linked; there is no runtime mode detection or fallback.

use crate::boot_memory::MappedMemory;
use core::ops::Range;
use crabefi::cell::StaticMut;

#[cfg(not(feature = "entry64"))]
#[path = "entry32.rs"]
mod selected;
#[cfg(feature = "entry64")]
#[path = "entry64.rs"]
mod selected;

#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [u64; 512],
}

impl PageTable {
    pub const fn empty() -> Self {
        PageTable { entries: [0; 512] }
    }
}

/// Both entries map the low 64 GiB with 2 MiB pages before entering Rust,
/// one page directory per GiB. [`extend_identity_map`] covers the rest.
const BOOT_MAP_GIB: usize = 64;
/// One PDPT page maps 512 GiB; together they bound the identity map at 4 TiB.
const PDPT_PAGES: usize = 8;
const GIB: u64 = 1 << 30;

// Keep the active paging structures outside BSS.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".page_tables")]
static PML4: StaticMut<PageTable> = StaticMut::new(PageTable::empty());

#[unsafe(no_mangle)]
#[unsafe(link_section = ".page_tables")]
static PDPT: StaticMut<[PageTable; PDPT_PAGES]> =
    StaticMut::new([const { PageTable::empty() }; PDPT_PAGES]);

#[unsafe(no_mangle)]
#[unsafe(link_section = ".page_tables")]
static PD: StaticMut<[PageTable; BOOT_MAP_GIB]> =
    StaticMut::new([const { PageTable::empty() }; BOOT_MAP_GIB]);

/// Identity map all memory below `end`, as edk2's DXE IPL builds its map:
/// 1 GiB pages where the CPU has them, otherwise 2 MiB pages in page
/// directories taken from the top of RAM below 64 GiB. Unlike edk2 it maps to
/// the end of the memory map, not the whole physical address width. The map
/// stops short of `end` only at that width, at 4 TiB, or when no RAM below
/// 64 GiB can hold the directories.
///
/// Call once, from `rust_main`, before anything uses memory above 64 GiB.
pub(crate) fn extend_identity_map(
    memory: &[crate::memory::MemoryRegion],
    end: u64,
) -> MappedMemory {
    use core::arch::x86_64::__cpuid;
    use x86_64::structures::paging::PageTableFlags as Flags;
    /// CPUID.80000001h:EDX, 1 GiB pages.
    const PDPE1GB: u32 = 1 << 26;
    /// CPUID.80000008h:EAX[7:0], physical address bits.
    const PHYSICAL_BITS: u32 = 0xff;
    let table = Flags::PRESENT | Flags::WRITABLE;
    let huge = table | Flags::HUGE_PAGE;

    let boot_end = BOOT_MAP_GIB as u64 * GIB;
    let boot_map = MappedMemory {
        end: boot_end,
        page_tables: None,
    };
    let max = __cpuid(0x8000_0000).eax;
    let page_1g = max >= 0x8000_0001 && __cpuid(0x8000_0001).edx & PDPE1GB != 0;
    let physical_bits = if max >= 0x8000_0008 {
        __cpuid(0x8000_0008).eax & PHYSICAL_BITS
    } else {
        36
    };
    let limit = (1u64 << physical_bits.min(52))
        .min(PDPT_PAGES as u64 * 512 * GIB)
        .min(end.div_ceil(GIB).saturating_mul(GIB));
    if limit <= boot_end {
        return boot_map;
    }
    let directories = if page_1g {
        None
    } else {
        let bytes = (limit - boot_end) / GIB * size_of::<PageTable>() as u64;
        let Some(directories) = low_ram_for_tables(memory, bytes) else {
            log::warn!("No RAM below {boot_end:#x} for 2 MiB page directories");
            return boot_map;
        };
        Some(directories)
    };
    let last_slot = (limit - 1) / (512 * GIB);
    // SAFETY: rust_main runs single threaded. These tables, and the directory
    // RAM nothing has used yet, are identity mapped and written only here and
    // by the entry code before it.
    unsafe {
        let pdpts = &mut *PDPT.get();
        // Fill the new leaves before linking them. PML4[0] is live and
        // already points at PDPT[0], whose entries above 64 GiB were empty.
        for gib in BOOT_MAP_GIB as u64..limit / GIB {
            let pdpt = &mut pdpts[(gib / 512) as usize];
            pdpt.entries[(gib % 512) as usize] = match &directories {
                None => (gib * GIB) | huge.bits(),
                Some(directories) => {
                    let pd = directories.start + (gib - BOOT_MAP_GIB as u64) * 4096;
                    let entries = &mut (*(pd as *mut PageTable)).entries;
                    for (page, entry) in entries.iter_mut().enumerate() {
                        *entry = (gib * GIB + page as u64 * (2 << 20)) | huge.bits();
                    }
                    pd | table.bits()
                }
            };
        }
        let pml4 = &mut (*PML4.get()).entries;
        for slot in 1..=last_slot as usize {
            pml4[slot] = &raw const pdpts[slot] as u64 | table.bits();
        }
        // The new entries were not present, so no stale translation exists;
        // reloading CR3 is cheap insurance for paging-structure caches.
        crabefi::arch::x86_64::write_cr3(crabefi::arch::x86_64::read_cr3());
    }
    log::info!(
        "Identity map extended to {limit:#x} with {} pages",
        if page_1g { "1 GiB" } else { "2 MiB" }
    );
    MappedMemory {
        end: limit,
        page_tables: directories,
    }
}

/// `bytes` of page-aligned RAM below 64 GiB, as high as possible and clear
/// of the payload image. Before the allocator exists, all other published
/// RAM is unused.
fn low_ram_for_tables(memory: &[crate::memory::MemoryRegion], bytes: u64) -> Option<Range<u64>> {
    unsafe extern "C" {
        static __boot_code_start: u8;
        static _mm_comm_end: u8;
    }
    let image = &raw const __boot_code_start as u64..&raw const _mm_comm_end as u64;
    let boot_end = BOOT_MAP_GIB as u64 * GIB;
    memory
        .iter()
        .filter(|region| region.region_type == crate::memory::MemoryType::Ram)
        .filter_map(|region| {
            let top = region.start.saturating_add(region.size).min(boot_end) & !0xfff;
            let base = top.checked_sub(bytes)?;
            (base >= region.start.max(1 << 20) && (base >= image.end || top <= image.start))
                .then_some(base..top)
        })
        .max_by_key(|range| range.start)
}

// Only the long-mode entry accepts a caller already using five-level paging.
#[cfg(feature = "entry64")]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".page_tables")]
static PML5: StaticMut<PageTable> = StaticMut::new(PageTable::empty());
