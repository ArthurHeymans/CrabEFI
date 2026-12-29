use super::*;
use crabefi_memmap::{MemoryMap, MemoryRegion, MemoryType, RegionType};
use std::alloc::{Layout, alloc, dealloc};
use std::sync::Mutex;

struct TestMemory {
    base: u64,
    layout: Layout,
    map: Mutex<MemoryMap<16, 16>>,
}

impl TestMemory {
    fn new() -> Self {
        let align = usize::try_from(INITRD_ALIGN).unwrap();
        let layout = Layout::from_size_align(align, align).unwrap();
        // SAFETY: layout has nonzero size and valid alignment.
        let ptr = unsafe { alloc(layout) };
        assert!(!ptr.is_null());
        let base = ptr as u64;
        let mut map = MemoryMap::new();
        map.init_from_platform(&[MemoryRegion {
            base,
            size: layout.size() as u64,
            region_type: RegionType::Ram,
        }]);
        Self {
            base,
            layout,
            map: Mutex::new(map),
        }
    }

    fn range(&self) -> RangeInclusive<u64> {
        self.base..=self.base + self.layout.size() as u64 - 1
    }
}

impl Drop for TestMemory {
    fn drop(&mut self) {
        assert!(self.map.get_mut().unwrap().allocations().is_empty());
        // SAFETY: no reservations survive this arena, and this is its original layout.
        unsafe { dealloc(self.base as *mut u8, self.layout) };
    }
}

// SAFETY: the aligned host arena is exclusively owned by this backend. The
// locked map only allocates disjoint ranges of that arena, and BootPages holds
// a borrow that outlives every access to its reservation.
unsafe impl LinuxMemoryBackend for TestMemory {
    fn populate_e820(&self, params: &mut BootParams) -> Result<usize, E820MapError> {
        params.set_efi_memory_map(self.map.lock().unwrap().descriptors())
    }

    fn claim_address(&self, address: u64, pages: u64) -> bool {
        let last = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| bytes.checked_sub(1))
            .and_then(|offset| address.checked_add(offset));
        last.is_some_and(|last| {
            self.allocate_in_range(pages, address..=last, PAGE_SIZE, Placement::Lowest)
                == Some(address)
        })
    }

    fn allocate_in_range(
        &self,
        pages: u64,
        range: RangeInclusive<u64>,
        alignment: u64,
        placement: Placement,
    ) -> Option<u64> {
        self.map
            .lock()
            .unwrap()
            .allocate_pages_in_range(
                MemoryType::BootServicesData,
                pages,
                range,
                alignment,
                placement,
            )
            .ok()
    }

    unsafe fn free_pages(&self, address: u64, pages: u64) -> bool {
        !self
            .map
            .lock()
            .unwrap()
            .free_pages(address, pages)
            .is_error()
    }
}

#[test]
fn boot_pages_exclude_other_allocations_and_release_on_error() {
    let memory = TestMemory::new();
    let last_page = *memory.range().end() - (PAGE_SIZE - 1);
    let attempt = || -> Result<(), LinuxBootError> {
        let mut params = BootParams::new();
        memory.populate_e820(&mut params)?;
        let mut initrd = BootPages::claim_ram(&memory, &params, last_page, PAGE_SIZE)?;
        assert!(initrd.zeroed_bytes(16).iter().all(|&b| b == 0));
        let dma = BootPages::allocate(
            &memory,
            PAGE_SIZE,
            memory.range(),
            PAGE_SIZE,
            Placement::Highest,
        )?;
        assert_eq!(dma.base, last_page - PAGE_SIZE);
        Err(LinuxBootError::FileRead)
    };
    assert!(matches!(attempt(), Err(LinuxBootError::FileRead)));
    assert!(memory.map.lock().unwrap().allocations().is_empty());
}

#[test]
fn initrd_search_skips_aligned_kernel_workspace() {
    let memory = TestMemory::new();
    let kernel = BootPages::allocate(
        &memory,
        PAGE_SIZE,
        memory.range(),
        INITRD_ALIGN,
        Placement::Lowest,
    )
    .unwrap();
    assert_eq!(kernel.base, memory.base);
    assert_eq!(kernel.base % INITRD_ALIGN, 0);
    assert!(matches!(
        BootPages::allocate(
            &memory,
            PAGE_SIZE,
            memory.range(),
            INITRD_ALIGN,
            Placement::Highest
        ),
        Err(LinuxBootError::NoKernelMemory)
    ));
    let base = kernel.base;
    drop(kernel);
    let initrd = BootPages::allocate(
        &memory,
        PAGE_SIZE,
        memory.range(),
        INITRD_ALIGN,
        Placement::Highest,
    )
    .unwrap();
    assert_eq!(initrd.base, base);
}
