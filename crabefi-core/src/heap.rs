use core::sync::atomic::{AtomicBool, Ordering};

use linked_list_allocator::LockedHeap;

const HEAP_SIZE: usize = 4 * 1024 * 1024;

const PAGE_SIZE: usize = 4096;

const HEAP_PAGES: u64 = (HEAP_SIZE / PAGE_SIZE) as u64;

static HEAP_INITIALIZED: AtomicBool = AtomicBool::new(false);

#[cfg_attr(
    all(feature = "global-allocator", target_os = "none"),
    global_allocator
)]
pub static ALLOCATOR: LockedHeap = LockedHeap::empty();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapInitError {
    AlreadyInitialized,
    PageAllocation(r_efi::efi::Status),
}

impl core::fmt::Display for HeapInitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HeapInitError::AlreadyInitialized => {
                write!(f, "global allocator is already initialized")
            }
            HeapInitError::PageAllocation(status) => {
                write!(f, "failed to allocate heap memory: {status:?}")
            }
        }
    }
}

pub fn init() -> Result<(), HeapInitError> {
    use crate::efi::allocator::{AllocateType, MemoryType, allocate_pages};

    if HEAP_INITIALIZED.swap(true, Ordering::AcqRel) {
        return Err(HeapInitError::AlreadyInitialized);
    }

    let mut heap_addr = 0;
    let status = allocate_pages(
        AllocateType::AllocateAnyPages,
        MemoryType::BootServicesData,
        HEAP_PAGES,
        &mut heap_addr,
    );
    if status != r_efi::efi::Status::SUCCESS {
        HEAP_INITIALIZED.store(false, Ordering::Release);
        return Err(HeapInitError::PageAllocation(status));
    }

    // SAFETY: `heap_addr` is a newly allocated, page-aligned BootServicesData
    // range, and this is the sole initialization guarded by HEAP_INITIALIZED.
    unsafe {
        ALLOCATOR.lock().init(heap_addr as *mut u8, HEAP_SIZE);
    }

    log::info!(
        "Global allocator initialized: heap at {:#x}, size {} KB",
        heap_addr,
        HEAP_SIZE / 1024
    );
    Ok(())
}

pub(crate) struct HeapReady(());

pub(crate) fn ensure(state: &mut crate::platform::HeapInit) -> HeapReady {
    use crate::platform::HeapInit;

    if *state == HeapInit::Managed {
        init().unwrap_or_else(|e| panic!("Failed to initialize heap allocator: {e}"));
        *state = HeapInit::PreInitialized;
    }
    assert!(is_initialized(), "the platform did not initialize the heap");
    HeapReady(())
}

pub fn is_initialized() -> bool {
    HEAP_INITIALIZED.load(Ordering::Acquire)
}

pub fn stats() -> (usize, usize) {
    let heap = ALLOCATOR.lock();
    (heap.used(), heap.size())
}
