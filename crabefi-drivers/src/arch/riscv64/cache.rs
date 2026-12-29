use crate::arch::{DmaCacheOperation, DmaSyncError};

/// Reject non-coherent device ownership without a cache-block mechanism.
#[inline]
pub fn sync_for_device(
    _addr: u64,
    _size: usize,
    _operation: DmaCacheOperation,
) -> Result<(), DmaSyncError> {
    Err(DmaSyncError::Unsupported)
}

/// Reject non-coherent CPU ownership without a cache-block mechanism.
#[inline]
pub fn sync_for_cpu(
    _addr: u64,
    _size: usize,
    _operation: DmaCacheOperation,
) -> Result<(), DmaSyncError> {
    Err(DmaSyncError::Unsupported)
}

#[inline]
pub fn flush_cache_range(_addr: u64, _size: usize) {
    crate::barrier::publish_to_device();
}

#[inline]
pub fn invalidate_cache_range(_addr: u64, _size: usize) {
    crate::barrier::consume_from_device();
}

/// Instruction fence — ensure subsequent instruction fetches see completed stores.
#[inline]
pub fn fence_i() {
    unsafe {
        core::arch::asm!("fence.i", options(nostack, preserves_flags));
    }
}

/// Synchronize instruction fetch with freshly written code on this hart.
///
/// `fence.i` is the architecturally required operation. As with the DMA
/// paths above, a non-coherent data cache would additionally need Zicbom
/// cleans, which are not discovered yet; coherent implementations (QEMU
/// virt included) are fully covered by the fence.
#[inline]
pub fn sync_instruction_cache(_addr: u64, _size: usize) {
    fence_i();
}
