#[cfg(not(target_arch = "x86"))]
use mem_barrier::{BarrierKind, BarrierType, mem_barrier};

/// Publish CPU writes before transferring ownership to a DMA-capable device.
#[inline]
pub fn publish_to_device() {
    // A locked fence also orders accesses on CPUs without SSE fences.
    #[cfg(target_arch = "x86")]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(not(target_arch = "x86"))]
    mem_barrier(BarrierKind::Dma, BarrierType::Write);
}

/// Consume memory after a DMA-capable device has transferred ownership to the CPU.
#[inline]
pub fn consume_from_device() {
    // A locked fence also orders accesses on CPUs without SSE fences.
    #[cfg(target_arch = "x86")]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(not(target_arch = "x86"))]
    mem_barrier(BarrierKind::Dma, BarrierType::Read);
}

#[inline]
pub fn dma_read() {
    consume_from_device();
}

#[inline]
pub fn dma_write() {
    publish_to_device();
}

/// Order writes before notifying a device through MMIO.
#[inline]
pub fn mmio_write() {
    // A locked fence also orders accesses on CPUs without SSE fences.
    #[cfg(target_arch = "x86")]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(not(target_arch = "x86"))]
    mem_barrier(BarrierKind::Mmio, BarrierType::Write);
}

/// Order both reads and writes across an MMIO handoff (for example,
/// returning consumed completion-queue or event-ring entries to a device).
#[inline]
pub fn mmio_general() {
    // A locked fence also orders accesses on CPUs without SSE fences.
    #[cfg(target_arch = "x86")]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    #[cfg(not(target_arch = "x86"))]
    mem_barrier(BarrierKind::Mmio, BarrierType::General);
}
