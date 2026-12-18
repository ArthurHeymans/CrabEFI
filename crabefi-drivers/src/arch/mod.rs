//! Architecture-specific hardware primitives (cache maintenance, port I/O, counters).

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod x86;
#[cfg(target_arch = "x86_64")]
pub use x86 as x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::halt;
#[cfg(target_arch = "riscv64")]
pub use riscv64::halt;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub use x86::halt;

/// Cache operation required for a non-coherent DMA ownership transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaCacheOperation {
    /// Write dirty CPU cache lines back to the point of coherency.
    Clean,
    /// Discard CPU cache lines so subsequent loads observe device writes.
    Invalidate,
    /// Write back and discard cache lines for bidirectional ownership.
    CleanInvalidate,
}

/// Architecture DMA synchronization failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaSyncError {
    /// The architecture has no discovered cache-maintenance mechanism.
    Unsupported,
    /// The requested range overflowed while being aligned.
    InvalidRange,
}

/// Compatibility cache synchronization before existing DMA submission paths.
#[inline]
pub fn flush_cache_range(addr: u64, size: usize) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    x86::cache::flush_cache_range(addr, size);
    #[cfg(target_arch = "aarch64")]
    aarch64::cache::flush_cache_range(addr, size);
    #[cfg(target_arch = "riscv64")]
    riscv64::cache::flush_cache_range(addr, size);
}

/// Compatibility cache synchronization after existing DMA completion paths.
#[inline]
pub fn invalidate_cache_range(addr: u64, size: usize) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    x86::cache::invalidate_cache_range(addr, size);
    #[cfg(target_arch = "aarch64")]
    aarch64::cache::invalidate_cache_range(addr, size);
    #[cfg(target_arch = "riscv64")]
    riscv64::cache::invalidate_cache_range(addr, size);
}

/// Minimum data-cache line size for non-coherent DMA alignment checks.
///
/// Architectures without per-line cache maintenance return `1`.
#[inline]
pub fn dma_cache_line_size() -> usize {
    #[cfg(target_arch = "aarch64")]
    return aarch64::cache::data_cache_line_size();
    #[cfg(not(target_arch = "aarch64"))]
    return 1;
}

/// Perform non-coherent cache maintenance before device ownership.
#[inline]
pub fn dma_cache_for_device(
    addr: u64,
    size: usize,
    operation: DmaCacheOperation,
) -> Result<(), DmaSyncError> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    return x86::cache::sync_for_device(addr, size, operation);
    #[cfg(target_arch = "aarch64")]
    return aarch64::cache::sync_for_device(addr, size, operation);
    #[cfg(target_arch = "riscv64")]
    return riscv64::cache::sync_for_device(addr, size, operation);
}

/// Make freshly written code executable.
#[inline]
pub fn sync_instruction_cache(addr: u64, size: usize) {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    x86::cache::sync_instruction_cache(addr, size);
    #[cfg(target_arch = "aarch64")]
    aarch64::cache::sync_instruction_cache(addr, size);
    #[cfg(target_arch = "riscv64")]
    riscv64::cache::sync_instruction_cache(addr, size);
}

/// Perform non-coherent cache maintenance after CPU ownership resumes.
#[inline]
pub fn dma_cache_for_cpu(
    addr: u64,
    size: usize,
    operation: DmaCacheOperation,
) -> Result<(), DmaSyncError> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    return x86::cache::sync_for_cpu(addr, size, operation);
    #[cfg(target_arch = "aarch64")]
    return aarch64::cache::sync_for_cpu(addr, size, operation);
    #[cfg(target_arch = "riscv64")]
    return riscv64::cache::sync_for_cpu(addr, size, operation);
}
