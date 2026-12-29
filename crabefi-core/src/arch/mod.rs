#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::reset;
#[cfg(target_arch = "x86_64")]
pub use x86_64::rng;

#[cfg(target_arch = "aarch64")]
pub use aarch64::reset;
#[cfg(target_arch = "aarch64")]
pub use aarch64::rng;

#[cfg(target_arch = "riscv64")]
pub use riscv64::reset;
#[cfg(target_arch = "riscv64")]
pub use riscv64::rng;

pub use crabefi_drivers::arch::{
    DmaCacheOperation, DmaSyncError, dma_cache_for_cpu, dma_cache_for_device, flush_cache_range,
    halt, invalidate_cache_range, sync_instruction_cache,
};
