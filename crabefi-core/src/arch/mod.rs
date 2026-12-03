//! Architecture-specific code
//!
//! This module provides arch-agnostic re-exports for functionality that
//! has different implementations per architecture. Code outside `arch/`
//! should use these re-exports rather than referencing a specific arch
//! module directly.

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

// Exercise the architecture-independent trampoline encoding checks on the
// host too; actual AArch64 execution remains compiled only for that target.
#[cfg(all(test, not(target_arch = "aarch64")))]
#[path = "aarch64/ns_switch.rs"]
mod ns_switch_encoding_tests;

#[cfg(target_arch = "riscv64")]
pub mod riscv64;

// Arch-agnostic re-exports
#[cfg(target_arch = "x86_64")]
pub use x86_64::halt;
#[cfg(target_arch = "x86_64")]
pub use x86_64::reset;
#[cfg(target_arch = "x86_64")]
pub use x86_64::rng;

#[cfg(target_arch = "aarch64")]
pub use aarch64::halt;
#[cfg(target_arch = "aarch64")]
pub use aarch64::reset;
#[cfg(target_arch = "aarch64")]
pub use aarch64::rng;

#[cfg(target_arch = "riscv64")]
pub use riscv64::halt;
#[cfg(target_arch = "riscv64")]
pub use riscv64::reset;
#[cfg(target_arch = "riscv64")]
pub use riscv64::rng;

pub use crabefi_drivers::arch::{
    DmaCacheOperation, DmaSyncError, dma_cache_for_cpu, dma_cache_for_device, flush_cache_range,
    invalidate_cache_range, sync_instruction_cache,
};
