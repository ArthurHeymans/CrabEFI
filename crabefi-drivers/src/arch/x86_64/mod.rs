//! x86_64 hardware primitives for drivers.

pub mod cache;
pub mod io;
pub mod port_regs;

/// Read the Time Stamp Counter (TSC).
#[cfg(not(miri))]
#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(miri)]
pub fn rdtsc() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static TSC: AtomicU64 = AtomicU64::new(0);
    TSC.fetch_add(1_000, Ordering::Relaxed)
}

/// Halt the CPU until the next interrupt.
#[inline]
pub fn halt() {
    x86_64::instructions::hlt();
}
