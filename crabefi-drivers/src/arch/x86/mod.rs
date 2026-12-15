//! x86 / x86_64 hardware primitives for drivers.

pub mod cache;
pub mod io;
pub mod port_regs;

/// Read the Time Stamp Counter (TSC).
///
/// Returns the current value of the processor's time-stamp counter,
/// which increments at a constant rate (typically the processor's base frequency).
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

/// Miri cannot run inline assembly. Host tests under Miri get a counter that
/// advances on every read, like a running TSC (0.1 ms per read at the default
/// 2 GHz placeholder frequency so timeout loops stay fast under interpretation).
#[cfg(miri)]
pub fn rdtsc() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static TSC: AtomicU64 = AtomicU64::new(0);
    TSC.fetch_add(200_000, Ordering::Relaxed)
}

/// Halt the CPU until the next interrupt.
#[inline]
pub fn halt() {
    // SAFETY: firmware runs at CPL0.
    unsafe { core::arch::asm!("hlt", options(nomem, nostack, preserves_flags)) };
}
