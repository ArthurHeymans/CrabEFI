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
