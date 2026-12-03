//! aarch64 hardware primitives for drivers.

pub mod cache;

/// Read the current counter value from the ARM Generic Timer.
///
/// Returns the value of `CNTPCT_EL0` (physical counter), which increments
/// at the frequency reported by `CNTFRQ_EL0`.
#[inline]
pub fn read_counter() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "mrs {}, CNTPCT_EL0",
            out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Read the ARM Generic Timer frequency in Hz.
///
/// Returns the value of `CNTFRQ_EL0`, which is set by firmware (TF-A)
/// at boot. Typically 62.5 MHz on QEMU SBSA.
#[inline]
pub fn read_counter_freq() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "mrs {}, CNTFRQ_EL0",
            out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Halt the CPU until the next event (low-power wait).
#[inline]
pub fn halt() {
    unsafe {
        core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
    }
}

/// Data synchronization barrier (full system).
#[inline]
pub fn dsb_sy() {
    unsafe {
        core::arch::asm!("dsb sy", options(nomem, nostack, preserves_flags));
    }
}

/// Instruction synchronization barrier.
#[inline]
pub fn isb() {
    unsafe {
        core::arch::asm!("isb", options(nomem, nostack, preserves_flags));
    }
}
