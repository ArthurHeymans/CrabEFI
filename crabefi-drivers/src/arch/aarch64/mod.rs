//! aarch64 hardware primitives for drivers.

pub mod cache;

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

#[inline]
pub fn halt() {
    unsafe {
        core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
    }
}
