//! riscv64 hardware primitives for drivers.

pub mod cache;

/// Read the monotonic time counter (`rdtime` / `time` CSR).
///
/// In S-mode the `time` CSR is a read-only shadow of `mtime`.
/// The frequency is reported in the FDT at `/cpus/timebase-frequency`
/// (typically 10 MHz on QEMU virt).
#[inline]
pub fn read_counter() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!(
            "rdtime {}",
            out(reg) value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Halt the CPU until the next interrupt (low-power wait).
#[inline]
pub fn halt() {
    unsafe {
        core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
    }
}
