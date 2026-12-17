//! Device register access for the runtime image.
//!
//! The image links nothing from the boot firmware's drivers, so the few
//! register accesses it makes go through these functions: one volatile
//! access of the stated width per call.

/// Read the byte register at `address`.
///
/// # Safety
///
/// `address` must be a mapped device register readable with a byte access.
#[cfg(all(feature = "mm", target_arch = "x86_64", target_os = "none"))]
#[expect(
    clippy::disallowed_methods,
    reason = "the runtime image's register accessor"
)]
pub unsafe fn read8(address: u64) -> u8 {
    // SAFETY: the caller guarantees a mapped byte register.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}

/// Write the byte register at `address`.
///
/// # Safety
///
/// `address` must be a mapped device register writable with a byte access.
#[cfg(all(feature = "mm", target_arch = "x86_64", target_os = "none"))]
#[expect(
    clippy::disallowed_methods,
    reason = "the runtime image's register accessor"
)]
pub unsafe fn write8(address: u64, value: u8) {
    // SAFETY: the caller guarantees a mapped byte register.
    unsafe { core::ptr::write_volatile(address as *mut u8, value) }
}

/// Read the 32-bit register at `address`.
///
/// # Safety
///
/// `address` must be a mapped, 4-byte aligned device register.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
#[expect(
    clippy::disallowed_methods,
    reason = "the runtime image's register accessor"
)]
pub unsafe fn read32(address: u64) -> u32 {
    // SAFETY: the caller guarantees a mapped, aligned 32-bit register.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
