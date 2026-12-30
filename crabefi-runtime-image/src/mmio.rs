//! Register access for the runtime image, which links none of the boot
//! firmware's drivers, and for a platform's flash.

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

/// # Safety
///
/// `address` must be a mapped, 4-byte aligned device register.
#[expect(
    clippy::disallowed_methods,
    reason = "the runtime image's register accessor"
)]
pub unsafe fn read32(address: u64) -> u32 {
    // SAFETY: the caller guarantees a mapped, aligned 32-bit register.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}

/// Write the 32-bit register at `address`.
///
/// # Safety
///
/// `address` must be a mapped, 4-byte aligned device register, and the caller
/// answers for what the write makes the device do.
#[expect(
    clippy::disallowed_methods,
    reason = "the runtime image's register accessor"
)]
pub unsafe fn write32(address: u64, value: u32) {
    // SAFETY: the caller guarantees a mapped, aligned 32-bit register.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}
