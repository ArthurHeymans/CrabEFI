use core::arch::asm;

/// # Safety
///
/// Port I/O can have side effects on hardware. The caller must ensure
/// the port address is valid and appropriate for the intended operation.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    // SAFETY: The caller guarantees that reading this port is valid.
    let value;
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags))
    };
    value
}

/// # Safety
///
/// Port I/O can have side effects on hardware. The caller must ensure
/// the port address is valid and appropriate for the intended operation.
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: The caller guarantees that writing this port is valid.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags))
    };
}

/// # Safety
///
/// Port I/O can have side effects on hardware. The caller must ensure
/// the port address is valid and appropriate for the intended operation.
#[inline]
pub unsafe fn inw(port: u16) -> u16 {
    // SAFETY: The caller guarantees that reading this port is valid.
    let value;
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags))
    };
    value
}

/// # Safety
///
/// Port I/O can have side effects on hardware. The caller must ensure
/// the port address is valid and appropriate for the intended operation.
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    // SAFETY: The caller guarantees that writing this port is valid.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags))
    };
}

/// # Safety
///
/// Port I/O can have side effects on hardware. The caller must ensure
/// the port address is valid and appropriate for the intended operation.
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    // SAFETY: The caller guarantees that reading this port is valid.
    let value;
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags))
    };
    value
}

/// # Safety
///
/// Port I/O can have side effects on hardware. The caller must ensure
/// the port address is valid and appropriate for the intended operation.
#[inline]
pub unsafe fn outl(port: u16, value: u32) {
    // SAFETY: The caller guarantees that writing this port is valid.
    unsafe {
        asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags))
    };
}
