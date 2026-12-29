use core::arch::global_asm;

use crate::cell::StaticMut;

#[repr(C, align(16))]
struct ExcStack([u8; 4096]);

#[unsafe(no_mangle)]
#[used]
#[unsafe(link_section = ".bss.exc_stack")]
static EXC_STACK: StaticMut<ExcStack> = StaticMut::new(ExcStack([0u8; 4096]));

global_asm!(
    r#"
.global _exc_stack_top
.set _exc_stack_top, EXC_STACK + 4096
"#
);

// ARM requires the vector table to be 2 KiB aligned; each slot is 128 bytes.
global_asm!(
    r#"
.section .vectors, "ax"
.balign 0x800

.global exception_vectors
exception_vectors:

.balign 0x80
    b       exc_handle_sync
.balign 0x80
    b       exc_handle_irq
.balign 0x80
    b       exc_handle_fiq
.balign 0x80
    b       exc_handle_serror

.balign 0x80
    b       exc_handle_sync
.balign 0x80
    b       exc_handle_irq
.balign 0x80
    b       exc_handle_fiq
.balign 0x80
    b       exc_handle_serror

.balign 0x80
    b       exc_handle_sync
.balign 0x80
    b       exc_handle_irq
.balign 0x80
    b       exc_handle_fiq
.balign 0x80
    b       exc_handle_serror

.balign 0x80
    b       exc_handle_sync
.balign 0x80
    b       exc_handle_irq
.balign 0x80
    b       exc_handle_fiq
.balign 0x80
    b       exc_handle_serror

exc_handle_sync:
    mov     x4, #0
    b       exc_collect

exc_handle_irq:
    mov     x4, #1
    b       exc_collect

exc_handle_fiq:
    mov     x4, #2
    b       exc_collect

exc_handle_serror:
    mov     x4, #3
    b       exc_collect

exc_collect:
    mov     x3, sp

    adrp    x9, _exc_stack_top
    add     x9, x9, :lo12:_exc_stack_top
    mov     sp, x9

    mrs     x9, CurrentEL
    ubfx    x9, x9, #2, #2          // EL field = bits [3:2]
    cmp     x9, #2
    b.ge    1f

    mrs     x0, ESR_EL1
    mrs     x1, ELR_EL1
    mrs     x2, FAR_EL1
    b       exception_rust_handler

1:
    mrs     x0, ESR_EL2
    mrs     x1, ELR_EL2
    mrs     x2, FAR_EL2
    b       exception_rust_handler
"#
);

/// # Safety
///
/// Must only be called from the `exc_collect` assembly stub above. The caller
/// has already switched SP to `EXC_STACK`, so a valid Rust stack is available.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn exception_rust_handler(
    esr: u64,
    elr: u64,
    far: u64,
    sp: u64,
    exc_type: u64,
) -> ! {
    let name = match exc_type {
        0 => "Sync",
        1 => "IRQ",
        2 => "FIQ",
        3 => "SError",
        _ => "Unknown",
    };
    let ec = (esr >> 26) & 0x3f;

    crate::drivers::serial::write_fmt(format_args!(
        "\r\n*** EXCEPTION ({name}) \
         ESR={esr:#018x} ELR={elr:#018x} FAR={far:#018x} \
         SP={sp:#018x} EC={ec:#x}\r\n"
    ));

    loop {
        // SAFETY: wfe is side-effect-free with respect to memory.
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// # Safety
///
/// Must be called at EL2.
#[cfg(feature = "platform-entry")]
#[inline]
pub unsafe fn install_exception_vectors() {
    unsafe extern "C" {
        static exception_vectors: u8;
    }
    unsafe {
        let vbar = &exception_vectors as *const u8 as u64;
        core::arch::asm!(
            "msr VBAR_EL2, {}",
            "isb",
            in(reg) vbar,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// # Safety
///
/// The exception vector table must be linked into the binary (the `.vectors`
/// section from the `global_asm!` above).  `_exc_stack_top` must be defined.
pub unsafe fn install_exception_vectors_auto() {
    unsafe extern "C" {
        static exception_vectors: u8;
    }
    unsafe {
        let vbar = &exception_vectors as *const u8 as u64;
        let current_el: u64;
        core::arch::asm!(
            "mrs {}, CurrentEL",
            out(reg) current_el,
            options(nomem, nostack, preserves_flags)
        );
        let el = (current_el >> 2) & 0x3;
        if el >= 2 {
            core::arch::asm!(
                "msr VBAR_EL2, {}",
                "isb",
                in(reg) vbar,
                options(nomem, nostack, preserves_flags)
            );
        } else {
            core::arch::asm!(
                "msr VBAR_EL1, {}",
                "isb",
                in(reg) vbar,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}
