//! AArch64 architecture support
//!
//! This module contains code specific to the AArch64 (ARM64) architecture,
//! including exception handling and hardware primitives.

pub use crabefi_drivers::arch::aarch64::{
    cache, dsb_sy, halt, isb, read_counter, read_counter_freq,
};
// Exception vectors are always available — even when CrabEFI is a library,
// it needs to install exception handlers before running UEFI applications.
// Without VBAR_EL1 set, any exception during shim/GRUB execution would
// vector to address 0x0 (the firmware's _start), causing infinite loops.
pub mod exceptions;
pub mod ns_switch;
pub mod reset;
pub mod rng;

use tock_registers::{LocalRegisterCopy, register_bitfields};

register_bitfields![u64, CurrentEl [EL OFFSET(2) NUMBITS(2) []]];

/// Read the current exception level (0-3)
#[inline]
pub fn current_el() -> u8 {
    let el: u64;
    unsafe {
        core::arch::asm!(
            "mrs {}, CurrentEL",
            out(reg) el,
            options(nomem, nostack, preserves_flags)
        );
    }
    LocalRegisterCopy::new(el)
        .read(CurrentEl::EL)
        .try_into()
        .expect("CurrentEL is a two-bit field")
}
