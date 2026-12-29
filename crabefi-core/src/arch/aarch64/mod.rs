pub use crabefi_drivers::arch::aarch64::{
    cache, dsb_sy, halt, isb, read_counter, read_counter_freq,
};
// Without VBAR_EL1 set, any exception during shim/GRUB execution would
// vector to address 0x0 (the firmware's _start), causing infinite loops.
pub mod exceptions;
pub mod ns_switch;
pub mod reset;
pub mod rng;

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
    ((el >> 2) & 0x3) as u8
}
