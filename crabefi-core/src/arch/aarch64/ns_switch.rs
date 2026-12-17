//! Explicit fstart Secure-EL1 to Non-Secure-EL1 transition.
//!
//! This is a platform-specific service, NOT part of PSCI. Generic
//! ExitBootServices must never invoke it based on PSCI_VERSION: ordinary
//! TF-A can report the same version and coreboot already enters NS-EL2.
//! A platform owning the matching EL3 handler may request the transition
//! explicitly from its own handoff hook.

/// RAM template for fstart's vendor-specific SMCCC function 0xC200_0000.
const TRAMPOLINE_CODE: [u32; 5] = [
    0xA9BF_7FFE, // stp x30, xzr, [sp, #-16]!
    0xD2B8_4000, // mov x0, #0xC200, lsl #16
    0xD400_0003, // smc #0
    0xA8C1_7FFE, // ldp x30, xzr, [sp], #16
    0xD65F_03C0, // ret
];

static TRAMPOLINE_BUF: crate::cell::StaticMut<[u32; 5]> = crate::cell::StaticMut::new([0; 5]);

/// Request the fstart-specific transition, only with a known matching EL3 ABI.
///
/// Returns without issuing an SMC outside EL1. There is intentionally no
/// PSCI_VERSION probe: it cannot identify the vendor handler or security state.
///
/// # Safety
/// The caller must own/verify the fstart EL3 service for 0xC200_0000 and run
/// at Secure EL1. The buffer, stack, caller and continuation must remain
/// accessible/executable after the security-state change. The handler must
/// preserve AAPCS64 callee-saved registers and execution must be exclusive.
/// Ordinary coreboot/TF-A platforms must NOT call this helper.
pub unsafe fn install_ns_trampoline() {
    let current_el: u64;
    // SAFETY: read-only architectural register at the current EL.
    unsafe {
        core::arch::asm!("mrs {}, CurrentEL", out(reg) current_el,
            options(nomem, nostack, preserves_flags));
    }
    if current_el != 4 {
        return;
    }

    // SAFETY: caller provides exclusive execution and guarantees this RAM and
    // continuation are accessible on both sides of the platform transition.
    unsafe {
        let buf = TRAMPOLINE_BUF.get().cast::<u32>();
        for (index, instruction) in TRAMPOLINE_CODE.iter().copied().enumerate() {
            core::ptr::write_volatile(buf.add(index), instruction);
        }
        super::cache::sync_instruction_cache(buf as u64, core::mem::size_of_val(&TRAMPOLINE_CODE));
        // A real ABI call accounts for LR/caller-saved registers, memory and
        // stack effects. The old inline BLR incorrectly claimed nomem/nostack
        // and did not declare LR as clobbered.
        let trampoline: unsafe extern "C" fn() = core::mem::transmute(buf);
        trampoline();
    }
}
