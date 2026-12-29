//! On SBSA platforms, system reset is performed via PSCI (Power State
//! Coordination Interface). TF-A handles the PSCI call at EL3.
//!
//! PSCI function IDs (from PSCI specification):
//!   - SYSTEM_RESET: 0x8400_0009 (SMC32) / 0xC400_0009 (SMC64)
//!   - SYSTEM_OFF:   0x8400_0008 (SMC32) / 0xC400_0008 (SMC64)

const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;

const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;

/// At EL2, HVC does not reach EL3 and can take an undefined-instruction
/// exception, so it cannot be used to probe for a conduit. Use SMC directly
/// there. Retain the existing HVC-first path for EL1 under a hypervisor.
fn psci_request(function: u32) {
    let current_el: u64;
    unsafe {
        core::arch::asm!("mrs {}, CurrentEL", out(reg) current_el,
            options(nomem, nostack, preserves_flags));
        if current_el == 4 {
            core::arch::asm!(
                "hvc #0",
                inout("x0") u64::from(function) => _,
                clobber_abi("C"),
                options(nostack)
            );
        }
        core::arch::asm!(
            "smc #0",
            inout("x0") u64::from(function) => _,
            clobber_abi("C"),
            options(nostack)
        );
    }
}

pub fn system_reset() -> ! {
    psci_request(PSCI_SYSTEM_RESET);

    loop {
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
        }
    }
}

pub fn keyboard_controller_reset() {
    psci_request(PSCI_SYSTEM_RESET);
}

pub fn triple_fault() -> ! {
    system_reset()
}

pub fn system_off() -> ! {
    psci_request(PSCI_SYSTEM_OFF);

    loop {
        unsafe {
            core::arch::asm!("wfe", options(nomem, nostack, preserves_flags));
        }
    }
}
