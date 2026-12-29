use super::sbi;

pub fn system_reset() -> ! {
    sbi::sbi_system_reset(sbi::SRST_COLD_REBOOT, sbi::SRST_REASON_NONE);

    loop {
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

pub fn system_off() -> ! {
    sbi::sbi_system_reset(sbi::SRST_SHUTDOWN, sbi::SRST_REASON_NONE);

    loop {
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack, preserves_flags));
        }
    }
}

pub fn keyboard_controller_reset() {
    sbi::sbi_system_reset(sbi::SRST_COLD_REBOOT, sbi::SRST_REASON_NONE);
}

pub fn triple_fault() -> ! {
    system_reset()
}
