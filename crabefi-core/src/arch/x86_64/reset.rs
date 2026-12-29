use super::io;
use x86_64::VirtAddr;
use x86_64::instructions::tables::lidt;
use x86_64::structures::DescriptorTablePointer;

pub fn keyboard_controller_reset() {
    unsafe {
        for _ in 0..1000 {
            let status = io::inb(0x64);
            if status & 0x02 == 0 {
                break;
            }
        }
        io::outb(0x64, 0xFE);
    }
}

pub fn triple_fault() -> ! {
    let null_idt = DescriptorTablePointer {
        limit: 0,
        base: VirtAddr::zero(),
    };

    // SAFETY: Installing an invalid IDT is deliberate here to force a reset.
    unsafe {
        lidt(&null_idt);
        core::arch::asm!("int3", options(noreturn));
    }
}
