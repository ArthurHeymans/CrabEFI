/// Log directly to QEMU's UART, including after ExitBootServices.
pub fn serial(text: &str) {
    text.bytes().for_each(serial_byte);
}

pub fn serial_byte(byte: u8) {
    unsafe {
        let mut ready: u8;
        loop {
            core::arch::asm!("in al, dx", in("dx") 0x3fdu16, out("al") ready, options(nomem, nostack));
            if ready & 0x20 != 0 {
                break;
            }
        }
        core::arch::asm!("out dx, al", in("dx") 0x3f8u16, in("al") byte, options(nomem, nostack));
    }
}

/// Terminate QEMU through its debug-exit device; markers determine success.
pub fn exit() -> ! {
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") 0xf4u16, in("eax") 0x10u32, options(nomem, nostack));
    }
    loop {
        core::hint::spin_loop();
    }
}
