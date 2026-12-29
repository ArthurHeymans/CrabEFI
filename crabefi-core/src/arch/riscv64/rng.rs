//! RISC-V does not have a standard RNG instruction in the base ISA.
//! The Zkr extension adds `seed` CSR (0x015) but it is optional and
//! not commonly available in QEMU.

pub fn init() {
    log::warn!("RNG: No hardware RNG available on RISC-V (Zkr not probed)");
}

pub fn is_supported() -> bool {
    false
}

pub fn fill_random(_buffer: &mut [u8]) -> bool {
    false
}
