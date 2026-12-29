//! AArch64 Hardware Random Number Generation
//!
//! On ARMv8.5-A and later, the RNDR system register provides a
//! hardware random number source (FEAT_RNG). On QEMU, this may
//! or may not be available depending on the CPU model.
//!
//! Falls back to SMCCC TRNG (ARM True Random Number Generator)
//! interface via HVC/SMC if RNDR is not available.

use core::sync::atomic::{AtomicU8, Ordering};
use tock_registers::{LocalRegisterCopy, register_bitfields};

register_bitfields![u64, Isar0 [RNDR OFFSET(60) NUMBITS(4) []]];

/// SMCCC TRNG function IDs (Arm DEN0098). Only RND has a 64-bit variant.
const SMCCC_TRNG_VERSION: u32 = 0x8400_0050;
const SMCCC_TRNG_RND64: u32 = 0xC400_0053;

/// RNG method selector (written once during init, read many times).
/// Stored as AtomicU8 to avoid `static mut` unsoundness.
static RNG_METHOD: AtomicU8 = AtomicU8::new(RngMethod::None as u8);

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum RngMethod {
    None = 0,
    Rndr = 1,
    SmcccTrng = 2,
}

impl RngMethod {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Rndr,
            2 => Self::SmcccTrng,
            _ => Self::None,
        }
    }
}

/// Check if RNDR instruction is available via ID_AA64ISAR0_EL1
fn has_rndr() -> bool {
    let isar0: u64;
    unsafe {
        core::arch::asm!(
            "mrs {}, ID_AA64ISAR0_EL1",
            out(reg) isar0,
            options(nomem, nostack, preserves_flags)
        );
    }
    LocalRegisterCopy::new(isar0).is_set(Isar0::RNDR)
}

/// Try to read a random value using the RNDR system register
///
/// Returns `Some(value)` on success, `None` if the entropy source
/// is temporarily exhausted.
fn rndr64() -> Option<u64> {
    for _ in 0..10 {
        let val: u64;
        let nzcv: u64;
        unsafe {
            // RNDR may fail (NZCV.Z set) if entropy is exhausted
            core::arch::asm!(
                "mrs {val}, S3_3_C2_C4_0", // RNDR
                "mrs {nzcv}, NZCV",
                val = out(reg) val,
                nzcv = out(reg) nzcv,
                options(nomem, nostack)
            );
        }
        // Check Zero flag (bit 30 of NZCV)
        if (nzcv & (1 << 30)) == 0 {
            return Some(val);
        }
        core::hint::spin_loop();
    }
    None
}

/// Check if SMCCC TRNG is available (via SMC to EL3 / TF-A)
fn check_smccc_trng() -> bool {
    let ret: u64;
    // SAFETY: SMC follows the SMCCC calling convention: x0 carries the
    // function ID in and the result out, x1-x3 are clobbered as result
    // registers, and the firmware may access memory.
    unsafe {
        core::arch::asm!(
            "smc #0",
            inout("x0") u64::from(SMCCC_TRNG_VERSION) => ret,
            lateout("x1") _,
            lateout("x2") _,
            lateout("x3") _,
        );
    }
    // Version should be >= 1.0 (0x10000); SMCCC returns signed 32-bit in x0.
    i32::try_from(ret).is_ok_and(|version| version >= 0x10000)
}

/// Get random value via SMCCC TRNG (SMC to EL3 / TF-A)
fn smccc_trng_rnd64() -> Option<u64> {
    let ret: u64;
    let val: u64;
    // SAFETY: SMC follows the SMCCC calling convention: x0 carries the
    // function ID in and the status out, x1 carries the requested bit
    // count in, x1-x3 return entropy (the low 64 bits are in x3), and the
    // firmware may access memory.
    unsafe {
        core::arch::asm!(
            "smc #0",
            inout("x0") u64::from(SMCCC_TRNG_RND64) => ret,
            inout("x1") 64u64 => _, // 64 bits requested
            lateout("x2") _,
            lateout("x3") val,
        );
    }
    // SUCCESS = 0
    if ret as i64 == 0 { Some(val) } else { None }
}

/// Initialize RNG support
///
/// Checks for RNDR instruction support and SMCCC TRNG availability.
pub fn init() {
    if has_rndr() {
        // Verify RNDR actually works
        if rndr64().is_some() {
            RNG_METHOD.store(RngMethod::Rndr as u8, Ordering::Release);
            log::info!("RNG: RNDR instruction available (FEAT_RNG)");
            return;
        }
    }

    if check_smccc_trng() {
        RNG_METHOD.store(RngMethod::SmcccTrng as u8, Ordering::Release);
        log::info!("RNG: SMCCC TRNG available");
        return;
    }

    log::warn!("RNG: No hardware RNG available");
}

/// Check if hardware RNG is available and functional
pub fn is_supported() -> bool {
    RngMethod::from_u8(RNG_METHOD.load(Ordering::Acquire)) != RngMethod::None
}

/// Fill a byte buffer with random data
///
/// # Returns
/// `true` if the buffer was filled, `false` if RNG is not available
pub fn fill_random(buffer: &mut [u8]) -> bool {
    let method = RngMethod::from_u8(RNG_METHOD.load(Ordering::Acquire));
    let get_random = match method {
        RngMethod::Rndr => rndr64,
        RngMethod::SmcccTrng => smccc_trng_rnd64,
        RngMethod::None => return false,
    };

    let mut i = 0;
    while i < buffer.len() {
        match get_random() {
            Some(val) => {
                let bytes = val.to_le_bytes();
                let remaining = buffer.len() - i;
                let to_copy = core::cmp::min(remaining, 8);
                buffer[i..i + to_copy].copy_from_slice(&bytes[..to_copy]);
                i += to_copy;
            }
            None => return false,
        }
    }
    true
}
