//! SBI provides the interface between S-mode (where CrabEFI runs) and
//! M-mode (OpenSBI). Calls are made via `ecall` with:
//!   - a7 = extension ID (EID)
//!   - a6 = function ID (FID)
//!   - a0..a5 = arguments
//!   - Returns: a0 = error code, a1 = value

#[derive(Debug, Clone, Copy)]
pub struct SbiRet {
    pub error: i64,
    pub value: i64,
}

impl SbiRet {
    pub fn is_ok(self) -> bool {
        self.error == 0
    }
}

pub const SBI_EXT_SRST: u64 = 0x53525354;

#[inline]
pub fn sbi_call(eid: u64, fid: u64, a0: u64, a1: u64, a2: u64) -> SbiRet {
    let error: i64;
    let value: i64;
    // SAFETY: ecall is the defined SBI calling convention. The register
    // clobber list matches the SBI spec (a0-a1 are return, a2-a5 clobbered).
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0 as i64 => error,
            inlateout("a1") a1 as i64 => value,
            in("a2") a2,
            in("a6") fid,
            in("a7") eid,
            options(nostack)
        );
    }
    SbiRet { error, value }
}

pub const SRST_SHUTDOWN: u64 = 0;
pub const SRST_COLD_REBOOT: u64 = 1;
pub const SRST_WARM_REBOOT: u64 = 2;

pub const SRST_REASON_NONE: u64 = 0;
pub const SRST_REASON_SYSTEM_FAILURE: u64 = 1;

pub fn sbi_system_reset(reset_type: u64, reason: u64) -> SbiRet {
    sbi_call(SBI_EXT_SRST, 0, reset_type, reason, 0)
}
