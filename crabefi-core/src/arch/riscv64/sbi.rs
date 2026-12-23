//! RISC-V Supervisor Binary Interface (SBI) call wrappers
//!
//! SBI provides the interface between S-mode (where CrabEFI runs) and
//! M-mode (OpenSBI). Calls are made via `ecall` with:
//!   - a7 = extension ID (EID)
//!   - a6 = function ID (FID)
//!   - a0..a5 = arguments
//!   - Returns: a0 = error code, a1 = value

/// SBI return value from an ecall.
#[derive(Debug, Clone, Copy)]
pub struct SbiRet {
    /// Error code: 0 = success, negative = error.
    pub error: i64,
    /// Return value (meaning depends on the call).
    pub value: i64,
}

impl SbiRet {
    /// Check if the SBI call succeeded.
    pub fn is_ok(self) -> bool {
        self.error == 0
    }
}

// ============================================================================
// SBI Extension ID
// ============================================================================

/// System Reset extension (extension "SRST" = 0x53525354).
pub const SBI_EXT_SRST: u64 = 0x53525354;

// ============================================================================
// Low-level ecall
// ============================================================================

/// Perform a raw SBI ecall with up to 3 arguments.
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

// ============================================================================
// System Reset extension (SRST)
// ============================================================================

/// SRST reset types.
pub const SRST_SHUTDOWN: u64 = 0;
pub const SRST_COLD_REBOOT: u64 = 1;
pub const SRST_WARM_REBOOT: u64 = 2;

/// SRST reset reasons.
pub const SRST_REASON_NONE: u64 = 0;
pub const SRST_REASON_SYSTEM_FAILURE: u64 = 1;

/// Request a system reset via SBI SRST extension.
///
/// `reset_type`: 0=shutdown, 1=cold_reboot, 2=warm_reboot
/// `reason`: 0=no_reason, 1=system_failure
pub fn sbi_system_reset(reset_type: u64, reason: u64) -> SbiRet {
    sbi_call(SBI_EXT_SRST, 0, reset_type, reason, 0)
}
