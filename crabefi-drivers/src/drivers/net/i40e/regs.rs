//! Intel 700-series (X710 / XL710 / XXV710 / X722) MMIO register definitions.
//!
//! Offsets and bitfields follow the Intel XL710 / X710 datasheet and Linux
//! `drivers/net/ethernet/intel/i40e/i40e_register.h`.

use tock_registers::interfaces::{Readable, Writeable};
use tock_registers::registers::ReadWrite;

/// Minimum MMIO window for BAR0 (covers up to `PFQF_HLUT(127)` at `0x243F80`).
pub const MIN_MMIO_SIZE: usize = 0x25_0000;

// ---- Admin Queue (PF) ----
pub const PF_ATQBAL: usize = 0x0008_0000;
pub const PF_ATQBAH: usize = 0x0008_0100;
pub const PF_ATQLEN: usize = 0x0008_0200;
pub const PF_ATQH: usize = 0x0008_0300;
pub const PF_ATQT: usize = 0x0008_0400;

pub const PF_ARQBAL: usize = 0x0008_0080;
pub const PF_ARQBAH: usize = 0x0008_0180;
pub const PF_ARQLEN: usize = 0x0008_0280;
pub const PF_ARQH: usize = 0x0008_0380;
pub const PF_ARQT: usize = 0x0008_0480;

pub const ATQLEN_ENABLE: u32 = 1 << 31;
pub const AQLEN_ERR_MASK: u32 = (1 << 28) | (1 << 29) | (1 << 30);

// ---- Reset & General ----
pub const PFGEN_CTRL: usize = 0x0009_2400;
pub const PFGEN_CTRL_PFSWR: u32 = 1 << 0;

pub const PF_FUNC_RID: usize = 0x0009_C000;
/// Global PCIe capabilities support (`ARI_EN` indicates 8-bit function IDs).
pub const GLPCI_CAPSUP: usize = 0x000B_E4A8;
pub const GLPCI_CAPSUP_ARI_EN: u32 = 1 << 4;

pub const GLNVM_ULD: usize = 0x000B_6008;
pub const GLNVM_ULD_CORE_DONE: u32 = 1 << 3;
pub const GLNVM_ULD_GLOBAL_DONE: u32 = 1 << 4;

pub const GLGEN_RSTCTL: usize = 0x000B_8180;
pub const GLGEN_RSTCTL_GRSTDEL_MASK: u32 = 0x3F;

pub const GLGEN_RSTAT: usize = 0x000B_8188;
pub const GLGEN_RSTAT_DEVSTATE_MASK: u32 = 0x3;

// ---- Interrupts (polled mode: PCI INTx disabled, INTENA rearmed for single-packet RX writeback) ----
pub const PFINT_ITR0_0: usize = 0x0003_8000;
pub const PFINT_DYN_CTL0: usize = 0x0003_8480;
pub const PFINT_DYN_CTL0_INTENA: u32 = 1 << 0;
pub const PFINT_LNKLST0: usize = 0x0003_8500;
pub const PFINT_LNKLST_EOL: u32 = 0x7FF;
pub const PFINT_ICR0_ENA: usize = 0x0003_8800;

pub const fn qint_rqctl(q: u16) -> usize {
    0x0003_A000 + (q as usize) * 4
}
pub const QINT_RQCTL_NEXTQ_EOL: u32 = 0x7FF << 16;
pub const QINT_RQCTL_CAUSE_ENA: u32 = 1 << 30;

// ---- HMC ----
pub const PFHMC_SDCMD: usize = 0x000C_0000;
pub const PFHMC_SDCMD_PMSDWR: u32 = 1 << 31;
pub const PFHMC_SDDATALOW: usize = 0x000C_0100;
pub const PFHMC_SDDATALOW_VALID: u32 = 1 << 0;
pub const PFHMC_SDDATALOW_BPCOUNT_SHIFT: u32 = 2;
pub const PFHMC_SDDATAHIGH: usize = 0x000C_0200;
pub const PFHMC_PDINV: usize = 0x000C_0300;

pub const GLHMC_LANTXOBJSZ: usize = 0x000C_2004;
pub const GLHMC_LANRXOBJSZ: usize = 0x000C_200C;

pub const fn glhmc_lantxbase(pf_id: u8) -> usize {
    0x000C_6200 + (pf_id as usize) * 4
}
pub const fn glhmc_lantxcnt(pf_id: u8) -> usize {
    0x000C_6300 + (pf_id as usize) * 4
}
pub const fn glhmc_lanrxbase(pf_id: u8) -> usize {
    0x000C_6400 + (pf_id as usize) * 4
}
pub const fn glhmc_lanrxcnt(pf_id: u8) -> usize {
    0x000C_6500 + (pf_id as usize) * 4
}
pub const fn glhmc_fcoeddpbase(pf_id: u8) -> usize {
    0x000C_6600 + (pf_id as usize) * 4
}
pub const fn glhmc_fcoeddpcnt(pf_id: u8) -> usize {
    0x000C_6700 + (pf_id as usize) * 4
}
pub const fn glhmc_fcoefbase(pf_id: u8) -> usize {
    0x000C_6800 + (pf_id as usize) * 4
}
pub const fn glhmc_fcoefcnt(pf_id: u8) -> usize {
    0x000C_6900 + (pf_id as usize) * 4
}

// ---- LAN Queues ----
pub const PFLAN_QALLOC: usize = 0x001C_0400;
pub const PFLAN_QALLOC_FIRSTQ_MASK: u32 = 0x7FF;
pub const PFLAN_QALLOC_VALID: u32 = 1 << 31;

pub const fn gllan_txpre_qdis(block: u32) -> usize {
    0x000E_6500 + (block as usize) * 4
}
pub const GLLAN_TXPRE_QDIS_QINDX_MASK: u32 = 0x7FF;
pub const GLLAN_TXPRE_QDIS_SET_QDIS: u32 = 1 << 30;
pub const GLLAN_TXPRE_QDIS_CLEAR_QDIS: u32 = 1 << 31;

pub const fn qtx_head(q: u16) -> usize {
    0x000E_4000 + (q as usize) * 4
}
pub const fn qtx_ena(q: u16) -> usize {
    0x0010_0000 + (q as usize) * 4
}
pub const fn qtx_ctl(q: u16) -> usize {
    0x0010_4000 + (q as usize) * 4
}
pub const fn qtx_tail(q: u16) -> usize {
    0x0010_8000 + (q as usize) * 4
}
pub const QTX_CTL_PF_QUEUE: u32 = 0x2;
pub const QTX_CTL_PF_INDX_SHIFT: u32 = 2;

pub const fn qrx_ena(q: u16) -> usize {
    0x0012_0000 + (q as usize) * 4
}
pub const fn qrx_tail(q: u16) -> usize {
    0x0012_8000 + (q as usize) * 4
}

pub const QENA_REQ: u32 = 1 << 0;
pub const QENA_STAT: u32 = 1 << 2;

// ---- Port Station Address (populated by firmware at POR) ----
pub const PRTGL_SAL: usize = 0x001E_2120;
pub const PRTGL_SAH: usize = 0x001E_2140;

// ---- RSS Lookup Table (zeroed so all buckets route to queue 0) ----
pub const PFQF_HLUT_COUNT: usize = 128;
pub const fn pfqf_hlut(i: usize) -> usize {
    0x0024_0000 + i * 128
}

/// Typed MMIO accessor over BAR0 using `tock-registers`.
#[derive(Clone, Copy)]
pub(super) struct Mmio {
    base: usize,
    size: usize,
}

impl Mmio {
    /// Construct an MMIO window over a verified PCI BAR0 mapping.
    ///
    /// # Safety
    /// Caller must ensure `[base, base + size)` is a valid, exclusively mapped
    /// device MMIO region for the lifetime of this handle.
    pub(super) unsafe fn try_new(base: usize, size: usize) -> Option<Self> {
        if base == 0
            || !base.is_multiple_of(4)
            || size < MIN_MMIO_SIZE
            || base.checked_add(size).is_none()
        {
            return None;
        }
        Some(Self { base, size })
    }

    #[inline]
    fn reg(&self, offset: usize) -> &ReadWrite<u32> {
        assert!(
            offset <= self.size.saturating_sub(4) && offset.is_multiple_of(4),
            "i40e MMIO offset {offset:#x} out of bounds (size {:#x})",
            self.size
        );
        // SAFETY: BAR0 MMIO window is mapped for the lifetime of the controller
        // and `offset` is 4-byte aligned within `[0, size - 4]`.
        unsafe { &*((self.base + offset) as *const ReadWrite<u32>) }
    }

    #[inline]
    pub fn read32(&self, offset: usize) -> u32 {
        self.reg(offset).get()
    }

    #[inline]
    pub fn write32(&self, offset: usize, val: u32) {
        self.reg(offset).set(val);
    }

    /// Flush posted PCIe MMIO writes by reading back `GLGEN_RSTAT`.
    #[inline]
    pub fn flush(&self) {
        let _ = self.read32(GLGEN_RSTAT);
    }
}
