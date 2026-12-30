use tock_registers::{Read, Write, register_bitfields, register_map};

use crate::drivers::mmio::Mmio;

/// Minimum MMIO window for BAR0, which covers [`i40e`].
pub const MIN_MMIO_SIZE: usize = 0x25_0000;

register_map! {
    #![bus(Mmio)]
    /// BAR0. The driver uses queue 0 of its PCI function only.
    pub i40e {
        0x00_0000 => _,
        0x03_8000 => pfint_itr0_0: u32 { Write },
        0x03_8004 => _,
        0x03_8480 => pfint_dyn_ctl0: PFINT_DYN_CTL0::Register { Write },
        0x03_8484 => _,
        0x03_8500 => pfint_lnklst0: PFINT_LNKLST0::Register { Write },
        0x03_8504 => _,
        0x03_8800 => pfint_icr0_ena: u32 { Write },
        0x03_8804 => _,
        0x03_a000 => qint_rqctl_0: QINT_RQCTL::Register { Write },
        0x03_a004 => _,
        /// Admin transmit queue.
        0x08_0000 => pf_atqbal: u32 { Read, Write },
        0x08_0004 => _,
        /// Admin receive queue.
        0x08_0080 => pf_arqbal: u32 { Write },
        0x08_0084 => _,
        0x08_0100 => pf_atqbah: u32 { Write },
        0x08_0104 => _,
        0x08_0180 => pf_arqbah: u32 { Write },
        0x08_0184 => _,
        0x08_0200 => pf_atqlen: AQLEN::Register { Read, Write },
        0x08_0204 => _,
        0x08_0280 => pf_arqlen: AQLEN::Register { Write },
        0x08_0284 => _,
        0x08_0300 => pf_atqh: u32 { Write },
        0x08_0304 => _,
        0x08_0380 => pf_arqh: u32 { Write },
        0x08_0384 => _,
        0x08_0400 => pf_atqt: u32 { Write },
        0x08_0404 => _,
        0x08_0480 => pf_arqt: u32 { Write },
        0x08_0484 => _,
        0x09_2400 => pfgen_ctrl: PFGEN_CTRL::Register { Read, Write },
        0x09_2404 => _,
        0x09_c000 => pf_func_rid: u32 { Read },
        0x09_c004 => _,
        0x0b_6008 => glnvm_uld: GLNVM_ULD::Register { Read },
        0x0b_600c => _,
        0x0b_8180 => glgen_rstctl: GLGEN_RSTCTL::Register { Read },
        0x0b_8184 => _,
        0x0b_8188 => glgen_rstat: GLGEN_RSTAT::Register { Read },
        0x0b_818c => _,
        /// Global PCIe capabilities support.
        0x0b_e4a8 => glpci_capsup: GLPCI_CAPSUP::Register { Read },
        0x0b_e4ac => _,
        0x0c_0000 => pfhmc_sdcmd: PFHMC_SDCMD::Register { Write },
        0x0c_0004 => _,
        0x0c_0100 => pfhmc_sddatalow: PFHMC_SDDATALOW::Register { Write },
        0x0c_0104 => _,
        0x0c_0200 => pfhmc_sddatahigh: u32 { Write },
        0x0c_0204 => _,
        0x0c_0300 => pfhmc_pdinv: u32 { Write },
        0x0c_0304 => _,
        0x0c_2004 => glhmc_lantxobjsz: GLHMC_OBJSZ::Register { Read },
        0x0c_2008 => _,
        0x0c_200c => glhmc_lanrxobjsz: GLHMC_OBJSZ::Register { Read },
        0x0c_2010 => _,
        // One register per PCI function each.
        0x0c_6200 => glhmc_lantxbase: [per_function; 16],
        0x0c_6240 => _,
        0x0c_6300 => glhmc_lantxcnt: [per_function; 16],
        0x0c_6340 => _,
        0x0c_6400 => glhmc_lanrxbase: [per_function; 16],
        0x0c_6440 => _,
        0x0c_6500 => glhmc_lanrxcnt: [per_function; 16],
        0x0c_6540 => _,
        0x0c_6600 => glhmc_fcoeddpbase: [per_function; 16],
        0x0c_6640 => _,
        0x0c_6700 => glhmc_fcoeddpcnt: [per_function; 16],
        0x0c_6740 => _,
        0x0c_6800 => glhmc_fcoefbase: [per_function; 16],
        0x0c_6840 => _,
        0x0c_6900 => glhmc_fcoefcnt: [per_function; 16],
        0x0c_6940 => _,
        0x0e_4000 => qtx_head_0: u32 { Write },
        0x0e_4004 => _,
        /// One register per 128 absolute queue numbers.
        0x0e_6500 => gllan_txpre_qdis: [GLLAN_TXPRE_QDIS::Register; 12] { Read, Write },
        0x0e_6530 => _,
        0x10_0000 => qtx_ena_0: QENA::Register { Read, Write },
        0x10_0004 => _,
        0x10_4000 => qtx_ctl_0: QTX_CTL::Register { Write },
        0x10_4004 => _,
        0x10_8000 => qtx_tail_0: u32 { Write },
        0x10_8004 => _,
        0x12_0000 => qrx_ena_0: QENA::Register { Read, Write },
        0x12_0004 => _,
        0x12_8000 => qrx_tail_0: u32 { Write },
        0x12_8004 => _,
        0x1c_0400 => pflan_qalloc: PFLAN_QALLOC::Register { Read },
        0x1c_0404 => _,
        /// Port station address populated by firmware at POR.
        0x1e_2120 => prtgl_sal: u32 { Read },
        0x1e_2124 => _,
        0x1e_2140 => prtgl_sah: u32 { Read },
        0x1e_2144 => _,
        /// RSS lookup table.
        0x24_0000 => pfqf_hlut: [hlut_entry; 128],
    },

    /// Register of one PCI function in an array of them.
    pub per_function: u32 { Write },

    pub hlut_entry {
        0x00 => queues: u32 { Write },
        0x04 => _: 0x7c,
    },
}

register_bitfields! [u32,
    pub PFINT_DYN_CTL0 [
        INTENA OFFSET(0) NUMBITS(1) [],
    ],

    pub PFINT_LNKLST0 [
        FIRSTQ_INDX OFFSET(0) NUMBITS(11) [
            EndOfList = 0x7ff,
        ],
    ],

    pub QINT_RQCTL [
        NEXTQ_INDX OFFSET(16) NUMBITS(11) [
            EndOfList = 0x7ff,
        ],
        CAUSE_ENA OFFSET(30) NUMBITS(1) [],
    ],

    pub AQLEN [
        LEN OFFSET(0) NUMBITS(10) [],
        VF_ERROR OFFSET(28) NUMBITS(1) [],
        OVERFLOW OFFSET(29) NUMBITS(1) [],
        CRITICAL_ERROR OFFSET(30) NUMBITS(1) [],
        ENABLE OFFSET(31) NUMBITS(1) [],
    ],

    pub PFGEN_CTRL [
        PFSWR OFFSET(0) NUMBITS(1) [],
    ],

    pub GLNVM_ULD [
        CORE_DONE OFFSET(3) NUMBITS(1) [],
        GLOBAL_DONE OFFSET(4) NUMBITS(1) [],
    ],

    pub GLGEN_RSTCTL [
        GRSTDEL OFFSET(0) NUMBITS(6) [],
    ],

    pub GLGEN_RSTAT [
        /// 0 = the device is active.
        DEVSTATE OFFSET(0) NUMBITS(2) [],
    ],

    pub GLPCI_CAPSUP [
        /// PCI function numbers have 8 bits.
        ARI_EN OFFSET(4) NUMBITS(1) [],
    ],

    pub PFHMC_SDCMD [
        PMSDWR OFFSET(31) NUMBITS(1) [],
    ],

    pub PFHMC_SDDATALOW [
        VALID OFFSET(0) NUMBITS(1) [],
        TYPE OFFSET(1) NUMBITS(1) [
            Paged = 0,
        ],
        BPCOUNT OFFSET(2) NUMBITS(10) [],
        /// Bits 31:12 of the page descriptor table's address.
        ADDRESS OFFSET(12) NUMBITS(20) [],
    ],

    pub GLHMC_OBJSZ [
        /// Object size as a power of two.
        EXPONENT OFFSET(0) NUMBITS(4) [],
    ],

    pub GLLAN_TXPRE_QDIS [
        QINDX OFFSET(0) NUMBITS(11) [],
        SET_QDIS OFFSET(30) NUMBITS(1) [],
        CLEAR_QDIS OFFSET(31) NUMBITS(1) [],
    ],

    pub QTX_CTL [
        PFVF_Q OFFSET(0) NUMBITS(2) [
            PhysicalFunction = 2,
        ],
        PF_INDX OFFSET(2) NUMBITS(4) [],
    ],

    /// Queue enable of `QTX_ENA` and `QRX_ENA`.
    pub QENA [
        REQ OFFSET(0) NUMBITS(1) [],
        STAT OFFSET(2) NUMBITS(1) [],
    ],

    pub PFLAN_QALLOC [
        FIRSTQ OFFSET(0) NUMBITS(11) [],
        VALID OFFSET(31) NUMBITS(1) [],
    ],
];

/// Flush posted PCIe MMIO writes by reading back `GLGEN_RSTAT`.
#[inline]
pub fn flush(regs: i40e::Real) {
    use i40e::Interface as _;
    let _ = regs.glgen_rstat().get();
}
