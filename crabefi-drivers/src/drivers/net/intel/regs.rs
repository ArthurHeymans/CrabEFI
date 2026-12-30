use tock_registers::{Read, Write, register_bitfields, register_map};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::drivers::mmio::Mmio;
use crate::time;

register_map! {
    #![bus(Mmio)]
    /// BAR0 registers that every supported family decodes in its first 32 KiB.
    /// Registers of one family or generation say so.
    pub e1000 {
        0x0000 => ctrl: CTRL::Register { Read, Write },
        0x0004 => _,
        0x0008 => status: STATUS::Register { Read, Write },
        /// Strapping Option (Sunrise Point+ NVM size).
        0x000c => strap: STRAP::Register { Read },
        0x0010 => eecd: EECD::Register { Read },
        0x0014 => eerd: EERD_MODERN::Register { Read, Write },
        #[aliased]
        0x0014 => eerd_8254x: EERD_8254X::Register { Read, Write },
        0x0018 => ctrl_ext: CTRL_EXT::Register { Read, Write },
        0x001c => _,
        0x0020 => mdic: MDIC::Register { Read, Write },
        0x0024 => _,
        /// 6-series PCH PHY config counter.
        0x003c => fextnvm3: FEXTNVM3::Register { Read, Write },
        0x0040 => _,
        /// Read-to-clear.
        0x00c0 => icr: u32 { Read },
        0x00c4 => _,
        /// Write 1s to mask.
        0x00d8 => imc: u32 { Write },
        0x00dc => _,
        /// SPT SMBus/PERST control.
        0x00e4 => fextnvm7: FEXTNVM7::Register { Read, Write },
        0x00e8 => _,
        0x0100 => rctl: RCTL::Register { Read, Write },
        0x0104 => _,
        0x0400 => tctl: TCTL::Register { Read, Write },
        0x0404 => _,
        /// `SWFLAG` semaphore on ICH/PCH.
        0x0f00 => extcnf_ctrl: EXTCNF_CTRL::Register { Read, Write },
        0x0f04 => _,
        0x0f28 => iosfpc: IOSFPC::Register { Read, Write },
        0x0f2c => _,
        /// ICH8 FIFO workaround.
        0x1000 => pba: u32 { Write },
        0x1004 => _,
        /// ICH8 FIFO workaround.
        0x1008 => pbs: u32 { Write },
        0x100c => _,
        /// RX queue 0 of `e1000` and `e1000e`; see [`RXQ_MODERN`].
        0x2800 => rxq: queue,
        0x282c => _,
        0x3004 => kabgtxd: KABGTXD::Register { Read, Write },
        0x3008 => _,
        /// TX queue 0 of `e1000` and `e1000e`; see [`TXQ_MODERN`].
        0x3800 => txq: queue,
        0x382c => _,
        0x3840 => tarc0: TARC0::Register { Read, Write },
        0x3844 => _,
        0x5004 => rlpml: u32 { Write },
        0x5008 => _,
        /// Multicast Table Array.
        0x5200 => mta: [u32; 128] { Write },
        /// MAC bytes 0..4.
        0x5400 => ral0: u32 { Read, Write },
        /// MAC bytes 4..6 and Address Valid.
        0x5404 => rah0: RAH::Register { Read, Write },
        0x5408 => _,
        /// SPT ULP exit when ME firmware is active.
        0x5b50 => h2me: H2ME::Register { Read, Write },
        0x5b54 => fwsm: FWSM::Register { Read },
        0x5b58 => _,
        0x5bbc => fextnvm11: FEXTNVM11::Register { Read, Write },
    },

    /// One RX or TX queue.
    pub queue {
        0x00 => dbal: u32 { Write },
        0x04 => dbah: u32 { Write },
        0x08 => dlen: u32 { Read, Write },
        /// Modern RX queues only.
        0x0c => srrctl: SRRCTL::Register { Write },
        0x10 => dh: u32 { Read, Write },
        0x14 => _,
        0x18 => dt: u32 { Read, Write },
        0x1c => _,
        0x28 => dctl: QDCTL::Register { Read, Write },
    },

    /// Hardware-sequencing GbE flash window of ICH8 to LPT, in BAR1.
    pub ich_flash {
        0x00 => gfpreg: GFPREG::Register { Read },
        0x04 => hsfsts: HSFSTS::Register { Read, Write },
        0x06 => hsfctl: HSFCTL::Register { Write },
        0x08 => faddr: u32 { Write },
        0x0c => _,
        0x10 => fdata0: u32 { Read },
    },

    /// The same window on SPT, at [`SPT_FLASH`] in BAR0. It takes 32-bit
    /// writes only, so HSFSTS and HSFCTL are the halves of one register.
    pub spt_flash {
        0x00 => _: 4,
        0x04 => hsfsts_ctl: SPT_HSFSTS_CTL::Register { Read, Write },
        0x08 => faddr: u32 { Write },
        0x0c => _,
        0x10 => fdata0: u32 { Read },
    },
}

/// RX queue 0 of `igb` and `igc` (82576, I210, I211, I350, I225, I226).
pub const RXQ_MODERN: u64 = 0xc000;
/// TX queue 0 of `igb` and `igc`.
pub const TXQ_MODERN: u64 = 0xe000;
pub const SPT_FLASH: u64 = 0xe000;

register_bitfields! [u32,
    pub CTRL [
        FD OFFSET(0) NUMBITS(1) [],
        GIO_MASTER_DISABLE OFFSET(2) NUMBITS(1) [],
        LRST OFFSET(3) NUMBITS(1) [],
        ASDE OFFSET(5) NUMBITS(1) [],
        SLU OFFSET(6) NUMBITS(1) [],
        ILOS OFFSET(7) NUMBITS(1) [],
        FRCSPD OFFSET(11) NUMBITS(1) [],
        FRCDPLX OFFSET(12) NUMBITS(1) [],
        RST OFFSET(26) NUMBITS(1) [],
        VME OFFSET(30) NUMBITS(1) [],
        PHY_RST OFFSET(31) NUMBITS(1) [],
    ],

    pub STATUS [
        FD OFFSET(0) NUMBITS(1) [],
        LU OFFSET(1) NUMBITS(1) [],
        /// 00=10M, 01=100M, 10/11=1000M+
        SPEED OFFSET(6) NUMBITS(2) [],
        ASDV OFFSET(8) NUMBITS(2) [],
        LAN_INIT_DONE OFFSET(9) NUMBITS(1) [],
        PHYRA OFFSET(10) NUMBITS(1) [],
        GIO_MASTER_EN OFFSET(19) NUMBITS(1) [],
    ],

    pub EECD [
        PRES OFFSET(8) NUMBITS(1) [],
        AUTO_RD OFFSET(9) NUMBITS(1) [],
        /// 0 = bank 0, 1 = bank 1
        SEC1VAL OFFSET(22) NUMBITS(1) [],
    ],

    pub CTRL_EXT [
        FORCE_SMBUS OFFSET(11) NUMBITS(1) [],
        DRV_LOAD OFFSET(28) NUMBITS(1) [],
    ],

    pub EXTCNF_CTRL [
        SWFLAG OFFSET(5) NUMBITS(1) [],
    ],

    pub H2ME [
        ULP OFFSET(11) NUMBITS(1) [],
        ENFORCE_SETTINGS OFFSET(12) NUMBITS(1) [],
    ],

    pub FWSM [
        /// 0 = blocked by AMT/ME.
        RSPCIPHY OFFSET(6) NUMBITS(1) [],
        ULP_CFG_DONE OFFSET(10) NUMBITS(1) [],
        FW_VALID OFFSET(15) NUMBITS(1) [],
    ],

    pub FEXTNVM3 [
        /// PCH2 workaround: set to 2 = 50 ms.
        PHY_CFG_COUNTER OFFSET(26) NUMBITS(2) [
            Ms50 = 2,
        ],
    ],

    pub FEXTNVM7 [
        DISABLE_SMB_PERST OFFSET(5) NUMBITS(1) [],
    ],

    pub IOSFPC [ TX_FIX OFFSET(16) NUMBITS(1) [] ],
    pub TARC0 [ REQUESTS OFFSET(28) NUMBITS(2) [ Two = 2 ] ],
    pub FEXTNVM11 [ DISABLE_MULR_FIX OFFSET(13) NUMBITS(1) [] ],

    pub KABGTXD [
        /// `0x5` = `0x0005_0000`
        BGSQLBIAS OFFSET(16) NUMBITS(4) [
            DefaultBias = 0x5,
        ],
    ],

    pub GFPREG [
        /// Base 4 KiB sector.
        BASE OFFSET(0) NUMBITS(13) [],
        /// Limit 4 KiB sector (inclusive).
        LIMIT OFFSET(16) NUMBITS(13) [],
    ],

    pub SPT_HSFSTS_CTL [
        FLCDONE OFFSET(0) NUMBITS(1) [],
        FLCERR OFFSET(1) NUMBITS(1) [],
        DAEL OFFSET(2) NUMBITS(1) [],
        FLCIP OFFSET(5) NUMBITS(1) [],
        FLDESVALID OFFSET(14) NUMBITS(1) [],
        FLCGO OFFSET(16) NUMBITS(1) [],
        FLCYCLE OFFSET(17) NUMBITS(2) [ Read = 0 ],
        FLDBCOUNT OFFSET(24) NUMBITS(6) [],
    ],

    pub STRAP [
        /// NVM size in 4 KiB units minus 1 (SPT+).
        NVM_SIZE OFFSET(1) NUMBITS(5) [],
    ],

    pub RCTL [
        EN OFFSET(1) NUMBITS(1) [],
        SBP OFFSET(2) NUMBITS(1) [],
        UPE OFFSET(3) NUMBITS(1) [],
        MPE OFFSET(4) NUMBITS(1) [],
        LPE OFFSET(5) NUMBITS(1) [],
        /// 00 = normal
        LBM OFFSET(6) NUMBITS(2) [],
        /// 00 = bits [47:36]
        MO OFFSET(12) NUMBITS(2) [],
        BAM OFFSET(15) NUMBITS(1) [],
        /// 00 = 2048 bytes when BSEX = 0
        BSIZE OFFSET(16) NUMBITS(2) [
            Bytes2048 = 0,
            Bytes1024 = 1,
            Bytes512  = 2,
            Bytes256  = 3,
        ],
        VFE OFFSET(18) NUMBITS(1) [],
        BSEX OFFSET(25) NUMBITS(1) [],
        SECRC OFFSET(26) NUMBITS(1) [],
    ],

    pub TCTL [
        EN OFFSET(1) NUMBITS(1) [],
        /// Pad short packets to 64 bytes (60 + 4 FCS).
        PSP OFFSET(3) NUMBITS(1) [],
        /// Recommended 0x0F.
        CT OFFSET(4) NUMBITS(8) [],
        /// Recommended 0x40 for full-duplex.
        COLD OFFSET(12) NUMBITS(10) [],
    ],

    pub RAH [
        RAH OFFSET(0) NUMBITS(16) [],
        /// 00 = destination address
        ASEL OFFSET(16) NUMBITS(2) [],
        AV OFFSET(31) NUMBITS(1) [],
    ],

    pub SRRCTL [
        /// Receive buffer size in 1 KiB increments (2 = 2048 bytes).
        BSIZEPACKET OFFSET(0) NUMBITS(7) [],
        DESCTYPE OFFSET(25) NUMBITS(3) [
            Legacy = 0,
            AdvOneBuf = 1,
        ],
        DROP_EN OFFSET(31) NUMBITS(1) [],
    ],

    pub QDCTL [
        PTHRESH OFFSET(0) NUMBITS(6) [],
        HTHRESH OFFSET(8) NUMBITS(6) [],
        GRAN OFFSET(24) NUMBITS(1) [],
        ENABLE OFFSET(25) NUMBITS(1) [],
    ],

    pub EERD_8254X [
        START OFFSET(0) NUMBITS(1) [],
        DONE OFFSET(4) NUMBITS(1) [],
        ADDR OFFSET(8) NUMBITS(8) [],
        DATA OFFSET(16) NUMBITS(16) [],
    ],

    pub EERD_MODERN [
        START OFFSET(0) NUMBITS(1) [],
        DONE OFFSET(1) NUMBITS(1) [],
        ADDR OFFSET(2) NUMBITS(14) [],
        DATA OFFSET(16) NUMBITS(16) [],
    ],

    pub MDIC [
        DATA OFFSET(0) NUMBITS(16) [],
        REGADD OFFSET(16) NUMBITS(5) [],
        PHYADD OFFSET(21) NUMBITS(5) [],
        OP OFFSET(26) NUMBITS(2) [
            Write = 1,
            Read = 2,
        ],
        R OFFSET(28) NUMBITS(1) [],
        E OFFSET(30) NUMBITS(1) [],
    ],
];

register_bitfields! [u16,
    pub HSFSTS [
        FLCDONE OFFSET(0) NUMBITS(1) [],
        FLCERR OFFSET(1) NUMBITS(1) [],
        DAEL OFFSET(2) NUMBITS(1) [],
        FLCIP OFFSET(5) NUMBITS(1) [],
        FLDESVALID OFFSET(14) NUMBITS(1) [],
    ],

    pub HSFCTL [
        FLCGO OFFSET(0) NUMBITS(1) [],
        FLCYCLE OFFSET(1) NUMBITS(2) [
            Read = 0,
            Write = 2,
            Erase = 3,
        ],
        FLDBCOUNT OFFSET(8) NUMBITS(6) [],
    ],
];

pub const RXD_STAT_DD: u8 = 1 << 0;
pub const RXD_STAT_EOP: u8 = 1 << 1;

pub const TXD_CMD_EOP: u8 = 1 << 0;
pub const TXD_CMD_IFCS: u8 = 1 << 1;
pub const TXD_CMD_RS: u8 = 1 << 3;

pub const TXD_STAT_DD: u8 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct LegacyRxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

/// Intel Advanced One-Buffer Receive Descriptor — read format (16 bytes, igb/igc).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct AdvRxDescRead {
    pub pkt_addr: u64,
    pub hdr_addr: u64,
}

/// Intel Advanced One-Buffer Receive Descriptor — write-back format (16 bytes, igb/igc).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct AdvRxDescWb {
    pub pkt_info_rss: u64,
    pub status_error: u32,
    pub length: u16,
    pub vlan: u16,
}

/// Advanced RX descriptor `status_error` error mask (bits 31:20, e.g. RXE/IPE/TCPE).
pub const ADV_RXD_ERR_RXE: u32 = 1 << 31;

/// Intel Legacy Transmit Descriptor (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct LegacyTxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

const _: () = {
    assert!(core::mem::size_of::<LegacyRxDesc>() == 16);
    assert!(core::mem::size_of::<AdvRxDescRead>() == 16);
    assert!(core::mem::size_of::<AdvRxDescWb>() == 16);
    assert!(core::mem::size_of::<LegacyTxDesc>() == 16);
};

pub fn poll_until<T>(
    timeout_ms: u64,
    step_us: u64,
    mut cond: impl FnMut() -> Option<T>,
) -> Option<T> {
    let deadline = time::Timeout::from_ms(timeout_ms);
    while !deadline.is_expired() {
        if let Some(val) = cond() {
            return Some(val);
        }
        time::delay_us(step_us);
    }
    None
}
