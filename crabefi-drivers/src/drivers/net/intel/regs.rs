use tock_registers::register_bitfields;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const REG_CTRL: usize = 0x0000;
pub const REG_STATUS: usize = 0x0008;
/// Strapping Option (Sunrise Point+ NVM size).
pub const REG_STRAP: usize = 0x000C;
pub const REG_EECD: usize = 0x0010;
pub const REG_EERD: usize = 0x0014;
pub const REG_CTRL_EXT: usize = 0x0018;
pub const REG_MDIC: usize = 0x0020;
/// 6-series PCH PHY config counter.
pub const REG_FEXTNVM3: usize = 0x003C;
/// Read-to-clear.
pub const REG_ICR: usize = 0x00C0;
/// Write 1s to mask.
pub const REG_IMC: usize = 0x00D8;
/// SPT SMBus/PERST control.
pub const REG_FEXTNVM7: usize = 0x00E4;
pub const REG_IOSFPC: usize = 0x0F28;
pub const REG_TARC0: usize = 0x3840;
pub const REG_FEXTNVM11: usize = 0x5BBC;
pub const REG_RCTL: usize = 0x0100;
pub const REG_TCTL: usize = 0x0400;
/// `SWFLAG` semaphore on ICH/PCH.
pub const REG_EXTCNF_CTRL: usize = 0x0F00;
/// ICH8 FIFO workaround.
pub const REG_PBA: usize = 0x1000;
/// ICH8 FIFO workaround.
pub const REG_PBS: usize = 0x1008;
pub const REG_KABGTXD: usize = 0x3004;
pub const REG_RLPML: usize = 0x5004;
/// Multicast Table Array base (128 x u32 = 512 bytes).
pub const REG_MTA: usize = 0x5200;
pub const MTA_ENTRIES: usize = 128;
/// MAC bytes 0..4.
pub const REG_RAL0: usize = 0x5400;
/// MAC bytes 4..6 + Address Valid bit 31.
pub const REG_RAH0: usize = 0x5404;
/// SPT ULP exit when ME firmware is active.
pub const REG_H2ME: usize = 0x5B50;
pub const REG_FWSM: usize = 0x5B54;

/// SPT in-BAR0 GbE Flash register window base.
pub const SPT_FLASH_BASE: usize = 0xE000;
/// `GFPREG`, ICH8..PCH2 BAR1+0x00.
pub const FLASH_GFPREG: usize = 0x00;
/// `HSFSTS`, +0x04; low 16 bits of 32-bit reg on SPT.
pub const FLASH_HSFSTS: usize = 0x04;
/// `HSFCTL`, +0x06; high 16 bits of 32-bit reg on SPT.
pub const FLASH_HSFCTL: usize = 0x06;
pub const FLASH_FADDR: usize = 0x08;
pub const FLASH_FDATA0: usize = 0x10;

/// Legacy (`e1000` / `e1000e`) RX Queue 0 base.
pub const RXQ_BASE_LEGACY: usize = 0x2800;
/// Legacy (`e1000` / `e1000e`) TX Queue 0 base.
pub const TXQ_BASE_LEGACY: usize = 0x3800;

/// Modern (`igb` / `igc`: 82576, I210, I211, I350, I225, I226) RX Queue 0 base.
pub const RXQ_BASE_MODERN: usize = 0xC000;
/// Modern (`igb` / `igc`: 82576, I210, I211, I350, I225, I226) TX Queue 0 base.
pub const TXQ_BASE_MODERN: usize = 0xE000;

/// Offsets relative to an RX or TX queue base (`0x2800`/`0xC000` or `0x3800`/`0xE000`).
pub const Q_DBAL: usize = 0x00;
pub const Q_DBAH: usize = 0x04;
pub const Q_DLEN: usize = 0x08;
/// Modern RX queue only (`0xC00C`).
pub const Q_SRRCTL: usize = 0x0C;
pub const Q_DH: usize = 0x10;
pub const Q_DT: usize = 0x18;
pub const Q_DCTL: usize = 0x28;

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
    pub SPT_RXDCTL [
        PTHRESH OFFSET(0) NUMBITS(6) [],
        HTHRESH OFFSET(8) NUMBITS(6) [],
        GRAN OFFSET(24) NUMBITS(1) [],
    ],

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

use tock_registers::fields::FieldValue;
use tock_registers::{LocalRegisterCopy, RegisterLongName};

use crate::drivers::mmio::MmioRegion;
use crate::time;

#[inline]
pub fn read_reg<R: RegisterLongName>(
    mmio: &MmioRegion,
    offset: usize,
) -> LocalRegisterCopy<u32, R> {
    LocalRegisterCopy::new(mmio.read32(offset as u64))
}

#[inline]
pub fn write_reg<R: RegisterLongName>(mmio: &MmioRegion, offset: usize, val: FieldValue<u32, R>) {
    let mut copy = LocalRegisterCopy::<u32, R>::new(0);
    copy.write(val);
    mmio.write32(offset as u64, copy.get());
}

#[inline]
pub fn modify_reg<R: RegisterLongName>(mmio: &MmioRegion, offset: usize, val: FieldValue<u32, R>) {
    let mut copy = read_reg::<R>(mmio, offset);
    copy.modify(val);
    mmio.write32(offset as u64, copy.get());
}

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
