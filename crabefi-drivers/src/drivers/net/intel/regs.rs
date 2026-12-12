//! Register definitions and DMA descriptor layouts for Intel 1G/2.5G Ethernet
//! controllers (`e1000`, `e1000e`, `igb`, `igc`).
//!
//! Register offsets and bitfields follow the Intel 8254x / 82574 / 82576 /
//! I210 / I350 / I225 / I226 / I219 Software Developer's Manuals.

use tock_registers::register_bitfields;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

// ============================================================================
// Common MMIO Register Offsets (shared across e1000, e1000e, igb, igc)
// ============================================================================

/// Device Control Register.
pub const REG_CTRL: usize = 0x0000;
/// Device Status Register.
pub const REG_STATUS: usize = 0x0008;
/// Strapping Option Register (Sunrise Point+ NVM size).
pub const REG_STRAP: usize = 0x000C;
/// EEPROM/Flash Control Register.
pub const REG_EECD: usize = 0x0010;
/// EEPROM Read Register.
pub const REG_EERD: usize = 0x0014;
/// Extended Device Control Register.
pub const REG_CTRL_EXT: usize = 0x0018;
/// MDI Control Register (Clause 22 PHY access).
pub const REG_MDIC: usize = 0x0020;
/// Future Extended NVM Register 3 (6-series PCH PHY config counter).
pub const REG_FEXTNVM3: usize = 0x003C;
/// Interrupt Cause Read Register (read-to-clear).
pub const REG_ICR: usize = 0x00C0;
/// Interrupt Mask Clear Register (write 1s to mask).
pub const REG_IMC: usize = 0x00D8;
/// Future Extended NVM Register 7 (SPT SMBus/PERST control).
pub const REG_FEXTNVM7: usize = 0x00E4;
pub const REG_IOSFPC: usize = 0x0F28;
pub const REG_TARC0: usize = 0x3840;
pub const REG_FEXTNVM11: usize = 0x5BBC;
/// Receive Control Register.
pub const REG_RCTL: usize = 0x0100;
/// Transmit Control Register.
pub const REG_TCTL: usize = 0x0400;
/// Extended Configuration Control (`SWFLAG` semaphore on ICH/PCH).
pub const REG_EXTCNF_CTRL: usize = 0x0F00;
/// Packet Buffer Allocation (ICH8 FIFO workaround).
pub const REG_PBA: usize = 0x1000;
/// Packet Buffer Size (ICH8 FIFO workaround).
pub const REG_PBS: usize = 0x1008;
/// K1 / Analog Bandgap TX Bias register (ICH/PCH).
pub const REG_KABGTXD: usize = 0x3004;
/// Receive Long Packet Max Length (modern igb/igc).
pub const REG_RLPML: usize = 0x5004;
/// Multicast Table Array base (128 x u32 = 512 bytes).
pub const REG_MTA: usize = 0x5200;
/// Number of 32-bit entries in the Multicast Table Array.
pub const MTA_ENTRIES: usize = 128;
/// Receive Address Low 0 (MAC bytes 0..4).
pub const REG_RAL0: usize = 0x5400;
/// Receive Address High 0 (MAC bytes 4..6 + Address Valid bit 31).
pub const REG_RAH0: usize = 0x5404;
/// Host-to-ME register (SPT ULP exit when ME firmware is active).
pub const REG_H2ME: usize = 0x5B50;
/// Firmware Status Register (ICH/PCH ME firmware status).
pub const REG_FWSM: usize = 0x5B54;

// ============================================================================
// ICH / PCH / SPT GbE Flash Register Offsets (BAR1 on ICH8..PCH2, BAR0+0xE000 on SPT)
// ============================================================================

/// SPT in-BAR0 GbE Flash register window base.
pub const SPT_FLASH_BASE: usize = 0xE000;
/// GbE Flash Primary Region (`GFPREG`, ICH8..PCH2 BAR1+0x00).
pub const FLASH_GFPREG: usize = 0x00;
/// Hardware Sequencing Flash Status (`HSFSTS`, +0x04; low 16 bits of 32-bit reg on SPT).
pub const FLASH_HSFSTS: usize = 0x04;
/// Hardware Sequencing Flash Control (`HSFCTL`, +0x06; high 16 bits of 32-bit reg on SPT).
pub const FLASH_HSFCTL: usize = 0x06;
/// Flash Address (`FADDR`, +0x08).
pub const FLASH_FADDR: usize = 0x08;
/// Flash Data 0 (`FDATA0`, +0x10).
pub const FLASH_FDATA0: usize = 0x10;

// ============================================================================
// Queue 0 Ring Register Base Offsets
// ============================================================================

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
/// Split and Replication Receive Control (modern RX queue only, `0xC00C`).
pub const Q_SRRCTL: usize = 0x0C;
pub const Q_DH: usize = 0x10;
pub const Q_DT: usize = 0x18;
pub const Q_DCTL: usize = 0x28;

// ============================================================================
// Bitfield Definitions (tock-registers)
// ============================================================================

register_bitfields! [u32,
    /// Device Control (`REG_CTRL`, 0x0000).
    pub CTRL [
        /// Full Duplex.
        FD OFFSET(0) NUMBITS(1) [],
        /// GIO Master Disable (halts PCIe bus-master DMA before reset/stop).
        GIO_MASTER_DISABLE OFFSET(2) NUMBITS(1) [],
        /// Link Reset (must be cleared so the link can come up on igb).
        LRST OFFSET(3) NUMBITS(1) [],
        /// Auto-Speed Detection Enable (e1000/e1000e).
        ASDE OFFSET(5) NUMBITS(1) [],
        /// Set Link Up.
        SLU OFFSET(6) NUMBITS(1) [],
        /// Invert Loss-of-Signal (0 = normal).
        ILOS OFFSET(7) NUMBITS(1) [],
        /// Force Speed.
        FRCSPD OFFSET(11) NUMBITS(1) [],
        /// Force Duplex.
        FRCDPLX OFFSET(12) NUMBITS(1) [],
        /// Device / MAC Reset (self-clearing).
        RST OFFSET(26) NUMBITS(1) [],
        /// VLAN Mode Enable.
        VME OFFSET(30) NUMBITS(1) [],
        /// PHY Reset.
        PHY_RST OFFSET(31) NUMBITS(1) [],
    ],

    /// Device Status (`REG_STATUS`, 0x0008).
    pub STATUS [
        /// Full Duplex indication.
        FD OFFSET(0) NUMBITS(1) [],
        /// Link Up indication.
        LU OFFSET(1) NUMBITS(1) [],
        /// Link Speed (00=10M, 01=100M, 10/11=1000M+).
        SPEED OFFSET(6) NUMBITS(2) [],
        /// Auto-Speed Detection Value.
        ASDV OFFSET(8) NUMBITS(2) [],
        /// LAN Initialization Done (PCH/PCH2/LPT/SPT post-reset completion).
        LAN_INIT_DONE OFFSET(9) NUMBITS(1) [],
        /// PHY Reset Asserted.
        PHYRA OFFSET(10) NUMBITS(1) [],
        /// GIO Master Enable Status (clears when PCIe master DMA is idle).
        GIO_MASTER_EN OFFSET(19) NUMBITS(1) [],
    ],

    /// EEPROM/Flash Control (`REG_EECD`, 0x0010).
    pub EECD [
        /// NVM Present.
        PRES OFFSET(8) NUMBITS(1) [],
        /// NVM Auto-Read Done (set once hardware finishes post-reset NVM reload).
        AUTO_RD OFFSET(9) NUMBITS(1) [],
        /// Active ICH/PCH NVM bank (0 = bank 0, 1 = bank 1).
        SEC1VAL OFFSET(22) NUMBITS(1) [],
    ],

    /// Extended Device Control (`REG_CTRL_EXT`, 0x0018).
    pub CTRL_EXT [
        /// Force SMBus mode for PHY access during SPT ULP exit.
        FORCE_SMBUS OFFSET(11) NUMBITS(1) [],
        /// Driver Loaded indication.
        DRV_LOAD OFFSET(28) NUMBITS(1) [],
    ],

    /// Extended Configuration Control (`REG_EXTCNF_CTRL`, 0x0F00).
    pub EXTCNF_CTRL [
        /// Software semaphore flag arbitrating PHY, flash, and reset on ICH/PCH.
        SWFLAG OFFSET(5) NUMBITS(1) [],
    ],

    /// Host-to-ME (`REG_H2ME`, 0x5B50).
    pub H2ME [
        /// ULP Indication bit.
        ULP OFFSET(11) NUMBITS(1) [],
        /// Enforce Settings (requests ME to apply ULP state).
        ENFORCE_SETTINGS OFFSET(12) NUMBITS(1) [],
    ],

    /// Firmware Status (`REG_FWSM`, 0x5B54).
    pub FWSM [
        /// PHY Reset allowed by management firmware (`0` = blocked by AMT/ME).
        RSPCIPHY OFFSET(6) NUMBITS(1) [],
        /// ULP configuration active/done flag managed by ME.
        ULP_CFG_DONE OFFSET(10) NUMBITS(1) [],
        /// ME firmware established a valid management mode.
        FW_VALID OFFSET(15) NUMBITS(1) [],
    ],

    /// Future Extended NVM 3 (`REG_FEXTNVM3`, 0x003C).
    pub FEXTNVM3 [
        /// PHY configuration counter (PCH2 workaround: set to 2 = 50 ms).
        PHY_CFG_COUNTER OFFSET(26) NUMBITS(2) [
            Ms50 = 2,
        ],
    ],

    /// Future Extended NVM 7 (`REG_FEXTNVM7`, 0x00E4).
    pub FEXTNVM7 [
        /// Disable SMBus release on PERST#.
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

    /// Bandgap SQL Bias (`REG_KABGTXD`, 0x3004).
    pub KABGTXD [
        /// Bandgap SQL bias setting (`0x5` = `0x0005_0000`).
        BGSQLBIAS OFFSET(16) NUMBITS(4) [
            DefaultBias = 0x5,
        ],
    ],

    /// GbE Flash Partition (`FLASH_GFPREG`, offset 0x00 in BAR1).
    pub GFPREG [
        /// Base 4 KiB sector of GbE flash region.
        BASE OFFSET(0) NUMBITS(13) [],
        /// Limit 4 KiB sector of GbE flash region (inclusive).
        LIMIT OFFSET(16) NUMBITS(13) [],
    ],

    /// Hardware Sequencing Flash Status (`FLASH_HSFSTS`, offset 0x04).
    pub HSFSTS [
        FLCDONE OFFSET(0) NUMBITS(1) [],
        FLCERR OFFSET(1) NUMBITS(1) [],
        DAEL OFFSET(2) NUMBITS(1) [],
        FLCIP OFFSET(5) NUMBITS(1) [],
        FLDESVALID OFFSET(14) NUMBITS(1) [],
    ],

    /// Hardware Sequencing Flash Control (`FLASH_HSFCTL`, offset 0x06 / upper 16 of 0x04).
    pub HSFCTL [
        FLCGO OFFSET(0) NUMBITS(1) [],
        FLCYCLE OFFSET(1) NUMBITS(2) [
            Read = 0,
            Write = 2,
            Erase = 3,
        ],
        FLDBCOUNT OFFSET(8) NUMBITS(6) [],
    ],

    /// Strapping Option (`REG_STRAP`, 0x000C).
    pub STRAP [
        /// Encoded NVM size in 4 KiB units minus 1 (SPT+).
        NVM_SIZE OFFSET(1) NUMBITS(5) [],
    ],

    /// Receive Control (`REG_RCTL`, 0x0100).
    pub RCTL [
        /// Receiver Enable.
        EN OFFSET(1) NUMBITS(1) [],
        /// Store Bad Packets.
        SBP OFFSET(2) NUMBITS(1) [],
        /// Unicast Promiscuous Enable.
        UPE OFFSET(3) NUMBITS(1) [],
        /// Multicast Promiscuous Enable.
        MPE OFFSET(4) NUMBITS(1) [],
        /// Long Packet Reception Enable.
        LPE OFFSET(5) NUMBITS(1) [],
        /// Loopback Mode (00 = normal).
        LBM OFFSET(6) NUMBITS(2) [],
        /// Multicast Offset (00 = bits [47:36]).
        MO OFFSET(12) NUMBITS(2) [],
        /// Broadcast Accept Mode.
        BAM OFFSET(15) NUMBITS(1) [],
        /// Receive Buffer Size (00 = 2048 bytes when BSEX = 0).
        BSIZE OFFSET(16) NUMBITS(2) [
            Bytes2048 = 0,
            Bytes1024 = 1,
            Bytes512  = 2,
            Bytes256  = 3,
        ],
        /// VLAN Filter Enable.
        VFE OFFSET(18) NUMBITS(1) [],
        /// Buffer Size Extension (0 = standard sizes).
        BSEX OFFSET(25) NUMBITS(1) [],
        /// Strip Ethernet CRC from incoming packet.
        SECRC OFFSET(26) NUMBITS(1) [],
    ],

    /// Transmit Control (`REG_TCTL`, 0x0400).
    pub TCTL [
        /// Transmitter Enable.
        EN OFFSET(1) NUMBITS(1) [],
        /// Pad Short Packets to 64 bytes (60 + 4 FCS).
        PSP OFFSET(3) NUMBITS(1) [],
        /// Collision Threshold (recommended 0x0F).
        CT OFFSET(4) NUMBITS(8) [],
        /// Collision Distance (recommended 0x40 for full-duplex).
        COLD OFFSET(12) NUMBITS(10) [],
    ],

    /// Receive Address High (`REG_RAH0`, 0x5404).
    pub RAH [
        /// Upper 16 bits of MAC address (bytes 4 and 5).
        RAH OFFSET(0) NUMBITS(16) [],
        /// Address Select (00 = destination address).
        ASEL OFFSET(16) NUMBITS(2) [],
        /// Address Valid.
        AV OFFSET(31) NUMBITS(1) [],
    ],

    /// Modern Split & Replication RX Control (`Q_SRRCTL`, 0xC00C).
    pub SRRCTL [
        /// Receive buffer size in 1 KiB increments (2 = 2048 bytes).
        BSIZEPACKET OFFSET(0) NUMBITS(7) [],
        /// Descriptor type (1 = Advanced One-Buffer 16-byte RX descriptor).
        DESCTYPE OFFSET(25) NUMBITS(3) [
            Legacy = 0,
            AdvOneBuf = 1,
        ],
        /// Drop packets if no descriptors are available.
        DROP_EN OFFSET(31) NUMBITS(1) [],
    ],

    /// RX/TX Descriptor Control (`Q_DCTL`, 0x2828/0xC028/0x3828/0xE028).
    pub QDCTL [
        /// Queue Enable (required on igb/igc; must poll until set/cleared).
        ENABLE OFFSET(25) NUMBITS(1) [],
    ],

    /// EEPROM Read (`REG_EERD`, 0x0014) — 8254x format.
    pub EERD_8254X [
        START OFFSET(0) NUMBITS(1) [],
        DONE OFFSET(4) NUMBITS(1) [],
        ADDR OFFSET(8) NUMBITS(8) [],
        DATA OFFSET(16) NUMBITS(16) [],
    ],

    /// EEPROM Read (`REG_EERD`, 0x0014) — 8257x/I210/I350 format.
    pub EERD_MODERN [
        START OFFSET(0) NUMBITS(1) [],
        DONE OFFSET(1) NUMBITS(1) [],
        ADDR OFFSET(2) NUMBITS(14) [],
        DATA OFFSET(16) NUMBITS(16) [],
    ],

    /// MDI Control (`REG_MDIC`, 0x0020) — Clause 22 PHY read/write.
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

// ============================================================================
// Legacy 16-Byte DMA Descriptors (shared across e1000, e1000e, igb, igc)
// ============================================================================

/// RX descriptor status bits.
pub const RXD_STAT_DD: u8 = 1 << 0;
pub const RXD_STAT_EOP: u8 = 1 << 1;

/// TX descriptor command bits.
pub const TXD_CMD_EOP: u8 = 1 << 0;
pub const TXD_CMD_IFCS: u8 = 1 << 1;
pub const TXD_CMD_RS: u8 = 1 << 3;

/// TX descriptor status bits.
pub const TXD_STAT_DD: u8 = 1 << 0;

/// Intel Legacy Receive Descriptor (16 bytes, e1000/e1000e).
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

// ============================================================================
// Typed MMIO Register & Polling Helpers
// ============================================================================

use tock_registers::fields::FieldValue;
use tock_registers::{LocalRegisterCopy, RegisterLongName};

use crate::drivers::mmio::MmioRegion;
use crate::time;

/// Read a 32-bit CSR as a typed [`LocalRegisterCopy`].
#[inline]
pub fn read_reg<R: RegisterLongName>(
    mmio: &MmioRegion,
    offset: usize,
) -> LocalRegisterCopy<u32, R> {
    LocalRegisterCopy::new(mmio.read32(offset as u64))
}

/// Write a 32-bit CSR from a [`FieldValue`].
#[inline]
pub fn write_reg<R: RegisterLongName>(mmio: &MmioRegion, offset: usize, val: FieldValue<u32, R>) {
    let mut copy = LocalRegisterCopy::<u32, R>::new(0);
    copy.write(val);
    mmio.write32(offset as u64, copy.get());
}

/// Read-modify-write a 32-bit CSR using a [`FieldValue`].
#[inline]
pub fn modify_reg<R: RegisterLongName>(mmio: &MmioRegion, offset: usize, val: FieldValue<u32, R>) {
    let mut copy = read_reg::<R>(mmio, offset);
    copy.modify(val);
    mmio.write32(offset as u64, copy.get());
}

/// Poll `cond` every `step_us` microseconds until it returns `Some(T)` or `timeout_ms` elapses.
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
