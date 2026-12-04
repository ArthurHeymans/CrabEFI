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
/// EEPROM/Flash Control Register.
pub const REG_EECD: usize = 0x0010;
/// EEPROM Read Register.
pub const REG_EERD: usize = 0x0014;
/// Extended Device Control Register.
pub const REG_CTRL_EXT: usize = 0x0018;
/// MDI Control Register (Clause 22 PHY access).
pub const REG_MDIC: usize = 0x0020;
/// Interrupt Cause Read Register (read-to-clear).
pub const REG_ICR: usize = 0x00C0;
/// Interrupt Mask Clear Register (write 1s to mask).
pub const REG_IMC: usize = 0x00D8;
/// Receive Control Register.
pub const REG_RCTL: usize = 0x0100;
/// Transmit Control Register.
pub const REG_TCTL: usize = 0x0400;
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
        /// PHY Reset Asserted.
        PHYRA OFFSET(10) NUMBITS(1) [],
        /// GIO Master Enable Status (clears when PCIe master DMA is idle).
        GIO_MASTER_EN OFFSET(19) NUMBITS(1) [],
    ],

    /// EEPROM/Flash Control (`REG_EECD`, 0x0010).
    pub EECD [
        /// NVM Auto-Read Done (set once hardware finishes post-reset NVM reload).
        AUTO_RD OFFSET(9) NUMBITS(1) [],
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
