use tock_registers::{Read, Write, register_bitfields, register_map};

use crate::drivers::mmio::Mmio;

register_bitfields! [
    u16,
    pub IDENTIFY_COMMANDS [
        FLUSH_CACHE OFFSET(12) NUMBITS(1) [],
        FLUSH_CACHE_EXT OFFSET(13) NUMBITS(1) [],
        VALIDITY OFFSET(14) NUMBITS(2) [Valid = 1]
    ],
    pub IDENTIFY_FEATURES [WRITE_CACHE OFFSET(5) NUMBITS(1) []]
];

register_bitfields! [
    u32,
    /// Command list header, DWORD 0 (AHCI 1.3.1 §4.2.2).
    pub COMMAND_HEADER [
        CFL OFFSET(0) NUMBITS(5) [],
        ATAPI OFFSET(5) NUMBITS(1) [],
        WRITE OFFSET(6) NUMBITS(1) [],
        PRDTL OFFSET(16) NUMBITS(16) []
    ],

    pub CAP [
        /// Number of Ports (0's based)
        NP OFFSET(0) NUMBITS(5) [],
        SXS OFFSET(5) NUMBITS(1) [],
        EMS OFFSET(6) NUMBITS(1) [],
        CCCS OFFSET(7) NUMBITS(1) [],
        /// Number of Command Slots (0's based)
        NCS OFFSET(8) NUMBITS(5) [],
        PSC OFFSET(13) NUMBITS(1) [],
        SSC OFFSET(14) NUMBITS(1) [],
        PMD OFFSET(15) NUMBITS(1) [],
        FBSS OFFSET(16) NUMBITS(1) [],
        SPM OFFSET(17) NUMBITS(1) [],
        SAM OFFSET(18) NUMBITS(1) [],
        ISS OFFSET(20) NUMBITS(4) [],
        SCLO OFFSET(24) NUMBITS(1) [],
        SAL OFFSET(25) NUMBITS(1) [],
        SALP OFFSET(26) NUMBITS(1) [],
        SSS OFFSET(27) NUMBITS(1) [],
        SMPS OFFSET(28) NUMBITS(1) [],
        SSNTF OFFSET(29) NUMBITS(1) [],
        SNCQ OFFSET(30) NUMBITS(1) [],
        S64A OFFSET(31) NUMBITS(1) []
    ],

    pub GHC [
        HR OFFSET(0) NUMBITS(1) [],
        IE OFFSET(1) NUMBITS(1) [],
        MRSM OFFSET(2) NUMBITS(1) [],
        AE OFFSET(31) NUMBITS(1) []
    ],

    /// Interrupt Status (IS) Register - each bit represents a port
    pub IS [
        IPS OFFSET(0) NUMBITS(32) []
    ],

    pub PI [
        PI OFFSET(0) NUMBITS(32) []
    ],

    pub VS [
        MNR OFFSET(0) NUMBITS(16) [],
        MJR OFFSET(16) NUMBITS(16) []
    ],

    pub CAP2 [
        BOH OFFSET(0) NUMBITS(1) [],
        NVMP OFFSET(1) NUMBITS(1) [],
        APST OFFSET(2) NUMBITS(1) [],
        SDS OFFSET(3) NUMBITS(1) [],
        SADM OFFSET(4) NUMBITS(1) [],
        DESO OFFSET(5) NUMBITS(1) []
    ],

    pub BOHC [
        BOS OFFSET(0) NUMBITS(1) [],
        OOS OFFSET(1) NUMBITS(1) [],
        SOOE OFFSET(2) NUMBITS(1) [],
        OOC OFFSET(3) NUMBITS(1) [],
        BB OFFSET(4) NUMBITS(1) []
    ],

    pub PORT_CMD [
        ST OFFSET(0) NUMBITS(1) [],
        SUD OFFSET(1) NUMBITS(1) [],
        POD OFFSET(2) NUMBITS(1) [],
        CLO OFFSET(3) NUMBITS(1) [],
        FRE OFFSET(4) NUMBITS(1) [],
        CCS OFFSET(8) NUMBITS(5) [],
        MPSS OFFSET(13) NUMBITS(1) [],
        FR OFFSET(14) NUMBITS(1) [],
        CR OFFSET(15) NUMBITS(1) [],
        CPS OFFSET(16) NUMBITS(1) [],
        PMA OFFSET(17) NUMBITS(1) [],
        HPCP OFFSET(18) NUMBITS(1) [],
        MPSP OFFSET(19) NUMBITS(1) [],
        CPD OFFSET(20) NUMBITS(1) [],
        ESP OFFSET(21) NUMBITS(1) [],
        FBSCP OFFSET(22) NUMBITS(1) [],
        APSTE OFFSET(23) NUMBITS(1) [],
        ATAPI OFFSET(24) NUMBITS(1) [],
        DLAE OFFSET(25) NUMBITS(1) [],
        ALPE OFFSET(26) NUMBITS(1) [],
        ASP OFFSET(27) NUMBITS(1) [],
        ICC OFFSET(28) NUMBITS(4) [
            NoOp = 0,
            Active = 1,
            Partial = 2,
            Slumber = 6,
            DevSleep = 8
        ]
    ],

    pub PORT_TFD [
        STS_ERR OFFSET(0) NUMBITS(1) [],
        STS_CS1 OFFSET(1) NUMBITS(2) [],
        STS_DRQ OFFSET(3) NUMBITS(1) [],
        STS_CS2 OFFSET(4) NUMBITS(3) [],
        STS_BSY OFFSET(7) NUMBITS(1) [],
        ERR OFFSET(8) NUMBITS(8) []
    ],

    pub PORT_SSTS [
        DET OFFSET(0) NUMBITS(4) [
            NotPresent = 0,
            PresentNoComm = 1,
            PresentComm = 3,
            PhyOffline = 4
        ],
        SPD OFFSET(4) NUMBITS(4) [
            NoDevice = 0,
            Gen1 = 1,
            Gen2 = 2,
            Gen3 = 3
        ],
        IPM OFFSET(8) NUMBITS(4) [
            NotPresent = 0,
            Active = 1,
            Partial = 2,
            Slumber = 6,
            DevSleep = 8
        ]
    ],

    pub PORT_SCTL [
        DET OFFSET(0) NUMBITS(4) [
            NoAction = 0,
            Comreset = 1,
            DisableSata = 4
        ],
        SPD OFFSET(4) NUMBITS(4) [],
        IPM OFFSET(8) NUMBITS(4) []
    ],

    pub PORT_SERR [
        DIAG_I OFFSET(0) NUMBITS(1) [],
        DIAG_M OFFSET(1) NUMBITS(1) [],
        ERR_T OFFSET(8) NUMBITS(1) [],
        ERR_C OFFSET(9) NUMBITS(1) [],
        ERR_P OFFSET(10) NUMBITS(1) [],
        ERR_E OFFSET(11) NUMBITS(1) [],
        DIAG_N OFFSET(16) NUMBITS(1) [],
        DIAG_I2 OFFSET(17) NUMBITS(1) [],
        DIAG_W OFFSET(18) NUMBITS(1) [],
        DIAG_B OFFSET(19) NUMBITS(1) [],
        DIAG_D OFFSET(20) NUMBITS(1) [],
        DIAG_C OFFSET(21) NUMBITS(1) [],
        DIAG_H OFFSET(22) NUMBITS(1) [],
        DIAG_S OFFSET(23) NUMBITS(1) [],
        DIAG_T OFFSET(24) NUMBITS(1) [],
        DIAG_F OFFSET(25) NUMBITS(1) [],
        DIAG_X OFFSET(26) NUMBITS(1) []
    ],

    pub PORT_IS [
        DHRS OFFSET(0) NUMBITS(1) [],
        PSS OFFSET(1) NUMBITS(1) [],
        DSS OFFSET(2) NUMBITS(1) [],
        SDBS OFFSET(3) NUMBITS(1) [],
        UFS OFFSET(4) NUMBITS(1) [],
        DPS OFFSET(5) NUMBITS(1) [],
        PCS OFFSET(6) NUMBITS(1) [],
        DMPS OFFSET(7) NUMBITS(1) [],
        PRCS OFFSET(22) NUMBITS(1) [],
        IPMS OFFSET(23) NUMBITS(1) [],
        OFS OFFSET(24) NUMBITS(1) [],
        INFS OFFSET(26) NUMBITS(1) [],
        IFS OFFSET(27) NUMBITS(1) [],
        HBDS OFFSET(28) NUMBITS(1) [],
        HBFS OFFSET(29) NUMBITS(1) [],
        TFES OFFSET(30) NUMBITS(1) [],
        CPDS OFFSET(31) NUMBITS(1) []
    ],

    pub PORT_IE [
        DHRE OFFSET(0) NUMBITS(1) [],
        PSE OFFSET(1) NUMBITS(1) [],
        DSE OFFSET(2) NUMBITS(1) [],
        SDBE OFFSET(3) NUMBITS(1) [],
        UFE OFFSET(4) NUMBITS(1) [],
        DPE OFFSET(5) NUMBITS(1) [],
        PCE OFFSET(6) NUMBITS(1) [],
        DMPE OFFSET(7) NUMBITS(1) [],
        PRCE OFFSET(22) NUMBITS(1) [],
        IPME OFFSET(23) NUMBITS(1) [],
        OFE OFFSET(24) NUMBITS(1) [],
        INFE OFFSET(26) NUMBITS(1) [],
        IFE OFFSET(27) NUMBITS(1) [],
        HBDE OFFSET(28) NUMBITS(1) [],
        HBFE OFFSET(29) NUMBITS(1) [],
        TFEE OFFSET(30) NUMBITS(1) [],
        CPDE OFFSET(31) NUMBITS(1) []
    ]
];

register_map! {
    #![bus(Mmio)]
    /// AHCI HBA Generic Host Control registers
    pub ahci_hba {
        /// Host Capabilities
        0x00 => cap: CAP::Register { Read },
        /// Global HBA Control
        0x04 => ghc: GHC::Register { Read, Write },
        /// Interrupt Status
        0x08 => is: IS::Register { Read, Write },
        /// Ports Implemented
        0x0c => pi: PI::Register { Read },
        /// Version
        0x10 => vs: VS::Register { Read },
        /// Command Completion Coalescing Control
        0x14 => ccc_ctl: u32 { Read, Write },
        /// Command Completion Coalescing Ports
        0x18 => ccc_ports: u32 { Read, Write },
        /// Enclosure Management Location
        0x1c => em_loc: u32 { Read },
        /// Enclosure Management Control
        0x20 => em_ctl: u32 { Read, Write },
        /// Host Capabilities Extended
        0x24 => cap2: CAP2::Register { Read },
        /// BIOS/OS Handoff Control and Status
        0x28 => bohc: BOHC::Register { Read, Write },
        0x2c => _,
        /// Port registers; PI says which exist
        0x100 => ports: [ahci_port; 32],
    },

    /// AHCI Port registers
    pub ahci_port {
        /// Port Command List Base Address
        0x00 => clb: u32 { Read, Write },
        /// Port Command List Base Address Upper
        0x04 => clbu: u32 { Read, Write },
        /// Port FIS Base Address
        0x08 => fb: u32 { Read, Write },
        /// Port FIS Base Address Upper
        0x0c => fbu: u32 { Read, Write },
        /// Port Interrupt Status
        0x10 => is: PORT_IS::Register { Read, Write },
        /// Port Interrupt Enable
        0x14 => ie: PORT_IE::Register { Read, Write },
        /// Port Command and Status
        0x18 => cmd: PORT_CMD::Register { Read, Write },
        0x1c => _,
        /// Port Task File Data
        0x20 => tfd: PORT_TFD::Register { Read },
        /// Port Signature
        0x24 => sig: u32 { Read },
        /// Port Serial ATA Status
        0x28 => ssts: PORT_SSTS::Register { Read },
        /// Port Serial ATA Control
        0x2c => sctl: PORT_SCTL::Register { Read, Write },
        /// Port Serial ATA Error
        0x30 => serr: PORT_SERR::Register { Read, Write },
        /// Port Serial ATA Active
        0x34 => sact: u32 { Read, Write },
        /// Port Command Issue
        0x38 => ci: u32 { Read, Write },
        /// Port Serial ATA Notification
        0x3c => sntf: u32 { Read, Write },
        /// Port FIS-based Switching Control
        0x40 => fbs: u32 { Read, Write },
        /// Port Device Sleep
        0x44 => devslp: u32 { Read, Write },
        0x48 => _: 0x38,
    }
}

pub const SATA_SIG_ATA: u32 = 0x00000101;
pub const SATA_SIG_ATAPI: u32 = 0xEB140101;
pub const SATA_SIG_SEMB: u32 = 0xC33C0101;
pub const SATA_SIG_PM: u32 = 0x96690101;

pub const FIS_TYPE_REG_H2D: u8 = 0x27;
pub const FIS_TYPE_REG_D2H: u8 = 0x34;
pub const FIS_TYPE_DMA_ACT: u8 = 0x39;
pub const FIS_TYPE_DMA_SETUP: u8 = 0x41;
pub const FIS_TYPE_DATA: u8 = 0x46;
pub const FIS_TYPE_PIO_SETUP: u8 = 0x5F;
pub const FIS_TYPE_DEV_BITS: u8 = 0xA1;

pub const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub const ATA_CMD_WRITE_DMA: u8 = 0xca;
pub const ATA_CMD_FLUSH_CACHE: u8 = 0xe7;
pub const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xea;
pub const ATA_CMD_IDENTIFY: u8 = 0xEC;
pub const ATA_CMD_IDENTIFY_PACKET: u8 = 0xA1;
pub const ATA_CMD_PACKET: u8 = 0xA0;

// TRUSTED commands carry TCG Opal and IEEE 1667 traffic.
pub const ATA_CMD_TRUSTED_NON_DATA: u8 = 0x5B;
pub const ATA_CMD_TRUSTED_RECEIVE: u8 = 0x5C;
pub const ATA_CMD_TRUSTED_RECEIVE_DMA: u8 = 0x5D;
pub const ATA_CMD_TRUSTED_SEND: u8 = 0x5E;
pub const ATA_CMD_TRUSTED_SEND_DMA: u8 = 0x5F;

pub const SCSI_CMD_READ_10: u8 = 0x28;
pub const SCSI_CMD_READ_12: u8 = 0xA8;
pub const SCSI_CMD_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_CMD_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_CMD_REQUEST_SENSE: u8 = 0x03;
