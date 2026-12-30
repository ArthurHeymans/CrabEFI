use tock_registers::{Read, Write, register_bitfields, register_map};

use crate::drivers::mmio::Mmio;

register_bitfields! [
    u32,
    /// SD and MMC R1 card status, distinct from host interrupt status.
    pub R1 [
        READY_FOR_DATA OFFSET(8) NUMBITS(1) [],
        CURRENT_STATE OFFSET(9) NUMBITS(4) [Transfer = 4, Sending = 5, Receiving = 6, Programming = 7],
        ERASE_RESET OFFSET(13) NUMBITS(1) [],
        WP_ERASE_SKIP OFFSET(15) NUMBITS(1) [],
        CSD_OVERWRITE OFFSET(16) NUMBITS(1) [],
        ERROR OFFSET(19) NUMBITS(1) [],
        CC_ERROR OFFSET(20) NUMBITS(1) [],
        CARD_ECC_FAILED OFFSET(21) NUMBITS(1) [],
        ILLEGAL_COMMAND OFFSET(22) NUMBITS(1) [],
        COM_CRC_ERROR OFFSET(23) NUMBITS(1) [],
        LOCK_UNLOCK_FAILED OFFSET(24) NUMBITS(1) [],
        CARD_IS_LOCKED OFFSET(25) NUMBITS(1) [],
        WP_VIOLATION OFFSET(26) NUMBITS(1) [],
        ERASE_PARAM OFFSET(27) NUMBITS(1) [],
        ERASE_SEQ_ERROR OFFSET(28) NUMBITS(1) [],
        BLOCK_LEN_ERROR OFFSET(29) NUMBITS(1) [],
        ADDRESS_ERROR OFFSET(30) NUMBITS(1) [],
        OUT_OF_RANGE OFFSET(31) NUMBITS(1) []
    ],
    /// Present State Register (0x24)
    pub PRESENT_STATE [
        CMD_INHIBIT OFFSET(0) NUMBITS(1) [],
        DAT_INHIBIT OFFSET(1) NUMBITS(1) [],
        DAT_ACTIVE OFFSET(2) NUMBITS(1) [],
        RETUNE_REQUEST OFFSET(3) NUMBITS(1) [],
        WRITE_ACTIVE OFFSET(8) NUMBITS(1) [],
        READ_ACTIVE OFFSET(9) NUMBITS(1) [],
        BUFFER_WRITE_ENABLE OFFSET(10) NUMBITS(1) [],
        BUFFER_READ_ENABLE OFFSET(11) NUMBITS(1) [],
        CARD_INSERTED OFFSET(16) NUMBITS(1) [],
        CARD_STABLE OFFSET(17) NUMBITS(1) [],
        CARD_DETECT_PIN OFFSET(18) NUMBITS(1) [],
        WRITE_PROTECT OFFSET(19) NUMBITS(1) [],
        /// DAT[3:0] Line Signal Level
        DAT_LEVEL OFFSET(20) NUMBITS(4) []
    ],

    /// Interrupt Status Register (0x30)
    pub INT_STATUS [
        CMD_COMPLETE OFFSET(0) NUMBITS(1) [],
        TRANSFER_COMPLETE OFFSET(1) NUMBITS(1) [],
        BLOCK_GAP OFFSET(2) NUMBITS(1) [],
        DMA_INT OFFSET(3) NUMBITS(1) [],
        BUFFER_WRITE_READY OFFSET(4) NUMBITS(1) [],
        BUFFER_READ_READY OFFSET(5) NUMBITS(1) [],
        CARD_INSERT OFFSET(6) NUMBITS(1) [],
        CARD_REMOVE OFFSET(7) NUMBITS(1) [],
        CARD_INT OFFSET(8) NUMBITS(1) [],
        ERROR OFFSET(15) NUMBITS(1) [],
        CMD_TIMEOUT OFFSET(16) NUMBITS(1) [],
        CMD_CRC OFFSET(17) NUMBITS(1) [],
        CMD_END_BIT OFFSET(18) NUMBITS(1) [],
        CMD_INDEX OFFSET(19) NUMBITS(1) [],
        DATA_TIMEOUT OFFSET(20) NUMBITS(1) [],
        DATA_CRC OFFSET(21) NUMBITS(1) [],
        DATA_END_BIT OFFSET(22) NUMBITS(1) [],
        CURRENT_LIMIT OFFSET(23) NUMBITS(1) [],
        AUTO_CMD OFFSET(24) NUMBITS(1) [],
        ADMA OFFSET(25) NUMBITS(1) []
    ],

    /// Capabilities Register (0x40)
    pub CAPABILITIES [
        TIMEOUT_CLK_FREQ OFFSET(0) NUMBITS(6) [],
        /// 0=KHz, 1=MHz
        TIMEOUT_CLK_UNIT OFFSET(7) NUMBITS(1) [],
        BASE_CLK_FREQ OFFSET(8) NUMBITS(8) [],
        MAX_BLOCK_LEN OFFSET(16) NUMBITS(2) [],
        SUPPORT_8BIT OFFSET(18) NUMBITS(1) [],
        SUPPORT_ADMA2 OFFSET(19) NUMBITS(1) [],
        SUPPORT_ADMA1 OFFSET(20) NUMBITS(1) [],
        SUPPORT_HIGHSPEED OFFSET(21) NUMBITS(1) [],
        SUPPORT_SDMA OFFSET(22) NUMBITS(1) [],
        SUPPORT_SUSPEND OFFSET(23) NUMBITS(1) [],
        SUPPORT_3V3 OFFSET(24) NUMBITS(1) [],
        SUPPORT_3V0 OFFSET(25) NUMBITS(1) [],
        SUPPORT_1V8 OFFSET(26) NUMBITS(1) [],
        SUPPORT_64BIT OFFSET(28) NUMBITS(1) []
    ],

    /// Capabilities 1 Register (0x44)
    pub CAPABILITIES_1 [
        SUPPORT_SDR50 OFFSET(0) NUMBITS(1) [],
        SUPPORT_SDR104 OFFSET(1) NUMBITS(1) [],
        SUPPORT_DDR50 OFFSET(2) NUMBITS(1) [],
        USE_SDR50_TUNING OFFSET(13) NUMBITS(1) [],
        CLK_MULTIPLIER OFFSET(16) NUMBITS(8) [],
        SUPPORT_HS400 OFFSET(31) NUMBITS(1) []
    ]
];

register_bitfields! [
    u16,
    /// Block Size Register (0x04)
    pub BLOCK_SIZE [
        BLOCK_SIZE OFFSET(0) NUMBITS(12) [],
        SDMA_BOUNDARY OFFSET(12) NUMBITS(3) []
    ],

    /// Transfer Mode Register (0x0C)
    pub TRANSFER_MODE [
        DMA_ENABLE OFFSET(0) NUMBITS(1) [],
        BLOCK_COUNT_ENABLE OFFSET(1) NUMBITS(1) [],
        AUTO_CMD12 OFFSET(2) NUMBITS(1) [],
        AUTO_CMD23 OFFSET(3) NUMBITS(1) [],
        /// 1=read, 0=write
        DATA_DIRECTION OFFSET(4) NUMBITS(1) [Write = 0, Read = 1],
        MULTI_BLOCK OFFSET(5) NUMBITS(1) []
    ],

    /// Command Register (0x0E)
    pub COMMAND [
        RESPONSE_TYPE OFFSET(0) NUMBITS(2) [
            None = 0,
            Long136 = 1,
            Short48 = 2,
            Short48Busy = 3
        ],
        CRC_CHECK OFFSET(3) NUMBITS(1) [],
        INDEX_CHECK OFFSET(4) NUMBITS(1) [],
        DATA_PRESENT OFFSET(5) NUMBITS(1) [],
        CMD_TYPE OFFSET(6) NUMBITS(2) [Abort = 3],
        CMD_INDEX OFFSET(8) NUMBITS(6) []
    ],

    /// Clock Control Register (0x2C)
    pub CLOCK_CONTROL [
        INTERNAL_CLK_EN OFFSET(0) NUMBITS(1) [],
        INTERNAL_CLK_STABLE OFFSET(1) NUMBITS(1) [],
        SD_CLK_EN OFFSET(2) NUMBITS(1) [],
        PROG_CLK_MODE OFFSET(5) NUMBITS(1) [],
        FREQ_SELECT_HI OFFSET(6) NUMBITS(2) [],
        FREQ_SELECT OFFSET(8) NUMBITS(8) []
    ],

    /// Host Control 2 Register (0x3E)
    pub HOST_CONTROL2 [
        UHS_MODE OFFSET(0) NUMBITS(3) [
            SDR12 = 0,
            SDR25 = 1,
            SDR50 = 2,
            SDR104 = 3,
            DDR50 = 4,
            HS400 = 5
        ],
        SIGNALING_1V8 OFFSET(3) NUMBITS(1) [],
        DRIVER_STRENGTH OFFSET(4) NUMBITS(2) [
            TypeB = 0,
            TypeA = 1,
            TypeC = 2,
            TypeD = 3
        ],
        EXEC_TUNING OFFSET(6) NUMBITS(1) [],
        SAMPLING_CLK OFFSET(7) NUMBITS(1) [],
        PRESET_VALUE_EN OFFSET(15) NUMBITS(1) []
    ],

    /// Host Version Register (0xFE)
    pub HOST_VERSION [
        SPEC_VERSION OFFSET(0) NUMBITS(8) [],
        VENDOR_VERSION OFFSET(8) NUMBITS(8) []
    ]
];

register_bitfields! [
    u8,
    /// Host Control Register (0x28)
    pub HOST_CONTROL [
        LED OFFSET(0) NUMBITS(1) [],
        /// 1=4-bit
        DATA_WIDTH_4BIT OFFSET(1) NUMBITS(1) [],
        HIGH_SPEED OFFSET(2) NUMBITS(1) [],
        DMA_SELECT OFFSET(3) NUMBITS(2) [
            SDMA = 0,
            ADMA1 = 1,
            ADMA32 = 2,
            ADMA64 = 3
        ],
        /// 1=8-bit
        DATA_WIDTH_8BIT OFFSET(5) NUMBITS(1) [],
        CD_TEST_LEVEL OFFSET(6) NUMBITS(1) [],
        CD_SIGNAL_SEL OFFSET(7) NUMBITS(1) []
    ],

    /// Power Control Register (0x29)
    pub POWER_CONTROL [
        BUS_POWER OFFSET(0) NUMBITS(1) [],
        BUS_VOLTAGE OFFSET(1) NUMBITS(3) [
            V3_3 = 7,
            V3_0 = 6,
            V1_8 = 5
        ]
    ],

    /// Software Reset Register (0x2F)
    pub SOFTWARE_RESET [
        RESET_ALL OFFSET(0) NUMBITS(1) [],
        RESET_CMD OFFSET(1) NUMBITS(1) [],
        RESET_DATA OFFSET(2) NUMBITS(1) []
    ]
];

register_map! {
    #![bus(Mmio)]
    pub sdhci {
        /// SDMA System Address / Argument 2
        0x00 => sdma_addr: u32 { Read, Write },
        /// Block Size Register
        0x04 => block_size: BLOCK_SIZE::Register { Read, Write },
        /// Block Count Register
        0x06 => block_count: u16 { Read, Write },
        /// Argument Register
        0x08 => argument: u32 { Read, Write },
        /// Transfer Mode Register
        0x0c => transfer_mode: TRANSFER_MODE::Register { Read, Write },
        /// Command Register
        0x0e => command: COMMAND::Register { Read, Write },
        /// Response Register 0
        0x10 => response0: u32 { Read },
        /// Response Register 1
        0x14 => response1: u32 { Read },
        /// Response Register 2
        0x18 => response2: u32 { Read },
        /// Response Register 3
        0x1c => response3: u32 { Read },
        /// Buffer Data Port Register
        0x20 => buffer_data: u32 { Read, Write },
        /// Present State Register
        0x24 => present_state: PRESENT_STATE::Register { Read },
        /// Host Control Register
        0x28 => host_control: HOST_CONTROL::Register { Read, Write },
        /// Power Control Register
        0x29 => power_control: POWER_CONTROL::Register { Read, Write },
        /// Block Gap Control Register
        0x2a => block_gap_control: u8 { Read, Write },
        /// Wakeup Control Register
        0x2b => wakeup_control: u8 { Read, Write },
        /// Clock Control Register
        0x2c => clock_control: CLOCK_CONTROL::Register { Read, Write },
        /// Timeout Control Register
        0x2e => timeout_control: u8 { Read, Write },
        /// Software Reset Register
        0x2f => software_reset: SOFTWARE_RESET::Register { Read, Write },
        /// Normal Interrupt Status Register
        0x30 => int_status: INT_STATUS::Register { Read, Write },
        /// Normal Interrupt Status Enable Register
        0x34 => int_enable: INT_STATUS::Register { Read, Write },
        /// Normal Interrupt Signal Enable Register
        0x38 => signal_enable: INT_STATUS::Register { Read, Write },
        /// Auto CMD Error Status Register
        0x3c => acmd_error: u16 { Read },
        /// Host Control 2 Register
        0x3e => host_control2: HOST_CONTROL2::Register { Read, Write },
        /// Capabilities Register
        0x40 => capabilities: CAPABILITIES::Register { Read },
        /// Capabilities Register 1
        0x44 => capabilities_1: CAPABILITIES_1::Register { Read },
        /// Maximum Current Capabilities Register
        0x48 => max_current: u32 { Read },
        0x4c => _,
        /// Force Event Register for Auto CMD Error Status
        0x50 => force_acmd_error: u16 { Write },
        /// Force Event Register for Error Interrupt Status
        0x52 => force_error: u16 { Write },
        /// ADMA Error Status Register
        0x54 => adma_error: u8 { Read },
        0x55 => _,
        /// Slot Interrupt Status Register
        0xfc => slot_int_status: u16 { Read },
        /// Host Controller Version Register
        0xfe => host_version: HOST_VERSION::Register { Read },
    }
}

/// SDHCI Specification Version 3.00
pub const SDHCI_SPEC_300: u8 = 2;

/// Default SDMA buffer boundary argument (7 = 512KB)
pub const SDHCI_DEFAULT_BOUNDARY_ARG: u16 = 7;

pub const MMC_CMD_GO_IDLE_STATE: u8 = 0;
pub const MMC_CMD_SEND_OP_COND: u8 = 1;
pub const MMC_CMD_ALL_SEND_CID: u8 = 2;
pub const MMC_CMD_SET_RELATIVE_ADDR: u8 = 3;
pub const MMC_CMD_SEND_EXT_CSD: u8 = 8;
pub const MMC_CMD_SELECT_CARD: u8 = 7;
pub const MMC_CMD_SEND_CSD: u8 = 9;
pub const MMC_CMD_STOP_TRANSMISSION: u8 = 12;
pub const MMC_CMD_SET_BLOCKLEN: u8 = 16;
pub const MMC_CMD_READ_SINGLE_BLOCK: u8 = 17;
pub const MMC_CMD_READ_MULTIPLE_BLOCK: u8 = 18;
pub const MMC_CMD_SEND_STATUS: u8 = 13;
pub const MMC_CMD_WRITE_BLOCK: u8 = 24;
pub const MMC_CMD_WRITE_MULTIPLE_BLOCK: u8 = 25;
pub const MMC_CMD_APP_CMD: u8 = 55;

pub const SD_CMD_SEND_RELATIVE_ADDR: u8 = 3;
pub const SD_CMD_SWITCH_FUNC: u8 = 6;
pub const SD_CMD_SEND_IF_COND: u8 = 8;
pub const SD_CMD_APP_SET_BUS_WIDTH: u8 = 6;
pub const SD_CMD_APP_SEND_OP_COND: u8 = 41;

/// Card is busy (bit 31 = 0 means busy)
pub const OCR_BUSY: u32 = 1 << 31;
/// Card Capacity Status (HCS) - set for SDHC/SDXC
pub const OCR_HCS: u32 = 1 << 30;
/// 1.65V - 1.95V
pub const OCR_VDD_1V8: u32 = 1 << 7;
/// 2.9V - 3.1V
pub const OCR_VDD_3V0: u32 = (1 << 17) | (1 << 18);
/// 3.2V - 3.4V
pub const OCR_VDD_3V3: u32 = (1 << 20) | (1 << 21);

pub const MMC_RSP_NONE: u8 = 0;
pub const MMC_RSP_R1: u8 = 1;
pub const MMC_RSP_R1B: u8 = 2;
/// 136-bit CID/CSD response
pub const MMC_RSP_R2: u8 = 3;
pub const MMC_RSP_R3: u8 = 4;
pub const MMC_RSP_R6: u8 = 5;
pub const MMC_RSP_R7: u8 = 6;
