use tock_registers::{Read, Write, register_bitfields, register_map};

use crate::arch::x86::port_regs::PortIo;

register_bitfields! [
    u16,
    /// USB Command Register (offset 0x00)
    pub USBCMD [
        /// Run/Stop
        RS OFFSET(0) NUMBITS(1) [],
        /// Host Controller Reset
        HCRESET OFFSET(1) NUMBITS(1) [],
        /// Global Reset
        GRESET OFFSET(2) NUMBITS(1) [],
        /// Enter Global Suspend Mode
        EGSM OFFSET(3) NUMBITS(1) [],
        /// Force Global Resume
        FGR OFFSET(4) NUMBITS(1) [],
        /// Software Debug
        SWDBG OFFSET(5) NUMBITS(1) [],
        /// Configure Flag
        CF OFFSET(6) NUMBITS(1) [],
        /// Max Packet (1 = 64 bytes)
        MAXP OFFSET(7) NUMBITS(1) []
    ],

    /// USB Status Register (offset 0x02)
    pub USBSTS [
        /// USB Interrupt
        USBINT OFFSET(0) NUMBITS(1) [],
        /// USB Error Interrupt
        USBERRINT OFFSET(1) NUMBITS(1) [],
        /// Resume Detect
        RESDET OFFSET(2) NUMBITS(1) [],
        /// Host System Error
        HSERR OFFSET(3) NUMBITS(1) [],
        /// Host Controller Process Error
        HCPE OFFSET(4) NUMBITS(1) [],
        /// Host Controller Halted
        HCHALTED OFFSET(5) NUMBITS(1) []
    ],

    /// USB Interrupt Enable Register (offset 0x04)
    pub USBINTR [
        /// Timeout/CRC Interrupt Enable
        TOCRC OFFSET(0) NUMBITS(1) [],
        /// Resume Interrupt Enable
        RESUME OFFSET(1) NUMBITS(1) [],
        /// Interrupt On Complete Enable
        IOC OFFSET(2) NUMBITS(1) [],
        /// Short Packet Interrupt Enable
        SP OFFSET(3) NUMBITS(1) []
    ],

    /// Frame Number Register (offset 0x06)
    pub FRNUM [
        /// Frame Number (0-1023)
        FN OFFSET(0) NUMBITS(11) []
    ],

    /// Port Status/Control Register (offset 0x10 / 0x12)
    pub PORTSC [
        /// Current Connect Status (RO)
        CCS OFFSET(0) NUMBITS(1) [],
        /// Connect Status Change (RWC)
        CSC OFFSET(1) NUMBITS(1) [],
        /// Port Enabled (RW)
        PE OFFSET(2) NUMBITS(1) [],
        /// Port Enable Change (RWC)
        PEC OFFSET(3) NUMBITS(1) [],
        /// Line Status D+ (RO)
        LS_DPLUS OFFSET(4) NUMBITS(1) [],
        /// Line Status D- (RO)
        LS_DMINUS OFFSET(5) NUMBITS(1) [],
        /// Resume Detect (RW)
        RD OFFSET(6) NUMBITS(1) [],
        /// Reserved (always 1)
        RESERVED OFFSET(7) NUMBITS(1) [],
        /// Low Speed Device Attached (RO)
        LSDA OFFSET(8) NUMBITS(1) [],
        /// Port Reset (RW)
        PR OFFSET(9) NUMBITS(1) [],
        /// Suspend (RW)
        SUSPEND OFFSET(12) NUMBITS(1) []
    ]
];

register_map! {
    #![bus(PortIo)]
    /// UHCI I/O registers
    pub uhci {
        /// USB Command
        0x00 => usbcmd: USBCMD::Register { Read, Write },
        /// USB Status
        0x02 => usbsts: USBSTS::Register { Read, Write },
        /// USB Interrupt Enable
        0x04 => usbintr: USBINTR::Register { Read, Write },
        /// Frame Number
        0x06 => frnum: FRNUM::Register { Read, Write },
        /// Frame List Base Address
        0x08 => flbaseadd: u32 { Read, Write },
        /// Start of Frame Modify
        0x0c => sofmod: u8 { Read, Write },
        0x0d => _,
        /// Port Status and Control
        0x10 => portsc: [uhci_portsc; 2],
    },

    /// Port Status and Control
    pub uhci_portsc: PORTSC::Register { Read, Write },
}
