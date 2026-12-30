pub mod uart16550 {
    use tock_registers::{Read, Write, register_bitfields, register_map};

    use crate::drivers::serial::Uart16550Bus;

    register_bitfields![u8,
        /// Interrupt Enable Register (offset 1)
        pub IER [
            /// Enable Received Data Available Interrupt
            ERBFI OFFSET(0) NUMBITS(1) [],
            /// Enable Transmitter Holding Register Empty Interrupt
            ETBEI OFFSET(1) NUMBITS(1) [],
            /// Enable Receiver Line Status Interrupt
            ELSI OFFSET(2) NUMBITS(1) [],
            /// Enable Modem Status Interrupt
            EDSSI OFFSET(3) NUMBITS(1) [],
        ],

        /// Interrupt Identification Register (offset 2, read-only)
        pub IIR [
            /// Interrupt Pending (0 = interrupt pending)
            INT_PEND OFFSET(0) NUMBITS(1) [],
            /// Interrupt ID
            INT_ID OFFSET(1) NUMBITS(3) [
                ModemStatus = 0,
                TxEmpty = 1,
                RxAvailable = 2,
                LineStatus = 3,
                CharTimeout = 6,
            ],
            /// FIFOs Enabled
            FIFOS_ENABLED OFFSET(6) NUMBITS(2) [],
        ],

        /// FIFO Control Register (offset 2, write-only)
        pub FCR [
            /// FIFO Enable
            FIFOE OFFSET(0) NUMBITS(1) [],
            /// Receiver FIFO Reset
            RFIFOR OFFSET(1) NUMBITS(1) [],
            /// Transmitter FIFO Reset
            XFIFOR OFFSET(2) NUMBITS(1) [],
            /// DMA Mode Select
            DMA OFFSET(3) NUMBITS(1) [],
            /// Receiver Trigger Level
            RCVR_TRIGGER OFFSET(6) NUMBITS(2) [
                Bytes1 = 0,
                Bytes4 = 1,
                Bytes8 = 2,
                Bytes14 = 3,
            ],
        ],

        /// Line Control Register (offset 3)
        pub LCR [
            /// Word Length Select
            WLS OFFSET(0) NUMBITS(2) [
                Bits5 = 0,
                Bits6 = 1,
                Bits7 = 2,
                Bits8 = 3,
            ],
            /// Number of Stop Bits (0 = 1 stop bit, 1 = 1.5/2 stop bits)
            STB OFFSET(2) NUMBITS(1) [],
            /// Parity Enable
            PEN OFFSET(3) NUMBITS(1) [],
            /// Even Parity Select
            EPS OFFSET(4) NUMBITS(1) [],
            /// Stick Parity Select
            SP OFFSET(5) NUMBITS(1) [],
            /// Set Break
            SBRK OFFSET(6) NUMBITS(1) [],
            /// Divisor Latch Access Bit
            DLAB OFFSET(7) NUMBITS(1) [],
        ],

        /// Modem Control Register (offset 4)
        pub MCR [
            /// Data Terminal Ready
            DTR OFFSET(0) NUMBITS(1) [],
            /// Request To Send
            RTS OFFSET(1) NUMBITS(1) [],
            /// Out1
            OUT1 OFFSET(2) NUMBITS(1) [],
            /// Out2 (enables IRQ in PC-compatible mode)
            OUT2 OFFSET(3) NUMBITS(1) [],
            /// Loopback Mode
            LOOP_MODE OFFSET(4) NUMBITS(1) [],
        ],

        /// Line Status Register (offset 5, read-only)
        pub LSR [
            /// Data Ready
            DR OFFSET(0) NUMBITS(1) [],
            /// Overrun Error
            OE OFFSET(1) NUMBITS(1) [],
            /// Parity Error
            PE OFFSET(2) NUMBITS(1) [],
            /// Framing Error
            FE OFFSET(3) NUMBITS(1) [],
            /// Break Interrupt
            BI OFFSET(4) NUMBITS(1) [],
            /// Transmitter Holding Register Empty
            THRE OFFSET(5) NUMBITS(1) [],
            /// Transmitter Empty
            TEMT OFFSET(6) NUMBITS(1) [],
            /// Error in Receiver FIFO
            ERFIFO OFFSET(7) NUMBITS(1) [],
        ],

        /// Modem Status Register (offset 6, read-only)
        pub MSR [
            /// Delta Clear To Send
            DCTS OFFSET(0) NUMBITS(1) [],
            /// Delta Data Set Ready
            DDSR OFFSET(1) NUMBITS(1) [],
            /// Trailing Edge Ring Indicator
            TERI OFFSET(2) NUMBITS(1) [],
            /// Delta Data Carrier Detect
            DDCD OFFSET(3) NUMBITS(1) [],
            /// Clear To Send
            CTS OFFSET(4) NUMBITS(1) [],
            /// Data Set Ready
            DSR OFFSET(5) NUMBITS(1) [],
            /// Ring Indicator
            RI OFFSET(6) NUMBITS(1) [],
            /// Data Carrier Detect
            DCD OFFSET(7) NUMBITS(1) [],
        ],
    ];

    register_map! {
        #![bus(Uart16550Bus)]
        /// Offsets count registers; the bus knows their spacing.
        pub(crate) registers {
            /// THR (write) / RBR (read), or DLL when DLAB=1
            0 => data: u8 { Read, Write },
            1 => ier: IER::Register { Read, Write },
            /// High byte of the divisor when DLAB=1
            #[aliased]
            1 => dlm: u8 { Read, Write },
            2 => iir: IIR::Register { Read },
            #[aliased]
            2 => fcr: FCR::Register { Write },
            3 => lcr: LCR::Register { Read, Write },
            4 => mcr: MCR::Register { Read, Write },
            5 => lsr: LSR::Register { Read },
            6 => msr: MSR::Register { Read },
            7 => scratch: u8 { Read, Write },
        },

        /// UART Status Register of the DesignWare 8250. Reading it acknowledges
        /// Busy Detect.
        pub(crate) dw_usr: u8 { Read },
    }
}

#[cfg(target_arch = "aarch64")]
pub mod pl011 {
    use tock_registers::{Read, Write, register_bitfields, register_map};

    use crate::drivers::mmio::Mmio;

    register_bitfields![u32,
        /// Flag Register (UARTFR, offset 0x18)
        pub FR [
            /// Clear To Send
            CTS OFFSET(0) NUMBITS(1) [],
            /// Data Set Ready
            DSR OFFSET(1) NUMBITS(1) [],
            /// Data Carrier Detect
            DCD OFFSET(2) NUMBITS(1) [],
            /// UART Busy
            BUSY OFFSET(3) NUMBITS(1) [],
            /// Receive FIFO Empty
            RXFE OFFSET(4) NUMBITS(1) [],
            /// Transmit FIFO Full
            TXFF OFFSET(5) NUMBITS(1) [],
            /// Receive FIFO Full
            RXFF OFFSET(6) NUMBITS(1) [],
            /// Transmit FIFO Empty
            TXFE OFFSET(7) NUMBITS(1) [],
            /// Ring Indicator
            RI OFFSET(8) NUMBITS(1) [],
        ],

        /// Line Control Register (UARTLCR_H, offset 0x2C)
        pub LCR_H [
            /// Send Break
            BRK OFFSET(0) NUMBITS(1) [],
            /// Parity Enable
            PEN OFFSET(1) NUMBITS(1) [],
            /// Even Parity Select
            EPS OFFSET(2) NUMBITS(1) [],
            /// Two Stop Bits Select
            STP2 OFFSET(3) NUMBITS(1) [],
            /// FIFO Enable
            FEN OFFSET(4) NUMBITS(1) [],
            /// Word Length
            WLEN OFFSET(5) NUMBITS(2) [
                Bits5 = 0b00,
                Bits6 = 0b01,
                Bits7 = 0b10,
                Bits8 = 0b11,
            ],
            /// Stick Parity Select
            SPS OFFSET(7) NUMBITS(1) [],
        ],

        /// Control Register (UARTCR, offset 0x30)
        pub CR [
            /// UART Enable
            UARTEN OFFSET(0) NUMBITS(1) [],
            /// SIR Enable
            SIREN OFFSET(1) NUMBITS(1) [],
            /// SIR Low-Power IrDA Mode
            SIRLP OFFSET(2) NUMBITS(1) [],
            /// Loopback Enable
            LBE OFFSET(7) NUMBITS(1) [],
            /// Transmit Enable
            TXE OFFSET(8) NUMBITS(1) [],
            /// Receive Enable
            RXE OFFSET(9) NUMBITS(1) [],
            /// Data Transmit Ready
            DTR OFFSET(10) NUMBITS(1) [],
            /// Request To Send
            RTS OFFSET(11) NUMBITS(1) [],
            /// Out1
            OUT1 OFFSET(12) NUMBITS(1) [],
            /// Out2
            OUT2 OFFSET(13) NUMBITS(1) [],
            /// CTS Hardware Flow Control Enable
            CTSE OFFSET(14) NUMBITS(1) [],
            /// RTS Hardware Flow Control Enable
            RTSE OFFSET(15) NUMBITS(1) [],
        ],
    ];

    register_map! {
        #![bus(Mmio)]
        /// PL011 UART MMIO register layout (PL011 TRM)
        pub registers {
            /// Data Register
            0x00 => dr: u32 { Read, Write },
            /// Receive Status / Error Clear
            0x04 => rsr_ecr: u32 { Read, Write },
            0x08 => _,
            /// Flag Register
            0x18 => fr: FR::Register { Read },
            0x1c => _,
            /// IrDA Low-Power Counter
            0x20 => ilpr: u32 { Read, Write },
            /// Integer Baud Rate Divisor
            0x24 => ibrd: u32 { Read, Write },
            /// Fractional Baud Rate Divisor
            0x28 => fbrd: u32 { Read, Write },
            /// Line Control Register
            0x2c => lcr_h: LCR_H::Register { Read, Write },
            /// Control Register
            0x30 => cr: CR::Register { Read, Write },
            /// Interrupt FIFO Level Select
            0x34 => ifls: u32 { Read, Write },
            /// Interrupt Mask Set/Clear
            0x38 => imsc: u32 { Read, Write },
            /// Raw Interrupt Status
            0x3c => ris: u32 { Read },
            /// Masked Interrupt Status
            0x40 => mis: u32 { Read },
            /// Interrupt Clear Register
            0x44 => icr: u32 { Write },
        }
    }
}
