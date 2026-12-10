//! Serial port driver
//!
//! Supports two backends:
//! - **x86 port I/O**: 16550 UART at traditional I/O port addresses (COM1 etc.)
//! - **MMIO**: 16550-compatible or PL011 UART via memory-mapped registers
//!
//! The backend is selected at runtime from platform-provided serial
//! configuration. On aarch64 platforms (e.g., QEMU SBSA with PL011), only MMIO
//! is available. Some SoC UARTs are memory-mapped with a 4-byte register stride.

use core::fmt::{self, Write};

use crate::cell::Local;

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
use tock_registers::interfaces::{Readable, Writeable};

#[cfg(target_arch = "aarch64")]
use super::serial_regs::pl011::{self, FR};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use super::serial_regs::uart16550::{FCR, LCR, MCR, Uart16550Regs};

/// Maximum iterations to wait for TX ready (prevents infinite loop on missing hardware)
const TX_TIMEOUT_ITERATIONS: u32 = 100_000;

/// Serial port state: hardware driver and optional debug mirror.
struct SerialState {
    /// Active serial port driver (16550 UART, PL011, or platform-provided primary output).
    driver: Option<AnySerial>,
    /// Optional mirror for debug output such as a firmware memory console.
    debug_sink: Option<PlatformSerial>,
}

/// The serial subsystem. Nothing outside this module borrows it, so writing
/// from inside a `log!` macro can never conflict with other state borrows.
static SERIAL: Local<SerialState> = Local::new(SerialState {
    driver: None,
    debug_sink: None,
});

// ============================================================================
// 16550 UART Backend (x86 port I/O + MMIO fallback)
// ============================================================================

/// Backend for accessing 16550 UART registers
#[derive(Clone, Copy)]
pub(crate) enum Uart16550Backend {
    /// x86 I/O port-based access
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    PortIo { base: u16 },
    /// Memory-mapped register access (16550-compatible).
    ///
    /// `reg_stride` is the spacing between consecutive 8-bit registers in
    /// bytes, supplied by platform configuration. Traditional 8250/16550
    /// devices use stride 1; many SoC UARTs use stride 4 (each 8-bit register
    /// occupies a 32-bit slot and must be accessed with 32-bit reads/writes).
    Mmio { base: u64, reg_stride: u32 },
}

impl Uart16550Backend {
    /// Read an 8-bit UART register by index (0-7).
    ///
    /// For I/O ports, issues `inb(base + reg)`.
    /// For MMIO, reads at `base + reg * reg_stride` using the access width
    /// implied by the stride: 32-bit for stride >= 4, 16-bit for stride 2,
    /// 8-bit otherwise.
    #[inline]
    fn read(&self, reg: usize) -> u8 {
        match self {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => unsafe {
                crate::arch::x86::io::inb(*base + reg as u16)
            },
            Uart16550Backend::Mmio { base, reg_stride } => unsafe {
                let addr = base + reg as u64 * *reg_stride as u64;
                if *reg_stride >= 4 {
                    (core::ptr::read_volatile(addr as *const u32) & 0xFF) as u8
                } else if *reg_stride == 2 {
                    (core::ptr::read_volatile(addr as *const u16) & 0xFF) as u8
                } else {
                    core::ptr::read_volatile(addr as *const u8)
                }
            },
        }
    }

    /// Write an 8-bit UART register by index (0-7).
    ///
    /// For I/O ports, issues `outb(base + reg, value)`.
    /// For MMIO, writes at `base + reg * reg_stride` using the appropriate
    /// access width (32-bit for stride >= 4, 16-bit for stride 2, 8-bit
    /// otherwise).
    #[inline]
    fn write(&self, reg: usize, value: u8) {
        match self {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => unsafe {
                crate::arch::x86::io::outb(*base + reg as u16, value);
            },
            Uart16550Backend::Mmio { base, reg_stride } => unsafe {
                let addr = base + reg as u64 * *reg_stride as u64;
                if *reg_stride >= 4 {
                    core::ptr::write_volatile(addr as *mut u32, value as u32);
                } else if *reg_stride == 2 {
                    core::ptr::write_volatile(addr as *mut u16, value as u16);
                } else {
                    core::ptr::write_volatile(addr as *mut u8, value);
                }
            },
        }
    }
}

// Register offsets for the MMIO fallback path (no tock-registers for MMIO 16550)
mod offsets {
    pub const DATA: usize = 0;
    pub const IER: usize = 1;
    pub const FCR: usize = 2;
    pub const LCR: usize = 3;
    pub const MCR: usize = 4;
    pub const LSR: usize = 5;
}

/// LSR bit: Data Ready (MMIO fallback)
const LSR_DATA_READY: u8 = 0x01;
/// LSR bits: Parity Error (0x04) | Framing Error (0x08) | Break Interrupt (0x10).
///
/// LSR.OE (0x02, Overrun Error) is intentionally excluded: reading LSR clears
/// OE while the byte at the head of the RX FIFO remains valid.
const LSR_RX_ERROR_MASK: u8 = 0x1C;
/// LSR bit: Transmitter Holding Register Empty (MMIO fallback)
const LSR_TX_EMPTY: u8 = 0x20;
/// LSR bit: Transmitter Empty — FIFO and shift register both empty (MMIO fallback)
const LSR_TEMT: u8 = 0x40;
/// LCR bit: DLAB (MMIO fallback)
const LCR_DLAB: u8 = 0x80;

/// Initialization policy for MMIO 16550 UARTs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MmioInitPolicy {
    /// Program the baud divisor, 8N1 line format, FIFO, and modem control
    /// registers from scratch after waiting for `LSR.TEMT` to drain.
    #[default]
    Program,
    /// Preserve the divisor, line format, and FIFO already configured by
    /// earlier firmware (e.g. coreboot on AMD FCH DesignWare 8250), only
    /// disabling interrupts when `LCR.DLAB` is clear.
    Inherit,
}

/// Compute the 16550 baud-rate divisor, returning `None` for a zero baud rate.
fn compute_divisor(baud: u32, input_hertz: u32) -> Option<u32> {
    if baud == 0 {
        return None;
    }
    let divisor = if input_hertz > 0 {
        // General formula: clock / (16 * baud).
        // Ensures at least 1 to avoid a divide-by-zero or zero divisor.
        baud.checked_mul(16)
            .map_or(1, |denom| (input_hertz / denom).max(1))
    } else {
        // Legacy formula for the standard 1.8432 MHz crystal.
        (115200 / baud).max(1)
    };
    Some(divisor)
}

/// Single LSR + RBR status-and-read loop bounded to one 16550 FIFO depth.
///
/// Discards bytes flagged with `PE`/`FE`/`BI` while preserving valid head bytes
/// when only `LSR.OE` is set.
fn read_next_valid_byte_from(
    mut read_lsr: impl FnMut() -> u8,
    mut read_data: impl FnMut() -> u8,
) -> Option<u8> {
    for _ in 0..16 {
        let lsr = read_lsr();
        if lsr == 0xFF || (lsr & LSR_DATA_READY) == 0 {
            return None;
        }
        let byte = read_data();
        if (lsr & LSR_RX_ERROR_MASK) != 0 {
            continue;
        }
        return Some(byte);
    }
    None
}

/// A 16550-compatible serial port
pub struct SerialPort {
    pub(crate) backend: Uart16550Backend,
    /// Whether this port has been detected as functional
    pub(crate) functional: bool,
    /// Validated byte latched by [`Self::can_receive`] so `LSR` error bits
    /// (which are read-to-clear in hardware) are never lost between a readiness
    /// poll and [`Self::try_read_byte`].
    peeked_byte: Option<u8>,
}

impl SerialPort {
    #[inline]
    fn read_lsr(&self) -> u8 {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => Uart16550Regs::new(base).lsr().get(),
            Uart16550Backend::Mmio { .. } => self.backend.read(offsets::LSR),
        }
    }

    #[inline]
    fn read_data(&self) -> u8 {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => Uart16550Regs::new(base).data().get(),
            Uart16550Backend::Mmio { .. } => self.backend.read(offsets::DATA),
        }
    }

    /// Check if a serial port exists at this address
    ///
    /// Uses the scratch register test: write a value, read it back.
    fn detect(&self) -> bool {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => {
                let regs = Uart16550Regs::new(base);
                // Write and read back test patterns via scratch register
                regs.scratch().set(0x55);
                if regs.scratch().get() != 0x55 {
                    return false;
                }
                regs.scratch().set(0xAA);
                if regs.scratch().get() != 0xAA {
                    return false;
                }
                // Check that LSR doesn't return 0xFF (unpopulated port)
                regs.lsr().get() != 0xFF
            }
            Uart16550Backend::Mmio { .. } => {
                // An unpopulated/floating MMIO UART bus reads all-ones (0xFF).
                self.backend.read(offsets::LSR) != 0xFF
            }
        }
    }

    /// Initialize the serial port with the given baud rate (16550 mode),
    /// programming MMIO UART registers from scratch.
    ///
    /// # Arguments
    /// * `baud` - Baud rate (e.g. 115200)
    /// * `input_hertz` - UART input clock frequency.  When non-zero the divisor
    ///   is computed as `input_hertz / (16 * baud)` (handles non-standard
    ///   clocks such as the 48 MHz oscillator on many AMD SoCs).  When zero the
    ///   legacy formula `115200 / baud` is used (assumes the standard 1.8432 MHz
    ///   crystal where 1 843 200 / 16 = 115 200).
    ///
    /// Returns true if initialization succeeded, false if no serial port detected.
    pub fn init_16550(&mut self, baud: u32, input_hertz: u32) -> bool {
        self.init_16550_with_policy(baud, input_hertz, MmioInitPolicy::Program)
    }

    /// Initialize the serial port with an explicit [`MmioInitPolicy`].
    pub fn init_16550_with_policy(
        &mut self,
        baud: u32,
        input_hertz: u32,
        mmio_policy: MmioInitPolicy,
    ) -> bool {
        self.peeked_byte = None;
        if !self.detect() {
            self.functional = false;
            return false;
        }

        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => {
                let Some(divisor) = compute_divisor(baud, input_hertz) else {
                    self.functional = false;
                    return false;
                };
                let regs = Uart16550Regs::new(base);

                // Disable interrupts
                regs.ier().set(0);

                // Enable DLAB to set baud rate divisor
                regs.lcr().write(LCR::DLAB::SET);

                // Set divisor low/high bytes
                regs.data().set((divisor & 0xFF) as u8);
                regs.dlm().set(((divisor >> 8) & 0xFF) as u8);

                // 8 bits, no parity, one stop bit (clears DLAB)
                regs.lcr().write(LCR::WLS::Bits8);

                // Enable FIFO, clear them, 14-byte trigger level
                regs.iir_fcr().write(
                    FCR::FIFOE::SET
                        + FCR::RFIFOR::SET
                        + FCR::XFIFOR::SET
                        + FCR::RCVR_TRIGGER::Bytes14,
                );

                // DTR + RTS + OUT2 (enables IRQs)
                regs.mcr()
                    .write(MCR::DTR::SET + MCR::RTS::SET + MCR::OUT2::SET);
            }
            Uart16550Backend::Mmio { .. } => match mmio_policy {
                MmioInitPolicy::Inherit => {
                    // Preserve earlier firmware's divisor, LCR, and FIFO setup.
                    // Bail if DLAB is left set or the bus reads 0xFF so writing
                    // offset 1 cannot clobber DLM.
                    let lcr = self.backend.read(offsets::LCR);
                    if lcr == 0xFF || (lcr & LCR_DLAB) != 0 {
                        self.functional = false;
                        return false;
                    }
                    self.backend.write(offsets::IER, 0x00);
                }
                MmioInitPolicy::Program => {
                    let Some(divisor) = compute_divisor(baud, input_hertz) else {
                        self.functional = false;
                        return false;
                    };
                    // Wait for TX shift register and FIFO to drain before touching
                    // LCR (DesignWare 8250 ignores LCR writes while USR.BUSY is set).
                    // Fail init if the wait expires instead of blindly writing LCR.
                    let mut idle_wait = TX_TIMEOUT_ITERATIONS;
                    loop {
                        let lsr = self.backend.read(offsets::LSR);
                        if lsr == 0xFF {
                            self.functional = false;
                            return false;
                        }
                        if (lsr & LSR_TEMT) != 0 {
                            break;
                        }
                        idle_wait -= 1;
                        if idle_wait == 0 {
                            self.functional = false;
                            return false;
                        }
                        core::hint::spin_loop();
                    }
                    self.backend.write(offsets::IER, 0x00);
                    self.backend.write(offsets::LCR, LCR_DLAB);
                    self.backend.write(offsets::DATA, (divisor & 0xFF) as u8);
                    self.backend
                        .write(offsets::IER, ((divisor >> 8) & 0xFF) as u8);
                    self.backend.write(offsets::LCR, 0x03);
                    self.backend.write(offsets::FCR, 0xC7);
                    self.backend.write(offsets::MCR, 0x0B);
                }
            },
        }

        self.functional = true;
        true
    }

    /// Initialize as a PL011 UART (already configured by firmware/TF-A)
    ///
    /// On SBSA platforms, the PL011 UART is already initialized by TF-A.
    /// We just need to verify it's there and start using it.
    pub fn init_pl011(&mut self) -> bool {
        self.peeked_byte = None;
        self.functional = true;
        true
    }

    /// Write a byte to the serial port
    pub fn write_byte(&mut self, byte: u8) {
        if !self.functional {
            return;
        }

        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Uart16550Backend::PortIo { base } => {
                let regs = Uart16550Regs::new(base);
                // Wait for transmit buffer to be empty, with timeout
                let mut timeout = TX_TIMEOUT_ITERATIONS;
                loop {
                    let lsr = regs.lsr().get();
                    if lsr == 0xFF {
                        self.functional = false;
                        return;
                    }
                    if (lsr & LSR_TX_EMPTY) != 0 {
                        break;
                    }
                    timeout -= 1;
                    if timeout == 0 {
                        self.functional = false;
                        return;
                    }
                    core::hint::spin_loop();
                }
                regs.data().set(byte);
            }
            Uart16550Backend::Mmio { .. } => {
                let mut timeout = TX_TIMEOUT_ITERATIONS;
                loop {
                    let lsr = self.backend.read(offsets::LSR);
                    if lsr == 0xFF {
                        self.functional = false;
                        return;
                    }
                    if (lsr & LSR_TX_EMPTY) != 0 {
                        break;
                    }
                    timeout -= 1;
                    if timeout == 0 {
                        self.functional = false;
                        return;
                    }
                    core::hint::spin_loop();
                }
                self.backend.write(offsets::DATA, byte);
            }
        }
    }

    /// Try to read a byte from the serial port (non-blocking)
    pub fn try_read_byte(&mut self) -> Option<u8> {
        if !self.functional {
            return None;
        }
        if let Some(byte) = self.peeked_byte.take() {
            return Some(byte);
        }
        read_next_valid_byte_from(|| self.read_lsr(), || self.read_data())
    }

    /// Check if the serial port has a valid received byte ready.
    ///
    /// Uses the same single `LSR` + `RBR` read path as [`Self::try_read_byte`]
    /// and latches the validated byte internally so read-to-clear `LSR` error
    /// bits (`FE`/`PE`/`BI`) are never lost before reading.
    pub fn can_receive(&mut self) -> bool {
        if !self.functional {
            return false;
        }
        if self.peeked_byte.is_some() {
            return true;
        }
        self.peeked_byte = read_next_valid_byte_from(|| self.read_lsr(), || self.read_data());
        self.peeked_byte.is_some()
    }

    /// Check if the serial port is ready to send data
    pub fn can_send(&self) -> bool {
        if !self.functional {
            return false;
        }
        let lsr = self.read_lsr();
        lsr != 0xFF && (lsr & LSR_TX_EMPTY) != 0
    }
}

impl Write for SerialPort {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
        Ok(())
    }
}

// ============================================================================
// PL011 UART support (aarch64)
// ============================================================================

#[cfg(target_arch = "aarch64")]
/// PL011 serial port backend using tock-registers MMIO struct
///
/// Separate from the 16550 backend because register layout differs significantly.
pub(crate) struct Pl011Port {
    regs: &'static pl011::Pl011Registers,
    functional: bool,
}

#[cfg(target_arch = "aarch64")]
impl Pl011Port {
    fn new(base: u64) -> Self {
        // Safety: The PL011 base address is provided by platform configuration
        // and is valid MMIO for the UART's lifetime (the entire firmware run).
        let regs = unsafe { &*(base as *const pl011::Pl011Registers) };
        Self {
            regs,
            functional: true, // TF-A already initialized it
        }
    }

    fn write_byte(&mut self, byte: u8) {
        if !self.functional {
            return;
        }
        // Wait for TX FIFO not full
        let mut timeout = TX_TIMEOUT_ITERATIONS;
        while self.regs.fr.is_set(FR::TXFF) {
            timeout -= 1;
            if timeout == 0 {
                self.functional = false;
                return;
            }
            core::hint::spin_loop();
        }
        self.regs.dr.set(byte as u32);
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        if !self.regs.fr.is_set(FR::RXFE) {
            Some(self.regs.dr.get() as u8)
        } else {
            None
        }
    }

    fn can_receive(&self) -> bool {
        self.functional && !self.regs.fr.is_set(FR::RXFE)
    }
}

#[cfg(target_arch = "aarch64")]
impl Write for Pl011Port {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
        Ok(())
    }
}

// ============================================================================
// Platform-provided serial backend (for init_platform() path)
// ============================================================================

/// Adapter that wraps a platform-provided `DebugOutput` trait object.
///
/// Stores a raw pointer because the platform object is owned by the caller of
/// `init_platform()`, which never returns.
struct PlatformSerial {
    /// Raw pointer to the platform's debug output trait object.
    /// Valid for the entire firmware lifetime (caller guarantees this).
    inner: *mut dyn crate::platform::DebugOutput,
}

impl PlatformSerial {
    /// Create a platform serial adapter from a raw `DebugOutput` pointer.
    ///
    fn new(inner: *mut dyn crate::platform::DebugOutput) -> Self {
        Self { inner }
    }

    /// Write a single byte to the platform debug output.
    fn write_byte(&mut self, byte: u8) {
        // SAFETY: Single-threaded firmware. Pointer is valid for firmware lifetime.
        unsafe { &mut *self.inner }.write_byte(byte);
    }

    /// Try to read a byte (non-blocking).
    fn try_read_byte(&mut self) -> Option<u8> {
        // SAFETY: Single-threaded firmware.
        unsafe { &mut *self.inner }.try_read_byte()
    }

    /// Check if input is available.
    fn has_input(&self) -> bool {
        // SAFETY: Single-threaded firmware.
        unsafe { &*self.inner }.has_input()
    }
}

impl Write for PlatformSerial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // SAFETY: Single-threaded firmware.
        unsafe { &mut *self.inner }.write_str(s)
    }
}

// ============================================================================
// Unified serial port wrapper
// ============================================================================

/// Runtime-selected serial port type
enum AnySerial {
    Uart16550(SerialPort),
    #[cfg(target_arch = "aarch64")]
    Pl011(Pl011Port),
    /// Platform-provided debug output (used by `init_platform()` path).
    Platform(PlatformSerial),
}

impl AnySerial {
    /// Write a string to the active serial backend.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        match self {
            Self::Uart16550(serial) => serial.write_str(s),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.write_str(s),
            Self::Platform(serial) => serial.write_str(s),
        }
    }

    /// Write one byte to the active serial backend.
    fn write_byte(&mut self, byte: u8) {
        match self {
            Self::Uart16550(serial) => serial.write_byte(byte),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.write_byte(byte),
            Self::Platform(serial) => serial.write_byte(byte),
        }
    }

    /// Whether this is a live, bidirectional native console. A DebugOutput
    /// adapter may be output-only; pending input is not a capability query.
    fn supports_console_input(&self) -> bool {
        match self {
            Self::Uart16550(serial) => serial.functional,
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.functional,
            Self::Platform(_) => false,
        }
    }

    /// Check whether the active serial backend has pending input.
    fn has_input(&mut self) -> bool {
        match self {
            Self::Uart16550(serial) => serial.can_receive(),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.can_receive(),
            Self::Platform(serial) => serial.has_input(),
        }
    }

    /// Try to read one byte from the active serial backend.
    fn try_read_byte(&mut self) -> Option<u8> {
        match self {
            Self::Uart16550(serial) => serial.try_read_byte(),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.try_read_byte(),
            Self::Platform(serial) => serial.try_read_byte(),
        }
    }
}

struct SerialFormatter;

impl Write for SerialFormatter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}

// ============================================================================
// Global API
// ============================================================================

/// Standard COM1 port address (x86)
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub const COM1: u16 = 0x3F8;

/// Serial port configuration supplied by platform code.
#[derive(Clone, Copy, Debug)]
pub struct SerialConfig {
    /// Whether the UART registers are MMIO-mapped (`true`) or I/O port mapped (`false`).
    pub mmio: bool,
    /// MMIO physical base address or x86 I/O port base.
    pub baseaddr: u64,
    /// Configured baud rate.
    pub baud: u32,
    /// MMIO register stride in bytes. Zero means a 1-byte stride.
    pub regwidth: u32,
    /// UART input clock in Hz, or zero to use the driver default.
    pub input_hertz: u32,
    /// Policy for initializing an MMIO 16550 UART.
    pub mmio_init_policy: MmioInitPolicy,
}

/// Initialize serial port from platform-provided configuration.
///
/// Uses [`SerialConfig::mmio`] to choose I/O port vs MMIO access,
/// [`SerialConfig::regwidth`] for the MMIO register stride, and
/// [`SerialConfig::input_hertz`] for an accurate baud divisor.
pub fn init_from_config(info: &SerialConfig) {
    if info.mmio {
        // MMIO UART - could be 16550 or PL011
        // On aarch64 SBSA platforms, it's typically PL011
        #[cfg(target_arch = "aarch64")]
        {
            let mut port = Pl011Port::new(info.baseaddr);
            if port.functional {
                let _ = port.write_str("\r\n[CrabEFI] PL011 serial initialized\r\n");
                SERIAL.borrow_mut().driver = Some(AnySerial::Pl011(port));
                return;
            }
        }

        // MMIO 16550 (or 16550-compatible).
        // `regwidth` tells us how far apart registers are; default to 1-byte
        // stride when the platform doesn't specify it (regwidth == 0).
        let reg_stride = if info.regwidth > 0 { info.regwidth } else { 1 };
        #[cfg(target_pointer_width = "32")]
        if info.baseaddr == 0
            || info
                .baseaddr
                .checked_add(8 * u64::from(reg_stride))
                .is_none_or(|end| end > 1u64 << 32)
        {
            return;
        }
        let mut serial = SerialPort {
            backend: Uart16550Backend::Mmio {
                base: info.baseaddr,
                reg_stride,
            },
            functional: false,
            peeked_byte: None,
        };
        if serial.init_16550_with_policy(info.baud, info.input_hertz, info.mmio_init_policy) {
            let _ = serial.write_str("\r\n[CrabEFI] MMIO serial initialized\r\n");
            SERIAL.borrow_mut().driver = Some(AnySerial::Uart16550(serial));
        }
    } else {
        // I/O port UART (x86 only)
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            let mut serial = SerialPort {
                backend: Uart16550Backend::PortIo {
                    base: info.baseaddr as u16,
                },
                functional: false,
                peeked_byte: None,
            };
            if serial.init_16550(info.baud, info.input_hertz) {
                let _ = serial.write_str("\r\n[CrabEFI] Serial initialized\r\n");
                SERIAL.borrow_mut().driver = Some(AnySerial::Uart16550(serial));
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            // I/O port serial not supported on non-x86
            let _ = info;
        }
    }
}

/// Initialize serial output from a raw pointer to a platform `DebugOutput`.
///
/// Used by `init_platform()` to inject an external serial driver (e.g., from
/// fstart's PL011 or NS16550 driver) without using built-in UART probing.
///
/// # Safety
///
/// `raw` must point to a valid `DebugOutput` that lives for the entire
/// firmware lifetime (i.e., at least until `init_platform()` returns).
pub unsafe fn init_from_platform_raw(raw: *mut dyn crate::platform::DebugOutput) {
    SERIAL.borrow_mut().driver = Some(AnySerial::Platform(PlatformSerial::new(raw)));
}

/// Add a platform-provided mirror for all serial/console output.
///
/// Unlike [`init_from_platform_raw()`], this does not replace the active UART.
/// It tees every subsequent byte/string written through the serial subsystem to
/// `raw` as well as to the primary serial driver. Platform payloads use this for
/// firmware memory consoles such as coreboot's CBMEM console.
///
/// # Safety
///
/// `raw` must point to a valid `DebugOutput` that lives for the entire firmware
/// lifetime (i.e., at least until `init_platform()` returns).
pub unsafe fn add_platform_debug_sink_raw(raw: *mut dyn crate::platform::DebugOutput) {
    SERIAL.borrow_mut().debug_sink = Some(PlatformSerial::new(raw));
}

/// Write a string to the serial port and optional debug mirror.
///
/// Output is dropped if the serial state is already borrowed, which can only
/// happen when a driver itself panics mid-write.
pub fn write_str(s: &str) {
    let Some(mut serial_state) = SERIAL.try_borrow_mut() else {
        return;
    };
    if let Some(serial) = &mut serial_state.driver {
        let _ = serial.write_str(s);
    }
    if let Some(sink) = &mut serial_state.debug_sink {
        let _ = sink.write_str(s);
    }
}

/// Write formatted output to the serial port and optional debug mirror.
pub fn write_fmt(args: fmt::Arguments) {
    let _ = SerialFormatter.write_fmt(args);
}

/// Write a single byte to the serial port and optional debug mirror.
pub fn write_byte(byte: u8) {
    let Some(mut serial_state) = SERIAL.try_borrow_mut() else {
        return;
    };
    if let Some(serial) = &mut serial_state.driver {
        serial.write_byte(byte);
    }
    if let Some(sink) = &mut serial_state.debug_sink {
        sink.write_byte(byte);
    }
}

/// Whether a known bidirectional console is available, even with no pending key.
/// Used for capabilities which require an indefinite interactive session.
pub fn supports_console_input() -> bool {
    SERIAL
        .borrow()
        .driver
        .as_ref()
        .is_some_and(AnySerial::supports_console_input)
}

/// Check if there is input available on the serial port.
pub fn has_input() -> bool {
    // The debug mirror is output-only, so it is intentionally ignored for input.
    SERIAL
        .borrow_mut()
        .driver
        .as_mut()
        .is_some_and(AnySerial::has_input)
}

/// Try to read a byte from the serial port (non-blocking).
pub fn try_read() -> Option<u8> {
    SERIAL
        .borrow_mut()
        .driver
        .as_mut()
        .and_then(AnySerial::try_read_byte)
}

/// Macro for printing to serial
#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::drivers::serial::write_fmt(format_args!($($arg)*))
    };
}

/// Macro for printing to serial with newline
#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($($arg:tt)*) => ($crate::serial_print!("{}\n", format_args!($($arg)*)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mmio_port(regs: &mut [u32; 8]) -> SerialPort {
        SerialPort {
            backend: Uart16550Backend::Mmio {
                base: regs.as_mut_ptr() as u64,
                reg_stride: 4,
            },
            functional: false,
            peeked_byte: None,
        }
    }

    #[test]
    fn floating_mmio_bus_rejected_by_detect_and_init() {
        let mut regs = [0xFFu32; 8];
        let mut port = mmio_port(&mut regs);
        assert!(!port.init_16550(115200, 0));
        assert!(!port.functional);
        assert!(!port.can_receive());
        assert!(!port.can_send());
        assert_eq!(port.try_read_byte(), None);
    }

    #[test]
    fn mmio_program_fails_when_temt_never_drains() {
        let mut regs = [0u32; 8];
        regs[offsets::LSR] = 0x00; // TEMT clear (e.g. DesignWare USR.BUSY)
        regs[offsets::LCR] = 0x55;
        let mut port = mmio_port(&mut regs);
        assert!(!port.init_16550_with_policy(115200, 48_000_000, MmioInitPolicy::Program));
        assert!(!port.functional);
        assert_eq!(
            regs[offsets::LCR],
            0x55,
            "LCR must not be written on timeout"
        );
    }

    #[test]
    fn mmio_program_configures_uart_when_temt_set() {
        let mut regs = [0u32; 8];
        regs[offsets::LSR] = u32::from(LSR_TEMT | LSR_TX_EMPTY);
        let mut port = mmio_port(&mut regs);
        assert!(port.init_16550_with_policy(115200, 48_000_000, MmioInitPolicy::Program));
        assert!(port.functional);
        assert_eq!(regs[offsets::LCR], 0x03);
        assert_eq!(regs[offsets::FCR], 0xC7);
        assert_eq!(regs[offsets::MCR], 0x0B);
    }

    #[test]
    fn mmio_inherit_preserves_lcr_and_rejects_dlab() {
        let mut regs = [0u32; 8];
        regs[offsets::LSR] = u32::from(LSR_TEMT);
        regs[offsets::LCR] = 0x03;
        regs[offsets::IER] = 0x0F;
        regs[offsets::MCR] = 0x05;
        let mut port = mmio_port(&mut regs);
        assert!(port.init_16550_with_policy(115200, 0, MmioInitPolicy::Inherit));
        assert!(port.functional);
        assert_eq!(regs[offsets::IER], 0x00);
        assert_eq!(regs[offsets::LCR], 0x03);
        assert_eq!(regs[offsets::MCR], 0x05);

        // DLAB still set: refuse to write offset 1 (which would clobber DLM).
        let mut regs_dlab = [0u32; 8];
        regs_dlab[offsets::LSR] = u32::from(LSR_TEMT);
        regs_dlab[offsets::LCR] = u32::from(LCR_DLAB | 0x03);
        regs_dlab[offsets::IER] = 0x0F;
        let mut port_dlab = mmio_port(&mut regs_dlab);
        assert!(!port_dlab.init_16550_with_policy(115200, 0, MmioInitPolicy::Inherit));
        assert!(!port_dlab.functional);
        assert_eq!(regs_dlab[offsets::IER], 0x0F);
    }

    #[test]
    fn rx_discards_errored_bytes_and_preserves_overrun_head() {
        // PE (0x04), FE (0x08), BI (0x10) discarded; OE (0x02) preserves valid head byte.
        let mut fifo = [
            (LSR_DATA_READY | 0x04, 0x01),
            (LSR_DATA_READY | 0x08, 0x02),
            (LSR_DATA_READY | 0x10, 0x03),
            (LSR_DATA_READY | 0x02, b'K'),
        ]
        .into_iter();
        let current_byte = core::cell::Cell::new(0u8);
        let got = read_next_valid_byte_from(
            || match fifo.next() {
                Some((lsr, byte)) => {
                    current_byte.set(byte);
                    lsr
                }
                None => 0,
            },
            || current_byte.get(),
        );
        assert_eq!(got, Some(b'K'));

        // Bounded to 16 FIFO entries when every byte has an error.
        let mut polls = 0usize;
        let got = read_next_valid_byte_from(
            || {
                polls += 1;
                LSR_DATA_READY | 0x08
            },
            || 0xFF,
        );
        assert_eq!(got, None);
        assert_eq!(polls, 16);
    }

    #[test]
    fn can_receive_latches_validated_byte_without_rereading_lsr() {
        let mut regs = [0u32; 8];
        regs[offsets::LSR] = u32::from(LSR_TEMT | LSR_DATA_READY);
        regs[offsets::DATA] = u32::from(b'A');
        let base = regs.as_mut_ptr();
        let mut port = SerialPort {
            backend: Uart16550Backend::Mmio {
                base: base as u64,
                reg_stride: 4,
            },
            functional: true,
            peeked_byte: None,
        };

        assert!(port.can_receive());
        // Simulate hardware clearing LSR.DR (and any read-to-clear error bits)
        // after the single status-and-read pass in can_receive().
        unsafe {
            core::ptr::write_volatile(base.add(offsets::LSR), u32::from(LSR_TEMT));
            core::ptr::write_volatile(base.add(offsets::DATA), 0x00);
        }

        assert_eq!(port.try_read_byte(), Some(b'A'));
        assert_eq!(port.try_read_byte(), None);
    }
}
