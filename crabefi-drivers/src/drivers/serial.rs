use core::fmt::{self, Write};
use core::num::NonZeroU32;
use core::ptr::NonNull;

use crate::cell::Local;
use crate::drivers::mmio::{Mmio, MmioRegion};

#[cfg(target_arch = "aarch64")]
use tock_registers::RegisterSender;
use tock_registers::fields::FieldValue;
use tock_registers::{Address, Bus, BusRead, BusWrite, LocalRegisterCopy, Read, Span, Write as _};

#[cfg(target_arch = "aarch64")]
use super::serial_regs::pl011::{
    FR,
    registers::{self as pl011, Interface as _},
};
use super::serial_regs::uart16550::{
    FCR, LCR, LSR, MCR, dw_usr,
    registers::{self as uart16550, Interface as _},
};
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
use crate::arch::x86::port_regs::PortIo;

/// Register number of the DesignWare 8250 `USR`.
const DW_USR: usize = 31;

/// Maximum iterations to wait for TX ready (prevents infinite loop on missing hardware)
const TX_TIMEOUT_ITERATIONS: u32 = 100_000;

struct SerialState {
    driver: Option<AnySerial>,
    debug_sink: Option<PlatformSerial>,
}

static SERIAL: Local<SerialState> = Local::new(SerialState {
    driver: None,
    debug_sink: None,
});

/// Where a 16550 register is, for `register_map!`. Offsets on this bus count
/// registers, because their spacing depends on the UART.
#[derive(Clone, Copy)]
pub(crate) struct Uart16550Bus {
    /// I/O port or memory address.
    address: usize,
    spacing: Spacing,
}

#[derive(Clone, Copy)]
enum Spacing {
    /// Consecutive I/O ports.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Port,
    /// Memory-mapped at this stride.
    Mmio(NonZeroU32),
}

/// How the CPU accesses the 8-bit registers of a memory-mapped UART. Many SoC
/// UARTs have each of them in a wider slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    Byte,
    Half,
    Word,
}

impl Width {
    fn from_stride(stride: NonZeroU32) -> Self {
        match stride.get() {
            4.. => Self::Word,
            2 => Self::Half,
            _ => Self::Byte,
        }
    }

    fn bytes(self) -> u32 {
        match self {
            Self::Byte => 1,
            Self::Half => 2,
            Self::Word => 4,
        }
    }
}

impl Uart16550Bus {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    fn port(base: u64) -> Option<Self> {
        let base = u16::try_from(base).ok()?;
        base.checked_add(uart16550::Real::<Self>::SIZE as u16 - 1)?;
        Some(Self {
            address: base.into(),
            spacing: Spacing::Port,
        })
    }

    /// Checks the whole register block, so that the print path and the panic
    /// handler access registers without checks that could panic.
    ///
    /// # Safety
    ///
    /// `base` must be the UART's register block, mapped for the firmware's
    /// lifetime.
    unsafe fn mmio(base: u64, reg_stride: u32) -> Option<Self> {
        let stride = NonZeroU32::new(reg_stride)?;
        let width = Width::from_stride(stride);
        if !base.is_multiple_of(width.bytes().into()) || !reg_stride.is_multiple_of(width.bytes()) {
            return None;
        }
        let registers = match width {
            Width::Word => DW_USR + 1,
            Width::Byte | Width::Half => uart16550::Real::<Self>::SIZE,
        };
        let size = registers.checked_mul(usize::try_from(reg_stride).ok()?)?;
        // SAFETY: the caller guarantees `base` is the UART's register block.
        unsafe { MmioRegion::try_new(base, size) }.ok()?;
        Some(Self {
            address: usize::try_from(base).ok()?,
            spacing: Spacing::Mmio(stride),
        })
    }

    /// # Safety
    ///
    /// `self` must come from [`Self::mmio`], which rejects a null base.
    #[inline]
    unsafe fn memory(self) -> Mmio {
        // Not `Mmio::from_addr`, which can panic: the panic handler prints here.
        // SAFETY: the caller guarantees a nonzero address.
        Mmio::new(unsafe { NonNull::new_unchecked(self.address as *mut ()) })
    }

    fn regs(self) -> uart16550::Real {
        // SAFETY: the platform names a 16550 here, which `detect` probes.
        unsafe { uart16550::Real::new(self) }
    }

    /// The DesignWare 8250 has 32-bit slots; other UARTs have no such register.
    fn dw_usr(self) -> Option<dw_usr::Real> {
        match self.spacing {
            Spacing::Mmio(stride) if Width::from_stride(stride) == Width::Word => {
                // SAFETY: `mmio` checked that this register is mapped.
                Some(unsafe { dw_usr::Real::new(self.byte_add(DW_USR)) })
            }
            _ => None,
        }
    }
}

impl Address for Uart16550Bus {
    #[inline]
    unsafe fn byte_add(self, offset: usize) -> Self {
        let stride = match self.spacing {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Spacing::Port => 1,
            Spacing::Mmio(stride) => stride.get() as usize,
        };
        Self {
            address: self.address + offset * stride,
            ..self
        }
    }
}

// SAFETY: every register is one offset from the next.
unsafe impl Bus<u8> for Uart16550Bus {
    const PADDED_SIZE: usize = 1;
}

impl BusRead<u8> for Uart16550Bus {
    #[inline]
    unsafe fn read(self) -> u8 {
        // SAFETY: the caller guarantees a readable register here, and `mmio`
        // checked its alignment.
        unsafe {
            match self.spacing {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                Spacing::Port => PortIo::new(self.address as u16).read(),
                Spacing::Mmio(stride) => {
                    let address = self.memory();
                    match Width::from_stride(stride) {
                        Width::Word => BusRead::<u32>::read(address) as u8,
                        Width::Half => BusRead::<u16>::read(address) as u8,
                        Width::Byte => address.read(),
                    }
                }
            }
        }
    }
}

impl BusWrite<u8> for Uart16550Bus {
    #[inline]
    unsafe fn write(self, value: u8) {
        // SAFETY: the caller guarantees a writable register here, and `mmio`
        // checked its alignment.
        unsafe {
            match self.spacing {
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                Spacing::Port => PortIo::new(self.address as u16).write(value),
                Spacing::Mmio(stride) => {
                    let address = self.memory();
                    match Width::from_stride(stride) {
                        Width::Word => address.write(u32::from(value)),
                        Width::Half => address.write(u16::from(value)),
                        Width::Byte => address.write(value),
                    }
                }
            }
        }
    }
}

/// DesignWare 8250 `IIR[3:0]` Busy Detect interrupt ID (cleared by reading `USR`).
const IIR_BUSY_DETECT: u8 = 0x07;

type Lsr = LocalRegisterCopy<u8, LSR::Register>;

/// Errors of the byte at the head of the RX FIFO.
///
/// `LSR.OE` is intentionally excluded: reading LSR clears OE while the byte at
/// the head of the RX FIFO remains valid.
const LSR_RX_ERROR_MASK: u8 = LSR::PE::SET.value | LSR::FE::SET.value | LSR::BI::SET.value;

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

fn compute_divisor(baud: u32, input_hertz: u32) -> Option<u16> {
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
    u16::try_from(divisor).ok()
}

/// Single LSR + RBR status-and-read loop bounded to one 16550 FIFO depth.
///
/// Discards bytes flagged with `PE`/`FE`/`BI` while preserving valid head bytes
/// when only `LSR.OE` is set. A real 16550 with an errored FIFO head, `OE`, and
/// idle TX can legitimately return `LSR == 0xFF`, so `0xFF` is drained as an
/// errored RX byte rather than suppressing RX.
fn read_next_valid_byte_from(
    mut read_lsr: impl FnMut() -> Lsr,
    mut read_data: impl FnMut() -> u8,
) -> Option<u8> {
    for _ in 0..16 {
        let lsr = read_lsr();
        if !lsr.is_set(LSR::DR) {
            return None;
        }
        let byte = read_data();
        if (lsr.get() & LSR_RX_ERROR_MASK) != 0 {
            continue;
        }
        return Some(byte);
    }
    None
}

/// Write an MMIO `LCR` value and verify it took effect via readback, retrying
/// up to a bounded limit and acknowledging DesignWare 8250 Busy Detect
/// (`IIR[3:0] == 0x07`) via `USR` when needed.
fn write_lcr_verified_with(
    value: u8,
    max_retries: u32,
    mut write_lcr: impl FnMut(u8),
    mut read_lcr: impl FnMut() -> u8,
    mut read_iir: impl FnMut() -> u8,
    mut ack_dw_usr: impl FnMut(),
) -> bool {
    for _ in 0..max_retries {
        write_lcr(value);
        if read_lcr() == value {
            return true;
        }
        if (read_iir() & 0x0F) == IIR_BUSY_DETECT {
            ack_dw_usr();
        }
        core::hint::spin_loop();
    }
    false
}

pub struct SerialPort {
    pub(crate) bus: Uart16550Bus,
    pub(crate) functional: bool,
    /// Validated byte latched by [`Self::can_receive`] so `LSR` error bits
    /// (which are read-to-clear in hardware) are never lost between a readiness
    /// poll and [`Self::try_read_byte`].
    peeked_byte: Option<u8>,
    /// Read-to-clear `LSR` RX error bits (`PE`/`FE`/`BI`) observed during
    /// non-RX `LSR` polls (such as TX readiness checks) and merged into the
    /// next RX read so an errored byte is never delivered as clean input.
    saved_lsr_errors: u8,
}

impl SerialPort {
    /// Read `LSR` and preserve any read-to-clear RX error bits (`PE`/`FE`/`BI`)
    /// for the RX path.
    #[inline]
    fn read_lsr(&mut self) -> Lsr {
        let lsr = self.bus.regs().lsr().extract();
        self.saved_lsr_errors |= lsr.get() & LSR_RX_ERROR_MASK;
        lsr
    }

    fn read_next_valid_byte(&mut self) -> Option<u8> {
        let regs = self.bus.regs();
        let saved_errors = &mut self.saved_lsr_errors;
        read_next_valid_byte_from(
            || {
                let lsr = regs.lsr().extract();
                if lsr.is_set(LSR::DR) {
                    Lsr::new(lsr.get() | core::mem::take(saved_errors))
                } else {
                    *saved_errors |= lsr.get() & LSR_RX_ERROR_MASK;
                    lsr
                }
            },
            || regs.data().get(),
        )
    }

    fn write_lcr_verified(&self, value: FieldValue<u8, LCR::Register>) -> bool {
        let regs = self.bus.regs();
        write_lcr_verified_with(
            value.value,
            TX_TIMEOUT_ITERATIONS,
            |v| regs.lcr().set(v),
            || regs.lcr().get(),
            || regs.iir().get(),
            || {
                if let Some(usr) = self.bus.dw_usr() {
                    let _ = usr.get();
                }
            },
        )
    }

    fn detect(&mut self) -> bool {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if matches!(self.bus.spacing, Spacing::Port) {
            let scratch = self.bus.regs().scratch();
            for pattern in [0x55, 0xAA] {
                scratch.set(pattern);
                if scratch.get() != pattern {
                    return false;
                }
            }
        }
        // An unpopulated/floating bus reads all-ones (0xFF).
        self.read_lsr().get() != 0xFF
    }

    /// Wait for the TX FIFO and shift register to drain.
    fn wait_tx_idle(&self) -> bool {
        let regs = self.bus.regs();
        for _ in 0..TX_TIMEOUT_ITERATIONS {
            let lsr = regs.lsr().extract();
            if lsr.get() == 0xFF {
                return false;
            }
            if lsr.is_set(LSR::TEMT) {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Program the divisor, 8N1, the FIFO and modem control. `write_lcr`
    /// returns whether the UART took the value.
    fn program(
        &self,
        divisor: u16,
        write_lcr: impl Fn(FieldValue<u8, LCR::Register>) -> bool,
    ) -> bool {
        let regs = self.bus.regs();
        // Clear DLAB before writing IER so pre-existing DLAB cannot clobber DLM.
        if !write_lcr(LCR::WLS::Bits8) {
            return false;
        }
        regs.ier().set(0);
        if !write_lcr(LCR::DLAB::SET) {
            return false;
        }
        let [low, high] = divisor.to_le_bytes();
        regs.data().set(low);
        regs.dlm().set(high);
        // 8 bits, no parity, one stop bit (clears DLAB)
        if !write_lcr(LCR::WLS::Bits8) {
            return false;
        }
        // Enable FIFO, clear them, 14-byte trigger level
        regs.fcr().write(
            FCR::FIFOE::SET + FCR::RFIFOR::SET + FCR::XFIFOR::SET + FCR::RCVR_TRIGGER::Bytes14,
        );
        // DTR + RTS + OUT2 (enables IRQs)
        regs.mcr()
            .write(MCR::DTR::SET + MCR::RTS::SET + MCR::OUT2::SET);
        true
    }

    pub fn init_16550(&mut self, baud: u32, input_hertz: u32) -> bool {
        self.init_16550_with_policy(baud, input_hertz, MmioInitPolicy::Program)
    }

    pub fn init_16550_with_policy(
        &mut self,
        baud: u32,
        input_hertz: u32,
        mmio_policy: MmioInitPolicy,
    ) -> bool {
        self.peeked_byte = None;
        self.saved_lsr_errors = 0;
        self.functional =
            self.detect() && self.configure(compute_divisor(baud, input_hertz), mmio_policy);
        self.functional
    }

    fn configure(&mut self, divisor: Option<u16>, mmio_policy: MmioInitPolicy) -> bool {
        let regs = self.bus.regs();
        let programmed = match (self.bus.spacing, mmio_policy) {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            (Spacing::Port, _) => divisor.is_some_and(|divisor| {
                self.program(divisor, |value| {
                    regs.lcr().write(value);
                    true
                })
            }),
            (Spacing::Mmio(_), MmioInitPolicy::Inherit) => {
                // Preserve earlier firmware's divisor, LCR, and FIFO setup.
                // Bail if DLAB is left set or the bus reads 0xFF so writing
                // offset 1 cannot clobber DLM.
                if regs.lcr().is_set(LCR::DLAB) {
                    return false;
                }
                regs.ier().set(0);
                return true;
            }
            // DesignWare 8250 ignores LCR writes while USR.BUSY is set, so
            // drain TX first and check that they took effect.
            (Spacing::Mmio(_), MmioInitPolicy::Program) => divisor.is_some_and(|divisor| {
                self.wait_tx_idle() && self.program(divisor, |value| self.write_lcr_verified(value))
            }),
        };
        if programmed {
            // Resetting the FIFO dropped the bytes these belong to.
            self.saved_lsr_errors = 0;
        }
        programmed
    }

    pub fn write_byte(&mut self, byte: u8) {
        if !self.functional {
            return;
        }

        // Do not disable `functional` on a single runtime `LSR == 0xFF` sample:
        // a real 16550 with an errored RX FIFO head, OE, and idle TX legitimately
        // returns 0xFF, and `read_lsr()` preserves its RX error bits for RX.
        let mut timeout = TX_TIMEOUT_ITERATIONS;
        loop {
            let lsr = self.read_lsr();
            if lsr.is_set(LSR::THRE) {
                break;
            }
            timeout -= 1;
            if timeout == 0 {
                self.functional = false;
                return;
            }
            core::hint::spin_loop();
        }
        self.bus.regs().data().set(byte);
    }

    pub fn try_read_byte(&mut self) -> Option<u8> {
        if !self.functional {
            return None;
        }
        if let Some(byte) = self.peeked_byte.take() {
            return Some(byte);
        }
        self.read_next_valid_byte()
    }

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
        self.peeked_byte = self.read_next_valid_byte();
        self.peeked_byte.is_some()
    }

    pub fn can_send(&mut self) -> bool {
        if !self.functional {
            return false;
        }
        self.read_lsr().is_set(LSR::THRE)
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

#[cfg(target_arch = "aarch64")]
pub(crate) struct Pl011Port {
    regs: RegisterSender<pl011::Real>,
    functional: bool,
}

#[cfg(target_arch = "aarch64")]
impl Pl011Port {
    fn new(base: u64) -> Option<Self> {
        if base == 0 || !base.is_multiple_of(4) {
            return None;
        }
        // SAFETY: the platform maps this UART's registers for the firmware
        // lifetime and leaves them to this port.
        let regs = unsafe { RegisterSender::new(Mmio::from_addr(base as usize)) };
        Some(Self {
            regs,
            functional: true,
        })
    }

    fn write_byte(&mut self, byte: u8) {
        if !self.functional {
            return;
        }
        let mut timeout = TX_TIMEOUT_ITERATIONS;
        while self.regs.borrow().fr().is_set(FR::TXFF) {
            timeout -= 1;
            if timeout == 0 {
                self.functional = false;
                return;
            }
            core::hint::spin_loop();
        }
        self.regs.borrow().dr().set(byte as u32);
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        if !self.regs.borrow().fr().is_set(FR::RXFE) {
            Some(self.regs.borrow().dr().get() as u8)
        } else {
            None
        }
    }

    fn can_receive(&self) -> bool {
        self.functional && !self.regs.borrow().fr().is_set(FR::RXFE)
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

struct PlatformSerial {
    /// Raw pointer to the platform's debug output trait object.
    /// Valid for the entire firmware lifetime (caller guarantees this).
    inner: *mut dyn crate::platform::DebugOutput,
}

impl PlatformSerial {
    fn new(inner: *mut dyn crate::platform::DebugOutput) -> Self {
        Self { inner }
    }

    fn write_byte(&mut self, byte: u8) {
        // SAFETY: Single-threaded firmware. Pointer is valid for firmware lifetime.
        unsafe { &mut *self.inner }.write_byte(byte);
    }

    fn try_read_byte(&mut self) -> Option<u8> {
        // SAFETY: Single-threaded firmware.
        unsafe { &mut *self.inner }.try_read_byte()
    }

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

enum AnySerial {
    Uart16550(SerialPort),
    #[cfg(target_arch = "aarch64")]
    Pl011(Pl011Port),
    Platform(PlatformSerial),
}

impl AnySerial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        match self {
            Self::Uart16550(serial) => serial.write_str(s),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.write_str(s),
            Self::Platform(serial) => serial.write_str(s),
        }
    }

    fn write_byte(&mut self, byte: u8) {
        match self {
            Self::Uart16550(serial) => serial.write_byte(byte),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.write_byte(byte),
            Self::Platform(serial) => serial.write_byte(byte),
        }
    }

    fn supports_console_input(&self) -> bool {
        match self {
            Self::Uart16550(serial) => serial.functional,
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.functional,
            Self::Platform(_) => false,
        }
    }

    fn has_input(&mut self) -> bool {
        match self {
            Self::Uart16550(serial) => serial.can_receive(),
            #[cfg(target_arch = "aarch64")]
            Self::Pl011(serial) => serial.can_receive(),
            Self::Platform(serial) => serial.has_input(),
        }
    }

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

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub const COM1: u16 = 0x3F8;

#[derive(Clone, Copy, Debug)]
pub struct SerialConfig {
    pub mmio: bool,
    pub baseaddr: u64,
    pub baud: u32,
    pub regwidth: u32,
    pub input_hertz: u32,
    pub mmio_init_policy: MmioInitPolicy,
}

pub fn init_from_config(info: &SerialConfig) {
    if info.mmio {
        #[cfg(target_arch = "aarch64")]
        if let Some(mut port) = Pl011Port::new(info.baseaddr) {
            let _ = port.write_str("\r\n[CrabEFI] PL011 serial initialized\r\n");
            SERIAL.borrow_mut().driver = Some(AnySerial::Pl011(port));
            return;
        }

        // `regwidth` tells us how far apart registers are; default to 1-byte
        // stride when the platform doesn't specify it (regwidth == 0).
        let reg_stride = if info.regwidth > 0 { info.regwidth } else { 1 };
        // SAFETY: the platform describes `baseaddr` as this UART's MMIO block.
        let Some(bus) = (unsafe { Uart16550Bus::mmio(info.baseaddr, reg_stride) }) else {
            return;
        };
        let mut serial = SerialPort {
            bus,
            functional: false,
            peeked_byte: None,
            saved_lsr_errors: 0,
        };
        if serial.init_16550_with_policy(info.baud, info.input_hertz, info.mmio_init_policy) {
            let _ = serial.write_str("\r\n[CrabEFI] MMIO serial initialized\r\n");
            SERIAL.borrow_mut().driver = Some(AnySerial::Uart16550(serial));
        }
    } else {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            let Some(bus) = Uart16550Bus::port(info.baseaddr) else {
                log::warn!(
                    "Serial I/O port range at {:#x} exceeds 16 bits",
                    info.baseaddr
                );
                return;
            };
            let mut serial = SerialPort {
                bus,
                functional: false,
                peeked_byte: None,
                saved_lsr_errors: 0,
            };
            if serial.init_16550(info.baud, info.input_hertz) {
                let _ = serial.write_str("\r\n[CrabEFI] Serial initialized\r\n");
                SERIAL.borrow_mut().driver = Some(AnySerial::Uart16550(serial));
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            let _ = info;
        }
    }
}

/// # Safety
///
/// `raw` must point to a valid `DebugOutput` that lives for the entire
/// firmware lifetime (i.e., at least until `init_platform()` returns).
pub unsafe fn init_from_platform_raw(raw: *mut dyn crate::platform::DebugOutput) {
    SERIAL.borrow_mut().driver = Some(AnySerial::Platform(PlatformSerial::new(raw)));
}

/// # Safety
///
/// `raw` must point to a valid `DebugOutput` that lives for the entire firmware
/// lifetime (i.e., at least until `init_platform()` returns).
pub unsafe fn add_platform_debug_sink_raw(raw: *mut dyn crate::platform::DebugOutput) {
    SERIAL.borrow_mut().debug_sink = Some(PlatformSerial::new(raw));
}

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

pub fn write_fmt(args: fmt::Arguments) {
    let _ = SerialFormatter.write_fmt(args);
}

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

pub fn supports_console_input() -> bool {
    SERIAL
        .borrow()
        .driver
        .as_ref()
        .is_some_and(AnySerial::supports_console_input)
}

pub fn has_input() -> bool {
    SERIAL
        .borrow_mut()
        .driver
        .as_mut()
        .is_some_and(AnySerial::has_input)
}

pub fn try_read() -> Option<u8> {
    SERIAL
        .borrow_mut()
        .driver
        .as_mut()
        .and_then(AnySerial::try_read_byte)
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {
        $crate::drivers::serial::write_fmt(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($($arg:tt)*) => ($crate::serial_print!("{}\n", format_args!($($arg)*)));
}

#[cfg(test)]
mod tests {
    use super::*;

    mod offsets {
        pub const DATA: usize = 0;
        pub const IER: usize = 1;
        pub const LCR: usize = 3;
        pub const MCR: usize = 4;
        pub const LSR: usize = 5;
        pub const USR: usize = 31;
    }

    const LSR_DATA_READY: u8 = LSR::DR::SET.value;
    const LSR_TX_EMPTY: u8 = LSR::THRE::SET.value;
    const LSR_TEMT: u8 = LSR::TEMT::SET.value;
    const LCR_DLAB: u8 = LCR::DLAB::SET.value;

    /// Register file of a 32-bit-slot UART, including the DesignWare `USR`.
    type Regs = [u32; offsets::USR + 1];

    fn mmio_bus(regs: *mut u32) -> Uart16550Bus {
        // SAFETY: `regs` points at a live `Regs` array that outlives the port.
        unsafe { Uart16550Bus::mmio(regs as u64, 4) }.unwrap()
    }

    fn mmio_port(regs: &mut Regs) -> SerialPort {
        SerialPort {
            bus: mmio_bus(regs.as_mut_ptr()),
            functional: false,
            peeked_byte: None,
            saved_lsr_errors: 0,
        }
    }

    #[test]
    fn floating_mmio_bus_rejected_by_detect_and_init() {
        let mut regs = [0xFFu32; offsets::USR + 1];
        let mut port = mmio_port(&mut regs);
        assert!(!port.init_16550(115200, 0));
        assert!(!port.functional);
        assert!(!port.can_receive());
        assert!(!port.can_send());
        assert_eq!(port.try_read_byte(), None);
    }

    #[test]
    fn mmio_program_fails_when_temt_never_drains() {
        let mut regs = [0u32; offsets::USR + 1];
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
    fn mmio_inherit_preserves_lcr_and_rejects_dlab() {
        let mut regs = [0u32; offsets::USR + 1];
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
        let mut regs_dlab = [0u32; offsets::USR + 1];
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
                    Lsr::new(lsr)
                }
                None => Lsr::new(0),
            },
            || current_byte.get(),
        );
        assert_eq!(got, Some(b'K'));

        // Bounded to 16 FIFO entries when every byte has an error.
        let mut polls = 0usize;
        let got = read_next_valid_byte_from(
            || {
                polls += 1;
                Lsr::new(LSR_DATA_READY | 0x08)
            },
            || 0xFF,
        );
        assert_eq!(got, None);
        assert_eq!(polls, 16);
    }

    #[test]
    fn can_receive_latches_validated_byte_without_rereading_lsr() {
        let mut regs = [0u32; offsets::USR + 1];
        regs[offsets::LSR] = u32::from(LSR_TEMT | LSR_DATA_READY);
        regs[offsets::DATA] = u32::from(b'A');
        let base = regs.as_mut_ptr();
        let mut port = SerialPort {
            bus: mmio_bus(base),
            functional: true,
            peeked_byte: None,
            saved_lsr_errors: 0,
        };

        assert!(port.can_receive());
        // Simulate hardware clearing LSR.DR (and any read-to-clear error bits)
        // after the single status-and-read pass in can_receive().
        unsafe {
            base.add(offsets::LSR).write(u32::from(LSR_TEMT));
            base.add(offsets::DATA).write(0x00);
        }

        assert_eq!(port.try_read_byte(), Some(b'A'));
        assert_eq!(port.try_read_byte(), None);
    }

    #[test]
    fn runtime_lsr_ff_keeps_port_functional_and_drains_errored_rx() {
        let mut regs = [0u32; offsets::USR + 1];
        regs[offsets::LSR] = 0xFF; // DR|OE|PE|FE|BI|THRE|TEMT|FIFO_ERR
        regs[offsets::DATA] = u32::from(b'X');
        let base = regs.as_mut_ptr();
        let mut port = SerialPort {
            bus: mmio_bus(base),
            functional: true,
            peeked_byte: None,
            saved_lsr_errors: 0,
        };

        // TX poll seeing 0xFF must NOT kill `functional` and must preserve RX errors.
        assert!(port.can_send());
        port.write_byte(b'T');
        assert!(port.functional);
        assert_eq!(port.saved_lsr_errors, LSR_RX_ERROR_MASK);

        // RX path drains a 0xFF sample as an errored byte rather than suppressing RX.
        let mut fifo = [(0xFFu8, 0x00u8), (LSR_DATA_READY, b'Z')].into_iter();
        let current = core::cell::Cell::new(0u8);
        let got = read_next_valid_byte_from(
            || match fifo.next() {
                Some((lsr, byte)) => {
                    current.set(byte);
                    Lsr::new(lsr)
                }
                None => Lsr::new(0),
            },
            || current.get(),
        );
        assert_eq!(got, Some(b'Z'));
    }

    #[test]
    fn tx_lsr_poll_preserves_rx_errors_for_subsequent_read() {
        let mut regs = [0u32; offsets::USR + 1];
        // Errored RX byte (FE) present while TX is idle.
        regs[offsets::LSR] = u32::from(LSR_TEMT | LSR_TX_EMPTY | LSR_DATA_READY | 0x08);
        regs[offsets::DATA] = u32::from(b'!');
        let base = regs.as_mut_ptr();
        let mut port = SerialPort {
            bus: mmio_bus(base),
            functional: true,
            peeked_byte: None,
            saved_lsr_errors: 0,
        };

        // TX poll reads LSR (which clears hardware FE in a real 16550).
        port.write_byte(b'O');
        unsafe {
            // Hardware cleared FE on the LSR read above, leaving only DR set.
            base.add(offsets::LSR)
                .write(u32::from(LSR_TEMT | LSR_TX_EMPTY | LSR_DATA_READY));
            base.add(offsets::DATA).write(u32::from(b'!'));
        }

        // First RX iteration must see the saved FE and discard the errored byte.
        // Because regs[LSR] still has DR set in this flat array, clear DR after
        // verifying saved_lsr_errors was merged: test via try_read_byte() after
        // switching LSR to clean empty once the errored byte is discarded.
        assert_eq!(port.saved_lsr_errors, 0x08);
        // Simulate hardware with 1 errored byte followed by 1 clean byte using a
        // fresh read_next_valid_byte call after clearing DR on the second poll.
        let calls = core::cell::Cell::new(0usize);
        let saved = &mut port.saved_lsr_errors;
        let got = read_next_valid_byte_from(
            || {
                calls.set(calls.get() + 1);
                let lsr = LSR_DATA_READY; // hardware already cleared FE on TX poll
                Lsr::new(lsr | core::mem::take(saved))
            },
            || if calls.get() == 1 { b'!' } else { b'K' },
        );
        assert_eq!(got, Some(b'K'));
        assert_eq!(port.saved_lsr_errors, 0);
    }

    #[test]
    fn lcr_verified_retries_and_acknowledges_dw_usr_busy() {
        let lcr = core::cell::Cell::new(LCR_DLAB | 0x03);
        let busy_attempts = core::cell::Cell::new(2u32);
        let usr_acks = core::cell::Cell::new(0u32);

        let ok = write_lcr_verified_with(
            0x03,
            10,
            |v| {
                if busy_attempts.get() == 0 {
                    lcr.set(v);
                }
            },
            || lcr.get(),
            || {
                if busy_attempts.get() > 0 {
                    IIR_BUSY_DETECT
                } else {
                    0x01
                }
            },
            || {
                usr_acks.set(usr_acks.get() + 1);
                busy_attempts.set(busy_attempts.get().saturating_sub(1));
            },
        );
        assert!(ok);
        assert_eq!(lcr.get(), 0x03);
        assert_eq!(usr_acks.get(), 2);

        // Stuck LCR that never matches must fail after bounded retries.
        let mut attempts = 0u32;
        let failed = write_lcr_verified_with(
            0x03,
            5,
            |_| attempts += 1,
            || LCR_DLAB,
            || 0x01,
            || panic!("USR must not be read when IIR is not Busy Detect"),
        );
        assert!(!failed);
        assert_eq!(attempts, 5);
    }
}
