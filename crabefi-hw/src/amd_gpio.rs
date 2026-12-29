// SPDX-License-Identifier: MIT OR Apache-2.0
//! AMD FCH GPIO pin level and latched interrupt status (ACPI `AMD0030`).
//! Pad configuration stays with the firmware that owns the pin mux.

use core::convert::Infallible;
use core::ptr::{NonNull, with_exposed_provenance_mut};
use embedded_hal::digital::{ErrorType, InputPin};
use tock_registers::{
    interfaces::{Readable, Writeable},
    register_bitfields,
    registers::ReadWrite,
};

register_bitfields![u32, Control [
    PIN OFFSET(16) NUMBITS(1) [],
    INTERRUPT_STATUS OFFSET(28) NUMBITS(1) [],
    WAKE_STATUS OFFSET(29) NUMBITS(1) []
]];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidRegion,
    PinOutOfRange,
}

/// One pin of an AMD GPIO bank, with one 32-bit control register per pin.
pub struct GpioPin {
    control: &'static ReadWrite<u32, Control::Register>,
}

impl GpioPin {
    /// # Safety
    /// `base`/`size` describe the GPIO bank's decoded, UC-mapped MMIO.
    /// Reading a pin's control register has no side effects; only
    /// [`Self::take_interrupt_status`] writes it.
    pub unsafe fn new(base: usize, size: usize, pin: u16) -> Result<Self, Error> {
        if base == 0 || base & 3 != 0 || base.checked_add(size).is_none() {
            return Err(Error::InvalidRegion);
        }
        let offset = usize::from(pin) * 4;
        if offset + 4 > size {
            return Err(Error::PinOutOfRange);
        }
        let control = NonNull::<ReadWrite<u32, Control::Register>>::new(
            with_exposed_provenance_mut(base + offset),
        )
        .ok_or(Error::InvalidRegion)?;
        // SAFETY: an aligned register inside the caller's validated bank.
        let control = unsafe { control.as_ref() };
        Ok(Self { control })
    }

    /// Whether the pad latched an interrupt, clearing the latch. The pad
    /// must be configured to set its interrupt status.
    pub fn take_interrupt_status(&mut self) -> bool {
        take_interrupt_status(self.control)
    }
}

fn take_interrupt_status<C>(register: &C) -> bool
where
    C: Readable<T = u32, R = Control::Register> + Writeable<T = u32, R = Control::Register>,
{
    let control = register.extract();
    if !control.is_set(Control::INTERRUPT_STATUS) {
        return false;
    }
    // Status bits are write-1-to-clear; keep a pending wake status.
    register.set(control.get() & !Control::WAKE_STATUS::SET.value);
    true
}

impl ErrorType for GpioPin {
    type Error = Infallible;
}

impl InputPin for GpioPin {
    fn is_high(&mut self) -> Result<bool, Infallible> {
        Ok(self.control.is_set(Control::PIN))
    }

    fn is_low(&mut self) -> Result<bool, Infallible> {
        self.is_high().map(|high| !high)
    }
}
