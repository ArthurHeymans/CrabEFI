use alloc::{boxed::Box, string::String, vec::Vec};
use embedded_hal::{
    digital::{self, InputPin},
    i2c::{self, I2c, Operation},
};

pub struct I2cBus(Box<dyn I2c<Error = i2c::ErrorKind>>);

struct ErasedI2c<B>(B);

impl<B: I2c> i2c::ErrorType for ErasedI2c<B> {
    type Error = i2c::ErrorKind;
}

impl<B: I2c> I2c for ErasedI2c<B> {
    fn transaction(
        &mut self,
        address: u8,
        operations: &mut [Operation<'_>],
    ) -> Result<(), i2c::ErrorKind> {
        self.0
            .transaction(address, operations)
            .map_err(|error| i2c::Error::kind(&error))
    }
}

impl I2cBus {
    pub fn new<B: I2c + 'static>(bus: B) -> Self {
        Self(Box::new(ErasedI2c(bus)))
    }
}

impl i2c::ErrorType for I2cBus {
    type Error = i2c::ErrorKind;
}

impl I2c for I2cBus {
    fn transaction(
        &mut self,
        address: u8,
        operations: &mut [Operation<'_>],
    ) -> Result<(), i2c::ErrorKind> {
        self.0.transaction(address, operations)
    }
}

pub struct InputLine(Box<dyn InputPin<Error = digital::ErrorKind>>);

struct ErasedPin<P>(P);

impl<P: InputPin> digital::ErrorType for ErasedPin<P> {
    type Error = digital::ErrorKind;
}

impl<P: InputPin> InputPin for ErasedPin<P> {
    fn is_high(&mut self) -> Result<bool, digital::ErrorKind> {
        self.0
            .is_high()
            .map_err(|error| digital::Error::kind(&error))
    }

    fn is_low(&mut self) -> Result<bool, digital::ErrorKind> {
        self.0
            .is_low()
            .map_err(|error| digital::Error::kind(&error))
    }
}

impl InputLine {
    pub fn new<P: InputPin + 'static>(pin: P) -> Self {
        Self(Box::new(ErasedPin(pin)))
    }
}

pub trait InterruptLatch {
    fn take(&mut self) -> bool;
}

pub enum Interrupt {
    Level { line: InputLine, active_low: bool },
    Latched(Box<dyn InterruptLatch>),
}

impl Interrupt {
    pub fn is_pending(&mut self) -> bool {
        match self {
            Self::Level { line, active_low } => {
                line.0.is_high().is_ok_and(|high| high != *active_low)
            }
            Self::Latched(latch) => latch.take(),
        }
    }
}

pub struct I2cPeripheral {
    /// Identifiers in order of preference, such as an ACPI `_HID` followed by
    /// its `_CID`s.
    pub ids: Vec<String>,
    pub bus: I2cBus,
    pub address: u8,
    pub interrupt: Option<Interrupt>,
    /// HID descriptor register of a HID-over-I2C device, from ACPI `_DSM`
    /// or board data.
    pub hid_descriptor_register: Option<u16>,
}

pub use crabefi_drivers::platform::MmioPeripheral;

pub enum Peripheral {
    I2c(I2cPeripheral),
    Mmio(MmioPeripheral),
}

impl Peripheral {
    pub fn is_tpm2(&self) -> bool {
        match self {
            Self::I2c(device) => i2c_driver(device.ids.iter().map(String::as_str))
                .is_some_and(|driver| driver.is_tpm2),
            Self::Mmio(_) => false,
        }
    }
}

struct I2cDriver {
    ids: &'static [&'static str],
    is_tpm2: bool,
    bind: fn(I2cPeripheral),
}

const I2C_DRIVERS: &[I2cDriver] = &[
    #[cfg(feature = "elan-i2c")]
    I2cDriver {
        ids: crate::drivers::elan::IDS,
        is_tpm2: false,
        bind: crate::drivers::elan::bind,
    },
    #[cfg(feature = "hid-i2c")]
    I2cDriver {
        ids: crate::drivers::hid_i2c::IDS,
        is_tpm2: false,
        bind: crate::drivers::hid_i2c::bind,
    },
    #[cfg(feature = "tpm")]
    I2cDriver {
        ids: crate::efi::tcg::gsc_i2c::IDS,
        is_tpm2: true,
        bind: crate::efi::tcg::gsc_i2c::bind,
    },
];

struct MmioDriver {
    ids: &'static [&'static str],
    bind: fn(MmioPeripheral),
}

const MMIO_DRIVERS: &[MmioDriver] = &[
    MmioDriver {
        ids: crate::drivers::sdhci::EMMC_IDS,
        bind: crate::drivers::sdhci::bind_emmc,
    },
    MmioDriver {
        ids: crate::drivers::usb::ehci::EHCI_IDS,
        bind: crate::drivers::usb::ehci::bind_mmio,
    },
];

trait Driver {
    fn ids(&self) -> &'static [&'static str];
}

impl Driver for I2cDriver {
    fn ids(&self) -> &'static [&'static str] {
        self.ids
    }
}

impl Driver for MmioDriver {
    fn ids(&self) -> &'static [&'static str] {
        self.ids
    }
}

fn find<'a, D: Driver>(
    drivers: &'static [D],
    ids: impl IntoIterator<Item = &'a str>,
) -> Option<&'static D> {
    ids.into_iter()
        .find_map(|id| drivers.iter().find(|driver| driver.ids().contains(&id)))
}

fn i2c_driver<'a>(ids: impl IntoIterator<Item = &'a str>) -> Option<&'static I2cDriver> {
    find(I2C_DRIVERS, ids)
}

pub fn i2c_supported<'a>(ids: impl IntoIterator<Item = &'a str>) -> bool {
    i2c_driver(ids).is_some()
}

#[cfg(feature = "tpm")]
static TPM: crate::cell::Local<Option<Box<dyn crate::platform::Tpm2Device>>> =
    crate::cell::Local::new(None);

#[cfg(feature = "tpm")]
pub(crate) fn provide_tpm(tpm: Box<dyn crate::platform::Tpm2Device>) {
    let mut slot = TPM.borrow_mut();
    if slot.is_some() {
        log::warn!("Ignoring a second TPM peripheral");
        return;
    }
    *slot = Some(tpm);
}

#[cfg(feature = "tpm")]
pub(crate) fn take_tpm() -> Option<&'static mut dyn crate::platform::Tpm2Device> {
    TPM.borrow_mut().take().map(Box::leak)
}

pub fn mmio_supported<'a>(ids: impl IntoIterator<Item = &'a str>) -> bool {
    find(MMIO_DRIVERS, ids).is_some()
}

pub fn supported_ids() -> impl Iterator<Item = &'static str> {
    I2C_DRIVERS
        .iter()
        .flat_map(|driver| driver.ids.iter().copied())
        .chain(
            MMIO_DRIVERS
                .iter()
                .flat_map(|driver| driver.ids.iter().copied()),
        )
}

pub(crate) fn bind(peripherals: Vec<Peripheral>) {
    for peripheral in peripherals {
        match peripheral {
            Peripheral::I2c(device) => match i2c_driver(device.ids.iter().map(String::as_str)) {
                Some(driver) => (driver.bind)(device),
                None => log::info!(
                    "No driver for I2C device {:?} at {:#x}",
                    device.ids,
                    device.address
                ),
            },
            Peripheral::Mmio(device) => {
                match find(MMIO_DRIVERS, device.ids.iter().map(String::as_str)) {
                    Some(driver) => (driver.bind)(device),
                    None => log::info!(
                        "No driver for MMIO device {:?} at {:#x}",
                        device.ids,
                        device.base
                    ),
                }
            }
        }
    }
}
