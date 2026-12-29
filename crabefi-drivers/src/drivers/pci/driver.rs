use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, Ordering};

use super::PciDevice;
use crate::drivers::RegisterError;
use crate::exec::{self, BoxFuture};

pub type Registration = Box<dyn FnOnce() -> Result<(), RegisterError>>;

fn registration<C: 'static, E: Into<InitError>>(
    device: &PciDevice,
    controller: Result<C, E>,
    register: fn(super::PciAddress, C) -> Result<(), RegisterError>,
) -> Result<Registration, InitError> {
    let controller = controller.map_err(Into::into)?;
    let address = device.address;
    Ok(Box::new(move || register(address, controller)))
}

#[derive(Debug)]
pub enum InitError {
    Nvme(nvme::NvmeError),
    Ahci(ahci::AhciError),
    Usb(usb::UsbInitError),
    Sdhci(sdhci::SdhciError),
    #[cfg(feature = "net")]
    IntelNet(crate::drivers::net::NetError),
    #[cfg(feature = "net")]
    I40e(crate::drivers::net::i40e::I40eInitError),
    #[cfg(feature = "virtio")]
    Virtio(crate::drivers::virtio::VirtioError),
}

macro_rules! init_error_from {
    ($($(#[$attr:meta])* $variant:ident($error:ty)),* $(,)?) => {$(
        $(#[$attr])*
        impl From<$error> for InitError {
            fn from(error: $error) -> Self {
                Self::$variant(error)
            }
        }
    )*};
}

init_error_from!(
    Nvme(nvme::NvmeError),
    Ahci(ahci::AhciError),
    Usb(usb::UsbInitError),
    Sdhci(sdhci::SdhciError),
    #[cfg(feature = "net")]
    IntelNet(crate::drivers::net::NetError),
    #[cfg(feature = "net")]
    I40e(crate::drivers::net::i40e::I40eInitError),
    #[cfg(feature = "virtio")]
    Virtio(crate::drivers::virtio::VirtioError),
);

impl core::fmt::Display for InitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Nvme(e) => write!(f, "{e:?}"),
            Self::Ahci(e) => write!(f, "{e:?}"),
            Self::Usb(e) => write!(f, "{e:?}"),
            Self::Sdhci(e) => write!(f, "{e:?}"),
            #[cfg(feature = "net")]
            Self::IntelNet(e) => write!(f, "{e:?}"),
            #[cfg(feature = "net")]
            Self::I40e(e) => write!(f, "{e}"),
            #[cfg(feature = "virtio")]
            Self::Virtio(e) => write!(f, "{e:?}"),
        }
    }
}

#[derive(Debug)]
pub struct ShutdownError;

impl core::fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "shutdown failed")
    }
}

#[derive(Debug, Clone, Copy)]
pub enum PciDriverMatch {
    Class {
        class: u8,
        subclass: u8,
        prog_if: Option<u8>,
    },
    Id {
        vendor: u16,
        device: u16,
    },
}

impl PciDriverMatch {
    fn matches(&self, device: &PciDevice) -> bool {
        match *self {
            Self::Class {
                class,
                subclass,
                prog_if,
            } => {
                class == device.class_code
                    && subclass == device.subclass
                    && prog_if.is_none_or(|pif| pif == device.prog_if)
            }
            Self::Id { vendor, device: id } => vendor == device.vendor_id && id == device.device_id,
        }
    }
}

type Init = for<'a> fn(&'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>>;

struct PciDriver {
    name: &'static str,
    matches: &'static [PciDriverMatch],
    probe: fn(&PciDevice) -> bool,
    init: Init,
    shutdown: fn() -> Result<(), ShutdownError>,
}

#[cfg(feature = "net")]
use crate::drivers::net;
#[cfg(feature = "virtio")]
use crate::drivers::virtio;
use crate::drivers::{ahci, nvme, sdhci, usb};

const fn class(class: u8, subclass: u8) -> PciDriverMatch {
    PciDriverMatch::Class {
        class,
        subclass,
        prog_if: None,
    }
}

fn claim_usb(device: &PciDevice) -> bool {
    let Ok(controller_type) = super::UsbType::try_from(device.prog_if) else {
        return false;
    };
    if controller_type == super::UsbType::Ehci && usb::ehci::debug_port_in_use(device) {
        log::info!(
            "PCI {}: preserving active EHCI debug console",
            device.address
        );
        return false;
    }
    matches!(controller_type, super::UsbType::Ohci | super::UsbType::Ehci)
        || (cfg!(any(target_arch = "x86", target_arch = "x86_64"))
            && controller_type == super::UsbType::Uhci)
        || (cfg!(feature = "xhci") && controller_type == super::UsbType::Xhci)
}

static PCI_DRIVERS: &[PciDriver] = &[
    PciDriver {
        name: "NVMe",
        matches: &[class(super::CLASS_STORAGE, super::SUBCLASS_NVME)],
        probe: |_| true,
        init: |device| {
            Box::pin(async move {
                let controller = nvme::init_controller(device).await;
                registration(device, controller, nvme::register_controller)
            })
        },
        shutdown: || {
            nvme::shutdown();
            Ok(())
        },
    },
    PciDriver {
        name: "AHCI",
        matches: &[class(super::CLASS_STORAGE, super::SUBCLASS_SATA)],
        probe: |_| true,
        init: |device| {
            Box::pin(async move {
                let controller = ahci::init_controller(device).await;
                registration(device, controller, ahci::register_controller)
            })
        },
        shutdown: || {
            ahci::shutdown();
            Ok(())
        },
    },
    PciDriver {
        name: "USB",
        // Any programming interface: xHCI 0x30, EHCI 0x20, OHCI 0x10, UHCI 0x00.
        matches: &[class(super::CLASS_SERIAL, 0x03)],
        probe: claim_usb,
        init: |device| {
            Box::pin(async move {
                let controller = usb::init_controller(device).await;
                registration(device, controller, usb::register_controller)
            })
        },
        shutdown: || {
            usb::shutdown();
            Ok(())
        },
    },
    PciDriver {
        name: "SDHCI",
        matches: &[class(super::CLASS_SYSTEM, super::SUBCLASS_SDHCI)],
        probe: |_| true,
        init: |device| {
            Box::pin(async move {
                let controller = sdhci::init_controller(device).await;
                registration(device, controller, sdhci::register_controller)
            })
        },
        shutdown: || sdhci::shutdown_pci().map_err(|_| ShutdownError),
    },
    #[cfg(feature = "net")]
    PciDriver {
        name: "IntelNet",
        matches: &[class(0x02, 0x00)],
        probe: net::intel::probe_pci,
        init: |device| {
            Box::pin(async move {
                let controller = net::intel::init_controller(device).await;
                registration(device, controller, net::register_controller)
            })
        },
        shutdown: || {
            net::shutdown();
            Ok(())
        },
    },
    #[cfg(feature = "net")]
    PciDriver {
        name: "I40eNet",
        matches: &[class(0x02, 0x00)],
        probe: net::i40e::probe_pci,
        init: |device| {
            Box::pin(async move {
                let controller = net::i40e::init_controller(device).await;
                registration(device, controller, net::register_controller)
            })
        },
        shutdown: || {
            net::shutdown();
            Ok(())
        },
    },
    #[cfg(feature = "virtio")]
    PciDriver {
        name: "VirtIO block",
        matches: &virtio::blk::PCI_IDS,
        probe: |_| true,
        init: |device| {
            Box::pin(async move {
                let disk = virtio::blk::init_controller(device).await;
                registration(device, disk, virtio::blk::register_controller)
            })
        },
        shutdown: || virtio::blk::shutdown().map_err(|_| ShutdownError),
    },
];

static BOUND_DRIVERS: AtomicU8 = AtomicU8::new(0);
const _: () = assert!(PCI_DRIVERS.len() <= u8::BITS as usize);

async fn init_device(device: &PciDevice) -> Option<(usize, Registration)> {
    for (driver_index, driver) in PCI_DRIVERS.iter().enumerate() {
        if !driver.matches.iter().any(|m| m.matches(device)) {
            continue;
        }

        if !(driver.probe)(device) {
            continue;
        }

        log::info!(
            "PCI {}: binding {} driver to {:04x}:{:04x}",
            device.address,
            driver.name,
            device.vendor_id,
            device.device_id
        );

        match (driver.init)(device).await {
            Ok(registration) => return Some((driver_index, registration)),
            Err(e) => {
                log::error!(
                    "PCI {}: {} driver init failed: {}",
                    device.address,
                    driver.name,
                    e
                );
            }
        }
    }

    None
}

pub fn bind_all(devices: &[&PciDevice]) -> usize {
    let initialized = exec::block_on(exec::join_all(
        devices
            .iter()
            .map(|device| {
                Box::pin(init_device(device)) as BoxFuture<'_, Option<(usize, Registration)>>
            })
            .collect(),
    ));

    devices
        .iter()
        .zip(initialized)
        .filter_map(|(device, initialized)| {
            let (driver_index, register) = initialized?;
            let name = PCI_DRIVERS[driver_index].name;
            if let Err(e) = register() {
                log::error!(
                    "PCI {}: {} driver registration failed: {}",
                    device.address,
                    name,
                    e
                );
                return None;
            }
            BOUND_DRIVERS.fetch_or(1 << driver_index, Ordering::Relaxed);
            log::info!(
                "PCI {}: {} driver initialized successfully",
                device.address,
                name
            );
            Some(())
        })
        .count()
}

pub fn shutdown_all() {
    let bound = BOUND_DRIVERS.load(Ordering::Relaxed);
    for (driver_index, driver) in PCI_DRIVERS.iter().enumerate() {
        let bit = 1 << driver_index;
        if bound & bit == 0 {
            continue;
        }
        match (driver.shutdown)() {
            Ok(()) => {
                BOUND_DRIVERS.fetch_and(!bit, Ordering::Relaxed);
            }
            Err(e) => log::warn!("{} driver shutdown failed: {}", driver.name, e),
        }
    }
}
