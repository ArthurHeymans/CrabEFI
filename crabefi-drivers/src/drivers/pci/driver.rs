//! PCI Driver Model
//!
//! A static table lists every PCI driver with its match criteria (class and
//! subclass, or vendor and device) and its probe, init and shutdown functions.
//! Binding looks each discovered device up in the table.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, Ordering};

use super::PciDevice;
use crate::drivers::RegisterError;
use crate::exec::{self, BoxFuture};

/// Publishes an initialized controller so the rest of the firmware can use it.
///
/// Returned by a driver's `init` so that hardware bring-up of all devices can
/// run concurrently while registration (which assigns controller indices)
/// still happens in PCI enumeration order.
pub type Registration = Box<dyn FnOnce() -> Result<(), RegisterError>>;

/// Defer `register` of a successfully initialized controller.
fn registration<C: 'static, E: Into<InitError>>(
    device: &PciDevice,
    controller: Result<C, E>,
    register: fn(super::PciAddress, C) -> Result<(), RegisterError>,
) -> Result<Registration, InitError> {
    let controller = controller.map_err(Into::into)?;
    let address = device.address;
    Ok(Box::new(move || register(address, controller)))
}

/// Why a driver could not bring up a device, in the driver's own terms.
///
/// The variants hold the errors inline: a full heap is one of the failures
/// reported here, so reporting must not allocate.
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

/// A driver could not quiesce its devices.
#[derive(Debug)]
pub struct ShutdownError;

impl core::fmt::Display for ShutdownError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "shutdown failed")
    }
}

/// Match criteria for PCI driver binding
#[derive(Debug, Clone, Copy)]
pub enum PciDriverMatch {
    /// A device class, for drivers of standard controller interfaces.
    Class {
        /// PCI class code (e.g., 0x01 for storage, 0x0C for serial bus)
        class: u8,
        /// PCI subclass code (e.g., 0x08 for NVMe, 0x06 for AHCI)
        subclass: u8,
        /// Optional programming interface filter (None = match any prog_if)
        prog_if: Option<u8>,
    },
    /// One vendor and device ID, for devices whose class code varies.
    Id { vendor: u16, device: u16 },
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

/// A PCI driver: what it binds to and how its devices start and stop.
struct PciDriver {
    /// Name for the log
    name: &'static str,

    /// Devices the driver is considered for: any that matches one entry
    matches: &'static [PciDriverMatch],

    /// Whether the driver claims a matching device, for checks a class or ID
    /// match cannot express
    probe: fn(&PciDevice) -> bool,

    /// Bring up a claimed device: enable it, configure the hardware and
    /// discover its namespaces, ports and so on.
    ///
    /// Hardware waits must be awaited (see [`crate::exec`]) so other devices
    /// initialize meanwhile. Publishing the controller (anything that assigns
    /// it an index or makes it visible to other code) is left to the returned
    /// [`Registration`]; short synchronous global accesses such as PCI config
    /// or allocations are fine.
    init: Init,

    /// Stop all I/O, interrupts and DMA of the driver's devices before the OS
    /// takes over
    shutdown: fn() -> Result<(), ShutdownError>,
}

// ============================================================================
// Driver Registry
// ============================================================================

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
    // Do not claim a controller whose implementation was not selected.
    matches!(controller_type, super::UsbType::Ohci | super::UsbType::Ehci)
        || (cfg!(any(target_arch = "x86", target_arch = "x86_64"))
            && controller_type == super::UsbType::Uhci)
        || (cfg!(feature = "xhci") && controller_type == super::UsbType::Xhci)
}

/// Static table of all PCI drivers
///
/// Drivers are probed in order. The first driver that matches and successfully
/// probes a device gets to initialize it.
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

/// Bring up a discovered PCI device with the first matching driver.
///
/// Iterates the driver table and calls probe/init for the first matching
/// driver whose initialization succeeds.
///
/// # Returns
/// The claiming driver's table index and its pending registration, or None
async fn init_device(device: &PciDevice) -> Option<(usize, Registration)> {
    for (driver_index, driver) in PCI_DRIVERS.iter().enumerate() {
        if !driver.matches.iter().any(|m| m.matches(device)) {
            continue;
        }

        // Probe the device
        if !(driver.probe)(device) {
            continue;
        }

        // Initialize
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
                // Continue to try other drivers
            }
        }
    }

    None
}

/// Bind drivers to the given PCI devices.
///
/// Hardware bring-up of all devices runs concurrently, since it is dominated
/// by waiting on the hardware. Controllers are then registered in device
/// order so controller indices do not depend on which device was fastest.
///
/// # Returns
/// The number of devices bound to a driver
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

/// Shutdown all PCI drivers
///
/// Called during ExitBootServices to cleanly stop all hardware.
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
