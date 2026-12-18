//! PCI Driver Model
//!
//! This module defines the PCI driver trait and a table-driven binding mechanism.
//! Each PCI driver registers match criteria (class/subclass/vendor/device) and
//! lifecycle methods (probe, init, shutdown).
//!
//! During PCI enumeration, the driver registry matches discovered devices against
//! registered drivers and calls their lifecycle methods.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicU8, Ordering};

use super::PciDevice;
use crate::drivers::RegisterError;
use crate::exec::{self, BoxFuture};

/// Publishes an initialized controller so the rest of the firmware can use it.
///
/// Returned by [`PciDriver::init`] so that hardware bring-up of all devices can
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

/// PCI driver lifecycle trait
///
/// All PCI-based device drivers implement this trait to participate in
/// automatic device binding during PCI enumeration.
///
/// # Lifecycle
///
/// 1. **Match**: PCI subsystem checks `match_criteria()` against discovered devices
/// 2. **Probe**: `probe()` is called for matching devices to confirm the driver can handle them
/// 3. **Init**: `init()` brings up the hardware; the returned [`Registration`]
///    publishes the controller
/// 4. **Shutdown**: `shutdown()` is called during ExitBootServices or system reset
pub trait PciDriver: Sync {
    /// Human-readable driver name
    fn name(&self) -> &'static str;

    /// PCI class or ID criteria this driver handles
    ///
    /// The driver will be considered for any device matching one of these entries.
    fn match_criteria(&self) -> &'static [PciDriverMatch];

    /// Probe a PCI device to check if this driver can handle it
    ///
    /// Called after match_criteria filtering. This allows drivers to perform
    /// additional checks (e.g., vendor ID filtering, capability checks).
    ///
    /// # Arguments
    /// * `device` - The PCI device to probe
    ///
    /// # Returns
    /// `true` if this driver claims the device
    fn probe(&self, device: &PciDevice) -> bool;

    /// Initialize the device
    ///
    /// Called after `probe()` returns `true`. The driver should:
    /// 1. Enable the device (bus master, memory/IO space)
    /// 2. Configure hardware (queues, ports, DMA, etc.)
    /// 3. Discover sub-devices (namespaces, ports, etc.)
    ///
    /// Hardware waits must be awaited (see [`crate::exec`]) so other devices
    /// initialize meanwhile. Publishing the controller (anything that assigns
    /// it an index or makes it visible to other code) is left to the returned
    /// [`Registration`]; short synchronous global accesses such as PCI config
    /// or allocations are fine.
    ///
    /// # Arguments
    /// * `device` - The PCI device to initialize
    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>>;

    /// Shutdown all devices managed by this driver
    ///
    /// Called during ExitBootServices or system reset. The driver should:
    /// 1. Stop all pending I/O operations
    /// 2. Disable interrupts
    /// 3. Put hardware into a safe state
    fn shutdown(&self) -> Result<(), ShutdownError>;
}

// ============================================================================
// Driver Registry
// ============================================================================

use crate::drivers::{ahci, nvme, sdhci, usb};

/// NVMe PCI driver
struct NvmePciDriver;

static NVME_MATCH: [PciDriverMatch; 1] = [PciDriverMatch::Class {
    class: super::CLASS_STORAGE,
    subclass: super::SUBCLASS_NVME,
    prog_if: None,
}];

impl PciDriver for NvmePciDriver {
    fn name(&self) -> &'static str {
        "NVMe"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &NVME_MATCH
    }

    fn probe(&self, _device: &PciDevice) -> bool {
        true // Accept all NVMe controllers
    }

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let controller = nvme::init_controller(device).await;
            registration(device, controller, nvme::register_controller)
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        nvme::shutdown();
        Ok(())
    }
}

/// AHCI PCI driver
struct AhciPciDriver;

static AHCI_MATCH: [PciDriverMatch; 1] = [PciDriverMatch::Class {
    class: super::CLASS_STORAGE,
    subclass: super::SUBCLASS_SATA,
    prog_if: None,
}];

impl PciDriver for AhciPciDriver {
    fn name(&self) -> &'static str {
        "AHCI"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &AHCI_MATCH
    }

    fn probe(&self, _device: &PciDevice) -> bool {
        true // Accept all AHCI controllers
    }

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let controller = ahci::init_controller(device).await;
            registration(device, controller, ahci::register_controller)
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        ahci::shutdown();
        Ok(())
    }
}

/// USB PCI driver (handles xHCI, EHCI, OHCI, UHCI via prog_if)
struct UsbPciDriver;

static USB_MATCH: [PciDriverMatch; 1] = [PciDriverMatch::Class {
    class: super::CLASS_SERIAL,
    subclass: 0x03, // USB controller
    prog_if: None,  // Match all: xHCI(0x30), EHCI(0x20), OHCI(0x10), UHCI(0x00)
}];

impl PciDriver for UsbPciDriver {
    fn name(&self) -> &'static str {
        "USB"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &USB_MATCH
    }

    fn probe(&self, device: &PciDevice) -> bool {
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

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let controller = usb::init_controller(device).await;
            registration(device, controller, usb::register_controller)
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        usb::shutdown();
        Ok(())
    }
}

/// SDHCI PCI driver
struct SdhciPciDriver;

static SDHCI_MATCH: [PciDriverMatch; 1] = [PciDriverMatch::Class {
    class: super::CLASS_SYSTEM,
    subclass: super::SUBCLASS_SDHCI,
    prog_if: None,
}];

impl PciDriver for SdhciPciDriver {
    fn name(&self) -> &'static str {
        "SDHCI"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &SDHCI_MATCH
    }

    fn probe(&self, _device: &PciDevice) -> bool {
        true
    }

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let controller = sdhci::init_controller(device).await;
            registration(device, controller, sdhci::register_controller)
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        sdhci::shutdown_pci().map_err(|_| ShutdownError)
    }
}

#[cfg(feature = "net")]
struct IntelNetPciDriver;

#[cfg(feature = "net")]
static ETHERNET_MATCH: [PciDriverMatch; 1] = [PciDriverMatch::Class {
    class: 0x02,
    subclass: 0x00,
    prog_if: None,
}];

#[cfg(feature = "net")]
impl PciDriver for IntelNetPciDriver {
    fn name(&self) -> &'static str {
        "IntelNet"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &ETHERNET_MATCH
    }

    fn probe(&self, device: &PciDevice) -> bool {
        crate::drivers::net::intel::probe_pci(device)
    }

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let controller = crate::drivers::net::intel::init_controller(device).await;
            registration(device, controller, crate::drivers::net::register_controller)
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        crate::drivers::net::shutdown();
        Ok(())
    }
}

#[cfg(feature = "net")]
struct I40eNetPciDriver;

#[cfg(feature = "net")]
impl PciDriver for I40eNetPciDriver {
    fn name(&self) -> &'static str {
        "I40eNet"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &ETHERNET_MATCH
    }

    fn probe(&self, device: &PciDevice) -> bool {
        crate::drivers::net::i40e::probe_pci(device)
    }

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let controller = crate::drivers::net::i40e::init_controller(device).await;
            registration(device, controller, crate::drivers::net::register_controller)
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        crate::drivers::net::shutdown();
        Ok(())
    }
}

/// Virtio block driver. Virtio devices are identified by vendor and device
/// ID; their class code varies between hypervisors.
#[cfg(feature = "virtio")]
struct VirtioBlkPciDriver;

#[cfg(feature = "virtio")]
impl PciDriver for VirtioBlkPciDriver {
    fn name(&self) -> &'static str {
        "VirtIO block"
    }

    fn match_criteria(&self) -> &'static [PciDriverMatch] {
        &crate::drivers::virtio::blk::PCI_IDS
    }

    fn probe(&self, _device: &PciDevice) -> bool {
        true
    }

    fn init<'a>(&'a self, device: &'a PciDevice) -> BoxFuture<'a, Result<Registration, InitError>> {
        Box::pin(async move {
            let disk = crate::drivers::virtio::blk::init_controller(device).await;
            registration(
                device,
                disk,
                crate::drivers::virtio::blk::register_controller,
            )
        })
    }

    fn shutdown(&self) -> Result<(), ShutdownError> {
        crate::drivers::virtio::blk::shutdown().map_err(|_| ShutdownError)
    }
}

/// Static table of all PCI drivers
///
/// Drivers are probed in order. The first driver that matches and successfully
/// probes a device gets to initialize it.
static PCI_DRIVERS: &[&dyn PciDriver] = &[
    &NvmePciDriver,
    &AhciPciDriver,
    &UsbPciDriver,
    &SdhciPciDriver,
    #[cfg(feature = "net")]
    &IntelNetPciDriver,
    #[cfg(feature = "net")]
    &I40eNetPciDriver,
    #[cfg(feature = "virtio")]
    &VirtioBlkPciDriver,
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
        if !driver.match_criteria().iter().any(|m| m.matches(device)) {
            continue;
        }

        // Probe the device
        if !driver.probe(device) {
            continue;
        }

        // Initialize
        log::info!(
            "PCI {}: binding {} driver to {:04x}:{:04x}",
            device.address,
            driver.name(),
            device.vendor_id,
            device.device_id
        );

        match driver.init(device).await {
            Ok(registration) => return Some((driver_index, registration)),
            Err(e) => {
                log::error!(
                    "PCI {}: {} driver init failed: {}",
                    device.address,
                    driver.name(),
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
            let name = PCI_DRIVERS[driver_index].name();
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
        match driver.shutdown() {
            Ok(()) => {
                BOUND_DRIVERS.fetch_and(!bit, Ordering::Relaxed);
            }
            Err(e) => log::warn!("{} driver shutdown failed: {}", driver.name(), e),
        }
    }
}
