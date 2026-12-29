//! USB drivers for CrabEFI
//!
//! This module provides USB host controller and device class drivers:
//!
//! # Host Controllers
//! - xHCI (USB 3.0) - Primary controller for modern systems
//! - EHCI (USB 2.0) - High-speed USB 2.0 controller
//! - OHCI (USB 1.1) - Full/Low-speed USB 1.x controller
//! - UHCI (USB 1.1) - Intel's USB 1.x controller
//!
//! # Device Classes
//! - Mass Storage (Bulk-Only Transport with SCSI)
//! - HID Keyboard (Boot Protocol)
//!
//! # Architecture
//!
//! All host controllers implement the `UsbController` trait from the `core`
//! module, allowing device class drivers to work with any controller type.

pub mod controller;
pub mod ehci;
pub mod ehci_regs;
pub mod hid_keyboard;
#[cfg(feature = "ui")]
pub mod hid_mouse;
pub mod mass_storage;
pub mod ohci;
pub mod ohci_regs;
mod port;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod uhci;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub mod uhci_regs;
#[cfg(feature = "xhci")]
pub mod xhci;

pub use self::controller::{DeviceInfo, UsbController, UsbError, UsbSpeed};
pub use mass_storage::{UsbLocation, UsbMassStorage};
#[cfg(feature = "xhci")]
pub use xhci::{XhciController, XhciError};

use crate::drivers::pci;
use crate::drivers::{ControllerRegistry, RegisterError};
use alloc::boxed::Box;

/// The allocator keeps the entire span below 4 GiB, including descriptor offsets.
fn allocate_dma32(pages: u64) -> Result<u32, UsbError> {
    let memory = crate::dma::allocate_pages_below_4g(pages).ok_or(UsbError::AllocationFailed)?;
    u32::try_from(memory.as_mut_ptr().expose_provenance()).map_err(|_| UsbError::AllocationFailed)
}

// ============================================================================
// Controller Type Abstraction
// ============================================================================

/// An initialized USB host controller.
///
/// Controllers differ a lot in size, so each has its own heap allocation.
pub enum HostController {
    #[cfg(feature = "xhci")]
    Xhci(Box<XhciController>),
    Ehci(Box<ehci::EhciController>),
    Ohci(Box<ohci::OhciController>),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    Uhci(Box<uhci::UhciController>),
}

// SAFETY: the controllers point to MMIO registers and DMA buffers that they own
// and that stay valid while they exist. Firmware is single-threaded, and the
// registry's lock serializes all access.
unsafe impl Send for HostController {}

impl HostController {
    fn name(&self) -> &'static str {
        match self {
            #[cfg(feature = "xhci")]
            Self::Xhci(_) => "xHCI",
            Self::Ehci(_) => "EHCI",
            Self::Ohci(_) => "OHCI",
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Uhci(_) => "UHCI",
        }
    }

    fn port_controller(&mut self) -> &mut dyn port::PortController {
        match self {
            #[cfg(feature = "xhci")]
            Self::Xhci(c) => &mut **c,
            Self::Ehci(c) => &mut **c,
            Self::Ohci(c) => &mut **c,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Uhci(c) => &mut **c,
        }
    }

    /// Stop the controller for OS handoff.
    fn cleanup(&mut self) {
        match self {
            #[cfg(feature = "xhci")]
            Self::Xhci(c) => c.cleanup(),
            Self::Ehci(c) => c.cleanup(),
            Self::Ohci(c) => c.cleanup(),
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Self::Uhci(c) => c.cleanup(),
        }
    }

    /// Stop a controller that could not be registered.
    fn discard(self) {
        match self {
            #[cfg(feature = "xhci")]
            Self::Xhci(c) => c.discard_unregistered(),
            mut other => other.cleanup(),
        }
    }
}

/// All USB controllers. An index stays valid: controllers are never removed.
static CONTROLLERS: ControllerRegistry<HostController> = ControllerRegistry::new("USB");

/// Set once [`cleanup()`] has stopped every controller for OS handoff.
static STOPPED: crate::cell::LocalCell<bool> = crate::cell::LocalCell::new(false);

/// Changes when the set of available USB disks changes.
static STORAGE_REVISION: crate::cell::LocalCell<u32> = crate::cell::LocalCell::new(0);

// ============================================================================
// Initialization
// ============================================================================

/// USB 1.1 companion controllers (UHCI/OHCI) currently initializing, by PCI
/// segment/bus/device.
///
/// Until EHCI sets CONFIGFLAG its ports are routed to the companions, so a
/// companion's resets must not overlap EHCI taking the ports over. Companions
/// sit at lower function numbers than their EHCI and therefore start
/// initializing first; EHCI waits here until they are done.
static COMPANIONS_INITIALIZING: crate::cell::Local<alloc::vec::Vec<(u16, u8, u8)>> =
    crate::cell::Local::new(alloc::vec::Vec::new());

fn companion_slot(address: pci::PciAddress) -> (u16, u8, u8) {
    (address.segment(), address.bus(), address.device())
}

/// Why a USB host controller did not come up.
#[derive(Debug)]
pub enum UsbInitError {
    #[cfg(feature = "xhci")]
    Xhci(XhciError),
    Ehci(UsbError),
    Ohci(UsbError),
    Uhci(UsbError),
    /// This build has no driver for the programming interface.
    Unsupported {
        prog_if: u8,
    },
}

/// Bring up a USB host controller without registering it.
pub async fn init_controller(dev: &pci::PciDevice) -> Result<HostController, UsbInitError> {
    /// Helper macro to reduce per-controller-type boilerplate.
    /// Logs init and calls the constructor.
    macro_rules! init_usb_controller {
        ($name:expr, $ty:ty, $variant:ident, $error:path) => {{
            log::info!(
                "Initializing {} controller at {}: {:04x}:{:04x}",
                $name,
                dev.address,
                dev.vendor_id,
                dev.device_id
            );
            <$ty>::new(dev)
                .await
                .map(|c| HostController::$variant(Box::new(c)))
                .map_err($error)
        }};
    }

    let slot = companion_slot(dev.address);
    match dev.prog_if {
        #[cfg(feature = "xhci")]
        0x30 => init_usb_controller!("xHCI", XhciController, Xhci, UsbInitError::Xhci),
        0x20 => {
            while COMPANIONS_INITIALIZING.borrow().contains(&slot) {
                crate::exec::yield_now().await;
            }
            init_usb_controller!("EHCI", ehci::EhciController, Ehci, UsbInitError::Ehci)
        }
        0x10 | 0x00 => {
            COMPANIONS_INITIALIZING.borrow_mut().push(slot);
            let controller = if dev.prog_if == 0x10 {
                init_usb_controller!("OHCI", ohci::OhciController, Ohci, UsbInitError::Ohci)
            } else {
                init_uhci(dev).await
            };
            COMPANIONS_INITIALIZING.with_mut(|initializing| {
                if let Some(index) = initializing.iter().position(|s| *s == slot) {
                    initializing.swap_remove(index);
                }
            });
            controller
        }
        prog_if => Err(UsbInitError::Unsupported { prog_if }),
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
async fn init_uhci(dev: &pci::PciDevice) -> Result<HostController, UsbInitError> {
    log::info!(
        "Initializing UHCI controller at {}: {:04x}:{:04x}",
        dev.address,
        dev.vendor_id,
        dev.device_id
    );
    uhci::UhciController::new(dev)
        .await
        .map(|c| HostController::Uhci(Box::new(c)))
        .map_err(UsbInitError::Uhci)
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
async fn init_uhci(dev: &pci::PciDevice) -> Result<HostController, UsbInitError> {
    Err(UsbInitError::Unsupported {
        prog_if: dev.prog_if,
    })
}

/// Register a controller from [`init_controller`] for device access.
pub fn register_controller(
    address: pci::PciAddress,
    controller: HostController,
) -> Result<(), RegisterError> {
    let name = controller.name();
    CONTROLLERS.register(controller, HostController::discard)?;
    if CONTROLLERS.count() == 1 {
        crate::exec::spawn(port::buses());
    }
    log::info!("  {} controller at {} initialized", name, address);
    Ok(())
}

/// Shutdown all USB controllers
///
/// Delegates to the existing cleanup() function which properly stops
/// each controller type for OS handoff.
pub fn shutdown() {
    cleanup();
}

/// Run the normal bus tasks after all companion controllers have been bound.
/// In particular, UHCI must not touch its ports before EHCI sets CONFIGFLAG.
pub fn settle_buses() {
    crate::exec::block_on(port::settle());
}

/// Clean up all USB controllers before ExitBootServices
///
/// This must be called before handing off to the OS to ensure Linux's
/// USB drivers can properly initialize the controllers. Following
/// libpayload's shutdown patterns for each controller type.
pub fn cleanup() {
    if STOPPED.get() {
        return;
    }
    crate::exec::stop_background();
    log::info!("USB cleanup: stopping all controllers for OS handoff");

    CONTROLLERS.for_each_mut(HostController::cleanup);

    STOPPED.set(true);
    log::info!("USB cleanup complete");
}

/// Get the number of controllers
pub fn controller_count() -> usize {
    CONTROLLERS.count()
}

/// Revision of the set of USB disks, for consumers with cached entries.
pub fn storage_revision() -> u32 {
    STORAGE_REVISION.get()
}

async fn bind_input(pipe: port::Pipe) -> Option<DeviceInfo> {
    let info = with_controller(pipe.controller, |c| c.get_device_info(pipe.address)).flatten()?;
    if info.is_keyboard {
        match hid_keyboard::bind(pipe).await {
            Ok(keyboard) => {
                crate::drivers::keyboard_common::register(Box::new(keyboard));
                log::info!(
                    "USB: attached keyboard on controller {} device {}",
                    pipe.controller,
                    pipe.address
                );
            }
            Err(error) => log::warn!("USB keyboard {} unusable: {:?}", pipe.address, error),
        }
    }
    #[cfg(feature = "ui")]
    if info.is_mouse {
        match hid_mouse::bind(pipe).await {
            Ok(mouse) => {
                crate::drivers::pointer::register(Box::new(mouse));
                log::info!(
                    "USB: attached mouse on controller {} device {}",
                    pipe.controller,
                    pipe.address
                );
            }
            Err(error) => log::warn!("USB mouse {} unusable: {:?}", pipe.address, error),
        }
    }
    Some(info)
}

async fn publish_storage(
    pipe: port::Pipe,
    ports: &[u8],
    startup: bool,
) -> Result<(), mass_storage::MassStorageError> {
    if mass_storage::probe(pipe, ports, startup).await? {
        STORAGE_REVISION.update(|revision| *revision = revision.wrapping_add(1));
        log::info!(
            "USB: attached storage on controller {} device {}",
            pipe.controller,
            pipe.address
        );
    }
    Ok(())
}

fn unbind_device(controller: usize, address: u8) {
    crate::drivers::keyboard_common::unregister_usb(controller, address);
    #[cfg(feature = "ui")]
    crate::drivers::pointer::unregister_usb(controller, address);
    if let Some(attachment_id) = mass_storage::remove(controller, address) {
        crate::hooks::notify_usb_removed(controller, address, attachment_id);
        STORAGE_REVISION.update(|revision| *revision = revision.wrapping_add(1));
        log::info!("USB: detached storage on controller {controller} device {address}");
    }
}

// ============================================================================
// Controller Access
// ============================================================================

/// Execute a function with a controller
pub fn with_controller<F, R>(index: usize, f: F) -> Option<R>
where
    F: FnOnce(&mut dyn UsbController) -> R,
{
    with_port_controller(index, |controller| f(controller))
}

fn with_port_controller<R>(
    index: usize,
    f: impl FnOnce(&mut dyn port::PortController) -> R,
) -> Option<R> {
    CONTROLLERS.with_mut(index, |controller| f(controller.port_controller()))
}

#[cfg(feature = "xhci")]
fn with_xhci<R>(index: usize, f: impl FnOnce(&mut XhciController) -> R) -> Option<R> {
    CONTROLLERS
        .with_mut(index, |controller| match controller {
            HostController::Xhci(xhci) => Some(f(xhci)),
            _ => None,
        })
        .flatten()
}

// ============================================================================
// UsbController impl for XhciController (for compatibility)
// ============================================================================

#[cfg(feature = "xhci")]
impl UsbController for XhciController {
    fn controller_type(&self) -> &'static str {
        "xHCI"
    }

    fn pci_address(&self) -> pci::PciAddress {
        self.pci_address
    }

    fn max_bulk_transfer_size(&self) -> usize {
        1024 * 1024
    }

    fn control_transfer(
        &mut self,
        device: u8,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, self::controller::UsbError> {
        // Call the xHCI-specific control transfer via inherent method
        // Convert XhciError to UsbError
        let result =
            xhci::do_control_transfer(self, device, request_type, request, value, index, data);
        result.map_err(|e| match e {
            XhciError::Timeout => self::controller::UsbError::Timeout,
            XhciError::StallError => self::controller::UsbError::Stall,
            XhciError::DeviceNotFound => self::controller::UsbError::DeviceNotFound,
            XhciError::TransferFailed(Ok(
                ::xhci::ring::trb::event::CompletionCode::BabbleDetectedError,
            )) => self::controller::UsbError::Babble,
            _ => self::controller::UsbError::TransactionError,
        })
    }

    fn bulk_transfer(
        &mut self,
        device: u8,
        endpoint: u8,
        is_in: bool,
        data: &mut [u8],
    ) -> Result<usize, self::controller::UsbError> {
        let result = xhci::do_bulk_transfer(self, device, endpoint, is_in, data);
        result.map_err(|e| match e {
            XhciError::Timeout => self::controller::UsbError::Timeout,
            XhciError::StallError => self::controller::UsbError::Stall,
            XhciError::DeviceNotFound => self::controller::UsbError::DeviceNotFound,
            XhciError::TransferFailed(Ok(
                ::xhci::ring::trb::event::CompletionCode::BabbleDetectedError,
            )) => self::controller::UsbError::Babble,
            _ => self::controller::UsbError::TransactionError,
        })
    }

    fn interrupt_transfer(
        &mut self,
        device: u8,
        endpoint: u8,
        data: &mut [u8],
    ) -> Result<usize, self::controller::UsbError> {
        let result = xhci::do_interrupt_transfer(self, device, endpoint, data);
        result.map_err(|e| match e {
            XhciError::Timeout => self::controller::UsbError::Nak,
            XhciError::StallError => self::controller::UsbError::Stall,
            XhciError::DeviceNotFound => self::controller::UsbError::DeviceNotFound,
            _ => self::controller::UsbError::TransactionError,
        })
    }

    fn get_mouse_interrupt_endpoint(&self, device: u8) -> Option<self::controller::EndpointInfo> {
        let slot = self.get_slot(device)?;
        if !slot.is_hid_mouse || slot.mouse_interrupt_in_ep == 0 {
            return None;
        }

        Some(self::controller::EndpointInfo {
            number: slot.mouse_interrupt_in_ep,
            direction: self::controller::Direction::In,
            transfer_type: self::controller::EndpointType::Interrupt,
            max_packet_size: slot.mouse_interrupt_max_packet,
            interval: slot.mouse_interrupt_interval,
            toggle: false,
        })
    }

    fn get_device_info(&self, device: u8) -> Option<self::controller::DeviceInfo> {
        self.get_slot(device).map(xhci::UsbSlot::device_info)
    }

    fn get_bulk_endpoints(
        &self,
        device: u8,
    ) -> Option<(
        self::controller::EndpointInfo,
        self::controller::EndpointInfo,
    )> {
        let slot = self.get_slot(device)?;
        if !slot.is_mass_storage {
            return None;
        }

        let bulk_in = self::controller::EndpointInfo {
            number: slot.bulk_in_ep,
            direction: self::controller::Direction::In,
            transfer_type: self::controller::EndpointType::Bulk,
            max_packet_size: slot.bulk_in_max_packet,
            interval: 0,
            toggle: false,
        };

        let bulk_out = self::controller::EndpointInfo {
            number: slot.bulk_out_ep,
            direction: self::controller::Direction::Out,
            transfer_type: self::controller::EndpointType::Bulk,
            max_packet_size: slot.bulk_out_max_packet,
            interval: 0,
            toggle: false,
        };

        Some((bulk_in, bulk_out))
    }

    fn get_interrupt_endpoint(&self, device: u8) -> Option<self::controller::EndpointInfo> {
        let slot = self.get_slot(device)?;
        if !slot.is_hid_keyboard || slot.interrupt_in_ep == 0 {
            return None;
        }

        Some(self::controller::EndpointInfo {
            number: slot.interrupt_in_ep,
            direction: self::controller::Direction::In,
            transfer_type: self::controller::EndpointType::Interrupt,
            max_packet_size: slot.interrupt_max_packet,
            interval: slot.interrupt_interval,
            toggle: false,
        })
    }
}
