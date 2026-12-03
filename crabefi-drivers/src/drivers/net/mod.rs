//! Polled Ethernet Network Device Abstraction and Registry
//!
//! Provides a minimal, hardware-agnostic polled Ethernet interface
//! ([`NetDevice`]) used by the UEFI Simple Network Protocol (SNP) and any
//! future native boot client.
//!
//! # Lifecycle
//!
//! Drivers are discovered during PCI enumeration and registered in a
//! stopped state (PCI bus mastering disabled, no DMA rings allocated, no link
//! wait) so normal disk boots pay zero network initialization latency.
//! Hardware bring-up happens lazily when a consumer calls [`NetDevice::start`].
//!
//! On `ExitBootServices`, [`shutdown`] stops every registered controller and
//! quiesces its RX/TX DMA rings before PCI bus mastering is cleared.

pub mod i40e;
pub mod intel;

use core::fmt;
use core::mem::MaybeUninit;

use bitflags::bitflags;

use crate::dma::DmaError;
use crate::drivers::ControllerRegistry;
use crate::drivers::pci::PciAddress;

/// Standard Ethernet header size in bytes (dst MAC + src MAC + EtherType).
pub const ETHERNET_HEADER_LEN: usize = 14;

/// Standard Ethernet maximum transmission unit (payload, excluding 14-byte header).
pub const ETHERNET_MTU: usize = 1500;

/// Maximum Ethernet frame length including optional 4-byte 802.1Q VLAN tag
/// (14 header + 4 VLAN + 1500 MTU, excluding 4-byte FCS).
pub const ETHERNET_MAX_FRAME_LEN: usize = ETHERNET_HEADER_LEN + 4 + ETHERNET_MTU;

/// Minimum Ethernet frame length on the wire (excluding FCS); shorter frames
/// are padded by hardware (`TCTL.PSP`) or software.
pub const ETHERNET_MIN_FRAME_LEN: usize = 60;

/// 6-byte IEEE 802.3 MAC address.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    /// Broadcast MAC address (`ff:ff:ff:ff:ff:ff`).
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Unspecified all-zero MAC address.
    pub const ZERO: Self = Self([0x00; 6]);

    /// Return the raw 6-byte address.
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// Whether the address is a valid unicast station address (non-zero,
    /// non-broadcast, multicast bit clear).
    pub const fn is_valid_unicast(&self) -> bool {
        let all_zero = self.0[0] == 0
            && self.0[1] == 0
            && self.0[2] == 0
            && self.0[3] == 0
            && self.0[4] == 0
            && self.0[5] == 0;
        let all_ones = self.0[0] == 0xff
            && self.0[1] == 0xff
            && self.0[2] == 0xff
            && self.0[3] == 0xff
            && self.0[4] == 0xff
            && self.0[5] == 0xff;
        !all_zero && !all_ones && (self.0[0] & 0x01) == 0
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddress({self})")
    }
}

bitflags! {
    /// Ethernet receive filter settings matching UEFI SNP filter bits.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ReceiveFilters: u32 {
        /// Accept frames addressed to this station's MAC address.
        const UNICAST               = 0x01;
        /// Accept frames matching the multicast filter table.
        const MULTICAST             = 0x02;
        /// Accept broadcast frames (`ff:ff:ff:ff:ff:ff`).
        const BROADCAST             = 0x04;
        /// Accept all unicast frames regardless of destination MAC.
        const PROMISCUOUS           = 0x08;
        /// Accept all multicast frames regardless of multicast filter table.
        const PROMISCUOUS_MULTICAST = 0x10;
    }
}

/// Network driver error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    /// Operation or hardware feature is not supported.
    Unsupported,
    /// Caller supplied an invalid argument or frame length.
    InvalidParameter,
    /// Interface has not been started/initialized yet.
    NotStarted,
    /// No packet is currently available or TX ring is full.
    NotReady,
    /// Caller-supplied receive buffer is smaller than the pending frame.
    BufferTooSmall { required: usize },
    /// Hardware error or reset timeout.
    DeviceError,
    /// Memory or DMA allocation failure.
    OutOfResources,
    /// DMA translation or cache maintenance failure.
    Dma(DmaError),
}

impl From<DmaError> for NetError {
    fn from(err: DmaError) -> Self {
        Self::Dma(err)
    }
}

/// Polled Ethernet NIC interface.
pub trait NetDevice {
    /// Permanent station MAC address read from the NIC.
    fn mac_address(&self) -> MacAddress;

    /// PCI bus/device/function address of this NIC.
    fn pci_address(&self) -> PciAddress;

    /// Human-readable driver/hardware model name.
    fn model_name(&self) -> &'static str;

    /// Whether the physical link is currently up.
    fn is_link_up(&self) -> bool;

    /// Allocate DMA rings, configure hardware queues, and enable TX/RX
    /// without blocking on link autonegotiation.
    fn start(&mut self) -> Result<(), NetError>;

    /// Disable TX/RX queues and quiesce DMA (may be restarted without a MAC
    /// reset so link state is preserved across `Shutdown -> Initialize`).
    fn stop(&mut self) -> Result<(), NetError>;

    /// Full hardware reset: stop queues, reset MAC, and restart queues.
    fn reset(&mut self) -> Result<(), NetError>;

    /// Update hardware receive filters.
    fn set_receive_filters(&mut self, filters: ReceiveFilters) -> Result<(), NetError>;

    /// Enqueue a complete Ethernet frame (including 14-byte Ethernet header)
    /// for transmission, associating opaque `tag` (e.g. caller buffer pointer)
    /// to be returned by [`NetDevice::reap_tx`] once hardware completes DMA.
    fn transmit(&mut self, frame: &[u8], tag: usize) -> Result<(), NetError>;

    /// Reap one hardware-completed TX descriptor and return its caller `tag`.
    fn reap_tx(&mut self) -> Option<usize>;

    /// Whether at least one TX descriptor has completed hardware writeback.
    fn has_completed_tx(&self) -> bool;

    /// Receive the next complete Ethernet frame into potentially uninitialized
    /// caller memory `buf`.
    ///
    /// Returns `Ok(len)` on success, `Err(NetError::NotReady)` if no packet is
    /// waiting, or `Err(NetError::BufferTooSmall { required })` if `buf` is
    /// too small (leaving the packet queued for retry).
    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError>;

    /// Check whether a deliverable RX frame is currently ready (discarding any
    /// leading malformed/fragment descriptors).
    fn has_rx_packet(&mut self) -> bool;

    /// Unconditionally stop RX/TX DMA for OS handoff (`ExitBootServices`).
    fn shutdown(&mut self);
}

/// Concrete network controller variants held in the global registry.
#[allow(clippy::large_enum_variant)]
pub enum NetController {
    /// Intel 1G PCIe Ethernet controller (`e1000`/`e1000e`/`igb`).
    Intel(intel::IntelNic),
    /// Intel 700-series 10/25/40GbE PCIe Ethernet controller (`i40e`).
    I40e(i40e::I40eNic),
}

impl NetDevice for NetController {
    fn mac_address(&self) -> MacAddress {
        match self {
            Self::Intel(nic) => nic.mac_address(),
            Self::I40e(nic) => nic.mac_address(),
        }
    }

    fn pci_address(&self) -> PciAddress {
        match self {
            Self::Intel(nic) => nic.pci_address(),
            Self::I40e(nic) => nic.pci_address(),
        }
    }

    fn model_name(&self) -> &'static str {
        match self {
            Self::Intel(nic) => nic.model_name(),
            Self::I40e(nic) => nic.model_name(),
        }
    }

    fn is_link_up(&self) -> bool {
        match self {
            Self::Intel(nic) => nic.is_link_up(),
            Self::I40e(nic) => nic.is_link_up(),
        }
    }

    fn start(&mut self) -> Result<(), NetError> {
        match self {
            Self::Intel(nic) => nic.start(),
            Self::I40e(nic) => nic.start(),
        }
    }

    fn stop(&mut self) -> Result<(), NetError> {
        match self {
            Self::Intel(nic) => nic.stop(),
            Self::I40e(nic) => nic.stop(),
        }
    }

    fn reset(&mut self) -> Result<(), NetError> {
        match self {
            Self::Intel(nic) => nic.reset(),
            Self::I40e(nic) => nic.reset(),
        }
    }

    fn set_receive_filters(&mut self, filters: ReceiveFilters) -> Result<(), NetError> {
        match self {
            Self::Intel(nic) => nic.set_receive_filters(filters),
            Self::I40e(nic) => nic.set_receive_filters(filters),
        }
    }

    fn transmit(&mut self, frame: &[u8], tag: usize) -> Result<(), NetError> {
        match self {
            Self::Intel(nic) => nic.transmit(frame, tag),
            Self::I40e(nic) => nic.transmit(frame, tag),
        }
    }

    fn reap_tx(&mut self) -> Option<usize> {
        match self {
            Self::Intel(nic) => nic.reap_tx(),
            Self::I40e(nic) => nic.reap_tx(),
        }
    }

    fn has_completed_tx(&self) -> bool {
        match self {
            Self::Intel(nic) => nic.has_completed_tx(),
            Self::I40e(nic) => nic.has_completed_tx(),
        }
    }

    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError> {
        match self {
            Self::Intel(nic) => nic.receive(buf),
            Self::I40e(nic) => nic.receive(buf),
        }
    }

    fn has_rx_packet(&mut self) -> bool {
        match self {
            Self::Intel(nic) => nic.has_rx_packet(),
            Self::I40e(nic) => nic.has_rx_packet(),
        }
    }

    fn shutdown(&mut self) {
        match self {
            Self::Intel(nic) => nic.shutdown(),
            Self::I40e(nic) => nic.shutdown(),
        }
    }
}

static NET_CONTROLLERS: ControllerRegistry<NetController> = ControllerRegistry::new("Net");

/// Register a newly probed network controller.
pub(crate) fn register_controller(_addr: PciAddress, controller: NetController) -> Result<(), ()> {
    NET_CONTROLLERS
        .register(controller, |mut c| c.shutdown())
        .map_err(|e| {
            log::error!("Net: failed to register controller: {e}");
        })
}

/// Number of registered network controllers.
pub fn device_count() -> usize {
    NET_CONTROLLERS.count()
}

/// Mutably access a registered network controller by index.
pub fn with_device<R>(index: usize, f: impl FnOnce(&mut dyn NetDevice) -> R) -> Option<R> {
    NET_CONTROLLERS.with_mut(index, |controller| f(controller))
}

/// Quiesce all registered network controllers for OS handoff.
pub fn shutdown() {
    NET_CONTROLLERS.for_each_mut(|controller| controller.shutdown());
    NET_CONTROLLERS.shutdown_log();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_address_validation_and_display() {
        assert!(!MacAddress::ZERO.is_valid_unicast());
        assert!(!MacAddress::BROADCAST.is_valid_unicast());
        // Multicast bit (LSB of first octet) set
        assert!(!MacAddress([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]).is_valid_unicast());
        // Valid QEMU unicast MAC
        let mac = MacAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert!(mac.is_valid_unicast());
        assert_eq!(alloc::format!("{mac}"), "52:54:00:12:34:56");
    }
}
