pub mod i40e;
pub mod intel;

use alloc::boxed::Box;
use core::fmt;
use core::mem::MaybeUninit;

use bitflags::bitflags;

use crate::dma::DmaError;
use crate::drivers::ControllerRegistry;
use crate::drivers::pci::PciAddress;

pub const ETHERNET_HEADER_LEN: usize = 14;
pub const ETHERNET_MTU: usize = 1500;
/// 14 header + 4 VLAN + 1500 MTU (excluding 4-byte FCS).
pub const ETHERNET_MAX_FRAME_LEN: usize = ETHERNET_HEADER_LEN + 4 + ETHERNET_MTU;
/// Excluding FCS; shorter frames are padded by hardware (`TCTL.PSP`) or software.
pub const ETHERNET_MIN_FRAME_LEN: usize = 60;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const BROADCAST: Self = Self([0xff; 6]);
    pub const ZERO: Self = Self([0x00; 6]);

    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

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
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ReceiveFilters: u32 {
        const UNICAST               = 0x01;
        const MULTICAST             = 0x02;
        const BROADCAST             = 0x04;
        const PROMISCUOUS           = 0x08;
        const PROMISCUOUS_MULTICAST = 0x10;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    Unsupported,
    InvalidParameter,
    NotStarted,
    Busy,
    NotReady,
    BufferTooSmall { required: usize },
    DeviceError,
    OutOfResources,
    Dma(DmaError),
}

impl From<DmaError> for NetError {
    fn from(err: DmaError) -> Self {
        Self::Dma(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetDeviceLocation {
    Pci(PciAddress),
    Platform(u32),
}

impl NetDeviceLocation {
    pub const fn pci_address(self) -> Option<PciAddress> {
        match self {
            Self::Pci(addr) => Some(addr),
            Self::Platform(_) => None,
        }
    }
}

impl fmt::Display for NetDeviceLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pci(addr) => write!(f, "PCI {addr}"),
            Self::Platform(id) => write!(f, "Platform({id})"),
        }
    }
}

pub trait NetDevice {
    fn mac_address(&self) -> MacAddress;

    fn location(&self) -> NetDeviceLocation;

    fn model_name(&self) -> &'static str;

    fn is_link_up(&self) -> bool;

    fn start(&mut self) -> Result<(), NetError>;

    fn stop(&mut self) -> Result<(), NetError>;

    fn reset(&mut self) -> Result<(), NetError>;

    fn set_receive_filters(&mut self, filters: ReceiveFilters) -> Result<(), NetError>;

    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError>;

    fn receive(&mut self, buf: &mut [MaybeUninit<u8>]) -> Result<usize, NetError>;

    fn has_rx_packet(&mut self) -> bool;
}

static NET_CONTROLLERS: ControllerRegistry<Box<dyn NetDevice + Send>> =
    ControllerRegistry::new("Net");

static CLAIMED_DEVICES: spin::Mutex<u64> = spin::Mutex::new(0);

pub struct DeviceClaim {
    index: usize,
}

impl DeviceClaim {
    pub const fn index(&self) -> usize {
        self.index
    }
}

impl Drop for DeviceClaim {
    fn drop(&mut self) {
        release_claim(self.index);
    }
}

pub fn try_claim(index: usize) -> Result<DeviceClaim, NetError> {
    if try_claim_raw(index) {
        Ok(DeviceClaim { index })
    } else {
        Err(NetError::Busy)
    }
}

pub fn try_claim_raw(index: usize) -> bool {
    if index >= 64 || index >= device_count() {
        return false;
    }
    let bit = 1u64 << index;
    let mut claimed = CLAIMED_DEVICES.lock();
    if (*claimed & bit) != 0 {
        return false;
    }
    *claimed |= bit;
    true
}

pub fn release_claim(index: usize) {
    if index < 64 {
        *CLAIMED_DEVICES.lock() &= !(1u64 << index);
    }
}

pub(crate) fn register_controller(
    addr: PciAddress,
    dev: Box<dyn NetDevice + Send>,
) -> Result<(), crate::drivers::RegisterError> {
    NET_CONTROLLERS.register(dev, |mut d| {
        let _ = d.stop();
    })?;
    log::info!("Net: controller at {} registered", addr);
    Ok(())
}

pub fn device_count() -> usize {
    NET_CONTROLLERS.count()
}

pub fn with_device<R>(index: usize, f: impl FnOnce(&mut dyn NetDevice) -> R) -> Option<R> {
    NET_CONTROLLERS.with_mut(index, |controller| f(controller.as_mut()))
}

pub fn shutdown() {
    NET_CONTROLLERS.for_each_mut(|controller| {
        let _ = controller.stop();
    });
    *CLAIMED_DEVICES.lock() = 0;
    NET_CONTROLLERS.shutdown_log();
}
