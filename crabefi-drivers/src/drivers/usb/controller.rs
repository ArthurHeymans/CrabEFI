use super::port::{self, Control};
use crate::drivers::pci::PciAddress;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbSpeed {
    /// Low speed (1.5 Mbps) - USB 1.0
    Low = 1,
    /// Full speed (12 Mbps) - USB 1.1
    Full = 2,
    /// High speed (480 Mbps) - USB 2.0
    High = 3,
    /// Super speed (5 Gbps) - USB 3.0
    Super = 4,
    /// Super speed+ (10+ Gbps) - USB 3.1+
    SuperPlus = 5,
}

impl UsbSpeed {
    pub fn default_max_packet_size(self) -> u16 {
        match self {
            UsbSpeed::Low => 8,
            UsbSpeed::Full => 8, // Can be 8, 16, 32, or 64
            UsbSpeed::High => 64,
            UsbSpeed::Super | UsbSpeed::SuperPlus => 512,
        }
    }

    pub fn from_xhci(speed: u8) -> Option<Self> {
        match speed {
            1 => Some(UsbSpeed::Full),
            2 => Some(UsbSpeed::Low),
            3 => Some(UsbSpeed::High),
            4 => Some(UsbSpeed::Super),
            5 => Some(UsbSpeed::SuperPlus),
            _ => None,
        }
    }

    pub fn from_ohci(is_low_speed: bool) -> Self {
        if is_low_speed {
            UsbSpeed::Low
        } else {
            UsbSpeed::Full
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EndpointType {
    Control = 0,
    Isochronous = 1,
    Bulk = 2,
    Interrupt = 3,
}

impl EndpointType {
    pub fn from_attributes(attr: u8) -> Self {
        match attr & 0x03 {
            0 => EndpointType::Control,
            1 => EndpointType::Isochronous,
            2 => EndpointType::Bulk,
            3 => EndpointType::Interrupt,
            _ => unreachable!(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Out,
    In,
    Setup,
}

/// USB Setup Packet (8 bytes, little-endian)
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Debug)]
pub struct SetupPacket {
    /// Request type (direction, type, recipient)
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

impl SetupPacket {
    pub const fn new(request_type: u8, request: u8, value: u16, index: u16, length: u16) -> Self {
        Self {
            request_type,
            request,
            value: value.to_le(),
            index: index.to_le(),
            length: length.to_le(),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        <Self as IntoBytes>::as_bytes(self)
    }
}

pub mod desc_type {
    pub const DEVICE: u8 = 1;
    pub const CONFIGURATION: u8 = 2;
    pub const STRING: u8 = 3;
    pub const INTERFACE: u8 = 4;
    pub const ENDPOINT: u8 = 5;
    pub const DEVICE_QUALIFIER: u8 = 6;
    pub const OTHER_SPEED_CONFIG: u8 = 7;
    pub const INTERFACE_POWER: u8 = 8;
    pub const OTG: u8 = 9;
    pub const DEBUG: u8 = 10;
    pub const INTERFACE_ASSOCIATION: u8 = 11;
    pub const HID: u8 = 0x21;
    pub const HID_REPORT: u8 = 0x22;
}

/// USB Device Descriptor (18 bytes)
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default, Debug)]
pub struct DeviceDescriptor {
    pub length: u8,
    pub descriptor_type: u8,
    pub bcd_usb: u16,
    pub device_class: u8,
    pub device_subclass: u8,
    pub device_protocol: u8,
    pub max_packet_size0: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub manufacturer: u8,
    pub product: u8,
    pub serial_number: u8,
    pub num_configurations: u8,
}

/// USB Configuration Descriptor (9 bytes)
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default, Debug)]
pub struct ConfigurationDescriptor {
    pub length: u8,
    pub descriptor_type: u8,
    pub total_length: u16,
    pub num_interfaces: u8,
    pub configuration_value: u8,
    pub configuration: u8,
    pub attributes: u8,
    /// Maximum power consumption (in 2mA units)
    pub max_power: u8,
}

impl ConfigurationDescriptor {
    fn is_valid(&self) -> bool {
        usize::from(self.length) == size_of::<Self>()
            && self.descriptor_type == desc_type::CONFIGURATION
    }
}

/// USB Interface Descriptor (9 bytes)
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default, Debug)]
pub struct InterfaceDescriptor {
    pub length: u8,
    pub descriptor_type: u8,
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub num_endpoints: u8,
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
    pub interface: u8,
}

/// USB Endpoint Descriptor (7 bytes)
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Clone, Copy, Default, Debug)]
pub struct EndpointDescriptor {
    pub length: u8,
    pub descriptor_type: u8,
    /// Bit 7 = direction (1=IN, 0=OUT)
    pub endpoint_address: u8,
    /// Bits 0-1 = transfer type
    pub attributes: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

impl EndpointDescriptor {
    pub fn endpoint_number(&self) -> u8 {
        self.endpoint_address & 0x0F
    }

    pub fn is_in(&self) -> bool {
        (self.endpoint_address & 0x80) != 0
    }

    pub fn transfer_type(&self) -> EndpointType {
        EndpointType::from_attributes(self.attributes)
    }
}

/// SuperSpeed Endpoint Companion Descriptor (6 bytes)
#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned)]
struct SuperSpeedCompanion {
    length: u8,
    descriptor_type: u8,
    max_burst: u8,
    attributes: u8,
    bytes_per_interval: u16,
}

impl SuperSpeedCompanion {
    const DESCRIPTOR_TYPE: u8 = 48;
}

pub mod req_type {
    pub const DIR_OUT: u8 = 0x00;
    pub const DIR_IN: u8 = 0x80;

    pub const TYPE_STANDARD: u8 = 0x00;
    pub const TYPE_CLASS: u8 = 0x20;
    pub const TYPE_VENDOR: u8 = 0x40;

    pub const RCPT_DEVICE: u8 = 0x00;
    pub const RCPT_INTERFACE: u8 = 0x01;
    pub const RCPT_ENDPOINT: u8 = 0x02;
    pub const RCPT_OTHER: u8 = 0x03;
}

pub mod request {
    pub const GET_STATUS: u8 = 0x00;
    pub const CLEAR_FEATURE: u8 = 0x01;
    pub const SET_FEATURE: u8 = 0x03;
    pub const SET_ADDRESS: u8 = 0x05;
    pub const GET_DESCRIPTOR: u8 = 0x06;
    pub const SET_DESCRIPTOR: u8 = 0x07;
    pub const GET_CONFIGURATION: u8 = 0x08;
    pub const SET_CONFIGURATION: u8 = 0x09;
    pub const GET_INTERFACE: u8 = 0x0A;
    pub const SET_INTERFACE: u8 = 0x0B;
    pub const SYNCH_FRAME: u8 = 0x0C;
}

pub mod hid_request {
    pub const GET_REPORT: u8 = 0x01;
    pub const GET_IDLE: u8 = 0x02;
    pub const GET_PROTOCOL: u8 = 0x03;
    pub const SET_REPORT: u8 = 0x09;
    pub const SET_IDLE: u8 = 0x0A;
    pub const SET_PROTOCOL: u8 = 0x0B;
}

pub const HUB_DESCRIPTOR_TYPE: u8 = 0x29;

pub mod hub_feature {
    pub const PORT_CONNECTION: u16 = 0;
    pub const PORT_ENABLE: u16 = 1;
    pub const PORT_SUSPEND: u16 = 2;
    pub const PORT_OVER_CURRENT: u16 = 3;
    pub const PORT_RESET: u16 = 4;
    pub const PORT_POWER: u16 = 8;
    pub const PORT_LOW_SPEED: u16 = 9;
    pub const C_PORT_CONNECTION: u16 = 16;
    pub const C_PORT_ENABLE: u16 = 17;
    pub const C_PORT_SUSPEND: u16 = 18;
    pub const C_PORT_OVER_CURRENT: u16 = 19;
    pub const C_PORT_RESET: u16 = 20;
}

pub mod hub_port_status {
    pub const CONNECTION: u16 = 1 << 0;
    pub const ENABLE: u16 = 1 << 1;
    pub const SUSPEND: u16 = 1 << 2;
    pub const OVER_CURRENT: u16 = 1 << 3;
    pub const RESET: u16 = 1 << 4;
    pub const POWER: u16 = 1 << 8;
    pub const LOW_SPEED: u16 = 1 << 9;
    pub const HIGH_SPEED: u16 = 1 << 10;
}

pub mod hub_port_change {
    pub const C_CONNECTION: u16 = 1 << 0;
    pub const C_ENABLE: u16 = 1 << 1;
    pub const C_SUSPEND: u16 = 1 << 2;
    pub const C_OVER_CURRENT: u16 = 1 << 3;
    pub const C_RESET: u16 = 1 << 4;
}

pub mod class {
    pub const INTERFACE: u8 = 0x00;
    pub const AUDIO: u8 = 0x01;
    pub const CDC: u8 = 0x02;
    pub const HID: u8 = 0x03;
    pub const PHYSICAL: u8 = 0x05;
    pub const IMAGE: u8 = 0x06;
    pub const PRINTER: u8 = 0x07;
    pub const MASS_STORAGE: u8 = 0x08;
    pub const HUB: u8 = 0x09;
    pub const CDC_DATA: u8 = 0x0A;
    pub const SMART_CARD: u8 = 0x0B;
    pub const CONTENT_SECURITY: u8 = 0x0D;
    pub const VIDEO: u8 = 0x0E;
    pub const HEALTHCARE: u8 = 0x0F;
    pub const DIAGNOSTIC: u8 = 0xDC;
    pub const WIRELESS: u8 = 0xE0;
    pub const MISC: u8 = 0xEF;
    pub const APPLICATION: u8 = 0xFE;
    pub const VENDOR: u8 = 0xFF;
}

#[derive(Clone, Copy, Debug)]
pub struct EndpointInfo {
    pub number: u8,
    pub direction: Direction,
    pub transfer_type: EndpointType,
    pub max_packet_size: u16,
    pub interval: u8,
    pub toggle: bool,
}

impl EndpointInfo {
    pub fn from_descriptor(desc: &EndpointDescriptor) -> Self {
        Self {
            number: desc.endpoint_number(),
            direction: if desc.is_in() {
                Direction::In
            } else {
                Direction::Out
            },
            transfer_type: desc.transfer_type(),
            max_packet_size: desc.max_packet_size,
            interval: desc.interval,
            toggle: false,
        }
    }

    pub fn control_ep0(max_packet_size: u16) -> Self {
        Self {
            number: 0,
            direction: Direction::Setup,
            transfer_type: EndpointType::Control,
            max_packet_size,
            interval: 0,
            toggle: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum UsbError {
    NotReady,
    Timeout,
    NoFreeSlots,
    CommandFailed(u32),
    AllocationFailed,
    DeviceNotFound,
    TransferFailed(u32),
    InvalidParameter,
    TransactionError,
    Stall,
    ToggleError,
    CrcError,
    Babble,
    Nak,
    Disconnected,
    NotSupported,
    PciConfig,
}

/// Allocate an unused USB address in `1..=127` for a legacy controller.
pub fn allocate_legacy_address(devices: &[Option<UsbDevice>], next_address: &mut u8) -> Option<u8> {
    let mut candidate = if (1..=127).contains(next_address) {
        *next_address
    } else {
        1
    };
    for _ in 0..127 {
        let in_use = devices.iter().flatten().any(|dev| dev.address == candidate);
        let next = if candidate >= 127 { 1 } else { candidate + 1 };
        if !in_use {
            *next_address = next;
            return Some(candidate);
        }
        candidate = next;
    }
    None
}

/// Recursively detach a legacy USB device and any downstream hub children.
pub fn detach_legacy_device(
    devices: &mut [Option<UsbDevice>],
    addr: u8,
    removed_devices: &mut alloc::vec::Vec<u8>,
) {
    let children: alloc::vec::Vec<u8> = devices
        .iter()
        .flatten()
        .filter(|dev| dev.hub_addr == addr)
        .map(|dev| dev.address)
        .collect();
    for child in children {
        detach_legacy_device(devices, child, removed_devices);
    }

    let mut removed = false;
    for slot in devices.iter_mut() {
        if slot.as_ref().is_some_and(|dev| dev.address == addr) {
            *slot = None;
            removed = true;
        }
    }
    if removed {
        removed_devices.push(addr);
    }
}

pub trait UsbController {
    fn controller_type(&self) -> &'static str;

    fn pci_address(&self) -> PciAddress;

    fn control_transfer(
        &mut self,
        device: u8,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError>;

    /// Clear an endpoint halt and restore its transfer state.
    ///
    /// Reset the legacy bulk toggle to DATA0 only after the request succeeds.
    /// xHCI recovers halted transfer rings in
    /// its transfer-error path, so the standard request is sufficient there.
    fn clear_endpoint_halt(
        &mut self,
        device: u8,
        endpoint: u8,
        is_in: bool,
    ) -> Result<(), UsbError> {
        let reset_toggle = match self.get_device(device) {
            Some(dev) => dev.validate_endpoint(endpoint, is_in)?,
            None => false,
        };
        if reset_toggle && self.get_device_mut(device).is_none() {
            return Err(UsbError::DeviceNotFound);
        }
        let endpoint_address = endpoint | if is_in { 0x80 } else { 0 };
        self.control_transfer(
            device,
            req_type::DIR_OUT | req_type::TYPE_STANDARD | req_type::RCPT_ENDPOINT,
            request::CLEAR_FEATURE,
            0,
            u16::from(endpoint_address),
            None,
        )?;
        if reset_toggle {
            self.get_device_mut(device)
                .ok_or(UsbError::DeviceNotFound)?
                .set_bulk_toggle(is_in, false);
        }
        Ok(())
    }

    fn get_device_mut(&mut self, _address: u8) -> Option<&mut UsbDevice> {
        None
    }

    /// Largest data stage this controller should receive in one class command.
    ///
    /// Legacy controllers use a conservative limit because their transfer
    /// descriptors cannot represent arbitrarily large buffers. Implementations
    /// may split the request into smaller safe host-controller transactions.
    fn max_bulk_transfer_size(&self) -> usize {
        8 * 1024
    }

    fn bulk_transfer(
        &mut self,
        device: u8,
        endpoint: u8,
        is_in: bool,
        data: &mut [u8],
    ) -> Result<usize, UsbError>;

    /// Poll an interrupt IN endpoint without waiting for input.
    ///
    /// Returns zero while a report is pending. Implementations must retain DMA
    /// ownership between polls and must not keep a pointer into `data`.
    ///
    /// This is the correct way to poll HID devices (mice, keyboards) since
    /// many devices do not implement the GET_REPORT class request and will
    /// stall control transfers instead.
    ///
    /// The default implementation returns `NotSupported`.  Controllers that
    /// have configured the interrupt endpoint should override this.
    fn interrupt_transfer(
        &mut self,
        _device: u8,
        _endpoint: u8,
        _data: &mut [u8],
    ) -> Result<usize, UsbError> {
        Err(UsbError::NotSupported)
    }

    fn devices(&self) -> &[Option<UsbDevice>] {
        &[]
    }

    fn get_device(&self, address: u8) -> Option<&UsbDevice> {
        self.devices()
            .iter()
            .find_map(|h| h.as_ref().filter(|h| h.address == address))
    }

    fn get_mouse_interrupt_endpoint(&self, device: u8) -> Option<EndpointInfo> {
        self.get_device(device).and_then(|h| h.mouse_interrupt_in)
    }

    fn get_device_info(&self, device: u8) -> Option<DeviceInfo> {
        self.get_device(device).map(UsbDevice::device_info)
    }

    fn get_bulk_endpoints(&self, device: u8) -> Option<(EndpointInfo, EndpointInfo)> {
        self.get_device(device)
            .and_then(|d| d.storage.as_ref())
            .map(|s| (s.input.info, s.output.info))
    }

    fn get_interrupt_endpoint(&self, device: u8) -> Option<EndpointInfo> {
        self.get_device(device).and_then(|h| h.interrupt_in)
    }
}

#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub address: u8,
    pub speed: UsbSpeed,
    pub vendor_id: u16,
    pub product_id: u16,
    pub device_class: u8,
    pub is_mass_storage: bool,
    pub mass_storage_interface: u8,
    pub is_hid: bool,
    pub is_keyboard: bool,
    pub is_mouse: bool,
    pub is_hub: bool,
}

#[cfg(test)]
#[test]
fn legacy_address_allocation_wraps_and_skips_in_use() {
    let mut devices: [Option<UsbDevice>; 4] = core::array::from_fn(|_| None);
    devices[0] = Some(UsbDevice::new(1, 0, UsbSpeed::High));
    devices[1] = Some(UsbDevice::new(127, 1, UsbSpeed::High));
    let mut next = 127;
    assert_eq!(allocate_legacy_address(&devices, &mut next), Some(2));
    assert_eq!(next, 3);
}

#[cfg(test)]
#[test]
fn legacy_detach_removes_hub_children_recursively() {
    let mut hub = UsbDevice::new(1, 0, UsbSpeed::High);
    hub.is_hub = true;
    let child = UsbDevice::new_on_hub(2, 1, UsbSpeed::Full, 1, 1);
    let unrelated = UsbDevice::new(3, 1, UsbSpeed::High);
    let mut devices = [Some(hub), Some(child), Some(unrelated)];
    let mut events = alloc::vec::Vec::new();

    detach_legacy_device(&mut devices, 1, &mut events);

    assert_eq!(events, [2, 1]);
    assert!(devices[0].is_none());
    assert!(devices[1].is_none());
    assert_eq!(devices[2].as_ref().map(|d| d.address), Some(3));
}

#[derive(Clone)]
pub struct UsbDevice {
    /// Device address (1-127, 0 = default address before SET_ADDRESS)
    pub address: u8,
    pub port: u8,
    pub speed: UsbSpeed,
    pub device_desc: DeviceDescriptor,
    pub config_info: ConfigurationInfo,
    storage: Option<MassStorage>,
    pub is_hub: bool,
    pub interrupt_in: Option<EndpointInfo>,
    pub mouse_interrupt_in: Option<EndpointInfo>,
    pub ep0_max_packet: u16,
    /// Hub address for split transactions (0 = root hub)
    pub hub_addr: u8,
    /// Hub port for split transactions (1-based, 0 = root hub)
    pub hub_port: u8,
}

#[derive(Clone, Copy)]
pub(super) struct BulkEndpoint {
    pub info: EndpointInfo,
    pub toggle: bool,
}

#[derive(Clone)]
struct MassStorage {
    interface: u8,
    input: BulkEndpoint,
    output: BulkEndpoint,
}

impl MassStorage {
    fn from_interface(iface: &InterfaceInfo) -> Option<Self> {
        Some(Self {
            interface: iface.interface_number,
            input: BulkEndpoint {
                info: *iface.find_bulk_in()?,
                toggle: false,
            },
            output: BulkEndpoint {
                info: *iface.find_bulk_out()?,
                toggle: false,
            },
        })
    }
}

/// Routing fields needed to build a transfer, without borrowing the device
/// table while the controller updates its schedule.
#[derive(Clone, Copy)]
pub(super) struct TransferTarget {
    pub address: u8,
    pub speed: UsbSpeed,
    pub ep0_max_packet: u16,
    pub hub_addr: u8,
    pub hub_port: u8,
}

impl UsbDevice {
    pub(super) fn target(&self) -> TransferTarget {
        TransferTarget {
            address: self.address,
            speed: self.speed,
            ep0_max_packet: self.ep0_max_packet,
            hub_addr: self.hub_addr,
            hub_port: self.hub_port,
        }
    }

    pub fn new(address: u8, port: u8, speed: UsbSpeed) -> Self {
        Self {
            address,
            port,
            speed,
            device_desc: DeviceDescriptor::default(),
            config_info: ConfigurationInfo::default(),
            storage: None,
            is_hub: false,
            interrupt_in: None,
            mouse_interrupt_in: None,
            ep0_max_packet: speed.default_max_packet_size(),
            hub_addr: 0,
            hub_port: 0,
        }
    }

    pub fn new_on_hub(address: u8, port: u8, speed: UsbSpeed, hub_addr: u8, hub_port: u8) -> Self {
        let mut device = Self::new(address, port, speed);
        device.hub_addr = hub_addr;
        device.hub_port = hub_port;
        device
    }

    pub(super) fn bulk(&self, number: u8, is_in: bool) -> Result<BulkEndpoint, UsbError> {
        let storage = self.storage.as_ref().ok_or(UsbError::InvalidParameter)?;
        let ep = if is_in { storage.input } else { storage.output };
        (ep.info.number == number)
            .then_some(ep)
            .ok_or(UsbError::InvalidParameter)
    }

    pub(super) fn set_bulk_toggle(&mut self, is_in: bool, toggle: bool) {
        if let Some(storage) = &mut self.storage {
            let ep = if is_in {
                &mut storage.input
            } else {
                &mut storage.output
            };
            ep.toggle = toggle;
        }
    }

    fn validate_endpoint(&self, endpoint: u8, is_in: bool) -> Result<bool, UsbError> {
        if self.bulk(endpoint, is_in).is_ok() {
            return Ok(true);
        }
        if is_in
            && [self.interrupt_in, self.mouse_interrupt_in]
                .into_iter()
                .flatten()
                .any(|ep| ep.number == endpoint)
        {
            return Ok(false);
        }
        Err(UsbError::InvalidParameter)
    }

    pub fn device_info(&self) -> DeviceInfo {
        DeviceInfo {
            address: self.address,
            speed: self.speed,
            vendor_id: self.device_desc.vendor_id,
            product_id: self.device_desc.product_id,
            device_class: self.device_desc.device_class,
            is_mass_storage: self.storage.is_some(),
            mass_storage_interface: self.storage.as_ref().map_or(0, |s| s.interface),
            is_hid: self.interrupt_in.is_some() || self.mouse_interrupt_in.is_some(),
            is_keyboard: self.interrupt_in.is_some(),
            is_mouse: self.mouse_interrupt_in.is_some(),
            is_hub: self.is_hub,
        }
    }
}

pub struct DescriptorIterator<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> DescriptorIterator<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
}

impl<'a> Iterator for DescriptorIterator<'a> {
    type Item = (u8, &'a [u8]); // (descriptor_type, descriptor_data)

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.data.len() {
            return None;
        }

        let len = self.data[self.offset] as usize;
        if len < 2 || self.offset + len > self.data.len() {
            return None;
        }

        let desc_type = self.data[self.offset + 1];
        let desc_data = &self.data[self.offset..self.offset + len];
        self.offset += len;

        Some((desc_type, desc_data))
    }
}

/// Firmware resource limits. Descriptors beyond these limits are rejected,
/// not partially interpreted as a different set of device functions.
const MAX_CONFIGURATION_DESCRIPTOR_SIZE: usize = 4096;
const MAX_CONFIGURATION_INTERFACES: usize = 8;
const MAX_INTERFACE_ENDPOINTS: usize = 4;

pub(super) fn configuration_length(header: &[u8; 9], actual: usize) -> Result<usize, UsbError> {
    let config = ConfigurationDescriptor::ref_from_bytes(header)
        .ok()
        .filter(|config| actual == header.len() && config.is_valid())
        .ok_or(UsbError::InvalidParameter)?;
    let length = usize::from(config.total_length);
    if length < header.len() {
        return Err(UsbError::InvalidParameter);
    }
    if length > MAX_CONFIGURATION_DESCRIPTOR_SIZE {
        return Err(UsbError::NotSupported);
    }
    Ok(length)
}

pub fn parse_configuration_checked(config_data: &[u8]) -> Result<ConfigurationInfo, UsbError> {
    let (config, _) = ConfigurationDescriptor::ref_from_prefix(config_data)
        .map_err(|_| UsbError::InvalidParameter)?;
    if !config.is_valid()
        || usize::from(config.total_length) != config_data.len()
        || config.configuration_value == 0
    {
        return Err(UsbError::InvalidParameter);
    }
    if config_data.len() > MAX_CONFIGURATION_DESCRIPTOR_SIZE {
        return Err(UsbError::NotSupported);
    }
    let mut bytes = 0;
    let mut interfaces = 0;
    let mut seen = [false; 256];
    let mut active = false;
    let mut hid = false;
    let mut endpoints = 0;
    let mut expected_endpoints = 0;
    let mut interrupt_packet = None;
    for (kind, data) in DescriptorIterator::new(config_data) {
        bytes += data.len();
        match kind {
            desc_type::INTERFACE => {
                if active && endpoints != expected_endpoints {
                    return Err(UsbError::InvalidParameter);
                }
                let (interface, _) = InterfaceDescriptor::ref_from_prefix(data)
                    .map_err(|_| UsbError::InvalidParameter)?;
                // SET_CONFIGURATION activates alternate setting zero only.
                active = interface.alternate_setting == 0;
                hid = interface.interface_class == class::HID
                    && interface.interface_subclass == 1
                    && matches!(interface.interface_protocol, 1 | 2);
                endpoints = 0;
                expected_endpoints = usize::from(interface.num_endpoints);
                interrupt_packet = None;
                if active {
                    let seen = &mut seen[usize::from(interface.interface_number)];
                    if core::mem::replace(seen, true) {
                        return Err(UsbError::InvalidParameter);
                    }
                    interfaces += 1;
                    if interfaces > MAX_CONFIGURATION_INTERFACES
                        || expected_endpoints > MAX_INTERFACE_ENDPOINTS
                    {
                        return Err(UsbError::NotSupported);
                    }
                }
            }
            desc_type::ENDPOINT => {
                let (endpoint, _) = EndpointDescriptor::ref_from_prefix(data)
                    .map_err(|_| UsbError::InvalidParameter)?;
                interrupt_packet = None;
                if active {
                    endpoints += 1;
                    if endpoints > expected_endpoints {
                        return Err(UsbError::InvalidParameter);
                    }
                    if hid
                        && endpoint.is_in()
                        && endpoint.transfer_type() == EndpointType::Interrupt
                    {
                        interrupt_packet = Some(endpoint.max_packet_size & 0x7ff);
                    }
                }
            }
            SuperSpeedCompanion::DESCRIPTOR_TYPE if interrupt_packet.is_some() => {
                // The current HID context supports one packet per interval,
                // not bursts or SS extensions.
                let (companion, _) = SuperSpeedCompanion::ref_from_prefix(data)
                    .map_err(|_| UsbError::InvalidParameter)?;
                if companion.max_burst != 0
                    || companion.attributes != 0
                    || Some(companion.bytes_per_interval) != interrupt_packet
                {
                    return Err(UsbError::NotSupported);
                }
                interrupt_packet = None;
            }
            _ => {}
        }
    }
    if bytes != config_data.len() || (active && endpoints != expected_endpoints) {
        return Err(UsbError::InvalidParameter);
    }
    if interfaces != usize::from(config.num_interfaces) {
        // SET_CONFIGURATION uses bConfigurationValue, and the parsed interfaces
        // are already bounded, so a stale interface count is not fatal.
        log::warn!(
            "USB: bNumInterfaces {} does not match {} active interfaces",
            config.num_interfaces,
            interfaces
        );
    }
    Ok(parse_configuration_inner(config_data))
}

fn parse_configuration_inner(config_data: &[u8]) -> ConfigurationInfo {
    let mut info = ConfigurationInfo::default();

    if config_data.len() < 9 {
        return info;
    }

    let config = match ConfigurationDescriptor::read_from_prefix(config_data) {
        Ok((c, _)) => c,
        Err(_) => return info,
    };
    info.configuration_value = config.configuration_value;

    let mut current_interface: Option<InterfaceInfo> = None;

    for (desc_type, desc_data) in DescriptorIterator::new(config_data) {
        match desc_type {
            desc_type::INTERFACE => {
                if let Some(iface) = current_interface.take()
                    && info.num_interfaces < 8
                {
                    info.interfaces[info.num_interfaces] = iface;
                    info.num_interfaces += 1;
                }

                if let Ok((iface, _)) = InterfaceDescriptor::read_from_prefix(desc_data)
                    && iface.alternate_setting == 0
                {
                    current_interface = Some(InterfaceInfo {
                        interface_number: iface.interface_number,
                        alternate_setting: iface.alternate_setting,
                        interface_class: iface.interface_class,
                        interface_subclass: iface.interface_subclass,
                        interface_protocol: iface.interface_protocol,
                        hid_report_descriptor_length: 0,
                        endpoints: [EndpointInfo::control_ep0(8); 4],
                        num_endpoints: 0,
                    });
                }
            }
            desc_type::HID => {
                if let Some(ref mut iface) = current_interface
                    && iface.interface_class == class::HID
                    && desc_data.len() >= 6
                {
                    for descriptor in desc_data[6..]
                        .as_chunks::<3>()
                        .0
                        .iter()
                        .take(usize::from(desc_data[5]))
                    {
                        if descriptor[0] == desc_type::HID_REPORT {
                            iface.hid_report_descriptor_length =
                                u16::from_le_bytes([descriptor[1], descriptor[2]]);
                        }
                    }
                }
            }
            desc_type::ENDPOINT => {
                if let Some(ref mut iface) = current_interface
                    && iface.num_endpoints < 4
                    && let Ok((ep, _)) = EndpointDescriptor::read_from_prefix(desc_data)
                {
                    iface.endpoints[iface.num_endpoints] = EndpointInfo::from_descriptor(&ep);
                    iface.num_endpoints += 1;
                }
            }
            _ => {}
        }
    }

    if let Some(iface) = current_interface
        && info.num_interfaces < 8
    {
        info.interfaces[info.num_interfaces] = iface;
        info.num_interfaces += 1;
    }

    info
}

#[derive(Clone, Default)]
pub struct ConfigurationInfo {
    pub configuration_value: u8,
    pub interfaces: [InterfaceInfo; 8],
    pub num_interfaces: usize,
}

#[derive(Clone, Copy)]
pub struct InterfaceInfo {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub interface_class: u8,
    pub interface_subclass: u8,
    pub interface_protocol: u8,
    /// HID report descriptor length from this interface's HID descriptor.
    pub hid_report_descriptor_length: u16,
    pub endpoints: [EndpointInfo; 4],
    pub num_endpoints: usize,
}

impl Default for InterfaceInfo {
    fn default() -> Self {
        Self {
            interface_number: 0,
            alternate_setting: 0,
            interface_class: 0,
            interface_subclass: 0,
            interface_protocol: 0,
            hid_report_descriptor_length: 0,
            endpoints: [EndpointInfo::control_ep0(8); 4],
            num_endpoints: 0,
        }
    }
}

impl InterfaceInfo {
    pub fn is_mass_storage(&self) -> bool {
        self.interface_class == class::MASS_STORAGE && self.interface_protocol == 0x50
    }

    pub fn is_hid_keyboard(&self) -> bool {
        self.alternate_setting == 0 && self.interface_class == class::HID
            && self.interface_subclass == 0x01 // Boot interface
            && self.interface_protocol == 0x01 // Keyboard
    }

    pub fn is_hid_mouse(&self) -> bool {
        self.alternate_setting == 0 && self.interface_class == class::HID
            && self.interface_subclass == 0x01 // Boot interface
            && self.interface_protocol == 0x02 // Mouse
    }

    fn endpoint(&self, kind: EndpointType, direction: Direction) -> Option<&EndpointInfo> {
        self.endpoints[..self.num_endpoints].iter().find(|ep| {
            ep.number != 0
                && ep.max_packet_size & 0x7ff != 0
                && ep.transfer_type == kind
                && ep.direction == direction
        })
    }

    pub fn find_bulk_in(&self) -> Option<&EndpointInfo> {
        self.endpoint(EndpointType::Bulk, Direction::In)
    }

    pub fn find_bulk_out(&self) -> Option<&EndpointInfo> {
        self.endpoint(EndpointType::Bulk, Direction::Out)
    }

    pub fn find_interrupt_in(&self) -> Option<&EndpointInfo> {
        self.endpoint(EndpointType::Interrupt, Direction::In)
    }
}

pub(super) async fn enumerate_device(
    mut device: UsbDevice,
    address: u8,
    mut control: impl AsyncFnMut(&UsbDevice, Control, Option<&mut [u8]>) -> Result<usize, UsbError>,
) -> Result<UsbDevice, UsbError> {
    let get_device = Control::descriptor(req_type::RCPT_DEVICE, desc_type::DEVICE, 0);
    let mut short = [0; 8];
    if control(&device, get_device, Some(&mut short)).await? != short.len() {
        return Err(UsbError::InvalidParameter);
    }
    device.ep0_max_packet = u16::from(short[7].max(8));
    control(
        &device,
        Control::new(
            req_type::RCPT_DEVICE,
            request::SET_ADDRESS,
            u16::from(address),
            0,
        ),
        None,
    )
    .await?;
    crate::exec::sleep_ms(2).await;
    device.address = address;

    let mut descriptor = [0; 18];
    if control(&device, get_device, Some(&mut descriptor)).await? != descriptor.len() {
        return Err(UsbError::InvalidParameter);
    }
    device.device_desc =
        DeviceDescriptor::read_from_bytes(&descriptor).map_err(|_| UsbError::InvalidParameter)?;
    let vid = device.device_desc.vendor_id;
    let pid = device.device_desc.product_id;
    log::info!("  Device {}: VID={:04x} PID={:04x}", address, vid, pid);

    let get_config = Control::descriptor(req_type::RCPT_DEVICE, desc_type::CONFIGURATION, 0);
    device.config_info =
        port::read_configuration(async |buffer| control(&device, get_config, Some(buffer)).await)
            .await?;

    if device.device_desc.device_class == class::HUB {
        device.is_hub = true;
        log::info!("    USB Hub detected");
    }

    for iface in &device.config_info.interfaces[..device.config_info.num_interfaces] {
        if iface.is_mass_storage() {
            device.storage = device
                .storage
                .or_else(|| MassStorage::from_interface(iface));
        } else if iface.is_hid_keyboard() {
            device.interrupt_in = device
                .interrupt_in
                .or_else(|| iface.find_interrupt_in().copied());
        } else if iface.is_hid_mouse() {
            device.mouse_interrupt_in = device
                .mouse_interrupt_in
                .or_else(|| iface.find_interrupt_in().copied());
        } else if iface.interface_class == class::HUB {
            device.is_hub = true;
            log::info!("    USB Hub interface");
        }
    }

    if device.config_info.configuration_value > 0 {
        control(
            &device,
            Control::new(
                req_type::RCPT_DEVICE,
                request::SET_CONFIGURATION,
                u16::from(device.config_info.configuration_value),
                0,
            ),
            None,
        )
        .await?;
    }

    Ok(device)
}
