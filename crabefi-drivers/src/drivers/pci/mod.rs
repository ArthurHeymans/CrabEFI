//! PCI/PCIe Enumeration, Configuration, and Driver Binding
//!
//! This module provides PCI device enumeration, configuration space access,
//! and a driver model for automatic device binding.
//!
//! # Architecture
//!
//! - **access**: PCI config space access abstraction (`PciAccess` trait)
//!   with I/O CAM and PCIe ECAM implementations
//! - **driver**: table of PCI drivers, bound during enumeration
//!
//! # PCI Access
//!
//! The access method is selected at runtime:
//! - If an ECAM base is available (from ACPI MCFG or platform config) → ECAM
//! - Otherwise → legacy I/O ports 0xCF8/0xCFC
//!
//! # Driver Model
//!
//! Each PCI driver registers match criteria (class/subclass) and lifecycle
//! methods (probe/init/shutdown). During `init_and_bind_drivers()`, discovered
//! devices are matched against drivers automatically.

pub mod access;
pub(crate) mod access_rules;
pub(crate) mod capability;
pub mod driver;

pub use access::ConfigAccessError;
use core::num::NonZeroU16;

use access::{AnyPciAccess, PciAccess};

use crate::cell::Local;
use crate::dma::DmaDomain;
use crate::platform::PciEcamRegion;

/// PCI bus subsystem state
struct PciState {
    /// Enumerated PCI device list, on the heap: one server socket alone
    /// exposes well over a hundred functions across its root complexes.
    devices: alloc::vec::Vec<PciDevice>,
    /// Validated PCIe ECAM allocations (from platform, ACPI MCFG, or FDT).
    ecam_regions: heapless::Vec<PciEcamRegion, { crate::platform::MAX_ECAM_REGIONS }>,
    /// Whether firmware explicitly supplied ECAM configuration.
    ecam_configured: bool,
    /// Config space access method (legacy I/O CAM or PCIe ECAM)
    access: AnyPciAccess,
}

impl PciState {
    const fn new() -> Self {
        Self {
            devices: alloc::vec::Vec::new(),
            ecam_regions: heapless::Vec::new(),
            ecam_configured: false,
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            access: AnyPciAccess::IoCam(access::IoCamAccess),
            #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
            access: AnyPciAccess::Unavailable,
        }
    }
}

/// The PCI subsystem.
static PCI: Local<PciState> = Local::new(PciState::new());
pub use pci_types::{
    BaseClass, CommandRegister, ConfigRegionAccess, DeviceId, DeviceRevision, HeaderType,
    Interface, PciAddress, PciHeader, StatusRegister, SubClass, VendorId,
    device_type::{DeviceType, UsbType},
};

/// PCI class codes for storage controllers
pub const CLASS_STORAGE: u8 = 0x01;
pub const SUBCLASS_SCSI: u8 = 0x00;
pub const SUBCLASS_IDE: u8 = 0x01;
pub const SUBCLASS_FLOPPY: u8 = 0x02;
pub const SUBCLASS_IPI: u8 = 0x03;
pub const SUBCLASS_RAID: u8 = 0x04;
pub const SUBCLASS_ATA: u8 = 0x05;
pub const SUBCLASS_SATA: u8 = 0x06; // AHCI
pub const SUBCLASS_SAS: u8 = 0x07;
pub const SUBCLASS_NVME: u8 = 0x08; // NVMe

/// PCI class codes for other device types
pub const CLASS_NETWORK: u8 = 0x02;
pub const CLASS_DISPLAY: u8 = 0x03;
pub const CLASS_MULTIMEDIA: u8 = 0x04;
pub const CLASS_MEMORY: u8 = 0x05;
pub const CLASS_BRIDGE: u8 = 0x06;
pub const CLASS_SYSTEM: u8 = 0x08;
pub const CLASS_SERIAL: u8 = 0x0C;

/// System peripheral subclasses
pub const SUBCLASS_SDHCI: u8 = 0x05; // SD Host Controller

// ============================================================================
// Global PCI Access
// ============================================================================

/// Helper: run a closure with the global PCI access method
fn with_access<F, R>(f: F) -> R
where
    F: FnOnce(&AnyPciAccess) -> R,
{
    f(&PCI.borrow().access)
}

// ============================================================================
// PCI Address and Device Types
// ============================================================================

/// PCI BAR type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BarType {
    #[default]
    Unused,
    Memory32,
    Memory64,
    Io,
}

/// PCI Base Address Register
#[derive(Debug, Clone, Copy, Default)]
pub struct PciBar {
    pub bar_type: BarType,
    pub address: u64,
    pub size: u64,
    pub prefetchable: bool,
}

impl PciBar {
    /// Check whether this is a non-zero memory BAR reachable in the CPU's flat
    /// address space.
    pub fn is_addressable_memory(&self) -> bool {
        let is_mem =
            matches!(self.bar_type, BarType::Memory32 | BarType::Memory64) && self.address != 0;
        #[cfg(target_pointer_width = "32")]
        {
            is_mem
                && self
                    .address
                    .checked_add(self.size.max(1))
                    .is_some_and(|end| end <= 1u64 << 32)
        }
        #[cfg(not(target_pointer_width = "32"))]
        {
            is_mem
        }
    }

    /// The port of an I/O BAR the firmware assigned. An unassigned one reads
    /// back address 0, and x86 I/O space ends at 0xffff.
    pub fn io_port(&self) -> Option<NonZeroU16> {
        if self.bar_type != BarType::Io {
            return None;
        }
        u16::try_from(self.address).ok().and_then(NonZeroU16::new)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecondaryBus {
    /// A conventional bus that may carry up to 32 devices.
    MultiDevice,
    /// A PCIe link (Root Port, Downstream Port, or PCI/PCI-X to PCIe Bridge),
    /// which carries only device 0.
    SingleDevice,
}

#[derive(Debug, Clone, Copy)]
struct Bridge {
    secondary: u8,
    bus_kind: SecondaryBus,
}

const PCI_CAP_ID_PCIE: u8 = 0x10;
const PCIE_CAPABILITIES_OFFSET: u16 = 0x02;

tock_registers::register_bitfields![u16,
    /// PCIe Base Specification §7.5.3.2, PCI Express Capabilities Register.
    PcieCapabilities [
        PORT_TYPE OFFSET(4) NUMBITS(4) [
            RootPort = 4,
            DownstreamPort = 6,
            PciToPcieBridge = 8,
        ]
    ]
];

/// PCI device information
#[derive(Debug, Clone)]
pub struct PciDevice {
    pub address: PciAddress,
    pub vendor_id: VendorId,
    pub device_id: DeviceId,
    pub class_code: BaseClass,
    pub subclass: SubClass,
    pub prog_if: Interface,
    pub revision: DeviceRevision,
    pub header_type: HeaderType,
    multi_function: bool,
    bridge: Option<Bridge>,
    pub bars: [PciBar; 6],
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
}

impl PciDevice {
    /// Create a new PCI device with default values
    fn new(address: PciAddress) -> Self {
        Self {
            address,
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            revision: 0,
            header_type: HeaderType::Unknown(0),
            multi_function: false,
            bridge: None,
            bars: [PciBar::default(); 6],
            interrupt_line: 0,
            interrupt_pin: 0,
        }
    }

    /// Return the standard PCI class/subclass classification.
    pub fn device_type(&self) -> DeviceType {
        (self.class_code, self.subclass).into()
    }

    /// Get the MMIO base address for the device (typically BAR0)
    pub fn mmio_base(&self) -> Option<u64> {
        for bar in &self.bars {
            if matches!(bar.bar_type, BarType::Memory32 | BarType::Memory64) {
                return bar.is_addressable_memory().then_some(bar.address);
            }
        }
        None
    }

    /// Get the I/O base address for the device
    ///
    /// This is used by controllers like UHCI that use I/O ports instead of MMIO.
    pub fn io_base(&self) -> Option<NonZeroU16> {
        self.bars
            .iter()
            .find(|bar| bar.bar_type == BarType::Io)
            .and_then(PciBar::io_port)
    }

    /// Check if this is a USB host controller
    pub fn is_usb_controller(&self) -> bool {
        self.device_type() == DeviceType::UsbController
    }
}

// ============================================================================
// PCI Enumeration (using PciAccess trait)
// ============================================================================

/// Probe a single BAR and return its type, address, and size
fn probe_bar(access: &AnyPciAccess, addr: PciAddress, bar_index: usize) -> PciBar {
    let bar_offset = (0x10 + bar_index * 4) as u16;
    let original = access.read32(addr, bar_offset);

    // Empty BAR (0), or an absent/non-decoding device (reads as all ones)
    if original == 0 || original == u32::MAX {
        return PciBar::default();
    }

    // Check if it's I/O or memory.  Do not size BARs here by writing
    // 0xffffffff: fstart has already assigned and enabled resources, and
    // probing live BARs can transiently break decode or bus mastering while
    // storage/USB devices are active.  CrabEFI drivers only need the assigned
    // base address, so keep enumeration read-only.
    if original & 1 == 1 {
        return PciBar {
            bar_type: BarType::Io,
            address: (original & 0xFFFFFFFC) as u64,
            size: 0,
            prefetchable: false,
        };
    }

    // Memory BAR - check type (bits 2:1)
    let mem_type = (original >> 1) & 0x3;
    let prefetchable = (original & 0x8) != 0;

    match mem_type {
        0 => PciBar {
            bar_type: BarType::Memory32,
            address: (original & 0xFFFFFFF0) as u64,
            size: 0,
            prefetchable,
        },
        2 => {
            // 64-bit memory consumes two BAR slots (indices 0..=4 only).
            // BAR5 (offset 0x24) is followed by CardBus CIS (0x28), not a BAR.
            if !access_rules::valid_bar64_index(bar_index) {
                return PciBar::default();
            }
            let bar_offset_hi = bar_offset + 4;
            let original_hi = access.read32(addr, bar_offset_hi);
            let Some(address) =
                access_rules::decode_bar64_address(bar_index, original, original_hi)
            else {
                return PciBar::default();
            };

            PciBar {
                bar_type: BarType::Memory64,
                address,
                size: 0,
                prefetchable,
            }
        }
        _ => PciBar::default(),
    }
}

/// Maximum total time to wait for a PCIe function returning CRS (vendor ID `0x0001`).
///
/// PCIe Base Specification §6.6.1 requires software to allow at least 1 s after
/// Conventional Reset before concluding a function is unresponsive.
const CRS_TIMEOUT_MS: u64 = 1_000;
/// Initial backoff delay before re-reading a CRS function (milliseconds).
const CRS_INITIAL_BACKOFF_MS: u64 = 1;
/// Maximum single backoff step while polling a CRS function (milliseconds).
const CRS_MAX_BACKOFF_MS: u64 = 100;

/// Read a function's Vendor/Device ID, polling with bounded exponential backoff
/// on PCIe Configuration Request Retry Status (vendor ID `0x0001`).
fn read_valid_device_id(access: &impl PciAccess, addr: PciAddress) -> Option<(VendorId, DeviceId)> {
    let header = PciHeader::new(addr);
    let read_id = || {
        let (vendor_id, device_id) = header.id(access);
        let id = u32::from(vendor_id) | (u32::from(device_id) << 16);
        (vendor_id, device_id, id)
    };

    let (vendor_id, device_id, id) = read_id();
    if !access_rules::is_crs_id(vendor_id, device_id) {
        return access_rules::valid_device_id(id).then_some((vendor_id, device_id));
    }

    let timeout = crate::time::Timeout::from_ms(CRS_TIMEOUT_MS);
    let mut backoff_ms = CRS_INITIAL_BACKOFF_MS;
    loop {
        crate::time::delay_ms(backoff_ms);
        let (vendor_id, device_id, id) = read_id();
        if !access_rules::is_crs_id(vendor_id, device_id) {
            return access_rules::valid_device_id(id).then_some((vendor_id, device_id));
        }
        if timeout.is_expired() {
            log::warn!(
                "PCI {}: timed out after {} ms waiting for CRS to clear",
                addr,
                CRS_TIMEOUT_MS
            );
            return None;
        }
        backoff_ms = backoff_ms.saturating_mul(2).min(CRS_MAX_BACKOFF_MS);
    }
}

/// Scan a single device/function and add to device list if valid
fn scan_device(
    access: &AnyPciAccess,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<PciDevice> {
    let addr = PciAddress::new(segment, bus, device, function);
    let header = PciHeader::new(addr);
    let (vendor_id, device_id) = read_valid_device_id(access, addr)?;

    let mut dev = PciDevice::new(addr);
    dev.vendor_id = vendor_id;
    dev.device_id = device_id;
    (dev.revision, dev.class_code, dev.subclass, dev.prog_if) = header.revision_and_class(access);
    dev.header_type = header.header_type(access);
    dev.multi_function = header.has_multiple_functions(access);

    // Read interrupt info (offset 0x3C)
    let irq_data = access.read32(addr, 0x3C);
    dev.interrupt_line = (irq_data & 0xFF) as u8;
    dev.interrupt_pin = ((irq_data >> 8) & 0xFF) as u8;

    match dev.header_type {
        // Only scan BARs for normal (type 0) headers.
        HeaderType::Endpoint => {
            let mut bar_index = 0;
            while bar_index < 6 {
                let bar = probe_bar(access, addr, bar_index);
                dev.bars[bar_index] = bar;

                // 64-bit BARs consume two slots
                if bar.bar_type == BarType::Memory64 {
                    bar_index += 2;
                } else {
                    bar_index += 1;
                }
            }
        }
        HeaderType::PciPciBridge => dev.bridge = scan_bridge(access, addr),
        _ => {}
    }

    Some(dev)
}

/// Decode only the BAR types that are assigned, and allow bus mastering.
fn enabled_command(dev: &PciDevice, original: CommandRegister) -> CommandRegister {
    let has_io = dev.bars.iter().any(|bar| bar.io_port().is_some());
    let has_memory = dev.bars.iter().any(|bar| {
        matches!(bar.bar_type, BarType::Memory32 | BarType::Memory64) && bar.address != 0
    });
    let mut command = original | CommandRegister::BUS_MASTER_ENABLE;
    command.set(CommandRegister::IO_ENABLE, has_io);
    command.set(CommandRegister::MEMORY_ENABLE, has_memory);
    command
}

/// Read the device's typed PCI command register without changing decode state.
pub fn command_register(address: PciAddress) -> CommandRegister {
    with_access(|access| PciHeader::new(address).command(access))
}

/// Enable only assigned decode types and bus mastering for a DMA driver.
pub fn enable_device(dev: &PciDevice) {
    with_access(|access| {
        if let Err(error) = enable_device_with_access(access, dev) {
            log::warn!("PCI {}: enable failed: {:?}", dev.address, error);
        }
    });
}

fn enable_device_with_access(
    access: &impl PciAccess,
    dev: &PciDevice,
) -> Result<(), ConfigAccessError> {
    let raw = access.try_read16(dev.address, 0x04)?;
    if raw == u16::MAX {
        return Err(ConfigAccessError::Unavailable);
    }
    let original = CommandRegister::from_bits_retain(raw);
    let enabled = enabled_command(dev, original);
    // pci_types::update_command performs a dword RMW, acknowledging W1C
    // status in the upper half. Only write the command register itself.
    access.try_write16(dev.address, 0x04, enabled.bits())?;
    log::debug!(
        "Enabled device {}: cmd {:#06x} -> {:#06x}",
        dev.address,
        original.bits(),
        enabled.bits()
    );
    Ok(())
}

/// Set `set` and clear `clear` in a function's command register.
#[cfg(any(feature = "net", feature = "virtio"))]
fn update_command(
    address: PciAddress,
    set: CommandRegister,
    clear: CommandRegister,
) -> Result<(), ConfigAccessError> {
    with_access(|access| {
        let cmd = access.try_read16(address, 0x04)?;
        // An absent function reads as all ones.
        if cmd == u16::MAX {
            return Err(ConfigAccessError::Unavailable);
        }
        let next = (cmd | set.bits()) & !clear.bits();
        if next != cmd {
            access.try_write16(address, 0x04, next)?;
        }
        Ok(())
    })
}

/// Enable PCI memory-space decoding while keeping Bus Master Enable cleared.
///
/// Used by drivers that access registers, such as to reset the device,
/// before authorizing DMA.
#[cfg(any(feature = "net", feature = "virtio"))]
pub fn enable_memory_without_bus_master(address: PciAddress) -> Result<(), ConfigAccessError> {
    update_command(
        address,
        CommandRegister::MEMORY_ENABLE,
        CommandRegister::BUS_MASTER_ENABLE,
    )
}

/// Toggle the PCI Bus Master Enable bit for a single PCI function.
#[cfg(any(feature = "net", feature = "virtio"))]
pub fn set_bus_master(address: PciAddress, enable: bool) -> Result<(), ConfigAccessError> {
    let bit = CommandRegister::BUS_MASTER_ENABLE;
    let none = CommandRegister::empty();
    if enable {
        update_command(address, bit, none)
    } else {
        update_command(address, none, bit)
    }
}

/// Stop a polled device from asserting legacy INTx interrupts.
#[cfg(feature = "virtio")]
pub fn disable_intx(address: PciAddress) -> Result<(), ConfigAccessError> {
    update_command(
        address,
        CommandRegister::INTERRUPT_DISABLE,
        CommandRegister::empty(),
    )
}

/// Read a 16-bit PCI configuration-space register.
pub fn read_config16(addr: PciAddress, offset: u16) -> u16 {
    with_access(|access| access.read16(addr, offset))
}

/// Write a 16-bit PCI configuration-space register.
pub fn write_config16(addr: PciAddress, offset: u16, value: u16) {
    with_access(|access| access.write16(addr, offset, value));
}

/// Return the explicitly described DMA domain for a PCI device.
pub fn dma_domain(address: PciAddress) -> Option<DmaDomain> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let _ = address;
        Some(DmaDomain {
            cpu_base: 0,
            device_base: 0,
            size: u64::MAX,
            coherency: crate::dma::DmaCoherency::Coherent,
        })
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        crate::hooks::pci_dma_domain(address.segment())
    }
}

// ============================================================================
// Initialization
// ============================================================================

/// Initialize PCI subsystem: select access method and enumerate devices
///
/// This only enumerates devices. Call `bind_drivers()` separately to
/// initialize device drivers (needed because SPI detection happens between
/// enumeration and driver binding).
pub fn init() {
    log::info!("Initializing PCI subsystem...");
    let (regions, ecam_configured) = {
        let pci = PCI.borrow();
        (pci.ecam_regions.clone(), pci.ecam_configured)
    };
    let new_access = access::create_access(regions.as_slice(), !ecam_configured);

    PCI.with_mut(|pci| {
        pci.access = new_access;
        pci.devices.clear();
        let result = match &pci.access {
            AnyPciAccess::Unavailable => {
                log::info!("PCI enumeration skipped: unavailable");
                Ok(())
            }
            AnyPciAccess::IoCam(_) => {
                enumerate_region(&pci.access, &mut pci.devices, 0, 0, u8::MAX)
            }
            AnyPciAccess::Ecam(ecam) => {
                // `EcamAccess::new` keeps regions sorted by segment and bus so
                // a bridge is always scanned before its secondary bus.
                ecam.regions().iter().try_for_each(|region| {
                    log::debug!(
                        "PCI: enumerating segment {} buses {:02x}-{:02x}",
                        region.segment,
                        region.bus_start,
                        region.bus_end
                    );
                    enumerate_region(
                        &pci.access,
                        &mut pci.devices,
                        region.segment,
                        region.bus_start,
                        region.bus_end,
                    )
                })
            }
        };
        let enumeration_complete = result.is_ok();
        if let Err(error) = result {
            // Keep the inventory collected so far usable, as with the old
            // fixed-capacity list, but never abort firmware on heap exhaustion.
            log::warn!(
                "PCI enumeration truncated at {} devices: {}; remaining devices unavailable",
                pci.devices.len(),
                error,
            );
        }
        log::info!(
            "PCI enumeration {}: {} devices found",
            if enumeration_complete {
                "complete"
            } else {
                "incomplete"
            },
            pci.devices.len()
        );
    });
}

/// Classify a PCI-to-PCI bridge's secondary bus using the PCIe Capabilities
/// register (PCIe Base Specification §7.5.3.2).
fn scan_bridge(access: &AnyPciAccess, address: PciAddress) -> Option<Bridge> {
    let (secondary, _) = bridge_bus_range(access, address)?;
    let bus_kind = classify_secondary_bus(access, address).unwrap_or_else(|error| {
        log::warn!("PCI {}: PCIe capability read failed: {:?}", address, error);
        SecondaryBus::MultiDevice
    });
    Some(Bridge {
        secondary,
        bus_kind,
    })
}

fn classify_secondary_bus(
    access: &AnyPciAccess,
    address: PciAddress,
) -> Result<SecondaryBus, ConfigAccessError> {
    let Some(offset) = find_capability_with(access, address, PCI_CAP_ID_PCIE)? else {
        return Ok(SecondaryBus::MultiDevice);
    };
    let raw = access.try_read16(address, u16::from(offset) + PCIE_CAPABILITIES_OFFSET)?;
    let caps = tock_registers::LocalRegisterCopy::<u16, PcieCapabilities::Register>::new(raw);
    let bus_kind = match caps.read_as_enum(PcieCapabilities::PORT_TYPE) {
        Some(
            PcieCapabilities::PORT_TYPE::Value::RootPort
            | PcieCapabilities::PORT_TYPE::Value::DownstreamPort
            | PcieCapabilities::PORT_TYPE::Value::PciToPcieBridge,
        ) => SecondaryBus::SingleDevice,
        None => SecondaryBus::MultiDevice,
    };
    Ok(bus_kind)
}

/// Find the already-scanned bridge whose secondary bus is `(segment, bus)`.
fn bridge_to(devices: &[PciDevice], segment: u16, bus: u8) -> Option<(PciAddress, Bridge)> {
    devices
        .iter()
        .filter(|device| device.address.segment() == segment)
        .filter_map(|device| Some((device.address, device.bridge?)))
        .find(|(_, bridge)| bridge.secondary == bus)
}

/// Enumerate one declared PCI segment/bus range.
fn enumerate_region(
    access: &AnyPciAccess,
    devices: &mut alloc::vec::Vec<PciDevice>,
    segment: u16,
    bus_start: u8,
    bus_end: u8,
) -> Result<(), alloc::collections::TryReserveError> {
    for bus in bus_start..=bus_end {
        // A PCIe link carries only device 0 (PCIe spec §7.3.1). Root ports
        // with ARI forwarding enabled, or ports that ignore the device field,
        // alias requests for devices 1..31 back to device 0. ARI extended
        // functions (8..255) are not walked, matching coreboot.
        let device_count = match bridge_to(devices, segment, bus)
            .map_or(SecondaryBus::MultiDevice, |(_, bridge)| bridge.bus_kind)
        {
            SecondaryBus::SingleDevice => 1,
            SecondaryBus::MultiDevice => 32,
        };
        for device in 0..device_count {
            let Some(first) = scan_device(access, segment, bus, device, 0) else {
                continue;
            };
            let function_count = if first.multi_function { 8 } else { 1 };
            let rest = (1..function_count)
                .filter_map(|function| scan_device(access, segment, bus, device, function));
            for dev in core::iter::once(first).chain(rest) {
                log::debug!(
                    "PCI {}: {:04x}:{:04x} class={:02x}:{:02x}",
                    dev.address,
                    dev.vendor_id,
                    dev.device_id,
                    dev.class_code,
                    dev.subclass
                );
                devices.try_reserve(1)?;
                devices.push(dev);
            }
        }
    }
    Ok(())
}

/// Bind drivers to the enumerated PCI devices selected by `filter`
///
/// This iterates the selected PCI devices and uses the driver registry
/// to find and initialize appropriate drivers.
///
/// Called from `init_storage()` after SPI controller detection, because
/// SPI needs PCI enumeration but storage drivers need SPI to be done first.
pub fn bind_drivers(filter: impl Fn(&PciDevice) -> bool) {
    log::info!("Binding PCI drivers to devices...");

    let bound_count = with_devices(|devices| {
        let selected: alloc::vec::Vec<&PciDevice> =
            devices.iter().filter(|device| filter(device)).collect();
        driver::bind_all(&selected)
    });

    log::info!("PCI driver binding complete: {} devices bound", bound_count);
}

/// Shutdown all PCI drivers
///
/// Called during ExitBootServices to cleanly quiesce hardware.
pub fn shutdown_drivers() {
    driver::shutdown_all();
}

/// Whether a device must keep bus mastering after ExitBootServices.
///
/// The display engine keeps scanning out the GOP framebuffer the OS takes
/// over, so display controllers and every bridge leading to one stay
/// enabled. `bridge_buses` is the `secondary..=subordinate` range of a
/// PCI-to-PCI bridge, and `display_buses` marks buses in the same segment
/// that host a display controller.
fn keeps_bus_master_for_display(
    class: u8,
    bridge_buses: Option<(u8, u8)>,
    display_buses: &[bool; 256],
) -> bool {
    class == CLASS_DISPLAY
        || bridge_buses.is_some_and(|(secondary, subordinate)| {
            (secondary..=subordinate).any(|bus| display_buses[usize::from(bus)])
        })
}

/// Secondary and subordinate bus numbers of a PCI-to-PCI bridge.
fn bridge_bus_range(access: &impl PciAccess, address: PciAddress) -> Option<(u8, u8)> {
    let header_type = PciHeader::new(address).header_type(access);
    if !matches!(header_type, HeaderType::PciPciBridge) {
        return None;
    }
    let buses = access.try_read32(address, 0x18).ok()?;
    let [_, secondary, subordinate, _] = buses.to_le_bytes();
    if secondary <= address.bus() || subordinate < secondary {
        return None;
    }
    Some((secondary, subordinate))
}

/// Where a PCI function sits below its root bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciRoute {
    pub segment: u16,
    pub root_bus: u8,
    /// Device and function of each bridge from the root down, then of the
    /// function itself.
    pub functions: alloc::vec::Vec<(u8, u8)>,
}

/// Find the bridges that lead to `address`.
pub fn route(address: PciAddress) -> PciRoute {
    let state = PCI.borrow();
    route_through(address, |segment, bus| {
        bridge_to(&state.devices, segment, bus).map(|(bridge, _)| bridge)
    })
}

/// `bridge_to` returns the bridge whose secondary bus is the given one.
fn route_through(
    address: PciAddress,
    bridge_to: impl Fn(u16, u8) -> Option<PciAddress>,
) -> PciRoute {
    let mut at = address;
    let mut functions = alloc::vec![(at.device(), at.function())];
    // A bridge sits on a lower bus than the one behind it. Anything else is
    // misconfigured and could loop.
    while let Some(bridge) =
        bridge_to(at.segment(), at.bus()).filter(|bridge| bridge.bus() < at.bus())
    {
        at = bridge;
        functions.insert(0, (at.device(), at.function()));
    }
    PciRoute {
        segment: at.segment(),
        root_bus: at.bus(),
        functions,
    }
}

/// Clear PCI Bus Master Enable on every present function in the selected backend.
///
/// This is a conservative OS-handoff safety net: once ExitBootServices has
/// succeeded, firmware-owned DMA rings and bounce buffers are no longer owned
/// by firmware.  Any device left bus-mastering can scribble over pages Linux
/// has already repurposed for early stacks or metadata.  The display path is
/// left alone, otherwise the screen goes dark until the OS graphics driver
/// takes over.
pub fn disable_all_bus_mastering_for_handoff() {
    // Handoff must not allocate: the boot heap may already be exhausted.
    let pci = PCI.borrow();
    // Even successful enumeration can omit a function if function zero is
    // absent or its multifunction flag is wrong. Earlier firmware may have
    // left DMA active there, so never limit this safety sweep to the inventory.
    // Read only IDs and command registers: do not probe or resize BARs.
    let changed = match &pci.access {
        AnyPciAccess::Unavailable => 0,
        AnyPciAccess::IoCam(_) => disable_region_bus_mastering(&pci.access, 0, 0, u8::MAX),
        AnyPciAccess::Ecam(ecam) => ecam
            .regions()
            .iter()
            .map(|region| {
                disable_region_bus_mastering(
                    &pci.access,
                    region.segment,
                    region.bus_start,
                    region.bus_end,
                )
            })
            .sum(),
    };

    log::info!(
        "PCI: disabled bus mastering on {} device(s) for OS handoff",
        changed
    );
}

/// Clear BME without changing decode enables or probing BARs.
fn disable_bus_mastering(access: &impl PciAccess, address: PciAddress) -> bool {
    let Ok(bits) = access.try_read16(address, 0x04) else {
        return false;
    };
    // An all-ones Command response indicates an absent/unresponsive function;
    // never write 0xfffb back to it.
    if bits == u16::MAX {
        return false;
    }
    let command = CommandRegister::from_bits_retain(bits);
    if !command.contains(CommandRegister::BUS_MASTER_ENABLE) {
        return false;
    }
    let new_command = command - CommandRegister::BUS_MASTER_ENABLE;
    if let Err(error) = access.try_write16(address, 0x04, new_command.bits()) {
        log::warn!("PCI {}: bus master disable failed: {:?}", address, error);
        return false;
    }
    match access.try_read16(address, 0x04) {
        Ok(after)
            if after != u16::MAX
                && !CommandRegister::from_bits_retain(after)
                    .contains(CommandRegister::BUS_MASTER_ENABLE) =>
        {
            log::debug!(
                "PCI {}: bus master disabled for OS handoff ({:#06x} -> {:#06x})",
                address,
                command.bits(),
                after
            );
            true
        }
        Ok(after) => {
            log::warn!(
                "PCI {}: bus master bit stayed set after disable write ({:#06x})",
                address,
                after
            );
            false
        }
        Err(error) => {
            log::warn!(
                "PCI {}: bus master disable readback failed: {:?}",
                address,
                error
            );
            false
        }
    }
}

/// Quiesce every present function in a backend range without allocating,
/// leaving display controllers and the bridges leading to them enabled.
fn disable_region_bus_mastering(
    access: &AnyPciAccess,
    segment: u16,
    bus_start: u8,
    bus_end: u8,
) -> usize {
    let mut display_buses = [false; 256];
    for bus in bus_start..=bus_end {
        for device in 0..32 {
            for function in 0..8 {
                let address = PciAddress::new(segment, bus, device, function);
                let header = PciHeader::new(address);
                let (vendor, device_id) = header.id(access);
                let id = u32::from(vendor) | (u32::from(device_id) << 16);
                if access_rules::valid_device_id(id)
                    && header.revision_and_class(access).1 == CLASS_DISPLAY
                {
                    display_buses[usize::from(bus)] = true;
                }
            }
        }
    }

    let mut changed = 0;
    for bus in bus_start..=bus_end {
        for device in 0..32 {
            // Include all functions even when function zero is absent or its
            // multifunction flag is unreliable. This is a safety-only sweep.
            for function in 0..8 {
                let address = PciAddress::new(segment, bus, device, function);
                let header = PciHeader::new(address);
                let (vendor, device_id) = header.id(access);
                let id = u32::from(vendor) | (u32::from(device_id) << 16);
                if !access_rules::valid_device_id(id) {
                    continue;
                }
                let class = header.revision_and_class(access).1;
                if keeps_bus_master_for_display(
                    class,
                    bridge_bus_range(access, address),
                    &display_buses,
                ) {
                    continue;
                }
                if disable_bus_mastering(access, address) {
                    changed += 1;
                }
            }
        }
    }
    changed
}

/// Borrow all enumerated PCI devices without allocating a snapshot.
///
/// PCI configuration access may be nested inside `f`, but the callback must
/// not reinitialize PCI or mutate its ECAM configuration while borrowed.
pub fn with_devices<R>(f: impl FnOnce(&[PciDevice]) -> R) -> R {
    f(&PCI.borrow().devices)
}

/// Print information about all PCI devices
pub fn print_devices() {
    let pci = PCI.borrow();
    let devices = &pci.devices;

    log::info!("PCI Devices:");
    for dev in devices.iter() {
        log::info!(
            "  {}: {:04x}:{:04x} class={:02x}:{:02x} rev={:02x}",
            dev.address,
            dev.vendor_id,
            dev.device_id,
            dev.class_code,
            dev.subclass,
            dev.revision
        );

        for (i, bar) in dev.bars.iter().enumerate() {
            if bar.bar_type != BarType::Unused {
                log::info!(
                    "    BAR{}: {:?} addr={:#x} size={:#x} pf={}",
                    i,
                    bar.bar_type,
                    bar.address,
                    bar.size,
                    bar.prefetchable
                );
            }
        }
    }
}

/// Why [`set_ecam_regions`] rejected an explicit ECAM configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcamConfigError {
    /// The region fails [`crate::platform::PciEcamRegion::is_valid`].
    Invalid(crate::platform::PciEcamRegion),
    /// The region overlaps an earlier region of the same segment.
    Overlaps(crate::platform::PciEcamRegion),
    /// The region exceeds [`crate::platform::MAX_ECAM_REGIONS`].
    TooMany(crate::platform::PciEcamRegion),
}

/// Store validated, non-overlapping ECAM allocations for PCI initialization.
///
/// A rejected configuration clears the regions and still counts as
/// configured, so PCI initialization does not fall back to legacy I/O CAM.
pub fn set_ecam_regions(regions: &[crate::platform::PciEcamRegion]) -> Result<(), EcamConfigError> {
    let mut validated = heapless::Vec::<
        crate::platform::PciEcamRegion,
        { crate::platform::MAX_ECAM_REGIONS },
    >::new();
    for &region in regions {
        let overlaps = validated.iter().any(|current| {
            current.segment == region.segment
                && current.bus_start <= region.bus_end
                && region.bus_start <= current.bus_end
        });
        let rejected = if !region.is_valid() {
            Some(EcamConfigError::Invalid(region))
        } else if overlaps {
            Some(EcamConfigError::Overlaps(region))
        } else if validated.push(region).is_err() {
            Some(EcamConfigError::TooMany(region))
        } else {
            None
        };
        if let Some(error) = rejected {
            log::error!("PCI: rejected explicit ECAM configuration: {:?}", error);
            PCI.with_mut(|pci| {
                pci.ecam_regions.clear();
                pci.ecam_configured = true;
            });
            return Err(error);
        }
    }
    PCI.with_mut(|pci| {
        pci.ecam_regions = validated;
        pci.ecam_configured = true;
    });
    Ok(())
}

// ============================================================================
// Bounded conventional capability walking
// ============================================================================

/// Find a conventional PCI capability using the header's initial pointer.
pub fn find_capability(
    addr: PciAddress,
    capability_id: u8,
) -> Result<Option<u8>, ConfigAccessError> {
    with_access(|access| find_capability_with(access, addr, capability_id))
}

fn find_capability_with(
    access: &AnyPciAccess,
    addr: PciAddress,
    capability_id: u8,
) -> Result<Option<u8>, ConfigAccessError> {
    let status = access.try_read16(addr, 0x06)?;
    let header_type = access.try_read8(addr, 0x0e)?;
    let Some(pointer_offset) = capability::capability_pointer_offset(status, header_type) else {
        return Ok(None);
    };
    let start = access.try_read8(addr, pointer_offset)?;
    capability::find_capability_from(start, capability_id, access.max_offset(), |offset| {
        access.try_read32(addr, offset)
    })
}

/// Find a conventional PCI capability from a controller-supplied start pointer.
pub fn find_capability_from(
    addr: PciAddress,
    start: u8,
    capability_id: u8,
) -> Result<Option<u8>, ConfigAccessError> {
    with_access(|access| {
        if access.try_read16(addr, 0x06)? & (1 << 4) == 0 {
            return Ok(None);
        }
        capability::find_capability_from(start, capability_id, access.max_offset(), |offset| {
            access.try_read32(addr, offset)
        })
    })
}

// ============================================================================
// Public PCI Configuration Space Access (via trait)
// ============================================================================

/// Read a checked 32-bit value from PCI configuration space.
pub fn try_read_config_u32(addr: PciAddress, offset: u16) -> Result<u32, ConfigAccessError> {
    with_access(|access| access.try_read32(addr, offset))
}

/// Write a checked 32-bit value to PCI configuration space.
pub fn try_write_config_u32(
    addr: PciAddress,
    offset: u16,
    value: u32,
) -> Result<(), ConfigAccessError> {
    with_access(|access| access.try_write32(addr, offset, value))
}

/// Read a checked 16-bit value from PCI configuration space.
pub fn try_read_config_u16(addr: PciAddress, offset: u16) -> Result<u16, ConfigAccessError> {
    with_access(|access| access.try_read16(addr, offset))
}

/// Write a checked 16-bit value to PCI configuration space.
pub fn try_write_config_u16(
    addr: PciAddress,
    offset: u16,
    value: u16,
) -> Result<(), ConfigAccessError> {
    with_access(|access| access.try_write16(addr, offset, value))
}

/// Read a checked 8-bit value from PCI configuration space.
pub fn try_read_config_u8(addr: PciAddress, offset: u16) -> Result<u8, ConfigAccessError> {
    with_access(|access| access.try_read8(addr, offset))
}

/// Write a checked 8-bit value to PCI configuration space.
pub fn try_write_config_u8(
    addr: PciAddress,
    offset: u16,
    value: u8,
) -> Result<(), ConfigAccessError> {
    with_access(|access| access.try_write8(addr, offset, value))
}

/// Read a 32-bit value, returning all ones after logging an invalid access.
pub fn read_config_u32(addr: PciAddress, offset: u16) -> u32 {
    with_access(|access| access.read32(addr, offset))
}

/// Write a 16-bit value, ignoring an invalid access.
pub fn write_config_u16(addr: PciAddress, offset: u16, value: u16) {
    with_access(|access| access.write16(addr, offset, value))
}

// crabios uses these for the PCI BIOS services and the PAM registers.

/// Write a 32-bit value, logging and ignoring an invalid access.
pub fn write_config_u32(addr: PciAddress, offset: u16, value: u32) {
    with_access(|access| access.write32(addr, offset, value))
}

/// Read a 16-bit value, returning all ones on invalid access.
pub fn read_config_u16(addr: PciAddress, offset: u16) -> u16 {
    with_access(|access| access.read16(addr, offset))
}

/// Read an 8-bit value, returning all ones on invalid access.
pub fn read_config_u8(addr: PciAddress, offset: u16) -> u8 {
    with_access(|access| access.read8(addr, offset))
}

/// Write an 8-bit value, ignoring an invalid access.
pub fn write_config_u8(addr: PciAddress, offset: u16, value: u8) {
    with_access(|access| access.write8(addr, offset, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_lists_every_bridge_and_stops_at_the_root_bus() {
        // Bus 3 is behind 02:01.0, which is behind root port 00:1c.4. Bus 0x40
        // is another root. The bridge "to" bus 7 claims to sit on bus 7.
        let bridge_to = |segment: u16, bus: u8| match (segment, bus) {
            (0, 3) => Some(PciAddress::new(0, 2, 1, 0)),
            (0, 2) => Some(PciAddress::new(0, 0, 0x1c, 4)),
            (0, 7) => Some(PciAddress::new(0, 7, 0, 0)),
            _ => None,
        };
        let route = |segment, bus| {
            let route = route_through(PciAddress::new(segment, bus, 0, 0), bridge_to);
            (route.segment, route.root_bus, route.functions)
        };
        assert_eq!(route(0, 3), (0, 0, alloc::vec![(0x1c, 4), (1, 0), (0, 0)]));
        assert_eq!(route(0, 0x40), (0, 0x40, alloc::vec![(0, 0)]));
        assert_eq!(route(1, 3), (1, 3, alloc::vec![(0, 0)]));
        assert_eq!(route(0, 7), (0, 7, alloc::vec![(0, 0)]));
    }

    #[test]
    fn display_path_keeps_bus_mastering_at_handoff() {
        let mut display_buses = [false; 256];
        display_buses[0] = true; // IGD on bus 0
        display_buses[1] = true; // discrete GPU on bus 1

        // Display controllers themselves.
        assert!(keeps_bus_master_for_display(
            CLASS_DISPLAY,
            None,
            &display_buses
        ));

        // The root port above the discrete GPU, not one above an NVMe drive.
        assert!(keeps_bus_master_for_display(
            CLASS_BRIDGE,
            Some((1, 1)),
            &display_buses
        ));
        assert!(!keeps_bus_master_for_display(
            CLASS_BRIDGE,
            Some((2, 2)),
            &display_buses
        ));

        // Other devices.
        assert!(!keeps_bus_master_for_display(
            CLASS_SERIAL,
            None,
            &display_buses
        ));

        // Bridges on another segment see that segment's own empty bitmap.
        let other_segment_displays = [false; 256];
        assert!(!keeps_bus_master_for_display(
            CLASS_BRIDGE,
            Some((1, 1)),
            &other_segment_displays
        ));
    }

    struct CommandConfig {
        command_status: core::cell::Cell<u32>,
        dword_writes: core::cell::Cell<usize>,
        word_writes: core::cell::Cell<usize>,
    }

    impl ConfigRegionAccess for CommandConfig {
        unsafe fn read(&self, _address: PciAddress, offset: u16) -> u32 {
            assert_eq!(offset, 0x04);
            self.command_status.get()
        }

        unsafe fn write(&self, _address: PciAddress, offset: u16, value: u32) {
            assert_eq!(offset, 0x04);
            let prior = self.command_status.get();
            // Low half RW, upper half W1C, unlike the RAM ECAM fixture.
            self.command_status
                .set((prior & 0xffff_0000 & !value) | (value & 0xffff));
            self.dword_writes.set(self.dword_writes.get() + 1);
        }
    }

    impl PciAccess for CommandConfig {
        fn name(&self) -> &'static str {
            "native command/W1C fixture"
        }

        fn max_offset(&self) -> u16 {
            255
        }

        fn contains_address(&self, _address: PciAddress) -> bool {
            true
        }

        fn try_write16(
            &self,
            _address: PciAddress,
            offset: u16,
            value: u16,
        ) -> Result<(), ConfigAccessError> {
            assert_eq!(offset, 0x04);
            self.command_status
                .set((self.command_status.get() & 0xffff_0000) | u32::from(value));
            self.word_writes.set(self.word_writes.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn enable_and_handoff_preserve_w1c_status_with_native_command_writes() {
        let access = CommandConfig {
            command_status: core::cell::Cell::new(0xa900_0140),
            dword_writes: core::cell::Cell::new(0),
            word_writes: core::cell::Cell::new(0),
        };
        let mut dev = PciDevice::new(PciAddress::new(7, 0x40, 1, 2));
        dev.bars[0] = PciBar {
            bar_type: BarType::Memory32,
            address: 0x1000,
            ..PciBar::default()
        };

        enable_device_with_access(&access, &dev).unwrap();
        assert_eq!(access.command_status.get(), 0xa900_0146);
        assert_eq!(access.word_writes.get(), 1);
        assert_eq!(access.dword_writes.get(), 0);

        assert!(disable_bus_mastering(&access, dev.address));
        assert_eq!(access.command_status.get(), 0xa900_0142);
        assert_eq!(access.word_writes.get(), 2);
        assert_eq!(access.dword_writes.get(), 0);
        assert!(!disable_bus_mastering(&access, dev.address));
        assert_eq!(access.word_writes.get(), 2);
    }

    #[test]
    fn probe_bar_treats_all_ones_as_empty() {
        // `Unavailable` reads all ones, like an absent device.
        let bar = probe_bar(&AnyPciAccess::Unavailable, PciAddress::new(0, 0, 0, 0), 0);
        assert_eq!(bar.bar_type, BarType::default());
        assert_eq!(bar.address, 0);
    }

    #[test]
    fn invalid_command_0xffff_never_writes_command_register() {
        let access = CommandConfig {
            command_status: core::cell::Cell::new(0x0000_ffff),
            dword_writes: core::cell::Cell::new(0),
            word_writes: core::cell::Cell::new(0),
        };
        let mut dev = PciDevice::new(PciAddress::new(0, 0, 9, 0));
        dev.bars[0] = PciBar {
            bar_type: BarType::Memory32,
            address: 0xd000_0000,
            ..PciBar::default()
        };

        assert_eq!(
            enable_device_with_access(&access, &dev),
            Err(ConfigAccessError::Unavailable)
        );
        assert!(!disable_bus_mastering(&access, dev.address));
        assert_eq!(access.word_writes.get(), 0);
        assert_eq!(access.dword_writes.get(), 0);
    }
}
