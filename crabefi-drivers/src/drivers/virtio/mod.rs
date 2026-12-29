//! Virtio over PCI (Virtio 1.2, section 4.1), modern interface only.
//!
//! The driver polls; interrupts stay off. Every capability, configuration
//! field and used-ring entry the device reports is checked before use.
//!
//! Initialization (section 3.1.1) is ordered by types: [`Transport::negotiate`]
//! turns a reset device into a [`Negotiated`] one, and [`Attached`] owns the
//! DMA memory the device learns about from then on, so dropping it resets
//! the device before that memory is freed.

pub mod blk;
mod queue;

use core::mem::ManuallyDrop;
use core::ptr::NonNull;

use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use tock_registers::registers::{ReadOnly, ReadWrite};
use tock_registers::{register_bitfields, register_structs};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, little_endian::U32};

use crate::drivers::mmio::MmioRegion;
use crate::drivers::pci::{self, BarType, PciDevice};
use crate::{barrier, exec, time};

/// PCI vendor ID of every virtio device.
pub const VENDOR_ID: u16 = 0x1af4;

/// Vendor-specific PCI capability, which carries the virtio structures.
const CAP_ID_VENDOR: u8 = 0x09;

/// The `virtio_pci_cap` structures this driver uses (section 4.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfgType {
    Common,
    Notify,
    Device,
}

impl CfgType {
    fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Common),
            2 => Some(Self::Notify),
            4 => Some(Self::Device),
            _ => None,
        }
    }

    /// Size and alignment the structure needs (sections 4.1.4.3 to 4.1.4.6).
    fn layout(self) -> (usize, u64) {
        match self {
            Self::Common => (size_of::<CommonCfg>(), 4),
            Self::Notify => (2, 2),
            Self::Device => (0, 4),
        }
    }
}

/// `struct virtio_pci_cap`, followed by the notify multiplier for
/// [`CfgType::Notify`].
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout)]
struct VirtioPciCap {
    cap_vndr: u8,
    cap_next: u8,
    cap_len: u8,
    cfg_type: u8,
    bar: u8,
    id: u8,
    padding: [u8; 2],
    offset: u32,
    length: u32,
    notify_off_multiplier: u32,
}

/// `virtio_pci_cap` without the notify multiplier.
const CAP_LEN: u8 = 16;

register_bitfields! [
    u8,
    /// `device_status` (section 2.1).
    STATUS [
        ACKNOWLEDGE OFFSET(0) NUMBITS(1) [],
        DRIVER OFFSET(1) NUMBITS(1) [],
        DRIVER_OK OFFSET(2) NUMBITS(1) [],
        FEATURES_OK OFFSET(3) NUMBITS(1) [],
        DEVICE_NEEDS_RESET OFFSET(6) NUMBITS(1) [],
        FAILED OFFSET(7) NUMBITS(1) []
    ]
];

register_structs! {
    /// `struct virtio_pci_common_cfg` as of Virtio 1.0 (section 4.1.4.3).
    /// 64-bit queue addresses are written as low then high halves.
    CommonCfg {
        (0x00 => device_feature_select: ReadWrite<u32>),
        (0x04 => device_feature: ReadOnly<u32>),
        (0x08 => driver_feature_select: ReadWrite<u32>),
        (0x0c => driver_feature: ReadWrite<u32>),
        (0x10 => _config_msix_vector: ReadWrite<u16>),
        (0x12 => num_queues: ReadOnly<u16>),
        (0x14 => device_status: ReadWrite<u8, STATUS::Register>),
        (0x15 => config_generation: ReadOnly<u8>),
        (0x16 => queue_select: ReadWrite<u16>),
        (0x18 => queue_size: ReadWrite<u16>),
        (0x1a => _queue_msix_vector: ReadWrite<u16>),
        (0x1c => queue_enable: ReadWrite<u16>),
        (0x1e => queue_notify_off: ReadOnly<u16>),
        (0x20 => queue_desc: [ReadWrite<u32>; 2]),
        (0x28 => queue_driver: [ReadWrite<u32>; 2]),
        (0x30 => queue_device: [ReadWrite<u32>; 2]),
        (0x38 => @END),
    }
}

/// Device-independent feature bits (section 6).
mod feature {
    pub const VERSION_1: u64 = 1 << 32;
    /// The device translates addresses like any other platform DMA master.
    /// Without it, it accesses CPU physical addresses.
    pub const ACCESS_PLATFORM: u64 = 1 << 33;
    /// The device needs real memory barriers, which this driver uses anyway.
    pub const ORDER_PLATFORM: u64 = 1 << 36;
}

/// A device reset must finish before the driver frees anything the device
/// could still access.
const RESET_TIMEOUT_MS: u64 = 1000;

/// Retries for a configuration read the device keeps changing underneath.
const CONFIG_READ_ATTEMPTS: usize = 8;

/// Virtio driver failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VirtioError {
    /// No usable capability of this type, so the device is legacy-only or
    /// its structures lie outside assigned memory BARs.
    MissingCapability(CfgType),
    /// PCI configuration space could not be read.
    ConfigSpace,
    /// The notify multiplier or a queue's notify offset is invalid.
    BadNotifyOffset,
    /// The device-specific configuration is shorter than a negotiated field.
    ShortDeviceConfig,
    /// The device did not report a reset in time.
    ResetTimeout,
    /// The device does not offer `VIRTIO_F_VERSION_1`.
    LegacyOnly,
    /// The device cleared `FEATURES_OK`.
    FeaturesRejected,
    /// The device set `DEVICE_NEEDS_RESET` or does not accept `DRIVER_OK`.
    DeviceFailed,
    /// The request queue is missing or too small.
    QueueUnavailable,
    /// The configuration generation never settled.
    ConfigUnstable,
    /// No pages were left for queues or buffers.
    AllocationFailed,
    /// DMA ownership synchronization failed.
    DmaError,
    /// No platform DMA translation domain is available, or the device
    /// bypasses a translating one.
    DmaDomainUnavailable,
    /// The disk has no capacity.
    NoMedia,
    /// The block size is not a power of two between 512 and 64 KiB.
    UnsupportedBlockSize(u32),
    /// The request does not fit the disk or the buffer.
    InvalidParameter,
    /// The device did not complete a request in time.
    Timeout,
    /// The used ring or status byte does not match the request.
    MalformedCompletion,
    /// An earlier request is still owned by the device.
    Quarantined,
    /// The device was reset for OS handoff.
    Stopped,
    /// `VIRTIO_BLK_S_IOERR`.
    IoError,
    /// `VIRTIO_BLK_S_UNSUPP`.
    Unsupported,
}

/// The structures this driver uses: the first usable capability of each type
/// (section 4.1.4).
#[derive(Default)]
struct Structures {
    common: Option<MmioRegion>,
    notify: Option<(MmioRegion, u32)>,
    device: Option<(MmioRegion, u32)>,
}

fn read_cap(dev: &PciDevice, offset: u8) -> Result<VirtioPciCap, VirtioError> {
    let mut words = [0u32; size_of::<VirtioPciCap>() / 4];
    // A conventional capability ends within the 256-byte header.
    let offsets = (u16::from(offset)..=0xfc).step_by(4);
    for (word, at) in words.iter_mut().zip(offsets) {
        *word = pci::try_read_config_u32(dev.address, at)
            .map_err(|_| VirtioError::ConfigSpace)?
            .to_le();
    }
    Ok(VirtioPciCap::read_from_bytes(words.as_bytes()).expect("sized to the structure"))
}

fn find_structures(dev: &PciDevice) -> Result<Structures, VirtioError> {
    let mut found = Structures::default();
    let mut next =
        pci::find_capability(dev.address, CAP_ID_VENDOR).map_err(|_| VirtioError::ConfigSpace)?;
    // Each lookup is bounded; bound the outer walk as well.
    for _ in 0..pci::capability::MAX_CAPABILITY_HOPS {
        let Some(offset) = next else { break };
        let cap = read_cap(dev, offset)?;
        // The structure, multiplier included, must lie in the header.
        let fits = |len: u8| cap.cap_len >= len && u16::from(offset) + u16::from(len) <= 0x100;
        match CfgType::from_raw(cap.cfg_type) {
            Some(CfgType::Common) if found.common.is_none() && fits(CAP_LEN) => {
                found.common = map_structure(dev, CfgType::Common, &cap);
            }
            Some(CfgType::Notify) if found.notify.is_none() && fits(CAP_LEN + 4) => {
                let multiplier = u32::from_le(cap.notify_off_multiplier);
                // Zero, or an even power of two (section 4.1.4.4).
                if multiplier == 0 || (multiplier.is_power_of_two() && multiplier >= 2) {
                    found.notify = map_structure(dev, CfgType::Notify, &cap)
                        .map(|region| (region, multiplier));
                }
            }
            Some(CfgType::Device) if found.device.is_none() && fits(CAP_LEN) => {
                found.device = map_structure(dev, CfgType::Device, &cap)
                    .map(|region| (region, u32::from_le(cap.length)));
            }
            _ => {}
        }
        next = match cap.cap_next {
            0 => None,
            pointer => pci::find_capability_from(dev.address, pointer, CAP_ID_VENDOR)
                .map_err(|_| VirtioError::ConfigSpace)?,
        };
    }
    Ok(found)
}

/// Map one structure, or `None` if it is unusable. BAR sizes are unknown
/// because enumeration does not probe live BARs, so only the address range
/// itself is checked.
fn map_structure(dev: &PciDevice, cfg_type: CfgType, cap: &VirtioPciCap) -> Option<MmioRegion> {
    let (min_len, align) = cfg_type.layout();
    let bar = dev.bars.get(usize::from(cap.bar))?;
    let offset = u64::from(u32::from_le(cap.offset));
    let length = u32::from_le(cap.length);
    if !bar.is_addressable_memory() || (length as usize) < min_len.max(1) {
        return None;
    }
    let base = bar.address.checked_add(offset)?;
    let end = base.checked_add(length.into())?;
    if base % align != 0
        || (bar.size != 0 && offset + u64::from(length) > bar.size)
        || (bar.bar_type == BarType::Memory32 && end > 1u64 << 32)
    {
        return None;
    }
    // SAFETY: the range lies in an assigned memory BAR of this device, which
    // the platform maps for the firmware's lifetime.
    unsafe { MmioRegion::try_new(base, length as usize) }.ok()
}

/// Device-specific configuration, bounded by its capability length.
struct DeviceConfig {
    region: MmioRegion,
    len: u32,
}

impl DeviceConfig {
    fn read32(&self, offset: u32) -> Result<u32, VirtioError> {
        if offset.checked_add(4).is_none_or(|end| end > self.len) {
            return Err(VirtioError::ShortDeviceConfig);
        }
        Ok(self.region.read32(offset.into()))
    }
}

/// Where to write a queue's index to notify the device.
struct Notifier {
    doorbell: MmioRegion,
    queue: u16,
}

/// The modern virtio-pci register interface of one device.
struct Transport {
    common: NonNull<CommonCfg>,
    notify: MmioRegion,
    notify_multiplier: u32,
    device: DeviceConfig,
}

impl Transport {
    /// Locate the common, notify and device-specific structures.
    fn probe(dev: &PciDevice) -> Result<Self, VirtioError> {
        let found = find_structures(dev)?;
        let common = found
            .common
            .ok_or(VirtioError::MissingCapability(CfgType::Common))?;
        let (notify, notify_multiplier) = found
            .notify
            .ok_or(VirtioError::MissingCapability(CfgType::Notify))?;
        let (device, device_len) = found
            .device
            .ok_or(VirtioError::MissingCapability(CfgType::Device))?;
        Ok(Self {
            // `map_structure` checked size and alignment for `CommonCfg`.
            common: NonNull::new(common.base() as *mut CommonCfg).expect("MMIO base is nonzero"),
            notify,
            notify_multiplier,
            device: DeviceConfig {
                region: device,
                len: device_len,
            },
        })
    }

    fn common(&self) -> &CommonCfg {
        // SAFETY: points to a mapped, aligned `CommonCfg` in a device BAR
        // (checked in `map_structure`) for the firmware's lifetime.
        unsafe { self.common.as_ref() }
    }

    fn reset_started(&self) -> impl Fn() -> bool {
        self.common().device_status.set(0);
        let common = self.common;
        // SAFETY: as in `common()`.
        move || unsafe { common.as_ref() }.device_status.get() == 0
    }

    /// Reset the device and wait until it reports the reset. Afterwards the
    /// device no longer accesses any queue or buffer.
    async fn reset(&self) -> Result<(), VirtioError> {
        let done = self.reset_started();
        if exec::wait_for(RESET_TIMEOUT_MS, done).await {
            Ok(())
        } else {
            Err(VirtioError::ResetTimeout)
        }
    }

    /// [`Self::reset`] for callers outside the executor.
    fn reset_blocking(&self) -> Result<(), VirtioError> {
        let done = self.reset_started();
        if time::wait_for(RESET_TIMEOUT_MS, done) {
            Ok(())
        } else {
            Err(VirtioError::ResetTimeout)
        }
    }

    /// Tell the device the driver gave up on it.
    fn fail(&self) {
        self.common().device_status.modify(STATUS::FAILED::SET);
    }

    fn device_features(&self) -> u64 {
        let common = self.common();
        common.device_feature_select.set(0);
        let low = common.device_feature.get();
        common.device_feature_select.set(1);
        let high = common.device_feature.get();
        u64::from(low) | (u64::from(high) << 32)
    }

    fn set_driver_features(&self, features: u64) {
        let common = self.common();
        let [lo, hi]: [U32; 2] = zerocopy::transmute!(features.to_le_bytes());
        common.driver_feature_select.set(0);
        common.driver_feature.set(lo.get());
        common.driver_feature_select.set(1);
        common.driver_feature.set(hi.get());
    }

    /// Steps 2 to 6 of section 3.1.1 on a freshly reset device: accept the
    /// offered subset of `wanted` device-specific features. No DMA memory is
    /// involved yet, so a failure only marks the device failed.
    fn negotiate(self, wanted: u64) -> Result<Negotiated, VirtioError> {
        let status = &self.common().device_status;
        status.write(STATUS::ACKNOWLEDGE::SET);
        status.write(STATUS::ACKNOWLEDGE::SET + STATUS::DRIVER::SET);
        let offered = self.device_features();
        let accepted = offered
            & (wanted | feature::VERSION_1 | feature::ACCESS_PLATFORM | feature::ORDER_PLATFORM);
        let result = if offered & feature::VERSION_1 == 0 {
            Err(VirtioError::LegacyOnly)
        } else {
            self.set_driver_features(accepted);
            status.modify(STATUS::FEATURES_OK::SET);
            if status.is_set(STATUS::FEATURES_OK) {
                Ok(())
            } else {
                Err(VirtioError::FeaturesRejected)
            }
        };
        match result {
            Ok(()) => Ok(Negotiated {
                transport: self,
                features: accepted,
            }),
            Err(error) => {
                self.fail();
                Err(error)
            }
        }
    }

    /// Tell the device a queue has new buffers.
    fn notify(&self, notifier: &Notifier) {
        // Order the ring updates before the MMIO write.
        barrier::mmio_write();
        notifier.doorbell.write16(0, notifier.queue);
    }

    /// Whether the device asked to be reset after an internal error.
    fn needs_reset(&self) -> bool {
        self.common()
            .device_status
            .is_set(STATUS::DEVICE_NEEDS_RESET)
    }
}

/// A device with `FEATURES_OK` set.
struct Negotiated {
    transport: Transport,
    features: u64,
}

impl Negotiated {
    /// Run the setup steps before any DMA memory is handed over. If they
    /// fail, tell the device the driver gave up (section 3.1.1).
    fn prepare<T>(&self, steps: impl FnOnce() -> Result<T, VirtioError>) -> Result<T, VirtioError> {
        steps().inspect_err(|_| self.transport.fail())
    }

    fn has(&self, bit: u64) -> bool {
        self.features & bit != 0
    }

    /// Without `VIRTIO_F_ACCESS_PLATFORM` the device accesses CPU physical
    /// addresses, so it can only use a domain that does not translate.
    fn check_domain(&self, domain: &crate::dma::DmaDomain) -> Result<(), VirtioError> {
        if self.has(feature::ACCESS_PLATFORM) || domain.cpu_base == domain.device_base {
            Ok(())
        } else {
            Err(VirtioError::DmaDomainUnavailable)
        }
    }

    /// Read device-specific configuration consistently: retry while the
    /// configuration generation changes during the read (section 4.1.4.3.1).
    fn read_config<T>(
        &self,
        read: impl Fn(&DeviceConfig) -> Result<T, VirtioError>,
    ) -> Result<T, VirtioError> {
        let common = self.transport.common();
        for _ in 0..CONFIG_READ_ATTEMPTS {
            let before = common.config_generation.get();
            let value = read(&self.transport.device)?;
            if common.config_generation.get() == before {
                return Ok(value);
            }
        }
        Err(VirtioError::ConfigUnstable)
    }

    /// Largest size the device allows for queue `index`, or 0 if it has none.
    fn queue_max_size(&self, index: u16) -> u16 {
        let common = self.transport.common();
        if index >= common.num_queues.get() {
            return 0;
        }
        common.queue_select.set(index);
        common.queue_size.get()
    }
}

/// A negotiated device that may know the addresses of `memory`. Dropping it
/// resets the device and frees `memory` only once the reset completed.
struct Attached<M> {
    device: Negotiated,
    address: pci::PciAddress,
    memory: ManuallyDrop<M>,
}

impl<M> Attached<M> {
    /// Let the device master the bus; from here it may use `memory`.
    fn new(device: Negotiated, address: pci::PciAddress, memory: M) -> Result<Self, VirtioError> {
        let attached = Self {
            device,
            address,
            memory: ManuallyDrop::new(memory),
        };
        pci::set_bus_master(address, true).map_err(|_| VirtioError::ConfigSpace)?;
        Ok(attached)
    }

    fn transport(&self) -> &Transport {
        &self.device.transport
    }

    /// Hand queue `index` to the device (section 4.1.5.1.3).
    fn enable_queue(
        &self,
        index: u16,
        queue: impl FnOnce(&M) -> &queue::SplitQueue,
    ) -> Result<Notifier, VirtioError> {
        let transport = self.transport();
        let common = transport.common();
        common.queue_select.set(index);
        let offset =
            u64::from(common.queue_notify_off.get()) * u64::from(transport.notify_multiplier);
        let doorbell = transport
            .notify
            .try_subregion(offset, 2)
            .map_err(|_| VirtioError::BadNotifyOffset)?;
        let queue = queue(&self.memory);
        let write = |register: &[ReadWrite<u32>; 2], address: u64| {
            let [lo, hi]: [U32; 2] = zerocopy::transmute!(address.to_le_bytes());
            register[0].set(lo.get());
            register[1].set(hi.get());
        };
        common.queue_size.set(queue.size());
        write(&common.queue_desc, queue.descriptor_address());
        write(&common.queue_driver, queue.driver_address());
        write(&common.queue_device, queue.device_address());
        // The zeroed rings must reach memory before the device may read them.
        barrier::mmio_write();
        common.queue_enable.set(1);
        Ok(Notifier {
            doorbell,
            queue: index,
        })
    }

    /// Finish initialization (section 3.1.1 step 8).
    fn driver_ok(&self) -> Result<(), VirtioError> {
        let status = &self.transport().common().device_status;
        status.modify(STATUS::DRIVER_OK::SET);
        let reported = status.extract();
        if !reported.is_set(STATUS::DRIVER_OK)
            || reported.is_set(STATUS::DEVICE_NEEDS_RESET)
            || reported.is_set(STATUS::FAILED)
        {
            return Err(VirtioError::DeviceFailed);
        }
        Ok(())
    }

    /// Reset the device so it stops all DMA. Returns whether it did; the
    /// memory stays allocated either way until the value is dropped.
    fn quiesce(&self) -> Result<(), VirtioError> {
        self.transport().reset_blocking()
    }
}

impl<M> Drop for Attached<M> {
    fn drop(&mut self) {
        self.transport().fail();
        let reset = self.quiesce();
        // Stop DMA even from a device that would not reset.
        let _ = pci::set_bus_master(self.address, false);
        if reset.is_ok() {
            // SAFETY: the reset ended all device access to the memory, and
            // `drop` runs once.
            unsafe { ManuallyDrop::drop(&mut self.memory) };
        } else {
            log::error!("VirtIO: device did not reset; retaining its DMA memory");
        }
    }
}

// SAFETY: the MMIO pointer stays valid for the firmware's lifetime and is
// only used through `&self`/`&mut self` of its single owner.
unsafe impl Send for Transport {}

/// PCI IDs of a virtio device of type `device_type` (section 4.1.2): the
/// modern ID and the transitional one. Transitional devices also offer the
/// modern interface; [`Transport::probe`] rejects those that do not.
const fn pci_ids(device_type: u16, transitional_id: u16) -> [pci::driver::PciDriverMatch; 2] {
    [
        pci::driver::PciDriverMatch::Id {
            vendor: VENDOR_ID,
            device: 0x1040 + device_type,
        },
        pci::driver::PciDriverMatch::Id {
            vendor: VENDOR_ID,
            device: transitional_id,
        },
    ]
}
