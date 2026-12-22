//! Storage Device Enumeration and Access
//!
//! Every disk CrabEFI can boot from is identified by a [`StorageId`].
//! [`devices()`] enumerates all of them (NVMe namespaces, AHCI ports, USB mass
//! storage, SDHCI cards, virtio disks and platform-provided devices) and [`with_disk()`]
//! lends one out as a `&mut dyn BlockDevice` for the duration of a closure.

use alloc::vec::Vec;
use core::fmt::Write;
use core::num::NonZeroU64;

use heapless::String;

use crate::cell::Local;
use crate::drivers::block::{BlockDevice, BlockDeviceInfo, BlockError, Transfer};
use crate::drivers::pci::PciAddress;
#[cfg(feature = "virtio")]
use crate::drivers::virtio;
use crate::drivers::{ahci, nvme, sdhci, usb};

/// Platform-provided block devices registered by [`crate::init_platform()`].
///
/// Every entry points to a device that lives for the firmware's entire
/// lifetime (`init_platform` is `-> !`). The list itself lives on the
/// boot-services heap.
static PLATFORM_BLOCK_DEVICES: Local<Vec<*mut dyn BlockDevice>> = Local::new(Vec::new());

/// Register platform-provided block devices from [`crate::PlatformConfig`].
///
/// # Safety
///
/// The block device references in `devices` must remain valid for the
/// firmware's entire lifetime (guaranteed by `init_platform() -> !`).
pub unsafe fn register_platform_block_devices(devices: &mut [&mut dyn BlockDevice]) {
    PLATFORM_BLOCK_DEVICES.with_mut(|registered| {
        registered.clear();
        if registered.try_reserve_exact(devices.len()).is_err() {
            log::error!(
                "Out of heap registering {} platform block device(s)",
                devices.len()
            );
            return;
        }
        for device in devices.iter_mut() {
            let device: *mut dyn BlockDevice = *device;
            // SAFETY: extends the config borrow to 'static; the caller
            // guarantees the referent outlives the firmware.
            let device: *mut (dyn BlockDevice + 'static) = unsafe { core::mem::transmute(device) };
            registered.push(device);
        }
        log::info!("Registered {} platform block device(s)", registered.len());
    });
}

/// Identity of one storage device across menu, boot and EFI protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageId {
    /// NVMe namespace
    Nvme { controller_id: usize, nsid: u32 },
    /// AHCI/SATA port (index into the controller's active ports)
    Ahci { controller_id: usize, port: usize },
    /// USB mass storage device
    Usb {
        controller_id: usize,
        device_addr: u8,
        attachment_id: NonZeroU64,
    },
    /// SDHCI (SD card / eMMC)
    Sdhci { controller_id: usize },
    /// Virtio block device. Present without the `virtio` feature too, so
    /// consumers that match on it keep compiling under feature unification.
    Virtio { controller_id: usize },
    /// Platform-provided block device (via [`crate::PlatformConfig::block_devices`]).
    Platform { index: usize },
}

impl StorageId {
    /// Get a short description of the device type
    pub fn description(&self) -> &'static str {
        match self {
            StorageId::Nvme { .. } => "NVMe",
            StorageId::Ahci { .. } => "SATA",
            StorageId::Usb { .. } => "USB",
            StorageId::Sdhci { .. } => "SD",
            StorageId::Virtio { .. } => "VirtIO",
            StorageId::Platform { .. } => "Platform",
        }
    }
}

/// A storage device found by [`devices()`].
#[derive(Debug, Clone)]
pub struct StorageDevice {
    /// Device identity used with [`with_disk()`].
    pub id: StorageId,
    /// PCI address of the controller, when the device sits behind one.
    pub pci: Option<PciAddress>,
    /// Geometry and media properties.
    pub info: BlockDeviceInfo,
    /// Attached as external storage: USB, removable media, or a SATA
    /// device on an external or hot-plug capable port.
    pub external: bool,
    /// Short display name for boot menu entries (e.g. "NVMe ns1").
    pub label: String<32>,
}

/// Enumerate every available storage device.
///
/// Order: NVMe namespaces, AHCI ports, USB mass storage, SDHCI cards, virtio
/// disks, then platform-provided devices. USB mass-storage devices are initialized on
/// first sight and stay registered afterwards.
pub fn devices() -> Vec<StorageDevice> {
    let mut devices = Vec::new();
    let mut push = |device: StorageDevice| devices.push(device);

    for controller_id in 0..nvme::controller_count() {
        nvme::with_controller(controller_id, |controller| {
            let pci = controller.pci_address();
            for namespace in controller.namespaces() {
                push(StorageDevice {
                    id: StorageId::Nvme {
                        controller_id,
                        nsid: namespace.nsid,
                    },
                    pci: Some(pci),
                    info: nvme_disk_info(namespace),
                    external: false,
                    label: label(format_args!("NVMe ns{}", namespace.nsid)),
                });
            }
        });
    }

    for controller_id in 0..ahci::controller_count() {
        ahci::with_controller(controller_id, |controller| {
            let pci = controller.pci_address();
            for port in 0..controller.num_active_ports() {
                let Some(port_info) = controller.get_port(port) else {
                    continue;
                };
                push(StorageDevice {
                    id: StorageId::Ahci {
                        controller_id,
                        port,
                    },
                    pci: Some(pci),
                    info: ahci_disk_info(port_info),
                    external: ahci_external(port_info),
                    label: label(format_args!("SATA port {}", port)),
                });
            }
        });
    }

    for (controller_id, device_addr, attachment_id) in usb::mass_storage::attachments() {
        usb::mass_storage::with_device(
            controller_id,
            device_addr,
            attachment_id,
            |device, controller| {
                push(StorageDevice {
                    id: StorageId::Usb {
                        controller_id,
                        device_addr,
                        attachment_id,
                    },
                    pci: Some(controller.pci_address()),
                    info: usb_disk_info(device),
                    external: true,
                    label: label(format_args!("{} USB", controller.controller_type())),
                });
            },
        );
    }

    for controller_id in 0..sdhci::controller_count() {
        sdhci::with_controller(controller_id, |controller| {
            if !controller.is_ready() {
                return;
            }
            let pci = controller.pci_address();
            push(StorageDevice {
                id: StorageId::Sdhci { controller_id },
                pci,
                info: sdhci_disk_info(controller),
                external: controller.removable(),
                label: label(format_args!(
                    "{}",
                    if pci.is_some() { "SD card" } else { "eMMC" }
                )),
            });
        });
    }

    #[cfg(feature = "virtio")]
    for controller_id in 0..virtio::blk::device_count() {
        virtio::blk::with_device(controller_id, |device| {
            push(StorageDevice {
                id: StorageId::Virtio { controller_id },
                pci: Some(device.pci_address()),
                info: virtio_disk_info(device),
                external: false,
                label: label(format_args!("VirtIO disk {}", controller_id)),
            });
        });
    }

    PLATFORM_BLOCK_DEVICES.with_mut(|platform_devices| {
        for (index, &device) in platform_devices.iter().enumerate() {
            // SAFETY: registered devices outlive the firmware and the borrow
            // of the registry serializes access to them.
            let device = unsafe { &*device };
            push(StorageDevice {
                id: StorageId::Platform { index },
                pci: None,
                info: device.info(),
                external: device.info().removable,
                label: label(format_args!("{}", device.name())),
            });
        }
    });

    devices
}

/// Lend the device identified by `id` to `f` as a `&mut dyn BlockDevice`.
///
/// The owning controller stays locked while `f` runs, so `f` must not call
/// into loaded images or access the same controller through another path.
///
/// # Returns
/// The closure's result, or [`BlockError::NoMedia`] when `id` does not
/// resolve to a present device.
pub fn with_disk<R>(
    id: StorageId,
    f: impl FnOnce(&mut dyn BlockDevice) -> R,
) -> Result<R, BlockError> {
    let mut f = Some(f);
    let mut result = None;
    with_disk_dyn(id, &mut |disk| {
        if let Some(f) = f.take() {
            result = Some(f(disk));
        }
    })?;
    result.ok_or(BlockError::NoMedia)
}

#[inline(never)]
fn with_disk_dyn(id: StorageId, f: &mut dyn FnMut(&mut dyn BlockDevice)) -> Result<(), BlockError> {
    match id {
        StorageId::Nvme {
            controller_id,
            nsid,
        } => nvme::with_controller(controller_id, |controller| {
            let namespace = controller.get_namespace(nsid)?;
            let info = nvme_disk_info(namespace);
            f(&mut Disk::new(id, info, NvmeDisk { controller, nsid }));
            Some(())
        }),
        StorageId::Ahci {
            controller_id,
            port,
        } => ahci::with_controller(controller_id, |controller| {
            let port_info = controller.get_port(port)?;
            let info = ahci_disk_info(port_info);
            f(&mut Disk::new(id, info, AhciDisk { controller, port }));
            Some(())
        }),
        StorageId::Usb {
            controller_id,
            device_addr,
            attachment_id,
        } => usb::mass_storage::with_device(
            controller_id,
            device_addr,
            attachment_id,
            |device, controller| {
                let info = usb_disk_info(device);
                f(&mut Disk::new(id, info, UsbDisk { device, controller }));
                Some(())
            },
        ),
        StorageId::Sdhci { controller_id } => sdhci::with_controller(controller_id, |controller| {
            if !controller.is_ready() {
                return None;
            }
            let info = sdhci_disk_info(controller);
            f(&mut Disk::new(id, info, controller));
            Some(())
        }),
        #[cfg(feature = "virtio")]
        StorageId::Virtio { controller_id } => virtio::blk::with_device(controller_id, |device| {
            let info = virtio_disk_info(device);
            f(&mut Disk::new(id, info, device));
            Some(())
        }),
        #[cfg(not(feature = "virtio"))]
        StorageId::Virtio { .. } => None,
        StorageId::Platform { index } => Some(PLATFORM_BLOCK_DEVICES.with_mut(|devices| {
            let &device = devices.get(index)?;
            // SAFETY: registered devices outlive the firmware and the mutable
            // borrow of the registry excludes any other access to them.
            f(unsafe { &mut *device });
            Some(())
        })),
    }
    .flatten()
    .ok_or(BlockError::NoMedia)
}

/// Driver-specific block transfers behind a [`Disk`].
///
/// Parameters are already validated and buffers are trimmed to whole blocks.
trait Driver {
    type Error: core::fmt::Debug + Into<BlockError>;
    fn transfer(&mut self, lba: u64, count: u32, buffer: Transfer<'_>) -> Result<(), Self::Error>;
    fn flush(&mut self) -> Result<(), Self::Error>;
}

struct NvmeDisk<'a> {
    controller: &'a mut nvme::NvmeController,
    nsid: u32,
}

impl Driver for NvmeDisk<'_> {
    type Error = nvme::NvmeError;
    fn transfer(&mut self, lba: u64, count: u32, buffer: Transfer<'_>) -> Result<(), Self::Error> {
        self.controller.transfer(self.nsid, lba, count, buffer)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.controller.flush(self.nsid)
    }
}

struct AhciDisk<'a> {
    controller: &'a mut ahci::AhciController,
    port: usize,
}

impl Driver for AhciDisk<'_> {
    type Error = ahci::AhciError;
    fn transfer(&mut self, lba: u64, count: u32, buffer: Transfer<'_>) -> Result<(), Self::Error> {
        self.controller.transfer(self.port, lba, count, buffer)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.controller.flush(self.port)
    }
}

impl Driver for &mut sdhci::SdhciController {
    type Error = sdhci::SdhciError;
    fn transfer(&mut self, lba: u64, count: u32, buffer: Transfer<'_>) -> Result<(), Self::Error> {
        sdhci::SdhciController::transfer(self, lba, count, buffer)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        // Each write waits for card programming to finish. Caching is disabled.
        Ok(())
    }
}

#[cfg(feature = "virtio")]
impl Driver for &mut virtio::blk::VirtioBlk {
    type Error = virtio::VirtioError;
    fn transfer(&mut self, lba: u64, count: u32, buffer: Transfer<'_>) -> Result<(), Self::Error> {
        virtio::blk::VirtioBlk::transfer(self, lba, count, buffer)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        virtio::blk::VirtioBlk::flush(self)
    }
}

/// A USB mass storage device with the controller it is attached to.
struct UsbDisk<'a> {
    device: &'a mut usb::UsbMassStorage,
    controller: &'a mut dyn usb::UsbController,
}

impl Driver for UsbDisk<'_> {
    type Error = usb::mass_storage::MassStorageError;
    fn transfer(&mut self, lba: u64, count: u32, buffer: Transfer<'_>) -> Result<(), Self::Error> {
        match buffer {
            Transfer::Read(data) => {
                self.device
                    .read_sectors_generic(self.controller, lba, count, data)
            }
            Transfer::Write(data) => {
                self.device
                    .write_sectors_generic(self.controller, lba, count, data)
            }
        }
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.device.synchronize_cache(self.controller)
    }
}

/// A driver device borrowed for one [`with_disk()`] call.
struct Disk<D> {
    id: StorageId,
    info: BlockDeviceInfo,
    driver: D,
}

impl<D: Driver> Disk<D> {
    fn new(id: StorageId, info: BlockDeviceInfo, driver: D) -> Self {
        Self { id, info, driver }
    }

    fn io_failed(&self, op: &str, lba: u64, error: D::Error) -> BlockError {
        log::error!("{:?}: {op} failed at LBA {lba}: {error:?}", self.id);
        error.into()
    }
}

impl<D: Driver> BlockDevice for Disk<D> {
    fn info(&self) -> BlockDeviceInfo {
        self.info
    }

    fn read_blocks(&mut self, lba: u64, count: u32, buffer: &mut [u8]) -> Result<(), BlockError> {
        self.validate_io(lba, count, buffer)?;
        if count == 0 {
            return Ok(());
        }
        let buffer = (count as usize)
            .checked_mul(self.info.block_size as usize)
            .and_then(|len| buffer.get_mut(..len))
            .ok_or(BlockError::InvalidParameter)?;
        self.driver
            .transfer(lba, count, Transfer::Read(buffer))
            .map_err(|e| self.io_failed("read", lba, e))
    }

    fn write_blocks(&mut self, lba: u64, count: u32, buffer: &[u8]) -> Result<(), BlockError> {
        if self.info.read_only {
            return Err(BlockError::WriteProtected);
        }
        self.validate_io(lba, count, buffer)?;
        if count == 0 {
            return Ok(());
        }
        let buffer = (count as usize)
            .checked_mul(self.info.block_size as usize)
            .and_then(|len| buffer.get(..len))
            .ok_or(BlockError::InvalidParameter)?;
        self.driver
            .transfer(lba, count, Transfer::Write(buffer))
            .map_err(|e| self.io_failed("write", lba, e))
    }

    fn flush(&mut self) -> Result<(), BlockError> {
        // Protection may have changed after earlier writes were accepted.
        // Permanently read-only drivers already provide a no-op flush.
        self.driver
            .flush()
            .map_err(|e| self.io_failed("cache flush", 0, e))
    }
}

/// Media description of a fixed disk. Drivers with write support clear
/// `read_only` themselves.
fn fixed_disk_info(num_blocks: u64, block_size: u32) -> BlockDeviceInfo {
    BlockDeviceInfo {
        num_blocks,
        block_size,
        media_id: 0,
        removable: false,
        read_only: true,
    }
}

fn nvme_disk_info(ns: &nvme::NvmeNamespace) -> BlockDeviceInfo {
    BlockDeviceInfo {
        read_only: ns.read_only,
        ..fixed_disk_info(ns.num_blocks, ns.block_size)
    }
}

fn ahci_disk_info(port: &ahci::AhciPort) -> BlockDeviceInfo {
    BlockDeviceInfo {
        removable: port.removable_media(),
        read_only: port.read_only(),
        ..fixed_disk_info(port.sector_count, port.sector_size)
    }
}

/// Media or a drive a user can attach or swap without opening the machine:
/// removable media, an eSATA port, or a hot-plug capable port unless the
/// board says those are internal.
fn ahci_external(port: &ahci::AhciPort) -> bool {
    port.removable_media()
        || port.esata
        || (port.hot_plug && !crate::hooks::internal_hot_plug_sata())
}

/// Whether `id` is external storage, as [`StorageDevice::external`];
/// `None` if it is not present.
pub fn is_external(id: StorageId) -> Option<bool> {
    match id {
        StorageId::Nvme { .. } => Some(false),
        StorageId::Ahci {
            controller_id,
            port,
        } => ahci::with_controller(controller_id, |controller| {
            controller.get_port(port).map(ahci_external)
        })
        .flatten(),
        StorageId::Usb { .. } => Some(true),
        _ => with_disk(id, |disk| disk.info().removable).ok(),
    }
}

fn usb_disk_info(device: &usb::UsbMassStorage) -> BlockDeviceInfo {
    BlockDeviceInfo {
        removable: true,
        read_only: device.read_only,
        ..fixed_disk_info(device.num_blocks, device.block_size)
    }
}

fn sdhci_disk_info(controller: &sdhci::SdhciController) -> BlockDeviceInfo {
    BlockDeviceInfo {
        removable: controller.removable(),
        read_only: controller.read_only(),
        ..fixed_disk_info(controller.num_blocks(), controller.block_size())
    }
}

#[cfg(feature = "virtio")]
fn virtio_disk_info(device: &virtio::blk::VirtioBlk) -> BlockDeviceInfo {
    BlockDeviceInfo {
        read_only: device.read_only(),
        ..fixed_disk_info(device.num_blocks(), device.block_size())
    }
}

/// Format a device label, truncated to the label capacity.
fn label(args: core::fmt::Arguments<'_>) -> String<32> {
    struct Truncating(String<32>);

    impl Write for Truncating {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            s.chars()
                .try_for_each(|c| self.0.push(c))
                .map_err(|_| core::fmt::Error)
        }
    }

    let mut label = Truncating(String::new());
    let _ = label.write_fmt(args);
    label.0
}

impl From<nvme::NvmeError> for BlockError {
    fn from(e: nvme::NvmeError) -> Self {
        match e {
            nvme::NvmeError::InvalidNamespace => BlockError::NoMedia,
            nvme::NvmeError::CommandFailed(0, nvme::NAMESPACE_WRITE_PROTECTED) => {
                BlockError::WriteProtected
            }
            nvme::NvmeError::InvalidParameter => BlockError::InvalidParameter,
            _ => BlockError::DeviceError,
        }
    }
}

impl From<ahci::AhciError> for BlockError {
    fn from(e: ahci::AhciError) -> Self {
        match e {
            ahci::AhciError::NoDevice => BlockError::NoMedia,
            ahci::AhciError::InvalidParameter => BlockError::InvalidParameter,
            _ => BlockError::DeviceError,
        }
    }
}

impl From<usb::mass_storage::MassStorageError> for BlockError {
    fn from(e: usb::mass_storage::MassStorageError) -> Self {
        match e {
            usb::mass_storage::MassStorageError::NotReady => BlockError::NoMedia,
            usb::mass_storage::MassStorageError::InvalidParameter => BlockError::InvalidParameter,
            usb::mass_storage::MassStorageError::WriteProtected => BlockError::WriteProtected,
            _ => BlockError::DeviceError,
        }
    }
}

#[cfg(feature = "virtio")]
impl From<virtio::VirtioError> for BlockError {
    fn from(e: virtio::VirtioError) -> Self {
        match e {
            virtio::VirtioError::NoMedia => BlockError::NoMedia,
            virtio::VirtioError::InvalidParameter => BlockError::InvalidParameter,
            _ => BlockError::DeviceError,
        }
    }
}

impl From<sdhci::SdhciError> for BlockError {
    fn from(e: sdhci::SdhciError) -> Self {
        match e {
            sdhci::SdhciError::NoCard => BlockError::NoMedia,
            sdhci::SdhciError::WriteProtected => BlockError::WriteProtected,
            sdhci::SdhciError::InvalidParameter => BlockError::InvalidParameter,
            sdhci::SdhciError::NotInitialized => BlockError::NoMedia,
            _ => BlockError::DeviceError,
        }
    }
}
