//! Virtio block device (Virtio 1.2, section 5.2).

use zerocopy::{FromBytes, IntoBytes};

use super::queue::{Access, Segment, SplitQueue};
use super::{Attached, Negotiated, Notifier, Transport, VirtioError};
use crate::dma::{DmaBuffer, DmaDirection, DmaDomain, DmaMask, PAGE_SIZE_USIZE};
use crate::drivers::RegisterError;
use crate::drivers::block::Transfer;
use crate::drivers::pci::{self, PciAddress, PciDevice};

/// PCI IDs of a block device: modern, then transitional.
pub(crate) static PCI_IDS: [pci::driver::PciDriverMatch; 2] = super::pci_ids(2, 0x1001);

/// Feature bits (section 5.2.3).
mod feature {
    pub const SIZE_MAX: u64 = 1 << 1;
    pub const RO: u64 = 1 << 5;
    pub const BLK_SIZE: u64 = 1 << 6;
    pub const FLUSH: u64 = 1 << 9;
}

/// `virtio_blk_config` offsets (section 5.2.4).
mod config {
    pub const CAPACITY: u32 = 0;
    pub const SIZE_MAX: u32 = 8;
    pub const BLK_SIZE: u32 = 20;
}

/// Request types and status values (section 5.2.6).
const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const S_OK: u8 = 0;
const S_IOERR: u8 = 1;
const S_UNSUPP: u8 = 2;
/// Written before each request, so a device that never writes the status
/// byte cannot report success.
const S_UNSET: u8 = 0xff;

/// Capacity and request sectors are always 512 bytes.
const SECTOR_SIZE: u32 = 512;
/// The status byte sits on its own cache line, away from the header the CPU
/// writes.
const STATUS_OFFSET: usize = 2048;
/// Staging buffer for data, as in the NVMe driver.
const STAGING_BYTES: usize = 256 * 1024;
/// Hosts can stall a request for a while under load.
const REQUEST_TIMEOUT_MS: u64 = 30_000;

#[repr(C)]
#[derive(Clone, Copy, Default, FromBytes, IntoBytes)]
struct RequestHeader {
    kind: u32,
    reserved: u32,
    sector: u64,
}

/// One block request.
enum Request<'a> {
    /// Move whole blocks starting at a 512-byte `sector`.
    Data {
        sector: u64,
        data: Transfer<'a>,
    },
    Flush,
}

/// DMA memory the device knows about once its queue is enabled.
struct Memory {
    queue: SplitQueue,
    /// Request header at offset 0, status byte at [`STATUS_OFFSET`].
    request: DmaBuffer,
    staging: DmaBuffer,
}

/// An initialized virtio block device with `DRIVER_OK` set.
pub struct VirtioBlk {
    pci_address: PciAddress,
    device: Attached<Memory>,
    notifier: Notifier,
    block_size: u32,
    num_blocks: u64,
    writes: Writes,
    /// Largest data transfer in one request, a multiple of the block size.
    max_transfer: usize,
}

/// What the device does with writes (sections 5.2.3 and 5.2.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writes {
    /// `VIRTIO_BLK_F_RO`: the device rejects writes.
    Refused,
    /// No `VIRTIO_BLK_F_FLUSH`: a completed write is durable.
    WriteThrough,
    /// `VIRTIO_BLK_F_FLUSH`: writes reach media only after a flush.
    WriteBack,
}

/// Geometry from the device configuration.
struct Geometry {
    block_size: u32,
    num_blocks: u64,
    max_segment: Option<u32>,
}

fn read_geometry(device: &Negotiated) -> Result<Geometry, VirtioError> {
    let optional = |bit, offset| device.has(bit).then_some(offset);
    let (capacity, size_max, block_size) = device.read_config(|config| {
        let capacity = u64::from(config.read32(config::CAPACITY)?)
            | (u64::from(config.read32(config::CAPACITY + 4)?) << 32);
        let size_max = optional(feature::SIZE_MAX, config::SIZE_MAX)
            .map(|offset| config.read32(offset))
            .transpose()?;
        let block_size = optional(feature::BLK_SIZE, config::BLK_SIZE)
            .map_or(Ok(SECTOR_SIZE), |offset| config.read32(offset))?;
        Ok((capacity, size_max, block_size))
    })?;
    if !block_size.is_power_of_two() || !(SECTOR_SIZE..=64 * 1024).contains(&block_size) {
        return Err(VirtioError::UnsupportedBlockSize(block_size));
    }
    let num_blocks = capacity / u64::from(block_size / SECTOR_SIZE);
    if num_blocks == 0 {
        return Err(VirtioError::NoMedia);
    }
    Ok(Geometry {
        block_size,
        num_blocks,
        max_segment: size_max.filter(|&max| max != 0),
    })
}

fn allocate_memory(
    device: &Negotiated,
    domain: DmaDomain,
    block_size: u32,
) -> Result<Memory, VirtioError> {
    let allocate = |len| {
        DmaBuffer::allocate_in_domain(len, DmaMask::bits64(), domain)
            .map_err(|_| VirtioError::AllocationFailed)
    };
    Ok(Memory {
        queue: SplitQueue::new(device.queue_max_size(0), domain)?,
        request: allocate(STATUS_OFFSET + 1)?,
        staging: allocate(STAGING_BYTES)
            .or_else(|_| allocate(PAGE_SIZE_USIZE.max(block_size as usize)))?,
    })
}

/// Enable decode with bus mastering off and reset the device, so a device
/// left running by an earlier boot stage cannot reach memory. Bus mastering
/// comes on only once the device gets memory, in [`Attached::new`].
async fn reset_without_bus_master(
    dev: &PciDevice,
    transport: &Transport,
) -> Result<(), VirtioError> {
    pci::enable_memory_without_bus_master(dev.address).map_err(|_| VirtioError::ConfigSpace)?;
    // Completions are polled. The ring flag only advises the device.
    pci::disable_intx(dev.address).map_err(|_| VirtioError::ConfigSpace)?;
    transport.reset().await
}

impl VirtioBlk {
    async fn new(dev: &PciDevice) -> Result<Self, VirtioError> {
        let domain = pci::dma_domain(dev.address).ok_or(VirtioError::DmaDomainUnavailable)?;
        let transport = Transport::probe(dev)?;
        reset_without_bus_master(dev, &transport).await?;
        let device = transport
            .negotiate(feature::SIZE_MAX | feature::RO | feature::BLK_SIZE | feature::FLUSH)?;
        let (geometry, memory, max_transfer) = device.prepare(|| {
            device.check_domain(&domain)?;
            let geometry = read_geometry(&device)?;
            let memory = allocate_memory(&device, domain, geometry.block_size)?;
            let block_size = geometry.block_size as usize;
            let limit = geometry.max_segment.map_or(memory.staging.len(), |max| {
                memory.staging.len().min(max as usize)
            });
            let max_transfer = Some(limit / block_size * block_size)
                .filter(|&bytes| bytes != 0)
                .ok_or(VirtioError::UnsupportedBlockSize(geometry.block_size))?;
            Ok((geometry, memory, max_transfer))
        })?;
        let writes = if device.has(feature::RO) {
            Writes::Refused
        } else if device.has(feature::FLUSH) {
            Writes::WriteBack
        } else {
            Writes::WriteThrough
        };

        // From here the device may learn the memory's addresses; dropping
        // `device` on an error resets it before freeing the memory.
        let device = Attached::new(device, dev.address, memory)?;
        let notifier = device.enable_queue(0, |memory| &memory.queue)?;
        device.driver_ok()?;
        log::info!(
            "VirtIO {}: block device, {} blocks of {} bytes, {:?}",
            dev.address,
            geometry.num_blocks,
            geometry.block_size,
            writes,
        );
        Ok(Self {
            pci_address: dev.address,
            device,
            notifier,
            block_size: geometry.block_size,
            num_blocks: geometry.num_blocks,
            writes,
            max_transfer,
        })
    }

    pub fn pci_address(&self) -> PciAddress {
        self.pci_address
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    pub fn read_only(&self) -> bool {
        self.writes == Writes::Refused
    }

    /// Issue one request and wait for it.
    fn request(&mut self, request: Request<'_>) -> Result<(), VirtioError> {
        let transport = &self.device.device.transport;
        let memory = &mut *self.device.memory;
        // Touch no request buffer while the device may still own one.
        let idle = memory.queue.acquire()?;
        if transport.needs_reset() {
            return Err(VirtioError::DeviceFailed);
        }

        let (kind, sector) = match &request {
            Request::Data { sector, data } if data.is_write() => (T_OUT, *sector),
            Request::Data { sector, .. } => (T_IN, *sector),
            Request::Flush => (T_FLUSH, 0),
        };
        memory.request.cells::<RequestHeader>()[0].set(RequestHeader {
            kind: kind.to_le(),
            reserved: 0,
            sector: sector.to_le(),
        });
        memory.request.cells::<u8>()[STATUS_OFFSET].set(S_UNSET);
        let request_len = memory.request.len();
        memory
            .request
            .sync_for_device(0..request_len, DmaDirection::Bidirectional)
            .map_err(|_| VirtioError::DmaError)?;

        let header = Segment {
            address: memory.request.dma_address(),
            len: u32::try_from(size_of::<RequestHeader>()).expect("fixed request header size"),
            access: Access::DeviceReads,
        };
        let status = Segment {
            address: memory.request.dma_address() + STATUS_OFFSET as u64,
            len: 1,
            access: Access::DeviceWrites,
        };
        // The device reports writing the status byte and, for a read, all
        // data before it (section 2.7.8.3).
        let (written, result) = match &request {
            Request::Data { data, .. } => {
                data.prepare(&mut memory.staging)
                    .map_err(|_| VirtioError::DmaError)?;
                let len = u32::try_from(data.len()).map_err(|_| VirtioError::InvalidParameter)?;
                let (access, expected) = if data.is_write() {
                    (Access::DeviceReads, 1)
                } else {
                    (Access::DeviceWrites, len + 1)
                };
                let data = Segment {
                    address: memory.staging.dma_address(),
                    len,
                    access,
                };
                let chain = [header, data, status];
                (
                    expected,
                    Self::post(transport, &self.notifier, idle, &chain),
                )
            }
            Request::Flush => (
                1,
                Self::post(transport, &self.notifier, idle, &[header, status]),
            ),
        };
        let reported = result.inspect_err(|error| {
            log::error!(
                "VirtIO {}: request type {kind} at sector {sector} failed: {error:?}",
                self.pci_address,
            );
        })?;
        memory
            .request
            .sync_for_cpu(0..request_len, DmaDirection::FromDevice)
            .map_err(|_| VirtioError::DmaError)?;
        match memory.request.cells::<u8>()[STATUS_OFFSET].get() {
            // Success must report every byte the device had to write.
            S_OK if reported == written => {}
            S_IOERR => return Err(VirtioError::IoError),
            S_UNSUPP => return Err(VirtioError::Unsupported),
            _ => return Err(VirtioError::MalformedCompletion),
        }
        if let Request::Data { data, .. } = request {
            data.complete(&mut memory.staging)
                .map_err(|_| VirtioError::DmaError)?;
        }
        Ok(())
    }

    fn post(
        transport: &Transport,
        notifier: &Notifier,
        idle: super::queue::Idle<'_>,
        chain: &[Segment],
    ) -> Result<u32, VirtioError> {
        idle.transact(
            chain,
            || transport.notify(notifier),
            || transport.needs_reset(),
            REQUEST_TIMEOUT_MS,
        )
    }

    /// Read or write `count` blocks at `lba`. The caller validated the range
    /// and trimmed the buffer to whole blocks.
    pub(in crate::drivers) fn transfer(
        &mut self,
        lba: u64,
        count: u32,
        buffer: Transfer<'_>,
    ) -> Result<(), VirtioError> {
        let block_size = self.block_size as usize;
        let end = lba
            .checked_add(u64::from(count))
            .ok_or(VirtioError::InvalidParameter)?;
        if count == 0
            || end > self.num_blocks
            || (count as usize).checked_mul(block_size) != Some(buffer.len())
        {
            return Err(VirtioError::InvalidParameter);
        }
        let limit = u32::try_from(self.max_transfer / block_size)
            .map_err(|_| VirtioError::InvalidParameter)?;
        let sectors_per_block = u64::from(self.block_size / SECTOR_SIZE);
        buffer.chunks(lba, block_size, limit, |lba, _, data| {
            self.request(Request::Data {
                sector: lba * sectors_per_block,
                data,
            })
        })
    }

    /// Commit written data. Only a write-back cache needs a flush.
    pub(in crate::drivers) fn flush(&mut self) -> Result<(), VirtioError> {
        match self.writes {
            Writes::WriteBack => self.request(Request::Flush),
            Writes::Refused | Writes::WriteThrough => Ok(()),
        }
    }

    /// Reset the device so it stops all DMA before OS handoff.
    fn shutdown(&mut self) -> Result<(), VirtioError> {
        self.device.memory.queue.stop();
        self.device.quiesce().inspect_err(|error| {
            log::error!(
                "VirtIO {}: reset before handoff failed: {:?}",
                self.pci_address,
                error
            );
        })
    }
}

static DEVICES: crate::drivers::ControllerRegistry<VirtioBlk> =
    crate::drivers::ControllerRegistry::new("VirtIO block");

/// Bring up a virtio block device without publishing it.
pub async fn init_controller(dev: &PciDevice) -> Result<VirtioBlk, VirtioError> {
    VirtioBlk::new(dev).await
}

/// Publish a device from [`init_controller`] for block I/O. Dropping an
/// unpublished device resets it first.
pub fn register_controller(_: PciAddress, device: VirtioBlk) -> Result<(), RegisterError> {
    DEVICES.register(device, drop)
}

/// Reset every virtio block device before OS handoff.
pub fn shutdown() -> Result<(), VirtioError> {
    let mut result = Ok(());
    DEVICES.for_each_mut(|device| {
        if let Err(error) = device.shutdown() {
            result = Err(error);
        }
    });
    if result.is_ok() {
        DEVICES.shutdown_log();
    }
    result
}

/// Access one device while holding the registry lock.
pub fn with_device<R>(index: usize, f: impl FnOnce(&mut VirtioBlk) -> R) -> Option<R> {
    DEVICES.with_mut(index, f)
}

/// Number of registered virtio block devices.
pub fn device_count() -> usize {
    DEVICES.count()
}
