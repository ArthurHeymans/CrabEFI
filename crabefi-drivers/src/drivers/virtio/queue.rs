//! Split virtqueue (Virtio 1.2, section 2.7) with one request in flight.
//!
//! Every request is a single descriptor chain starting at descriptor 0, so
//! the only valid used-ring entry is head 0 advancing the index by one.
//!
//! The driver area (descriptor table and available ring) and the device area
//! (used ring) live in separate DMA buffers, so CPU writes and device writes
//! never share a cache line on non-coherent platforms.

use zerocopy::{FromBytes, IntoBytes};

use super::VirtioError;
use crate::dma::{DmaBuffer, DmaCell, DmaDirection, DmaDomain, DmaMask};
use crate::time::Timeout;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
/// Ask the device not to interrupt: completions are polled.
const AVAIL_F_NO_INTERRUPT: u16 = 1;

/// Queue size the driver sets up. One request needs at most three
/// descriptors, and split queue sizes are powers of two.
const SIZE: u16 = 4;

#[repr(C)]
#[derive(Clone, Copy, Default, FromBytes, IntoBytes)]
struct Descriptor {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

/// Who may write a request buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    DeviceReads,
    DeviceWrites,
}

/// One buffer of a request, as the device sees it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Segment {
    /// Device-visible address.
    pub address: u64,
    pub len: u32,
    pub access: Access,
}

/// Who owns the request buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// The device holds no request; the driver may write request buffers.
    Idle,
    /// A request timed out or completed malformed. The device may still
    /// access its buffers until a completion arrives or it is reset.
    Stuck,
    /// The device was reset for OS handoff.
    Stopped,
}

pub(super) struct SplitQueue {
    /// Descriptor table followed by the available ring.
    driver_area: DmaBuffer,
    /// Used ring.
    device_area: DmaBuffer,
    /// Available index of the last posted request. When idle, the device
    /// has returned every request, so the used index equals it.
    posted: u16,
    state: State,
}

/// A queue whose device holds no request buffer, from
/// [`SplitQueue::acquire`]. Posting a request consumes it.
pub(super) struct Idle<'a>(&'a mut SplitQueue);

impl SplitQueue {
    /// Allocate a queue for a device that allows up to `max_size` entries.
    pub fn new(max_size: u16, domain: DmaDomain) -> Result<Self, VirtioError> {
        if max_size < SIZE {
            return Err(VirtioError::QueueUnavailable);
        }
        let entries = usize::from(SIZE);
        // Descriptors, then avail flags, idx, ring and used_event.
        let driver_len = 16 * entries + 2 * (3 + entries);
        // Used flags and idx, ring of {id, len}, avail_event.
        let device_len = 4 + 8 * entries + 2;
        let allocate = |len| {
            DmaBuffer::allocate_in_domain(len, DmaMask::bits64(), domain)
                .map_err(|_| VirtioError::AllocationFailed)
        };
        let queue = Self {
            driver_area: allocate(driver_len)?,
            device_area: allocate(device_len)?,
            posted: 0,
            state: State::Idle,
        };
        // Page-aligned memory can still land misaligned after a domain's
        // translation (section 2.7: 16-byte descriptor table, 4-byte used ring).
        if queue.descriptor_address() % 16 != 0 || queue.device_address() % 4 != 0 {
            return Err(VirtioError::DmaDomainUnavailable);
        }
        queue.avail()[0].set(AVAIL_F_NO_INTERRUPT.to_le());
        queue
            .driver_area
            .sync_for_device(0..driver_len, DmaDirection::ToDevice)
            .map_err(|_| VirtioError::DmaError)?;
        // Clean the zeroed used ring too, so an invalidate cannot drop it.
        queue
            .device_area
            .sync_for_device(0..device_len, DmaDirection::Bidirectional)
            .map_err(|_| VirtioError::DmaError)?;
        Ok(queue)
    }

    pub fn size(&self) -> u16 {
        SIZE
    }

    pub fn descriptor_address(&self) -> u64 {
        self.driver_area.dma_address()
    }

    pub fn driver_address(&self) -> u64 {
        self.driver_area.dma_address() + 16 * u64::from(SIZE)
    }

    pub fn device_address(&self) -> u64 {
        self.device_area.dma_address()
    }

    fn descriptors(&self) -> &[DmaCell<Descriptor>] {
        &self.driver_area.cells()[..usize::from(SIZE)]
    }

    /// Available ring as `u16` cells: flags, idx, ring entries.
    fn avail(&self) -> &[DmaCell<u16>] {
        &self.driver_area.cells()[8 * usize::from(SIZE)..]
    }

    /// Confirm the device holds no request before the driver writes request
    /// buffers. A stuck queue recovers when the late completion arrives.
    pub fn acquire(&mut self) -> Result<Idle<'_>, VirtioError> {
        match self.state {
            State::Idle => {}
            State::Stopped => return Err(VirtioError::Stopped),
            State::Stuck => match self.poll() {
                Ok(Some(_)) => self.state = State::Idle,
                _ => return Err(VirtioError::Quarantined),
            },
        }
        Ok(Idle(self))
    }

    /// The device was reset, so it holds nothing and is never used again.
    pub fn stop(&mut self) {
        self.state = State::Stopped;
    }

    /// Return the posted request's completion if the device published it.
    fn poll(&mut self) -> Result<Option<u32>, VirtioError> {
        let len = self.device_area.len();
        let sync = |area: &DmaBuffer| {
            area.sync_for_cpu(0..len, DmaDirection::FromDevice)
                .map_err(|_| VirtioError::DmaError)
        };
        sync(&self.device_area)?;
        let used_idx = u16::from_le(self.device_area.cells::<u16>()[1].get());
        if used_idx == self.posted.wrapping_sub(1) {
            return Ok(None);
        }
        if used_idx != self.posted {
            return Err(VirtioError::MalformedCompletion);
        }
        // The entry may sit on another cache line, fetched before the index
        // was published; read it only after a fresh invalidate.
        sync(&self.device_area)?;
        let element = 1 + 2 * usize::from(self.posted.wrapping_sub(1) % SIZE);
        let words = self.device_area.cells::<u32>();
        let id = u32::from_le(words[element].get());
        let written = u32::from_le(words[element + 1].get());
        if id != 0 {
            return Err(VirtioError::MalformedCompletion);
        }
        Ok(Some(written))
    }
}

impl Idle<'_> {
    /// Post `chain`, ring the device with `notify` and wait for the
    /// completion. Returns the number of bytes the device reports writing.
    /// `device_failed` is checked while waiting and once more after the
    /// completion. On an error after posting, the device may still own the
    /// buffers, so the queue stays stuck.
    pub fn transact(
        self,
        chain: &[Segment],
        notify: impl FnOnce(),
        device_failed: impl Fn() -> bool,
        timeout_ms: u64,
    ) -> Result<u32, VirtioError> {
        let descriptors = self.0.descriptors();
        if chain.is_empty() || chain.len() > descriptors.len() {
            return Err(VirtioError::InvalidParameter);
        }
        for ((descriptor, segment), next) in descriptors.iter().zip(chain).zip(1..=SIZE) {
            let (mut flags, next) = if usize::from(next) < chain.len() {
                (DESC_F_NEXT, next)
            } else {
                (0, 0)
            };
            if segment.access == Access::DeviceWrites {
                flags |= DESC_F_WRITE;
            }
            descriptor.set(Descriptor {
                addr: segment.address.to_le(),
                len: segment.len.to_le(),
                flags: flags.to_le(),
                next: next.to_le(),
            });
        }
        self.0.avail()[2 + usize::from(self.0.posted % SIZE)].set(0);
        let len = self.0.driver_area.len();
        // The device must see the chain before the index that publishes it.
        self.0
            .driver_area
            .sync_for_device(0..len, DmaDirection::ToDevice)
            .map_err(|_| VirtioError::DmaError)?;
        self.0.posted = self.0.posted.wrapping_add(1);
        self.0.avail()[1].set(self.0.posted.to_le());
        self.0.state = State::Stuck;
        self.0
            .driver_area
            .sync_for_device(0..len, DmaDirection::ToDevice)
            .map_err(|_| VirtioError::DmaError)?;
        notify();

        let timeout = Timeout::from_ms(timeout_ms);
        loop {
            let completed = self.0.poll()?;
            // A device that asked for a reset may have completed wrongly.
            if device_failed() {
                return Err(VirtioError::DeviceFailed);
            }
            if let Some(written) = completed {
                self.0.state = State::Idle;
                return Ok(written);
            }
            if timeout.is_expired() {
                return Err(VirtioError::Timeout);
            }
            core::hint::spin_loop();
        }
    }
}
