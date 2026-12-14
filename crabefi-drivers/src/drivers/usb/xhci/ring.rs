//! xHCI transfer/event ring buffer.

use super::{ControlDma, RawTrb, XhciError, read_event_trb};
use crate::barrier;
use crate::dma::DmaDirection;
use core::ptr;
use xhci::ring::trb::{self, Link};

/// Ring buffer for TRBs
pub struct TrbRing {
    /// Backing DMA allocation (retained across timeouts unless freed explicitly).
    dma: Option<ControlDma>,
    /// CPU-accessible base address of the ring.
    pub(super) base: u64,
    /// Device-visible DMA base address of the ring.
    pub(super) dma_base: u64,
    /// Current enqueue pointer index
    pub(super) enqueue_idx: usize,
    /// Current dequeue pointer index
    pub(super) dequeue_idx: usize,
    /// Number of TRBs in the ring
    pub(super) size: usize,
    /// Current cycle bit
    pub(super) cycle: bool,
}

impl TrbRing {
    /// Create an empty/uninitialized TrbRing (for placeholder use)
    pub(super) const fn empty() -> Self {
        Self {
            dma: None,
            base: 0,
            dma_base: 0,
            enqueue_idx: 0,
            dequeue_idx: 0,
            size: 0,
            cycle: true,
        }
    }

    /// Create a new command/transfer ring with a link TRB at the end.
    pub(super) fn new(dma: ControlDma, size: usize) -> Result<Self, XhciError> {
        if size == 0 {
            // SAFETY: ring was never exposed to hardware.
            unsafe { dma.free_confirmed() };
            return Ok(Self::empty());
        }
        let base = dma.cpu_address();
        let dma_base = dma.dma_address();

        // Initialize all TRBs to 0
        unsafe { core::slice::from_raw_parts_mut(base as *mut u8, size * 16).fill(0) };

        // Set up the upstream Link TRB at the end to wrap around using the
        // device-visible DMA address.
        let mut link = Link::new();
        link.set_ring_segment_pointer(dma_base).set_toggle_cycle();
        let link_addr = (base + ((size - 1) * trb::BYTES) as u64) as *mut RawTrb;
        // SAFETY: the ring allocation contains `size` TRBs.
        unsafe { ptr::write(link_addr, link.into_raw()) };

        if let Err(err) = dma.sync_for_device(DmaDirection::ToDevice) {
            // SAFETY: ring was never exposed to hardware.
            unsafe { dma.free_confirmed() };
            return Err(err);
        }

        Ok(Self {
            dma: Some(dma),
            base,
            dma_base,
            enqueue_idx: 0,
            dequeue_idx: 0,
            size,
            cycle: true,
        })
    }

    /// Create a new event ring (no link TRB, consumer-side cycle tracking).
    pub(super) fn new_event_ring(dma: ControlDma, size: usize) -> Result<Self, XhciError> {
        if size == 0 {
            // SAFETY: ring was never exposed to hardware.
            unsafe { dma.free_confirmed() };
            return Ok(Self::empty());
        }
        let base = dma.cpu_address();
        let dma_base = dma.dma_address();

        // Initialize all TRBs to 0 (cycle bits = 0)
        // Hardware will write with cycle = 1 initially
        unsafe { core::slice::from_raw_parts_mut(base as *mut u8, size * 16).fill(0) };

        // Flush initial zeroed cycle bits to RAM and prepare for device writes.
        if let Err(err) = dma.sync_for_device(DmaDirection::Bidirectional) {
            // SAFETY: ring was never exposed to hardware.
            unsafe { dma.free_confirmed() };
            return Err(err);
        }

        Ok(Self {
            dma: Some(dma),
            base,
            dma_base,
            enqueue_idx: 0,
            dequeue_idx: 0,
            size,
            cycle: true, // Expect cycle = 1 from hardware initially
        })
    }

    /// Free the backing ring allocation after hardware access has stopped.
    ///
    /// # Safety
    ///
    /// Hardware must no longer reference this ring.
    pub(super) unsafe fn free_confirmed(mut self) {
        if let Some(dma) = self.dma.take() {
            // SAFETY: caller confirmed hardware stopped accessing this ring.
            unsafe { dma.free_confirmed() };
        }
    }

    #[inline]
    fn sync_to_device(&self) {
        if let Some(dma) = &self.dma {
            let _ = dma.sync_for_device(DmaDirection::ToDevice);
        }
    }

    /// Device-visible address of the current event-ring dequeue pointer.
    #[inline]
    pub(super) fn current_erdp_dma(&self) -> u64 {
        self.dma_base + (self.dequeue_idx * trb::BYTES) as u64
    }

    /// Synchronize the event ring for CPU access and poll the next event TRB.
    #[inline]
    pub(super) fn poll_event(&self) -> Option<RawTrb> {
        if let Some(dma) = &self.dma {
            let _ = dma.sync_for_cpu(DmaDirection::FromDevice);
        }
        let cpu_addr = self.base + (self.dequeue_idx * trb::BYTES) as u64;
        read_event_trb(cpu_addr, self.cycle)
    }

    /// Enqueue a TRB onto the ring, returning its device-visible DMA address.
    ///
    /// Writes are ordered per the xHCI spec: param and status are written first,
    /// then a write barrier, then control (which contains the cycle bit). This
    /// ensures the HC sees complete TRB data when it checks the cycle bit.
    ///
    /// If `defer_cycle` is true, the TRB is written with an **inverted** cycle bit.
    /// The caller must later call `commit_deferred_trb()` to flip it live. This
    /// implements the "deferred first TRB" technique to prevent the HC from
    /// processing a partially-built multi-TRB TD.
    pub(super) fn enqueue<T: Into<RawTrb>>(&mut self, trb: T, defer_cycle: bool) -> u64 {
        let raw = trb.into();
        let offset = (self.enqueue_idx * trb::BYTES) as u64;
        let cpu_addr = self.base + offset;
        let dma_addr = self.dma_base + offset;
        let entry = cpu_addr as *mut u32;

        let cycle_bit = u32::from(if defer_cycle { !self.cycle } else { self.cycle });

        // Preserve CrabEFI's publication policy: parameter and status first.
        unsafe {
            ptr::write_volatile(
                entry as *mut u64,
                u64::from(raw[0]) | (u64::from(raw[1]) << 32),
            );
            ptr::write_volatile(entry.add(2), raw[2]);
        }
        barrier::dma_write();
        // Publish ownership through the cycle-bearing control dword last.
        unsafe { ptr::write_volatile(entry.add(3), (raw[3] & !1) | cycle_bit) };
        self.sync_to_device();

        self.enqueue_idx += 1;

        if self.enqueue_idx >= self.size - 1 {
            let link_control = (self.base + ((self.size - 1) * trb::BYTES + 12) as u64) as *mut u32;
            barrier::dma_write();
            let control = unsafe { ptr::read_volatile(link_control) };
            unsafe {
                ptr::write_volatile(
                    link_control,
                    if self.cycle {
                        control | 1
                    } else {
                        control & !1
                    },
                )
            };
            barrier::dma_write();
            self.sync_to_device();

            self.enqueue_idx = 0;
            self.cycle = !self.cycle;
        }

        dma_addr
    }

    /// Commit a deferred TRB by flipping its cycle bit to the correct value.
    ///
    /// This is the second half of the "deferred first TRB" technique. After all
    /// TRBs in a TD have been enqueued, call this on the first TRB's DMA address
    /// (returned by `enqueue(..., defer_cycle=true)`) to atomically make the
    /// entire TD visible to the HC.
    ///
    /// The `cycle_at_enqueue` parameter is the ring's cycle state at the time
    /// the deferred TRB was enqueued.
    pub(super) fn commit_deferred_trb(&self, trb_dma_addr: u64, cycle_at_enqueue: bool) {
        let offset = trb_dma_addr - self.dma_base;
        let control_ptr = (self.base + offset + 12) as *mut u32;

        // Ensure the whole TD is visible before publishing its first TRB.
        barrier::dma_write();

        let control = unsafe { ptr::read_volatile(control_ptr) };
        let new_control = if cycle_at_enqueue {
            control | 1
        } else {
            control & !1
        };
        unsafe { ptr::write_volatile(control_ptr, new_control) };
        self.sync_to_device();
    }
}

/// RAII guard for a newly constructed [`TrbRing`] before it is published to
/// hardware. Drops free the backing allocation; call [`Self::take`] once the
/// ring is handed off to a command or controller structure.
pub(super) struct UnpublishedRing(Option<TrbRing>);

impl UnpublishedRing {
    pub(super) const fn new(ring: TrbRing) -> Self {
        Self(Some(ring))
    }

    pub(super) fn dma_base(&self) -> u64 {
        self.0.as_ref().map_or(0, |r| r.dma_base)
    }

    pub(super) fn take(&mut self) -> TrbRing {
        self.0
            .take()
            .expect("unpublished xHCI ring already consumed")
    }
}

impl Drop for UnpublishedRing {
    fn drop(&mut self) {
        if let Some(ring) = self.0.take() {
            // SAFETY: ring was never published to hardware.
            unsafe { ring.free_confirmed() };
        }
    }
}
