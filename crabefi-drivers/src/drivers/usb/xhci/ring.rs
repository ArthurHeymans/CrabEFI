//! xHCI transfer/event ring buffer.

use super::{ControlDma, RawTrb, TRB_CONTROL, XhciError, read_event_trb};
use crate::barrier;
use crate::dma::{DmaCell, DmaDirection};
use core::ptr;
use xhci::ring::trb::{self, Link};

/// Ring buffer for TRBs
pub struct TrbRing {
    /// Backing DMA allocation (retained across timeouts unless freed explicitly).
    dma: Option<ControlDma>,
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

    /// The four dwords of TRB `idx`: parameter low and high, status, control.
    #[inline]
    pub(super) fn trb(&self, idx: usize) -> &[DmaCell<u32>; 4] {
        self.dma
            .as_ref()
            .map_or(&[][..], ControlDma::cells::<RawTrb>)[idx]
            .as_array_of_cells()
    }

    /// The 64-bit parameter of TRB `idx` as one cell.
    #[inline]
    fn trb_parameter(&self, idx: usize) -> &DmaCell<u64> {
        &self.dma.as_ref().map_or(&[][..], ControlDma::cells::<u64>)[2 * idx]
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
        read_event_trb(self.trb(self.dequeue_idx), self.cycle)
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
        let idx = self.enqueue_idx;
        let dma_addr = self.dma_base + (idx * trb::BYTES) as u64;
        let entry = self.trb(idx);

        let cycle_bit = u32::from(if defer_cycle { !self.cycle } else { self.cycle });

        // Preserve CrabEFI's publication policy: parameter and status first.
        self.trb_parameter(idx)
            .set(u64::from(raw[0]) | (u64::from(raw[1]) << 32));
        entry[2].set(raw[2]);
        barrier::dma_write();
        // Publish ownership through the cycle-bearing control dword last.
        entry[3].set(TRB_CONTROL::CYCLE.val(cycle_bit).modify(raw[3]));
        self.sync_to_device();

        self.enqueue_idx += 1;

        if self.enqueue_idx >= self.size - 1 {
            let link_control = &self.trb(self.size - 1)[3];
            barrier::dma_write();
            let control = link_control.get();
            link_control.set(if self.cycle {
                control | 1
            } else {
                control & !1
            });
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
        let idx = usize::try_from((trb_dma_addr - self.dma_base) / trb::BYTES as u64)
            .expect("TRB index belongs to this ring");
        let control_cell = &self.trb(idx)[3];

        // Ensure the whole TD is visible before publishing its first TRB.
        barrier::dma_write();

        let control = control_cell.get();
        let new_control = if cycle_at_enqueue {
            control | 1
        } else {
            control & !1
        };
        control_cell.set(new_control);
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
