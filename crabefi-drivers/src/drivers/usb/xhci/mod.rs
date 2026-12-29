pub mod bulk;
pub mod commands;
pub mod configure;
pub mod context;
pub mod enumerate;
pub mod init;
pub mod ring;
pub mod slots;
mod speed;
pub mod transfers;

pub use ring::TrbRing;
pub use slots::UsbSlot;

use alloc::boxed::Box;

use crate::barrier;
use crate::dma::DmaCell;
use crate::drivers::mmio::MmioRegion;
use crate::drivers::pci::PciAddress;
use crate::time::wait_for;
use xhci::accessor::Mapper;
use xhci::registers::Registers;
use xhci::ring::trb::event;
use zerocopy::{FromBytes, IntoBytes};

/// Identity mapper for firmware environments where PCI MMIO is already mapped.
#[derive(Clone, Copy, Debug)]
struct IdentityMapper;

impl Mapper for IdentityMapper {
    #[expect(unused_unsafe, reason = "Mapper::map is unsafe by trait contract")]
    unsafe fn map(&mut self, phys_start: usize, _bytes: usize) -> core::num::NonZeroUsize {
        unsafe {
            core::num::NonZeroUsize::new(phys_start).expect("xHCI MMIO address must be non-zero")
        }
    }

    fn unmap(&mut self, _virt_start: usize, _bytes: usize) {}
}

pub(super) type RawTrb = [u32; 4];

#[inline]
pub(super) fn raw_trb_type(raw: &RawTrb) -> u32 {
    (raw[3] >> 10) & 0x3f
}

#[inline]
pub(super) fn raw_completion_code(raw: &RawTrb) -> u32 {
    (raw[2] >> 24) & 0xff
}

#[inline]
pub(super) fn read_event_trb(trb: &[DmaCell<u32>; 4], expected_cycle: bool) -> Option<RawTrb> {
    // The controller publishes event ownership through control dword 3. Do not
    // read the payload until that publication has been observed and ordered.
    let control = trb[3].get();
    if (control & 1 != 0) != expected_cycle {
        return None;
    }

    barrier::dma_read();
    Some([trb[0].get(), trb[1].get(), trb[2].get(), control])
}

/// xHCI MMIO region size (64KB should cover all controllers)
const XHCI_MMIO_SIZE: usize = 0x10000;

/// Controller-owned DMA allocation for xHCI control structures (DCBAA,
/// scratchpads, rings, ERST, and device/input contexts).
///
/// Unlike bare [`crate::dma::DmaBuffer`], dropping a `ControlDma` retains the
/// allocation instead of freeing it automatically so timeout/ambiguous-failure
/// paths never reclaim memory that hardware may still access. Call
/// [`Self::free_confirmed`] only after proving the controller has stopped
/// accessing the structure.
pub(super) struct ControlDma(Option<core::mem::ManuallyDrop<crate::dma::DmaBuffer>>);

impl ControlDma {
    pub(super) fn allocate(
        byte_len: usize,
        mask: crate::dma::DmaMask,
        domain: crate::dma::DmaDomain,
    ) -> Result<Self, XhciError> {
        let buf = crate::dma::DmaBuffer::allocate_in_domain(byte_len, mask, domain)
            .map_err(|_| XhciError::AllocationFailed)?;
        // All xHCI control structures (DCBAA, ERST, TRB rings, Device/Input
        // Contexts, Scratchpad Array) require at least 64-byte device alignment.
        if !buf.dma_address().is_multiple_of(64) {
            return Err(XhciError::AllocationFailed);
        }
        Ok(Self(Some(core::mem::ManuallyDrop::new(buf))))
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |b| b.len())
    }

    #[inline]
    pub(super) fn cpu_address(&self) -> u64 {
        self.0.as_ref().map_or(0, |b| b.cpu_address())
    }

    #[inline]
    pub(super) fn dma_address(&self) -> u64 {
        self.0.as_ref().map_or(0, |b| b.dma_address())
    }

    /// The allocation as cells; empty when there is no allocation.
    #[inline]
    pub(super) fn cells<T: FromBytes + IntoBytes>(&self) -> &[DmaCell<T>] {
        self.0.as_ref().map_or(&[], |b| b.cells())
    }

    #[inline]
    pub(super) fn sync_for_device(
        &self,
        direction: crate::dma::DmaDirection,
    ) -> Result<(), XhciError> {
        if let Some(buf) = &self.0 {
            buf.sync_for_device(0..buf.len(), direction)
                .map_err(|_| XhciError::NotReady)?;
        }
        Ok(())
    }

    #[inline]
    pub(super) fn sync_for_cpu(
        &self,
        direction: crate::dma::DmaDirection,
    ) -> Result<(), XhciError> {
        if let Some(buf) = &self.0 {
            buf.sync_for_cpu(0..buf.len(), direction)
                .map_err(|_| XhciError::NotReady)?;
        }
        Ok(())
    }

    /// Free the underlying DMA allocation after confirming hardware no longer
    /// references it (for example, unpublished rollback or confirmed Disable Slot).
    ///
    /// # Safety
    ///
    /// The controller must no longer read or write this allocation.
    pub(super) unsafe fn free_confirmed(mut self) {
        if let Some(buf) = self.0.take() {
            let _ = core::mem::ManuallyDrop::into_inner(buf);
        }
    }
}

pub struct XhciController {
    pub(super) pci_address: PciAddress,
    #[expect(
        dead_code,
        reason = "retained for protocol/hardware completeness or other features"
    )]
    mmio: MmioRegion,
    registers: Registers<IdentityMapper>,
    hci_version: u16,
    num_ports: u8,
    usb3_protocols: alloc::vec::Vec<speed::Usb3Protocol>,
    page_size: u32,
    /// Context stride (32 or 64 bytes based on HCCPARAMS1.CSZ)
    context_size: u8,
    dcbaa: Option<ControlDma>,
    scratchpad_array: Option<ControlDma>,
    scratchpad_bufs: alloc::vec::Vec<ControlDma>,
    num_scratchpad_bufs: u16,
    cmd_ring: TrbRing,
    erst: Option<ControlDma>,
    event_ring: TrbRing,
    /// Controller-owned EP0 staging, reused after completion or recovery.
    control_buffer: Option<crate::dma::DmaBuffer>,
    /// Slot IDs are 1-based (index 0 is reserved).
    slots: alloc::vec::Vec<Option<Box<UsbSlot>>>,
    /// Enabled slots without a published device context. A value of zero
    /// denotes a root device; other values identify its upstream hub slot.
    pending_parents: alloc::vec::Vec<Option<u8>>,
    interrupt_polls: alloc::vec::Vec<bulk::InterruptPoll>,
}

#[derive(Debug)]
pub enum XhciError {
    NotReady,
    Timeout,
    NoFreeSlots,
    CommandFailed(Result<event::CompletionCode, u8>),
    AllocationFailed,
    DeviceNotFound,
    TransferFailed(Result<event::CompletionCode, u8>),
    InvalidParameter,
    UsbError,
    StallError,
}

impl XhciError {
    /// No command was issued, or Configure Endpoint returned a rejection
    /// specific to the requested endpoints. The previously configured
    /// endpoints are still usable. A lost command completion is not local.
    fn class_rejected(&self) -> bool {
        matches!(
            self,
            Self::InvalidParameter
                | Self::AllocationFailed
                | Self::CommandFailed(Ok(event::CompletionCode::ParameterError
                    | event::CompletionCode::ResourceError
                    | event::CompletionCode::BandwidthError
                    | event::CompletionCode::SecondaryBandwidthError))
        )
    }
}

// SAFETY: XhciController contains DMA buffer pointers managed by the EFI page allocator.
// The MMIO accessors and DMA buffers are:
// 1. Backed by addresses that remain valid for the controller's lifetime
// 2. Properly aligned and DMA-accessible
// 3. Accessed only through the USB controller registry, which serializes access
// The firmware is single-threaded and interrupts are disabled during USB operations.
unsafe impl Send for XhciController {}

// SAFETY: UsbSlot contains raw pointers to device/input contexts allocated via EFI.
// These DMA buffers remain valid for the slot's lifetime and are only accessed
// through the parent XhciController. Single-threaded firmware ensures no races.
unsafe impl Send for UsbSlot {}

fn find_device_slot<T: ?Sized>(
    slots: &[Option<impl core::ops::Deref<Target = T>>],
    mut matches: impl FnMut(&T) -> bool,
) -> Option<u8> {
    slots.iter().enumerate().skip(1).find_map(|(id, slot)| {
        slot.as_deref()
            .filter(|slot| matches(slot))
            .and_then(|_| u8::try_from(id).ok())
    })
}

impl XhciController {
    /// Search the actual slot table, including its highest one-based slot ID.
    pub(super) fn find_slot(&self, matches: impl FnMut(&UsbSlot) -> bool) -> Option<u8> {
        find_device_slot(&self.slots, matches)
    }

    pub fn get_slot(&self, slot_id: u8) -> Option<&UsbSlot> {
        self.slots.get(slot_id as usize).and_then(|s| s.as_deref())
    }

    pub fn get_slot_mut(&mut self, slot_id: u8) -> Option<&mut UsbSlot> {
        self.slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
    }

    pub(super) fn dma_mask(&self) -> crate::dma::DmaMask {
        if self
            .registers
            .capability
            .hccparams1
            .read_volatile()
            .addressing_capability()
        {
            crate::dma::DmaMask::bits64()
        } else {
            crate::dma::DmaMask::bits32()
        }
    }

    pub(super) fn alloc_control_dma(&self, byte_len: usize) -> Result<ControlDma, XhciError> {
        let domain =
            crate::drivers::pci::dma_domain(self.pci_address).ok_or(XhciError::NotReady)?;
        ControlDma::allocate(byte_len, self.dma_mask(), domain)
    }

    pub(super) fn discard_unregistered(mut self) {
        if !self.halt() {
            log::error!("xHCI: halt failed; retaining DMA allocations for unregistered controller");
            core::mem::forget(self);
            return;
        }
        // SAFETY: `self.halt()` confirmed `USBSTS.HCH == 1`, so the controller
        // is stopped and can no longer access any control DMA allocations.
        unsafe {
            if let Some(dcbaa) = self.dcbaa.take() {
                dcbaa.free_confirmed();
            }
            if let Some(sp_array) = self.scratchpad_array.take() {
                sp_array.free_confirmed();
            }
            for buf in self.scratchpad_bufs.drain(..) {
                buf.free_confirmed();
            }
            if let Some(erst) = self.erst.take() {
                erst.free_confirmed();
            }
            core::mem::replace(&mut self.cmd_ring, TrbRing::empty()).free_confirmed();
            core::mem::replace(&mut self.event_ring, TrbRing::empty()).free_confirmed();
            for slot in self.slots.drain(..).flatten() {
                let UsbSlot {
                    device_context,
                    input_context,
                    transfer_rings,
                    ..
                } = *slot;
                device_context.free_confirmed();
                input_context.free_confirmed();
                for ring in transfer_rings.into_iter().flatten() {
                    ring.free_confirmed();
                }
            }
        }
    }

    fn halt(&mut self) -> bool {
        self.registers
            .operational
            .usbcmd
            .update_volatile(|command| {
                command.clear_run_stop();
            });
        wait_for(100, || {
            self.registers
                .operational
                .usbsts
                .read_volatile()
                .hc_halted()
        })
    }

    pub fn cleanup(&mut self) {
        log::debug!("xHCI cleanup: stopping controller");
        if !self.halt() {
            log::error!("xHCI cleanup: halt timed out; cannot reset controller");
            return;
        }

        self.registers
            .operational
            .usbcmd
            .update_volatile(|command| {
                command.set_host_controller_reset();
            });
        wait_for(500, || {
            !self
                .registers
                .operational
                .usbcmd
                .read_volatile()
                .host_controller_reset()
                && !self
                    .registers
                    .operational
                    .usbsts
                    .read_volatile()
                    .controller_not_ready()
        });

        log::debug!("xHCI cleanup complete");
    }
}

pub fn do_control_transfer(
    controller: &mut XhciController,
    slot_id: u8,
    request_type: u8,
    request: u8,
    value: u16,
    index: u16,
    data: Option<&mut [u8]>,
) -> Result<usize, XhciError> {
    controller.control_transfer(slot_id, request_type, request, value, index, data)
}

pub fn do_bulk_transfer(
    controller: &mut XhciController,
    slot_id: u8,
    endpoint: u8,
    is_in: bool,
    data: &mut [u8],
) -> Result<usize, XhciError> {
    controller.bulk_transfer(slot_id, endpoint, is_in, data)
}

pub fn do_interrupt_transfer(
    controller: &mut XhciController,
    slot_id: u8,
    endpoint: u8,
    data: &mut [u8],
) -> Result<usize, XhciError> {
    controller.interrupt_transfer_impl(slot_id, endpoint, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_includes_highest_slot_and_ignores_reserved_zero() {
        const MAX_SLOTS: usize = 255;
        let mut slots: [Option<&str>; MAX_SLOTS + 1] = [None; MAX_SLOTS + 1];
        slots[0] = Some("keyboard");
        assert_eq!(find_device_slot(&slots, |class| class == "keyboard"), None);
        for class in ["keyboard", "mouse", "storage"] {
            slots[MAX_SLOTS] = Some(class);
            assert_eq!(
                find_device_slot(&slots, |value| value == class),
                Some(MAX_SLOTS as u8)
            );
        }
        assert_eq!(find_device_slot(&slots[..MAX_SLOTS], |_| true), None);
        slots[2] = Some("mouse");
        assert_eq!(find_device_slot(&slots, |class| class == "mouse"), Some(2));
    }
}
