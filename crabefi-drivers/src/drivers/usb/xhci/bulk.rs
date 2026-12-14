//! xHCI bulk and interrupt transfers.

use xhci::context::EndpointType;
use xhci::ring::trb::{command, event, transfer};

use super::{TrbRing, XhciError};
use crate::barrier;
use crate::dma::{DmaBuffer, DmaDirection, DmaMask};
use crate::drivers::pci;

const TD_MAX_TRANSFER_SIZE: usize = 0x10000;

/// Offset to a 64 KiB boundary in device (not necessarily CPU) address space.
fn bulk_dma_offset(address: u64) -> usize {
    (address.wrapping_neg() & (TD_MAX_TRANSFER_SIZE as u64 - 1)) as usize
}

/// Lifecycle state of one persistent interrupt-IN poll.
enum PollState {
    /// A TD is queued on hardware and DMA may still touch `bounce`.
    InFlight {
        td: u64,
        bounce: Option<DmaBuffer>,
        offset: usize,
        len: usize,
    },
    /// Hardware posted a Transfer Event for this TD; `bounce` is safe to read or drop.
    Completed {
        raw: super::RawTrb,
        bounce: Option<DmaBuffer>,
        offset: usize,
        len: usize,
    },
    /// Recovery failed or a non-STALL terminal error occurred; never re-submit or re-reset.
    Quarantined {
        len: usize,
        code: Result<event::CompletionCode, u8>,
    },
}

/// Owns the DMA buffer for one endpoint across nonblocking polls.
pub(super) struct InterruptPoll {
    slot: u8,
    dci: u8,
    state: PollState,
}

impl InterruptPoll {
    fn capture(&mut self, raw: super::RawTrb) -> bool {
        let PollState::InFlight {
            td,
            bounce,
            offset,
            len,
        } = &mut self.state
        else {
            return false;
        };
        let pointer = u64::from(raw[0]) | (u64::from(raw[1]) << 32);
        let slot = (raw[3] >> 24) as u8;
        let dci = ((raw[3] >> 16) & 0x1f) as u8;
        if super::raw_trb_type(&raw) == 32 && self.slot == slot && self.dci == dci && *td == pointer
        {
            let bounce = bounce.take();
            let offset = *offset;
            let len = *len;
            self.state = PollState::Completed {
                raw,
                bounce,
                offset,
                len,
            };
            true
        } else {
            false
        }
    }
}

impl Drop for InterruptPoll {
    fn drop(&mut self) {
        if let PollState::InFlight { bounce, .. } = &mut self.state
            && let Some(bounce) = bounce.take()
        {
            // No completion proves that DMA stopped. Preserve the mapping if
            // the controller is dropped without first quiescing this endpoint.
            core::mem::forget(bounce);
        }
    }
}

impl super::XhciController {
    /// Poll a persistent interrupt IN TD without waiting for a NAKing device.
    /// Zero means no report yet, not a completed zero-filled HID report.
    pub(super) fn interrupt_transfer_impl(
        &mut self,
        slot_id: u8,
        endpoint: u8,
        data: &mut [u8],
    ) -> Result<usize, XhciError> {
        if endpoint == 0 || endpoint > 15 || data.len() > TD_MAX_TRANSFER_SIZE {
            return Err(XhciError::InvalidParameter);
        }
        if data.is_empty() {
            return Ok(0);
        }
        self.poll_interrupt_events()?;
        let in_dci = (endpoint as usize * 2) + 1;
        let index = self
            .interrupt_polls
            .iter()
            .position(|poll| poll.slot == slot_id && poll.dci == in_dci as u8);
        let mut transferred = 0;
        let (bounce, offset, len) = if let Some(index) = index {
            match &self.interrupt_polls[index].state {
                PollState::InFlight { len, .. } => {
                    if *len != data.len() {
                        return Err(XhciError::InvalidParameter);
                    }
                    return Ok(0);
                }
                PollState::Quarantined { len, code } => {
                    if *len != data.len() {
                        return Err(XhciError::InvalidParameter);
                    }
                    return Err(XhciError::TransferFailed(*code));
                }
                PollState::Completed { len, .. } => {
                    if *len != data.len() {
                        return Err(XhciError::InvalidParameter);
                    }
                }
            }
            let mut poll = self.interrupt_polls.swap_remove(index);
            let PollState::Completed {
                raw,
                bounce,
                offset,
                len,
            } = core::mem::replace(
                &mut poll.state,
                PollState::Quarantined {
                    len: 0,
                    code: Err(0),
                },
            )
            else {
                unreachable!("checked Completed above");
            };
            // Leave non-STALL failed endpoints quarantined so unplugged devices
            // do not spin or allocate. A STALL on a live HID interrupt endpoint
            // is recoverable via Reset Endpoint + Set TR Dequeue + CLEAR_FEATURE.
            let event =
                event::TransferEvent::try_from(raw).map_err(|_| XhciError::InvalidParameter)?;
            let code = event.completion_code();
            if code == Ok(event::CompletionCode::StallError) {
                if self.reset_endpoint(slot_id, in_dci as u8).is_ok() {
                    return Err(XhciError::StallError);
                }
                // Recovery failed: leak the bounce buffer and quarantine the poll
                // so a later call cannot re-issue Reset Endpoint or DMA into freed memory.
                if let Some(bounce) = bounce {
                    core::mem::forget(bounce);
                }
                poll.state = PollState::Quarantined { len, code };
                self.interrupt_polls.push(poll);
                return Err(XhciError::TransferFailed(code));
            }
            if !matches!(
                code,
                Ok(event::CompletionCode::Success | event::CompletionCode::ShortPacket)
            ) {
                poll.state = PollState::Quarantined { len, code };
                self.interrupt_polls.push(poll);
                return Err(XhciError::TransferFailed(code));
            }
            let bounce = bounce.ok_or(XhciError::NotReady)?;
            bounce
                .sync_for_cpu(0..bounce.len(), DmaDirection::FromDevice)
                .map_err(|_| XhciError::NotReady)?;
            transferred = len.saturating_sub(event.trb_transfer_length() as usize);
            data[..transferred].copy_from_slice(&bounce.as_slice()[offset..offset + transferred]);
            (bounce, offset, len)
        } else {
            let domain = pci::dma_domain(self.pci_address).ok_or(XhciError::NotReady)?;
            let mask = if self
                .registers
                .capability
                .hccparams1
                .read_volatile()
                .addressing_capability()
            {
                DmaMask::bits64()
            } else {
                DmaMask::bits32()
            };
            let bounce =
                DmaBuffer::allocate_in_domain(data.len() + TD_MAX_TRANSFER_SIZE - 1, mask, domain)
                    .map_err(|_| XhciError::AllocationFailed)?;
            let offset = bulk_dma_offset(bounce.dma_address());
            (bounce, offset, data.len())
        };
        bounce
            .sync_for_device(0..bounce.len(), DmaDirection::FromDevice)
            .map_err(|_| XhciError::NotReady)?;
        let td = self.queue_bulk_trb(
            slot_id,
            in_dci,
            true,
            bounce.dma_address() + offset as u64,
            len,
        )?;
        self.interrupt_polls.push(InterruptPoll {
            slot: slot_id,
            dci: in_dci as u8,
            state: PollState::InFlight {
                td,
                bounce: Some(bounce),
                offset,
                len,
            },
        });
        barrier::mmio_write();
        self.ring_doorbell(slot_id, in_dci as u8);
        Ok(transferred)
    }

    /// Route completions even when command or bulk-transfer code owns the ring.
    pub(super) fn capture_interrupt_event(&mut self, raw: super::RawTrb) -> bool {
        self.interrupt_polls
            .iter_mut()
            .any(|poll| poll.capture(raw))
    }

    pub(super) fn clear_interrupt_polls_for_slot(&mut self, slot_id: u8, slot_disabled: bool) {
        let mut idx = 0;
        while idx < self.interrupt_polls.len() {
            if self.interrupt_polls[idx].slot == slot_id {
                let mut poll = self.interrupt_polls.swap_remove(idx);
                if slot_disabled && let PollState::InFlight { bounce, .. } = &mut poll.state {
                    // Disable Slot completion proved the controller stopped
                    // all endpoints on this slot, so the DMA buffer is safe to free.
                    drop(bounce.take());
                }
            } else {
                idx += 1;
            }
        }
    }

    pub(super) fn poll_interrupt_events(&mut self) -> Result<(), XhciError> {
        // Bounded even if hardware keeps publishing events while we poll.
        // Command/bulk operations are synchronous and never overlap this poll.
        for _ in 0..self.event_ring.size {
            let Some(raw) = self.event_ring.poll_event() else {
                break;
            };
            if !self.capture_interrupt_event(raw) {
                match event::Allowed::try_from(raw) {
                    Ok(event::Allowed::PortStatusChange(_)) => {}
                    Ok(event::Allowed::HostController(host)) => {
                        return Err(XhciError::TransferFailed(host.completion_code()));
                    }
                    // Preserve any unrelated completion for its synchronous
                    // waiter rather than silently stealing it from the ring.
                    _ => break,
                }
            }
            self.event_ring.dequeue_idx += 1;
            if self.event_ring.dequeue_idx == self.event_ring.size {
                self.event_ring.dequeue_idx = 0;
                self.event_ring.cycle = !self.event_ring.cycle;
            }
            self.update_erdp();
        }
        Ok(())
    }

    /// Configure bulk endpoints
    pub(super) fn configure_bulk_endpoints(
        &mut self,
        slot_id: u8,
        bulk_in: u8,
        bulk_out: u8,
        in_max_packet: u16,
        out_max_packet: u16,
    ) -> Result<(), XhciError> {
        let slot = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
            .ok_or(XhciError::DeviceNotFound)?;

        let in_dci = (bulk_in as usize * 2) + 1;
        let out_dci = bulk_out as usize * 2;
        if !(1..=15).contains(&bulk_in)
            || !(1..=15).contains(&bulk_out)
            || in_max_packet == 0
            || out_max_packet == 0
            || slot.transfer_rings[in_dci - 1].is_some()
            || slot.transfer_rings[out_dci - 1].is_some()
        {
            return Err(XhciError::InvalidParameter);
        }
        let in_ring_dma = self.alloc_control_dma(4096)?;
        let mut in_ring_guard = super::ring::UnpublishedRing::new(TrbRing::new(in_ring_dma, 256)?);
        let out_ring_dma = self.alloc_control_dma(4096)?;
        let mut out_ring_guard =
            super::ring::UnpublishedRing::new(TrbRing::new(out_ring_dma, 256)?);
        let in_ring_addr = in_ring_guard.dma_base();
        let out_ring_addr = out_ring_guard.dma_base();
        let context_size = self.context_size;

        let slot = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
            .ok_or(XhciError::DeviceNotFound)?;
        slot.sync_device_ctx_for_cpu()?;

        // Set up input context
        let input = slot.input_ctx_ptr();
        let input_dma = slot.input_ctx_dma();
        unsafe {
            core::ptr::write_bytes(input, 0, Self::input_context_len(context_size));
        }

        // Copy slot context from device context
        Self::copy_device_slot_context(input, slot.device_ctx_ptr(), context_size);
        let slot_ctx = Self::input_slot_context(input, context_size);
        slot_ctx.set_context_entries(slot_ctx.context_entries().max(in_dci.max(out_dci) as u8));

        // Set up endpoint contexts
        let control = Self::input_control_context(input, context_size);
        control.set_add_context_flag(0);
        control.set_add_context_flag(in_dci);
        control.set_add_context_flag(out_dci);

        // Bulk IN endpoint
        let in_ep_ctx = Self::input_ep_context(input, context_size, in_dci - 1);
        in_ep_ctx.set_endpoint_type(EndpointType::BulkIn);
        in_ep_ctx.set_max_packet_size(in_max_packet);
        in_ep_ctx.set_max_burst_size(0);
        in_ep_ctx.set_error_count(3);
        in_ep_ctx.set_tr_dequeue_pointer(in_ring_addr);
        in_ep_ctx.set_dequeue_cycle_state();
        in_ep_ctx.set_average_trb_length(in_max_packet);

        // Bulk OUT endpoint
        let out_ep_ctx = Self::input_ep_context(input, context_size, out_dci - 1);
        out_ep_ctx.set_endpoint_type(EndpointType::BulkOut);
        out_ep_ctx.set_max_packet_size(out_max_packet);
        out_ep_ctx.set_max_burst_size(0);
        out_ep_ctx.set_error_count(3);
        out_ep_ctx.set_tr_dequeue_pointer(out_ring_addr);
        out_ep_ctx.set_dequeue_cycle_state();
        out_ep_ctx.set_average_trb_length(out_max_packet);

        slot.sync_input_ctx_for_device()?;

        // Send Configure Endpoint command
        let mut command = command::ConfigureEndpoint::new();
        command
            .set_input_context_pointer(input_dma)
            .set_slot_id(slot_id);

        let in_ring = in_ring_guard.take();
        let out_ring = out_ring_guard.take();
        self.cmd_ring.enqueue(command, false);
        barrier::mmio_write();
        self.ring_doorbell(0, 0);

        let result = self.wait_command_completion();
        if result.as_ref().is_err_and(|error| error.class_rejected()) {
            // SAFETY: controller rejected Configure Endpoint before using the rings.
            unsafe {
                in_ring.free_confirmed();
                out_ring.free_confirmed();
            }
            return result.map(|_| ());
        }
        // Keep DMA reachable for detach if command ownership is uncertain.
        let slot = self
            .get_slot_mut(slot_id)
            .expect("slot lives during synchronous command");
        slot.transfer_rings[in_dci - 1] = Some(in_ring);
        slot.transfer_rings[out_dci - 1] = Some(out_ring);
        result.map(|_| ())
    }

    /// Bulk transfer
    ///
    /// Large requests are submitted as a sequence of independent 64 KiB TDs.
    /// Only one TD is visible to the controller at a time, so a short packet
    /// ends the request before a later TD can consume the following BOT CSW.
    /// A device-aligned bounce window keeps every TRB inside a 64 KiB boundary.
    /// Full TDs remain multiples of every supported bulk max-packet size, unlike
    /// splitting at an arbitrary caller buffer boundary (which can end OUT early
    /// or truncate an IN packet). No chained TRBs or extra ZLPs are needed.
    pub fn bulk_transfer(
        &mut self,
        slot_id: u8,
        ep: u8,
        is_in: bool,
        data: &mut [u8],
    ) -> Result<usize, XhciError> {
        if data.is_empty() {
            return Ok(0);
        }

        let dci = if is_in {
            (ep as usize * 2) + 1
        } else {
            ep as usize * 2
        };

        log::trace!(
            "xHCI: bulk_transfer slot={} ep={} dci={} dir={} len={} addr={:#x}",
            slot_id,
            ep,
            dci,
            if is_in { "IN" } else { "OUT" },
            data.len(),
            data.as_ptr() as u64
        );

        let domain = pci::dma_domain(self.pci_address).ok_or(XhciError::NotReady)?;
        let mask = if self
            .registers
            .capability
            .hccparams1
            .read_volatile()
            .addressing_capability()
        {
            DmaMask::bits64()
        } else {
            DmaMask::bits32()
        };
        // DmaBuffer only guarantees page alignment. Reserve enough padding to
        // align a complete TD in device space, including translated DMA domains.
        let capacity = data.len().min(TD_MAX_TRANSFER_SIZE);
        let mut bounce =
            DmaBuffer::allocate_in_domain(capacity + TD_MAX_TRANSFER_SIZE - 1, mask, domain)
                .map_err(|_| XhciError::AllocationFailed)?;
        let offset = bulk_dma_offset(bounce.dma_address());
        let dma_address = bounce.dma_address() + offset as u64;
        let direction = if is_in {
            DmaDirection::FromDevice
        } else {
            DmaDirection::ToDevice
        };

        let mut transferred_total = 0usize;
        while transferred_total < data.len() {
            let chunk_len = (data.len() - transferred_total).min(TD_MAX_TRANSFER_SIZE);
            let chunk = &mut data[transferred_total..transferred_total + chunk_len];
            if !is_in {
                bounce.as_mut_slice()[offset..offset + chunk_len].copy_from_slice(chunk);
            }
            // Synchronize the whole exclusive allocation: non-coherent DMA
            // ownership cannot safely be handed off for partial cache lines.
            bounce
                .sync_for_device(0..bounce.len(), direction)
                .map_err(|_| XhciError::NotReady)?;
            let td = self.queue_bulk_trb(slot_id, dci, is_in, dma_address, chunk_len)?;

            barrier::mmio_write();
            self.ring_doorbell(slot_id, dci as u8);

            // Error completions halt the endpoint, but recovery must also skip
            // the old TD before a later doorbell can resume it. Release the
            // buffer only after recovery confirms that it is no longer reachable.
            match self.wait_transfer_td(slot_id, dci as u8, td) {
                Ok(residual) => {
                    bounce
                        .sync_for_cpu(0..bounce.len(), direction)
                        .map_err(|_| XhciError::NotReady)?;
                    let transferred = chunk.len().saturating_sub(residual as usize);
                    if is_in {
                        chunk[..transferred]
                            .copy_from_slice(&bounce.as_slice()[offset..offset + transferred]);
                    }
                    transferred_total += transferred;
                    if transferred < chunk.len() {
                        log::trace!(
                            "xHCI: bulk transfer ended on short packet, transferred={}/{}",
                            transferred_total,
                            data.len()
                        );
                        return Ok(transferred_total);
                    }
                }
                Err(
                    error @ (XhciError::Timeout
                    | XhciError::StallError
                    | XhciError::TransferFailed(Ok(
                        event::CompletionCode::BabbleDetectedError
                        | event::CompletionCode::UsbTransactionError,
                    ))),
                ) => {
                    log::debug!(
                        "xHCI: Bulk transfer failed with {:?} on slot={} dci={}, recovering endpoint",
                        error,
                        slot_id,
                        dci
                    );
                    let recovery = if matches!(error, XhciError::Timeout) {
                        self.stop_endpoint(slot_id, dci as u8)
                    } else {
                        self.reset_endpoint(slot_id, dci as u8)
                    };
                    if let Err(recovery) = recovery {
                        log::warn!("xHCI: Failed to recover bulk endpoint: {:?}", recovery);
                        // Stop/Reset may have succeeded while Set TR Dequeue failed.
                        // Keep the old buffer mapped and prevent future doorbells
                        // from restarting the endpoint at that old TD.
                        core::mem::forget(bounce);
                        if let Some(slot) = self
                            .slots
                            .get_mut(slot_id as usize)
                            .and_then(Option::as_mut)
                        {
                            slot.transfer_rings[dci - 1] = None;
                        }
                    } else if let Err(sync) = bounce.sync_for_cpu(0..bounce.len(), direction) {
                        log::warn!("xHCI: Failed to reclaim bulk DMA ownership: {:?}", sync);
                    }
                    return Err(error);
                }
                Err(e) => {
                    // An unrecovered error may leave the controller owning the
                    // TD, so retain the DMA mapping and disable this ring rather
                    // than let a later retry ring the doorbell for stale work.
                    core::mem::forget(bounce);
                    if let Some(slot) = self
                        .slots
                        .get_mut(slot_id as usize)
                        .and_then(Option::as_mut)
                    {
                        slot.transfer_rings[dci - 1] = None;
                    }
                    return Err(e);
                }
            }
        }

        log::trace!(
            "xHCI: bulk transfer complete, transferred={}",
            transferred_total
        );
        Ok(transferred_total)
    }

    /// Queue one independent bulk TD.
    ///
    /// Keeping the TD to one 64 KiB TRB avoids the chained-TRB interactions
    /// that cause BABBLE on some Intel xHCI controllers.
    fn queue_bulk_trb(
        &mut self,
        slot_id: u8,
        dci: usize,
        is_in: bool,
        dma_address: u64,
        len: usize,
    ) -> Result<u64, XhciError> {
        debug_assert!(len <= TD_MAX_TRANSFER_SIZE);
        debug_assert_eq!(dma_address & (TD_MAX_TRANSFER_SIZE as u64 - 1), 0);

        let slot = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
            .ok_or(XhciError::DeviceNotFound)?;

        let ring = slot.transfer_rings[dci - 1]
            .as_mut()
            .ok_or(XhciError::DeviceNotFound)?;

        let mut trb = transfer::Normal::new();
        trb.set_data_buffer_pointer(dma_address)
            .set_trb_transfer_length(len as u32)
            .set_interrupt_on_completion();
        if is_in {
            trb.set_interrupt_on_short_packet();
        }

        let td = ring.enqueue(trb, false);
        log::trace!("xHCI: queued {}B TD", len);
        Ok(td)
    }
}

#[cfg(test)]
mod tests {
    use super::{InterruptPoll, PollState, TD_MAX_TRANSFER_SIZE, bulk_dma_offset};

    #[test]
    fn interrupt_completion_matches_slot_direction_and_td() {
        let mut poll = InterruptPoll {
            slot: 2,
            dci: 3,
            state: PollState::InFlight {
                td: 0x1000,
                bounce: None,
                offset: 0,
                len: 8,
            },
        };
        let completed = [
            0x1000,
            0,
            (13 << 24) | 5,
            (2 << 24) | (3 << 16) | (32 << 10) | 1,
        ];
        for (word, bit) in [(0, 4), (3, 1 << 24), (3, 1 << 16), (3, 1 << 10)] {
            let mut unrelated = completed;
            unrelated[word] ^= bit;
            assert!(!poll.capture(unrelated));
            assert!(matches!(poll.state, PollState::InFlight { .. }));
        }
        assert!(poll.capture(completed));
        assert!(matches!(
            poll.state,
            PollState::Completed { raw, .. } if raw == completed
        ));
    }

    #[test]
    fn bounce_window_fits_all_device_address_alignments() {
        // Include non-page-aligned device addresses: a DMA domain translation
        // need not preserve the CPU allocation's page alignment.
        for low in 0..TD_MAX_TRANSFER_SIZE as u64 {
            let address = 0x1_0000_0000 + low;
            let offset = bulk_dma_offset(address);
            let start = address + offset as u64;
            assert_eq!(start & 0xffff, 0);
            assert!(offset < TD_MAX_TRANSFER_SIZE);
            for len in [13, 31, 512, TD_MAX_TRANSFER_SIZE] {
                assert!(offset + len < len + TD_MAX_TRANSFER_SIZE);
                assert_eq!(start >> 16, (start + len as u64 - 1) >> 16);
            }
        }
        assert_eq!(bulk_dma_offset(0), 0);
        assert_eq!(bulk_dma_offset(0xffff), 1);
    }
}
