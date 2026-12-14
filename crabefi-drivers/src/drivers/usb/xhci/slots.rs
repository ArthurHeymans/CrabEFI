//! xHCI device slots and addressing.

use super::super::controller::DeviceDescriptor;
use super::{ControlDma, TrbRing, XhciError};
use alloc::alloc::{Layout, alloc};
use alloc::boxed::Box;

use crate::barrier;
use crate::dma::DmaDirection;
use xhci::context::EndpointType;
use xhci::ring::trb::command;

struct SlotBox(*mut UsbSlot);

impl SlotBox {
    fn allocate() -> Result<Self, XhciError> {
        let layout = Layout::new::<UsbSlot>();
        // SAFETY: UsbSlot has nonzero size; alloc returns suitably aligned memory
        // from the same global allocator Box uses.
        let ptr = unsafe { alloc(layout) }.cast::<UsbSlot>();
        if ptr.is_null() {
            return Err(XhciError::AllocationFailed);
        }
        Ok(Self(ptr))
    }

    fn write(self, slot: UsbSlot) -> Box<UsbSlot> {
        let ptr = self.0;
        core::mem::forget(self);
        // SAFETY: the allocation succeeded and can hold one UsbSlot.
        unsafe {
            ptr.write(slot);
            Box::from_raw(ptr)
        }
    }
}

impl Drop for SlotBox {
    fn drop(&mut self) {
        // SAFETY: self.0 was allocated with Layout::new::<UsbSlot>() and never initialized.
        unsafe { alloc::alloc::dealloc(self.0.cast::<u8>(), Layout::new::<UsbSlot>()) };
    }
}

/// Addressing information shared by root and downstream ports.
pub(super) struct SlotRoute {
    pub port: u8,
    pub root_port: u8,
    pub route_string: u32,
    pub parent_hub: Option<(u8, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TransactionTranslator {
    hub_slot: u8,
    port: u8,
}

fn downstream_tt(
    speed: u8,
    hub_speed: u8,
    hub_slot: u8,
    hub_port: u8,
    inherited: Option<TransactionTranslator>,
) -> Option<TransactionTranslator> {
    if !matches!(speed, 1 | 2) {
        None
    } else if hub_speed == 3 {
        Some(TransactionTranslator {
            hub_slot,
            port: hub_port,
        })
    } else {
        // A full-speed hub has no TT: retain its high-speed ancestor's TT,
        // or None when the entire branch runs natively at full/low speed.
        inherited
    }
}

fn ep0_max_packet(speed: u8, is_superspeed: bool) -> u16 {
    if is_superspeed {
        512
    } else {
        match speed {
            1 | 3 => 64, // Full speed is updated from bMaxPacketSize0
            _ => 8,      // Low speed
        }
    }
}

/// Unpublished control DMA allocation; released on drop unless transferred.
pub(super) struct UnpublishedDma(Option<ControlDma>);

impl UnpublishedDma {
    pub(super) fn new(dma: ControlDma) -> Self {
        Self(Some(dma))
    }

    pub(super) fn take(&mut self) -> ControlDma {
        self.0.take().expect("unpublished DMA already taken")
    }
}

impl Drop for UnpublishedDma {
    fn drop(&mut self) {
        if let Some(dma) = self.0.take() {
            // SAFETY: allocation was never exposed to hardware.
            unsafe { dma.free_confirmed() };
        }
    }
}

/// USB device slot
pub struct UsbSlot {
    /// Slot ID
    pub slot_id: u8,
    /// Device context DMA allocation
    pub(super) device_context: ControlDma,
    /// Input context DMA allocation
    pub(super) input_context: ControlDma,
    /// Transfer rings for each endpoint (0 = control, 1-30 = other)
    pub transfer_rings: [Option<TrbRing>; 31],
    /// Device descriptor
    pub device_desc: DeviceDescriptor,
    /// Port number
    pub port: u8,
    /// Controller-local Protocol Speed ID.
    pub speed: u8,
    /// The USB3 protocol, independent of controller-local speed ID numbering.
    pub is_superspeed: bool,
    /// Upstream high-speed hub's TT, inherited through full-speed hubs.
    pub(super) transaction_translator: Option<TransactionTranslator>,
    /// Is this a mass storage device?
    pub is_mass_storage: bool,
    /// Mass storage interface number (for BOT reset recovery)
    pub mass_storage_interface: u8,
    /// Bulk IN endpoint
    pub bulk_in_ep: u8,
    /// Bulk OUT endpoint
    pub bulk_out_ep: u8,
    /// Descriptor max packet size for bulk IN.
    pub bulk_in_max_packet: u16,
    /// Descriptor max packet size for bulk OUT.
    pub bulk_out_max_packet: u16,
    /// Is this a HID keyboard device?
    pub is_hid_keyboard: bool,
    /// Is this a HID mouse device?
    pub is_hid_mouse: bool,
    /// Interrupt IN endpoint for HID keyboard
    pub interrupt_in_ep: u8,
    /// Mouse interrupt IN endpoint
    pub mouse_interrupt_in_ep: u8,
    /// Max packet size for mouse interrupt endpoint
    pub mouse_interrupt_max_packet: u16,
    /// Polling interval for mouse interrupt endpoint (in ms)
    pub mouse_interrupt_interval: u8,
    /// Max packet size for interrupt endpoint
    pub interrupt_max_packet: u16,
    /// Polling interval for interrupt endpoint (in ms)
    pub interrupt_interval: u8,
    /// Is this a hub?
    pub is_hub: bool,
    pub(super) sublinks: Option<super::speed::SublinkSpeeds>,
    /// Route string for this device (xHCI hub topology)
    pub route_string: u32,
    /// Root hub port this device chain starts from
    pub root_port: u8,
    /// Parent hub `(hub_slot_id, hub_port)` if attached behind a hub.
    pub parent_hub: Option<(u8, u8)>,
}

impl UsbSlot {
    #[inline]
    pub(super) fn device_ctx_ptr(&self) -> *mut u8 {
        self.device_context.cpu_address() as *mut u8
    }

    #[inline]
    pub(super) fn input_ctx_ptr(&self) -> *mut u8 {
        self.input_context.cpu_address() as *mut u8
    }

    #[inline]
    pub(super) fn input_ctx_dma(&self) -> u64 {
        self.input_context.dma_address()
    }

    #[inline]
    pub(super) fn sync_device_ctx_for_cpu(&self) -> Result<(), XhciError> {
        self.device_context.sync_for_cpu(DmaDirection::FromDevice)
    }

    #[inline]
    pub(super) fn sync_input_ctx_for_device(&self) -> Result<(), XhciError> {
        self.input_context.sync_for_device(DmaDirection::ToDevice)
    }

    fn with_contexts(
        slot_id: u8,
        speed: u8,
        route: SlotRoute,
        is_superspeed: bool,
        transaction_translator: Option<TransactionTranslator>,
        [device_context, input_context]: [ControlDma; 2],
        transfer_rings: [Option<TrbRing>; 31],
    ) -> Self {
        Self {
            slot_id,
            device_context,
            input_context,
            transfer_rings,
            device_desc: DeviceDescriptor::default(),
            port: route.port,
            speed,
            is_superspeed,
            transaction_translator,
            is_mass_storage: false,
            mass_storage_interface: 0,
            bulk_in_ep: 0,
            bulk_out_ep: 0,
            bulk_in_max_packet: 0,
            bulk_out_max_packet: 0,
            is_hid_keyboard: false,
            is_hid_mouse: false,
            interrupt_in_ep: 0,
            mouse_interrupt_in_ep: 0,
            mouse_interrupt_max_packet: 0,
            mouse_interrupt_interval: 0,
            interrupt_max_packet: 0,
            interrupt_interval: 0,
            is_hub: false,
            sublinks: None,
            route_string: route.route_string,
            root_port: route.root_port,
            parent_hub: route.parent_hub,
        }
    }

    pub(in crate::drivers::usb) fn device_info(&self) -> super::super::controller::DeviceInfo {
        use super::super::controller::{DeviceInfo, UsbSpeed};
        DeviceInfo {
            address: self.slot_id,
            speed: UsbSpeed::from_xhci(self.speed).unwrap_or(UsbSpeed::High),
            vendor_id: self.device_desc.vendor_id,
            product_id: self.device_desc.product_id,
            device_class: self.device_desc.device_class,
            is_mass_storage: self.is_mass_storage,
            mass_storage_interface: self.mass_storage_interface,
            is_hid: self.is_hid_keyboard
                || self.is_hid_mouse
                || self.device_desc.device_class == 0x03,
            is_keyboard: self.is_hid_keyboard,
            is_mouse: self.is_hid_mouse,
            is_hub: self.is_hub,
        }
    }
}

#[cfg(test)]
#[test]
fn interface_class_hub_remains_a_hub_in_device_info() {
    let route = SlotRoute {
        port: 0,
        root_port: 0,
        route_string: 0,
        parent_hub: None,
    };
    let mut slot = UsbSlot::with_contexts(
        1,
        3,
        route,
        false,
        None,
        [ControlDma::empty(), ControlDma::empty()],
        core::array::from_fn(|_| None),
    );
    slot.is_hub = true; // Set by configuration from the interface descriptor.
    assert_eq!(slot.device_desc.device_class, 0);
    assert!(slot.device_info().is_hub);
}

/// Reset is valid only for a halted endpoint. A timed-out transfer can still
/// be running and must be stopped before its dequeue pointer is changed.
fn endpoint_recovery_command(slot_id: u8, dci: u8, timed_out: bool) -> super::RawTrb {
    if timed_out {
        let mut command = command::StopEndpoint::new();
        command.set_slot_id(slot_id).set_endpoint_id(dci);
        command.into_raw()
    } else {
        let mut command = command::ResetEndpoint::new();
        command.set_slot_id(slot_id).set_endpoint_id(dci);
        command.into_raw()
    }
}

impl super::XhciController {
    /// Reset an endpoint after a stall or other error
    ///
    /// This sends a Reset Endpoint command followed by a Set TR Dequeue Pointer
    /// command to recover the endpoint and allow new transfers.
    ///
    /// Based on U-Boot's reset_ep() in xhci-ring.c and xHCI spec section 4.6.8.
    ///
    /// # Arguments
    /// * `slot_id` - The device slot ID
    /// * `dci` - The Device Context Index (endpoint index in xHCI terms)
    ///
    /// # Returns
    /// Ok(()) on success, Err on failure
    pub(super) fn reset_endpoint(&mut self, slot_id: u8, dci: u8) -> Result<(), XhciError> {
        self.recover_endpoint(slot_id, dci, false)
    }

    /// Stop an outstanding timed-out transfer before relinquishing its DMA.
    pub(super) fn stop_endpoint(&mut self, slot_id: u8, dci: u8) -> Result<(), XhciError> {
        self.recover_endpoint(slot_id, dci, true)
    }

    fn recover_endpoint(&mut self, slot_id: u8, dci: u8, timed_out: bool) -> Result<(), XhciError> {
        log::debug!(
            "xHCI: {} endpoint slot={} dci={}",
            if timed_out { "Stopping" } else { "Resetting" },
            slot_id,
            dci
        );
        self.cmd_ring
            .enqueue(endpoint_recovery_command(slot_id, dci, timed_out), false);
        barrier::mmio_write();
        self.ring_doorbell(0, 0);
        // Only successful Stop/Reset completion proves that the old TD is no
        // longer running. Preserve the caller's DMA quarantine on failure.
        self.wait_command_completion()?;
        self.discard_endpoint_transfers(slot_id, dci)
    }

    /// Skip pending TDs while the endpoint is stopped or halted.
    fn discard_endpoint_transfers(&mut self, slot_id: u8, dci: u8) -> Result<(), XhciError> {
        // Step 2: Send Set TR Dequeue Pointer command
        // This updates the endpoint's transfer ring dequeue pointer to match our enqueue pointer,
        // effectively discarding any pending TRBs and allowing new transfers.

        // Get the transfer ring for this endpoint
        let slot = self
            .slots
            .get(slot_id as usize)
            .and_then(|s| s.as_deref())
            .ok_or(XhciError::DeviceNotFound)?;

        let ring = slot.transfer_rings[dci as usize - 1]
            .as_ref()
            .ok_or(XhciError::DeviceNotFound)?;

        // The dequeue pointer should point to the current enqueue position
        // using the device-visible DMA address.
        let dequeue_ptr = ring.dma_base + (ring.enqueue_idx * 16) as u64;
        let dequeue_ptr_with_dcs = dequeue_ptr | if ring.cycle { 1 } else { 0 };

        let mut command = command::SetTrDequeuePointer::new();
        command
            .set_new_tr_dequeue_pointer(dequeue_ptr)
            .set_slot_id(slot_id)
            .set_endpoint_id(dci);
        if ring.cycle {
            command.set_dequeue_cycle_state();
        }

        self.cmd_ring.enqueue(command, false);
        barrier::mmio_write();
        self.ring_doorbell(0, 0);

        // Wait for Set TR Dequeue Pointer completion
        match self.wait_command_completion() {
            Ok(_) => {
                log::debug!(
                    "xHCI: Set TR Dequeue Pointer completed, new dequeue={:#x}",
                    dequeue_ptr_with_dcs
                );
            }
            Err(e) => {
                log::warn!("xHCI: Set TR Dequeue Pointer command failed: {:?}", e);
                return Err(e);
            }
        }

        Ok(())
    }

    /// Enable a slot
    pub(super) fn enable_slot(&mut self) -> Result<u8, XhciError> {
        let cmd_addr = self.cmd_ring.enqueue(command::EnableSlot::new(), false);
        log::debug!(
            "xHCI: Enable Slot TRB at {:#x}, cycle={}, CRCR={:?}",
            cmd_addr,
            self.cmd_ring.cycle,
            self.registers.operational.crcr.read_volatile()
        );

        barrier::mmio_write();
        self.ring_doorbell(0, 0); // Ring host controller doorbell

        // Check USBSTS after ringing doorbell
        let usbsts = self.registers.operational.usbsts.read_volatile();
        log::debug!("xHCI: USBSTS after doorbell: {:?}", usbsts);

        let completion = self.wait_command_completion()?;
        Ok(completion.slot_id())
    }

    /// Address a device
    pub(super) fn address_slot(
        &mut self,
        slot_id: u8,
        speed: u8,
        route: SlotRoute,
    ) -> Result<(), XhciError> {
        // Slot IDs are 1-based indices into `slots` (index 0 is never
        // assigned). Reject anything outside the populated range before
        // allocating contexts or touching the DCBAA.
        if slot_id == 0 || slot_id as usize >= self.slots.len() {
            log::error!("xHCI: slot ID {} outside tracked range", slot_id);
            return Err(XhciError::InvalidParameter);
        }
        // Enable Slot already succeeded; record the route before any fallible
        // allocation so an ancestor disconnect can reclaim the enabled slot.
        self.pending_parents[slot_id as usize] = Some(route.parent_hub.map_or(0, |(hub, _)| hub));
        let is_superspeed = self.is_superspeed_port(route.root_port, speed);
        let transaction_translator =
            if !is_superspeed && let Some((hub_slot, hub_port)) = route.parent_hub {
                let hub = self.get_slot(hub_slot).ok_or(XhciError::DeviceNotFound)?;
                downstream_tt(
                    speed,
                    hub.speed,
                    hub_slot,
                    hub_port,
                    hub.transaction_translator,
                )
            } else {
                None
            };
        let mut device_ctx = UnpublishedDma::new(self.alloc_control_dma(4096)?);
        let mut input_ctx = UnpublishedDma::new(self.alloc_control_dma(4096)?);
        let mut ring_dma = UnpublishedDma::new(self.alloc_control_dma(4096)?);
        let device_ctx_dma_addr = device_ctx.0.as_ref().unwrap().dma_address();
        let input_ctx_cpu = input_ctx.0.as_ref().unwrap().cpu_address();
        let input_ctx_dma_addr = input_ctx.0.as_ref().unwrap().dma_address();
        let transfer_ring_dma_addr = ring_dma.0.as_ref().unwrap().dma_address();

        let input_ptr = input_ctx_cpu as *mut u8;

        // Set up input control context: add slot and EP0.
        let control = Self::input_control_context(input_ptr, self.context_size);
        control.set_add_context_flag(0);
        control.set_add_context_flag(1);

        // Set up slot context
        let slot_ctx = Self::input_slot_context(input_ptr, self.context_size);
        slot_ctx.set_context_entries(1);
        slot_ctx.set_speed(speed);
        slot_ctx.set_root_hub_port_number(route.root_port + 1);
        slot_ctx.set_route_string(route.route_string);
        if let Some(tt) = transaction_translator {
            slot_ctx.set_parent_hub_slot_id(tt.hub_slot);
            slot_ctx.set_parent_port_number(tt.port);
        }

        // All SuperSpeed generations use a 512-byte EP0, including custom PSI IDs.
        let max_packet = ep0_max_packet(speed, is_superspeed);

        let ep0_ctx = Self::input_ep_context(input_ptr, self.context_size, 0);
        ep0_ctx.set_endpoint_type(EndpointType::Control);
        ep0_ctx.set_max_packet_size(max_packet);
        ep0_ctx.set_max_burst_size(0);
        ep0_ctx.set_error_count(3);
        ep0_ctx.set_tr_dequeue_pointer(transfer_ring_dma_addr);
        ep0_ctx.set_dequeue_cycle_state();
        ep0_ctx.set_average_trb_length(8);

        // Prepare device context for hardware writes and publish input context.
        device_ctx
            .0
            .as_ref()
            .unwrap()
            .sync_for_device(DmaDirection::Bidirectional)?;
        input_ctx
            .0
            .as_ref()
            .unwrap()
            .sync_for_device(DmaDirection::ToDevice)?;

        if self.slots.get(slot_id as usize).is_none() {
            return Err(XhciError::NoFreeSlots);
        }

        // Reserve heap storage before moving unpublished DMA allocations out of
        // their RAII guards so OOM frees all three allocations cleanly.
        let slot_box = SlotBox::allocate()?;

        // Set up transfer ring
        let ring = TrbRing::new(ring_dma.take(), 256)?;

        // Track ownership before exposing any pages to the controller.
        // Failed Address Device commands are rolled back by the port task.
        // Store slot info
        let mut transfer_rings: [Option<TrbRing>; 31] = core::array::from_fn(|_| None);
        transfer_rings[0] = Some(ring);

        let slot_entry = self
            .slots
            .get_mut(slot_id as usize)
            .ok_or(XhciError::NoFreeSlots)?;
        *slot_entry = Some(slot_box.write(UsbSlot::with_contexts(
            slot_id,
            speed,
            route,
            is_superspeed,
            transaction_translator,
            [device_ctx.take(), input_ctx.take()],
            transfer_rings,
        )));
        self.pending_parents[slot_id as usize] = None;

        // SAFETY: the slot index is checked above and DCBAA is controller-owned.
        let dcbaa = self.dcbaa.as_ref().ok_or(XhciError::NotReady)?;
        unsafe {
            core::ptr::write_volatile(
                (dcbaa.cpu_address() as *mut u64).add(slot_id as usize),
                device_ctx_dma_addr,
            )
        };
        dcbaa.sync_for_device(DmaDirection::ToDevice)?;
        let mut command = command::AddressDevice::new();
        command
            .set_input_context_pointer(input_ctx_dma_addr)
            .set_slot_id(slot_id);
        self.cmd_ring.enqueue(command, false);
        barrier::mmio_write();
        self.ring_doorbell(0, 0);
        self.wait_command_completion()?;
        Ok(())
    }

    /// Disable a slot before releasing DMA memory. The port task removes
    /// downstream children first, yielding between Disable Slot commands.
    pub(super) fn detach_slot(&mut self, slot_id: u8) {
        if slot_id == 0 || usize::from(slot_id) >= self.slots.len() {
            return;
        }

        log::info!("xHCI: Detaching slot {}", slot_id);

        let mut command = command::DisableSlot::new();
        command.set_slot_id(slot_id);
        self.cmd_ring.enqueue(command, false);
        barrier::mmio_write();
        self.ring_doorbell(0, 0);
        let disabled = self.wait_command_completion().is_ok();
        let was_pending = self.pending_parents[slot_id as usize].take().is_some();
        if !disabled && was_pending {
            log::warn!("xHCI: Disable Slot {slot_id} failed for an unaddressed device");
        }

        self.clear_interrupt_polls_for_slot(slot_id, disabled);

        if let Some(entry) = self.slots.get_mut(slot_id as usize)
            && let Some(slot) = entry.take()
        {
            if disabled {
                // SAFETY: slot_id is within the DCBAA. The slot owns these
                // one-page allocations, and Disable Slot stopped DMA to them.
                if let Some(dcbaa) = &self.dcbaa {
                    unsafe {
                        core::ptr::write_volatile(
                            (dcbaa.cpu_address() as *mut u64).add(slot_id as usize),
                            0,
                        );
                    }
                    let _ = dcbaa.sync_for_device(DmaDirection::ToDevice);
                }
                let UsbSlot {
                    device_context,
                    input_context,
                    transfer_rings,
                    ..
                } = *slot;
                unsafe {
                    device_context.free_confirmed();
                    input_context.free_confirmed();
                    for ring in transfer_rings.into_iter().flatten() {
                        ring.free_confirmed();
                    }
                }
            } else {
                log::warn!(
                    "xHCI: Disable Slot {} failed; retaining slot DMA pages",
                    slot_id
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{TransactionTranslator, downstream_tt, endpoint_recovery_command, ep0_max_packet};
    use xhci::ring::trb::command;

    #[test]
    fn superspeed_ep0_does_not_depend_on_the_protocol_speed_id() {
        for id in [1, 4, 5, 6, 7, 8] {
            assert_eq!(ep0_max_packet(id, true), 512);
        }
        assert_eq!(ep0_max_packet(1, false), 64);
        assert_eq!(ep0_max_packet(2, false), 8);
        assert_eq!(ep0_max_packet(3, false), 64);
    }

    #[test]
    fn nested_full_speed_hubs_keep_the_high_speed_ancestors_tt() {
        let tt = Some(TransactionTranslator {
            hub_slot: 3,
            port: 7,
        });
        let full_speed_hub = downstream_tt(1, 3, 3, 7, None);
        assert_eq!(full_speed_hub, tt);
        let nested_hub = downstream_tt(1, 1, 4, 2, full_speed_hub);
        assert_eq!(nested_hub, tt);
        assert_eq!(downstream_tt(2, 1, 5, 6, nested_hub), tt);
        assert_eq!(downstream_tt(1, 1, 4, 2, None), None);
        assert_eq!(downstream_tt(3, 3, 3, 7, None), None);
        assert_eq!(downstream_tt(4, 4, 3, 7, None), None);
    }

    #[test]
    fn timed_out_endpoint_is_stopped_not_reset() {
        let stopped =
            command::StopEndpoint::try_from(endpoint_recovery_command(7, 3, true)).unwrap();
        assert_eq!(stopped.slot_id(), 7);
        assert_eq!(stopped.endpoint_id(), 3);
        let reset =
            command::ResetEndpoint::try_from(endpoint_recovery_command(7, 3, false)).unwrap();
        assert_eq!(reset.slot_id(), 7);
        assert_eq!(reset.endpoint_id(), 3);
    }
}
