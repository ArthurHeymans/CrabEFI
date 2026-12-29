//! xHCI endpoint configuration by device class.

use super::super::controller::ConfigurationInfo;
use super::{TrbRing, XhciError};
use crate::barrier;
use xhci::context::EndpointType;
use xhci::ring::trb::command;

/// xHCI schedules in powers of two microframes. Never poll less frequently
/// than the LS/FS descriptor requests; HS/SS bInterval is already exponent + 1.
fn hid_interval(speed: u8, interval: u8) -> u8 {
    if speed >= 3 {
        interval.clamp(1, 16) - 1
    } else {
        u8::try_from((u16::from(interval.max(1)) * 8).ilog2()).expect("u16 log2 fits in u8")
    }
}

#[cfg(test)]
mod tests {
    use super::hid_interval;

    #[test]
    fn interrupt_intervals_respect_usb_periods() {
        assert_eq!(hid_interval(1, 1), 3);
        assert_eq!(hid_interval(2, 10), 6); // 8 ms, not 16 ms
        assert_eq!(hid_interval(1, 255), 10);
        assert_eq!(hid_interval(3, 1), 0);
        assert_eq!(hid_interval(3, 4), 3);
        assert_eq!(hid_interval(4, 16), 15);
    }
}

impl super::XhciController {
    /// Configure a mass storage device
    ///
    /// Uses the shared parse_configuration_checked() infrastructure from controller.rs
    pub(super) fn configure_mass_storage(
        &mut self,
        slot_id: u8,
        config_info: &ConfigurationInfo,
    ) -> Result<(), XhciError> {
        // Find mass storage interface
        let mut bulk_in = 0u8;
        let mut bulk_out = 0u8;
        let mut bulk_in_max_packet = 0u16;
        let mut bulk_out_max_packet = 0u16;
        let mut ms_interface_number = 0u8;
        let mut found = false;

        for iface in &config_info.interfaces[..config_info.num_interfaces] {
            if iface.is_mass_storage() {
                log::info!(
                    "  Found USB Mass Storage interface {}",
                    iface.interface_number
                );
                ms_interface_number = iface.interface_number;

                if let Some(ep) = iface.find_bulk_in() {
                    bulk_in = ep.number;
                    bulk_in_max_packet = ep.max_packet_size;
                    log::debug!(
                        "    Bulk IN EP: {} max_packet: {}",
                        bulk_in,
                        bulk_in_max_packet
                    );
                }
                if let Some(ep) = iface.find_bulk_out() {
                    bulk_out = ep.number;
                    bulk_out_max_packet = ep.max_packet_size;
                    log::debug!(
                        "    Bulk OUT EP: {} max_packet: {}",
                        bulk_out,
                        ep.max_packet_size
                    );
                }
                found = true;
                break;
            }
        }

        if !found || bulk_in == 0 || bulk_out == 0 {
            return Err(XhciError::InvalidParameter);
        }

        // Configure endpoints
        self.configure_bulk_endpoints(
            slot_id,
            bulk_in,
            bulk_out,
            bulk_in_max_packet,
            bulk_out_max_packet,
        )?;

        // Update slot info
        if let Some(slot) = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
        {
            slot.is_mass_storage = true;
            slot.mass_storage_interface = ms_interface_number;
            slot.bulk_in_ep = bulk_in;
            slot.bulk_out_ep = bulk_out;
            slot.bulk_in_max_packet = bulk_in_max_packet;
            slot.bulk_out_max_packet = bulk_out_max_packet;
        }

        log::info!("USB Mass Storage device configured on slot {}", slot_id);
        Ok(())
    }

    /// Configure a HID keyboard device
    ///
    /// Uses the shared parse_configuration_checked() infrastructure from controller.rs
    pub(super) fn configure_hid_keyboard(
        &mut self,
        slot_id: u8,
        config_info: &ConfigurationInfo,
    ) -> Result<(), XhciError> {
        // Find HID keyboard interface
        let mut interrupt_in = 0u8;
        let mut interrupt_max_packet = 0u16;
        let mut interrupt_interval = 0u8;
        let mut found = false;

        for iface in &config_info.interfaces[..config_info.num_interfaces] {
            if iface.is_hid_keyboard() {
                log::info!(
                    "  Found USB HID Keyboard interface {}",
                    iface.interface_number
                );

                if let Some(ep) = iface.find_interrupt_in() {
                    interrupt_in = ep.number;
                    interrupt_max_packet = ep.max_packet_size;
                    interrupt_interval = ep.interval;
                    log::debug!(
                        "    Interrupt IN EP: {} max_packet: {} interval: {}",
                        interrupt_in,
                        interrupt_max_packet,
                        interrupt_interval
                    );
                }
                found = true;
                break;
            }
        }

        if !found || interrupt_in == 0 {
            return Err(XhciError::InvalidParameter);
        }

        self.configure_hid_interrupt_endpoint(
            slot_id,
            interrupt_in,
            interrupt_max_packet,
            interrupt_interval,
        )?;

        // Update slot info after configuring the interrupt pipe.
        if let Some(slot) = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
        {
            slot.is_hid_keyboard = true;
            slot.interrupt_in_ep = interrupt_in;
            slot.interrupt_max_packet = interrupt_max_packet;
            slot.interrupt_interval = interrupt_interval;
        }

        log::info!("USB HID Keyboard configured on slot {}", slot_id);
        Ok(())
    }

    /// Configure a HID mouse device.
    ///
    /// Configure the interrupt pipe, shared with HID keyboards.
    pub(super) fn configure_hid_mouse(
        &mut self,
        slot_id: u8,
        config_info: &ConfigurationInfo,
    ) -> Result<(), XhciError> {
        let mut interrupt_in = 0u8;
        let mut interrupt_max_packet = 0u16;
        let mut interrupt_interval = 0u8;
        let mut found = false;

        for iface in &config_info.interfaces[..config_info.num_interfaces] {
            if iface.is_hid_mouse() {
                log::info!("  Found USB HID Mouse interface {}", iface.interface_number);

                if let Some(ep) = iface.find_interrupt_in() {
                    interrupt_in = ep.number;
                    interrupt_max_packet = ep.max_packet_size;
                    interrupt_interval = ep.interval;
                }
                found = true;
                break;
            }
        }

        if !found || interrupt_in == 0 {
            return Err(XhciError::InvalidParameter);
        }

        self.configure_hid_interrupt_endpoint(
            slot_id,
            interrupt_in,
            interrupt_max_packet,
            interrupt_interval,
        )?;
        if let Some(slot) = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(Option::as_mut)
        {
            slot.is_hid_mouse = true;
            slot.mouse_interrupt_in_ep = interrupt_in;
            slot.mouse_interrupt_max_packet = interrupt_max_packet;
            slot.mouse_interrupt_interval = interrupt_interval;
        }
        Ok(())
    }

    fn configure_hid_interrupt_endpoint(
        &mut self,
        slot_id: u8,
        interrupt_in: u8,
        interrupt_max_packet: u16,
        interrupt_interval: u8,
    ) -> Result<(), XhciError> {
        if interrupt_in == 0 || interrupt_in > 15 || interrupt_max_packet == 0 {
            return Err(XhciError::InvalidParameter);
        }
        // ── Configure the interrupt IN endpoint on the xHC ──
        //
        // Allocate a transfer ring and tell the controller about the endpoint
        // via Configure Endpoint.  This is required for interrupt IN transfers
        // (many mice stall GET_REPORT so we must use the interrupt pipe).
        let in_dci = interrupt_in * 2 + 1; // Interrupt IN → odd DCI

        let context_size = self.context_size;
        let slot = self.get_slot(slot_id).ok_or(XhciError::DeviceNotFound)?;
        let max_packet = interrupt_max_packet & 0x7ff;
        let max_burst = if !slot.is_superspeed && slot.speed == 3 {
            ((interrupt_max_packet >> 11) & 3) as u8
        } else {
            0
        };
        if slot.transfer_rings[usize::from(in_dci - 1)].is_some()
            || max_packet == 0
            || max_burst == 3
        {
            return Err(XhciError::InvalidParameter);
        }
        let ring_dma = self.alloc_control_dma(4096)?;
        let mut ring_guard = super::ring::UnpublishedRing::new(TrbRing::new(ring_dma, 256)?);
        let ring_dma_addr = ring_guard.dma_base();
        let slot = self
            .slots
            .get_mut(slot_id as usize)
            .and_then(|s| s.as_deref_mut())
            .ok_or(XhciError::DeviceNotFound)?;
        slot.sync_device_ctx_for_cpu()?;
        let input = slot.input_ctx_ptr();
        let input_dma = slot.input_ctx_dma();
        {
            unsafe {
                core::ptr::write_bytes(input, 0, Self::input_context_len(context_size));
            }
            Self::copy_device_slot_context(input, slot.device_ctx_ptr(), context_size);
            // SAFETY: this is the slot's aligned input context, not yet published.
            let input = unsafe { Self::input_context(input, context_size) };
            let slot_ctx = input.device_mut().slot_mut();
            slot_ctx.set_context_entries(slot_ctx.context_entries().max(in_dci));
            let control = input.control_mut();
            control.set_add_context_flag(0);
            control.set_add_context_flag(usize::from(in_dci));
            let xhci_interval = hid_interval(
                if slot.is_superspeed { 4 } else { slot.speed },
                interrupt_interval,
            );
            let payload = max_packet * (max_burst as u16 + 1);

            let ep_ctx = input.device_mut().endpoint_mut(usize::from(in_dci));
            ep_ctx.set_endpoint_type(EndpointType::InterruptIn);
            ep_ctx.set_max_packet_size(max_packet);
            ep_ctx.set_max_burst_size(max_burst);
            ep_ctx.set_error_count(3);
            ep_ctx.set_tr_dequeue_pointer(ring_dma_addr);
            ep_ctx.set_dequeue_cycle_state();
            ep_ctx.set_average_trb_length(max_packet);
            ep_ctx.set_max_endpoint_service_time_interval_payload_low(payload);
            ep_ctx.set_interval(xhci_interval);
        }
        slot.sync_input_ctx_for_device()?;

        // Issue Configure Endpoint command
        let mut command = command::ConfigureEndpoint::new();
        command
            .set_input_context_pointer(input_dma)
            .set_slot_id(slot_id);

        let ring = ring_guard.take();
        self.cmd_ring.enqueue(command, false);
        barrier::mmio_write();
        self.ring_doorbell(0, 0);
        let result = self.wait_command_completion();
        if result.as_ref().is_err_and(|error| error.class_rejected()) {
            // SAFETY: controller rejected Configure Endpoint before using the ring.
            unsafe { ring.free_confirmed() };
            return result.map(|_| ());
        }
        // On success the endpoint owns the ring. On ambiguous failure
        // retain it for detach, which must confirm Disable Slot first.
        self.get_slot_mut(slot_id)
            .expect("slot lives during synchronous command")
            .transfer_rings[usize::from(in_dci - 1)] = Some(ring);
        result?;

        log::info!(
            "USB HID interrupt pipe configured on slot {}, EP {} (DCI {})",
            slot_id,
            interrupt_in,
            in_dci
        );
        Ok(())
    }
}
