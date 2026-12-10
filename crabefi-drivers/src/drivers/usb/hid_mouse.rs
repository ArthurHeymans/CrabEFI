//! USB HID mouse input, using descriptor-defined relative or absolute reports.
//!
//! Interrupt IN requests span whole endpoint packets. Requesting e.g. eight
//! bytes from a six-byte endpoint waits for the next report after a full first
//! packet, then babbles because that next packet cannot fit the remaining TD.

use super::controller::{EndpointInfo, UsbController, UsbError, hid_request, req_type};
use super::port::{Control, Pipe, hid_report};
use crate::drivers::hid_descriptor::{input_capacity, input_size, parse};
use crate::drivers::hid_report::Mouse;
use crate::drivers::pointer::{PointerDevice, PointerReport};
use crate::time::Timeout;
use alloc::vec::Vec;

/// Polling lifecycle for a USB HID mouse.
enum PollHealth {
    /// Actively polling with consecutive error count, failure-logged flag, and deadline.
    Active {
        errors: u8,
        logged_failure: bool,
        next_poll: Option<Timeout>,
    },
    /// Disabled after repeated terminal failures until replug.
    Disabled,
}

/// USB HID mouse, owned by the common pointer registry.
pub struct UsbHidMouse {
    controller_idx: usize,
    device_address: u8,
    interface_number: u8,
    endpoint: u8,
    report: Option<Mouse>,
    buffer: Vec<u8>,
    pending: Option<PointerReport>,
    poll_health: PollHealth,
    seen_report: bool,
}

impl UsbHidMouse {
    pub fn device_address(&self) -> u8 {
        self.device_address
    }
    pub fn controller_idx(&self) -> usize {
        self.controller_idx
    }
    pub fn endpoint(&self) -> u8 {
        self.endpoint
    }

    fn decode(&mut self, length: usize) {
        let bytes = &self.buffer[..length];
        self.pending = if let Some(report) = &self.report {
            report.read(bytes)
        } else if bytes.len() >= 3 {
            Some(PointerReport {
                dx: i32::from(bytes[1] as i8),
                dy: i32::from(bytes[2] as i8),
                buttons: u32::from(bytes[0] & 7),
                ..Default::default()
            })
        } else {
            None
        };
        if let Some(report) = self.pending
            && !self.seen_report
        {
            log::debug!(
                "USB mouse {} first report: {:?}",
                self.device_address,
                report
            );
            self.seen_report = true;
        }
    }

    fn poll_controller<C: UsbController + ?Sized>(&mut self, controller: &mut C) {
        let PollHealth::Active { next_poll, .. } = &mut self.poll_health else {
            return;
        };
        if next_poll.as_ref().is_some_and(|next| !next.is_expired()) {
            return;
        }
        *next_poll = Some(Timeout::from_ms(8));
        match controller.interrupt_transfer(self.device_address, self.endpoint, &mut self.buffer) {
            Ok(0) | Err(UsbError::Nak) => return,
            Ok(length) => {
                if let PollHealth::Active {
                    errors,
                    logged_failure,
                    ..
                } = &mut self.poll_health
                {
                    *errors = 0;
                    *logged_failure = false;
                }
                self.decode(length);
                return;
            }
            Err(UsbError::NotSupported) => {}
            Err(error) => {
                let mut should_clear_halt = false;
                if let PollHealth::Active {
                    errors,
                    logged_failure,
                    ..
                } = &mut self.poll_health
                {
                    *errors = errors.saturating_add(1);
                    if matches!(error, UsbError::Stall) && *errors < 5 {
                        should_clear_halt = true;
                    }
                    if *errors >= 5 {
                        log::warn!(
                            "USB mouse {} EP {} repeatedly failed ({:?}); disabling until replug",
                            self.device_address,
                            self.endpoint,
                            error
                        );
                        self.poll_health = PollHealth::Disabled;
                    } else if !*logged_failure {
                        log::warn!(
                            "USB mouse {} EP {} interrupt failed: {:?}",
                            self.device_address,
                            self.endpoint,
                            error
                        );
                        *logged_failure = true;
                    }
                }
                if should_clear_halt {
                    let _ =
                        controller.clear_endpoint_halt(self.device_address, self.endpoint, true);
                }
                return;
            }
        }
        // Legacy controllers without an interrupt implementation only.
        let id = self
            .report
            .as_ref()
            .and_then(|report| report.report_id)
            .unwrap_or(0);
        match controller.control_transfer(
            self.device_address,
            req_type::DIR_IN | req_type::TYPE_CLASS | req_type::RCPT_INTERFACE,
            hid_request::GET_REPORT,
            0x0100 | u16::from(id),
            u16::from(self.interface_number),
            Some(&mut self.buffer),
        ) {
            Ok(length) => {
                if let PollHealth::Active { errors, .. } = &mut self.poll_health {
                    *errors = 0;
                }
                self.decode(length);
            }
            Err(_) => {
                if let PollHealth::Active { errors, .. } = &mut self.poll_health {
                    *errors = errors.saturating_add(1);
                    if *errors >= 3 {
                        log::warn!(
                            "USB mouse {}: GET_REPORT repeatedly failed; disabling fallback",
                            self.device_address
                        );
                        self.poll_health = PollHealth::Disabled;
                    }
                }
            }
        }
    }
}

pub(super) async fn bind(pipe: Pipe) -> Result<UsbHidMouse, UsbError> {
    let ep = super::with_controller(pipe.controller, |host| {
        host.get_mouse_interrupt_endpoint(pipe.address)
    })
    .flatten()
    .ok_or(UsbError::DeviceNotFound)?;
    bind_with(pipe, ep, async |request, data| {
        pipe.control(request, data).await
    })
    .await
}

async fn bind_with(
    pipe: Pipe,
    ep: EndpointInfo,
    mut control: impl AsyncFnMut(Control, Option<&mut [u8]>) -> Result<usize, UsbError>,
) -> Result<UsbHidMouse, UsbError> {
    let (interface, descriptor) = hid_report(ep.number, &mut control).await?;
    let mouse = mouse_for_interface(pipe, ep, interface, descriptor.as_deref())?;
    let protocol = u16::from(mouse.report.is_some());
    let ty = req_type::TYPE_CLASS | req_type::RCPT_INTERFACE;
    if let Err(error) = control(
        Control::new(
            ty,
            hid_request::SET_PROTOCOL,
            protocol,
            u16::from(interface),
        ),
        None,
    )
    .await
        && (matches!(error, UsbError::Timeout) || mouse.report.is_none())
    {
        return Err(error);
    }
    let _ = control(
        Control::new(ty, hid_request::SET_IDLE, 0, u16::from(interface)),
        None,
    )
    .await;
    Ok(mouse)
}

fn mouse_for_interface(
    pipe: Pipe,
    ep: EndpointInfo,
    interface: u8,
    descriptor: Option<&[u8]>,
) -> Result<UsbHidMouse, UsbError> {
    let descriptor = descriptor.and_then(parse);
    let report = descriptor.as_ref().and_then(Mouse::find);
    let size = if report.is_some() {
        input_size(descriptor.as_ref().unwrap())
    } else {
        3
    };
    let capacity = input_capacity(ep.max_packet_size, size).ok_or(UsbError::NotSupported)?;
    Ok(UsbHidMouse {
        controller_idx: pipe.controller,
        device_address: pipe.address,
        interface_number: interface,
        endpoint: ep.number,
        report,
        buffer: alloc::vec![0; capacity],
        pending: None,
        poll_health: PollHealth::Active {
            errors: 0,
            logged_failure: false,
            next_poll: None,
        },
        seen_report: false,
    })
}

impl PointerDevice for UsbHidMouse {
    fn poll(&mut self) -> Option<PointerReport> {
        super::with_controller(self.controller_idx, |controller| {
            self.poll_controller(controller)
        })?;
        self.pending.take()
    }

    fn usb_identity(&self) -> Option<(usize, u8)> {
        Some((self.controller_idx, self.device_address))
    }
}

#[cfg(test)]
#[path = "hid_mouse_tests.rs"]
mod tests;
