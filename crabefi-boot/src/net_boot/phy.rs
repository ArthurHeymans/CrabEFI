//! `smoltcp::phy::Device` adapter over CrabEFI's polled [`NetDevice`].

use alloc::vec::Vec;
use core::mem::MaybeUninit;

use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

use crabefi_drivers::drivers::net::{ETHERNET_MAX_FRAME_LEN, NetDevice, NetError};

/// Standard untagged Ethernet MTU (14-byte header + 1500-byte IP payload).
const ETHERNET_MTU: usize = 1514;
/// Hardware RX scratch size (matches 2 KiB DMA receive buffers so oversize
/// frames are drained and discarded rather than wedging the RX ring).
const RX_SCRATCH_LEN: usize = 2048;
/// Maximum RX frames drained per `Interface::poll()` call so sustained LAN
/// floods cannot starve timeout checks.
const MAX_RX_PER_POLL: usize = 64;

/// Polled `smoltcp` physical device backed by a CrabEFI [`NetDevice`].
pub struct NetDevicePhy<'a> {
    dev: &'a mut dyn NetDevice,
    rx_budget: usize,
}

impl<'a> NetDevicePhy<'a> {
    pub fn new(dev: &'a mut dyn NetDevice) -> Self {
        Self {
            dev,
            rx_budget: MAX_RX_PER_POLL,
        }
    }

    /// Reset the per-poll ingress frame budget before calling `Interface::poll()`.
    pub fn reset_rx_budget(&mut self) {
        self.rx_budget = MAX_RX_PER_POLL;
    }

    /// Borrow the underlying [`NetDevice`] mutably (e.g. for teardown).
    pub(crate) fn device_mut(&mut self) -> &mut dyn NetDevice {
        self.dev
    }

    fn drain_tx_completions(&mut self) {
        while self.dev.reap_tx().is_some() {}
    }
}

pub struct NetRxToken {
    buf: Vec<u8>,
}

impl phy::RxToken for NetRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buf)
    }
}

pub struct NetTxToken<'a, 'b> {
    dev: &'a mut &'b mut dyn NetDevice,
}

impl phy::TxToken for NetTxToken<'_, '_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = alloc::vec![0u8; len];
        let result = f(&mut buf);
        while self.dev.reap_tx().is_some() {}
        if let Err(e) = self.dev.transmit(&buf, 0) {
            log::debug!("net-boot phy TX drop (len={}): {:?}", len, e);
        }
        result
    }
}

impl<'a> Device for NetDevicePhy<'a> {
    type RxToken<'b>
        = NetRxToken
    where
        Self: 'b;
    type TxToken<'b>
        = NetTxToken<'b, 'a>
    where
        Self: 'b;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.drain_tx_completions();
        while self.rx_budget > 0 {
            self.rx_budget -= 1;
            // Zero-initialized buffer: safe regardless of `NetDevice::receive`
            // implementation (no uninitialized-memory assumption).
            let mut raw = [0u8; RX_SCRATCH_LEN];
            // SAFETY: `[u8; N]` and `[MaybeUninit<u8>; N]` have identical layout.
            let uninit_buf = unsafe {
                core::slice::from_raw_parts_mut(
                    raw.as_mut_ptr().cast::<MaybeUninit<u8>>(),
                    raw.len(),
                )
            };
            match self.dev.receive(uninit_buf) {
                Ok(len) if len <= ETHERNET_MAX_FRAME_LEN => {
                    let mut buf = Vec::new();
                    if buf.try_reserve_exact(len).is_err() {
                        return None;
                    }
                    buf.extend_from_slice(&raw[..len]);
                    return Some((NetRxToken { buf }, NetTxToken { dev: &mut self.dev }));
                }
                // Oversize frame drained and discarded; continue to next slot.
                Ok(_) => continue,
                Err(NetError::NotReady) | Err(_) => return None,
            }
        }
        None
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        self.drain_tx_completions();
        Some(NetTxToken { dev: &mut self.dev })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = ETHERNET_MTU;
        caps.max_burst_size = Some(4);
        caps
    }
}
