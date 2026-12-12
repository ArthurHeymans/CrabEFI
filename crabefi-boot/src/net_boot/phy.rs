//! `smoltcp::phy::Device` adapter over CrabEFI's polled [`NetDevice`].

use alloc::boxed::Box;
use core::mem::MaybeUninit;

use crabefi_drivers::drivers::net::{ETHERNET_MAX_FRAME_LEN, NetDevice, NetError};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

/// Standard untagged Ethernet frame MTU (14-byte header + 1500-byte IP payload).
const ETHERNET_FRAME_MTU: usize = 1514;
/// Hardware RX scratch size (matches 2 KiB DMA receive buffers so oversize
/// frames are drained and discarded rather than wedging the RX ring).
const RX_SCRATCH_LEN: usize = 2048;
/// Maximum RX frames drained per `Interface::poll()` call so sustained LAN
/// floods cannot starve timeout checks.
const MAX_RX_PER_POLL: usize = 64;

/// Polled `smoltcp` physical device backed by a CrabEFI [`NetDevice`].
///
/// Owns reusable RX/TX scratch buffers allocated once per session so packet
/// polling never allocates per frame on small firmware heaps.
pub struct NetDevicePhy<'a> {
    dev: &'a mut dyn NetDevice,
    rx_budget: usize,
    rx_buf: Box<[u8; RX_SCRATCH_LEN]>,
    tx_buf: Box<[u8; ETHERNET_MAX_FRAME_LEN]>,
}

impl<'a> NetDevicePhy<'a> {
    pub fn new(dev: &'a mut dyn NetDevice) -> Self {
        Self {
            dev,
            rx_budget: MAX_RX_PER_POLL,
            rx_buf: Box::new([0u8; RX_SCRATCH_LEN]),
            tx_buf: Box::new([0u8; ETHERNET_MAX_FRAME_LEN]),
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
}

pub struct NetRxToken<'a> {
    buf: &'a [u8],
}

impl phy::RxToken for NetRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.buf)
    }
}

pub struct NetTxToken<'a, 'b> {
    dev: &'a mut &'b mut dyn NetDevice,
    tx_buf: &'a mut [u8; ETHERNET_MAX_FRAME_LEN],
}

impl phy::TxToken for NetTxToken<'_, '_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let buf = &mut self.tx_buf[..len];
        buf.fill(0);
        let result = f(buf);
        if let Err(e) = self.dev.transmit(buf) {
            log::debug!("net-boot phy TX drop (len={}): {:?}", len, e);
        }
        result
    }
}

impl<'a> Device for NetDevicePhy<'a> {
    type RxToken<'b>
        = NetRxToken<'b>
    where
        Self: 'b;
    type TxToken<'b>
        = NetTxToken<'b, 'a>
    where
        Self: 'b;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        while self.rx_budget > 0 {
            self.rx_budget -= 1;
            // SAFETY: `[u8; N]` and `[MaybeUninit<u8>; N]` have identical layout,
            // and `self.rx_buf` is initialized.
            let uninit_buf = unsafe {
                core::slice::from_raw_parts_mut(
                    self.rx_buf.as_mut_ptr().cast::<MaybeUninit<u8>>(),
                    self.rx_buf.len(),
                )
            };
            match self.dev.receive(uninit_buf) {
                Ok(len) if len <= ETHERNET_MAX_FRAME_LEN => {
                    return Some((
                        NetRxToken {
                            buf: &self.rx_buf[..len],
                        },
                        NetTxToken {
                            dev: &mut self.dev,
                            tx_buf: &mut self.tx_buf,
                        },
                    ));
                }
                // Oversize frame drained and discarded; continue to next slot.
                Ok(_) => continue,
                Err(NetError::NotReady) | Err(_) => return None,
            }
        }
        None
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(NetTxToken {
            dev: &mut self.dev,
            tx_buf: &mut self.tx_buf,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = ETHERNET_FRAME_MTU;
        caps.max_burst_size = Some(4);
        caps
    }
}
