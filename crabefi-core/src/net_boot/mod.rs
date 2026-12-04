//! Native UEFI Network Boot Client (`net-boot` feature).
//!
//! Performs PXE- and HTTP-Boot-aware DHCPv4 lease acquisition over `smoltcp`,
//! downloads the advertised EFI image via HTTP/1.1 (`http://...` bootfile) or
//! TFTP (RFC 1350/2348 `blksize`/`tsize`), and hands the image buffer to
//! CrabEFI's standard UEFI loader (Secure Boot + TPM measured boot).

pub mod dhcp;
pub mod http;
pub mod phy;
pub mod tftp;

use alloc::format;
use alloc::string::String;
use core::net::Ipv4Addr;

use smoltcp::iface::{Config, Interface};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};

use crate::drivers::net::{self, MacAddress, NetError, ReceiveFilters};
use crate::time;

/// Hard upper bound on a single network-booted EFI image (64 MiB).
pub const MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Errors returned by the native network boot client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetBootError {
    /// Requested NIC index is not registered.
    NoSuchDevice,
    /// Underlying NIC driver error.
    Device(NetError),
    /// Physical Ethernet link did not come up within the timeout.
    LinkTimeout,
    /// DHCPv4 negotiation timed out.
    DhcpTimeout,
    /// DHCPv4 server rejected or returned an unusable reply.
    DhcpFailed,
    /// DHCP lease did not advertise a bootfile.
    NoBootfile,
    /// DHCP lease did not provide a usable TFTP server IP.
    NoServerIp,
    /// Boot URL is malformed or unsupported (e.g. non-IPv4 host or HTTPS).
    InvalidUrl,
    /// TFTP transfer failed.
    TftpFailed,
    /// TFTP transfer timed out.
    TftpTimeout,
    /// HTTP transfer failed.
    HttpFailed,
    /// HTTP transfer timed out.
    HttpTimeout,
    /// HTTP server returned a non-200 status code.
    HttpStatus(u16),
    /// HTTP server used an unsupported transfer encoding (e.g. chunked).
    HttpUnsupportedEncoding,
    /// Advertised or streamed image exceeds [`MAX_DOWNLOAD_BYTES`].
    ImageTooLarge,
    /// Failed to allocate memory for the downloaded image.
    OutOfResources,
}

impl From<NetError> for NetBootError {
    fn from(err: NetError) -> Self {
        Self::Device(err)
    }
}

/// Fallible, page-backed image buffer for network downloads.
///
/// In firmware builds, allocates directly from UEFI `LoaderData` pool memory
/// (page-backed) so images up to [`MAX_DOWNLOAD_BYTES`] never touch the 4 MiB
/// Rust heap and can be handed to `BS.LoadImage` with zero extra copy.
#[cfg(not(test))]
pub struct DownloadBuffer {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

#[cfg(not(test))]
impl DownloadBuffer {
    pub fn new() -> Self {
        Self {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn truncate(&mut self, new_len: usize) {
        if new_len < self.len {
            self.len = new_len;
        }
    }

    pub fn reserve(&mut self, additional: usize) -> Result<(), NetBootError> {
        let required = self
            .len
            .checked_add(additional)
            .ok_or(NetBootError::ImageTooLarge)?;
        if required > MAX_DOWNLOAD_BYTES {
            return Err(NetBootError::ImageTooLarge);
        }
        if required <= self.cap {
            return Ok(());
        }
        let mut new_cap = self.cap.max(64 * 1024);
        while new_cap < required {
            new_cap = new_cap.saturating_mul(2).min(MAX_DOWNLOAD_BYTES);
            if new_cap == MAX_DOWNLOAD_BYTES {
                break;
            }
        }
        let new_ptr = crate::efi::allocator::allocate_pool(
            crate::efi::allocator::MemoryType::LoaderData,
            new_cap,
        )
        .map_err(|_| NetBootError::OutOfResources)?;
        if !self.ptr.is_null() {
            if self.len > 0 {
                // SAFETY: `self.ptr` and `new_ptr` are disjoint, valid for `self.len` bytes.
                unsafe { core::ptr::copy_nonoverlapping(self.ptr, new_ptr, self.len) };
            }
            let _ = crate::efi::allocator::free_pool(self.ptr);
        }
        self.ptr = new_ptr;
        self.cap = new_cap;
        Ok(())
    }

    pub fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), NetBootError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.reserve(chunk.len())?;
        // SAFETY: `reserve` ensured `self.len + chunk.len() <= self.cap`.
        unsafe {
            core::ptr::copy_nonoverlapping(chunk.as_ptr(), self.ptr.add(self.len), chunk.len());
        }
        self.len += chunk.len();
        Ok(())
    }

    /// Transfer ownership of the `LoaderData` pool pointer to the caller.
    pub fn into_pool_ptr(self) -> (*mut u8, usize) {
        let out = (self.ptr, self.len);
        core::mem::forget(self);
        out
    }
}

#[cfg(not(test))]
impl Default for DownloadBuffer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(test))]
impl Drop for DownloadBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let _ = crate::efi::allocator::free_pool(self.ptr);
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct DownloadBuffer {
    inner: alloc::vec::Vec<u8>,
}

#[cfg(test)]
impl DownloadBuffer {
    pub fn new() -> Self {
        Self {
            inner: alloc::vec::Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn truncate(&mut self, new_len: usize) {
        self.inner.truncate(new_len);
    }

    pub fn reserve(&mut self, additional: usize) -> Result<(), NetBootError> {
        let required = self
            .inner
            .len()
            .checked_add(additional)
            .ok_or(NetBootError::ImageTooLarge)?;
        if required > MAX_DOWNLOAD_BYTES {
            return Err(NetBootError::ImageTooLarge);
        }
        self.inner
            .try_reserve(additional)
            .map_err(|_| NetBootError::OutOfResources)
    }

    pub fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), NetBootError> {
        self.reserve(chunk.len())?;
        self.inner.extend_from_slice(chunk);
        Ok(())
    }

    pub fn into_pool_ptr(self) -> (*mut u8, usize) {
        (core::ptr::null_mut(), self.inner.len())
    }
}

/// EFI binary downloaded over the network, ready for `LoadImage` + `StartImage`.
pub struct DownloadedImage {
    pub bytes: DownloadBuffer,
    pub boot_path: String,
    pub mac: MacAddress,
}

/// Convert CrabEFI's monotonic timer into a `smoltcp::time::Instant` (microseconds).
pub(crate) fn smoltcp_now() -> Instant {
    let freq = time::tsc_frequency();
    if freq == 0 {
        return Instant::from_micros(0);
    }
    let ticks = time::rdtsc().saturating_sub(time::boot_counter());
    let micros = ((ticks as u128) * 1_000_000 / (freq as u128)) as i64;
    Instant::from_micros(micros)
}

/// Download a bootable EFI image using NIC `nic_index`.
///
/// Leaves the NIC cleanly stopped (`dev.stop()`) before returning so any
/// chainloaded EFI binary (such as `snponly.efi` or GRUB) observes a clean
/// `STOPPED` SNP handle.
pub fn fetch_boot_image(nic_index: usize) -> Result<DownloadedImage, NetBootError> {
    let result = net::with_device(nic_index, |dev| {
        log::info!(
            "net-boot: starting {} (PCI {}, MAC {})",
            dev.model_name(),
            dev.pci_address(),
            dev.mac_address()
        );

        dev.start()?;
        let mac = dev.mac_address();

        let fetch_res = (|| -> Result<DownloadedImage, NetBootError> {
            dev.set_receive_filters(ReceiveFilters::UNICAST | ReceiveFilters::BROADCAST)?;

            // Wait up to 4 s for link up.
            let link_deadline = time::Timeout::from_ms(4000);
            while !dev.is_link_up() {
                if link_deadline.is_expired() {
                    return Err(NetBootError::LinkTimeout);
                }
                time::delay_ms(20);
            }

            let mut phy = phy::NetDevicePhy::new(dev);
            let mut config =
                Config::new(HardwareAddress::Ethernet(EthernetAddress(*mac.as_bytes())));
            config.random_seed = time::rdtsc();
            let mut iface = Interface::new(config, &mut phy, smoltcp_now());

            // Acquire DHCPv4 lease + PXE/HTTP boot parameters.
            let lease = dhcp::acquire_lease(&mut phy, &mut iface, mac)?;
            log::info!(
                "net-boot: leased {}/{} gw={:?} next={:?} bootfile={:?}",
                lease.client_ip,
                lease.prefix_len,
                lease.gateway,
                lease.next_server,
                lease.bootfile
            );

            // Configure interface with the leased IPv4 address and default route.
            iface.update_ip_addrs(|addrs| {
                addrs.clear();
                let _ = addrs.push(IpCidr::new(
                    IpAddress::Ipv4(lease.client_ip),
                    lease.prefix_len,
                ));
            });
            if let Some(gw) = lease.gateway {
                let _ = iface.routes_mut().add_default_ipv4_route(gw);
            }

            let bootfile = lease.bootfile.ok_or(NetBootError::NoBootfile)?;
            let is_http = bootfile
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
            let (bytes, boot_path) = if is_http {
                let url = http::parse_http_url(&bootfile)?;
                let data = http::download(&mut phy, &mut iface, &url)?;
                (data, bootfile)
            } else {
                let server = lease
                    .next_server
                    .or_else(|| {
                        lease
                            .tftp_server_name
                            .as_deref()
                            .and_then(|s| s.parse::<Ipv4Addr>().ok())
                    })
                    .unwrap_or(lease.server_ip);
                if server.is_unspecified() {
                    return Err(NetBootError::NoServerIp);
                }
                let data = tftp::download(&mut phy, &mut iface, server, &bootfile)?;
                let path = format!("tftp://{}/{}", server, bootfile.trim_start_matches('/'));
                (data, path)
            };

            Ok(DownloadedImage {
                bytes,
                boot_path,
                mac,
            })
        })();

        // Always stop the NIC before returning so SNP consumers start cleanly;
        // refuse to chainload if hardware teardown could not be verified.
        let stop_res = dev.stop();
        match (fetch_res, stop_res) {
            (Ok(img), Ok(())) => Ok(img),
            (Ok(_), Err(e)) => Err(NetBootError::Device(e)),
            (Err(e), _) => Err(e),
        }
    });

    result.ok_or(NetBootError::NoSuchDevice)?
}

/// Try network boot across every registered NIC in order until one succeeds.
pub fn try_net_boot_all() -> bool {
    let count = net::device_count();
    if count == 0 {
        return false;
    }

    // Respect ExternalBoot policy: automatic network boot requires Allow.
    if !crate::boot_policy::automatic_external_allowed() {
        log::info!("net-boot: skipped by ExternalBoot policy");
        return false;
    }

    for nic_index in 0..count {
        match fetch_boot_image(nic_index) {
            Ok(img) => {
                log::info!(
                    "net-boot: downloaded {} ({} bytes), handing off to UEFI loader",
                    img.boot_path,
                    img.bytes.len()
                );
                let handle =
                    crate::efi::protocols::simple_network::handle_for_controller(nic_index)
                        .unwrap_or(core::ptr::null_mut());
                if crate::boot::boot_efi_image_buffer(img.bytes, &img.boot_path, handle) {
                    return true;
                }
                log::warn!("net-boot: execution of {} failed", img.boot_path);
            }
            Err(e) => {
                log::warn!("net-boot: NIC {} failed: {:?}", nic_index, e);
            }
        }
    }
    false
}
