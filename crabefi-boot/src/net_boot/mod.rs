pub mod dhcp;
pub mod http;
pub mod phy;
pub mod tftp;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crabefi_drivers::drivers::net::{self, MacAddress, NetDevice, NetError, ReceiveFilters};
use crabefi_drivers::time;
use smoltcp::iface::{Config, Interface};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};

pub use dhcp::{ClientArch, DhcpLease};
pub use http::HttpUrl;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetBootError {
    NoSuchDevice,
    Device(NetError),
    LinkTimeout,
    DhcpTimeout,
    DhcpFailed,
    NoBootfile,
    NoServerIp,
    InvalidUrl,
    TftpFailed,
    TftpTimeout,
    HttpFailed,
    HttpTimeout,
    HttpStatus(u16),
    HttpUnsupportedEncoding,
    ImageTooLarge,
    OutOfResources,
}

impl From<NetError> for NetBootError {
    fn from(err: NetError) -> Self {
        Self::Device(err)
    }
}

pub trait DownloadSink {
    fn len(&self) -> usize;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn truncate(&mut self, new_len: usize);

    fn reserve(&mut self, additional: usize) -> Result<(), NetBootError>;

    fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), NetBootError>;
}

#[derive(Debug, Clone)]
pub struct BoundedVecSink {
    inner: Vec<u8>,
    max_bytes: usize,
}

impl BoundedVecSink {
    pub fn with_limit(max_bytes: usize) -> Self {
        Self {
            inner: Vec::new(),
            max_bytes,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }
}

impl DownloadSink for BoundedVecSink {
    fn len(&self) -> usize {
        self.inner.len()
    }

    fn truncate(&mut self, new_len: usize) {
        self.inner.truncate(new_len);
    }

    fn reserve(&mut self, additional: usize) -> Result<(), NetBootError> {
        let required = self
            .inner
            .len()
            .checked_add(additional)
            .ok_or(NetBootError::ImageTooLarge)?;
        if required > self.max_bytes {
            return Err(NetBootError::ImageTooLarge);
        }
        self.inner
            .try_reserve(additional)
            .map_err(|_| NetBootError::OutOfResources)
    }

    fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), NetBootError> {
        if chunk.is_empty() {
            return Ok(());
        }
        self.reserve(chunk.len())?;
        self.inner.extend_from_slice(chunk);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct FetchedFile {
    pub boot_path: String,
    pub mac: MacAddress,
    pub lease: DhcpLease,
}

pub(crate) fn smoltcp_now() -> Instant {
    let freq = time::counter_frequency();
    if freq == 0 {
        return Instant::from_micros(0);
    }
    let ticks = time::read_counter().saturating_sub(time::boot_counter());
    let micros = ((ticks as u128) * 1_000_000 / (freq as u128)) as i64;
    Instant::from_micros(micros)
}

pub struct NetSession<'a> {
    phy: phy::NetDevicePhy<'a>,
    iface: Interface,
    mac: MacAddress,
    stopped: bool,
}

impl<'a> NetSession<'a> {
    pub fn start(dev: &'a mut dyn NetDevice) -> Result<Self, NetBootError> {
        log::info!(
            "net-boot: starting {} ({}, MAC {})",
            dev.model_name(),
            dev.location(),
            dev.mac_address()
        );

        dev.start()?;
        let mac = dev.mac_address();

        let setup = (|| -> Result<(), NetBootError> {
            dev.set_receive_filters(ReceiveFilters::UNICAST | ReceiveFilters::BROADCAST)?;

            let link_deadline = time::Timeout::from_ms(4000);
            while !dev.is_link_up() {
                if link_deadline.is_expired() {
                    return Err(NetBootError::LinkTimeout);
                }
                time::delay_ms(20);
            }
            Ok(())
        })();

        if let Err(err) = setup {
            let _ = dev.stop();
            return Err(err);
        }

        let mut phy = phy::NetDevicePhy::new(dev);
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(*mac.as_bytes())));
        config.random_seed = time::rdtsc();
        let iface = Interface::new(config, &mut phy, smoltcp_now());

        Ok(Self {
            phy,
            iface,
            mac,
            stopped: false,
        })
    }

    pub fn acquire_lease(mut self, arch: ClientArch) -> Result<LeasedSession<'a>, NetBootError> {
        let lease = dhcp::acquire_lease(&mut self.phy, &mut self.iface, self.mac, arch)?;
        log::info!(
            "net-boot: leased {}/{} gw={:?} next={:?} bootfile={:?}",
            lease.client_ip,
            lease.prefix_len,
            lease.gateway,
            lease.next_server,
            lease.bootfile
        );

        self.iface.update_ip_addrs(|addrs| {
            addrs.clear();
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(lease.client_ip),
                lease.prefix_len,
            ));
        });
        if let Some(gw) = lease.gateway {
            let _ = self.iface.routes_mut().add_default_ipv4_route(gw);
        }

        Ok(LeasedSession {
            session: self,
            lease,
        })
    }

    pub fn finish(mut self) -> Result<(), NetError> {
        self.stopped = true;
        self.phy.device_mut().stop()
    }
}

impl Drop for NetSession<'_> {
    fn drop(&mut self) {
        if !self.stopped {
            let _ = self.phy.device_mut().stop();
            self.stopped = true;
        }
    }
}

pub struct LeasedSession<'a> {
    session: NetSession<'a>,
    lease: DhcpLease,
}

impl<'a> LeasedSession<'a> {
    pub fn lease(&self) -> &DhcpLease {
        &self.lease
    }

    pub fn mac(&self) -> MacAddress {
        self.session.mac
    }

    pub fn tftp_server(&self) -> Option<Ipv4Addr> {
        let server = self
            .lease
            .next_server
            .or_else(|| {
                self.lease
                    .tftp_server_name
                    .as_deref()
                    .and_then(|s| s.parse::<Ipv4Addr>().ok())
            })
            .unwrap_or(self.lease.server_ip);
        (!server.is_unspecified()).then_some(server)
    }

    pub fn fetch_tftp(
        &mut self,
        server: Ipv4Addr,
        filename: &str,
        sink: &mut impl DownloadSink,
    ) -> Result<(), NetBootError> {
        tftp::download(
            &mut self.session.phy,
            &mut self.session.iface,
            server,
            filename,
            sink,
        )
    }

    pub fn fetch_http(
        &mut self,
        url: &HttpUrl,
        sink: &mut impl DownloadSink,
    ) -> Result<(), NetBootError> {
        http::download(&mut self.session.phy, &mut self.session.iface, url, sink)
    }

    pub fn fetch_boot_file(
        &mut self,
        sink: &mut impl DownloadSink,
    ) -> Result<String, NetBootError> {
        let bootfile = self
            .lease
            .bootfile
            .clone()
            .ok_or(NetBootError::NoBootfile)?;
        let is_http = bootfile
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"));
        if is_http {
            let url = http::parse_http_url(&bootfile)?;
            self.fetch_http(&url, sink)?;
            Ok(bootfile)
        } else {
            let server = self.tftp_server().ok_or(NetBootError::NoServerIp)?;
            self.fetch_tftp(server, &bootfile, sink)?;
            Ok(format!(
                "tftp://{}/{}",
                server,
                bootfile.trim_start_matches('/')
            ))
        }
    }

    pub fn finish(self) -> Result<(), NetError> {
        self.session.finish()
    }
}

pub fn probe_linked_nics(timeout_ms: u64) -> Vec<usize> {
    let count = net::device_count();
    let mut claims = Vec::new();
    for idx in 0..count {
        let Ok(claim) = net::try_claim(idx) else {
            continue;
        };
        let started = net::with_device(idx, |dev| dev.start().is_ok()).unwrap_or(false);
        if started {
            claims.push(claim);
        }
    }
    if claims.is_empty() {
        return Vec::new();
    }

    let deadline = time::Timeout::from_ms(timeout_ms);
    let mut linked = Vec::new();
    loop {
        linked.clear();
        for claim in &claims {
            let up = net::with_device(claim.index(), |dev| dev.is_link_up()).unwrap_or(false);
            if up {
                linked.push(claim.index());
            }
        }
        if !linked.is_empty() || deadline.is_expired() {
            break;
        }
        time::delay_ms(20);
    }

    for claim in &claims {
        let _ = net::with_device(claim.index(), |dev| dev.stop());
    }

    if linked.is_empty() {
        return linked;
    }

    for claim in &claims {
        if !linked.contains(&claim.index()) {
            linked.push(claim.index());
        }
    }
    linked
}

pub fn fetch_boot_file_on_nic(
    nic_index: usize,
    arch: ClientArch,
    sink: &mut impl DownloadSink,
) -> Result<FetchedFile, NetBootError> {
    if nic_index >= net::device_count() {
        return Err(NetBootError::NoSuchDevice);
    }
    let _claim = net::try_claim(nic_index)?;
    let result = net::with_device(nic_index, |dev| {
        let session = NetSession::start(dev)?;
        let mut leased = session.acquire_lease(arch)?;
        let boot_path = leased.fetch_boot_file(sink)?;
        let mac = leased.mac();
        let lease = leased.lease().clone();
        leased.finish()?;
        Ok(FetchedFile {
            boot_path,
            mac,
            lease,
        })
    });

    result.ok_or(NetBootError::NoSuchDevice)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_vec_sink_enforces_limit_and_truncates() {
        let mut sink = BoundedVecSink::with_limit(8);
        assert!(sink.is_empty());
        sink.extend_from_slice(b"hello").unwrap();
        assert_eq!(sink.len(), 5);
        assert_eq!(
            sink.extend_from_slice(b"world"),
            Err(NetBootError::ImageTooLarge)
        );
        assert_eq!(sink.as_slice(), b"hello");
        sink.truncate(3);
        assert_eq!(sink.as_slice(), b"hel");
    }
}
