//! PXE- and HTTP-Boot-aware DHCPv4 client (RFC 2131 / RFC 4578) over `smoltcp` UDP.
//!
//! Built directly on a `smoltcp` UDP socket rather than `smoltcp::socket::dhcpv4`
//! so we control PXE client architecture options (60, 93) and parse BOOTP
//! `siaddr`/`file` alongside DHCP options 66 (TFTP server) and 67 (bootfile).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Interface, SocketSet};
use smoltcp::socket::udp::{self, PacketBuffer, PacketMetadata};
use smoltcp::wire::{IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use zerocopy::{
    FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, Unaligned,
    big_endian::{U16, U32},
};

use crabefi_drivers::drivers::net::MacAddress;
use crabefi_drivers::time;

use crate::net_boot::NetBootError;
use crate::net_boot::phy::NetDevicePhy;

const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_SERVER_PORT: u16 = 67;
const PROXY_DHCP_PORT: u16 = 4011;
const PROXY_DHCP_LOCAL_PORT: u16 = 4012;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const MSG_DISCOVER: u8 = 1;
const MSG_OFFER: u8 = 2;
const MSG_REQUEST: u8 = 3;
const MSG_ACK: u8 = 5;
const MSG_NAK: u8 = 6;

const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_OVERLOAD: u8 = 52;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_LIST: u8 = 55;
const OPT_MAX_MSG_SIZE: u8 = 57;
const OPT_VENDOR_CLASS: u8 = 60;
const OPT_TFTP_SERVER: u8 = 66;
const OPT_BOOTFILE: u8 = 67;
const OPT_CLIENT_ARCH: u8 = 93;
const OPT_CLIENT_NDI: u8 = 94;
const OPT_END: u8 = 255;

/// DHCPv4 message up to its options (RFC 2131).
#[repr(C)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
struct DhcpHeader {
    /// 1 = BOOTREQUEST, 2 = BOOTREPLY
    op: u8,
    /// 1 = Ethernet
    hardware_type: u8,
    hardware_address_len: u8,
    hops: u8,
    transaction_id: U32,
    seconds: U16,
    flags: U16,
    client_ip: [u8; 4],
    your_ip: [u8; 4],
    server_ip: [u8; 4],
    gateway_ip: [u8; 4],
    client_hardware_address: [u8; 6],
    client_hardware_address_padding: [u8; 10],
    server_name: [u8; 64],
    boot_file: [u8; 128],
    magic_cookie: [u8; 4],
}

/// Ask servers to reply by broadcast.
const FLAG_BROADCAST: u16 = 0x8000;

/// PXE / network-boot client architecture advertised in DHCP options 93, 94, and 60.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientArch {
    /// Legacy BIOS x86 (PC/AT) — RFC 4578 Option 93 = `0x0000` (`crabios`).
    BiosX86,
    /// UEFI x86-64 (EFI BC) — RFC 4578 Option 93 = `0x0007`.
    UefiX64,
    /// UEFI AArch64 — RFC 4578 Option 93 = `0x000b`.
    UefiAarch64,
    /// UEFI RISC-V 64 — RFC 4578 Option 93 = `0x001b`.
    UefiRiscv64,
}

impl ClientArch {
    /// RFC 4578 Client System Architecture Type (DHCP Option 93).
    pub const fn arch_id(self) -> u16 {
        match self {
            Self::BiosX86 => 0x0000,
            Self::UefiX64 => 0x0007,
            Self::UefiAarch64 => 0x000b,
            Self::UefiRiscv64 => 0x001b,
        }
    }

    /// PXE Vendor Class Identifier (DHCP Option 60).
    pub const fn vendor_class(self) -> &'static [u8] {
        match self {
            Self::BiosX86 => b"PXEClient:Arch:00000:UNDI:002001",
            Self::UefiX64 => b"PXEClient:Arch:00007:UNDI:003016",
            Self::UefiAarch64 => b"PXEClient:Arch:00011:UNDI:003016",
            Self::UefiRiscv64 => b"PXEClient:Arch:00027:UNDI:003016",
        }
    }

    /// Client Network Interface Identifier (DHCP Option 94: type, major, minor).
    pub const fn ndi(self) -> [u8; 3] {
        match self {
            Self::BiosX86 => [0x01, 0x02, 0x01],
            Self::UefiX64 | Self::UefiAarch64 | Self::UefiRiscv64 => [0x01, 0x03, 0x10],
        }
    }
}

/// Result of a completed DHCPv4 lease negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub client_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub server_ip: Ipv4Addr,
    pub next_server: Option<Ipv4Addr>,
    pub tftp_server_name: Option<String>,
    pub bootfile: Option<String>,
}

/// Parsed fields from an incoming DHCP OFFER or ACK packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDhcpReply {
    pub msg_type: u8,
    pub xid: u32,
    pub chaddr: [u8; 6],
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub vendor_class: Option<String>,
    pub tftp_server_name: Option<String>,
    pub bootfile: Option<String>,
}

impl ParsedDhcpReply {
    /// Whether this reply looks like a PXE 2.1 ProxyDHCP OFFER.
    pub(crate) fn is_proxy_offer(&self) -> bool {
        if self.msg_type != MSG_OFFER {
            return false;
        }
        self.vendor_class
            .as_deref()
            .is_some_and(|v| v.starts_with("PXEClient"))
            || self.bootfile.is_some()
    }

    /// Control-plane server IP advertised in this reply (Option 54 preferred over `siaddr`),
    /// used for ProxyDHCP UDP 4011 queries.
    pub(crate) fn reply_server_ip(&self) -> Option<Ipv4Addr> {
        self.server_id
            .filter(|ip| !ip.is_unspecified())
            .or_else(|| (!self.siaddr.is_unspecified()).then_some(self.siaddr))
    }

    /// Boot-server IP advertised in this reply (`siaddr` preferred over Option 54),
    /// used when the ProxyDHCP server delegates TFTP to a different host.
    pub(crate) fn boot_server_ip(&self) -> Option<Ipv4Addr> {
        (!self.siaddr.is_unspecified())
            .then_some(self.siaddr)
            .or_else(|| self.server_id.filter(|ip| !ip.is_unspecified()))
    }
}

fn cstr_trim(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let s = core::str::from_utf8(&bytes[..end]).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(String::from(s))
    }
}

pub(crate) fn is_usable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && first < 240
}

pub(crate) fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    if bits == 0 {
        return None;
    }
    let ones = bits.leading_ones();
    if ones + bits.trailing_zeros() != 32 {
        return None;
    }
    u8::try_from(ones).ok()
}

/// Build a DHCPv4 DISCOVER or REQUEST packet.
///
/// When `client_ip` is `Some` (ProxyDHCP unicast Stage 2 on UDP port 4011),
/// sets `ciaddr = client_ip` and clears the broadcast flag.
pub(crate) fn build_dhcp_packet(
    mac: MacAddress,
    arch: ClientArch,
    xid: u32,
    msg_type: u8,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    client_ip: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut header = DhcpHeader::new_zeroed();
    header.op = 1;
    header.hardware_type = 1;
    header.hardware_address_len = 6;
    header.transaction_id.set(xid);
    if let Some(ciaddr) = client_ip {
        // Unicast ProxyDHCP REQUEST: set ciaddr, leave broadcast flag 0.
        header.client_ip = ciaddr.octets();
    } else {
        // Servers must reply to 255.255.255.255 before an IP is bound.
        header.flags.set(FLAG_BROADCAST);
    }
    header
        .client_hardware_address
        .copy_from_slice(mac.as_bytes());
    header.magic_cookie = DHCP_MAGIC_COOKIE;
    let mut pkt = header.as_bytes().to_vec();

    // Option 53: DHCP Message Type
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
    // Option 57: Max DHCP Message Size = 1472
    pkt.extend_from_slice(&[OPT_MAX_MSG_SIZE, 2, 0x05, 0xc0]);
    // Option 93: Client System Architecture Type (RFC 4578)
    let arch_bytes = arch.arch_id().to_be_bytes();
    pkt.extend_from_slice(&[OPT_CLIENT_ARCH, 2, arch_bytes[0], arch_bytes[1]]);
    // Option 94: Client Network Interface Identifier
    let ndi = arch.ndi();
    pkt.extend_from_slice(&[OPT_CLIENT_NDI, 3, ndi[0], ndi[1], ndi[2]]);
    // Option 60: Vendor Class Identifier (PXEClient)
    let vendor_class = arch.vendor_class();
    pkt.push(OPT_VENDOR_CLASS);
    pkt.push(u8::try_from(vendor_class.len()).expect("vendor class fits in DHCP option"));
    pkt.extend_from_slice(vendor_class);
    // Option 55: Parameter Request List
    pkt.extend_from_slice(&[
        OPT_PARAM_LIST,
        5,
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_VENDOR_CLASS,
        OPT_TFTP_SERVER,
        OPT_BOOTFILE,
    ]);

    if let Some(ip) = requested_ip {
        pkt.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
        pkt.extend_from_slice(&ip.octets());
    }
    if let Some(sid) = server_id {
        pkt.extend_from_slice(&[OPT_SERVER_ID, 4]);
        pkt.extend_from_slice(&sid.octets());
    }

    pkt.push(OPT_END);
    // Pad to standard 300-byte minimum BOOTP length.
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
    pkt
}

/// Parse an incoming DHCPv4 reply packet (`BOOTREPLY`).
pub(crate) fn parse_dhcp_reply(data: &[u8]) -> Option<ParsedDhcpReply> {
    let (header, options) = DhcpHeader::ref_from_prefix(data).ok()?;
    if header.op != 2
        || header.hardware_type != 1
        || header.hardware_address_len != 6
        || header.magic_cookie != DHCP_MAGIC_COOKIE
    {
        return None;
    }

    let mut msg_type = None;
    let mut subnet_mask = None;
    let mut router = None;
    let mut server_id = None;
    let mut vendor_class = None;
    let mut opt_tftp_server_name = None;
    let mut opt_bootfile = None;

    let mut parse_opts = |slice: &[u8], allow_overload: bool| -> u8 {
        let mut overload_val = 0u8;
        let mut i = 0;
        while i < slice.len() {
            let code = slice[i];
            i += 1;
            if code == 0 {
                continue;
            }
            if code == OPT_END {
                break;
            }
            if i >= slice.len() {
                break;
            }
            let len = usize::from(slice[i]);
            i += 1;
            if i + len > slice.len() {
                break;
            }
            let val = &slice[i..i + len];
            i += len;

            match code {
                OPT_MSG_TYPE if len == 1 => msg_type = Some(val[0]),
                OPT_OVERLOAD if allow_overload && len == 1 => overload_val = val[0],
                OPT_SUBNET_MASK if len == 4 => {
                    subnet_mask = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_ROUTER if len >= 4 => {
                    router = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_SERVER_ID if len == 4 => {
                    server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                }
                OPT_VENDOR_CLASS => {
                    if let Some(s) = cstr_trim(val) {
                        vendor_class = Some(s);
                    }
                }
                OPT_TFTP_SERVER => {
                    if let Some(s) = cstr_trim(val) {
                        opt_tftp_server_name = Some(s);
                    }
                }
                OPT_BOOTFILE => {
                    if let Some(s) = cstr_trim(val) {
                        opt_bootfile = Some(s);
                    }
                }
                _ => {}
            }
        }
        overload_val
    };

    let overload = parse_opts(options, true);
    if (overload & 1) != 0 {
        let _ = parse_opts(&header.boot_file, false);
    }
    if (overload & 2) != 0 {
        let _ = parse_opts(&header.server_name, false);
    }

    let bootfile = opt_bootfile.or_else(|| {
        if (overload & 1) == 0 {
            cstr_trim(&header.boot_file)
        } else {
            None
        }
    });
    let tftp_server_name = opt_tftp_server_name.or_else(|| {
        if (overload & 2) == 0 {
            cstr_trim(&header.server_name)
        } else {
            None
        }
    });

    Some(ParsedDhcpReply {
        msg_type: msg_type?,
        xid: header.transaction_id.get(),
        chaddr: header.client_hardware_address,
        yiaddr: header.your_ip.into(),
        siaddr: header.server_ip.into(),
        subnet_mask,
        router,
        server_id,
        vendor_class,
        tftp_server_name,
        bootfile,
    })
}

/// Query a PXE 2.1 ProxyDHCP server on UDP port 4011 after obtaining an IPv4 lease.
#[expect(
    clippy::too_many_arguments,
    reason = "existing signature; bundle into a struct if touched further"
)]
fn query_proxy_dhcp_4011(
    phy: &mut NetDevicePhy<'_>,
    iface: &mut Interface,
    mac: MacAddress,
    arch: ClientArch,
    client_ip: Ipv4Addr,
    prefix_len: u8,
    gateway: Option<Ipv4Addr>,
    proxy_ip: Ipv4Addr,
) -> Option<ParsedDhcpReply> {
    iface.update_ip_addrs(|addrs| {
        addrs.clear();
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(client_ip), prefix_len));
    });
    if let Some(gw) = gateway {
        let _ = iface.routes_mut().add_default_ipv4_route(gw);
    }

    let rx_buf = PacketBuffer::new(
        alloc::vec![PacketMetadata::EMPTY; 4],
        alloc::vec![0u8; 2048],
    );
    let tx_buf = PacketBuffer::new(
        alloc::vec![PacketMetadata::EMPTY; 4],
        alloc::vec![0u8; 2048],
    );
    let mut socket = udp::Socket::new(rx_buf, tx_buf);
    if socket.bind(PROXY_DHCP_LOCAL_PORT).is_err() {
        return None;
    }

    let mut sockets = SocketSet::new(alloc::vec![]);
    let handle = sockets.add(socket);

    let b = mac.as_bytes();
    let xid = u32::from_be_bytes([b[2], b[3], b[4], b[5]])
        ^ u32::try_from(time::rdtsc() & u64::from(u32::MAX)).expect("masked to u32")
        ^ 0x4011;
    let req = build_dhcp_packet(mac, arch, xid, MSG_REQUEST, None, None, Some(client_ip));
    let target = IpEndpoint::new(IpAddress::Ipv4(proxy_ip), PROXY_DHCP_PORT);

    log::info!("net-boot: ProxyDHCP REQUEST to {proxy_ip}:{PROXY_DHCP_PORT}");
    for _attempt in 0..3 {
        let _ = sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&req, target);

        let deadline = time::Timeout::from_ms(1500);
        while !deadline.is_expired() {
            phy.reset_rx_budget();
            iface.poll(super::smoltcp_now(), phy, &mut sockets);
            let sock = sockets.get_mut::<udp::Socket>(handle);
            while let Ok((data, meta)) = sock.recv() {
                if meta.endpoint.addr != IpAddress::Ipv4(proxy_ip)
                    || meta.endpoint.port != PROXY_DHCP_PORT
                {
                    continue;
                }
                if let Some(reply) = parse_dhcp_reply(data)
                    && reply.xid == xid
                    && reply.chaddr == *mac.as_bytes()
                    && reply.msg_type == MSG_ACK
                {
                    log::info!(
                        "net-boot: ProxyDHCP ACK from {proxy_ip}:{PROXY_DHCP_PORT} siaddr={} bootfile={:?}",
                        reply.siaddr,
                        reply.bootfile
                    );
                    return Some(reply);
                }
            }
            time::delay_ms(5);
        }
    }
    log::warn!("net-boot: ProxyDHCP REQUEST to {proxy_ip}:{PROXY_DHCP_PORT} timed out");
    None
}

/// Run a DHCPv4 `DISCOVER -> OFFER -> REQUEST -> ACK` handshake on `iface`,
/// with PXE 2.1 ProxyDHCP (UDP port 4011) support when the main DHCP server
/// does not advertise a bootfile.
pub fn acquire_lease(
    phy: &mut NetDevicePhy<'_>,
    iface: &mut Interface,
    mac: MacAddress,
    arch: ClientArch,
) -> Result<DhcpLease, NetBootError> {
    // Allow receiving broadcast replies before an IP is assigned.
    iface.update_ip_addrs(|addrs| {
        addrs.clear();
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0));
    });

    let rx_buf = PacketBuffer::new(
        alloc::vec![PacketMetadata::EMPTY; 8],
        alloc::vec![0u8; 4096],
    );
    let tx_buf = PacketBuffer::new(
        alloc::vec![PacketMetadata::EMPTY; 4],
        alloc::vec![0u8; 2048],
    );
    let mut socket = udp::Socket::new(rx_buf, tx_buf);
    socket
        .bind(DHCP_CLIENT_PORT)
        .map_err(|_| NetBootError::DhcpFailed)?;

    let mut sockets = SocketSet::new(alloc::vec![]);
    let handle = sockets.add(socket);

    let b = mac.as_bytes();
    let xid = u32::from_be_bytes([b[2], b[3], b[4], b[5]])
        ^ u32::try_from(time::rdtsc() & u64::from(u32::MAX)).expect("masked to u32");
    let bcast = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::BROADCAST), DHCP_SERVER_PORT);

    // Phase 1: DISCOVER -> collect IP OFFER and optional ProxyDHCP OFFER.
    let mut offer: Option<ParsedDhcpReply> = None;
    let mut proxy_offer: Option<ParsedDhcpReply> = None;
    let discover = build_dhcp_packet(mac, arch, xid, MSG_DISCOVER, None, None, None);

    for attempt in 0..4 {
        let _ = sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&discover, bcast);
        log::info!("net-boot: DHCP DISCOVER (attempt {})", attempt + 1);

        let deadline = time::Timeout::from_ms(2000);
        let mut proxy_grace: Option<time::Timeout> = None;
        while !deadline.is_expired() {
            let now = super::smoltcp_now();
            phy.reset_rx_budget();
            iface.poll(now, phy, &mut sockets);
            let sock = sockets.get_mut::<udp::Socket>(handle);
            while let Ok((data, meta)) = sock.recv() {
                if meta.endpoint.port != DHCP_SERVER_PORT {
                    continue;
                }
                if let Some(reply) = parse_dhcp_reply(data)
                    && reply.xid == xid
                    && reply.chaddr == *mac.as_bytes()
                    && reply.msg_type == MSG_OFFER
                {
                    if is_usable_unicast_ipv4(reply.yiaddr) && offer.is_none() {
                        let has_bootfile = reply.bootfile.is_some();
                        offer = Some(reply);
                        if !has_bootfile && proxy_offer.is_none() {
                            // Wait briefly for a concurrent ProxyDHCP OFFER.
                            proxy_grace = Some(time::Timeout::from_ms(300));
                        }
                    } else if reply.yiaddr.is_unspecified()
                        && reply.is_proxy_offer()
                        && proxy_offer.is_none()
                    {
                        log::info!(
                            "net-boot: ProxyDHCP OFFER from {:?} bootfile={:?}",
                            reply.reply_server_ip(),
                            reply.bootfile
                        );
                        proxy_offer = Some(reply);
                    }
                }
            }
            if let Some(ref ip_offer) = offer {
                let done = ip_offer.bootfile.is_some()
                    || proxy_offer.is_some()
                    || proxy_grace.as_ref().is_some_and(|t| t.is_expired());
                if done {
                    break;
                }
            }
            time::delay_ms(5);
        }
        if offer.is_some() {
            break;
        }
    }

    let offer = offer.ok_or(NetBootError::DhcpTimeout)?;
    let server_ip = offer.server_id.unwrap_or(offer.siaddr);
    log::info!(
        "net-boot: DHCP OFFER ip={} server={}",
        offer.yiaddr,
        server_ip
    );

    // Phase 2: REQUEST -> ACK with the main DHCP server.
    let request = build_dhcp_packet(
        mac,
        arch,
        xid,
        MSG_REQUEST,
        Some(offer.yiaddr),
        Some(server_ip),
        None,
    );
    let mut ack: Option<ParsedDhcpReply> = None;

    for attempt in 0..4 {
        let _ = sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&request, bcast);
        log::debug!("net-boot: DHCP REQUEST (attempt {})", attempt + 1);

        let deadline = time::Timeout::from_ms(2000);
        while !deadline.is_expired() {
            let now = super::smoltcp_now();
            phy.reset_rx_budget();
            iface.poll(now, phy, &mut sockets);
            let sock = sockets.get_mut::<udp::Socket>(handle);
            while let Ok((data, meta)) = sock.recv() {
                if meta.endpoint.port != DHCP_SERVER_PORT {
                    continue;
                }
                if let Some(reply) = parse_dhcp_reply(data)
                    && reply.xid == xid
                    && reply.chaddr == *mac.as_bytes()
                {
                    if let Some(sid) = reply.server_id
                        && !server_ip.is_unspecified()
                        && sid != server_ip
                    {
                        continue;
                    }
                    if reply.msg_type == MSG_NAK {
                        return Err(NetBootError::DhcpFailed);
                    }
                    if reply.msg_type == MSG_ACK
                        && reply.yiaddr == offer.yiaddr
                        && is_usable_unicast_ipv4(reply.yiaddr)
                    {
                        ack = Some(reply);
                        break;
                    }
                }
            }
            if ack.is_some() {
                break;
            }
            time::delay_ms(5);
        }
        if ack.is_some() {
            break;
        }
    }

    let ack = ack.ok_or(NetBootError::DhcpTimeout)?;
    let prefix_len = ack
        .subnet_mask
        .or(offer.subnet_mask)
        .and_then(mask_to_prefix_len)
        .unwrap_or(24);
    let gateway = ack
        .router
        .or(offer.router)
        .filter(|&ip| is_usable_unicast_ipv4(ip));
    let mut next_server = if !ack.siaddr.is_unspecified() {
        Some(ack.siaddr)
    } else if !offer.siaddr.is_unspecified() {
        Some(offer.siaddr)
    } else {
        None
    };
    let mut tftp_server_name = ack.tftp_server_name.or(offer.tftp_server_name);
    let mut bootfile = ack.bootfile.or(offer.bootfile);

    // Phase 3: If main DHCP gave no bootfile, use ProxyDHCP (direct OFFER or UDP 4011).
    if bootfile.is_none()
        && let Some(po) = proxy_offer
    {
        let proxy_control_ip = po.reply_server_ip();
        let proxy_boot_ip = po.boot_server_ip();
        if po.bootfile.is_some() {
            bootfile = po.bootfile;
            if po.tftp_server_name.is_some() {
                tftp_server_name = po.tftp_server_name;
            }
            if let Some(bs) = proxy_boot_ip {
                next_server = Some(bs);
            }
        } else if let Some(proxy_ip) = proxy_control_ip {
            drop(sockets);
            if let Some(proxy_ack) = query_proxy_dhcp_4011(
                phy, iface, mac, arch, ack.yiaddr, prefix_len, gateway, proxy_ip,
            ) {
                let ack_boot_ip = proxy_ack.boot_server_ip();
                if proxy_ack.bootfile.is_some() {
                    bootfile = proxy_ack.bootfile;
                }
                if proxy_ack.tftp_server_name.is_some() {
                    tftp_server_name = proxy_ack.tftp_server_name;
                }
                next_server = ack_boot_ip.or(Some(proxy_ip));
            }
        }
    }

    Ok(DhcpLease {
        client_ip: ack.yiaddr,
        prefix_len,
        gateway,
        server_ip: ack.server_id.unwrap_or(server_ip),
        next_server,
        tftp_server_name,
        bootfile,
    })
}
