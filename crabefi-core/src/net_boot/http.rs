//! Minimal HTTP/1.1 GET client over `smoltcp` TCP.
//!
//! Supports `http://<ipv4>[:port]/<path>` URLs (as used in UEFI HTTP Boot and
//! DHCP option 67). Enforces a hard [`MAX_DOWNLOAD_BYTES`] cap and rejects
//! chunked transfer encoding cleanly.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Interface, SocketSet};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::wire::{IpAddress, IpEndpoint};

use crate::net_boot::phy::NetDevicePhy;
use crate::net_boot::{DownloadBuffer, MAX_DOWNLOAD_BYTES, NetBootError};
use crate::time;

const HTTP_LOCAL_PORT: u16 = 49400;
const MAX_HEADER_BYTES: usize = 8192;
const OVERALL_TIMEOUT_MS: u64 = 120_000;

/// Parsed `http://<ipv4>[:port]/<path>` target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub host: Ipv4Addr,
    pub port: u16,
    pub path: String,
}

/// Parse an `http://<ipv4>[:port]/<path>` URL.
pub fn parse_http_url(url: &str) -> Result<HttpUrl, NetBootError> {
    let prefix = url.get(..7).ok_or(NetBootError::InvalidUrl)?;
    if !prefix.eq_ignore_ascii_case("http://") {
        return Err(NetBootError::InvalidUrl);
    }
    let rest = &url[7..];
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    // Reject whitespace and control characters in the request-target to
    // prevent HTTP request-line / header injection from untrusted DHCP data.
    if path
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || !b.is_ascii())
    {
        return Err(NetBootError::InvalidUrl);
    }
    let (host_str, port) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            let port = p.parse::<u16>().map_err(|_| NetBootError::InvalidUrl)?;
            if port == 0 {
                return Err(NetBootError::InvalidUrl);
            }
            (h, port)
        }
        None => (authority, 80),
    };
    let host = host_str
        .parse::<Ipv4Addr>()
        .map_err(|_| NetBootError::InvalidUrl)?;
    Ok(HttpUrl {
        host,
        port,
        path: String::from(path),
    })
}

/// Parsed HTTP response header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HttpResponseHead {
    pub status_code: u16,
    pub content_length: Option<usize>,
    pub header_end: usize,
}

/// Parse HTTP/1.x status line and headers up to `\r\n\r\n`.
pub(crate) fn parse_response_head(buf: &[u8]) -> Result<Option<HttpResponseHead>, NetBootError> {
    let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        // Guard against an attacker sending an unbounded header without CRLFCRLF.
        if buf.len() > MAX_HEADER_BYTES {
            return Err(NetBootError::HttpFailed);
        }
        return Ok(None);
    };
    if pos > MAX_HEADER_BYTES {
        return Err(NetBootError::HttpFailed);
    }

    let head = core::str::from_utf8(&buf[..pos]).map_err(|_| NetBootError::HttpFailed)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(NetBootError::HttpFailed)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(NetBootError::HttpFailed)?;
    if !version.starts_with("HTTP/1.") {
        return Err(NetBootError::HttpFailed);
    }
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(NetBootError::HttpFailed)?;

    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let val = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let len = val.parse::<usize>().map_err(|_| NetBootError::HttpFailed)?;
                if len > MAX_DOWNLOAD_BYTES {
                    return Err(NetBootError::ImageTooLarge);
                }
                if let Some(prev) = content_length
                    && prev != len
                {
                    return Err(NetBootError::HttpFailed);
                }
                content_length = Some(len);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && !val.eq_ignore_ascii_case("identity")
            {
                return Err(NetBootError::HttpUnsupportedEncoding);
            }
        }
    }

    Ok(Some(HttpResponseHead {
        status_code,
        content_length,
        header_end: pos + 4,
    }))
}

/// Download a file via HTTP/1.1 GET into a page-backed buffer.
pub fn download(
    phy: &mut NetDevicePhy<'_>,
    iface: &mut Interface,
    url: &HttpUrl,
) -> Result<DownloadBuffer, NetBootError> {
    let rx_buf = SocketBuffer::new(alloc::vec![0u8; 64 * 1024]);
    let tx_buf = SocketBuffer::new(alloc::vec![0u8; 4096]);
    let socket = tcp::Socket::new(rx_buf, tx_buf);

    let mut sockets = SocketSet::new(alloc::vec![]);
    let handle = sockets.add(socket);

    let remote = IpEndpoint::new(IpAddress::Ipv4(url.host), url.port);
    let local_port = HTTP_LOCAL_PORT.wrapping_add((time::rdtsc() & 0x0fff) as u16);

    log::info!(
        "net-boot: HTTP GET http://{}:{}{}",
        url.host,
        url.port,
        url.path
    );

    sockets
        .get_mut::<tcp::Socket>(handle)
        .connect(iface.context(), remote, local_port)
        .map_err(|_| NetBootError::HttpFailed)?;

    // Wait for TCP handshake (up to 5 s).
    let connect_deadline = time::Timeout::from_ms(5000);
    while !connect_deadline.is_expired() {
        phy.reset_rx_budget();
        iface.poll(super::smoltcp_now(), phy, &mut sockets);
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        if sock.may_send() {
            break;
        }
        if sock.state() == TcpState::Closed {
            return Err(NetBootError::HttpFailed);
        }
        time::delay_us(500);
    }
    if !sockets.get_mut::<tcp::Socket>(handle).may_send() {
        return Err(NetBootError::HttpTimeout);
    }

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: CrabEFI\r\nConnection: close\r\n\r\n",
        url.path, url.host, url.port
    );
    let req_bytes = req.as_bytes();
    let mut sent = 0usize;
    let send_deadline = time::Timeout::from_ms(5000);
    while sent < req_bytes.len() {
        if send_deadline.is_expired() {
            return Err(NetBootError::HttpTimeout);
        }
        phy.reset_rx_budget();
        iface.poll(super::smoltcp_now(), phy, &mut sockets);
        let sock = sockets.get_mut::<tcp::Socket>(handle);
        if !sock.may_send() {
            return Err(NetBootError::HttpFailed);
        }
        let n = sock
            .send_slice(&req_bytes[sent..])
            .map_err(|_| NetBootError::HttpFailed)?;
        sent += n;
        if sent < req_bytes.len() {
            time::delay_us(200);
        }
    }

    let mut raw_head = Vec::new();
    let mut parsed_head: Option<HttpResponseHead> = None;
    let mut body = DownloadBuffer::new();
    let mut idle_deadline = time::Timeout::from_ms(10_000);
    let total_deadline = time::Timeout::from_ms(OVERALL_TIMEOUT_MS);

    loop {
        if total_deadline.is_expired() {
            return Err(NetBootError::HttpTimeout);
        }
        phy.reset_rx_budget();
        iface.poll(super::smoltcp_now(), phy, &mut sockets);
        let sock = sockets.get_mut::<tcp::Socket>(handle);

        let mut got_bytes = false;
        while sock.can_recv() {
            let chunk_res = sock.recv(|data| {
                if data.is_empty() {
                    return (0, Ok(()));
                }
                if parsed_head.is_none() {
                    if raw_head.len().saturating_add(data.len()) > MAX_HEADER_BYTES + 64 * 1024 {
                        return (data.len(), Err(NetBootError::HttpFailed));
                    }
                    raw_head.extend_from_slice(data);
                    match parse_response_head(&raw_head) {
                        Ok(Some(head)) => {
                            if head.status_code != 200 {
                                return (
                                    data.len(),
                                    Err(NetBootError::HttpStatus(head.status_code)),
                                );
                            }
                            if let Some(cl) = head.content_length
                                && let Err(e) = body.reserve(cl)
                            {
                                return (data.len(), Err(e));
                            }
                            let leftover = &raw_head[head.header_end..];
                            if let Err(e) = body.extend_from_slice(leftover) {
                                return (data.len(), Err(e));
                            }
                            parsed_head = Some(head);
                            raw_head.clear();
                        }
                        Ok(None) => {}
                        Err(e) => return (data.len(), Err(e)),
                    }
                } else if let Err(e) = body.extend_from_slice(data) {
                    return (data.len(), Err(e));
                }
                (data.len(), Ok(()))
            });

            match chunk_res {
                Ok(Ok(())) => got_bytes = true,
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }

        if let Some(head) = parsed_head
            && let Some(expected) = head.content_length
            && body.len() >= expected
        {
            body.truncate(expected);
            sock.close();
            phy.reset_rx_budget();
            iface.poll(super::smoltcp_now(), phy, &mut sockets);
            log::info!("net-boot: HTTP complete ({} bytes)", body.len());
            return Ok(body);
        }

        let state = sock.state();
        if !sock.may_recv()
            || matches!(
                state,
                TcpState::CloseWait | TcpState::LastAck | TcpState::TimeWait | TcpState::Closed
            )
        {
            let clean_fin = matches!(
                state,
                TcpState::CloseWait | TcpState::LastAck | TcpState::TimeWait
            );
            if let Some(head) = parsed_head {
                if let Some(expected) = head.content_length {
                    if body.len() < expected {
                        return Err(NetBootError::HttpFailed);
                    }
                } else if !clean_fin {
                    // Without Content-Length, a RST/Closed abort is a truncated transfer.
                    return Err(NetBootError::HttpFailed);
                }
                log::info!("net-boot: HTTP complete ({} bytes)", body.len());
                return Ok(body);
            }
            return Err(NetBootError::HttpFailed);
        }

        if got_bytes {
            idle_deadline = time::Timeout::from_ms(10_000);
        } else if idle_deadline.is_expired() {
            return Err(NetBootError::HttpTimeout);
        } else {
            time::delay_us(200);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_url_parser_handles_default_and_explicit_port() {
        let u1 = parse_http_url("http://10.0.2.2/boot/hello.efi").unwrap();
        assert_eq!(u1.host, Ipv4Addr::new(10, 0, 2, 2));
        assert_eq!(u1.port, 80);
        assert_eq!(u1.path, "/boot/hello.efi");

        let u2 = parse_http_url("http://10.93.130.10:8080/uki.efi").unwrap();
        assert_eq!(u2.host, Ipv4Addr::new(10, 93, 130, 10));
        assert_eq!(u2.port, 8080);
        assert_eq!(u2.path, "/uki.efi");

        assert!(parse_http_url("https://10.0.2.2/a").is_err());
        assert!(parse_http_url("http://example.com/a").is_err());
        assert!(parse_http_url("http://10.0.2.2/a b").is_err());
        assert!(parse_http_url("http://10.0.2.2/a\r\nHost: evil").is_err());
        assert!(parse_http_url("HTTP://10.0.2.2/boot.efi").is_ok());
    }

    #[test]
    fn http_response_head_validates_status_length_and_rejects_chunked() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\nBODY";
        let head = parse_response_head(ok).unwrap().unwrap();
        assert_eq!(head.status_code, 200);
        assert_eq!(head.content_length, Some(4096));
        assert_eq!(&ok[head.header_end..], b"BODY");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            parse_response_head(chunked),
            Err(NetBootError::HttpUnsupportedEncoding)
        );
        let gzip = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert_eq!(
            parse_response_head(gzip),
            Err(NetBootError::HttpUnsupportedEncoding)
        );

        let conflicting = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n";
        assert_eq!(
            parse_response_head(conflicting),
            Err(NetBootError::HttpFailed)
        );

        let huge = b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n";
        assert_eq!(parse_response_head(huge), Err(NetBootError::ImageTooLarge));
    }
}
