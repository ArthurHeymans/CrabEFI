//! Minimal TFTP client (RFC 1350 + RFC 2347/2348 `blksize`/`tsize`) over `smoltcp` UDP.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::iface::{Interface, SocketSet};
use smoltcp::socket::udp::{self, PacketBuffer, PacketMetadata};
use smoltcp::wire::{IpAddress, IpEndpoint};

use crate::net_boot::phy::NetDevicePhy;
use crate::net_boot::{DownloadBuffer, MAX_DOWNLOAD_BYTES, NetBootError};
use crate::time;

const TFTP_PORT: u16 = 69;
const TFTP_LOCAL_PORT: u16 = 49152;
const OP_RRQ: u16 = 1;
const OP_DATA: u16 = 3;
const OP_ACK: u16 = 4;
const OP_ERROR: u16 = 5;
const OP_OACK: u16 = 6;

const DEFAULT_BLKSIZE: usize = 512;
const PREFERRED_BLKSIZE: usize = 1468;
const MAX_BLOCK_RETRIES: u32 = 8;
const OVERALL_TIMEOUT_MS: u64 = 120_000;

/// Build a TFTP RRQ packet requesting octet mode, `blksize=1468`, and `tsize=0`.
pub(crate) fn build_rrq(filename: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(filename.len() + 48);
    pkt.extend_from_slice(&OP_RRQ.to_be_bytes());
    pkt.extend_from_slice(filename.as_bytes());
    pkt.push(0);
    pkt.extend_from_slice(b"octet\x00");
    pkt.extend_from_slice(b"blksize\x001468\x00");
    pkt.extend_from_slice(b"tsize\x000\x00");
    pkt
}

/// Parse an OACK packet's options (`blksize`, `tsize`).
pub(crate) fn parse_oack(data: &[u8]) -> Result<(usize, Option<usize>), NetBootError> {
    if data.len() < 2 || u16::from_be_bytes([data[0], data[1]]) != OP_OACK {
        return Err(NetBootError::TftpFailed);
    }
    let mut blksize: Option<usize> = None;
    let mut tsize: Option<usize> = None;
    let mut fields = data[2..].split(|&b| b == 0);
    while let Some(k) = fields.next() {
        if k.is_empty() {
            break;
        }
        let Some(v) = fields.next() else {
            return Err(NetBootError::TftpFailed);
        };
        let key = core::str::from_utf8(k).map_err(|_| NetBootError::TftpFailed)?;
        let val = core::str::from_utf8(v).map_err(|_| NetBootError::TftpFailed)?;
        if key.eq_ignore_ascii_case("blksize") {
            if blksize.is_some() {
                return Err(NetBootError::TftpFailed);
            }
            let parsed = val.parse::<usize>().map_err(|_| NetBootError::TftpFailed)?;
            if !(8..=PREFERRED_BLKSIZE).contains(&parsed) {
                return Err(NetBootError::TftpFailed);
            }
            blksize = Some(parsed);
        } else if key.eq_ignore_ascii_case("tsize") {
            if tsize.is_some() {
                return Err(NetBootError::TftpFailed);
            }
            let parsed = val.parse::<usize>().map_err(|_| NetBootError::TftpFailed)?;
            if parsed > MAX_DOWNLOAD_BYTES {
                return Err(NetBootError::ImageTooLarge);
            }
            tsize = Some(parsed);
        }
    }
    Ok((blksize.unwrap_or(DEFAULT_BLKSIZE), tsize))
}

fn build_ack(block: u16) -> [u8; 4] {
    let op = OP_ACK.to_be_bytes();
    let blk = block.to_be_bytes();
    [op[0], op[1], blk[0], blk[1]]
}

/// Download `filename` from `server` via TFTP into a page-backed buffer.
pub fn download(
    phy: &mut NetDevicePhy<'_>,
    iface: &mut Interface,
    server: Ipv4Addr,
    filename: &str,
) -> Result<DownloadBuffer, NetBootError> {
    let rx_buf = PacketBuffer::new(
        alloc::vec![PacketMetadata::EMPTY; 8],
        alloc::vec![0u8; 16 * 1024],
    );
    let tx_buf = PacketBuffer::new(
        alloc::vec![PacketMetadata::EMPTY; 4],
        alloc::vec![0u8; 2048],
    );
    let mut socket = udp::Socket::new(rx_buf, tx_buf);
    let local_port = TFTP_LOCAL_PORT.wrapping_add((time::rdtsc() & 0x0fff) as u16);
    socket
        .bind(local_port)
        .map_err(|_| NetBootError::TftpFailed)?;

    let mut sockets = SocketSet::new(alloc::vec![]);
    let handle = sockets.add(socket);

    let rrq = build_rrq(filename);
    let server_ep = IpEndpoint::new(IpAddress::Ipv4(server), TFTP_PORT);

    let mut blksize = DEFAULT_BLKSIZE;
    let mut expected_tsize: Option<usize> = None;
    let mut peer_ep: Option<IpEndpoint> = None;
    let mut expected_block: u16 = 1;
    let mut out = DownloadBuffer::new();
    let mut last_tx: Vec<u8> = rrq;
    let mut tx_target = server_ep;
    let total_deadline = time::Timeout::from_ms(OVERALL_TIMEOUT_MS);

    log::info!("net-boot: TFTP GET tftp://{}/{}", server, filename);

    let mut retries = 0u32;
    while retries < MAX_BLOCK_RETRIES {
        if total_deadline.is_expired() {
            return Err(NetBootError::TftpTimeout);
        }
        let _ = sockets
            .get_mut::<udp::Socket>(handle)
            .send_slice(&last_tx, tx_target);

        let mut timeout = time::Timeout::from_ms(1500);
        while !timeout.is_expired() {
            if total_deadline.is_expired() {
                return Err(NetBootError::TftpTimeout);
            }
            let now = super::smoltcp_now();
            phy.reset_rx_budget();
            iface.poll(now, phy, &mut sockets);

            let mut progressed = false;
            loop {
                let mut reply_ack: Option<[u8; 4]> = None;
                let mut finished = false;
                {
                    let sock = sockets.get_mut::<udp::Socket>(handle);
                    let Ok((data, meta)) = sock.recv() else {
                        break;
                    };
                    if data.len() < 2 {
                        continue;
                    }
                    // Before locking the server TID, still require the source IP
                    // to match the requested TFTP server; afterwards require the
                    // exact IP + TID endpoint.
                    match peer_ep {
                        Some(expected_peer) if meta.endpoint != expected_peer => continue,
                        None if meta.endpoint.addr != IpAddress::Ipv4(server) => continue,
                        _ => {}
                    }

                    let opcode = u16::from_be_bytes([data[0], data[1]]);
                    match opcode {
                        OP_OACK if peer_ep.is_none() => {
                            let (negotiated_blk, tsize) = parse_oack(data)?;
                            blksize = negotiated_blk;
                            expected_tsize = tsize;
                            if let Some(sz) = tsize {
                                out.reserve(sz)?;
                            }
                            peer_ep = Some(meta.endpoint);
                            tx_target = meta.endpoint;
                            let ack0 = build_ack(0);
                            last_tx = ack0.to_vec();
                            reply_ack = Some(ack0);
                            progressed = true;
                        }
                        OP_DATA if data.len() >= 4 => {
                            let block = u16::from_be_bytes([data[2], data[3]]);
                            let payload = &data[4..];
                            if block == expected_block {
                                if payload.len() > blksize {
                                    return Err(NetBootError::TftpFailed);
                                }
                                if peer_ep.is_none() {
                                    peer_ep = Some(meta.endpoint);
                                    tx_target = meta.endpoint;
                                }
                                out.extend_from_slice(payload)?;
                                let ack = build_ack(block);
                                last_tx = ack.to_vec();
                                reply_ack = Some(ack);
                                expected_block = expected_block.wrapping_add(1);
                                progressed = true;
                                finished = payload.len() < blksize;
                            }
                            // RFC 1123 §4.2.3.1: do not re-ACK duplicate DATA packets
                            // (prevents Sorcerer's Apprentice); retransmit only on timeout.
                        }
                        OP_ERROR => {
                            log::warn!("net-boot: TFTP server returned ERROR");
                            return Err(NetBootError::TftpFailed);
                        }
                        _ => {}
                    }
                }

                if let Some(ack) = reply_ack {
                    let _ = sockets
                        .get_mut::<udp::Socket>(handle)
                        .send_slice(&ack, tx_target);
                }

                if finished {
                    // Flush final ACK out to wire before returning.
                    phy.reset_rx_budget();
                    iface.poll(super::smoltcp_now(), phy, &mut sockets);
                    if let Some(expected) = expected_tsize
                        && out.len() != expected
                    {
                        log::warn!(
                            "net-boot: TFTP size mismatch (got {}, expected {})",
                            out.len(),
                            expected
                        );
                        return Err(NetBootError::TftpFailed);
                    }
                    log::info!(
                        "net-boot: TFTP complete ({} bytes, blksize={})",
                        out.len(),
                        blksize
                    );
                    return Ok(out);
                }
            }

            if progressed {
                retries = 0;
                timeout = time::Timeout::from_ms(1500);
            } else {
                time::delay_us(200);
            }
        }
        retries += 1;
    }

    Err(NetBootError::TftpTimeout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tftp_rrq_and_oack_parsing() {
        let rrq = build_rrq("hello.efi");
        assert_eq!(&rrq[0..2], &OP_RRQ.to_be_bytes());
        assert!(rrq.windows(9).any(|w| w == b"hello.efi"));
        assert!(rrq.windows(7).any(|w| w == b"blksize"));

        let mut oack = Vec::new();
        oack.extend_from_slice(&OP_OACK.to_be_bytes());
        oack.extend_from_slice(b"blksize\01468\0tsize\04096\0");
        assert_eq!(parse_oack(&oack).unwrap(), (1468, Some(4096)));

        // Reject oversized tsize above MAX_DOWNLOAD_BYTES
        let mut huge = Vec::new();
        huge.extend_from_slice(&OP_OACK.to_be_bytes());
        huge.extend_from_slice(b"tsize\0999999999\0");
        assert_eq!(parse_oack(&huge), Err(NetBootError::ImageTooLarge));
    }
}
