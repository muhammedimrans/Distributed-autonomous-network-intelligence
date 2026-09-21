//! Shared IPv4/IPv6 packet helpers and circuit return-address encoding.
#![allow(dead_code)]
//!
//! Return prefix (prepended before IP payload on the circuit):
//!   `[0xF4][ipv4 4B][port 2B]`  — 7 bytes (tagged IPv4)
//!   `[0xF6][ipv6 16B][port 2B]` — 19 bytes (tagged IPv6)
//!
//! Tags 0xF4/0xF6 are outside the unicast IPv4 first-octet range (1–223),
//! eliminating the collision with addresses in 4.x.x.x and 6.x.x.x.
//!
//! Phase 2 complete: legacy tags 0x04/0x06 and the no-tag prefix are no longer
//! accepted. All relay/exit nodes must run Phase-1 or later before this decoder
//! is deployed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Unambiguous return-prefix tags (outside unicast IPv4 first-octet range 1–223).
pub const RETURN_TAG_V4: u8 = 0xF4;
pub const RETURN_TAG_V6: u8 = 0xF6;

pub const CLIENT_TUN_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
pub const EXIT_TUN_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

pub fn is_ipv4(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && (pkt[0] >> 4) == 4
}

pub fn is_ipv6(pkt: &[u8]) -> bool {
    pkt.len() >= 40 && (pkt[0] >> 4) == 6
}

pub fn is_ip_packet(pkt: &[u8]) -> bool {
    is_ipv4(pkt) || is_ipv6(pkt)
}

pub fn ip_protocol(pkt: &[u8]) -> u8 {
    if is_ipv4(pkt) {
        pkt[9]
    } else if is_ipv6(pkt) {
        pkt[6]
    } else {
        0
    }
}

pub fn ipv4_header_len(pkt: &[u8]) -> usize {
    if !is_ipv4(pkt) {
        return 0;
    }
    ((pkt[0] & 0x0f) as usize) * 4
}

pub fn l4_offset(pkt: &[u8]) -> Option<usize> {
    if is_ipv4(pkt) {
        let ihl = ipv4_header_len(pkt);
        if pkt.len() >= ihl + 8 {
            Some(ihl)
        } else {
            None
        }
    } else if is_ipv6(pkt) {
        if pkt.len() >= 48 {
            Some(40)
        } else {
            None
        }
    } else {
        None
    }
}

pub fn src_ip(pkt: &[u8]) -> Option<IpAddr> {
    if is_ipv4(pkt) {
        Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        )))
    } else if is_ipv6(pkt) {
        let mut o = [0u8; 16];
        o.copy_from_slice(&pkt[8..24]);
        Some(IpAddr::V6(Ipv6Addr::from(o)))
    } else {
        None
    }
}

pub fn dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    if is_ipv4(pkt) {
        Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        )))
    } else if is_ipv6(pkt) {
        let mut o = [0u8; 16];
        o.copy_from_slice(&pkt[24..40]);
        Some(IpAddr::V6(Ipv6Addr::from(o)))
    } else {
        None
    }
}

pub fn encode_return_prefix(addr: SocketAddr) -> Vec<u8> {
    match addr {
        SocketAddr::V4(v4) => {
            let mut b = Vec::with_capacity(7);
            b.push(RETURN_TAG_V4);
            b.extend_from_slice(&v4.ip().octets());
            b.extend_from_slice(&v4.port().to_be_bytes());
            b
        }
        SocketAddr::V6(v6) => {
            let mut b = Vec::with_capacity(19);
            b.push(RETURN_TAG_V6);
            b.extend_from_slice(&v6.ip().octets());
            b.extend_from_slice(&v6.port().to_be_bytes());
            b
        }
    }
}

pub fn decode_return_prefix(payload: &[u8]) -> Option<(SocketAddr, usize)> {
    if payload.len() >= 7 && payload[0] == RETURN_TAG_V4 {
        let ip = Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4]);
        let port = u16::from_be_bytes([payload[5], payload[6]]);
        return Some((SocketAddr::V4(SocketAddrV4::new(ip, port)), 7));
    }
    if payload.len() >= 19 && payload[0] == RETURN_TAG_V6 {
        let mut o = [0u8; 16];
        o.copy_from_slice(&payload[1..17]);
        let port = u16::from_be_bytes([payload[17], payload[18]]);
        return Some((
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(o), port, 0, 0)),
            19,
        ));
    }
    None
}

pub fn is_icmp_echo_request(pkt: &[u8]) -> bool {
    if is_ipv4(pkt) && ip_protocol(pkt) == 1 {
        let ihl = ipv4_header_len(pkt);
        pkt.len() > ihl && pkt[ihl] == 8
    } else if is_ipv6(pkt) && ip_protocol(pkt) == 58 {
        pkt.len() >= 41 && pkt[40] == 128
    } else {
        false
    }
}

/// Client-side loop-back IPv4 ICMP echo request for the V3 circuit health
/// monitor (Runtime-3). Src/dst are fixed, internal, never-routed addresses
/// distinct from the real TUN gateway (`forwarder.rs`'s `10.7.0.1`) — this
/// packet is turned around entirely inside the exit hop's already-existing
/// `is_icmp_echo_request`/`build_icmp_echo_reply` handling (it is never
/// forwarded to the real internet, matching architecture §12.4's loop-cell
/// design: "traverse the full circuit to the exit, which turns it around").
/// `ident`/`seq` are the standard ICMP echo identifier/sequence fields —
/// carrying only a monotonic counter, never a peer address or circuit ID.
pub fn build_icmp_echo_request(ident: u16, seq: u16) -> Vec<u8> {
    const SRC: [u8; 4] = [10, 7, 0, 9];
    const DST: [u8; 4] = [10, 7, 0, 1];
    const PAYLOAD: &[u8] = b"zerohc01"; // 8-byte fixed pattern, no identifying content

    let icmp_len = 8 + PAYLOAD.len();
    let total_len = 20 + icmp_len;

    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // version 4, IHL 5 (no options)
    pkt[1] = 0; // DSCP/ECN
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&seq.to_be_bytes()); // identification
    pkt[6..8].copy_from_slice(&[0, 0]); // flags/fragment offset
    pkt[8] = 64; // TTL
    pkt[9] = 1; // protocol: ICMP
    pkt[10..12].copy_from_slice(&[0, 0]); // header checksum, filled below
    pkt[12..16].copy_from_slice(&SRC);
    pkt[16..20].copy_from_slice(&DST);
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    let icmp_off = 20;
    pkt[icmp_off] = 8; // type: echo request
    pkt[icmp_off + 1] = 0; // code
    pkt[icmp_off + 2..icmp_off + 4].copy_from_slice(&[0, 0]); // checksum, filled below
    pkt[icmp_off + 4..icmp_off + 6].copy_from_slice(&ident.to_be_bytes());
    pkt[icmp_off + 6..icmp_off + 8].copy_from_slice(&seq.to_be_bytes());
    pkt[icmp_off + 8..icmp_off + 8 + PAYLOAD.len()].copy_from_slice(PAYLOAD);
    let icmp_ck = internet_checksum(&pkt[icmp_off..]);
    pkt[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_ck.to_be_bytes());

    pkt
}

pub fn build_icmp_echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    if is_ipv4(request) && ip_protocol(request) == 1 {
        build_icmpv4_echo_reply(request)
    } else if is_ipv6(request) && ip_protocol(request) == 58 {
        build_icmpv6_echo_reply(request)
    } else {
        None
    }
}

fn build_icmpv4_echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    let ihl = ipv4_header_len(request);
    if request.len() < ihl + 8 || request[ihl] != 8 {
        return None;
    }
    let mut reply = request.to_vec();
    reply[12..16].copy_from_slice(&request[16..20]);
    reply[16..20].copy_from_slice(&request[12..16]);
    reply[8] = 64;
    reply[10] = 0;
    reply[11] = 0;
    let ip_ck = internet_checksum(&reply[..ihl]);
    reply[10] = (ip_ck >> 8) as u8;
    reply[11] = (ip_ck & 0xff) as u8;
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let icmp_ck = internet_checksum(&reply[ihl..]);
    reply[ihl + 2] = (icmp_ck >> 8) as u8;
    reply[ihl + 3] = (icmp_ck & 0xff) as u8;
    Some(reply)
}

fn build_icmpv6_echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    if request.len() < 48 {
        return None;
    }
    let mut reply = request.to_vec();
    reply[8..24].copy_from_slice(&request[24..40]);
    reply[24..40].copy_from_slice(&request[8..24]);
    reply[7] = 64;
    reply[40] = 129;
    reply[42] = 0;
    reply[43] = 0;
    let icmp_ck = icmpv6_checksum(&reply, 40, request.len() - 40);
    reply[42] = (icmp_ck >> 8) as u8;
    reply[43] = (icmp_ck & 0xff) as u8;
    Some(reply)
}

fn icmpv6_checksum(pkt: &[u8], icmp_off: usize, icmp_len: usize) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + icmp_len);
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&(icmp_len as u32).to_be_bytes());
    pseudo.push(0);
    pseudo.push(58);
    pseudo.extend_from_slice(&pkt[icmp_off..icmp_off + icmp_len]);
    internet_checksum(&pseudo)
}

pub(crate) fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Returns `true` if `ip` is the directed broadcast of the subnet containing
/// `host` with the given prefix length.  Works for any prefix 0–31; returns
/// `false` for /32 (point-to-point, no broadcast address).
///
/// Example: `is_ipv4_subnet_broadcast("10.7.0.255", "10.7.0.2", 24)` → `true`
pub fn is_ipv4_subnet_broadcast(ip: Ipv4Addr, host: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len >= 32 {
        return false;
    }
    let mask: u32 = !0u32 << (32 - prefix_len);
    let bcast = (u32::from(host) & mask) | !mask;
    u32::from(ip) == bcast
}

/// Build a minimal IPv4 or IPv6 TCP segment with arbitrary seq/ack/flags —
/// shared by the V3 exit-side reply builder (`forwarder.rs`) and the V3
/// SOCKS5 synthetic-flow builder (`socks5.rs`), so both sides of a V3 TCP
/// flow use one tested packet-construction routine instead of each
/// hand-rolling its own checksum/header logic (see
/// docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md).
#[allow(clippy::too_many_arguments)]
pub fn build_tcp_segment(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => Some(build_tcp_segment_v4(
            s, src_port, d, dst_port, seq, ack, flags, payload,
        )),
        (IpAddr::V6(s), IpAddr::V6(d)) => Some(build_tcp_segment_v6(
            s, src_port, d, dst_port, seq, ack, flags, payload,
        )),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_segment_v4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2] = (total >> 8) as u8;
    pkt[3] = (total & 0xff) as u8;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10] = (ip_ck >> 8) as u8;
    pkt[11] = (ip_ck & 0xff) as u8;
    pkt[20] = (src_port >> 8) as u8;
    pkt[21] = (src_port & 0xff) as u8;
    pkt[22] = (dst_port >> 8) as u8;
    pkt[23] = (dst_port & 0xff) as u8;
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = flags;
    pkt[34] = 0xff;
    pkt[35] = 0xff;
    if !payload.is_empty() {
        pkt[40..].copy_from_slice(payload);
    }
    let tcp_ck = tcp_checksum_v4(&pkt, 20);
    pkt[36] = (tcp_ck >> 8) as u8;
    pkt[37] = (tcp_ck & 0xff) as u8;
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_segment_v6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total = 40 + 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x60;
    pkt[4] = ((total - 40) >> 8) as u8;
    pkt[5] = ((total - 40) & 0xff) as u8;
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());
    pkt[40] = (src_port >> 8) as u8;
    pkt[41] = (src_port & 0xff) as u8;
    pkt[42] = (dst_port >> 8) as u8;
    pkt[43] = (dst_port & 0xff) as u8;
    pkt[44..48].copy_from_slice(&seq.to_be_bytes());
    pkt[48..52].copy_from_slice(&ack.to_be_bytes());
    pkt[52] = 0x50;
    pkt[53] = flags;
    pkt[54] = 0xff;
    pkt[55] = 0xff;
    if !payload.is_empty() {
        pkt[60..].copy_from_slice(payload);
    }
    let tcp_ck = tcp_checksum_v6(&pkt, 40);
    pkt[56] = (tcp_ck >> 8) as u8;
    pkt[57] = (tcp_ck & 0xff) as u8;
    pkt
}

fn tcp_checksum_v4(pkt: &[u8], ihl: usize) -> u16 {
    let tcp_len = (pkt.len() - ihl) as u16;
    let mut pseudo = Vec::with_capacity(12 + pkt.len() - ihl);
    pseudo.extend_from_slice(&pkt[12..16]);
    pseudo.extend_from_slice(&pkt[16..20]);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[ihl..]);
    internet_checksum(&pseudo)
}

fn tcp_checksum_v6(pkt: &[u8], off: usize) -> u16 {
    let tcp_len = (pkt.len() - off) as u16;
    let mut pseudo = Vec::with_capacity(40 + (pkt.len() - off));
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&pkt[off..]);
    internet_checksum(&pseudo)
}

/// Record that an IP packet crossed a TUN/circuit hop, by transport protocol
/// only. `label` (direction) is accepted for call-site readability but is
/// deliberately unused: the previous implementation printed source IP,
/// destination IP and byte count in one record (SEC-DOWNGRADE-02 finding —
/// this is the internet-facing traffic's real endpoint addresses, the most
/// sensitive case of "source+destination correlation leakage"). It now only
/// increments a closed-enum counter; see `crate::obs::event_ip_hop_packet`.
pub fn log_ip_packet(_label: &str, pkt: &[u8]) {
    let kind = match ip_protocol(pkt) {
        1 | 58 => crate::obs::IpHopTrafficKind::Icmp,
        6 => crate::obs::IpHopTrafficKind::Tcp,
        17 => crate::obs::IpHopTrafficKind::Udp,
        _ => return,
    };
    crate::obs::event_ip_hop_packet(kind);
}
