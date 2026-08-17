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

fn internet_checksum(data: &[u8]) -> u16 {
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
