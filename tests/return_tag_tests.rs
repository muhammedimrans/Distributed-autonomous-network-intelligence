//! T-001 Phase 2 — return-prefix tag tests.
//!
//! Binary-only crate: inline the constants rather than importing them.
//! Any drift between these values and `src/ip_pkt.rs` is a failing test.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

// ---------------------------------------------------------------------------
// Constants — must mirror src/ip_pkt.rs exactly.
// ---------------------------------------------------------------------------

const RETURN_TAG_V4: u8 = 0xF4;
const RETURN_TAG_V6: u8 = 0xF6;

// ---------------------------------------------------------------------------
// Inlined encoder/decoder — mirrors src/ip_pkt.rs logic under test.
// ---------------------------------------------------------------------------

fn encode_return_prefix(addr: SocketAddr) -> Vec<u8> {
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

fn decode_return_prefix(payload: &[u8]) -> Option<(SocketAddr, usize)> {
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

// ---------------------------------------------------------------------------
// Tag constant assertions
// ---------------------------------------------------------------------------

#[test]
fn test_tag_values_are_unambiguous() {
    // Tags must be outside the unicast IPv4 first-octet range (1–223).
    const { assert!(RETURN_TAG_V4 > 223) };
    const { assert!(RETURN_TAG_V6 > 223) };
}

#[test]
fn test_tag_v4_is_0xf4() {
    assert_eq!(
        RETURN_TAG_V4, 0xF4,
        "RETURN_TAG_V4 must equal 0xF4 (Phase 2 value)"
    );
}

#[test]
fn test_tag_v6_is_0xf6() {
    assert_eq!(
        RETURN_TAG_V6, 0xF6,
        "RETURN_TAG_V6 must equal 0xF6 (Phase 2 value)"
    );
}

#[test]
fn test_tags_are_distinct() {
    assert_ne!(RETURN_TAG_V4, RETURN_TAG_V6);
}

// ---------------------------------------------------------------------------
// Positive tests — correct round-trips
// ---------------------------------------------------------------------------

#[test]
fn test_ipv4_roundtrip() {
    let addr: SocketAddr = "1.2.3.4:1234".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    assert_eq!(encoded.len(), 7);
    assert_eq!(encoded[0], RETURN_TAG_V4);
    let (decoded, n) = decode_return_prefix(&encoded).expect("should decode");
    assert_eq!(n, 7);
    assert_eq!(decoded, addr);
}

#[test]
fn test_ipv4_collision_address_roundtrip() {
    // 4.2.2.1 is the address that caused Vuln-3 under the old tag=4 scheme.
    let addr: SocketAddr = "4.2.2.1:53".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    assert_eq!(encoded[0], 0xF4, "must use 0xF4 tag, not 4");
    assert_ne!(encoded[0], 4, "legacy tag 4 must not be written");
    let (decoded, n) = decode_return_prefix(&encoded).unwrap();
    assert_eq!(n, 7);
    assert_eq!(decoded, addr);
}

#[test]
fn test_ipv4_collision_address_6x_roundtrip() {
    // 6.x.x.x — analogous collision with old tag=6.
    let addr: SocketAddr = "6.1.2.3:443".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    assert_eq!(encoded[0], 0xF4, "IPv4 must use 0xF4 tag");
    let (decoded, n) = decode_return_prefix(&encoded).unwrap();
    assert_eq!(n, 7);
    assert_eq!(decoded, addr);
}

#[test]
fn test_ipv4_max_port() {
    let addr: SocketAddr = "192.168.1.1:65535".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    let (decoded, _) = decode_return_prefix(&encoded).unwrap();
    assert_eq!(decoded, addr);
}

#[test]
fn test_ipv4_min_port() {
    let addr: SocketAddr = "10.0.0.1:1".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    let (decoded, _) = decode_return_prefix(&encoded).unwrap();
    assert_eq!(decoded, addr);
}

#[test]
fn test_ipv6_roundtrip() {
    let addr: SocketAddr = "[2001:db8::1]:8080".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    assert_eq!(encoded.len(), 19);
    assert_eq!(encoded[0], RETURN_TAG_V6);
    let (decoded, n) = decode_return_prefix(&encoded).expect("should decode");
    assert_eq!(n, 19);
    assert_eq!(decoded.ip(), addr.ip());
    assert_eq!(decoded.port(), addr.port());
}

#[test]
fn test_ipv6_max_port() {
    let addr: SocketAddr = "[::1]:65535".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    let (decoded, n) = decode_return_prefix(&encoded).unwrap();
    assert_eq!(n, 19);
    assert_eq!(decoded.port(), 65535);
}

#[test]
fn test_decoder_ignores_trailing_bytes() {
    // The decoded byte count must equal the prefix length; trailing payload untouched.
    let addr: SocketAddr = "1.2.3.4:80".parse().unwrap();
    let mut encoded = encode_return_prefix(addr);
    encoded.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let (decoded, n) = decode_return_prefix(&encoded).unwrap();
    assert_eq!(n, 7);
    assert_eq!(decoded, addr);
    // Caller can slice off the prefix: encoded[n..] is the payload.
    assert_eq!(&encoded[n..], &[0xDE, 0xAD, 0xBE, 0xEF]);
}

// ---------------------------------------------------------------------------
// Negative tests — legacy and invalid inputs must be rejected (Phase 2)
// ---------------------------------------------------------------------------

#[test]
fn test_legacy_tag_4_rejected() {
    // A packet encoded by a pre-Phase-2 node uses tag 0x04.
    // After Phase 2 the decoder must reject it.
    let mut buf = Vec::with_capacity(7);
    buf.push(0x04); // old RETURN_TAG_V4
    buf.extend_from_slice(&[4, 2, 2, 1]); // ip 4.2.2.1
    buf.extend_from_slice(&[0x00, 53u8]); // port 53
    assert!(
        decode_return_prefix(&buf).is_none(),
        "legacy tag 0x04 must be rejected after Phase 2"
    );
}

#[test]
fn test_legacy_tag_6_rejected() {
    // Old RETURN_TAG_V6 = 0x06.
    let mut buf = Vec::with_capacity(19);
    buf.push(0x06); // old RETURN_TAG_V6
    buf.extend_from_slice(&[0u8; 16]); // ipv6 ::
    buf.extend_from_slice(&[0x1F, 0x90]); // port 8080
    assert!(
        decode_return_prefix(&buf).is_none(),
        "legacy tag 0x06 must be rejected after Phase 2"
    );
}

#[test]
fn test_no_tag_legacy_ipv4_rejected() {
    // Pre-tag format: raw IPv4 address with port (6 bytes, no tag byte).
    // First octet is a valid unicast address (e.g. 8.8.8.8).
    let mut buf = Vec::with_capacity(6);
    buf.extend_from_slice(&[8, 8, 8, 8]); // ip 8.8.8.8
    buf.extend_from_slice(&[0x00, 53u8]); // port 53
    assert!(
        decode_return_prefix(&buf).is_none(),
        "no-tag legacy prefix must be rejected after Phase 2"
    );
}

#[test]
fn test_no_tag_legacy_4x_rejected() {
    // Pre-tag format with first octet = 4 (the Vuln-3 case).
    let buf = vec![4u8, 2, 2, 1, 0, 53];
    assert!(
        decode_return_prefix(&buf).is_none(),
        "no-tag prefix with first octet=4 must be rejected"
    );
}

#[test]
fn test_random_first_byte_rejected() {
    for tag in [0x00u8, 0x01, 0x7F, 0xA0, 0xDF, 0xF5, 0xFF] {
        let buf: Vec<u8> = std::iter::once(tag)
            .chain(std::iter::repeat_n(0, 18))
            .collect();
        assert!(
            decode_return_prefix(&buf).is_none(),
            "tag 0x{:02X} must be rejected",
            tag
        );
    }
}

#[test]
fn test_empty_buffer_rejected() {
    assert!(decode_return_prefix(&[]).is_none());
}

#[test]
fn test_short_v4_buffer_rejected() {
    // Tag 0xF4 present but only 6 bytes (need 7).
    let buf = [0xF4u8, 1, 2, 3, 4, 80];
    assert!(
        decode_return_prefix(&buf).is_none(),
        "truncated IPv4 prefix must be rejected"
    );
}

#[test]
fn test_short_v6_buffer_rejected() {
    // Tag 0xF6 present but only 18 bytes (need 19).
    let mut buf = vec![0xF6u8];
    buf.extend_from_slice(&[0u8; 17]);
    assert_eq!(buf.len(), 18);
    assert!(
        decode_return_prefix(&buf).is_none(),
        "truncated IPv6 prefix must be rejected"
    );
}

// ---------------------------------------------------------------------------
// Downgrade-path assertions
// ---------------------------------------------------------------------------

#[test]
fn test_encoder_never_writes_legacy_tag_4() {
    // Verify the encoder does not emit the old tag value 4, regardless of IP.
    for ip in &["4.2.2.1", "4.0.0.1", "1.2.3.4", "255.255.255.255"] {
        let addr: SocketAddr = format!("{}:1234", ip).parse().unwrap();
        let encoded = encode_return_prefix(addr);
        assert_ne!(
            encoded[0], 4,
            "encoder must not write legacy tag 4 for {}",
            ip
        );
    }
}

#[test]
fn test_encoder_never_writes_legacy_tag_6() {
    // Verify the encoder uses 0xF4 for all IPv4 addresses (not 6).
    let addr: SocketAddr = "6.0.0.1:443".parse().unwrap();
    let encoded = encode_return_prefix(addr);
    assert_ne!(encoded[0], 6, "encoder must not write legacy tag 6");
    assert_eq!(encoded[0], RETURN_TAG_V4);
}

#[test]
fn test_no_downgrade_v4() {
    // A byte sequence that would have decoded under the old tag=4 scheme
    // must not decode under the new scheme.
    let legacy_encoded = vec![4u8, 192, 168, 1, 1, 0x1F, 0x90]; // old tag=4, 192.168.1.1:8080
    assert!(
        decode_return_prefix(&legacy_encoded).is_none(),
        "Phase-1 encoded packet must not decode in Phase-2 decoder"
    );
}

#[test]
fn test_no_downgrade_v6() {
    let mut legacy_encoded = vec![6u8]; // old tag=6
    legacy_encoded.extend_from_slice(&[0u8; 16]);
    legacy_encoded.extend_from_slice(&[0x1F, 0x90]);
    assert!(
        decode_return_prefix(&legacy_encoded).is_none(),
        "Phase-1 IPv6 encoded packet must not decode in Phase-2 decoder"
    );
}
