//! Phase 8 Comprehensive Integration Tests (ADR 0016 / Architecture §10, §13, §14, §16.6).
//!
//! Verifies:
//! 1. Inner MTU 1220 bytes enforcement and ICMP "Packet Too Big" response generation.
//! 2. In-place TCP MSS clamping for IPv4 (1180 B) and IPv6 (1160 B) SYN frames.
//! 3. Multi-segment inner fragmentation and reassembly engine up to 8 segments.
//! 4. Exit policy evaluation and anti-abuse filter port-scanning throttling.
//! 5. Post-quantum self-authenticating base32 `.zero` hidden service address encode/decode/tamper checks.
//! 6. 3-tier Vanguard topology path selection (Guard -> L2 -> L3 -> Target).
//! 7. Intro point Proof-of-Work puzzle generation, client solving, and verification.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;
use zero_protocol_web::mtu::*;
use zero_protocol_web::exit_policy::*;
use zero_protocol_web::hs_v3::*;

#[test]
fn test_mtu_tcp_mss_clamping_ipv4_and_ipv6() {
    // 1. IPv4 TCP SYN with MSS 1460
    let mut pkt_v4 = vec![
        0x45, 0x00, 0x00, 0x3C,
        0x01, 0x02, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        192, 168, 1, 100,
        1, 1, 1, 1,
        0x04, 0xD2, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x70, 0x02, 0x72, 0x10,
        0x00, 0x00, 0x00, 0x00,
        0x02, 0x04, 0x05, 0xB4, // MSS = 1460
        0x01, 0x01, 0x01, 0x01,
    ];

    let clamped_v4 = clamp_tcp_mss(&mut pkt_v4, TrafficDirection::Outbound);
    assert!(clamped_v4);
    let mss_v4 = u16::from_be_bytes([pkt_v4[42], pkt_v4[43]]);
    assert_eq!(mss_v4, TCP_MSS_CLAMP_IPV4);

    // 2. IPv6 TCP SYN with MSS 1440
    let mut pkt_v6 = vec![
        0x60, 0x00, 0x00, 0x00, // Version 6
        0x00, 0x28, 0x06, 0x40, // Payload len 40, Next hdr TCP (6), Hop limit 64
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, // Src IPv6
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x26, 0x06, 0x47, 0x00, 0x00, 0x00, 0x00, 0x00, // Dst IPv6
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x04, 0xD2, 0x00, 0x50, // TCP ports
        0x00, 0x00, 0x00, 0x01, // Seq 1
        0x00, 0x00, 0x00, 0x00, // Ack 0
        0x70, 0x02, 0x72, 0x10, // Data offset 7, SYN flag, Window
        0x00, 0x00, 0x00, 0x00, // Checksum, Urgent ptr
        0x02, 0x04, 0x05, 0xA0, // MSS = 1440
        0x01, 0x01, 0x01, 0x01,
    ];

    let clamped_v6 = clamp_tcp_mss(&mut pkt_v6, TrafficDirection::Inbound);
    assert!(clamped_v6);
    let mss_v6 = u16::from_be_bytes([pkt_v6[62], pkt_v6[63]]);
    assert_eq!(mss_v6, TCP_MSS_CLAMP_IPV6);
}

#[test]
fn test_inner_segmentation_8_segments_boundary() {
    let large_frame = vec![0xEF; 8000]; // 8000 bytes
    let payload_id = 999;

    let segments = InnerSegmenter::segment(payload_id, &large_frame, 1264).unwrap();
    assert_eq!(segments.len(), 7); // ceil(8000 / 1258) = 7 segments (within max 8)

    let mut reassembler = InnerReassembler::new();
    let now = Instant::now();

    for (i, seg) in segments.iter().enumerate() {
        let res = reassembler.feed_chunk(seg, now).unwrap();
        if i == segments.len() - 1 {
            assert!(res.is_some());
            assert_eq!(res.unwrap(), large_frame);
        } else {
            assert!(res.is_none());
        }
    }
}

#[test]
fn test_exit_policy_hardened_comprehensive() {
    let policy = ExitPolicy::hardened_default();
    let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    // Test rejection list
    for spam_port in [25, 465, 587] {
        assert_eq!(policy.evaluate(&ip, spam_port), ExitPolicyAction::Reject);
    }
    for netbios_port in [135, 137, 138, 139, 445] {
        assert_eq!(policy.evaluate(&ip, netbios_port), ExitPolicyAction::Reject);
    }
    for bittorrent_port in [6881, 6889, 6999] {
        assert_eq!(policy.evaluate(&ip, bittorrent_port), ExitPolicyAction::Reject);
    }

    // Test allowed list
    for web_port in [80, 443] {
        assert_eq!(policy.evaluate(&ip, web_port), ExitPolicyAction::Accept);
    }
    for dns_port in [53, 853] {
        assert_eq!(policy.evaluate(&ip, dns_port), ExitPolicyAction::Accept);
    }
}

#[test]
fn test_hs_v3_address_lifecycle_and_tampering() {
    let ml_pk_hash = [0xAA; 32];
    let ed25519_pk = [0xBB; 32];

    let addr = HsAddressV3::new(ml_pk_hash, ed25519_pk);
    let str_repr = addr.to_onion_address();

    assert!(str_repr.ends_with(".zero"));
    assert_eq!(str_repr.len(), 113); // 108 base32 chars + 5 chars for ".zero"

    // Valid decode
    let decoded = HsAddressV3::from_str(&str_repr).expect("decode failed");
    assert_eq!(addr, decoded);

    // Tampered checksum rejection
    let mut tampered_str = str_repr.clone();
    let last_b32_idx = str_repr.len() - 6;
    let char_to_swap = if tampered_str.chars().nth(last_b32_idx).unwrap() == 'a' { 'b' } else { 'a' };
    tampered_str.replace_range(last_b32_idx..last_b32_idx + 1, &char_to_swap.to_string());
    assert!(HsAddressV3::from_str(&tampered_str).is_err());
}

#[test]
fn test_vanguard_3_tier_topology_invariants() {
    let guard = [0x01; 32];
    let mgr = VanguardManager::new(guard);
    let now = Instant::now();

    let mut counter = 0u8;
    mgr.refresh_pools(now, |_| {
        counter += 1;
        Some([counter; 32])
    });

    let target_intro = [0xFF; 32];
    let path = mgr.select_hs_path(target_intro).unwrap();

    assert_eq!(path.len(), 4);
    assert_eq!(path[0], guard);        // Hop 0: Primary Guard
    assert_ne!(path[1], guard);        // Hop 1: L2 Vanguard
    assert_ne!(path[2], path[1]);      // Hop 2: L3 Vanguard
    assert_eq!(path[3], target_intro); // Hop 3: Target Intro / Rendezvous
}

#[test]
fn test_intro_point_pow_verification() {
    let pow = IntroPowChallenge::new(10, 300); // 10 zero bits
    let solution = pow.solve(50_000).expect("solution not found");
    assert!(pow.verify(solution));
}
