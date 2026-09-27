//! Integration test suite for Phase 4: Transport Adaptation Layer and Bridges (ADR 0012).
//!
//! Tests conformance against `spec/vectors/transport_bridge.json` and verifies:
//! 1. RAW_UDP 1320 B cell framing.
//! 2. OBFS uniform noise obfuscation and entropy guarantees.
//! 3. TLS 1.3 1320 B record framing and active probe resistance.
//! 4. QUIC datagram framing (RFC 9221).
//! 5. Offline DirAuth bridge descriptor validation (dual ML-DSA-65 + Ed25519).
//! 6. Bridge partition distribution and fallback state machine.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use zero_protocol::bridge::{
    BridgeDescriptor, BridgeDescriptorContent, BridgePartition, BridgeTransportEntry,
    BRIDGE_DOC_TYPE, BRIDGE_SCHEMA_VERSION,
};
use zero_protocol::crypto::{ed25519_generate_keypair, ml_dsa65_generate_keypair};
use zero_protocol::quic_transport::{QuicTransport, QUIC_DATAGRAM_FRAME_TYPE, QUIC_FRAME_TOTAL};
use zero_protocol::tls_transport::{TlsTransport, ACTIVE_PROBE_DECOY_RESPONSE};
use zero_protocol::transport::{
    derive_obfs_mask_key, ObfsTransport, RawUdpTransport, TransportConn, TransportError,
    TransportId, ZeroTransport, OBFS_MAX_PADDING, OBFS_NONCE_LEN,
};
use zero_protocol::transport_selector::{TransportCache, TransportSelector, FALLBACK_ORDER};
use zero_protocol::wire_cell::CELL_TOTAL_LEN;

#[test]
fn test_vector_raw_udp_conformance() {
    let mut sample_cell = [0u8; CELL_TOTAL_LEN];
    sample_cell[0] = 0x30; // Version 3
    sample_cell[1] = 0x03; // Data Cell
    sample_cell[2..10].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);

    let transport = RawUdpTransport::new();
    assert_eq!(transport.id(), TransportId::RawUdp);
    assert_eq!(transport.wire_overhead(), 0);
    assert!(!transport.is_stream());
}

#[test]
fn test_vector_obfs_conformance() {
    let node_secret =
        hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
    let mut secret_arr = [0u8; 32];
    secret_arr.copy_from_slice(&node_secret);

    let nonce = hex::decode("a1b2c3d4e5f60718").unwrap();
    let mut nonce_arr = [0u8; OBFS_NONCE_LEN];
    nonce_arr.copy_from_slice(&nonce);

    let mask_key = derive_obfs_mask_key(&secret_arr, &nonce_arr);
    assert_eq!(mask_key.len(), 32);

    let sample_cell = [0x55u8; CELL_TOTAL_LEN];
    let padding_len = 16;
    let frame = ObfsTransport::wrap_cell(&sample_cell, &secret_arr, &nonce_arr, padding_len);
    assert_eq!(frame.len(), OBFS_NONCE_LEN + CELL_TOTAL_LEN + 16);

    let unwrapped = ObfsTransport::unwrap_frame(&frame, &secret_arr).expect("unwrapping failed");
    assert_eq!(unwrapped, sample_cell);

    // Verify Shannon entropy. The empirical (plug-in) entropy of N truly
    // random bytes is biased low by about 255 / (2·N·ln 2) bits; for this
    // 1344-byte frame that is ≈ 0.137, so ideal output measures ≈ 7.86.
    // 7.95 was unreachable for any frame this size; 7.80 still rejects
    // unmasked cells (the 0x55 sample cell measures near 0).
    let entropy = ObfsTransport::shannon_entropy(&frame);
    assert!(entropy >= 7.80, "entropy {entropy} must be >= 7.80");
}

#[test]
fn test_vector_tls13_conformance() {
    let transport = TlsTransport::client_only();
    assert_eq!(transport.id(), TransportId::Tls13);
    assert_eq!(transport.wire_overhead(), 2);
    assert!(transport.is_stream());
    assert_eq!(zero_protocol::tls_transport::STREAM_FRAME_LEN, 1320);
}

#[test]
fn test_vector_quic_conformance() {
    let transport = QuicTransport::new();
    assert_eq!(transport.id(), TransportId::Quic);
    assert_eq!(transport.wire_overhead(), 3);
    assert!(!transport.is_stream());

    let sample_cell = [0x77u8; CELL_TOTAL_LEN];
    let frame = QuicTransport::encapsulate_datagram(&sample_cell);
    assert_eq!(frame.len(), QUIC_FRAME_TOTAL);
    assert_eq!(frame[2], QUIC_DATAGRAM_FRAME_TYPE);

    let recovered = QuicTransport::decapsulate_datagram(&frame).expect("decapsulation failed");
    assert_eq!(recovered, sample_cell);
}

#[test]
fn test_bridge_descriptor_dual_auth_and_tamper_detection() {
    let ml_kp = ml_dsa65_generate_keypair();
    let (ed_pk, ed_sk) = ed25519_generate_keypair();

    let mut params = HashMap::new();
    params.insert("obfs_key".to_string(), "0123456789abcdef".to_string());

    let content = BridgeDescriptorContent {
        doc_type: BRIDGE_DOC_TYPE.to_string(),
        schema: BRIDGE_SCHEMA_VERSION,
        bridge_id: "9b1e4c7a2d8f01b3".to_string(),
        transports: vec![
            BridgeTransportEntry {
                id: TransportId::Obfs.as_u8(),
                name: "OBFS".to_string(),
                endpoint: "198.51.100.42:9002".to_string(),
                params: params.clone(),
            },
            BridgeTransportEntry {
                id: TransportId::Tls13.as_u8(),
                name: "TLS13".to_string(),
                endpoint: "198.51.100.42:443".to_string(),
                params,
            },
        ],
        identity_ml_dsa65: hex::encode(&ml_kp.verifying_key),
        identity_ed25519: hex::encode(&ed_pk),
        valid_until: 1800000000,
    };

    let signed_desc =
        BridgeDescriptor::sign_content(content, "auth-01-berlin".to_string(), &ml_kp.seed, &ed_sk)
            .expect("bridge signing failed");

    // Valid verification
    assert!(signed_desc
        .verify_signature(&ml_kp.verifying_key, &ed_pk, 1700000000)
        .is_ok());

    // Expired verification
    assert!(signed_desc
        .verify_signature(&ml_kp.verifying_key, &ed_pk, 1900000000)
        .is_err());

    // Tampered doc_type rejected
    let mut tampered = signed_desc.clone();
    tampered.content.doc_type = "tampered-doc".to_string();
    assert!(tampered
        .verify_signature(&ml_kp.verifying_key, &ed_pk, 1700000000)
        .is_err());
}

#[test]
fn test_bridge_partition_slicing() {
    let pool_secret = b"zero-bridge-pool-salt-2026";
    let token_1 = b"distributor-token-alice";
    let token_2 = b"distributor-token-bob";

    let idx1 = BridgePartition::user_slice_index(token_1, pool_secret, 8);
    let idx2 = BridgePartition::user_slice_index(token_2, pool_secret, 8);

    assert!(idx1 < 8);
    assert!(idx2 < 8);
    assert_eq!(
        idx1,
        BridgePartition::user_slice_index(token_1, pool_secret, 8)
    );
}

#[test]
fn test_fallback_order_hierarchy() {
    assert_eq!(FALLBACK_ORDER[0], TransportId::RawUdp);
    assert_eq!(FALLBACK_ORDER[1], TransportId::Quic);
    assert_eq!(FALLBACK_ORDER[2], TransportId::Tls13);
}

#[test]
fn test_load_and_validate_spec_vector_json() {
    let vector_str = include_str!("../spec/vectors/transport_bridge.json");
    let json: serde_json::Value = serde_json::from_str(vector_str).expect("valid JSON vector");

    let transports = json["transports"].as_array().expect("transports array");
    for t in transports {
        let id = t["id"].as_u64().unwrap() as u8;
        let name = t["name"].as_str().unwrap();
        let overhead = t["wire_overhead_bytes"].as_u64().unwrap() as usize;

        let tid = TransportId::from_u8(id).expect("valid transport id");
        assert_eq!(tid.name(), name);
        assert_eq!(tid.wire_overhead(), overhead);
        // Not every vector entry carries `is_stream` (the OBFS entry does
        // not); check it wherever the vector states it.
        if let Some(is_stream) = t["is_stream"].as_bool() {
            assert_eq!(tid.is_stream(), is_stream, "{name}");
        }
    }
}

#[test]
fn test_active_probe_decoy_response_format() {
    assert!(ACTIVE_PROBE_DECOY_RESPONSE.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(ACTIVE_PROBE_DECOY_RESPONSE
        .windows(25)
        .any(|w| w == b"Welcome to our CDN Edge N"));
}

#[test]
fn test_obfs_framing_bounds_validation() {
    let secret = [0x42u8; 32];
    // Undersized frame rejected
    let short_frame = vec![0u8; 100];
    let err = ObfsTransport::unwrap_frame(&short_frame, &secret);
    assert!(err.is_err());

    // Oversized frame rejected (> 1392 bytes)
    let long_frame = vec![0u8; 1450];
    let err2 = ObfsTransport::unwrap_frame(&long_frame, &secret);
    assert!(err2.is_err());
}
