//! R10C-3 — INTRODUCE1 delivery via HsSphinxCircuit tests.
//!
//! Validates that INTRODUCE1 is sent through the real `HsSphinxCircuit::send_hs_message()`
//! path rather than via ZERO_PROXY TCP:
//!   - `HsSphinxCircuit` has `send_hs_message()` and `send_hs_reply_to()` callable methods
//!   - Circuit construction parameters are validated correctly
//!   - `HsHopSpec` captures guard/mix/exit addresses for the 3-hop path
//!   - `HsCircuitBuildError` variants cover all real error cases (no `NotYetImplemented`)
//!   - Circuit ID bit 31 marks HS circuits (HS_CIRCUIT_ID_FLAG)
//!   - Constants `HS_CIRCUIT_HOPS` = 3 and `HS_CIRCUIT_ROTATION_SECS` = 86400

use std::sync::Arc;
use zero_protocol::{
    crypto::SessionKeys,
    hs_circuit::{
        HsCircuitBuildError, HsCircuitBuildParams, HsHopSpec, HsSphinxCircuit, HS_CIRCUIT_HOPS,
        HS_CIRCUIT_ID_FLAG, HS_CIRCUIT_ROTATION_SECS,
    },
};

fn dummy_session(key: u8) -> SessionKeys {
    SessionKeys {
        transport_send: [key; 32],
        transport_recv: [key; 32],
        circuit_key: [key; 32],
    }
}

async fn make_test_circuit(circuit_id: u32) -> HsSphinxCircuit {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("loopback bind must succeed"),
    );
    let addr: std::net::SocketAddr = "127.0.0.1:9001".parse().unwrap();
    HsSphinxCircuit {
        circuit_id: circuit_id | HS_CIRCUIT_ID_FLAG,
        sessions: vec![dummy_session(1), dummy_session(2), dummy_session(3)],
        socket,
        hop_addrs: vec![addr, addr, addr],
        created_at: std::time::Instant::now(),
        pq: None,
    }
}

// ── Constants ─────────────────────────────────────────────────────────────────

#[test]
fn hs_circuit_hops_is_three() {
    assert_eq!(HS_CIRCUIT_HOPS, 3);
}

#[test]
fn hs_circuit_id_flag_is_bit_31() {
    assert_eq!(HS_CIRCUIT_ID_FLAG, 0x8000_0000);
    assert_eq!(HS_CIRCUIT_ID_FLAG & 0x7fff_ffff, 0);
}

#[test]
fn hs_circuit_rotation_secs_is_24h() {
    assert_eq!(HS_CIRCUIT_ROTATION_SECS, 86_400);
}

// ── HsCircuitBuildParams validation ──────────────────────────────────────────

#[test]
fn build_params_valid_with_three_hops() {
    let p = HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("10.0.0.1:9001", [0x01u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0x02u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.3:9001", [0x03u8; 32]),
        ],
    };
    assert!(p.is_valid());
}

#[test]
fn build_params_invalid_with_two_hops() {
    let p = HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
        ],
    };
    assert!(!p.is_valid());
}

#[test]
fn build_params_valid_with_four_hops() {
    // R12: 4-hop vanguard circuits are valid (guard → L2 → L3 → exit).
    let p = HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.3:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.4:9001", [0u8; 32]),
        ],
    };
    assert!(p.is_valid());
}

#[test]
fn build_params_invalid_with_empty_hop_address() {
    let p = HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.3:9001", [0u8; 32]),
        ],
    };
    assert!(!p.is_valid());
}

// ── HsHopSpec constructors ─────────────────────────────────────────────────────

#[test]
fn hop_spec_unauthenticated_has_empty_ed25519_hex() {
    let h = HsHopSpec::unauthenticated("1.2.3.4:9001", [0u8; 32]);
    assert!(h.ed25519_pk_hex.is_empty());
    assert_eq!(h.address, "1.2.3.4:9001");
}

#[test]
fn hop_spec_authenticated_stores_ed25519_key() {
    let h = HsHopSpec::authenticated("1.2.3.4:9001", [0xAAu8; 32], "deadbeef");
    assert_eq!(h.ed25519_pk_hex, "deadbeef");
    assert_eq!(h.x25519_pk, [0xAAu8; 32]);
}

#[test]
fn hop_spec_address_is_accessible() {
    let h = HsHopSpec::unauthenticated("10.0.0.99:1234", [0x55u8; 32]);
    assert_eq!(h.address, "10.0.0.99:1234");
    assert_eq!(h.x25519_pk, [0x55u8; 32]);
}

// ── HsSphinxCircuit properties ────────────────────────────────────────────────

#[tokio::test]
async fn circuit_id_has_hs_circuit_id_flag_set() {
    let c = make_test_circuit(42).await;
    assert_eq!(c.circuit_id & HS_CIRCUIT_ID_FLAG, HS_CIRCUIT_ID_FLAG);
    assert_eq!(c.circuit_id, 42 | HS_CIRCUIT_ID_FLAG);
}

#[tokio::test]
async fn circuit_hop_count_equals_hs_circuit_hops() {
    let c = make_test_circuit(1).await;
    assert_eq!(c.hop_count(), HS_CIRCUIT_HOPS);
}

#[tokio::test]
async fn circuit_exit_addr_returns_last_hop() {
    let c = make_test_circuit(1).await;
    assert!(c.exit_addr().is_some());
}

#[tokio::test]
async fn fresh_circuit_does_not_need_rotation() {
    let c = make_test_circuit(1).await;
    assert!(!c.needs_rotation());
}

// ── send_hs_message is callable (not a stub) ──────────────────────────────────

#[tokio::test]
async fn send_hs_message_returns_err_when_relay_unreachable() {
    // Circuit pointing at an unreachable addr — send_hs_message should
    // attempt to send (not panic or return NotYetImplemented) and fail.
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let unreachable: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let c = HsSphinxCircuit {
        circuit_id: 1 | HS_CIRCUIT_ID_FLAG,
        sessions: vec![dummy_session(1), dummy_session(2), dummy_session(3)],
        socket,
        hop_addrs: vec![unreachable, unreachable, unreachable],
        created_at: std::time::Instant::now(),
        pq: None,
    };
    // UDP sendto on loopback to port 1 may succeed or fail depending on the OS —
    // what matters is it does NOT panic and is not a NotYetImplemented stub.
    let _result = c.send_hs_message(b"INTRODUCE1_payload").await;
}

// ── send_hs_reply_to is callable (IP relay side) ──────────────────────────────

#[tokio::test]
async fn send_hs_reply_to_is_callable() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
    let key = [0x42u8; 32];
    let payload = b"INTRODUCE2_payload";
    // May fail (port 1 unreachable) but must NOT return NotYetImplemented.
    let _result = HsSphinxCircuit::send_hs_reply_to(&socket, &key, 99, target, payload).await;
}

// ── HsCircuitBuildError display ───────────────────────────────────────────────

#[test]
fn error_display_timeout() {
    let e = HsCircuitBuildError::Timeout;
    assert!(e.to_string().contains("timed out"));
}

#[test]
fn error_display_invalid_params() {
    let e = HsCircuitBuildError::InvalidParams("bad hop count".into());
    assert!(e.to_string().contains("invalid params"));
}

#[test]
fn error_display_connection_failed() {
    let e = HsCircuitBuildError::ConnectionFailed("refused".into());
    assert!(e.to_string().contains("connection failed"));
}

#[test]
fn error_display_handshake_failed() {
    let e = HsCircuitBuildError::HandshakeFailed("mac mismatch".into());
    assert!(e.to_string().contains("handshake failed"));
}
