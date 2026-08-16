use std::sync::Arc;
use std::time::Instant;
/// Release 11 — HsSphinxCircuit runtime wiring tests.
///
/// Verifies that build_hs_circuit() result is retained (not discarded) in
/// IntroCircuit::new_ready_with_circuit() and
/// RendezvousCircuit::new_established_with_circuit(), and that the snapshot()
/// method correctly shares the Arc<UdpSocket> between two async tasks.
use zero_protocol::{
    crypto::SessionKeys,
    hs_circuit::HsSphinxCircuit,
    intro_circuit::{IntroCircuit, IntroCircuitManager, IntroCircuitRequest},
    rendezvous_circuit::{RendezvousCircuit, RendezvousCircuitPool, RendezvousCircuitRequest},
    zero_dns::RendezvousCookie,
};

fn make_session_keys() -> SessionKeys {
    SessionKeys {
        transport_send: [0xAAu8; 32],
        transport_recv: [0xBBu8; 32],
        circuit_key: [0xCCu8; 32],
    }
}

fn make_hs_sphinx_circuit() -> HsSphinxCircuit {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let socket = rt.block_on(async { tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap() });
    HsSphinxCircuit {
        circuit_id: 0x8000_0001,
        sessions: vec![
            make_session_keys(),
            make_session_keys(),
            make_session_keys(),
        ],
        socket: Arc::new(socket),
        hop_addrs: vec![
            "127.0.0.1:9001".parse().unwrap(),
            "127.0.0.1:9002".parse().unwrap(),
            "127.0.0.1:9003".parse().unwrap(),
        ],
        created_at: Instant::now(),
        pq: None,
    }
}

fn make_intro_request() -> IntroCircuitRequest {
    IntroCircuitRequest {
        relay_signing_pk: [1u8; 32],
        relay_x25519_pk: [2u8; 32],
        relay_address: "127.0.0.1:9001".to_string(),
        service_signing_pk: [3u8; 32],
        intro_auth_pk: [4u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

fn make_rv_request() -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [1u8; 32],
        rp_x25519_pk: [2u8; 32],
        rp_address: "127.0.0.1:9200".to_string(),
        cookie: RendezvousCookie([0u8; 32]),
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── R11-4: HsSphinxCircuit retained (not _hsc discarded) ─────────────────

/// new_ready_with_circuit stores the HsSphinxCircuit; snapshot_hs_circuit()
/// returns Some (not None).
#[test]
fn intro_circuit_with_circuit_stores_hs_circuit() {
    let hsc = make_hs_sphinx_circuit();
    let circuit = IntroCircuit::new_ready_with_circuit(1, make_intro_request(), hsc);
    assert!(circuit.snapshot_hs_circuit().is_some());
}

/// new_ready (without circuit) stores no HsSphinxCircuit; snapshot_hs_circuit()
/// returns None — proving the difference between the two constructors.
#[test]
fn intro_circuit_without_circuit_snapshot_is_none() {
    let circuit = IntroCircuit::new_ready(1, make_intro_request());
    assert!(circuit.snapshot_hs_circuit().is_none());
}

/// snapshot() on an HsSphinxCircuit clones the inner Arc<UdpSocket>,
/// so both snapshots share the same socket (Arc strong count increases).
#[test]
fn hs_circuit_snapshot_shares_socket_arc() {
    let original = make_hs_sphinx_circuit();
    let snap = original.snapshot();
    // Both share the same Arc<UdpSocket> — strong count should be 2.
    assert_eq!(Arc::strong_count(&original.socket), 2);
    drop(snap);
    assert_eq!(Arc::strong_count(&original.socket), 1);
}

/// Two snapshots raise the Arc count to 3.
#[test]
fn hs_circuit_two_snapshots_raise_arc_count() {
    let original = make_hs_sphinx_circuit();
    let s1 = original.snapshot();
    let s2 = original.snapshot();
    assert_eq!(Arc::strong_count(&original.socket), 3);
    drop(s1);
    drop(s2);
    assert_eq!(Arc::strong_count(&original.socket), 1);
}

/// Snapshots preserve circuit_id.
#[test]
fn hs_circuit_snapshot_preserves_circuit_id() {
    let original = make_hs_sphinx_circuit();
    let snap = original.snapshot();
    assert_eq!(original.circuit_id, snap.circuit_id);
}

/// Snapshots preserve session count.
#[test]
fn hs_circuit_snapshot_preserves_session_count() {
    let original = make_hs_sphinx_circuit();
    let snap = original.snapshot();
    assert_eq!(original.sessions.len(), snap.sessions.len());
}

/// new_established_with_circuit stores the HsSphinxCircuit in RendezvousCircuit.
#[test]
fn rv_circuit_with_circuit_stores_hs_circuit() {
    let hsc = make_hs_sphinx_circuit();
    let circuit = RendezvousCircuit::new_established_with_circuit(1, make_rv_request(), hsc);
    assert!(circuit.snapshot_hs_circuit().is_some());
}

/// new_established (without circuit) returns None from snapshot_hs_circuit().
#[test]
fn rv_circuit_without_circuit_snapshot_is_none() {
    let circuit = RendezvousCircuit::new_established(1, make_rv_request());
    assert!(circuit.snapshot_hs_circuit().is_none());
}

/// After registering a RendezvousCircuit with a real HsSphinxCircuit into the
/// pool, the CircuitRef's snapshot_hs_circuit() is Some (circuit was retained).
#[test]
fn rv_circuit_ref_snapshot_after_register() {
    let pool = RendezvousCircuitPool::new();
    let hsc = make_hs_sphinx_circuit();
    let circuit = RendezvousCircuit::new_established_with_circuit(42, make_rv_request(), hsc);
    let cref = pool.register_established(circuit);
    let has_hsc = cref.lock().unwrap().snapshot_hs_circuit().is_some();
    assert!(has_hsc);
}

/// After registering an IntroCircuit with a real HsSphinxCircuit, the manager
/// reports len() = 1 (circuit was retained, not discarded).
#[test]
fn intro_circuit_ref_retained_after_register() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let hsc = make_hs_sphinx_circuit();
    let circuit = IntroCircuit::new_ready_with_circuit(77, make_intro_request(), hsc);
    mgr.register_ready(circuit);
    assert_eq!(mgr.len(), 1);
}

/// Snapshot shares the same socket as the original; both can coexist.
#[test]
fn hs_circuit_snapshot_does_not_rebind_socket() {
    let original = make_hs_sphinx_circuit();
    let local_addr = original.socket.local_addr().unwrap();
    let snap = original.snapshot();
    // Same socket → same local address.
    assert_eq!(snap.socket.local_addr().unwrap(), local_addr);
}
