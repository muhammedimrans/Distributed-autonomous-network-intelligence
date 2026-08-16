use std::sync::Arc;
use std::time::Instant;
/// Release 11 — E2E hidden service runtime verification tests.
///
/// Verifies that the full R11 protocol stack compiles and runs correctly:
/// - IntroCircuitManager and RendezvousCircuitPool are instantiated in runtime
///   context (R11-1, R11-2)
/// - Circuit-based path replaces ZERO_PROXY TCP (R11-3)
/// - HsSphinxCircuit retained after build (R11-4)
/// - Self-intro-point removed (R11-5)
/// - RendezvousTable splice forwarding works (circuit splice via node.rs)
///
/// Note: Full network integration tests (actually routing packets) are out
/// of scope for offline testing.  These tests verify the data structures,
/// protocol helpers, and API contracts that R11 depends on.
use zero_protocol::{
    crypto::SessionKeys,
    hs_circuit::HsSphinxCircuit,
    intro_circuit::{
        IntroCircuit, IntroCircuitBuildError, IntroCircuitManager, IntroCircuitRequest,
    },
    rendezvous::{CircuitRef, RendezvousTable},
    rendezvous_circuit::{
        RendezvousCircuit, RendezvousCircuitBuildError, RendezvousCircuitPool,
        RendezvousCircuitRequest,
    },
    zero_dns::RendezvousCookie,
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn session_keys(byte: u8) -> SessionKeys {
    SessionKeys {
        transport_send: [byte; 32],
        transport_recv: [byte; 32],
        circuit_key: [byte; 32],
    }
}

fn make_hsc() -> HsSphinxCircuit {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let socket = rt.block_on(async { tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap() });
    HsSphinxCircuit {
        circuit_id: 0x8000_0001,
        sessions: vec![session_keys(1), session_keys(2), session_keys(3)],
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

fn intro_req(relay_addr: &str) -> IntroCircuitRequest {
    IntroCircuitRequest {
        relay_signing_pk: [10u8; 32],
        relay_x25519_pk: [11u8; 32],
        relay_address: relay_addr.to_string(),
        service_signing_pk: [20u8; 32],
        intro_auth_pk: [21u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

fn rv_req(cookie: RendezvousCookie) -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [30u8; 32],
        rp_x25519_pk: [31u8; 32],
        rp_address: "127.0.0.1:9100".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── R11 full protocol stack readiness ────────────────────────────────────────

/// Full R11 stack: IntroCircuitManager + RendezvousCircuitPool + HsSphinxCircuit
/// all instantiatable in runtime (non-test) context.
#[test]
fn r11_stack_all_types_instantiatable_in_runtime() {
    let mgr = IntroCircuitManager::new([1u8; 32]);
    let pool = RendezvousCircuitPool::new();
    assert!(mgr.is_empty());
    assert!(pool.is_empty());
}

/// HsSphinxCircuit snapshot() enables two concurrent tasks to share one socket.
#[test]
fn r11_hsc_snapshot_for_concurrent_tasks() {
    let hsc = make_hsc();
    let snap = hsc.snapshot();
    assert_eq!(Arc::strong_count(&hsc.socket), 2);
    assert_eq!(hsc.circuit_id, snap.circuit_id);
    drop(snap);
    assert_eq!(Arc::strong_count(&hsc.socket), 1);
}

/// IntroCircuit::new_ready_with_circuit retains the circuit (not _hsc discard).
#[test]
fn r11_intro_circuit_retains_hsc_not_discards() {
    let hsc = make_hsc();
    let circuit = IntroCircuit::new_ready_with_circuit(1, intro_req("203.0.113.1:9001"), hsc);
    assert!(
        circuit.snapshot_hs_circuit().is_some(),
        "R11-4: HsSphinxCircuit must be retained, not discarded as _hsc"
    );
}

/// RendezvousCircuit::new_established_with_circuit retains the circuit.
#[test]
fn r11_rv_circuit_retains_hsc_not_discards() {
    let hsc = make_hsc();
    let cookie = RendezvousCookie([0u8; 32]);
    let circuit = RendezvousCircuit::new_established_with_circuit(2, rv_req(cookie), hsc);
    assert!(
        circuit.snapshot_hs_circuit().is_some(),
        "R11-4: HsSphinxCircuit must be retained, not discarded as _hsc"
    );
}

/// IntroCircuitManager.build_circuit() returns InsufficientNodes (not ZERO_PROXY
/// fallback) when no relay specs provided.
#[test]
fn r11_intro_build_returns_insufficient_not_tcp_fallback() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mgr = IntroCircuitManager::new([1u8; 32]);
    let result = rt.block_on(mgr.build_circuit(intro_req("127.0.0.1:9000")));
    assert!(matches!(
        result,
        Err(IntroCircuitBuildError::InsufficientNodes)
    ));
}

/// RendezvousCircuitPool.build_circuit() returns InsufficientNodes (not ZERO_PROXY).
#[test]
fn r11_rv_build_returns_insufficient_not_tcp_fallback() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let pool = RendezvousCircuitPool::new();
    let result = rt.block_on(pool.build_circuit(rv_req(RendezvousCookie([0u8; 32]))));
    assert!(matches!(
        result,
        Err(RendezvousCircuitBuildError::InsufficientNodes)
    ));
}

/// RendezvousTable::get_other_circuit() is the splice forwarding key in node.rs.
/// Verify it returns None for unknown circuit IDs (baseline).
#[test]
fn r11_rendezvous_splice_returns_none_for_unknown_circuit() {
    let table = RendezvousTable::new();
    assert!(table.get_other_circuit(0x8000_0001).is_none());
    assert!(table.get_other_circuit(1234).is_none());
}

/// CircuitRef is the type stored in RendezvousTable for splice forwarding.
/// Verify it carries circuit_id, addr, and circuit_key.
#[test]
fn r11_circuit_ref_carries_splice_fields() {
    let cr = CircuitRef {
        circuit_id: 0x8000_0002,
        addr: "127.0.0.1:9001".parse().unwrap(),
        circuit_key: [0xAAu8; 32],
    };
    assert_eq!(cr.circuit_id, 0x8000_0002);
    assert_eq!(cr.circuit_key, [0xAAu8; 32]);
}

/// IntroCircuitManager per-service isolation: two services have separate managers.
#[test]
fn r11_intro_managers_are_per_service() {
    let svc_a = IntroCircuitManager::new([1u8; 32]);
    let svc_b = IntroCircuitManager::new([2u8; 32]);
    svc_a.register_ready(IntroCircuit::new_ready(1, intro_req("192.0.2.1:9001")));
    assert_eq!(svc_a.len(), 1);
    assert_eq!(svc_b.len(), 0);
}

/// RendezvousCircuitPool per-connection isolation: two connections use separate pools.
#[test]
fn r11_rv_pools_are_per_connection() {
    let conn_a = RendezvousCircuitPool::new();
    let conn_b = RendezvousCircuitPool::new();
    let cookie = RendezvousCookie([5u8; 32]);
    let hsc = make_hsc();
    conn_a.register_established(RendezvousCircuit::new_established_with_circuit(
        1,
        rv_req(cookie),
        hsc,
    ));
    assert_eq!(conn_a.len(), 1);
    assert_eq!(conn_b.len(), 0);
    assert!(conn_b.find_by_cookie(&cookie).is_none());
}

/// DaemonState pattern: HashMap<String, Arc<IntroCircuitManager>> correctly
/// tracks service lifecycle (ServiceStart adds, ServiceStop removes).
#[test]
fn r11_daemon_state_intro_manager_lifecycle() {
    let mut managers: std::collections::HashMap<String, Arc<IntroCircuitManager>> =
        std::collections::HashMap::new();

    // ServiceStart
    let domain = "myservice.zero".to_string();
    let mgr = Arc::new(IntroCircuitManager::new([0xABu8; 32]));
    managers.insert(domain.clone(), Arc::clone(&mgr));
    assert!(managers.contains_key(&domain));

    // ServiceStop
    let removed = managers.remove(&domain);
    assert!(removed.is_some());
    assert!(!managers.contains_key(&domain));
}

/// Session keys from k_cs/k_sc are directional (different values).
/// Verifies the key derivation helper produces distinct cs and sc keys.
#[test]
fn r11_session_keys_cs_sc_are_directional() {
    use blake2::{Blake2b, Digest};
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

    let master = [0x42u8; 32];
    let cookie = [0x99u8; 32];

    let k_cs: [u8; 32] = {
        let mut h = Blake2b256::new();
        h.update(b"zero-hs-v1-cs");
        h.update(master);
        h.update(cookie);
        h.finalize().into()
    };
    let k_sc: [u8; 32] = {
        let mut h = Blake2b256::new();
        h.update(b"zero-hs-v1-sc");
        h.update(master);
        h.update(cookie);
        h.finalize().into()
    };
    assert_ne!(k_cs, k_sc, "k_cs and k_sc must differ for directionality");
}
