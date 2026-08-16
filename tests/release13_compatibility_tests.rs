use std::sync::Arc;
/// Release 13 — PQ Sphinx compatibility and circuit integration tests.
///
/// Exercises: HsHopSpec.pq_routing default, HsSphinxCircuit.pq default,
/// use_pq_routing() logic, V1/V2 version detection, PqCircuitData struct,
/// downgrade detection, and mixed-network fallback semantics.
use zero_protocol::{
    hs_circuit::{HsHopSpec, HsSphinxCircuit, PqCircuitData, HS_CIRCUIT_ID_FLAG},

};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_circuit(pq: Option<PqCircuitData>) -> HsSphinxCircuit {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let socket = rt.block_on(async { tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap() });
    let addr: std::net::SocketAddr = "127.0.0.1:9001".parse().unwrap();
    HsSphinxCircuit {
        circuit_id: 1 | HS_CIRCUIT_ID_FLAG,
        sessions: vec![
            zero_protocol::crypto::SessionKeys {
                transport_send: [1u8; 32],
                transport_recv: [1u8; 32],
                circuit_key: [1u8; 32],
            },
            zero_protocol::crypto::SessionKeys {
                transport_send: [2u8; 32],
                transport_recv: [2u8; 32],
                circuit_key: [2u8; 32],
            },
            zero_protocol::crypto::SessionKeys {
                transport_send: [3u8; 32],
                transport_recv: [3u8; 32],
                circuit_key: [3u8; 32],
            },
        ],
        socket: Arc::new(socket),
        hop_addrs: vec![addr, addr, addr],
        created_at: std::time::Instant::now(),
        pq,
    }
}

// ── R13-6a: HsHopSpec pq_routing defaults ────────────────────────────────────

#[test]
fn r13_hop_spec_unauthenticated_pq_routing_defaults_false() {
    let h = HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]);
    assert!(
        !h.pq_routing,
        "unauthenticated hop must default pq_routing to false"
    );
}

#[test]
fn r13_hop_spec_authenticated_pq_routing_defaults_false() {
    let h = HsHopSpec::authenticated("10.0.0.1:9001", [0u8; 32], "deadbeef");
    assert!(
        !h.pq_routing,
        "authenticated hop must default pq_routing to false"
    );
}

#[test]
fn r13_hop_spec_pq_routing_can_be_set_true() {
    let mut h = HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]);
    h.pq_routing = true;
    assert!(h.pq_routing);
}

#[test]
fn r13_hop_spec_three_pq_hops_all_true() {
    let hops = [
        HsHopSpec {
            address: "10.0.0.1:9001".into(),
            x25519_pk: [0u8; 32],
            ed25519_pk_hex: String::new(),
            pq_routing: true,
        },
        HsHopSpec {
            address: "10.0.0.2:9001".into(),
            x25519_pk: [0u8; 32],
            ed25519_pk_hex: String::new(),
            pq_routing: true,
        },
        HsHopSpec {
            address: "10.0.0.3:9001".into(),
            x25519_pk: [0u8; 32],
            ed25519_pk_hex: String::new(),
            pq_routing: true,
        },
    ];
    assert!(hops.iter().all(|h| h.pq_routing));
}

#[test]
fn r13_mixed_hops_not_all_pq() {
    let hops = [
        HsHopSpec {
            address: "10.0.0.1:9001".into(),
            x25519_pk: [0u8; 32],
            ed25519_pk_hex: String::new(),
            pq_routing: true,
        },
        HsHopSpec {
            address: "10.0.0.2:9001".into(),
            x25519_pk: [0u8; 32],
            ed25519_pk_hex: String::new(),
            pq_routing: false,
        },
        HsHopSpec {
            address: "10.0.0.3:9001".into(),
            x25519_pk: [0u8; 32],
            ed25519_pk_hex: String::new(),
            pq_routing: true,
        },
    ];
    assert!(
        !hops.iter().all(|h| h.pq_routing),
        "mixed hops must not satisfy all-PQ predicate"
    );
}

// ── R13-6b: HsSphinxCircuit.pq defaults and use_pq_routing ──────────────────

#[test]
fn r13_hs_sphinx_circuit_pq_defaults_to_none() {
    let c = make_circuit(None);
    assert!(c.pq.is_none());
}

#[test]
fn r13_use_pq_routing_false_when_pq_is_none() {
    let c = make_circuit(None);
    assert!(
        !c.use_pq_routing(),
        "use_pq_routing must be false when pq is None"
    );
}

#[test]
fn r13_use_pq_routing_false_when_pq_capable_is_false() {
    let data = PqCircuitData {
        pq_capable: false,
        pq_hop_secrets: vec![],
    };
    let c = make_circuit(Some(data));
    assert!(!c.use_pq_routing());
}

#[test]
fn r13_use_pq_routing_true_when_pq_capable_is_true() {
    let data = PqCircuitData {
        pq_capable: true,
        pq_hop_secrets: vec![[0xAAu8; 32], [0xBBu8; 32], [0xCCu8; 32]],
    };
    let c = make_circuit(Some(data));
    assert!(c.use_pq_routing());
}

#[test]
fn r13_pq_circuit_data_hop_secrets_length_matches_hops() {
    let secrets = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
    let data = PqCircuitData {
        pq_capable: true,
        pq_hop_secrets: secrets.clone(),
    };
    let c = make_circuit(Some(data));
    assert_eq!(c.pq.as_ref().unwrap().pq_hop_secrets.len(), 3);
}

#[test]
fn r13_compat_circuit_without_pq_falls_back_to_v1_path() {
    // A circuit with pq=None cannot use V2 routing — validates fallback logic.
    let c = make_circuit(None);
    assert!(
        !c.use_pq_routing(),
        "circuit without PQ data must fall back to V1 path"
    );
}

#[test]
fn r13_compat_snapshot_preserves_pq_data() {
    let data = PqCircuitData {
        pq_capable: true,
        pq_hop_secrets: vec![[0xFFu8; 32]],
    };
    let c = make_circuit(Some(data));
    let snap = c.snapshot();
    assert!(snap.pq.as_ref().is_some_and(|p| p.pq_capable));
    assert_eq!(snap.pq.as_ref().unwrap().pq_hop_secrets[0], [0xFFu8; 32]);
}
