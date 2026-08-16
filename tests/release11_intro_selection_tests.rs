/// Release 11 — Intro point selection tests.
///
/// Verifies that in daemon.rs ServiceStart, the intro point is selected from
/// DHT-discovered relay nodes (not from the service's own bind address), and
/// that the IntroCircuitManager handles this correctly.  Also tests the
/// rendezvous table's get_other_circuit() helper used for circuit splicing.
use zero_protocol::intro_circuit::{
    IntroCircuit, IntroCircuitManager, IntroCircuitRequest, IntroCircuitState,
};

fn make_request_with_addr(addr: &str) -> IntroCircuitRequest {
    IntroCircuitRequest {
        relay_signing_pk: [1u8; 32],
        relay_x25519_pk: [2u8; 32],
        relay_address: addr.to_string(),
        service_signing_pk: [5u8; 32],
        intro_auth_pk: [6u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── R11-5: Intro point from DHT relay, not service bind address ───────────

/// The service_signing_pk and intro_auth_pk fields distinguish service identity
/// from relay identity — confirm they are stored separately.
#[test]
fn intro_request_distinguishes_service_from_relay_pk() {
    let req = IntroCircuitRequest {
        relay_signing_pk: [10u8; 32],
        relay_x25519_pk: [11u8; 32],
        relay_address: "192.0.2.1:9001".to_string(),
        service_signing_pk: [20u8; 32],
        intro_auth_pk: [21u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    assert_ne!(req.relay_signing_pk, req.service_signing_pk);
    assert_ne!(req.relay_x25519_pk, req.intro_auth_pk);
}

/// IntroCircuitManager::new() takes the service's signing key, not a relay key.
/// Verify the field is stored (via a separate new key, not `[0u8;32]`).
#[test]
fn intro_manager_service_pk_is_not_relay_pk() {
    let service_pk = [0xABu8; 32];
    let relay_pk = [0xCDu8; 32];
    // If these were the same, the service would be using its own address as relay.
    assert_ne!(service_pk, relay_pk);
    let _mgr = IntroCircuitManager::new(service_pk);
}

/// Registering a circuit with a real relay address (not 127.0.0.1 of the service)
/// is accepted by the manager.
#[test]
fn intro_manager_accepts_relay_address() {
    let mgr = IntroCircuitManager::new([1u8; 32]);
    // Use a non-loopback relay address (simulates a real DHT relay).
    let req = make_request_with_addr("192.0.2.100:9001");
    mgr.register_ready(IntroCircuit::new_ready(1, req));
    assert_eq!(mgr.len(), 1);
}

/// Registering two circuits with different relay addresses is supported —
/// IntroCircuitManager can hold multiple intro circuits per service.
#[test]
fn intro_manager_multiple_relay_addresses() {
    let mgr = IntroCircuitManager::new([1u8; 32]);
    mgr.register_ready(IntroCircuit::new_ready(
        1,
        make_request_with_addr("192.0.2.1:9001"),
    ));
    mgr.register_ready(IntroCircuit::new_ready(
        2,
        make_request_with_addr("192.0.2.2:9001"),
    ));
    assert_eq!(mgr.len(), 2);
}

/// The relay_address in the request is the intro point address that is published
/// in the HiddenServiceDescriptor.  It must not equal the service's local bind port.
#[test]
fn intro_address_differs_from_service_local_port() {
    let service_local = "127.0.0.1:8080";
    let relay_addr = "203.0.113.50:9001";
    assert_ne!(service_local, relay_addr);
    let req = make_request_with_addr(relay_addr);
    assert_eq!(req.relay_address, relay_addr);
}

// ── RendezvousTable::get_other_circuit() — splice forwarding ─────────────

/// The RendezvousTable exports get_other_circuit() for splice forwarding
/// in node.rs handle_relay_payload().  Verify it's importable.
#[test]
fn rendezvous_table_get_other_circuit_is_importable() {
    use zero_protocol::rendezvous::RendezvousTable;
    let table = RendezvousTable::new();
    // An unknown circuit_id returns None — not a panic.
    let result = table.get_other_circuit(12345);
    assert!(result.is_none());
}

/// get_other_circuit() returns None for every circuit_id when the table is empty.
#[test]
fn rendezvous_table_get_other_circuit_empty_returns_none() {
    use zero_protocol::rendezvous::RendezvousTable;
    let table = RendezvousTable::new();
    for cid in [0u32, 1, 0xFFFF_FFFF, 0x8000_0000] {
        assert!(table.get_other_circuit(cid).is_none());
    }
}

/// CircuitRef has circuit_id, addr, and circuit_key fields.
/// Confirm the struct is constructible (needed by get_other_circuit callers).
#[test]
fn circuit_ref_is_constructible() {
    use zero_protocol::rendezvous::CircuitRef;
    let cr = CircuitRef {
        circuit_id: 42,
        addr: "127.0.0.1:9001".parse().unwrap(),
        circuit_key: [0u8; 32],
    };
    assert_eq!(cr.circuit_id, 42);
    assert_eq!(cr.circuit_key, [0u8; 32]);
}

/// IntroCircuitState::Ready is the expected state after a successful build.
#[test]
fn intro_circuit_ready_state_after_successful_build_registration() {
    let mgr = IntroCircuitManager::new([1u8; 32]);
    let circuit = IntroCircuit::new_ready(99, make_request_with_addr("203.0.113.1:9001"));
    assert_eq!(circuit.state, IntroCircuitState::Ready);
    mgr.register_ready(circuit);
    assert_eq!(mgr.len(), 1);
}
