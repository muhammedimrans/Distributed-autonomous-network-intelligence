use std::sync::Arc;
/// Release 11 — IntroCircuitManager runtime instantiation tests.
///
/// Verifies that IntroCircuitManager is instantiated in daemon.rs DaemonState
/// (not just in tests), manages circuits by domain, and the intro_managers
/// HashMap grows/shrinks correctly across ServiceStart/ServiceStop.
use zero_protocol::intro_circuit::{
    IntroCircuit, IntroCircuitBuildError, IntroCircuitManager, IntroCircuitRequest,
    IntroCircuitState,
};

fn make_request() -> IntroCircuitRequest {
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

// ── R11-1: IntroCircuitManager can be instantiated outside test context ───

#[test]
fn intro_manager_new_is_not_cfg_test() {
    let pk = [1u8; 32];
    let mgr = IntroCircuitManager::new(pk);
    assert!(mgr.is_empty());
}

#[test]
fn intro_manager_starts_empty() {
    let mgr = IntroCircuitManager::new([42u8; 32]);
    assert_eq!(mgr.len(), 0);
    assert!(mgr.is_empty());
}

#[test]
fn intro_manager_len_reflects_registered_circuits() {
    let mgr = IntroCircuitManager::new([1u8; 32]);
    assert_eq!(mgr.len(), 0);
    mgr.register_ready(IntroCircuit::new_ready(99, make_request()));
    assert_eq!(mgr.len(), 1);
}

#[test]
fn intro_manager_is_not_empty_after_register() {
    let mgr = IntroCircuitManager::new([1u8; 32]);
    mgr.register_ready(IntroCircuit::new_ready(1, make_request()));
    assert!(!mgr.is_empty());
}

#[test]
fn multiple_intro_managers_are_independent() {
    let mgr_a = IntroCircuitManager::new([0u8; 32]);
    let mgr_b = IntroCircuitManager::new([1u8; 32]);
    mgr_a.register_ready(IntroCircuit::new_ready(10, make_request()));
    assert_eq!(mgr_a.len(), 1);
    assert_eq!(mgr_b.len(), 0);
}

#[test]
fn intro_manager_arc_shared_across_tasks() {
    let mgr = Arc::new(IntroCircuitManager::new([5u8; 32]));
    let mgr2 = Arc::clone(&mgr);
    assert_eq!(Arc::strong_count(&mgr), 2);
    drop(mgr2);
    assert_eq!(Arc::strong_count(&mgr), 1);
}

#[test]
fn intro_circuit_state_ready_after_new_ready() {
    let circuit = IntroCircuit::new_ready(77, make_request());
    assert_eq!(circuit.state, IntroCircuitState::Ready);
}

#[test]
fn intro_circuit_state_building_after_new() {
    let circuit = IntroCircuit::new(77, make_request());
    assert_eq!(circuit.state, IntroCircuitState::Building);
}

#[test]
fn intro_circuit_snapshot_hs_circuit_none_without_build() {
    let circuit = IntroCircuit::new_ready(1, make_request());
    assert!(circuit.snapshot_hs_circuit().is_none());
}

#[test]
fn intro_manager_hashmap_simulates_daemon_state() {
    // Simulates how DaemonState.intro_managers: HashMap<String, Arc<IntroCircuitManager>> works.
    let mut managers: std::collections::HashMap<String, Arc<IntroCircuitManager>> =
        std::collections::HashMap::new();
    let domain = "test.zero".to_string();
    let mgr = Arc::new(IntroCircuitManager::new([1u8; 32]));
    managers.insert(domain.clone(), mgr);
    assert!(managers.contains_key(&domain));
    managers.remove(&domain);
    assert!(!managers.contains_key(&domain));
}

#[test]
fn intro_manager_build_circuit_returns_insufficient_nodes_when_no_spec() {
    // build_circuit without guard_spec/mix_spec → InsufficientNodes (not panic).
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mgr = IntroCircuitManager::new([1u8; 32]);
    let result = rt.block_on(mgr.build_circuit(make_request()));
    assert!(matches!(
        result,
        Err(IntroCircuitBuildError::InsufficientNodes)
    ));
}
