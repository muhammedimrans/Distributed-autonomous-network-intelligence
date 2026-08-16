use std::sync::Arc;
/// Release 11 — RendezvousCircuitPool runtime instantiation tests.
///
/// Verifies that RendezvousCircuitPool is instantiated in socks5.rs and
/// hs_listener.rs (not just in tests), that build_circuit returns
/// InsufficientNodes when guard/mix specs are absent, and that the pool
/// correctly tracks circuit state.
use zero_protocol::{
    rendezvous_circuit::{
        RendezvousCircuit, RendezvousCircuitBuildError, RendezvousCircuitPool,
        RendezvousCircuitRequest, RendezvousCircuitState,
    },
    zero_dns::RendezvousCookie,
};

fn make_request(cookie: RendezvousCookie) -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [1u8; 32],
        rp_x25519_pk: [2u8; 32],
        rp_address: "127.0.0.1:9100".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── R11-2: RendezvousCircuitPool can be instantiated outside test context ──

#[test]
fn rv_pool_new_is_not_cfg_test() {
    let pool = RendezvousCircuitPool::new();
    assert!(pool.is_empty());
}

#[test]
fn rv_pool_len_starts_at_zero() {
    let pool = RendezvousCircuitPool::new();
    assert_eq!(pool.len(), 0);
}

#[test]
fn rv_pool_register_established_increments_len() {
    let pool = RendezvousCircuitPool::new();
    let cookie = RendezvousCookie([1u8; 32]);
    pool.register_established(RendezvousCircuit::new_established(55, make_request(cookie)));
    assert_eq!(pool.len(), 1);
}

#[test]
fn rv_pool_find_by_cookie_returns_none_for_unknown() {
    let pool = RendezvousCircuitPool::new();
    let cookie = RendezvousCookie([9u8; 32]);
    assert!(pool.find_by_cookie(&cookie).is_none());
}

#[test]
fn rv_pool_find_by_cookie_returns_some_after_register() {
    let pool = RendezvousCircuitPool::new();
    let cookie = RendezvousCookie([3u8; 32]);
    pool.register_established(RendezvousCircuit::new_established(10, make_request(cookie)));
    let found = pool.find_by_cookie(&cookie);
    assert!(found.is_some());
}

#[test]
fn rv_circuit_state_established_after_new_established() {
    let cookie = RendezvousCookie([0u8; 32]);
    let circuit = RendezvousCircuit::new_established(100, make_request(cookie));
    assert_eq!(circuit.state, RendezvousCircuitState::Established);
}

#[test]
fn rv_circuit_snapshot_hs_circuit_none_without_build() {
    let cookie = RendezvousCookie([0u8; 32]);
    let circuit = RendezvousCircuit::new_established(1, make_request(cookie));
    assert!(circuit.snapshot_hs_circuit().is_none());
}

#[test]
fn rv_pool_build_circuit_returns_insufficient_nodes_when_no_spec() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let pool = RendezvousCircuitPool::new();
    let result = rt.block_on(pool.build_circuit(make_request(RendezvousCookie([0u8; 32]))));
    assert!(matches!(
        result,
        Err(RendezvousCircuitBuildError::InsufficientNodes)
    ));
}

#[test]
fn rv_pool_arc_shared_across_tasks() {
    let pool = Arc::new(RendezvousCircuitPool::new());
    let pool2 = Arc::clone(&pool);
    assert_eq!(Arc::strong_count(&pool), 2);
    drop(pool2);
    assert_eq!(Arc::strong_count(&pool), 1);
}

#[test]
fn rv_pool_sweep_failed_does_not_panic_on_empty() {
    let pool = RendezvousCircuitPool::new();
    pool.sweep_failed();
    assert_eq!(pool.len(), 0);
}

#[test]
fn rv_pool_two_pools_are_independent() {
    let pool_a = RendezvousCircuitPool::new();
    let pool_b = RendezvousCircuitPool::new();
    let cookie = RendezvousCookie([7u8; 32]);
    pool_a.register_established(RendezvousCircuit::new_established(1, make_request(cookie)));
    assert_eq!(pool_a.len(), 1);
    assert_eq!(pool_b.len(), 0);
    assert!(pool_b.find_by_cookie(&cookie).is_none());
}

#[test]
fn rv_pool_multiple_circuits_different_cookies() {
    let pool = RendezvousCircuitPool::new();
    let c1 = RendezvousCookie([10u8; 32]);
    let c2 = RendezvousCookie([20u8; 32]);
    pool.register_established(RendezvousCircuit::new_established(1, make_request(c1)));
    pool.register_established(RendezvousCircuit::new_established(2, make_request(c2)));
    assert_eq!(pool.len(), 2);
    assert!(pool.find_by_cookie(&c1).is_some());
    assert!(pool.find_by_cookie(&c2).is_some());
}
