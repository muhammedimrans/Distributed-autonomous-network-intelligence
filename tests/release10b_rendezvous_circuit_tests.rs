//! R10B-2 — Rendezvous circuit pool management tests.
//!
//! Validates:
//!   * `RendezvousCircuit::new_established()` enters Established state
//!   * `RendezvousCircuitPool::register_established()` inserts and returns a ref
//!   * `find_by_cookie()` locates circuits by cookie
//!   * `sweep_failed()` removes failed / timed-out circuits
//!   * `splice()` transitions Established → Spliced with session key installed
//!   * `build_circuit()` still returns `NotYetImplemented`

use zero_protocol::{
    rendezvous_circuit::{
        RendezvousCircuit, RendezvousCircuitBuildError, RendezvousCircuitPool,
        RendezvousCircuitRequest, RendezvousCircuitState,
    },
    zero_dns::RendezvousCookie,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_cookie() -> RendezvousCookie {
    RendezvousCookie::generate()
}

fn make_request(cookie: RendezvousCookie) -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [0x10u8; 32],
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "10.0.0.5:9001".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── R10B-2: RendezvousCircuit::new_established ────────────────────────────────

#[test]
fn new_established_starts_in_established_state() {
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    assert_eq!(c.state, RendezvousCircuitState::Established);
    assert!(c.is_established());
    assert!(!c.is_spliced());
}

#[test]
fn new_established_session_key_is_zeroed() {
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    assert_eq!(c.session_key, [0u8; 32]);
}

#[test]
fn new_established_build_timeout_not_triggered() {
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    assert!(
        !c.build_timed_out(),
        "Established circuit is not in Building state"
    );
}

#[test]
fn new_established_wait_timeout_not_triggered_immediately() {
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    assert!(
        !c.wait_timed_out(),
        "freshly created circuit must not be wait-timed-out"
    );
}

// ── R10B-2: RendezvousCircuitPool::register_established ──────────────────────

#[test]
fn register_established_increases_pool_length() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    let _cref = pool.register_established(c);
    assert_eq!(pool.len(), 1);
    assert!(!pool.is_empty());
}

#[test]
fn find_by_cookie_returns_registered_circuit() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let req = make_request(cookie);
    let c = RendezvousCircuit::new_established(1, req);
    pool.register_established(c);
    let found = pool.find_by_cookie(&cookie);
    assert!(found.is_some(), "must find the circuit by its cookie");
}

#[test]
fn find_by_cookie_returns_none_for_unknown_cookie() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    pool.register_established(c);
    let unknown = make_cookie();
    assert!(pool.find_by_cookie(&unknown).is_none());
}

#[test]
fn multiple_circuits_have_independent_cookies() {
    let pool = RendezvousCircuitPool::new();
    let c1_cookie = make_cookie();
    let c2_cookie = make_cookie();
    pool.register_established(RendezvousCircuit::new_established(
        1,
        make_request(c1_cookie),
    ));
    pool.register_established(RendezvousCircuit::new_established(
        2,
        make_request(c2_cookie),
    ));
    assert_eq!(pool.len(), 2);
    assert!(pool.find_by_cookie(&c1_cookie).is_some());
    assert!(pool.find_by_cookie(&c2_cookie).is_some());
}

// ── R10B-2: sweep_failed ──────────────────────────────────────────────────────

#[test]
fn sweep_failed_removes_failed_circuit() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    c.state = RendezvousCircuitState::Failed("err".into());
    pool.register(c);
    assert_eq!(pool.len(), 1);
    pool.sweep_failed();
    assert_eq!(pool.len(), 0);
}

#[test]
fn sweep_failed_keeps_established_circuit() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request(cookie));
    pool.register_established(c);
    pool.sweep_failed();
    assert_eq!(pool.len(), 1);
}

#[test]
fn sweep_failed_keeps_spliced_circuit() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    c.splice([0xABu8; 32]);
    pool.register(c);
    pool.sweep_failed();
    assert_eq!(pool.len(), 1);
}

// ── R10B-2: splice ────────────────────────────────────────────────────────────

#[test]
fn splice_transitions_to_spliced_state() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    let key = [0xABu8; 32];
    c.splice(key);
    assert!(c.is_spliced());
    assert!(
        c.is_established(),
        "Spliced implies established in is_established()"
    );
    assert_eq!(c.session_key, key);
}

#[test]
fn splice_installs_session_key() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(2, make_request(cookie));
    let key = [0x7Fu8; 32];
    c.splice(key);
    assert_eq!(c.session_key, key);
}

// ── R10B-2: build_circuit stub ────────────────────────────────────────────────

#[tokio::test]
async fn build_circuit_with_no_specs_returns_insufficient_nodes() {
    // guard_spec and mix_spec are None in make_request() → InsufficientNodes
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let err = pool.build_circuit(make_request(cookie)).await.unwrap_err();
    assert_eq!(err, RendezvousCircuitBuildError::InsufficientNodes);
}

#[test]
fn pool_default_is_empty() {
    let pool = RendezvousCircuitPool::default();
    assert!(pool.is_empty());
}

#[test]
fn error_display_insufficient_nodes() {
    let e = RendezvousCircuitBuildError::InsufficientNodes;
    assert!(e.to_string().contains("insufficient"));
}
