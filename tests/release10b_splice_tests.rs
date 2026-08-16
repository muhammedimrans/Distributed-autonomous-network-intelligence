//! R10B-7 — Circuit splicing at the rendezvous relay.
//!
//! Validates:
//!   * `RendezvousTable::join()` transitions Waiting → Joined, returns client circuit
//!   * `RendezvousCircuit::splice()` installs session key and enters Spliced state
//!   * `is_established()` remains true after splice (Spliced ⊇ Established)
//!   * `get_service_circuit()` and `get_client_circuit()` return correct refs after join
//!   * Double-join on same cookie returns Err
//!   * Joining after timeout/removal returns Err
//!   * A spliced rendezvous circuit can be found by cookie in the pool

use zero_protocol::{
    rendezvous::{CircuitRef, RendezvousTable},
    rendezvous_circuit::{
        RendezvousCircuit, RendezvousCircuitPool, RendezvousCircuitRequest, RendezvousCircuitState,
    },
    zero_dns::RendezvousCookie,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_cookie() -> RendezvousCookie {
    RendezvousCookie::generate()
}

fn cr(id: u32) -> CircuitRef {
    CircuitRef {
        addr: format!("10.0.0.{}:9001", id % 250 + 1).parse().unwrap(),
        circuit_id: id,
        circuit_key: [0u8; 32],
    }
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

// ── RendezvousTable::join (splice relay side) ─────────────────────────────────

#[test]
fn join_transitions_waiting_to_joined() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1)).unwrap();
    // join must succeed and return the client circuit
    let client = table.join(&cookie, cr(2)).unwrap();
    assert_eq!(client, cr(1));
}

#[test]
fn join_makes_service_circuit_visible() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(10)).unwrap();
    table.join(&cookie, cr(20)).unwrap();
    assert_eq!(table.get_service_circuit(&cookie), Some(cr(20)));
}

#[test]
fn join_preserves_client_circuit_reference() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(10)).unwrap();
    table.join(&cookie, cr(20)).unwrap();
    assert_eq!(table.get_client_circuit(&cookie), Some(cr(10)));
}

#[test]
fn double_join_same_cookie_returns_err() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1)).unwrap();
    table.join(&cookie, cr(2)).unwrap();
    let result = table.join(&cookie, cr(3));
    assert!(
        result.is_err(),
        "second join on same cookie must fail (already consumed)"
    );
}

#[test]
fn join_after_remove_returns_err() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1)).unwrap();
    table.remove(&cookie);
    assert!(
        table.join(&cookie, cr(2)).is_err(),
        "join after remove must fail"
    );
}

#[test]
fn join_unknown_cookie_returns_err() {
    let table = RendezvousTable::new();
    assert!(table.join(&make_cookie(), cr(1)).is_err());
}

#[test]
fn independent_cookies_can_each_be_joined() {
    let table = RendezvousTable::new();
    let c1 = make_cookie();
    let c2 = make_cookie();
    table.establish(c1, cr(1)).unwrap();
    table.establish(c2, cr(2)).unwrap();
    table.join(&c1, cr(11)).unwrap();
    table.join(&c2, cr(22)).unwrap();
    assert_eq!(table.get_service_circuit(&c1), Some(cr(11)));
    assert_eq!(table.get_service_circuit(&c2), Some(cr(22)));
}

// ── RendezvousCircuit::splice (client side) ────────────────────────────────────

#[test]
fn splice_transitions_established_to_spliced() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    assert_eq!(c.state, RendezvousCircuitState::Established);
    c.splice([0xABu8; 32]);
    assert_eq!(c.state, RendezvousCircuitState::Spliced);
}

#[test]
fn splice_installs_session_key() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    let key = [0x99u8; 32];
    c.splice(key);
    assert_eq!(c.session_key, key);
}

#[test]
fn splice_is_established_still_true_after_splice() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    c.splice([0u8; 32]);
    assert!(
        c.is_established(),
        "Spliced implies Established in is_established()"
    );
    assert!(c.is_spliced());
}

#[test]
fn splice_from_zero_key_to_real_key() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    assert_eq!(c.session_key, [0u8; 32]);
    let key = [0x42u8; 32];
    c.splice(key);
    assert_eq!(c.session_key, key);
    assert_ne!(c.session_key, [0u8; 32]);
}

// ── RendezvousCircuitPool: spliced circuit remains findable ────────────────────

#[test]
fn spliced_circuit_remains_findable_by_cookie() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    c.splice([0x77u8; 32]);
    pool.register(c);
    let found = pool.find_by_cookie(&cookie);
    assert!(
        found.is_some(),
        "spliced circuit must be findable by cookie"
    );
}

#[test]
fn spliced_circuit_survives_sweep_failed() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_request(cookie));
    c.splice([0xCCu8; 32]);
    pool.register(c);
    pool.sweep_failed();
    assert_eq!(
        pool.len(),
        1,
        "spliced circuit must not be swept by sweep_failed"
    );
}

#[test]
fn multiple_spliced_circuits_in_pool() {
    let pool = RendezvousCircuitPool::new();
    for i in 1u32..=3 {
        let cookie = make_cookie();
        let mut c = RendezvousCircuit::new_established(i, make_request(cookie));
        c.splice([i as u8; 32]);
        pool.register(c);
    }
    assert_eq!(pool.len(), 3);
    pool.sweep_failed();
    assert_eq!(pool.len(), 3, "all spliced circuits must survive sweep");
}
