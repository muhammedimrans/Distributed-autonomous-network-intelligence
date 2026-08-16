//! R10C-5 — RENDEZVOUS1 delivery and CircuitRef::circuit_key tests.
//!
//! Validates that `CircuitRef` carries a `circuit_key` field used by the
//! RP relay to encrypt RENDEZVOUS2 back through the circuit (no TCP):
//!   - `CircuitRef` has public `circuit_key: [u8; 32]` field
//!   - `RendezvousTable::establish()` preserves circuit_key in the client entry
//!   - `get_client_circuit()` returns the same circuit_key
//!   - `get_service_circuit()` returns the service circuit's circuit_key after join
//!   - Different circuit_keys do not contaminate each other
//!   - `join()` delivers the stored client `CircuitRef` (with circuit_key) back

use zero_protocol::{
    rendezvous::{CircuitRef, RendezvousTable, RENDEZVOUS_ESTABLISH_RATE},
    zero_dns::RendezvousCookie,
};

fn make_cookie() -> RendezvousCookie {
    RendezvousCookie::generate()
}

fn cr(id: u32, key_byte: u8) -> CircuitRef {
    CircuitRef {
        addr: format!("10.0.0.{}:9001", id % 250 + 1).parse().unwrap(),
        circuit_id: id,
        circuit_key: [key_byte; 32],
    }
}

// ── CircuitRef::circuit_key field ─────────────────────────────────────────────

#[test]
fn circuit_ref_has_circuit_key_field() {
    let r = cr(1, 0x42);
    assert_eq!(r.circuit_key, [0x42u8; 32]);
}

#[test]
fn circuit_ref_zero_key_is_valid() {
    let r = cr(2, 0x00);
    assert_eq!(r.circuit_key, [0u8; 32]);
}

#[test]
fn circuit_ref_max_key_is_valid() {
    let r = cr(3, 0xFF);
    assert_eq!(r.circuit_key, [0xFFu8; 32]);
}

#[test]
fn circuit_ref_equality_includes_circuit_key() {
    let a = cr(1, 0x11);
    let b = cr(1, 0x22);
    // Same addr+id but different circuit_key → not equal
    assert_ne!(a, b);
}

#[test]
fn circuit_ref_equality_same_key_same_id_same_addr() {
    let a = cr(5, 0x55);
    let b = cr(5, 0x55);
    assert_eq!(a, b);
}

// ── RendezvousTable::establish preserves circuit_key ─────────────────────────

#[test]
fn establish_preserves_client_circuit_key() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    let client = cr(10, 0xAA);
    table.establish(cookie, client.clone()).unwrap();
    let got = table
        .get_client_circuit(&cookie)
        .expect("must be Some after establish");
    assert_eq!(got.circuit_key, [0xAAu8; 32]);
    assert_eq!(got, client);
}

#[test]
fn get_client_circuit_returns_full_circuit_ref() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    let client = CircuitRef {
        addr: "10.0.0.99:9001".parse().unwrap(),
        circuit_id: 999,
        circuit_key: [0xEEu8; 32],
    };
    table.establish(cookie, client.clone()).unwrap();
    let got = table.get_client_circuit(&cookie).unwrap();
    assert_eq!(got.circuit_id, 999);
    assert_eq!(got.circuit_key, [0xEEu8; 32]);
}

// ── join delivers stored client circuit (with circuit_key) ────────────────────

#[test]
fn join_returns_client_circuit_with_correct_key() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    let client = cr(10, 0x0C);
    let service = cr(20, 0x55);
    table.establish(cookie, client.clone()).unwrap();
    let returned = table.join(&cookie, service).unwrap();
    assert_eq!(returned, client);
    assert_eq!(returned.circuit_key, [0x0Cu8; 32]);
}

// ── get_service_circuit returns service circuit_key after join ────────────────

#[test]
fn get_service_circuit_returns_service_circuit_key() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(10, 0x11)).unwrap();
    let svc = cr(20, 0x22);
    table.join(&cookie, svc.clone()).unwrap();
    let got = table
        .get_service_circuit(&cookie)
        .expect("must be Some after join");
    assert_eq!(got.circuit_key, [0x22u8; 32]);
    assert_eq!(got, svc);
}

// ── Two cookies have independent circuit_keys ─────────────────────────────────

#[test]
fn independent_cookies_have_independent_circuit_keys() {
    let table = RendezvousTable::new();
    let c1 = make_cookie();
    let c2 = make_cookie();
    table.establish(c1, cr(1, 0x11)).unwrap();
    table.establish(c2, cr(2, 0x22)).unwrap();

    let got1 = table.get_client_circuit(&c1).unwrap();
    let got2 = table.get_client_circuit(&c2).unwrap();
    assert_eq!(got1.circuit_key, [0x11u8; 32]);
    assert_eq!(got2.circuit_key, [0x22u8; 32]);
    assert_ne!(got1.circuit_key, got2.circuit_key);
}

#[test]
fn join_on_two_cookies_does_not_mix_service_keys() {
    let table = RendezvousTable::new();
    let c1 = make_cookie();
    let c2 = make_cookie();
    table.establish(c1, cr(1, 0x11)).unwrap();
    table.establish(c2, cr(2, 0x22)).unwrap();
    table.join(&c1, cr(11, 0xAA)).unwrap();
    table.join(&c2, cr(22, 0xBB)).unwrap();

    let svc1 = table.get_service_circuit(&c1).unwrap();
    let svc2 = table.get_service_circuit(&c2).unwrap();
    assert_eq!(svc1.circuit_key, [0xAAu8; 32]);
    assert_eq!(svc2.circuit_key, [0xBBu8; 32]);
}

// ── service_circuit_key is distinct from client_circuit_key ──────────────────

#[test]
fn client_and_service_circuit_keys_are_independent() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    let client_key = 0x0C;
    let service_key = 0x55;
    table.establish(cookie, cr(1, client_key)).unwrap();
    table.join(&cookie, cr(2, service_key)).unwrap();

    let client = table.get_client_circuit(&cookie).unwrap();
    let service = table.get_service_circuit(&cookie).unwrap();
    assert_ne!(client.circuit_key, service.circuit_key);
    assert_eq!(client.circuit_key, [client_key; 32]);
    assert_eq!(service.circuit_key, [service_key; 32]);
}

// ── Rate limiting applies to the full CircuitRef (including circuit_key) ──────

#[test]
fn rate_limit_applies_per_circuit_ref() {
    let table = RendezvousTable::new();
    let client = cr(42, 0x42);
    for _ in 0..RENDEZVOUS_ESTABLISH_RATE {
        assert!(table.establish(make_cookie(), client.clone()).is_ok());
    }
    assert!(
        table.establish(make_cookie(), client).is_err(),
        "must be rate limited after RENDEZVOUS_ESTABLISH_RATE"
    );
}

// ── remove clears the entry ───────────────────────────────────────────────────

#[test]
fn remove_clears_circuit_key_from_table() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1, 0x99)).unwrap();
    assert!(table.get_client_circuit(&cookie).is_some());
    table.remove(&cookie);
    assert!(table.get_client_circuit(&cookie).is_none());
}
