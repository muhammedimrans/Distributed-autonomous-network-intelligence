//! R10B-5 — RENDEZVOUS1 delivery and RendezvousTable management tests.
//!
//! Validates:
//!   * RENDEZVOUS_ESTABLISH encoding/decoding
//!   * RENDEZVOUS1 encoding/decoding round-trips
//!   * `RendezvousTable::establish()` stores entry and rate-limits
//!   * `RendezvousTable::join()` transitions Waiting → Joined
//!   * Cookie is single-use: second `join()` returns Err
//!   * `get_client_circuit()` / `get_service_circuit()` after join
//!   * `remove()` cleans entry
//!   * `sweep_expired()` keeps fresh entries
//!   * Unknown cookie returns Err on join

use zero_protocol::{
    packet::{HsMessage, HS_MSG_RENDEZVOUS1, HS_MSG_RENDEZVOUS_ESTABLISH},
    rendezvous::{CircuitRef, RendezvousTable},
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

// ── RENDEZVOUS_ESTABLISH encoding ─────────────────────────────────────────────

#[test]
fn rendezvous_establish_first_byte_is_discriminator() {
    let cookie = make_cookie();
    let msg = HsMessage::RendezvousEstablish { cookie };
    assert_eq!(msg.to_bytes()[0], HS_MSG_RENDEZVOUS_ESTABLISH);
}

#[test]
fn rendezvous_establish_encodes_cookie() {
    let cookie = make_cookie();
    let msg = HsMessage::RendezvousEstablish { cookie };
    let bytes = msg.to_bytes();
    // Layout: [disc:1][cookie:32]
    let decoded_cookie: [u8; 32] = bytes[1..33].try_into().unwrap();
    assert_eq!(decoded_cookie, cookie.0);
}

#[test]
fn rendezvous_establish_round_trip() {
    let cookie = make_cookie();
    let msg = HsMessage::RendezvousEstablish { cookie };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).expect("decode must succeed");
    match decoded {
        HsMessage::RendezvousEstablish { cookie: c } => assert_eq!(c, cookie),
        other => panic!("expected RendezvousEstablish, got {:?}", other),
    }
}

// ── RENDEZVOUS1 encoding ──────────────────────────────────────────────────────

#[test]
fn rendezvous1_first_byte_is_discriminator() {
    let msg = HsMessage::Rendezvous1 {
        cookie: make_cookie(),
        service_eph_pk: [0x22u8; 32],
        auth_tag: [0x33u8; 32],
    };
    assert_eq!(msg.to_bytes()[0], HS_MSG_RENDEZVOUS1);
}

#[test]
fn rendezvous1_round_trip_preserves_all_fields() {
    let cookie = make_cookie();
    let svc_eph = [0x77u8; 32];
    let tag = [0x88u8; 32];
    let msg = HsMessage::Rendezvous1 {
        cookie,
        service_eph_pk: svc_eph,
        auth_tag: tag,
    };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).expect("decode must succeed");
    match decoded {
        HsMessage::Rendezvous1 {
            cookie: c,
            service_eph_pk,
            auth_tag,
        } => {
            assert_eq!(c, cookie);
            assert_eq!(service_eph_pk, svc_eph);
            assert_eq!(auth_tag, tag);
        }
        other => panic!("expected Rendezvous1, got {:?}", other),
    }
}

#[test]
fn rendezvous1_layout_cookie_at_bytes_1_to_33() {
    let cookie = make_cookie();
    let msg = HsMessage::Rendezvous1 {
        cookie,
        service_eph_pk: [0u8; 32],
        auth_tag: [0u8; 32],
    };
    let bytes = msg.to_bytes();
    // Layout: [disc:1][cookie:32][service_eph_pk:32][auth_tag:32]
    let decoded: [u8; 32] = bytes[1..33].try_into().unwrap();
    assert_eq!(decoded, cookie.0);
}

#[test]
fn rendezvous1_from_bytes_fails_on_truncated() {
    // Minimum is 1+32+32+32 = 97 bytes
    let truncated = vec![HS_MSG_RENDEZVOUS1; 50];
    assert!(HsMessage::from_bytes(&truncated).is_none());
}

// ── RendezvousTable::establish ────────────────────────────────────────────────

#[test]
fn establish_stores_entry_increments_len() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1)).unwrap();
    assert_eq!(table.len(), 1);
    assert!(!table.is_empty());
}

#[test]
fn establish_multiple_cookies_independent() {
    let table = RendezvousTable::new();
    table.establish(make_cookie(), cr(1)).unwrap();
    table.establish(make_cookie(), cr(2)).unwrap();
    table.establish(make_cookie(), cr(3)).unwrap();
    assert_eq!(table.len(), 3);
}

#[test]
fn establish_rate_limits_same_circuit() {
    use zero_protocol::rendezvous::RENDEZVOUS_ESTABLISH_RATE;
    let table = RendezvousTable::new();
    let client = cr(42);
    for _ in 0..RENDEZVOUS_ESTABLISH_RATE {
        assert!(table.establish(make_cookie(), client.clone()).is_ok());
    }
    assert!(
        table.establish(make_cookie(), client).is_err(),
        "must be rate limited"
    );
}

#[test]
fn establish_different_circuits_independent_rate_limits() {
    use zero_protocol::rendezvous::RENDEZVOUS_ESTABLISH_RATE;
    let table = RendezvousTable::new();
    let c1 = cr(1);
    for _ in 0..RENDEZVOUS_ESTABLISH_RATE {
        table.establish(make_cookie(), c1.clone()).unwrap();
    }
    // Different circuit should succeed
    assert!(table.establish(make_cookie(), cr(2)).is_ok());
}

// ── RendezvousTable::join ─────────────────────────────────────────────────────

#[test]
fn join_returns_client_circuit_ref() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    let client = cr(10);
    let service = cr(20);
    table.establish(cookie, client.clone()).unwrap();
    let returned = table.join(&cookie, service).unwrap();
    assert_eq!(returned, client);
}

#[test]
fn join_unknown_cookie_returns_err() {
    let table = RendezvousTable::new();
    assert!(table.join(&make_cookie(), cr(1)).is_err());
}

#[test]
fn join_is_single_use() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1)).unwrap();
    table.join(&cookie, cr(2)).unwrap();
    assert!(
        table.join(&cookie, cr(3)).is_err(),
        "cookie must be single-use"
    );
}

#[test]
fn get_client_circuit_returns_established_circuit() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(10)).unwrap();
    let c = table.get_client_circuit(&cookie);
    assert_eq!(c, Some(cr(10)));
}

#[test]
fn get_service_circuit_is_none_before_join() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(10)).unwrap();
    assert!(
        table.get_service_circuit(&cookie).is_none(),
        "service circuit not set before join"
    );
}

#[test]
fn get_service_circuit_returns_joined_circuit() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(10)).unwrap();
    table.join(&cookie, cr(20)).unwrap();
    assert_eq!(table.get_service_circuit(&cookie), Some(cr(20)));
}

// ── RendezvousTable::remove / sweep ──────────────────────────────────────────

#[test]
fn remove_cleans_entry() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    table.establish(cookie, cr(1)).unwrap();
    assert_eq!(table.len(), 1);
    table.remove(&cookie);
    assert_eq!(table.len(), 0);
}

#[test]
fn sweep_expired_keeps_fresh_entries() {
    let table = RendezvousTable::new();
    table.establish(make_cookie(), cr(1)).unwrap();
    table.sweep_expired();
    assert_eq!(table.len(), 1, "fresh entry must survive sweep");
}

#[test]
fn table_default_is_empty() {
    let table = RendezvousTable::default();
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);
}
