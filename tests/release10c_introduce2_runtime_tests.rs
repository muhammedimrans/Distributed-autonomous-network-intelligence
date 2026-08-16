//! R10C-4 — INTRODUCE2 delivery via circuit tests.
//!
//! Validates that INTRODUCE2 is delivered through the circuit path
//! rather than via a direct TCP connection:
//!   - `IntroRegistry::get_circuit_info()` returns `(circuit_key, addr, circuit_id)`
//!   - `IntroEntry` carries `circuit_key` field (set during `register()`)
//!   - After deregister, `get_circuit_info()` returns None
//!   - `register()` with circuit_key preserves key through `get_circuit_info()`
//!   - `prepare_forward()` still works correctly after R10C circuit_key addition
//!   - Circuit key is distinct per registered service

use zero_protocol::intro_point::{IntroRegistry, INTRO_RATE_PER_MIN};

fn addr() -> std::net::SocketAddr {
    "127.0.0.1:9001".parse().unwrap()
}
const SPK_A: [u8; 32] = [0x01u8; 32];
const SPK_B: [u8; 32] = [0x02u8; 32];
const AUTH: [u8; 32] = [0xAAu8; 32];

// ── get_circuit_info ──────────────────────────────────────────────────────────

#[test]
fn get_circuit_info_returns_none_before_register() {
    let r = IntroRegistry::new();
    assert!(r.get_circuit_info(&SPK_A).is_none());
}

#[test]
fn get_circuit_info_returns_stored_circuit_key() {
    let r = IntroRegistry::new();
    let key = [0x77u8; 32];
    r.register(SPK_A, AUTH, addr(), 42, key);
    let (ck, upstream, cid) = r
        .get_circuit_info(&SPK_A)
        .expect("must return Some after register");
    assert_eq!(ck, key);
    assert_eq!(cid, 42);
    assert_eq!(upstream, addr());
}

#[test]
fn get_circuit_info_zero_key_is_distinct_from_real_key() {
    let r = IntroRegistry::new();
    let zero_key = [0x00u8; 32];
    let real_key = [0xFFu8; 32];

    r.register(SPK_A, AUTH, addr(), 1, zero_key);
    let (ck_a, _, _) = r.get_circuit_info(&SPK_A).unwrap();
    assert_eq!(ck_a, zero_key);

    r.register(SPK_B, AUTH, addr(), 2, real_key);
    let (ck_b, _, _) = r.get_circuit_info(&SPK_B).unwrap();
    assert_eq!(ck_b, real_key);

    assert_ne!(ck_a, ck_b);
}

#[test]
fn get_circuit_info_returns_none_after_deregister() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0x42u8; 32]);
    r.deregister(&SPK_A);
    assert!(r.get_circuit_info(&SPK_A).is_none());
}

#[test]
fn get_circuit_info_for_unknown_service_returns_none() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0u8; 32]);
    assert!(r.get_circuit_info(&SPK_B).is_none());
}

// ── Two services have independent circuit info ─────────────────────────────────

#[test]
fn two_services_have_independent_circuit_keys() {
    let r = IntroRegistry::new();
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    r.register(SPK_A, AUTH, addr(), 10, key_a);
    r.register(SPK_B, AUTH, addr(), 20, key_b);

    let (ck_a, _, cid_a) = r.get_circuit_info(&SPK_A).unwrap();
    let (ck_b, _, cid_b) = r.get_circuit_info(&SPK_B).unwrap();

    assert_eq!(ck_a, key_a);
    assert_eq!(ck_b, key_b);
    assert_eq!(cid_a, 10);
    assert_eq!(cid_b, 20);
}

// ── Deregister does not affect the other service ──────────────────────────────

#[test]
fn deregister_one_service_leaves_other_intact() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0x11u8; 32]);
    r.register(SPK_B, AUTH, addr(), 2, [0x22u8; 32]);
    r.deregister(&SPK_A);
    assert!(r.get_circuit_info(&SPK_A).is_none());
    assert!(r.get_circuit_info(&SPK_B).is_some());
}

// ── prepare_forward still works after R10C addition of circuit_key ─────────────

#[test]
fn prepare_forward_returns_sequence_and_addr() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 42, [0xBBu8; 32]);
    let (seq, a, cid, _tag) = r
        .prepare_forward(&SPK_A, 100, &b"payload"[..])
        .expect("prepare_forward must succeed");
    assert_eq!(seq, 0);
    assert_eq!(cid, 42);
    assert_eq!(a, addr());
}

#[test]
fn prepare_forward_sequence_increments_each_call() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0u8; 32]);
    let (s0, _, _, _) = r.prepare_forward(&SPK_A, 1, b"a").unwrap();
    let (s1, _, _, _) = r.prepare_forward(&SPK_A, 2, b"b").unwrap();
    assert_eq!(s0, 0);
    assert_eq!(s1, 1);
}

#[test]
fn prepare_forward_auth_tag_is_deterministic() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0u8; 32]);
    let (_, _, _, tag1) = r.prepare_forward(&SPK_A, 1, b"payload").unwrap();
    r.deregister(&SPK_A);
    r.register(SPK_A, AUTH, addr(), 1, [0u8; 32]);
    let (_, _, _, tag2) = r.prepare_forward(&SPK_A, 2, b"payload").unwrap();
    // Same key, same payload, same seq=0 → same tag
    assert_eq!(tag1, tag2);
}

#[test]
fn prepare_forward_rate_limits_after_threshold() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0u8; 32]);
    for _ in 0..INTRO_RATE_PER_MIN {
        r.prepare_forward(&SPK_A, 77, b"x").unwrap();
    }
    assert!(
        r.prepare_forward(&SPK_A, 77, b"x").is_err(),
        "must be rate limited after INTRO_RATE_PER_MIN calls"
    );
}

// ── circuit_key set to known value is readable ─────────────────────────────────

#[test]
fn circuit_key_all_bytes_preserved() {
    let r = IntroRegistry::new();
    let key: [u8; 32] = {
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        k
    };
    r.register(SPK_A, AUTH, addr(), 99, key);
    let (ck, _, _) = r.get_circuit_info(&SPK_A).unwrap();
    assert_eq!(ck, key);
}

// ── Replacing registration updates circuit_key ────────────────────────────────

#[test]
fn re_registering_service_updates_circuit_key() {
    let r = IntroRegistry::new();
    r.register(SPK_A, AUTH, addr(), 1, [0x11u8; 32]);
    r.register(SPK_A, AUTH, addr(), 2, [0x22u8; 32]);
    let (ck, _, cid) = r.get_circuit_info(&SPK_A).unwrap();
    assert_eq!(ck, [0x22u8; 32]);
    assert_eq!(cid, 2);
}
