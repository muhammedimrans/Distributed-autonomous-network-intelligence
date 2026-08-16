//! Release 3 — SRV record support tests.

use ed25519_dalek::SigningKey;
use std::time::{SystemTime, UNIX_EPOCH};
use zero_protocol::zero_dns::{
    DhtValueStore, SrvValue, StoreResult, ZeroDnsRecord, ZeroDnsType, SRV_EXIT_TCP, SRV_GUARD_TCP,
    SRV_MIX_UDP, SRV_SPHINX_UDP,
};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_srv(domain: &str, value: &str, sk: &SigningKey) -> ZeroDnsRecord {
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: domain.to_string(),
        record_type: ZeroDnsType::Srv,
        value: value.to_string(),
        ttl: 3600,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now(),
        signature: [0u8; 64],
    };
    r.sign(sk);
    r
}

#[test]
fn srv_parse_valid() {
    let s = SrvValue::parse("10 20 9001 guard.zero").expect("parse ok");
    assert_eq!(s.priority, 10);
    assert_eq!(s.weight, 20);
    assert_eq!(s.port, 9001);
    assert_eq!(s.target, "guard.zero");
}

#[test]
fn srv_parse_invalid_format() {
    assert!(SrvValue::parse("bad").is_none());
    assert!(SrvValue::parse("").is_none());
    assert!(SrvValue::parse("10 20 9001").is_none());
    assert!(SrvValue::parse("not_a_number 20 9001 host.zero").is_none());
}

#[test]
fn srv_port_zero_invalid() {
    let s = SrvValue {
        priority: 10,
        weight: 20,
        port: 0,
        target: "guard.zero".to_string(),
    };
    assert!(!s.is_valid());
}

#[test]
fn srv_empty_target_invalid() {
    let s = SrvValue {
        priority: 10,
        weight: 20,
        port: 9001,
        target: String::new(),
    };
    assert!(!s.is_valid());
}

#[test]
fn srv_non_zero_target_invalid() {
    let s = SrvValue {
        priority: 10,
        weight: 20,
        port: 9001,
        target: "guard.example.com".to_string(),
    };
    assert!(!s.is_valid(), "target must end with .zero or be \".\"");
}

#[test]
fn srv_root_target_valid() {
    let s = SrvValue {
        priority: 10,
        weight: 20,
        port: 9001,
        target: ".".to_string(),
    };
    assert!(s.is_valid(), "\".\" placeholder must be valid per RFC 2782");
}

#[test]
fn srv_roundtrip() {
    let orig = "10 20 9001 guard.zero";
    let s = SrvValue::parse(orig).unwrap();
    let back = s.to_value_string();
    assert_eq!(orig, back);
}

#[test]
fn srv_record_stored_in_user_domain() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let r = signed_srv("service.zero", "10 20 9001 target.zero", &sk);
    let mut store = DhtValueStore::new();
    assert!(matches!(store.try_store(r), StoreResult::Accepted));
}

#[test]
fn srv_record_invalid_value_rejected() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let r = signed_srv("service.zero", "totally bogus value", &sk);
    let mut store = DhtValueStore::new();
    assert!(matches!(store.try_store(r), StoreResult::Rejected(_)));
}

#[test]
fn srv_record_port_zero_rejected() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let r = signed_srv("service.zero", "10 20 0 target.zero", &sk);
    let mut store = DhtValueStore::new();
    assert!(matches!(store.try_store(r), StoreResult::Rejected(_)));
}

#[test]
fn srv_record_non_zero_target_rejected() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let r = signed_srv("service.zero", "10 20 9001 evil.com", &sk);
    let mut store = DhtValueStore::new();
    assert!(matches!(store.try_store(r), StoreResult::Rejected(_)));
}

#[test]
fn srv_constants_are_valid_domains() {
    assert!(SRV_SPHINX_UDP.ends_with(".zero"));
    assert!(SRV_GUARD_TCP.ends_with(".zero"));
    assert!(SRV_MIX_UDP.ends_with(".zero"));
    assert!(SRV_EXIT_TCP.ends_with(".zero"));
}
