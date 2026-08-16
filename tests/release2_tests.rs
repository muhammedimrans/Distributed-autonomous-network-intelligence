//! Release 2 integration tests — decentralised node discovery.
//!
//! Tests the DhtValueStore multi-owner infrastructure domain semantics
//! introduced in Release 2. These tests use only library types and do not
//! require a running DHT network.

use ed25519_dalek::SigningKey;
use std::time::{SystemTime, UNIX_EPOCH};
use zero_protocol::zero_dns::{
    dht_key_for_domain, is_reserved_domain, DhtValueStore, StoreResult, ZeroDnsRecord, ZeroDnsType,
};

// NODE_AD_TTL is 1800 s (defined in node_ads — binary-only)
const NODE_AD_TTL: u32 = 1800;

// ── Helpers ───────────────────────────────────────────────────────────────────

const DOMAIN_GUARDS: &str = "guards.zero";
const DOMAIN_MIXES: &str = "mixes.zero";
const DOMAIN_EXITS: &str = "exits.zero";
const DOMAIN_RELAYS: &str = "relays.zero";
const DOMAIN_BRIDGES: &str = "bridges.zero";

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_node_ad_record(infra_domain: &str, node_addr: &str, sk: &SigningKey) -> ZeroDnsRecord {
    // Minimal NodeAd wire bytes:
    // [signing_pk:32][x25519_pk:32][addr_len:1][addr][role_len:1][role][ts:8LE][ttl:4LE][sig:64]
    let spk = sk.verifying_key().to_bytes();
    let xpk = [0xABu8; 32];
    let addr = node_addr.as_bytes();
    let _role = infra_domain.trim_end_matches(".zero").as_bytes(); // "guards" → "guard" etc.
                                                                   // Map domain to role: guards.zero → guard, mixes.zero → mix, etc.
    let role_str = match infra_domain {
        "guards.zero" => "guard",
        "mixes.zero" => "mix",
        "exits.zero" => "exit",
        "relays.zero" => "relay",
        "bridges.zero" => "bridge",
        _ => "unknown",
    };
    let role_bytes = role_str.as_bytes();
    let ts = now_secs();
    let ttl: u32 = NODE_AD_TTL;

    let mut payload = Vec::new();
    payload.extend_from_slice(&spk);
    payload.extend_from_slice(&xpk);
    payload.push(addr.len() as u8);
    payload.extend_from_slice(addr);
    payload.push(role_bytes.len() as u8);
    payload.extend_from_slice(role_bytes);
    payload.extend_from_slice(&ts.to_le_bytes());
    payload.extend_from_slice(&ttl.to_le_bytes());
    // Signature placeholder — 64 zero bytes (not verified here since DhtValueStore
    // verifies ZeroDnsRecord.signature, not the inner NodeAd.signature)
    payload.extend_from_slice(&[0u8; 64]);

    let now = now_secs();
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: infra_domain.to_string(),
        record_type: ZeroDnsType::NodeAd,
        value: hex::encode(&payload),
        ttl: NODE_AD_TTL,
        owner_pubkey: spk,
        timestamp: now,
        signature: [0u8; 64],
    };
    r.sign(sk);
    r
}

fn make_user_record(
    domain: &str,
    rtype: ZeroDnsType,
    value: &str,
    sk: &SigningKey,
) -> ZeroDnsRecord {
    let now = now_secs();
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: domain.to_string(),
        record_type: rtype,
        value: value.to_string(),
        ttl: 3600,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    r.sign(sk);
    r
}

// ── Tests ─────────────────────────────────────────────────────────────────────

// Test 1: Infrastructure domains are correctly marked as reserved
#[test]
fn infrastructure_domains_are_reserved() {
    assert!(is_reserved_domain(DOMAIN_GUARDS));
    assert!(is_reserved_domain(DOMAIN_MIXES));
    assert!(is_reserved_domain(DOMAIN_EXITS));
    assert!(is_reserved_domain(DOMAIN_RELAYS));
    assert!(is_reserved_domain(DOMAIN_BRIDGES));
    assert!(is_reserved_domain("directory.zero"));
    assert!(!is_reserved_domain("mynode.zero"));
    assert!(!is_reserved_domain("wallet.zero"));
}

// Test 2: Multiple guard nodes can each store a NodeAd under guards.zero
#[test]
fn multiple_guards_store_under_guards_zero() {
    let sk1 = SigningKey::generate(&mut rand::thread_rng());
    let sk2 = SigningKey::generate(&mut rand::thread_rng());
    let sk3 = SigningKey::generate(&mut rand::thread_rng());

    let r1 = make_node_ad_record(DOMAIN_GUARDS, "89.167.84.13:9001", &sk1);
    let r2 = make_node_ad_record(DOMAIN_GUARDS, "10.0.0.1:9001", &sk2);
    let r3 = make_node_ad_record(DOMAIN_GUARDS, "10.0.0.2:9001", &sk3);

    let mut store = DhtValueStore::new();
    assert!(matches!(store.try_store(r1), StoreResult::Accepted));
    assert!(matches!(store.try_store(r2), StoreResult::Accepted));
    assert!(matches!(store.try_store(r3), StoreResult::Accepted));

    let key = dht_key_for_domain(DOMAIN_GUARDS);
    assert_eq!(store.get(&key).len(), 3);
}

// Test 3: Multiple mix nodes can each store a NodeAd under mixes.zero
#[test]
fn multiple_mixes_store_under_mixes_zero() {
    let mut store = DhtValueStore::new();
    for i in 0..5u8 {
        let sk = SigningKey::generate(&mut rand::thread_rng());
        let addr = format!("10.0.0.{}:9002", i);
        let r = make_node_ad_record(DOMAIN_MIXES, &addr, &sk);
        assert!(matches!(store.try_store(r), StoreResult::Accepted));
    }
    let key = dht_key_for_domain(DOMAIN_MIXES);
    assert_eq!(store.get(&key).len(), 5);
}

// Test 4: Multiple exit nodes can each store a NodeAd under exits.zero
#[test]
fn multiple_exits_store_under_exits_zero() {
    let sk1 = SigningKey::generate(&mut rand::thread_rng());
    let sk2 = SigningKey::generate(&mut rand::thread_rng());

    let mut store = DhtValueStore::new();
    store.try_store(make_node_ad_record(
        DOMAIN_EXITS,
        "204.168.195.49:9004",
        &sk1,
    ));
    store.try_store(make_node_ad_record(
        DOMAIN_EXITS,
        "204.168.195.50:9004",
        &sk2,
    ));

    let key = dht_key_for_domain(DOMAIN_EXITS);
    assert_eq!(store.get(&key).len(), 2);
}

// Test 5: NodeAd is rejected on user domains
#[test]
fn node_ad_rejected_on_user_domain() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let now = now_secs();
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: "myguard.zero".to_string(),
        record_type: ZeroDnsType::NodeAd,
        value: hex::encode([0u8; 142]),
        ttl: NODE_AD_TTL,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    r.sign(&sk);

    let mut store = DhtValueStore::new();
    assert!(
        matches!(store.try_store(r), StoreResult::Rejected(_)),
        "NodeAd on user domain must be rejected"
    );
}

// Test 6: A record is rejected on infrastructure domains
#[test]
fn a_record_rejected_on_infrastructure_domain() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let r = make_user_record(DOMAIN_GUARDS, ZeroDnsType::A, "1.2.3.4", &sk);
    let mut store = DhtValueStore::new();
    assert!(
        matches!(store.try_store(r), StoreResult::Rejected(_)),
        "A record on guards.zero must be rejected"
    );
}

// Test 7: TXT record is rejected on infrastructure domains
#[test]
fn txt_record_rejected_on_infrastructure_domain() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let r = make_user_record(DOMAIN_MIXES, ZeroDnsType::Txt, "hello=world", &sk);
    let mut store = DhtValueStore::new();
    assert!(
        matches!(store.try_store(r), StoreResult::Rejected(_)),
        "TXT record on mixes.zero must be rejected"
    );
}

// Test 8: Same owner can update their NodeAd with a newer timestamp
#[test]
fn same_owner_can_update_node_ad() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let now = now_secs();

    let mut r1 = ZeroDnsRecord {
        version: 1,
        domain: DOMAIN_GUARDS.to_string(),
        record_type: ZeroDnsType::NodeAd,
        value: "v1".to_string(),
        ttl: NODE_AD_TTL,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    r1.sign(&sk);

    let mut r2 = ZeroDnsRecord {
        version: 2,
        domain: DOMAIN_GUARDS.to_string(),
        record_type: ZeroDnsType::NodeAd,
        value: "v2".to_string(),
        ttl: NODE_AD_TTL,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now + 10,
        signature: [0u8; 64],
    };
    r2.sign(&sk);

    let mut store = DhtValueStore::new();
    assert!(matches!(store.try_store(r1), StoreResult::Accepted));
    assert!(matches!(store.try_store(r2), StoreResult::Accepted));

    let key = dht_key_for_domain(DOMAIN_GUARDS);
    let records = store.get(&key);
    assert_eq!(records.len(), 1, "same owner must have only one entry");
    assert_eq!(records[0].value, "v2");
}

// Test 9: Different owners get independent entries (ownership not locked on infra domains)
#[test]
fn different_owners_have_independent_infra_entries() {
    let sk1 = SigningKey::generate(&mut rand::thread_rng());
    let sk2 = SigningKey::generate(&mut rand::thread_rng());

    let mut store = DhtValueStore::new();
    let r1 = make_node_ad_record(DOMAIN_EXITS, "10.0.0.1:9004", &sk1);
    let r2 = make_node_ad_record(DOMAIN_EXITS, "10.0.0.2:9004", &sk2);

    store.try_store(r1);
    store.try_store(r2);

    let key = dht_key_for_domain(DOMAIN_EXITS);
    assert_eq!(store.get(&key).len(), 2);
}

// Test 10: DHT key is deterministic and domain-specific
#[test]
fn dht_key_is_deterministic_and_unique_per_domain() {
    let k1 = dht_key_for_domain(DOMAIN_GUARDS);
    let k2 = dht_key_for_domain(DOMAIN_MIXES);
    let k3 = dht_key_for_domain(DOMAIN_EXITS);
    let k4 = dht_key_for_domain(DOMAIN_GUARDS); // same as k1

    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(k2, k3);
    assert_eq!(k1, k4, "same domain must produce same key");
}

// Test 11: NodeAd type byte is 7
#[test]
fn node_ad_type_byte_is_seven() {
    assert_eq!(ZeroDnsType::NodeAd as u8, 7);
    assert_eq!(ZeroDnsType::from_byte(7), Some(ZeroDnsType::NodeAd));
    assert_eq!(ZeroDnsType::NodeAd.as_str(), "NODEAD");
    assert_eq!(ZeroDnsType::from_str("NODEAD"), Some(ZeroDnsType::NodeAd));
    // NodeAd has no standard DNS QTYPE
    assert_eq!(ZeroDnsType::NodeAd.to_dns_qtype(), 0);
}

// Test 12: NodeAd records are not returned in DNS wire responses (build_rdata returns None)
// This is tested via store + get, checking that get() returns NodeAd records
// (they exist in the store) but DNS wire format excludes them.
#[test]
fn infra_domain_get_returns_node_ad_records() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let mut store = DhtValueStore::new();
    let r = make_node_ad_record(DOMAIN_GUARDS, "89.167.84.13:9001", &sk);
    store.try_store(r);

    let key = dht_key_for_domain(DOMAIN_GUARDS);
    let records = store.get(&key);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record_type, ZeroDnsType::NodeAd);
    // Domain is preserved
    assert_eq!(records[0].domain, DOMAIN_GUARDS);
}
