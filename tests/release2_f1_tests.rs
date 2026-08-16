//! F1 merge-fix regression tests — Release 2
//!
//! Verifies that `merge_find_value_records` correctly handles multi-owner
//! NodeAd records (one slot per owner_pubkey) while preserving the original
//! single-owner semantics for all other DNS record types.
//!
//! These tests exercise the pure merge logic without any DHT network.

use ed25519_dalek::SigningKey;
use std::time::{SystemTime, UNIX_EPOCH};
use zero_protocol::zero_dns::{
    dht_key_for_domain, merge_find_value_records, DhtValueStore, StoreResult, ZeroDnsRecord,
    ZeroDnsType,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn rand_sk() -> SigningKey {
    SigningKey::generate(&mut rand::thread_rng())
}

/// Build a signed NodeAd ZeroDnsRecord with a given infra domain and timestamp.
fn make_node_ad(domain: &str, addr: &str, ts: u64, sk: &SigningKey) -> ZeroDnsRecord {
    let spk = sk.verifying_key().to_bytes();
    let xpk = [0xABu8; 32];
    let role = match domain {
        "guards.zero" => "guard",
        "mixes.zero" => "mix",
        "exits.zero" => "exit",
        _ => "relay",
    };
    let addr_b = addr.as_bytes();
    let role_b = role.as_bytes();
    let ttl: u32 = 1800;
    let mut payload = Vec::new();
    payload.extend_from_slice(&spk);
    payload.extend_from_slice(&xpk);
    payload.push(addr_b.len() as u8);
    payload.extend_from_slice(addr_b);
    payload.push(role_b.len() as u8);
    payload.extend_from_slice(role_b);
    payload.extend_from_slice(&ts.to_le_bytes());
    payload.extend_from_slice(&ttl.to_le_bytes());
    payload.extend_from_slice(&[0u8; 64]); // inner sig placeholder

    let mut r = ZeroDnsRecord {
        version: 1,
        domain: domain.to_string(),
        record_type: ZeroDnsType::NodeAd,
        value: hex::encode(&payload),
        ttl,
        owner_pubkey: spk,
        timestamp: ts,
        signature: [0u8; 64],
    };
    r.sign(sk);
    r
}

/// Build a signed A-record ZeroDnsRecord.
fn make_a_record(domain: &str, ip: &str, ts: u64, version: u64, sk: &SigningKey) -> ZeroDnsRecord {
    let mut r = ZeroDnsRecord {
        version,
        domain: domain.to_string(),
        record_type: ZeroDnsType::A,
        value: ip.to_string(),
        ttl: 3600,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: ts,
        signature: [0u8; 64],
    };
    r.sign(sk);
    r
}

// ── F1 core: NodeAd multi-owner merge ─────────────────────────────────────────

/// guards.zero with 3 distinct owners → merge retains all 3.
#[test]
fn guards_zero_three_distinct_owners_all_retained() {
    let sk_a = rand_sk();
    let sk_b = rand_sk();
    let sk_c = rand_sk();
    let ts = now();

    let ra = make_node_ad("guards.zero", "89.167.84.13:9001", ts, &sk_a);
    let rb = make_node_ad("guards.zero", "10.0.0.1:9001", ts, &sk_b);
    let rc = make_node_ad("guards.zero", "10.0.0.2:9001", ts, &sk_c);

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, vec![ra, rb, rc]);

    assert_eq!(
        best.len(),
        3,
        "all three guard NodeAds must survive the merge"
    );
}

/// mixes.zero with 5 distinct owners → merge retains all 5.
#[test]
fn mixes_zero_five_distinct_owners_all_retained() {
    let ts = now();
    let records: Vec<ZeroDnsRecord> = (0u8..5)
        .map(|i| {
            let sk = rand_sk();
            make_node_ad("mixes.zero", &format!("10.0.1.{}:9002", i), ts, &sk)
        })
        .collect();

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, records);

    assert_eq!(best.len(), 5, "all five mix NodeAds must survive the merge");
}

/// exits.zero with 4 distinct owners → merge retains all 4.
#[test]
fn exits_zero_four_distinct_owners_all_retained() {
    let ts = now();
    let records: Vec<ZeroDnsRecord> = (0u8..4)
        .map(|i| {
            let sk = rand_sk();
            make_node_ad(
                "exits.zero",
                &format!("204.168.195.{}:9004", i + 10),
                ts,
                &sk,
            )
        })
        .collect();

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, records);

    assert_eq!(
        best.len(),
        4,
        "all four exit NodeAds must survive the merge"
    );
}

/// Merging NodeAds in two batches (simulating two DHT peers responding)
/// still retains all owners.
#[test]
fn two_batch_merge_retains_all_owners() {
    let sk_a = rand_sk();
    let sk_b = rand_sk();
    let sk_c = rand_sk();
    let ts = now();

    let mut best: Vec<ZeroDnsRecord> = vec![];

    // First batch: peers A and B
    merge_find_value_records(
        &mut best,
        vec![
            make_node_ad("guards.zero", "10.0.0.1:9001", ts, &sk_a),
            make_node_ad("guards.zero", "10.0.0.2:9001", ts, &sk_b),
        ],
    );
    assert_eq!(best.len(), 2);

    // Second batch: peer C arrives
    merge_find_value_records(
        &mut best,
        vec![make_node_ad("guards.zero", "10.0.0.3:9001", ts, &sk_c)],
    );
    assert_eq!(
        best.len(),
        3,
        "third guard from a second batch must be appended, not replace"
    );
}

// ── Regression: same-owner update semantics ───────────────────────────────────

/// A newer NodeAd from the same owner replaces the older one.
#[test]
fn newer_node_ad_replaces_older_from_same_owner() {
    let sk = rand_sk();
    let ts = now();

    let old = make_node_ad("guards.zero", "10.0.0.1:9001", ts, &sk);
    let new = make_node_ad("guards.zero", "10.0.0.1:9001", ts + 60, &sk);

    let mut best = vec![old];
    merge_find_value_records(&mut best, vec![new]);

    assert_eq!(best.len(), 1, "same owner must occupy exactly one slot");
    assert_eq!(best[0].timestamp, ts + 60, "the newer record must be kept");
}

/// An older NodeAd from the same owner does NOT replace a newer one.
#[test]
fn older_node_ad_does_not_replace_newer_from_same_owner() {
    let sk = rand_sk();
    let ts = now();

    let new = make_node_ad("guards.zero", "10.0.0.1:9001", ts + 60, &sk);
    let old = make_node_ad("guards.zero", "10.0.0.1:9001", ts, &sk);

    let mut best = vec![new];
    merge_find_value_records(&mut best, vec![old]);

    assert_eq!(best.len(), 1);
    assert_eq!(
        best[0].timestamp,
        ts + 60,
        "the pre-existing newer record must be kept"
    );
}

// ── Regression: different owners never overwrite each other ───────────────────

/// Guards A, B, C arrive in sequence — each appends; none overwrites.
#[test]
fn different_owners_never_overwrite_each_other() {
    let sk_a = rand_sk();
    let sk_b = rand_sk();
    let sk_c = rand_sk();
    let ts = now();

    let ra = make_node_ad("guards.zero", "10.0.0.1:9001", ts, &sk_a);
    let rb = make_node_ad("guards.zero", "10.0.0.2:9001", ts + 1, &sk_b);
    let rc = make_node_ad("guards.zero", "10.0.0.3:9001", ts + 2, &sk_c);

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, vec![ra]);
    merge_find_value_records(&mut best, vec![rb]);
    merge_find_value_records(&mut best, vec![rc]);

    assert_eq!(
        best.len(),
        3,
        "each distinct owner must have an independent slot"
    );

    // Verify all three owner pubkeys are present
    let owners: std::collections::HashSet<Vec<u8>> =
        best.iter().map(|r| r.owner_pubkey.to_vec()).collect();
    assert_eq!(
        owners.len(),
        3,
        "three distinct owner pubkeys must be present"
    );
}

// ── Regression: non-NodeAd records preserve original single-owner semantics ───

/// A record dedup by record_type (existing behaviour is unchanged).
#[test]
fn a_record_deduplicates_by_record_type() {
    let sk = rand_sk();
    let ts = now();

    let old = make_a_record("alice.zero", "1.2.3.4", ts, 1, &sk);
    let new = make_a_record("alice.zero", "5.6.7.8", ts + 10, 2, &sk);

    let mut best = vec![old];
    merge_find_value_records(&mut best, vec![new]);

    assert_eq!(best.len(), 1, "A records dedup by record_type — one slot");
    assert_eq!(best[0].value, "5.6.7.8", "newer A record must win");
}

/// Mixed bag: NodeAd (multi-owner) and A record (single-owner) coexist correctly.
#[test]
fn mixed_node_ad_and_a_record_coexist() {
    let sk_guard_a = rand_sk();
    let sk_guard_b = rand_sk();
    let sk_user = rand_sk();
    let ts = now();

    let guard_a = make_node_ad("guards.zero", "10.0.0.1:9001", ts, &sk_guard_a);
    let guard_b = make_node_ad("guards.zero", "10.0.0.2:9001", ts, &sk_guard_b);
    let user_a = make_a_record("alice.zero", "1.2.3.4", ts, 1, &sk_user);
    let user_a2 = make_a_record("alice.zero", "9.9.9.9", ts + 5, 2, &sk_user);

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, vec![guard_a, guard_b, user_a]);

    // 2 NodeAds + 1 A record
    assert_eq!(best.len(), 3);

    // Update the A record — count must not grow
    merge_find_value_records(&mut best, vec![user_a2]);
    assert_eq!(best.len(), 3, "updated A record must replace, not append");

    let a_records: Vec<_> = best
        .iter()
        .filter(|r| r.record_type == ZeroDnsType::A)
        .collect();
    assert_eq!(a_records.len(), 1);
    assert_eq!(a_records[0].value, "9.9.9.9");

    let node_ads: Vec<_> = best
        .iter()
        .filter(|r| r.record_type == ZeroDnsType::NodeAd)
        .collect();
    assert_eq!(node_ads.len(), 2);
}

// ── DhtValueStore integration: multi-owner storage ────────────────────────────

/// DhtValueStore correctly stores 3 guards under guards.zero (multi-owner).
#[test]
fn dht_value_store_guards_multi_owner() {
    let mut store = DhtValueStore::new();
    let ts = now();

    for i in 0u8..3 {
        let sk = rand_sk();
        let r = make_node_ad("guards.zero", &format!("89.167.84.{}:9001", i + 1), ts, &sk);
        assert!(matches!(store.try_store(r), StoreResult::Accepted));
    }

    let key = dht_key_for_domain("guards.zero");
    assert_eq!(
        store.get(&key).len(),
        3,
        "DhtValueStore must hold one entry per owner under guards.zero"
    );
}

/// DhtValueStore: same-owner update replaces older entry.
#[test]
fn dht_value_store_same_owner_update() {
    let sk = rand_sk();
    let ts = now();
    let mut store = DhtValueStore::new();

    let r1 = make_node_ad("mixes.zero", "10.0.0.1:9002", ts, &sk);
    let r2 = make_node_ad("mixes.zero", "10.0.0.1:9002", ts + 30, &sk);

    store.try_store(r1);
    store.try_store(r2);

    let key = dht_key_for_domain("mixes.zero");
    let records = store.get(&key);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].timestamp, ts + 30);
}
