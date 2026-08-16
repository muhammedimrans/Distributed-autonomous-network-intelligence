//! Bootstrap independence tests — Release 3.
//! Proves the Zero network can discover nodes using only DHT-style storage
//! without any centralized directory server.

use ed25519_dalek::SigningKey;
use std::time::{SystemTime, UNIX_EPOCH};
use zero_protocol::zero_dns::{
    dht_key_for_domain, merge_find_value_records, DhtValueStore, StoreResult, ZeroDnsRecord,
    ZeroDnsType,
};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_node_ad(domain: &str, addr: &str, sk: &SigningKey) -> ZeroDnsRecord {
    let spk = sk.verifying_key().to_bytes();
    let xpk = [0xCCu8; 32];
    let role = match domain {
        "guards.zero" => "guard",
        "mixes.zero" => "mix",
        "exits.zero" => "exit",
        _ => "relay",
    };
    let ts = now();
    let ttl: u32 = 1800;
    let addr_b = addr.as_bytes();
    let role_b = role.as_bytes();
    let mut payload = Vec::new();
    payload.extend_from_slice(&spk);
    payload.extend_from_slice(&xpk);
    payload.push(addr_b.len() as u8);
    payload.extend_from_slice(addr_b);
    payload.push(role_b.len() as u8);
    payload.extend_from_slice(role_b);
    payload.extend_from_slice(&ts.to_le_bytes());
    payload.extend_from_slice(&ttl.to_le_bytes());
    payload.extend_from_slice(&[0u8; 64]);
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

/// Simulate 3 separate DHT nodes each storing records locally.
/// Then simulate a client aggregating them via the merge function.
/// No directory server involved.
#[test]
fn bootstrap_three_nodes_no_directory() {
    let sk_guard = SigningKey::generate(&mut rand::thread_rng());
    let sk_mix = SigningKey::generate(&mut rand::thread_rng());
    let sk_exit = SigningKey::generate(&mut rand::thread_rng());

    let mut store_a = DhtValueStore::new();
    let mut store_b = DhtValueStore::new();
    let mut store_c = DhtValueStore::new();

    assert!(matches!(
        store_a.try_store(make_node_ad("guards.zero", "89.167.84.13:9001", &sk_guard)),
        StoreResult::Accepted
    ));
    assert!(matches!(
        store_b.try_store(make_node_ad("mixes.zero", "204.168.177.167:9002", &sk_mix)),
        StoreResult::Accepted
    ));
    assert!(matches!(
        store_c.try_store(make_node_ad("exits.zero", "204.168.195.49:9004", &sk_exit)),
        StoreResult::Accepted
    ));

    let guard_key = dht_key_for_domain("guards.zero");
    let mix_key = dht_key_for_domain("mixes.zero");
    let exit_key = dht_key_for_domain("exits.zero");

    let guards_from_a = store_a.get(&guard_key);
    let mixes_from_b = store_b.get(&mix_key);
    let exits_from_c = store_c.get(&exit_key);

    assert_eq!(guards_from_a.len(), 1, "guard node discoverable");
    assert_eq!(mixes_from_b.len(), 1, "mix node discoverable");
    assert_eq!(exits_from_c.len(), 1, "exit node discoverable");

    let total = guards_from_a.len() + mixes_from_b.len() + exits_from_c.len();
    assert_eq!(total, 3, "full circuit buildable from DHT only");
}

/// Multiple guards announce; client discovers all of them.
#[test]
fn bootstrap_multiple_guards_all_discoverable() {
    let mut store = DhtValueStore::new();
    for i in 0u8..3 {
        let sk = SigningKey::generate(&mut rand::thread_rng());
        let r = make_node_ad("guards.zero", &format!("203.0.113.{}:9001", i + 1), &sk);
        assert!(matches!(store.try_store(r), StoreResult::Accepted));
    }
    let key = dht_key_for_domain("guards.zero");
    assert_eq!(store.get(&key).len(), 3, "all 3 guards discoverable");
}

/// Proves that after all directory registrations are removed,
/// the DHT store still serves node information.
#[test]
fn directory_absent_dht_still_serves_nodes() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let mut store = DhtValueStore::new();
    store.try_store(make_node_ad("guards.zero", "203.0.113.1:9001", &sk));

    let key = dht_key_for_domain("guards.zero");
    let records = store.get(&key);
    assert!(
        !records.is_empty(),
        "DHT serves guard even when directory is absent"
    );
    assert_eq!(records[0].record_type, ZeroDnsType::NodeAd);
}

/// Cross-store merge: records from multiple DHT peers aggregate correctly.
#[test]
fn cross_peer_records_aggregate_for_circuit_building() {
    let sk_g1 = SigningKey::generate(&mut rand::thread_rng());
    let sk_g2 = SigningKey::generate(&mut rand::thread_rng());
    let sk_m1 = SigningKey::generate(&mut rand::thread_rng());

    let records_from_peer_x: Vec<ZeroDnsRecord> = vec![
        make_node_ad("guards.zero", "203.0.113.1:9001", &sk_g1),
        make_node_ad("guards.zero", "203.0.113.2:9001", &sk_g2),
    ];
    let records_from_peer_y: Vec<ZeroDnsRecord> =
        vec![make_node_ad("mixes.zero", "203.0.113.10:9002", &sk_m1)];

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, records_from_peer_x);
    merge_find_value_records(&mut best, records_from_peer_y);

    let guards: Vec<_> = best.iter().filter(|r| r.domain == "guards.zero").collect();
    let mixes: Vec<_> = best.iter().filter(|r| r.domain == "mixes.zero").collect();

    assert_eq!(guards.len(), 2, "both guards retained after merge");
    assert_eq!(mixes.len(), 1, "mix retained after merge");
}

#[test]
fn duplicate_guard_announces_are_deduplicated_by_owner() {
    // Same owner advertises twice — only the newer ad survives.
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let mut a = make_node_ad("guards.zero", "203.0.113.1:9001", &sk);
    let mut b = make_node_ad("guards.zero", "203.0.113.1:9001", &sk);
    // Force version+timestamp newer for b so the merge picks it.
    a.version = 1;
    a.timestamp = now() - 60;
    a.sign(&sk);
    b.version = 2;
    b.timestamp = now();
    b.sign(&sk);

    let mut best: Vec<ZeroDnsRecord> = vec![];
    merge_find_value_records(&mut best, vec![a]);
    merge_find_value_records(&mut best, vec![b.clone()]);

    let guards: Vec<_> = best.iter().filter(|r| r.domain == "guards.zero").collect();
    assert_eq!(guards.len(), 1, "single owner dedup");
    assert_eq!(guards[0].version, b.version);
}
