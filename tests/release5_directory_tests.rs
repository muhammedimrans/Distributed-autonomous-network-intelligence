//! Release 5 — Decentralized Directory integration tests.
//!
//! F10 test list:
//!   1. guard_publishes_and_client_discovers
//!   2. mix_publishes_and_client_discovers
//!   3. exit_publishes_and_client_discovers
//!   4. multi_guard_no_overwrite
//!   5. bootstrap_cache_round_trip
//!   6. discover_guards_as_remote_converts_correctly
//!   7. bootstrap_source_variants_all_exist
//!   8. stale_nodeads_rejected
//!   9. invalid_signature_nodeads_rejected
//!  10. metrics_increment_correctly

use ed25519_dalek::SigningKey;
use std::sync::atomic::Ordering;
use zero_protocol::{
    bootstrap::{BootstrapCache, BootstrapSource, CachedPeer, DirectoryMetrics},
    node_ads::{NodeAd, DOMAIN_EXITS, DOMAIN_GUARDS, DOMAIN_MIXES, NODE_AD_TTL},
    zero_dns::{dht_key_for_domain, DhtValueStore, StoreResult, ZeroDnsType},
};

fn rand_sk() -> SigningKey {
    SigningKey::generate(&mut rand::thread_rng())
}

fn make_node_ad(role: &str, addr: &str, sk: &SigningKey) -> NodeAd {
    let spk: [u8; 32] = sk.verifying_key().to_bytes();
    let (xpk, _) = zero_protocol::crypto::generate_keypair();
    NodeAd::create(spk, xpk, addr.to_string(), role.to_string(), sk)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ── Test 1: guard publishes and is discoverable ───────────────────────────────

#[test]
fn guard_publishes_and_client_discovers() {
    let sk = rand_sk();
    let ad = make_node_ad("guard", "89.167.84.13:9001", &sk);

    // Verify the NodeAd is valid before publishing
    assert!(ad.verify(), "NodeAd must verify before publishing");
    assert!(!ad.is_expired(), "NodeAd must not be expired");
    assert_eq!(ad.role, "guard");

    // Store in DhtValueStore (simulates DHT publish)
    let mut store = DhtValueStore::new();
    let record = ad
        .to_signed_dns_record(&sk)
        .expect("must produce DNS record");
    assert!(matches!(store.try_store(record), StoreResult::Accepted));

    // Retrieve from store (simulates client discovery)
    let key = dht_key_for_domain(DOMAIN_GUARDS);
    let records = store.get(&key);
    assert_eq!(records.len(), 1, "exactly one guard should be stored");

    let retrieved = NodeAd::from_dns_record(&records[0]).expect("must parse NodeAd");
    assert_eq!(retrieved.address, "89.167.84.13:9001");
    assert_eq!(retrieved.role, "guard");
    assert!(retrieved.verify());
}

// ── Test 2: mix publishes and is discoverable ─────────────────────────────────

#[test]
fn mix_publishes_and_client_discovers() {
    let sk = rand_sk();
    let ad = make_node_ad("mix", "204.168.177.167:9002", &sk);
    assert!(ad.verify());

    let mut store = DhtValueStore::new();
    let record = ad.to_signed_dns_record(&sk).unwrap();
    assert!(matches!(store.try_store(record), StoreResult::Accepted));

    let key = dht_key_for_domain(DOMAIN_MIXES);
    let records = store.get(&key);
    assert_eq!(records.len(), 1);

    let retrieved = NodeAd::from_dns_record(&records[0]).unwrap();
    assert_eq!(retrieved.address, "204.168.177.167:9002");
    assert_eq!(retrieved.role, "mix");
    assert!(retrieved.verify());
}

// ── Test 3: exit publishes and is discoverable ────────────────────────────────

#[test]
fn exit_publishes_and_client_discovers() {
    let sk = rand_sk();
    let ad = make_node_ad("exit", "204.168.195.49:9004", &sk);
    assert!(ad.verify());

    let mut store = DhtValueStore::new();
    let record = ad.to_signed_dns_record(&sk).unwrap();
    assert!(matches!(store.try_store(record), StoreResult::Accepted));

    let key = dht_key_for_domain(DOMAIN_EXITS);
    let records = store.get(&key);
    assert_eq!(records.len(), 1);

    let retrieved = NodeAd::from_dns_record(&records[0]).unwrap();
    assert_eq!(retrieved.address, "204.168.195.49:9004");
    assert_eq!(retrieved.role, "exit");
    assert!(retrieved.verify());
}

// ── Test 4: 50 guards publish — no overwrites ────────────────────────────────

#[test]
fn multi_guard_no_overwrite() {
    let mut store = DhtValueStore::new();

    for i in 0u8..50 {
        let sk = rand_sk();
        let addr = format!("10.{}.{}.{}:9001", i / 100, (i / 10) % 10, i % 10);
        let ad = make_node_ad("guard", &addr, &sk);
        let record = ad.to_signed_dns_record(&sk).unwrap();
        let result = store.try_store(record);
        assert!(
            matches!(result, StoreResult::Accepted),
            "guard {} must be accepted",
            i
        );
    }

    let key = dht_key_for_domain(DOMAIN_GUARDS);
    let records = store.get(&key);
    assert_eq!(
        records.len(),
        50,
        "all 50 guards must survive (no overwrites)"
    );

    // All records must be distinct NodeAds
    let ads: Vec<NodeAd> = records.iter().filter_map(NodeAd::from_dns_record).collect();
    assert_eq!(ads.len(), 50);

    // All signing keys must be unique (no duplicates from different owners)
    let mut seen_pks = std::collections::HashSet::new();
    for ad in &ads {
        assert!(seen_pks.insert(ad.signing_pk), "duplicate signing_pk found");
    }
}

// ── Test 5: BootstrapCache round-trip ────────────────────────────────────────

#[test]
fn bootstrap_cache_round_trip() {
    let now = unix_now();
    let mut cache = BootstrapCache {
        entries: vec![
            CachedPeer {
                address: "1.2.3.4:9001".into(),
                last_seen: now,
            },
            CachedPeer {
                address: "5.6.7.8:9002".into(),
                last_seen: now - 100,
            },
            CachedPeer {
                address: "9.10.11.12:9003".into(),
                last_seen: now - 90_000, // older than 24h — stale
            },
        ],
    };

    // is_stale: not stale because 2 entries are fresh
    assert!(!cache.is_stale(), "cache with fresh entries is not stale");

    // peer_addresses: only fresh entries
    let fresh = cache.peer_addresses();
    assert_eq!(fresh.len(), 2, "only 2 entries are fresh");
    assert!(fresh.contains(&"1.2.3.4:9001".to_string()));
    assert!(fresh.contains(&"5.6.7.8:9002".to_string()));
    assert!(!fresh.contains(&"9.10.11.12:9003".to_string()));

    // JSON round-trip
    let json = serde_json::to_string_pretty(&cache).unwrap();
    let loaded: BootstrapCache = serde_json::from_str(&json).unwrap();
    assert_eq!(loaded.entries.len(), 3);
    assert_eq!(loaded.entries[0].address, cache.entries[0].address);

    // update: add a new peer
    cache.update(&["99.88.77.66:9001".to_string()]);
    assert_eq!(cache.entries.len(), 4);

    // update: refresh existing peer's last_seen
    cache.update(&["1.2.3.4:9001".to_string()]);
    let updated = cache
        .entries
        .iter()
        .find(|e| e.address == "1.2.3.4:9001")
        .unwrap();
    assert!(updated.last_seen >= now, "last_seen should be refreshed");
    // Still 4 entries (no duplicate)
    assert_eq!(cache.entries.len(), 4);
}

#[test]
fn bootstrap_cache_empty_is_stale() {
    assert!(BootstrapCache::default().is_stale());
}

#[test]
fn bootstrap_cache_all_old_is_stale() {
    let cache = BootstrapCache {
        entries: vec![CachedPeer {
            address: "1.1.1.1:1".into(),
            last_seen: 0,
        }],
    };
    assert!(cache.is_stale());
}

#[test]
fn bootstrap_cache_lru_caps_at_100() {
    let mut cache = BootstrapCache::default();
    let peers: Vec<String> = (0..=105u32)
        .map(|i| format!("{}.{}.{}:9001", i / 65536, (i / 256) % 256, i % 256))
        .collect();
    cache.update(&peers);
    assert!(
        cache.entries.len() <= 100,
        "cache must not exceed 100 entries"
    );
}

// ── Test 6: discover_guards_as_remote converts correctly ─────────────────────

#[test]
fn discover_guards_as_remote_converts_correctly() {
    let sk = rand_sk();
    let ad = make_node_ad("guard", "89.167.84.13:9001", &sk);
    let remote = ad.to_remote_node();

    assert_eq!(remote.address, "89.167.84.13:9001");
    assert_eq!(remote.node_type, "guard");
    assert!(remote.online);
    assert_eq!(remote.weight, 100);
    assert_eq!(remote.public_key, hex::encode(ad.x25519_pk));
    assert_eq!(remote.ed25519_pk, hex::encode(ad.signing_pk));
    assert_eq!(remote.x25519_pk, hex::encode(ad.x25519_pk));
}

#[test]
fn discover_mixes_as_remote_converts_correctly() {
    let sk = rand_sk();
    let ad = make_node_ad("mix", "204.168.177.167:9002", &sk);
    let remote = ad.to_remote_node();
    assert_eq!(remote.node_type, "mix");
    assert_eq!(remote.address, "204.168.177.167:9002");
}

#[test]
fn discover_exits_as_remote_converts_correctly() {
    let sk = rand_sk();
    let ad = make_node_ad("exit", "204.168.195.49:9004", &sk);
    let remote = ad.to_remote_node();
    assert_eq!(remote.node_type, "exit");
    assert_eq!(remote.address, "204.168.195.49:9004");
}

// ── Test 7: BootstrapSource variants ─────────────────────────────────────────

#[test]
fn bootstrap_source_variants_all_exist() {
    // Verify all three variants exist and display correctly
    assert_eq!(BootstrapSource::Cache.to_string(), "cache");
    assert_eq!(BootstrapSource::DirectoryZero.to_string(), "directory.zero");
    assert_eq!(BootstrapSource::Hardcoded.to_string(), "hardcoded");

    // Verify equality works
    assert_eq!(BootstrapSource::Cache, BootstrapSource::Cache);
    assert_ne!(BootstrapSource::Cache, BootstrapSource::Hardcoded);
    assert_ne!(BootstrapSource::DirectoryZero, BootstrapSource::Hardcoded);
}

#[test]
fn bootstrap_source_clone() {
    let src = BootstrapSource::DirectoryZero;
    let src2 = src.clone();
    assert_eq!(src, src2);
}

// ── Test 8: Stale NodeAds rejected ───────────────────────────────────────────

#[test]
fn stale_nodeads_rejected() {
    let sk = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk);

    // Set timestamp to far in the past (beyond NODE_AD_FRESHNESS_SECS = 2h)
    ad.timestamp = 0; // Unix epoch
                      // Re-sign with the old timestamp
    ad.sign(&sk);

    assert!(
        !ad.verify(),
        "NodeAd with ancient timestamp must fail verify()"
    );
    assert!(
        ad.is_expired(),
        "NodeAd at Unix epoch is definitely expired"
    );
}

#[test]
fn nodeads_near_freshness_boundary_accepted() {
    let sk = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk);

    // Timestamp 15 minutes ago — within both freshness window (2h) and TTL (30m)
    let now = unix_now();
    ad.timestamp = now - 900; // 15 min ago — fresh and not expired
    ad.sign(&sk);

    assert!(ad.verify(), "NodeAd 15 min old should still pass verify()");
    assert!(
        !ad.is_expired(),
        "NodeAd 15 min old with 30 min TTL is not expired"
    );
}

#[test]
fn nodeads_just_outside_freshness_window_rejected() {
    let sk = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk);

    // Timestamp just beyond the freshness window (NODE_AD_FRESHNESS_SECS = 7200s = 2h)
    let now = unix_now();
    ad.timestamp = now - 7300; // 2h 1m40s ago — stale
    ad.sign(&sk);

    assert!(
        !ad.verify(),
        "NodeAd beyond freshness window must fail verify()"
    );
}

// ── Test 9: Invalid signatures rejected ───────────────────────────────────────

#[test]
fn invalid_signature_nodeads_rejected() {
    let sk = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk);

    // Tamper with the signature
    ad.signature[0] ^= 0xFF;
    assert!(!ad.verify(), "tampered signature must fail verify()");
}

#[test]
fn tampered_address_nodeads_rejected() {
    let sk = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk);
    // Change the address without re-signing
    ad.address = "1.2.3.4:9999".to_string();
    assert!(!ad.verify(), "tampered address must fail verify()");
}

#[test]
fn tampered_role_nodeads_rejected() {
    let sk = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk);
    ad.role = "exit".to_string(); // changed role, not re-signed
    assert!(!ad.verify(), "tampered role must fail verify()");
}

#[test]
fn wrong_signing_key_nodeads_rejected() {
    let sk1 = rand_sk();
    let sk2 = rand_sk();
    let mut ad = make_node_ad("guard", "89.167.84.13:9001", &sk1);
    // Replace signing_pk with sk2's key — verification must fail
    ad.signing_pk = sk2.verifying_key().to_bytes();
    assert!(!ad.verify(), "mismatched signing_pk must fail verify()");
}

// ── Test 10: DirectoryMetrics increment correctly ─────────────────────────────

#[test]
fn metrics_increment_correctly() {
    let m = DirectoryMetrics::new();

    // All start at 0
    assert_eq!(m.bootstrap_success.load(Ordering::Relaxed), 0);
    assert_eq!(m.bootstrap_failure.load(Ordering::Relaxed), 0);
    assert_eq!(m.guard_discovered.load(Ordering::Relaxed), 0);
    assert_eq!(m.mix_discovered.load(Ordering::Relaxed), 0);
    assert_eq!(m.exit_discovered.load(Ordering::Relaxed), 0);
    assert_eq!(m.cache_hit.load(Ordering::Relaxed), 0);
    assert_eq!(m.cache_miss.load(Ordering::Relaxed), 0);

    // Simulate successful bootstrap from cache
    m.bootstrap_success.fetch_add(1, Ordering::Relaxed);
    m.cache_hit.fetch_add(1, Ordering::Relaxed);
    m.guard_discovered.fetch_add(3, Ordering::Relaxed);
    m.mix_discovered.fetch_add(2, Ordering::Relaxed);
    m.exit_discovered.fetch_add(1, Ordering::Relaxed);

    assert_eq!(m.bootstrap_success.load(Ordering::Relaxed), 1);
    assert_eq!(m.cache_hit.load(Ordering::Relaxed), 1);
    assert_eq!(m.guard_discovered.load(Ordering::Relaxed), 3);
    assert_eq!(m.mix_discovered.load(Ordering::Relaxed), 2);
    assert_eq!(m.exit_discovered.load(Ordering::Relaxed), 1);
    assert_eq!(m.bootstrap_failure.load(Ordering::Relaxed), 0);

    // Simulate a failed bootstrap
    m.bootstrap_failure.fetch_add(1, Ordering::Relaxed);
    m.cache_miss.fetch_add(1, Ordering::Relaxed);

    assert_eq!(m.bootstrap_failure.load(Ordering::Relaxed), 1);
    assert_eq!(m.cache_miss.load(Ordering::Relaxed), 1);
}

#[test]
fn metrics_default_is_all_zeros() {
    let m = DirectoryMetrics::default();
    assert_eq!(m.bootstrap_success.load(Ordering::Relaxed), 0);
    assert_eq!(m.bootstrap_failure.load(Ordering::Relaxed), 0);
    assert_eq!(m.guard_discovered.load(Ordering::Relaxed), 0);
    assert_eq!(m.mix_discovered.load(Ordering::Relaxed), 0);
    assert_eq!(m.exit_discovered.load(Ordering::Relaxed), 0);
    assert_eq!(m.cache_hit.load(Ordering::Relaxed), 0);
    assert_eq!(m.cache_miss.load(Ordering::Relaxed), 0);
}

// ── Additional F9: Security validation ───────────────────────────────────────

#[test]
fn node_ad_store_only_accepts_node_ad_type_on_infra_domain() {
    let sk = rand_sk();
    let now = unix_now();

    // Attempt to store a non-NodeAd record on guards.zero
    let mut r = zero_protocol::zero_dns::ZeroDnsRecord {
        version: 1,
        domain: DOMAIN_GUARDS.to_string(),
        record_type: ZeroDnsType::A,
        value: "1.2.3.4".to_string(),
        ttl: NODE_AD_TTL,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    r.sign(&sk);

    let mut store = DhtValueStore::new();
    assert!(
        matches!(store.try_store(r), StoreResult::Rejected(_)),
        "non-NodeAd record must be rejected on guards.zero"
    );
}

#[test]
fn node_ad_on_user_domain_rejected() {
    let sk = rand_sk();
    let ad = make_node_ad("guard", "89.167.84.13:9001", &sk);

    // Force record onto a user domain
    let now = unix_now();
    let mut r = zero_protocol::zero_dns::ZeroDnsRecord {
        version: 1,
        domain: "myprivatedomain.zero".to_string(),
        record_type: ZeroDnsType::NodeAd,
        value: hex::encode(ad.serialize()),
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

#[test]
fn node_ad_same_owner_update_replaces_old_record() {
    let sk = rand_sk();
    let ad1 = make_node_ad("mix", "204.168.177.167:9002", &sk);
    let mut ad2 = make_node_ad("mix", "204.168.177.168:9002", &sk);
    ad2.timestamp = ad1.timestamp + 1;
    ad2.sign(&sk);

    let mut store = DhtValueStore::new();
    store.try_store(ad1.to_signed_dns_record(&sk).unwrap());
    store.try_store(ad2.to_signed_dns_record(&sk).unwrap());

    let key = dht_key_for_domain(DOMAIN_MIXES);
    let records = store.get(&key);
    assert_eq!(records.len(), 1, "same owner update — only one record");
    let stored = NodeAd::from_dns_record(&records[0]).unwrap();
    assert_eq!(
        stored.address, "204.168.177.168:9002",
        "newer address must win"
    );
}

#[test]
fn node_ad_different_owners_stored_independently() {
    let sk1 = rand_sk();
    let sk2 = rand_sk();
    let ad1 = make_node_ad("exit", "204.168.195.49:9004", &sk1);
    let ad2 = make_node_ad("exit", "204.168.195.50:9004", &sk2);

    let mut store = DhtValueStore::new();
    store.try_store(ad1.to_signed_dns_record(&sk1).unwrap());
    store.try_store(ad2.to_signed_dns_record(&sk2).unwrap());

    let key = dht_key_for_domain(DOMAIN_EXITS);
    let records = store.get(&key);
    assert_eq!(records.len(), 2, "different owners — both records kept");
}

// ── NodeAd serialization round-trip (F4 coverage) ────────────────────────────

#[test]
fn node_ad_serialize_deserialize_round_trip() {
    let sk = rand_sk();
    let ad = make_node_ad("guard", "89.167.84.13:9001", &sk);
    let bytes = ad.serialize();
    let (ad2, consumed) = NodeAd::deserialize(&bytes).expect("must deserialize");
    assert_eq!(consumed, bytes.len());
    assert_eq!(ad.address, ad2.address);
    assert_eq!(ad.role, ad2.role);
    assert_eq!(ad.signing_pk, ad2.signing_pk);
    assert_eq!(ad.x25519_pk, ad2.x25519_pk);
    assert!(ad2.verify());
}

#[test]
fn node_ad_domain_for_role_correct() {
    use zero_protocol::node_ads::{DOMAIN_BRIDGES, DOMAIN_RELAYS};
    assert_eq!(NodeAd::domain_for_role("guard"), Some(DOMAIN_GUARDS));
    assert_eq!(NodeAd::domain_for_role("mix"), Some(DOMAIN_MIXES));
    assert_eq!(NodeAd::domain_for_role("exit"), Some(DOMAIN_EXITS));
    assert_eq!(NodeAd::domain_for_role("relay"), Some(DOMAIN_RELAYS));
    assert_eq!(NodeAd::domain_for_role("bridge"), Some(DOMAIN_BRIDGES));
    assert_eq!(NodeAd::domain_for_role("unknown"), None);
}

// ── Additional tests for F4: multi-record retrieval ───────────────────────────

#[test]
fn ten_mixes_no_overwrite() {
    let mut store = DhtValueStore::new();
    for i in 0u8..10 {
        let sk = rand_sk();
        let ad = make_node_ad("mix", &format!("10.0.0.{}:9002", i + 1), &sk);
        assert!(matches!(
            store.try_store(ad.to_signed_dns_record(&sk).unwrap()),
            StoreResult::Accepted
        ));
    }
    let key = dht_key_for_domain(DOMAIN_MIXES);
    assert_eq!(store.get(&key).len(), 10);
}

#[test]
fn ten_exits_no_overwrite() {
    let mut store = DhtValueStore::new();
    for i in 0u8..10 {
        let sk = rand_sk();
        let ad = make_node_ad("exit", &format!("10.0.1.{}:9004", i + 1), &sk);
        assert!(matches!(
            store.try_store(ad.to_signed_dns_record(&sk).unwrap()),
            StoreResult::Accepted
        ));
    }
    let key = dht_key_for_domain(DOMAIN_EXITS);
    assert_eq!(store.get(&key).len(), 10);
}

#[test]
fn node_ad_ttl_is_1800() {
    use zero_protocol::node_ads::NODE_AD_TTL;
    assert_eq!(NODE_AD_TTL, 1800, "TTL must be 30 minutes");
}

#[test]
fn node_ad_renewal_secs_is_900() {
    use zero_protocol::node_ads::NODE_AD_RENEWAL_SECS;
    assert_eq!(
        NODE_AD_RENEWAL_SECS, 900,
        "renewal interval must be 15 minutes"
    );
}

#[test]
fn node_ad_freshness_secs_greater_than_ttl() {
    use zero_protocol::node_ads::{NODE_AD_FRESHNESS_SECS, NODE_AD_TTL};
    assert!(
        NODE_AD_FRESHNESS_SECS >= NODE_AD_TTL as u64,
        "freshness window must cover at least one TTL period"
    );
}

#[test]
fn node_ad_renewal_less_than_ttl() {
    use zero_protocol::node_ads::{NODE_AD_RENEWAL_SECS, NODE_AD_TTL};
    assert!(
        NODE_AD_RENEWAL_SECS < NODE_AD_TTL as u64,
        "renewal must happen before TTL expires"
    );
}

#[test]
fn bootstrap_cache_update_preserves_order_by_recency() {
    let mut cache = BootstrapCache::default();
    let now = unix_now();
    cache.entries = vec![
        CachedPeer {
            address: "old.node:9001".into(),
            last_seen: now - 500,
        },
        CachedPeer {
            address: "new.node:9001".into(),
            last_seen: now - 10,
        },
    ];
    // After sort, newest should be first
    cache.update(&[]);
    // entries are sorted by last_seen descending
    assert_eq!(cache.entries[0].address, "new.node:9001");
}

#[test]
fn bootstrap_cache_peer_addresses_empty_when_all_stale() {
    let cache = BootstrapCache {
        entries: vec![
            CachedPeer {
                address: "1.2.3.4:9001".into(),
                last_seen: 0,
            },
            CachedPeer {
                address: "5.6.7.8:9002".into(),
                last_seen: 1,
            },
        ],
    };
    assert!(cache.peer_addresses().is_empty());
}

#[test]
fn node_ad_from_dns_record_wrong_type_returns_none() {
    let sk = rand_sk();
    let now = unix_now();
    let r = zero_protocol::zero_dns::ZeroDnsRecord {
        version: 1,
        domain: "test.zero".to_string(),
        record_type: ZeroDnsType::A, // Wrong type for NodeAd
        value: "1.2.3.4".to_string(),
        ttl: 3600,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now,
        signature: [0u8; 64],
    };
    assert!(NodeAd::from_dns_record(&r).is_none());
}

#[test]
fn discover_guards_as_remote_preserves_all_fields() {
    let sk = rand_sk();
    let spk: [u8; 32] = sk.verifying_key().to_bytes();
    let (xpk, _) = zero_protocol::crypto::generate_keypair();
    let ad = NodeAd::create(
        spk,
        xpk,
        "89.167.84.13:9001".to_string(),
        "guard".to_string(),
        &sk,
    );
    let rn = ad.to_remote_node();

    assert_eq!(rn.address, ad.address);
    assert_eq!(rn.public_key, hex::encode(ad.x25519_pk));
    assert_eq!(rn.ed25519_pk, hex::encode(ad.signing_pk));
    assert_eq!(rn.x25519_pk, hex::encode(ad.x25519_pk));
    assert_eq!(rn.node_type, "guard");
    assert!(rn.online);
    assert_eq!(rn.weight, 100);
    assert_eq!(rn.uptime, 1.0);
    assert_eq!(rn.bandwidth, 0);
}

#[test]
fn metrics_independent_counters_dont_interfere() {
    let m = DirectoryMetrics::new();
    m.guard_discovered.fetch_add(10, Ordering::Relaxed);
    m.mix_discovered.fetch_add(5, Ordering::Relaxed);
    m.exit_discovered.fetch_add(2, Ordering::Relaxed);

    assert_eq!(m.guard_discovered.load(Ordering::Relaxed), 10);
    assert_eq!(m.mix_discovered.load(Ordering::Relaxed), 5);
    assert_eq!(m.exit_discovered.load(Ordering::Relaxed), 2);
    // Others unchanged
    assert_eq!(m.bootstrap_success.load(Ordering::Relaxed), 0);
    assert_eq!(m.cache_hit.load(Ordering::Relaxed), 0);
}
