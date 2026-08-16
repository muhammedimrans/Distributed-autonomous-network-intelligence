//! Release 3 — ResolverCache tests.

use ed25519_dalek::SigningKey;
use std::time::{SystemTime, UNIX_EPOCH};
use zero_protocol::zero_dns::{dht_key_for_domain, ResolverCache, ZeroDnsRecord, ZeroDnsType};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_record(domain: &str, ttl: u32) -> ZeroDnsRecord {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: domain.to_string(),
        record_type: ZeroDnsType::A,
        value: "10.7.0.1".to_string(),
        ttl,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now(),
        signature: [0u8; 64],
    };
    r.sign(&sk);
    r
}

#[test]
fn cache_hit_returns_cached_records() {
    let mut cache = ResolverCache::new();
    let key = dht_key_for_domain("a.zero");
    let r = signed_record("a.zero", 3600);
    cache.put(key, vec![r.clone()]);
    let got = cache.get(&key).expect("cache hit");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].domain, "a.zero");
}

#[test]
fn cache_miss_returns_none() {
    let mut cache = ResolverCache::new();
    let key = dht_key_for_domain("missing.zero");
    assert!(cache.get(&key).is_none());
}

#[test]
fn cache_hit_counter_increments() {
    let mut cache = ResolverCache::new();
    let key = dht_key_for_domain("b.zero");
    cache.put(key, vec![signed_record("b.zero", 3600)]);
    assert_eq!(cache.hits(), 0);
    let _ = cache.get(&key);
    assert_eq!(cache.hits(), 1);
    let _ = cache.get(&key);
    assert_eq!(cache.hits(), 2);
}

#[test]
fn cache_miss_counter_increments() {
    let mut cache = ResolverCache::new();
    assert_eq!(cache.misses(), 0);
    let _ = cache.get(&[0u8; 32]);
    assert_eq!(cache.misses(), 1);
    let _ = cache.get(&[1u8; 32]);
    assert_eq!(cache.misses(), 2);
}

#[test]
fn cache_put_empty_records_noop() {
    let mut cache = ResolverCache::new();
    let key = dht_key_for_domain("noop.zero");
    cache.put(key, vec![]);
    assert_eq!(cache.cached_keys(), 0);
    assert!(cache.get(&key).is_none());
}

#[test]
fn hit_ratio_correct() {
    let mut cache = ResolverCache::new();
    // Two hits + one miss → 2/3 ≈ 0.666
    let key = dht_key_for_domain("h.zero");
    cache.put(key, vec![signed_record("h.zero", 3600)]);
    let _ = cache.get(&key); // hit 1
    let _ = cache.get(&key); // hit 2
    let _ = cache.get(&[9u8; 32]); // miss
    let ratio = cache.hit_ratio();
    assert!(
        (ratio - 2.0 / 3.0).abs() < 1e-9,
        "expected 0.666... got {}",
        ratio
    );
}

#[test]
fn hit_ratio_zero_when_no_lookups() {
    let cache = ResolverCache::new();
    assert_eq!(cache.hit_ratio(), 0.0);
}

#[test]
fn cache_evict_expired_keeps_fresh_entries() {
    let mut cache = ResolverCache::new();
    let key = dht_key_for_domain("fresh.zero");
    cache.put(key, vec![signed_record("fresh.zero", 3600)]);
    assert_eq!(cache.cached_keys(), 1);
    cache.evict_expired();
    assert_eq!(
        cache.cached_keys(),
        1,
        "freshly-stored record must not be evicted"
    );
}

#[test]
fn cache_keys_count_tracks_inserts() {
    let mut cache = ResolverCache::new();
    let k1 = dht_key_for_domain("one.zero");
    let k2 = dht_key_for_domain("two.zero");
    assert_eq!(cache.cached_keys(), 0);
    cache.put(k1, vec![signed_record("one.zero", 3600)]);
    assert_eq!(cache.cached_keys(), 1);
    cache.put(k2, vec![signed_record("two.zero", 3600)]);
    assert_eq!(cache.cached_keys(), 2);
}

#[test]
fn default_constructor_works() {
    let cache: ResolverCache = Default::default();
    assert_eq!(cache.cached_keys(), 0);
    assert_eq!(cache.hits(), 0);
    assert_eq!(cache.misses(), 0);
}

#[test]
fn cache_never_serves_expired_records() {
    // Put with TTL=1, sleep ~1.5s, get → None.
    let mut cache = ResolverCache::new();
    let key = dht_key_for_domain("short.zero");
    // We need a record with ttl=1 to drive min_ttl_secs to 1.
    // Construct it without going through the store (which would reject ttl<60).
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let mut r = ZeroDnsRecord {
        version: 1,
        domain: "short.zero".to_string(),
        record_type: ZeroDnsType::A,
        value: "10.7.0.1".to_string(),
        ttl: 1,
        owner_pubkey: sk.verifying_key().to_bytes(),
        timestamp: now(),
        signature: [0u8; 64],
    };
    r.sign(&sk);
    cache.put(key, vec![r]);
    assert!(cache.get(&key).is_some(), "fresh put → hit");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(
        cache.get(&key).is_none(),
        "after TTL elapsed must return None"
    );
}
