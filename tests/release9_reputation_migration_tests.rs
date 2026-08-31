//! Release 9 — Phase R9-3 — Reputation by Ed25519 pubkey migration tests.

use zero_protocol::reputation::{
    pubkey_to_rep_key, ReputationEntry, ReputationStore, SCORE_INITIAL,
};

// ---------------------------------------------------------------------------
// Migration idempotency — regression tests for legacy_* double-prefix bug
// ---------------------------------------------------------------------------

/// An IP:port key must be migrated to "legacy_<key>" exactly once.
#[test]
fn ip_port_key_migrates_once() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("reputation.db");

    // Write a raw IP:port key directly as JSON (pre-migration state).
    let entry = ReputationEntry::default();
    let raw: std::collections::HashMap<String, ReputationEntry> =
        [("192.168.1.1:9001".to_string(), entry)].into();
    std::fs::write(&db, serde_json::to_string(&raw).unwrap()).unwrap();

    let store = ReputationStore::load_from_path(db.clone());

    // Key must now be "legacy_192.168.1.1:9001", not the original.
    assert!(
        store.entries.contains_key("legacy_192.168.1.1:9001"),
        "IP:port key must be migrated to legacy_ prefix"
    );
    assert!(
        !store.entries.contains_key("192.168.1.1:9001"),
        "Original IP:port key must not remain after migration"
    );
    assert_eq!(store.entries.len(), 1, "Entry count must not change");
}

/// A key that already starts with "legacy_" must never receive another prefix.
#[test]
fn already_migrated_key_is_not_reprefixed() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("reputation.db");

    // Simulate a DB that was already migrated in a previous session.
    let entry = ReputationEntry::default();
    let raw: std::collections::HashMap<String, ReputationEntry> =
        [("legacy_192.168.1.1:9001".to_string(), entry)].into();
    std::fs::write(&db, serde_json::to_string(&raw).unwrap()).unwrap();

    let store = ReputationStore::load_from_path(db.clone());

    assert!(
        store.entries.contains_key("legacy_192.168.1.1:9001"),
        "Already-migrated key must be preserved unchanged"
    );
    assert!(
        !store.entries.contains_key("legacy_legacy_192.168.1.1:9001"),
        "Key must NOT receive a second legacy_ prefix"
    );
    assert_eq!(store.entries.len(), 1);
}

/// Three load/save cycles must produce an identical key each time.
#[test]
fn repeated_load_save_cycles_keep_same_key() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("reputation.db");

    // Start from an unmigrated IP:port key.
    let entry = ReputationEntry::default();
    let raw: std::collections::HashMap<String, ReputationEntry> =
        [("10.0.0.1:9002".to_string(), entry)].into();
    std::fs::write(&db, serde_json::to_string(&raw).unwrap()).unwrap();

    // Cycle 1
    let s1 = ReputationStore::load_from_path(db.clone());
    let keys1: Vec<_> = s1.entries.keys().cloned().collect();
    s1.save();

    // Cycle 2
    let s2 = ReputationStore::load_from_path(db.clone());
    let keys2: Vec<_> = s2.entries.keys().cloned().collect();
    s2.save();

    // Cycle 3
    let s3 = ReputationStore::load_from_path(db.clone());
    let keys3: Vec<_> = s3.entries.keys().cloned().collect();

    assert_eq!(keys1, keys2, "Key must be identical after second load");
    assert_eq!(keys2, keys3, "Key must be identical after third load");
    assert_eq!(
        keys1[0], "legacy_10.0.0.1:9002",
        "Migrated key must be exactly 'legacy_10.0.0.1:9002'"
    );
}

// ---------------------------------------------------------------------------
// pubkey_to_rep_key helper
// ---------------------------------------------------------------------------

#[test]
fn pubkey_to_rep_key_is_64_hex_chars() {
    let pk = [0xABu8; 32];
    let key = pubkey_to_rep_key(&pk);
    assert_eq!(key.len(), 64, "hex-encoded 32-byte pubkey must be 64 chars");
    // Verify it's valid hex
    hex::decode(&key).expect("pubkey_to_rep_key must produce valid hex");
}

#[test]
fn pubkey_to_rep_key_all_zeros() {
    let pk = [0u8; 32];
    let key = pubkey_to_rep_key(&pk);
    assert_eq!(key, "0".repeat(64));
}

#[test]
fn pubkey_to_rep_key_all_ones() {
    let pk = [0xFFu8; 32];
    let key = pubkey_to_rep_key(&pk);
    assert_eq!(key, "ff".repeat(32));
}

#[test]
fn pubkey_to_rep_key_deterministic() {
    let pk = [0x42u8; 32];
    let k1 = pubkey_to_rep_key(&pk);
    let k2 = pubkey_to_rep_key(&pk);
    assert_eq!(k1, k2, "pubkey_to_rep_key must be deterministic");
}

#[test]
fn pubkey_key_different_from_ip_key() {
    let pk = [0x01u8; 32];
    let pk_key = pubkey_to_rep_key(&pk);
    let ip_key = "127.0.0.1:9001";
    assert_ne!(
        pk_key, ip_key,
        "Pubkey key and IP:port key must not collide"
    );
}

// ---------------------------------------------------------------------------
// score_by_pk / weight_by_pk
// ---------------------------------------------------------------------------

#[test]
fn score_by_pk_returns_initial_for_unknown() {
    let store = ReputationStore::default();
    let pk = [0x55u8; 32];
    assert_eq!(
        store.score_by_pk(&pk),
        SCORE_INITIAL,
        "Unknown node must have SCORE_INITIAL"
    );
}

#[test]
fn is_blacklisted_by_pk_returns_false_for_unknown() {
    let store = ReputationStore::default();
    let pk = [0x66u8; 32];
    assert!(
        !store.is_blacklisted_by_pk(&pk),
        "Unknown node must not be blacklisted"
    );
}

#[test]
fn weight_by_pk_returns_initial_weight_for_unknown() {
    let store = ReputationStore::default();
    let pk = [0x77u8; 32];
    let w = store.weight_by_pk(&pk);
    // rep_weight(SCORE_INITIAL=25.0) → 25
    assert_eq!(w, 25, "Initial weight must be 25 (= SCORE_INITIAL rounded)");
}

// ---------------------------------------------------------------------------
// record_circuit_success_by_pk
// ---------------------------------------------------------------------------

#[test]
fn record_success_by_pk_increases_score() {
    let mut store = ReputationStore::default();
    let pk = [0x11u8; 32];
    let before = store.score_by_pk(&pk);
    store.record_circuit_success_by_pk(&pk);
    let after = store.score_by_pk(&pk);
    assert!(
        after > before,
        "Recording a circuit success must increase the score"
    );
}

#[test]
fn record_failure_by_pk_decreases_score() {
    let mut store = ReputationStore::default();
    let pk = [0x22u8; 32];
    let before = store.score_by_pk(&pk);
    store.record_circuit_failure_by_pk(&pk);
    let after = store.score_by_pk(&pk);
    assert!(
        after < before,
        "Recording a circuit failure must decrease the score"
    );
}

#[test]
fn record_timeout_by_pk_decreases_score() {
    let mut store = ReputationStore::default();
    let pk = [0x33u8; 32];
    let before = store.score_by_pk(&pk);
    store.record_timeout_by_pk(&pk);
    let after = store.score_by_pk(&pk);
    assert!(
        after < before,
        "Recording a timeout must decrease the score"
    );
}

// ---------------------------------------------------------------------------
// Pubkey and IP key independence
// ---------------------------------------------------------------------------

#[test]
fn pubkey_and_ip_key_are_independent() {
    let mut store = ReputationStore::default();
    let pk = [0xABu8; 32];
    let ip_key = "10.0.0.1:9001";

    store.record_circuit_success_by_pk(&pk);
    // The IP key must remain at SCORE_INITIAL (untouched by the pubkey record)
    assert_eq!(
        store.score(ip_key),
        SCORE_INITIAL,
        "IP key must be unaffected by pubkey-keyed record"
    );
}

#[test]
fn two_different_pubkeys_have_independent_scores() {
    let mut store = ReputationStore::default();
    let pk1 = [0x10u8; 32];
    let pk2 = [0x20u8; 32];

    // Fail pk1 several times
    for _ in 0..3 {
        store.record_circuit_failure_by_pk(&pk1);
    }

    // pk2 must still have the initial score
    assert_eq!(
        store.score_by_pk(&pk2),
        SCORE_INITIAL,
        "Failures on pk1 must not affect pk2"
    );
    assert!(
        store.score_by_pk(&pk1) < SCORE_INITIAL,
        "pk1 must have a lower score after failures"
    );
}

// ---------------------------------------------------------------------------
// ReputationStore::default works (for tests without file I/O)
// ---------------------------------------------------------------------------

#[test]
fn reputation_store_default_is_empty() {
    let store = ReputationStore::default();
    assert_eq!(store.entries.len(), 0, "Default store must be empty");
}

// ---------------------------------------------------------------------------
// Decay does not affect pubkey-keyed entries differently
// ---------------------------------------------------------------------------

#[test]
fn decay_all_converges_pk_keyed_entries() {
    let mut store = ReputationStore::default();
    let pk = [0x99u8; 32];
    // SCORE_INITIAL=25.0, DELTA_CIRCUIT_OK=1.0 → need >25 successes to exceed 50.0
    for _ in 0..30 {
        store.record_circuit_success_by_pk(&pk);
    }
    let high_score = store.score_by_pk(&pk);
    assert!(
        high_score > 50.0,
        "Score must be above 50.0 after 30 successes (SCORE_INITIAL=25 + 30*1.0=55)"
    );

    // Decay 100 times — score should converge toward DECAY_TARGET (50.0)
    for _ in 0..100 {
        store.decay_all();
    }
    let decayed_score = store.score_by_pk(&pk);
    assert!(
        decayed_score < high_score,
        "Decay must lower a high score toward DECAY_TARGET"
    );
}
