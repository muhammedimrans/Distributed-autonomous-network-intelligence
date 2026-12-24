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

// ---------------------------------------------------------------------------
// record_circuit_success_by_pk
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Pubkey and IP key independence
// ---------------------------------------------------------------------------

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
