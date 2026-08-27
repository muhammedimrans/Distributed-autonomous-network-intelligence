//! Beta Phase 1 — Regression tests for M-01, BETA-2, BETA-3.
//!
//! Verified findings:
//!   M-01  — multipath select_path now receives Some(&rep) everywhere
//!   BETA-2 — ReleaseServerConfig::load() requires both URL and pubkey
//!   BETA-3 — check_for_update() aborts when signing key is absent

use zero_protocol::directory::{select_path, NodeList, RemoteNode};
use zero_protocol::release_manager::{
    trusted_verifying_key, verify_binary_sha256, ChannelManifest, ReleaseChannel,
    ReleaseServerConfig, ZERO_RELEASE_PUBKEY_HEX,
};
use zero_protocol::reputation::{ReputationStore, SCORE_INITIAL};

// Serialize tests that mutate ZERO_RELEASE_URL / ZERO_RELEASE_PUBKEY env vars.
static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ─────────────────────────────────────────────────────────────────────────────
// M-01: Reputation enforcement helpers
// ─────────────────────────────────────────────────────────────────────────────

fn make_remote_node(address: &str, weight: u32) -> RemoteNode {
    RemoteNode {
        address: address.to_string(),
        public_key: String::new(),
        node_type: "guard".to_string(),
        bandwidth: 100,
        uptime: 1.0,
        weight,
        online: true,
        ed25519_pk: String::new(),
        ml_dsa65_pk: String::new(),
        x25519_pk: String::new(),
        ml_kem_768: String::new(),
        fingerprint: String::new(),
        family: Vec::new(),
        stake: zero_protocol::descriptor::Stake::default(),
        revoked: false,
        network_attribution: None,
    }
}

fn four_node_list() -> NodeList {
    NodeList {
        guards: vec![
            make_remote_node("1.2.3.4:9001", 50),
            make_remote_node("1.2.3.5:9001", 50),
        ],
        relays: vec![],
        // Distinct /16 between the two mixes (F-034/Phase 3 Part 1 subnet
        // check): relays is empty above, so L3/L4 draw both the relay-role
        // and mix-role hop from this same pool — they must be mutually
        // diverse for that to succeed.
        mix_nodes: vec![
            make_remote_node("2.2.3.4:9002", 50),
            make_remote_node("2.5.3.5:9002", 50),
        ],
        exits: vec![
            make_remote_node("3.2.3.4:9004", 50),
            make_remote_node("3.2.3.5:9004", 50),
        ],
        online_nodes: 6,
        total_nodes: 6,
    }
}

#[test]
fn m01_select_path_some_rep_does_not_panic() {
    let nodes = four_node_list();
    let rep = ReputationStore::default();
    // Must not panic — previously circuits 1+ passed None; now they pass Some(&rep).
    let result = select_path(&nodes, 3, true, Some(&rep));
    assert!(
        result.is_some(),
        "select_path with Some(rep) must return a path for L3"
    );
}

#[test]
fn m01_select_path_none_and_some_rep_yield_valid_paths() {
    let nodes = four_node_list();
    let rep = ReputationStore::default();
    let path_with_rep = select_path(&nodes, 3, true, Some(&rep));
    let path_no_rep = select_path(&nodes, 3, true, None);
    // Both must produce a valid path (structure invariant).
    assert!(path_with_rep.is_some());
    assert!(path_no_rep.is_some());
}

#[test]
fn m01_reputation_weighted_path_excludes_blacklisted_node() {
    use zero_protocol::reputation::SCORE_BLACKLIST;
    let mut rep = ReputationStore::default();
    // Push 1.2.3.4:9001 below blacklist threshold.
    let key = "1.2.3.4:9001";
    for _ in 0..5 {
        rep.record_circuit_failure(key);
    }
    assert!(
        rep.score(key) < SCORE_BLACKLIST,
        "score should be below blacklist after 5 failures"
    );
    let nodes = four_node_list();
    // Run 20 selections — blacklisted node must never be chosen as guard.
    for _ in 0..20 {
        if let Some(path) = select_path(&nodes, 3, true, Some(&rep)) {
            let hop_addr = path.hops[0].address.to_string();
            assert_ne!(
                hop_addr, "1.2.3.4:9001",
                "blacklisted node must not appear in path"
            );
        }
    }
}

#[test]
fn m01_initial_score_is_score_initial() {
    let rep = ReputationStore::default();
    // A node that has never been seen has SCORE_INITIAL.
    let score = rep.score("192.0.2.1:9999");
    assert!(
        (score - SCORE_INITIAL).abs() < f32::EPSILON,
        "default score should be SCORE_INITIAL={} got {}",
        SCORE_INITIAL,
        score
    );
}

#[test]
fn m01_circuit_success_raises_score() {
    let mut rep = ReputationStore::default();
    let key = "10.0.0.1:9001";
    let before = rep.score(key);
    rep.record_circuit_success(key);
    let after = rep.score(key);
    assert!(
        after > before,
        "circuit success must raise score: {} -> {}",
        before,
        after
    );
}

#[test]
fn m01_circuit_failure_lowers_score() {
    let mut rep = ReputationStore::default();
    let key = "10.0.0.2:9001";
    let before = rep.score(key);
    rep.record_circuit_failure(key);
    let after = rep.score(key);
    assert!(
        after < before,
        "circuit failure must lower score: {} -> {}",
        before,
        after
    );
}

#[test]
fn m01_select_path_l1_with_rep() {
    let nodes = four_node_list();
    let rep = ReputationStore::default();
    let path = select_path(&nodes, 1, true, Some(&rep));
    assert!(path.is_some(), "L1 path with reputation must succeed");
}

#[test]
fn m01_select_path_l2_with_rep() {
    let nodes = four_node_list();
    let rep = ReputationStore::default();
    let path = select_path(&nodes, 2, true, Some(&rep));
    assert!(path.is_some(), "L2 path with reputation must succeed");
}

#[test]
fn m01_select_path_l4_with_rep() {
    let nodes = four_node_list();
    let rep = ReputationStore::default();
    let path = select_path(&nodes, 4, true, Some(&rep));
    assert!(path.is_some(), "L4 path with reputation must succeed");
}

// ─────────────────────────────────────────────────────────────────────────────
// BETA-2: ReleaseServerConfig requires URL + pubkey
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn beta2_release_server_config_fails_without_url() {
    let _guard = ENV_MUTEX.lock().unwrap();
    // Override env vars to known-absent state — set URL to empty string, pubkey to placeholder.
    // Using set_var("", ...) is not valid; instead we use a sentinel env name unlikely to clash.
    std::env::set_var("ZERO_RELEASE_URL", "");
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    let result = ReleaseServerConfig::load();
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        result.is_err(),
        "ReleaseServerConfig::load must fail without URL"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("release URL not configured"),
        "error must mention URL: {}",
        msg
    );
}

#[test]
fn beta2_release_server_config_fails_without_pubkey() {
    let _guard = ENV_MUTEX.lock().unwrap();
    // Explicitly set pubkey to placeholder (rejected) to avoid races with other tests.
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com");
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    let result = ReleaseServerConfig::load();
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        result.is_err(),
        "ReleaseServerConfig::load must fail with placeholder pubkey"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("release signing key not configured"),
        "error must mention signing key: {}",
        msg
    );
}

#[test]
fn beta2_release_server_config_fails_with_placeholder_pubkey() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com");
    // The all-zeros placeholder must be rejected.
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    let result = ReleaseServerConfig::load();
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(result.is_err(), "placeholder pubkey must be rejected");
}

#[test]
fn beta2_release_server_config_succeeds_with_valid_key_and_url() {
    let _guard = ENV_MUTEX.lock().unwrap();
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com");
    std::env::set_var("ZERO_RELEASE_PUBKEY", &pubkey_hex);
    let result = ReleaseServerConfig::load();
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        result.is_ok(),
        "valid URL + pubkey must succeed: {:?}",
        result.err()
    );
    let cfg = result.unwrap();
    assert_eq!(cfg.base_url, "https://releases.example.com");
}

#[test]
fn beta2_release_server_config_manifest_url_format() {
    let _guard = ENV_MUTEX.lock().unwrap();
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com/");
    std::env::set_var("ZERO_RELEASE_PUBKEY", &pubkey_hex);
    let cfg = ReleaseServerConfig::load().unwrap();
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    // Trailing slash on base URL must be normalised.
    assert!(
        cfg.manifest_url()
            .starts_with("https://releases.example.com/"),
        "manifest URL must not double-slash: {}",
        cfg.manifest_url()
    );
    assert!(
        cfg.manifest_url().ends_with("/manifest.json"),
        "manifest URL must end with /manifest.json: {}",
        cfg.manifest_url()
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// BETA-3: Signature enforcement
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn beta3_trusted_verifying_key_returns_none_for_placeholder() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    // With no env var and no release.toml in the test env, falls back to placeholder.
    // trusted_verifying_key() must return None for the all-zeros placeholder.
    // (This test may pass None or Some depending on whether release.toml exists;
    //  we explicitly set the placeholder via env to guarantee the None path.)
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    let key = trusted_verifying_key();
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        key.is_none(),
        "placeholder pubkey must return None from trusted_verifying_key"
    );
}

#[test]
fn beta3_trusted_verifying_key_returns_some_for_real_key() {
    let _guard = ENV_MUTEX.lock().unwrap();
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    std::env::set_var("ZERO_RELEASE_PUBKEY", &pubkey_hex);
    let key = trusted_verifying_key();
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        key.is_some(),
        "real pubkey must return Some from trusted_verifying_key"
    );
}

#[test]
fn beta3_manifest_signature_valid_accepts() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let mut manifest = ChannelManifest {
        version: "0.2.0-beta.1".to_string(),
        channel: "beta".to_string(),
        sha256: "aabbcc".to_string(),
        signature: String::new(),
        url: "https://example.com/zero".to_string(),
    };
    manifest.signature = manifest.sign(&sk);
    assert!(
        manifest.verify_signature(&vk),
        "valid signature must verify"
    );
}

#[test]
fn beta3_manifest_signature_wrong_key_rejects() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk1 = SigningKey::generate(&mut OsRng);
    let sk2 = SigningKey::generate(&mut OsRng);
    let vk2 = sk2.verifying_key();
    let mut manifest = ChannelManifest {
        version: "0.2.0-beta.1".to_string(),
        channel: "beta".to_string(),
        sha256: "aabbcc".to_string(),
        signature: String::new(),
        url: "https://example.com/zero".to_string(),
    };
    // Sign with key1 but verify with key2 — must fail.
    manifest.signature = manifest.sign(&sk1);
    assert!(
        !manifest.verify_signature(&vk2),
        "signature from wrong key must not verify"
    );
}

#[test]
fn beta3_manifest_signature_tampered_payload_rejects() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let mut manifest = ChannelManifest {
        version: "0.2.0-beta.1".to_string(),
        channel: "beta".to_string(),
        sha256: "aabbcc".to_string(),
        signature: String::new(),
        url: "https://example.com/zero".to_string(),
    };
    manifest.signature = manifest.sign(&sk);
    // Tamper with the version after signing.
    manifest.version = "99.0.0".to_string();
    assert!(
        !manifest.verify_signature(&vk),
        "tampered manifest must not verify"
    );
}

#[test]
fn beta3_manifest_signature_bad_hex_rejects() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    let manifest = ChannelManifest {
        version: "0.2.0".to_string(),
        channel: "stable".to_string(),
        sha256: "00".to_string(),
        signature: "not-valid-hex!!!".to_string(),
        url: "https://example.com/zero".to_string(),
    };
    assert!(
        !manifest.verify_signature(&vk),
        "bad hex signature must return false"
    );
}

#[test]
fn beta3_verify_binary_sha256_correct() {
    use sha2::{Digest, Sha256};
    let data = b"zero-protocol-binary-content";
    let expected = hex::encode(Sha256::digest(data));
    assert!(verify_binary_sha256(data, &expected));
}

#[test]
fn beta3_verify_binary_sha256_wrong_hash_rejects() {
    let data = b"some binary";
    assert!(!verify_binary_sha256(data, "000000"));
}

#[test]
fn beta3_download_and_install_fails_without_url() {
    let _guard = ENV_MUTEX.lock().unwrap();
    // Without a release URL, download_and_install must fail immediately — no network.
    std::env::set_var("ZERO_RELEASE_URL", "");
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let channel = ReleaseChannel::Stable;
    let result = rt.block_on(zero_protocol::release_manager::check_for_update(&channel));
    assert!(result.is_err(), "check_for_update must fail without URL");
    let err = result.unwrap_err();
    assert!(
        err.contains("release URL not configured") || err.contains("not configured"),
        "error must explain missing URL: {}",
        err
    );
}

#[test]
fn beta3_download_and_install_fails_without_pubkey() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com");
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let channel = ReleaseChannel::Stable;
    let result = rt.block_on(zero_protocol::release_manager::check_for_update(&channel));
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        result.is_err(),
        "check_for_update must fail without signing key"
    );
    let err = result.unwrap_err();
    assert!(
        err.contains("signing key not configured") || err.contains("not configured"),
        "error must explain missing signing key: {}",
        err
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Integration: full upgrade gate
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn beta_upgrade_gate_requires_both_url_and_key() {
    let _guard = ENV_MUTEX.lock().unwrap();
    // Neither configured → blocked (use placeholder to guarantee absence regardless of file).
    std::env::set_var("ZERO_RELEASE_URL", "");
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    assert!(
        ReleaseServerConfig::load().is_err(),
        "upgrade gate must be blocked when neither URL nor key is configured"
    );

    // URL only → still blocked (placeholder pubkey rejected).
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com");
    std::env::set_var("ZERO_RELEASE_PUBKEY", ZERO_RELEASE_PUBKEY_HEX);
    assert!(
        ReleaseServerConfig::load().is_err(),
        "upgrade gate must be blocked when key is placeholder"
    );
    std::env::remove_var("ZERO_RELEASE_URL");

    // Key only → still blocked (no URL).
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    std::env::set_var("ZERO_RELEASE_PUBKEY", &pubkey_hex);
    assert!(
        ReleaseServerConfig::load().is_err(),
        "upgrade gate must be blocked when URL is missing"
    );

    // Both → gate opens.
    std::env::set_var("ZERO_RELEASE_URL", "https://releases.example.com");
    let result = ReleaseServerConfig::load();
    std::env::remove_var("ZERO_RELEASE_URL");
    std::env::remove_var("ZERO_RELEASE_PUBKEY");
    assert!(
        result.is_ok(),
        "upgrade gate must open when both URL and key are configured"
    );
}
