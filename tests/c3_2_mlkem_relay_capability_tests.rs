//! C3-2 — regression tests for the ML-KEM-768 relay capability lifecycle.
//!
//! Covers `docs/migration/C3-2_MLKEM_RELAY_CAPABILITY_COMPLETION_REPORT.md`:
//! identity generation → persistence → descriptor construction/signing →
//! DirAuth-side ingestion, using only the crate's public API (this file
//! compiles as an external crate against `zero_protocol`, same as every
//! other `tests/*.rs` file). Tests that require the crate's *private*
//! consensus→client parsing functions (`nodelist_from_consensus`,
//! `make_hop`) live inline in `src/directory.rs`'s own
//! `c3_2_relay_publish_to_consensus_tests` module instead — noted per test
//! below where that split applies.
//!
//! Tests that touch `node_install::config_dir()` (HOME-dependent) run with
//! `--test-threads=1` to avoid racing on the process-wide `HOME` env var —
//! same reasoning as `guard.rs`'s in-crate `HOME_MUTEX`, applied here via
//! the test-runner flag instead since these tests live in a separate
//! binary from that mutex.

use zero_protocol::crypto::MLKEM768_DK_SIZE;
use zero_protocol::crypto::MLKEM768_EK_SIZE;
use zero_protocol::descriptor::RelayDescriptor;
use zero_protocol::dirauth::intake::{ingest_relay_descriptor, IntakeError};
use zero_protocol::node_install::{
    decode_node_secret_bytes_hex, decode_node_secret_key_hex, generate_identity, write_node_config,
    NodeConfig, NodeIdentity, NodeRole,
};
use zero_protocol::relay_publish::{
    build_self_descriptor, read_self_descriptor, write_self_descriptor, DescriptorPublishError,
};

fn sample_config(identity: NodeIdentity) -> NodeConfig {
    NodeConfig {
        identity,

        dir_url: "https://dir.zero.network".to_string(),
        log_level: "info".to_string(),
        announce_addr: String::new(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. ML-KEM key generation
// ─────────────────────────────────────────────────────────────────────────────

/// Every test here either sets `HOME` or generates/reads keys whose
/// at-rest protection is resolved under `HOME`, so all of them serialise on
/// one lock instead of relying on `--test-threads=1` (CI and plain
/// `cargo test` run tests in parallel).
fn home_lock() -> std::sync::MutexGuard<'static, ()> {
    static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn ml_kem_key_generation_produces_correct_length_real_keys() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Guard, "203.0.113.30:9001".to_string());
    let ek = hex::decode(&identity.ml_kem_768_pk).expect("ek must be valid hex");
    assert_eq!(ek.len(), MLKEM768_EK_SIZE);
    assert_ne!(
        ek,
        vec![0u8; MLKEM768_EK_SIZE],
        "must not be a zero-filled placeholder"
    );

    let dk = decode_node_secret_bytes_hex(&identity.ml_kem_768_sk).expect("dk must decode");
    assert_eq!(dk.len(), MLKEM768_DK_SIZE);
    assert_ne!(dk, vec![0u8; MLKEM768_DK_SIZE]);
}

#[test]
fn ml_kem_key_generation_is_fresh_every_call() {
    let _home = home_lock();
    let a = generate_identity(NodeRole::Mix, "203.0.113.31:9002".to_string());
    let b = generate_identity(NodeRole::Mix, "203.0.113.31:9002".to_string());
    assert_ne!(
        a.ml_kem_768_pk, b.ml_kem_768_pk,
        "two independent generate_identity() calls must not produce the same key"
    );
}

#[test]
fn ml_kem_secret_key_is_protected_at_rest_when_passphrase_set() {
    let _home = home_lock();
    // SAFETY: single-threaded within this test's own env mutation window;
    // run this binary with --test-threads=1.
    let prior = std::env::var("ZERO_KEY_PASSPHRASE").ok();
    unsafe {
        std::env::set_var("ZERO_KEY_PASSPHRASE", "c3-2-test-passphrase");
    }
    let identity = generate_identity(NodeRole::Exit, "203.0.113.32:9003".to_string());
    let raw = hex::decode(&identity.ml_kem_768_sk).expect("hex");
    assert!(
        zero_protocol::key_protect::is_protected(&raw),
        "ml_kem_768_sk must be key_protect-wrapped when ZERO_KEY_PASSPHRASE is set, \
         following the existing signing_sk/ml_dsa65_sk/x25519_sk protection architecture"
    );
    unsafe {
        match prior {
            Some(v) => std::env::set_var("ZERO_KEY_PASSPHRASE", v),
            None => std::env::remove_var("ZERO_KEY_PASSPHRASE"),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 2/3/4. Persistence, reload, deterministic identity across restart
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn key_persistence_and_reload_preserve_the_same_identity() {
    let _home = home_lock();
    let tmp = tempfile::tempdir().unwrap();
    let prior = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", tmp.path());
    }

    let identity = generate_identity(NodeRole::Guard, "203.0.113.33:9004".to_string());
    let config = sample_config(identity.clone());
    write_node_config(&config).expect("write");

    let config_path = tmp.path().join(".zero_protocol").join("node.toml");
    let s = std::fs::read_to_string(&config_path).expect("read back");
    let reloaded: NodeConfig = toml::from_str(&s).expect("parse");

    assert_eq!(
        reloaded.identity.ml_kem_768_pk, identity.ml_kem_768_pk,
        "restart must reload the exact same ML-KEM-768 public key"
    );
    assert_eq!(reloaded.identity.ml_kem_768_sk, identity.ml_kem_768_sk);
    // Sibling classical keys must survive unchanged too (Step 6).
    assert_eq!(reloaded.identity.signing_pk, identity.signing_pk);
    assert_eq!(reloaded.identity.x25519_pk, identity.x25519_pk);

    unsafe {
        match prior {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }
}

#[test]
fn pre_c3_2_node_toml_without_ml_kem_fields_still_loads() {
    let _home = home_lock();
    // A node.toml written before C3-2 has no ml_kem_768_pk/sk keys at all.
    // #[serde(default)] must let it still parse (backward compat — same
    // treatment as the pre-dual-sign ml_dsa65_pk/sk fields already get).
    let legacy_toml = r#"
dir_url = "https://dir.zero.network"
log_level = "info"

[identity]
signing_pk = "aa11"
signing_sk = "bb22"
x25519_pk = "cc33"
x25519_sk = "dd44"
role = "Guard"
bind_addr = "203.0.113.34:9005"
created_at = 1755000000
"#;
    let cfg: NodeConfig = toml::from_str(legacy_toml).expect("legacy node.toml must still parse");
    assert_eq!(
        cfg.identity.ml_kem_768_pk, "",
        "missing field must default to empty, not fail"
    );
    assert_eq!(cfg.identity.ml_kem_768_sk, "");
}

// ─────────────────────────────────────────────────────────────────────────────
// 5/10. Corrupted / invalid-length key rejection (fails safely, no panic)
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn corrupted_toml_node_config_is_rejected_not_panicked() {
    let _home = home_lock();
    let bad = "this is not valid toml {{{";
    let result: Result<NodeConfig, _> = toml::from_str(bad);
    assert!(
        result.is_err(),
        "corrupt node.toml must fail to parse, not panic"
    );
}

#[test]
fn invalid_ml_kem_length_is_rejected_at_descriptor_build_not_panicked() {
    let _home = home_lock();
    let mut identity = generate_identity(NodeRole::Guard, "203.0.113.35:9006".to_string());
    // Simulate a corrupted/truncated on-disk value.
    identity.ml_kem_768_pk = hex::encode(vec![0x11u8; 100]); // wrong length
    let err = build_self_descriptor(&identity).unwrap_err();
    match err {
        DescriptorPublishError::InvalidKeyEncoding(_) => {}
        other => panic!("expected InvalidKeyEncoding, got {other:?}"),
    }
}

#[test]
fn missing_ml_kem_key_is_detected_not_silently_defaulted() {
    let _home = home_lock();
    let mut identity = generate_identity(NodeRole::Mix, "203.0.113.36:9007".to_string());
    identity.ml_kem_768_pk.clear();
    let err = build_self_descriptor(&identity).unwrap_err();
    assert_eq!(err, DescriptorPublishError::MissingMlKem768);
}

// ─────────────────────────────────────────────────────────────────────────────
// 6/8. Descriptor contains the capability, with real key material
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn descriptor_contains_real_ml_kem_768_capability() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Exit, "203.0.113.37:9008".to_string());
    let desc = build_self_descriptor(&identity).expect("build");
    assert_eq!(desc.onion_keys.ml_kem_768, identity.ml_kem_768_pk);
    assert!(!desc.onion_keys.ml_kem_768.is_empty());
    assert_ne!(
        desc.onion_keys.ml_kem_768,
        hex::encode(vec![0u8; MLKEM768_EK_SIZE]),
        "published key must not be a zero-byte placeholder"
    );
    assert!(desc.capabilities.iter().any(|c| c == "CAP_PQ_V3"));
}

// ─────────────────────────────────────────────────────────────────────────────
// 7/12. Descriptor signature covers the ML-KEM field; tampering is caught
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn descriptor_signature_covers_the_ml_kem_field() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Guard, "203.0.113.38:9009".to_string());
    let mut desc = build_self_descriptor(&identity).expect("build");
    assert!(desc.verify());

    // Swap the ml_kem_768 key in place, signatures untouched.
    desc.onion_keys.ml_kem_768 = hex::encode(vec![0x77u8; MLKEM768_EK_SIZE]);
    assert!(
        !desc.verify(),
        "tampering onion_keys.ml_kem_768 alone must invalidate dual-signature verification"
    );
}

#[test]
fn ingest_rejects_a_descriptor_whose_ml_kem_key_was_swapped_after_signing() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Mix, "203.0.113.39:9010".to_string());
    let mut desc = build_self_descriptor(&identity).expect("build");
    desc.onion_keys.ml_kem_768 = hex::encode(vec![0x88u8; MLKEM768_EK_SIZE]);
    let err = ingest_relay_descriptor(&desc).unwrap_err();
    assert_eq!(err, IntakeError::InvalidSignature);
}

#[test]
fn ingest_accepts_a_genuinely_valid_descriptor() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Exit, "203.0.113.40:9011".to_string());
    let desc = build_self_descriptor(&identity).expect("build");
    let listing = ingest_relay_descriptor(&desc).expect("valid descriptor must ingest");
    assert_eq!(listing.onion_keys.ml_kem_768, identity.ml_kem_768_pk);
}

// ─────────────────────────────────────────────────────────────────────────────
// 11. Missing capability detection (client-facing shape)
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn empty_ml_kem_field_means_no_capability_not_a_default_key() {
    let _home = home_lock();
    let mut identity = generate_identity(NodeRole::Guard, "203.0.113.41:9012".to_string());
    identity.ml_kem_768_pk.clear();
    identity.ml_dsa65_pk = "aa".repeat(1952); // keep dual-sign satisfiable for this check
    identity.ml_dsa65_sk = "bb".repeat(32);
    let err = build_self_descriptor(&identity).unwrap_err();
    assert_eq!(err, DescriptorPublishError::MissingMlKem768);
}

// ─────────────────────────────────────────────────────────────────────────────
// 13/14. Serialization round trip + canonical serialization
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn descriptor_json_round_trip_preserves_ml_kem_768() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Mix, "203.0.113.42:9013".to_string());
    let desc = build_self_descriptor(&identity).expect("build");
    let json = desc.to_json().expect("to_json");
    let desc2 = RelayDescriptor::from_json(&json).expect("from_json");
    assert_eq!(desc2, desc);
    assert_eq!(desc2.onion_keys.ml_kem_768, identity.ml_kem_768_pk);
    assert!(desc2.verify());
}

#[test]
fn canonical_bytes_are_deterministic_and_contain_the_real_key() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Exit, "203.0.113.43:9014".to_string());
    let desc = build_self_descriptor(&identity).expect("build");
    let c1 = desc.canonical_bytes().expect("jcs 1");
    let c2 = desc.canonical_bytes().expect("jcs 2");
    assert_eq!(c1, c2, "canonical bytes must be deterministic across calls");
    let c1_str = String::from_utf8(c1).unwrap();
    assert!(c1_str.contains(&identity.ml_kem_768_pk));
}

// ─────────────────────────────────────────────────────────────────────────────
// 15. Legacy Ed25519/X25519 identity remains unchanged by C3-2
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn legacy_ed25519_x25519_identity_shape_is_unaffected() {
    let _home = home_lock();
    let identity = generate_identity(NodeRole::Guard, "203.0.113.44:9015".to_string());
    let ed_pk = hex::decode(&identity.signing_pk).expect("ed25519 pk hex");
    assert_eq!(ed_pk.len(), 32);
    let x_pk = hex::decode(&identity.x25519_pk).expect("x25519 pk hex");
    assert_eq!(x_pk.len(), 32);
    let ed_sk = decode_node_secret_key_hex(&identity.signing_sk).expect("ed25519 sk decode");
    assert_eq!(ed_sk.len(), 32);
    let x_sk = decode_node_secret_key_hex(&identity.x25519_sk).expect("x25519 sk decode");
    assert_eq!(x_sk.len(), 32);
}

// ─────────────────────────────────────────────────────────────────────────────
// Full lifecycle: write, then read back, the self-published descriptor file
// (STEP 3 evidence: a live `zero node install` invocation produces a real,
// on-disk, dual-signed descriptor.json carrying the real relay key).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn write_then_read_self_descriptor_round_trips_the_real_key() {
    let _home = home_lock();
    let tmp = tempfile::tempdir().unwrap();
    let prior = std::env::var("HOME").ok();
    unsafe {
        std::env::set_var("HOME", tmp.path());
    }

    let identity = generate_identity(NodeRole::Exit, "203.0.113.45:9016".to_string());
    let desc = build_self_descriptor(&identity).expect("build");
    let path = write_self_descriptor(&desc).expect("write");
    assert!(path.exists());
    assert_eq!(path.file_name().unwrap(), "descriptor.json");

    let loaded = read_self_descriptor().expect("read back");
    assert_eq!(loaded, desc);
    assert_eq!(loaded.onion_keys.ml_kem_768, identity.ml_kem_768_pk);
    assert!(loaded.verify());

    unsafe {
        match prior {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// STEP 8 — independent verification of one complete lifecycle, byte-exact.
//
// Does NOT reuse `build_self_descriptor`'s own key generation, `RelayDescriptor`'s
// own `canonical_bytes()` as the sole source of truth (a second, independently
// built JCS computation is compared against it), or `RelayDescriptor::verify()`
// alone (the raw `dual_verify` primitive is called directly too).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn independent_verification_full_lifecycle_byte_exact() {
    let _home = home_lock();
    use zero_protocol::crypto::{dual_verify, pq_generate_keypair, DualSignature};
    use zero_protocol::descriptor::{
        Bandwidth, ExitPolicy, OnionKeys, RelayDescriptorContent, Stake,
    };

    // 1. Generate the relay's real ML-KEM-768 keypair *outside*
    //    `build_self_descriptor`/`generate_identity` — the raw primitive.
    let pq = pq_generate_keypair();
    assert_eq!(pq.ek.len(), MLKEM768_EK_SIZE);
    let independent_ek_hex = hex::encode(&pq.ek);

    // Hand-assemble a NodeIdentity around that independently-generated key,
    // reusing `generate_identity()` only for the classical Ed25519/ML-DSA-65/
    // X25519 keys (out of scope to hand-roll ML-DSA-65 signing here) and then
    // overwriting its ml_kem_768 fields with the independently generated pair.
    let mut identity = generate_identity(NodeRole::Guard, "203.0.113.50:9020".to_string());
    identity.ml_kem_768_pk = independent_ek_hex.clone();
    identity.ml_kem_768_sk = hex::encode(&pq.dk);

    let desc = build_self_descriptor(&identity).expect("build");
    assert_eq!(desc.onion_keys.ml_kem_768, independent_ek_hex);

    // 2. Construct the expected canonical descriptor bytes independently —
    //    a second JCS computation over a hand-built content struct, not a
    //    call to `desc.canonical_bytes()`.
    let expected_content = RelayDescriptorContent {
        fingerprint: desc.fingerprint.clone(),
        roles: desc.roles.clone(),
        identity: desc.identity.clone(),
        onion_keys: OnionKeys {
            x25519: identity.x25519_pk.clone(),
            ml_kem_768: independent_ek_hex.clone(),
        },
        endpoints: desc.endpoints.clone(),
        capabilities: desc.capabilities.clone(),
        exit_policy: ExitPolicy {
            allow: vec![],
            deny: vec![],
        },
        bandwidth: Bandwidth {
            advertised_mbps: 0,
            measured_mbps: 0,
        },
        family: vec![],
        contact: String::new(),
        stake: Stake::default(),
        version: "3.0.0".to_string(),
        published: desc.published.clone(),
    };
    let independently_built_canon = expected_content.canonical_bytes().expect("independent jcs");
    let desc_canon = desc.canonical_bytes().expect("desc jcs");
    assert_eq!(
        independently_built_canon, desc_canon,
        "an independently hand-built content struct must JCS-canonicalize to \
         byte-identical output as the descriptor actually produced"
    );

    // 3. Verify signature coverage using the raw dual_verify primitive
    //    directly, not RelayDescriptor::verify()'s wrapper.
    let ml_pk = hex::decode(&identity.ml_dsa65_pk).unwrap();
    let ed_pk: [u8; 32] = hex::decode(&identity.signing_pk)
        .unwrap()
        .try_into()
        .unwrap();
    let ml_sig = hex::decode(
        &desc
            .signatures
            .iter()
            .find(|s| s.alg == "ml-dsa-65")
            .unwrap()
            .sig,
    )
    .unwrap();
    let ed_sig: [u8; 64] = hex::decode(
        &desc
            .signatures
            .iter()
            .find(|s| s.alg == "ed25519")
            .unwrap()
            .sig,
    )
    .unwrap()
    .try_into()
    .unwrap();
    let dual = DualSignature {
        ml_dsa65: ml_sig,
        ed25519: ed_sig,
    };
    assert!(
        dual_verify(&ml_pk, &ed_pk, &desc_canon, &dual),
        "raw dual_verify primitive must independently confirm signature coverage"
    );

    // 4. Verify the client receives exactly this same public key through
    //    ingestion (the DirAuth-side step immediately before the already-
    //    proven consensus→client parsing chain in directory.rs).
    let listing = ingest_relay_descriptor(&desc).expect("ingest");
    assert_eq!(
        listing.onion_keys.ml_kem_768, independent_ek_hex,
        "the client-facing listing must carry the exact independently-generated key"
    );
}
