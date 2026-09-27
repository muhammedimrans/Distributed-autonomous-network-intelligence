//! Dev/test-only local consensus service — focused tests.
//!
//! Covers `docs/migration/DEV_CONSENSUS_TESTNET_COMPLETION_REPORT.md`: a
//! `--features dev-fixtures`-gated facility that reuses the existing,
//! already-proven `ConsensusDocument` construction/signing/verification
//! path (the same one `directory.rs`'s `consensus_hash_singleton_tests`
//! already exercises) as a runnable process, so a real multi-process V3
//! testnet can populate `live_consensus_tip()` without weakening any
//! production consensus check.
//!
//! Run with: `cargo test --test dev_consensus_service_tests --features dev-fixtures`

// P1-1: uses `dev-fixtures`-only items (dev_fixture trust roots / dev
// consensus service). Gated so plain `cargo test` compiles.
#![cfg(feature = "dev-fixtures")]

use zero_protocol::descriptor::{ALG_ED25519, ALG_ML_DSA65};
use zero_protocol::dev_consensus_service::{
    build_signed_document, start, DevConsensusServiceConfig, DevConsensusServiceError,
};
use zero_protocol::dirauth::{verify_consensus_raw, TrustedAuthoritySet, DEV_DIRAUTH_ENV};
use zero_protocol::node_install::{generate_identity, NodeRole};
use zero_protocol::relay_publish::build_self_descriptor;

static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Build one real, signed `RelayDescriptor`, write it to a temp file, and
/// return the file's path — the same shape a real relay's own
/// `descriptor.json` has on disk.
fn write_temp_descriptor(role: NodeRole, addr: &str) -> tempfile::NamedTempFile {
    let identity = generate_identity(role, addr.to_string());
    let desc = build_self_descriptor(&identity).expect("build_self_descriptor");
    let json = desc.to_json().expect("to_json");
    let mut f = tempfile::NamedTempFile::new().expect("tempfile");
    use std::io::Write;
    f.write_all(json.as_bytes()).expect("write");
    f
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ── Item 1: test consensus is dual-signed ──────────────────────────────────
#[test]
fn test_consensus_document_is_dual_signed_k3() {
    let f1 = write_temp_descriptor(NodeRole::Guard, "203.0.113.30:9001");
    let doc = build_signed_document(&[f1.path().to_path_buf()]).expect("build_signed_document");

    let ml_dsa_sigs = doc
        .signatures
        .iter()
        .filter(|s| s.alg == ALG_ML_DSA65)
        .count();
    let ed25519_sigs = doc
        .signatures
        .iter()
        .filter(|s| s.alg == ALG_ED25519)
        .count();
    assert_eq!(
        ml_dsa_sigs, 3,
        "must carry exactly k=3 ML-DSA-65 signatures"
    );
    assert_eq!(
        ed25519_sigs, 3,
        "must carry exactly k=3 Ed25519 signatures (dual-sign, not single)"
    );
    let key_ids: std::collections::BTreeSet<&str> =
        doc.signatures.iter().map(|s| s.key_id.as_str()).collect();
    assert_eq!(key_ids, ["da-01", "da-02", "da-03"].into_iter().collect());
}

// ── Item 2: verify_consensus_raw accepts the valid fixture ─────────────────
#[test]
fn valid_fixture_is_accepted_by_the_real_unmodified_verify_consensus_raw() {
    let f1 = write_temp_descriptor(NodeRole::Guard, "203.0.113.31:9001");
    let f2 = write_temp_descriptor(NodeRole::Exit, "203.0.113.32:9002");
    let doc = build_signed_document(&[f1.path().to_path_buf(), f2.path().to_path_buf()])
        .expect("build_signed_document");
    let raw = serde_json::to_vec(&doc).expect("serialize");

    let trusted = TrustedAuthoritySet::dev_fixture();
    let result = verify_consensus_raw(&raw, &trusted, 0, None, now_unix());
    assert!(
        result.is_ok(),
        "a genuinely valid k=3-signed document must pass the real production \
         verify_consensus_raw unmodified, got {:?}",
        result.err()
    );
    let verified = result.unwrap();
    assert_eq!(verified.relays.len(), 2);
}

// ── Item 3: tampered consensus rejected ─────────────────────────────────────
#[test]
fn tampered_consensus_bytes_are_rejected() {
    let f1 = write_temp_descriptor(NodeRole::Mix, "203.0.113.33:9003");
    let doc = build_signed_document(&[f1.path().to_path_buf()]).expect("build_signed_document");
    let mut raw = serde_json::to_vec(&doc).expect("serialize");

    // Flip a byte deep in the serialized body (inside the JSON content, not
    // just whitespace) — must invalidate the JCS-computed signed message.
    let flip_at = raw.len() / 2;
    raw[flip_at] ^= 0xFF;

    let trusted = TrustedAuthoritySet::dev_fixture();
    let result = verify_consensus_raw(&raw, &trusted, 0, None, now_unix());
    assert!(
        result.is_err(),
        "tampering the served bytes must be caught by the same signature \
         verification every other consensus document goes through"
    );
}

// ── Item 4: stale/future epoch behavior remains correct ────────────────────
#[test]
fn stale_and_future_epoch_rules_are_unchanged_for_the_dev_fixture() {
    let f1 = write_temp_descriptor(NodeRole::Exit, "203.0.113.34:9004");
    let doc = build_signed_document(&[f1.path().to_path_buf()]).expect("build_signed_document");
    let raw = serde_json::to_vec(&doc).expect("serialize");
    let trusted = TrustedAuthoritySet::dev_fixture();

    // "Stale": claiming a current_period already >= the document's own
    // period must still trigger PeriodRollback, exactly as for a real
    // DirAuth-issued document.
    let rollback = verify_consensus_raw(&raw, &trusted, doc.period, None, now_unix());
    assert!(
        matches!(
            rollback,
            Err(zero_protocol::dirauth::ConsensusVerifyError::PeriodRollback { .. })
        ),
        "a not-newer period must still be rejected, got {:?}",
        rollback
    );

    // "Future": now_unix far outside [valid_from, valid_until] must still
    // trigger the validity-window check, not be silently accepted.
    let far_future = now_unix() + 10_000_000;
    let window = verify_consensus_raw(&raw, &trusted, 0, None, far_future);
    assert!(
        matches!(
            window,
            Err(zero_protocol::dirauth::ConsensusVerifyError::ValidityWindow)
        ),
        "a now_unix far outside the document's validity window must still be \
         rejected, got {:?}",
        window
    );
}

// ── Item 5: consensus hash is deterministic ─────────────────────────────────
#[test]
fn consensus_hash_is_deterministic() {
    let f1 = write_temp_descriptor(NodeRole::Guard, "203.0.113.35:9005");
    let doc = build_signed_document(&[f1.path().to_path_buf()]).expect("build_signed_document");

    let hash_of = |d: &zero_protocol::dirauth::ConsensusDocument| -> [u8; 32] {
        use blake2::{
            digest::{Update, VariableOutput},
            Blake2bVar,
        };
        let canonical = d.canonical_bytes().expect("canonical_bytes");
        let mut h = Blake2bVar::new(32).expect("32");
        h.update(&canonical);
        let mut out = [0u8; 32];
        let _ = h.finalize_variable(&mut out);
        out
    };

    let hash_a = hash_of(&doc);
    let hash_b = hash_of(&doc);
    assert_eq!(
        hash_a, hash_b,
        "hashing the same document twice must be deterministic"
    );
}

// ── Item 6: live_consensus_tip becomes populated ────────────────────────────
#[tokio::test]
async fn fetching_from_the_real_running_service_populates_live_consensus_tip() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::set_var(DEV_DIRAUTH_ENV, "1");

    let f1 = write_temp_descriptor(NodeRole::Guard, "203.0.113.36:9006");
    let f2 = write_temp_descriptor(NodeRole::Mix, "203.0.113.37:9007");
    let f3 = write_temp_descriptor(NodeRole::Exit, "203.0.113.38:9008");

    let config = DevConsensusServiceConfig {
        bind: "127.0.0.1:0".to_string(),
        relay_descriptor_paths: vec![
            f1.path().to_path_buf(),
            f2.path().to_path_buf(),
            f3.path().to_path_buf(),
        ],
    };
    let (addr, doc, _handle) = start(config).await.expect("start");

    let expected_hash: [u8; 32] = {
        use blake2::{
            digest::{Update, VariableOutput},
            Blake2bVar,
        };
        let canonical = doc.canonical_bytes().expect("canonical_bytes");
        let mut h = Blake2bVar::new(32).expect("32");
        h.update(&canonical);
        let mut out = [0u8; 32];
        let _ = h.finalize_variable(&mut out);
        out
    };

    let client = zero_protocol::directory::DirectoryClient::new(&format!("http://{addr}"));
    let fetch_result = client.fetch_nodes().await;
    assert!(
        fetch_result.is_ok(),
        "fetch against the real running dev consensus service must succeed \
         through the unmodified production fetch_nodes()/verify_consensus_raw \
         path, got {:?}",
        fetch_result.err()
    );

    let tip = zero_protocol::dirauth::live_consensus_tip();
    let observed = tip.read().ok().and_then(|g| *g);
    assert_eq!(
        observed.map(|(_, h)| h),
        Some(expected_hash),
        "live_consensus_tip() must be populated with the real, independently \
         computed hash of the served document after a genuine verified fetch"
    );

    std::env::remove_var(DEV_DIRAUTH_ENV);
}

// ── Item 7: normal production verification code is unchanged ───────────────
#[test]
fn production_trust_root_loading_still_fails_closed_without_dirauth_roots_toml() {
    // Independent of anything this module adds: TrustedAuthoritySet::load()
    // (the real production trust-root loader, F-019) must still refuse to
    // substitute anything when ~/.zero_protocol/dirauth_roots.toml is
    // absent — this dev/test service never touches that function, and this
    // asserts it wasn't accidentally weakened.
    let fake_home = tempfile::tempdir().expect("tempdir");
    let _guard = ENV_MUTEX.lock().unwrap();
    let prev_home = std::env::var_os("HOME");
    std::env::set_var("HOME", fake_home.path());

    let result = TrustedAuthoritySet::load();
    assert!(
        result.is_err(),
        "production trust-root loading must still fail closed with no \
         dirauth_roots.toml present, got {:?}",
        result.ok().map(|s| s.authorities.len())
    );

    match prev_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
}

// ── Item 8: dev fixture unavailable without explicit dev mode ──────────────
#[tokio::test]
async fn service_refuses_to_start_without_explicit_dev_dirauth_env() {
    let _guard = ENV_MUTEX.lock().unwrap();
    std::env::remove_var(DEV_DIRAUTH_ENV);

    let f1 = write_temp_descriptor(NodeRole::Guard, "203.0.113.39:9009");
    let config = DevConsensusServiceConfig {
        bind: "127.0.0.1:0".to_string(),
        relay_descriptor_paths: vec![f1.path().to_path_buf()],
    };
    let result = start(config).await;
    assert!(
        matches!(result, Err(DevConsensusServiceError::DevDirauthNotEnabled)),
        "the service must refuse to start at all without an explicit \
         ZERO_DEV_DIRAUTH=1 opt-in, even though this whole binary was built \
         with --features dev-fixtures — the compile-time feature alone must \
         never be enough"
    );
}
