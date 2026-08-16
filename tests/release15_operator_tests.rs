//! Release 15 — Operator readiness test suite (25 tests).
//!
//! Tests cover: ReleaseChannel, ChannelManifest, binary SHA-256 verification,
//! channel set/get, encrypted backup round-trip, recovery workflow, extended doctor.

use zero_protocol::node_ops::{
    compute_readiness_score, decrypt_backup_json, encrypt_backup_json, run_doctor, run_recovery,
    CheckStatus, DoctorCheck, RecoveryReport, RecoveryStatus, RecoveryStep,
};
use zero_protocol::release_manager::{
    get_channel, set_channel, verify_binary_sha256, ChannelManifest, ReleaseChannel,
};

// ── ReleaseChannel tests ──────────────────────────────────────────────────────

#[test]
fn r15_channel_enum_roundtrip() {
    for (s, expected) in &[
        ("stable", ReleaseChannel::Stable),
        ("beta", ReleaseChannel::Beta),
        ("dev", ReleaseChannel::Dev),
    ] {
        let ch = ReleaseChannel::from_str(s).expect("valid channel string");
        assert_eq!(&ch, expected, "channel mismatch for '{}'", s);
        assert_eq!(ch.as_str(), *s, "as_str mismatch for {:?}", expected);
    }
    assert!(
        ReleaseChannel::from_str("unknown").is_none(),
        "unknown channel must return None"
    );
}

// ── ChannelManifest tests ─────────────────────────────────────────────────────

fn sample_manifest() -> ChannelManifest {
    ChannelManifest {
        version: "1.2.3".to_string(),
        channel: "stable".to_string(),
        sha256: "abc123".to_string(),
        signature: "00".to_string(),
        url: "https://releases.zero.network/stable/zero".to_string(),
    }
}

#[test]
fn r15_channel_manifest_canonical_bytes_deterministic() {
    let m = sample_manifest();
    let b1 = m.canonical_bytes();
    let b2 = m.canonical_bytes();
    assert_eq!(b1, b2, "canonical_bytes must be deterministic");
}

#[test]
fn r15_channel_manifest_sign_and_verify() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();

    let mut m = sample_manifest();
    m.signature = m.sign(&sk);

    assert!(m.verify_signature(&vk), "signature verification must pass");
}

#[test]
fn r15_channel_manifest_wrong_key_rejects() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    let sk = SigningKey::generate(&mut OsRng);
    let wrong_sk = SigningKey::generate(&mut OsRng);
    let wrong_vk = wrong_sk.verifying_key();

    let mut m = sample_manifest();
    m.signature = m.sign(&sk);

    assert!(
        !m.verify_signature(&wrong_vk),
        "wrong key must fail verification"
    );
}

#[test]
fn r15_channel_manifest_tampered_version_fails() {
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();

    let mut m = sample_manifest();
    m.signature = m.sign(&sk);

    // Tamper the version
    m.version = "9.9.9".to_string();

    assert!(
        !m.verify_signature(&vk),
        "tampered version must fail verification"
    );
}

// ── SHA-256 verification tests ────────────────────────────────────────────────

#[test]
fn r15_verify_binary_sha256_correct() {
    use sha2::{Digest, Sha256};
    let data = b"hello";
    let expected = hex::encode(Sha256::digest(data));
    assert!(
        verify_binary_sha256(data, &expected),
        "correct hash must verify"
    );
}

#[test]
fn r15_verify_binary_sha256_wrong_hash() {
    assert!(
        !verify_binary_sha256(b"hello", "deadbeef00000000"),
        "wrong hash must fail"
    );
}

#[test]
fn r15_verify_binary_sha256_empty() {
    use sha2::{Digest, Sha256};
    let expected = hex::encode(Sha256::digest(b""));
    assert!(
        verify_binary_sha256(b"", &expected),
        "empty input sha256 must verify"
    );
}

// ── Channel set/get tests ─────────────────────────────────────────────────────
//
// These tests write to ~/.zero_protocol/release.toml. A process-wide mutex
// prevents parallel tests from racing on the same file.

static CHANNEL_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn r15_set_and_get_channel_stable() {
    let _guard = CHANNEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    set_channel(&ReleaseChannel::Stable).expect("set_channel stable");
    let ch = get_channel();
    assert_eq!(
        ch,
        ReleaseChannel::Stable,
        "channel must be Stable after set"
    );
}

#[test]
fn r15_set_and_get_channel_beta() {
    let _guard = CHANNEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    set_channel(&ReleaseChannel::Beta).expect("set_channel beta");
    let ch = get_channel();
    assert_eq!(ch, ReleaseChannel::Beta, "channel must be Beta after set");
    // Reset to stable so other tests are not affected
    let _ = set_channel(&ReleaseChannel::Stable);
}

#[test]
fn r15_set_and_get_channel_dev() {
    let _guard = CHANNEL_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    set_channel(&ReleaseChannel::Dev).expect("set_channel dev");
    let ch = get_channel();
    assert_eq!(ch, ReleaseChannel::Dev, "channel must be Dev after set");
    // Reset to stable
    let _ = set_channel(&ReleaseChannel::Stable);
}

// ── Encrypted backup tests ────────────────────────────────────────────────────

#[test]
fn r15_encrypt_decrypt_roundtrip() {
    let plaintext = b"hello encrypted world";
    let password = "test_password_r15";
    let encrypted = encrypt_backup_json(plaintext, password).expect("encryption must succeed");
    let decrypted = decrypt_backup_json(&encrypted, password).expect("decryption must succeed");
    assert_eq!(
        decrypted, plaintext,
        "decrypt(encrypt(data)) must equal data"
    );
}

#[test]
fn r15_wrong_password_decryption_fails() {
    let plaintext = b"secret data";
    let encrypted =
        encrypt_backup_json(plaintext, "correct_password").expect("encryption must succeed");
    let result = decrypt_backup_json(&encrypted, "wrong_password");
    assert!(result.is_err(), "wrong password must return Err");
}

#[test]
fn r15_encrypted_backup_format_structure() {
    let encrypted = encrypt_backup_json(b"test", "pw").expect("encryption must succeed");
    let json: serde_json::Value =
        serde_json::from_str(&encrypted).expect("output must be valid JSON");
    assert!(
        json.get("version").is_some(),
        "output must have 'version' field"
    );
    assert!(json.get("salt").is_some(), "output must have 'salt' field");
    assert!(
        json.get("nonce").is_some(),
        "output must have 'nonce' field"
    );
    assert!(
        json.get("ciphertext").is_some(),
        "output must have 'ciphertext' field"
    );
}

#[test]
fn r15_encrypted_backup_version_is_one() {
    let encrypted = encrypt_backup_json(b"test", "pw").expect("encryption must succeed");
    let json: serde_json::Value = serde_json::from_str(&encrypted).unwrap();
    assert_eq!(
        json["version"].as_u64().unwrap_or(0),
        1,
        "EncryptedBackup.version must be 1"
    );
}

#[test]
fn r15_decrypt_invalid_json_fails() {
    let result = decrypt_backup_json("this is not json at all", "password");
    assert!(result.is_err(), "invalid JSON must return Err");
}

#[test]
fn r15_decrypt_wrong_nonce_size_fails() {
    // Build a JSON with a nonce that decodes to < 24 bytes
    let json = serde_json::json!({
        "version": 1,
        "salt": hex::encode([0u8; 32]),
        "nonce": hex::encode([0u8; 8]),  // only 8 bytes — must fail
        "ciphertext": hex::encode([0u8; 16]),
    });
    let result = decrypt_backup_json(&json.to_string(), "password");
    assert!(result.is_err(), "wrong nonce size must return Err");
}

// ── Recovery workflow tests ───────────────────────────────────────────────────

#[test]
fn r15_run_recovery_nonexistent_path_fails() {
    let path = std::path::Path::new("/tmp/does_not_exist_zp_r15_test.json");
    let report = run_recovery(path, None);
    assert!(!report.passed(), "recovery from nonexistent path must fail");
    assert_eq!(report.steps[0].name, "Restore");
    assert_eq!(report.steps[0].status, RecoveryStatus::Fail);
}

#[test]
fn r15_recovery_report_passed_all_pass() {
    let report = RecoveryReport {
        steps: vec![
            RecoveryStep {
                name: "A".to_string(),
                status: RecoveryStatus::Pass,
                detail: "ok".to_string(),
            },
            RecoveryStep {
                name: "B".to_string(),
                status: RecoveryStatus::Pass,
                detail: "ok".to_string(),
            },
        ],
    };
    assert!(report.passed(), "all-Pass steps must return passed=true");
}

#[test]
fn r15_recovery_report_passed_any_fail() {
    let report = RecoveryReport {
        steps: vec![
            RecoveryStep {
                name: "A".to_string(),
                status: RecoveryStatus::Pass,
                detail: "ok".to_string(),
            },
            RecoveryStep {
                name: "B".to_string(),
                status: RecoveryStatus::Fail,
                detail: "broken".to_string(),
            },
        ],
    };
    assert!(!report.passed(), "any Fail must return passed=false");
}

#[test]
fn r15_recovery_report_passed_warn_only() {
    let report = RecoveryReport {
        steps: vec![
            RecoveryStep {
                name: "A".to_string(),
                status: RecoveryStatus::Warn,
                detail: "meh".to_string(),
            },
            RecoveryStep {
                name: "B".to_string(),
                status: RecoveryStatus::Warn,
                detail: "meh".to_string(),
            },
        ],
    };
    assert!(report.passed(), "all-Warn steps must return passed=true");
}

// ── Extended doctor tests ─────────────────────────────────────────────────────

#[test]
fn r15_doctor_returns_fourteen_checks() {
    let checks = run_doctor();
    assert_eq!(checks.len(), 17, "doctor must return exactly 17 checks");
}

#[test]
fn r15_doctor_has_pq_routing_check() {
    let checks = run_doctor();
    let pq = checks
        .iter()
        .find(|c| c.name == "PQ Routing")
        .expect("must have a 'PQ Routing' check");
    assert_eq!(
        pq.status,
        CheckStatus::Pass,
        "PQ Routing must always be PASS"
    );
}

// ── Readiness score tests ─────────────────────────────────────────────────────

#[test]
fn r15_compute_readiness_score_all_pass() {
    let checks: Vec<DoctorCheck> = (0..14)
        .map(|i| DoctorCheck::pass(format!("Check{}", i), "ok"))
        .collect();
    let score = compute_readiness_score(&checks);
    assert_eq!(score, 100, "14 PASS checks must score 100");
}

#[test]
fn r15_compute_readiness_score_with_fails() {
    // 7 PASS = 70 points, 7 FAIL = 0 points → total 70 / 140 max = 50%
    let mut checks: Vec<DoctorCheck> = (0..7)
        .map(|i| DoctorCheck::pass(format!("Pass{}", i), "ok"))
        .collect();
    checks.extend((0..7).map(|i| DoctorCheck::fail(format!("Fail{}", i), "broken")));
    let score = compute_readiness_score(&checks);
    assert_eq!(score, 50, "half pass half fail must score 50");
}
