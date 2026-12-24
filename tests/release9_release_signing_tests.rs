//! Release 9 — Phase R9-5 — Release signing tests.

use zero_protocol::release_signing::{build_manifest_from_bytes, sha256_bytes};
use zero_protocol::release_signing::{verify_release, ReleaseManifest};

fn make_signing_key() -> ed25519_dalek::SigningKey {
    use rand::rngs::OsRng;
    ed25519_dalek::SigningKey::generate(&mut OsRng)
}

// ---------------------------------------------------------------------------
// sha256_bytes
// ---------------------------------------------------------------------------

#[test]
fn sha256_bytes_is_64_hex_chars() {
    let hash = sha256_bytes(b"hello world");
    assert_eq!(hash.len(), 64, "SHA-256 hex must be 64 chars");
    hex::decode(&hash).expect("must be valid hex");
}

#[test]
fn sha256_bytes_deterministic() {
    let h1 = sha256_bytes(b"deterministic");
    let h2 = sha256_bytes(b"deterministic");
    assert_eq!(h1, h2);
}

#[test]
fn sha256_bytes_different_inputs_produce_different_hashes() {
    let h1 = sha256_bytes(b"input-a");
    let h2 = sha256_bytes(b"input-b");
    assert_ne!(h1, h2);
}

#[test]
fn sha256_bytes_known_value() {
    // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    let hash = sha256_bytes(b"");
    assert_eq!(
        hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

// ---------------------------------------------------------------------------
// ReleaseManifest creation
// ---------------------------------------------------------------------------

#[test]
fn manifest_new_sets_version() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("1.2.3", pk);
    assert_eq!(m.version, "1.2.3");
}

#[test]
fn manifest_new_sets_signer_pk() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("0.1.0", pk);
    assert_eq!(m.signer_pk, hex::encode(pk));
    assert_eq!(m.signer_pk.len(), 64);
}

#[test]
fn manifest_new_sets_timestamp() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("0.1.0", pk);
    assert!(m.timestamp > 0, "Timestamp must be a nonzero unix time");
}

#[test]
fn manifest_add_file() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let mut m = ReleaseManifest::new("1.0.0", pk);
    m.add_file("zero", "abc123");
    assert_eq!(m.files.get("zero"), Some(&"abc123".to_string()));
}

// ---------------------------------------------------------------------------
// canonical_bytes determinism
// ---------------------------------------------------------------------------

#[test]
fn canonical_bytes_deterministic() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let mut m = ReleaseManifest::new("1.0.0", pk);
    m.files.insert("file-a".to_string(), "hash-a".to_string());
    m.files.insert("file-b".to_string(), "hash-b".to_string());

    let b1 = m.canonical_bytes();
    let b2 = m.canonical_bytes();
    assert_eq!(b1, b2, "canonical_bytes must be deterministic");
}

#[test]
fn canonical_bytes_includes_version() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("2.5.0", pk);
    let bytes = m.canonical_bytes();
    assert!(
        bytes.windows(5).any(|w| w == b"2.5.0"),
        "canonical_bytes must include version"
    );
}

#[test]
fn canonical_bytes_includes_domain_prefix() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("1.0.0", pk);
    let bytes = m.canonical_bytes();
    assert!(
        bytes.starts_with(b"zero-release-v1\x00"),
        "canonical_bytes must start with domain separator"
    );
}

// ---------------------------------------------------------------------------
// Sign + verify round-trip
// ---------------------------------------------------------------------------

#[test]
fn sign_verify_roundtrip_empty_files() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("1.0.0", pk);
    let sig = m.sign(&sk);
    assert!(m.verify(&sig), "Signature over empty manifest must verify");
}

#[test]
fn sign_verify_roundtrip_with_files() {
    let (manifest, sig) = build_manifest_from_bytes(
        "0.9.0",
        &[("zero", b"binary-content"), ("zero.sha256", b"hash-file")],
        &make_signing_key(),
    );
    assert!(
        manifest.verify(&sig),
        "Signature over files manifest must verify"
    );
}

#[test]
fn tampered_signature_fails_verify() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("1.0.0", pk);
    let mut sig = m.sign(&sk);
    // Flip a byte in the signature
    sig[0] ^= 0xFF;
    assert!(!m.verify(&sig), "Tampered signature must fail verification");
}

#[test]
fn tampered_manifest_version_fails_verify() {
    let sk = make_signing_key();
    let pk = sk.verifying_key().to_bytes();
    let m = ReleaseManifest::new("1.0.0", pk);
    let sig = m.sign(&sk);

    // Build a new manifest with a different version but same key
    let mut tampered = ReleaseManifest::new("9.9.9", pk);
    tampered.timestamp = m.timestamp; // Keep same timestamp for this test
    assert!(
        !tampered.verify(&sig),
        "Signature over v1.0.0 must not verify a v9.9.9 manifest"
    );
}

#[test]
fn wrong_key_fails_verify() {
    let sk1 = make_signing_key();
    let sk2 = make_signing_key();

    let pk1 = sk1.verifying_key().to_bytes();
    let m = ReleaseManifest::new("1.0.0", pk1);
    let sig = m.sign(&sk2); // signed with sk2 but signer_pk is pk1

    assert!(
        !m.verify(&sig),
        "Signature from wrong key must fail verification"
    );
}

// ---------------------------------------------------------------------------
// build_manifest_from_bytes
// ---------------------------------------------------------------------------

#[test]
fn build_manifest_from_bytes_produces_correct_file_count() {
    let sk = make_signing_key();
    let (manifest, _sig) = build_manifest_from_bytes(
        "1.0.0",
        &[("a.bin", b"aaa"), ("b.bin", b"bbb"), ("c.bin", b"ccc")],
        &sk,
    );
    assert_eq!(manifest.files.len(), 3);
}

#[test]
fn build_manifest_from_bytes_hashes_are_sha256() {
    let sk = make_signing_key();
    let data = b"test data";
    let expected_hash = sha256_bytes(data);
    let (manifest, _sig) = build_manifest_from_bytes("1.0.0", &[("test.bin", data)], &sk);
    assert_eq!(
        manifest.files.get("test.bin"),
        Some(&expected_hash),
        "File hash must match sha256_bytes output"
    );
}

// ---------------------------------------------------------------------------
// save_release + verify_release (disk round-trip)
// ---------------------------------------------------------------------------

#[test]
fn save_and_verify_release_on_disk() {
    use zero_protocol::release_signing::save_release;

    let sk = make_signing_key();
    let (manifest, sig) =
        build_manifest_from_bytes("0.1.0-test", &[("zero", b"mock-binary-content")], &sk);

    // Write to a temp directory
    let tmp = std::env::temp_dir().join(format!(
        "zero-release-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).expect("create temp dir");

    save_release(&manifest, &sig, &tmp).expect("save_release must succeed");

    let verified = verify_release(&tmp).expect("verify_release must succeed");
    assert_eq!(verified.version, "0.1.0-test");
    assert_eq!(verified.files.len(), 1);
    assert!(verified.files.contains_key("zero"));

    // Cleanup
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn verify_release_fails_on_tampered_json() {
    use zero_protocol::release_signing::save_release;

    let sk = make_signing_key();
    let (manifest, sig) = build_manifest_from_bytes("0.1.0-tamper", &[], &sk);

    let tmp = std::env::temp_dir().join(format!(
        "zero-release-tamper-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).expect("create temp dir");
    save_release(&manifest, &sig, &tmp).expect("save must succeed");

    // Tamper with release.json (overwrite with a modified version)
    let json_path = tmp.join("release.json");
    let original = std::fs::read_to_string(&json_path).unwrap();
    let tampered = original.replace("0.1.0-tamper", "9.9.9-EVIL");
    std::fs::write(&json_path, tampered).unwrap();

    let result = verify_release(&tmp);
    assert!(
        result.is_err(),
        "verify_release must fail when manifest is tampered"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
