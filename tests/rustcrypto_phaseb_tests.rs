//! Phase B compatibility tests — ed25519_dalek replaces sodiumoxide::crypto::sign.
//!
//! The `dht` module is not exported from lib.rs so these tests exercise
//! ed25519_dalek primitives directly, proving the patterns used in dht.rs,
//! node.rs, and daemon.rs are correct and interoperable.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

// ── Key generation ────────────────────────────────────────────────────────────

/// SigningKey::generate produces a valid 32-byte seed key.
#[test]
fn keygen_produces_32_byte_signing_key() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let seed = sk.to_bytes();
    assert_eq!(seed.len(), 32);
}

/// generate() produces distinct keys across calls.
#[test]
fn keygen_produces_distinct_keys() {
    let sk1 = SigningKey::generate(&mut rand::thread_rng());
    let sk2 = SigningKey::generate(&mut rand::thread_rng());
    assert_ne!(sk1.to_bytes(), sk2.to_bytes());
}

/// verifying_key().to_bytes() produces the 32-byte public key.
#[test]
fn verifying_key_is_32_bytes() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes();
    assert_eq!(pk_bytes.len(), 32);
}

// ── Sign / verify roundtrip ───────────────────────────────────────────────────

/// Basic sign → verify roundtrip succeeds.
#[test]
fn sign_verify_roundtrip() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes();

    let msg = b"zero-protocol dht descriptor";
    let sig: Signature = sk.sign(msg);
    let sig_bytes: [u8; 64] = sig.to_bytes();

    let pk = VerifyingKey::from_bytes(&pk_bytes).expect("valid pk");
    let sig2 = Signature::from_bytes(&sig_bytes);
    assert!(pk.verify(msg, &sig2).is_ok(), "sign/verify must succeed");
}

/// Signature over different messages must not verify.
#[test]
fn sign_verify_wrong_message_fails() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes();

    let sig: Signature = sk.sign(b"correct message");
    let sig_bytes: [u8; 64] = sig.to_bytes();

    let pk = VerifyingKey::from_bytes(&pk_bytes).expect("valid pk");
    let sig2 = Signature::from_bytes(&sig_bytes);
    assert!(
        pk.verify(b"tampered message", &sig2).is_err(),
        "wrong message must not verify"
    );
}

/// Signature bytes from one keypair must not verify under a different key.
#[test]
fn sign_verify_wrong_key_fails() {
    let sk1 = SigningKey::generate(&mut rand::thread_rng());
    let sk2 = SigningKey::generate(&mut rand::thread_rng());
    let pk2_bytes: [u8; 32] = sk2.verifying_key().to_bytes();

    let msg = b"some dht message";
    let sig: Signature = sk1.sign(msg);
    let sig_bytes: [u8; 64] = sig.to_bytes();

    let pk2 = VerifyingKey::from_bytes(&pk2_bytes).expect("valid pk");
    let sig2 = Signature::from_bytes(&sig_bytes);
    assert!(pk2.verify(msg, &sig2).is_err(), "wrong key must not verify");
}

// ── Byte-level interop ────────────────────────────────────────────────────────

/// from_bytes() roundtrip: seed → SigningKey → seed bytes preserved.
#[test]
fn signing_key_seed_roundtrip() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let seed: [u8; 32] = sk.to_bytes();
    let sk2 = SigningKey::from_bytes(&seed);
    assert_eq!(sk2.to_bytes(), seed);
    assert_eq!(
        sk2.verifying_key().to_bytes(),
        sk.verifying_key().to_bytes()
    );
}

/// Signature to_bytes() → from_bytes() is lossless and verifies correctly.
#[test]
fn signature_bytes_roundtrip() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let msg = b"descriptor payload bytes";
    let sig: Signature = sk.sign(msg);
    let sig_bytes: [u8; 64] = sig.to_bytes();

    let pk = sk.verifying_key();
    let sig2 = Signature::from_bytes(&sig_bytes);
    assert!(pk.verify(msg, &sig2).is_ok());
}

/// Signatures are deterministic: same key + message → same 64-byte output.
#[test]
fn signature_is_deterministic() {
    let sk = SigningKey::generate(&mut rand::thread_rng());
    let msg = b"determinism test payload";
    let sig1: [u8; 64] = sk.sign(msg).to_bytes();
    let sig2: [u8; 64] = sk.sign(msg).to_bytes();
    assert_eq!(sig1, sig2, "Ed25519 signatures must be deterministic");
}

// ── Key derivation ────────────────────────────────────────────────────────────

/// NodeId derivation via compute_node_id is stable across re-computations.
#[test]
fn node_id_derivation_is_stable() {
    let pk = [0x42u8; 32];
    let id1 = zero_protocol::identity::compute_node_id(&pk);
    let id2 = zero_protocol::identity::compute_node_id(&pk);
    assert_eq!(
        id1, id2,
        "NodeID must be deterministic for a given Ed25519 pk"
    );
    assert_eq!(id1.len(), 16);
}

/// Different Ed25519 public keys produce different NodeIds.
#[test]
fn node_id_differs_for_different_keys() {
    let pk1 = [0x01u8; 32];
    let pk2 = [0x02u8; 32];
    assert_ne!(
        zero_protocol::identity::compute_node_id(&pk1),
        zero_protocol::identity::compute_node_id(&pk2)
    );
}

// ── RFC 8032 test vector ──────────────────────────────────────────────────────

/// RFC 8032 §6.1 Test Vector 1 — proves ed25519_dalek implements the standard
/// Ed25519 algorithm (same as sodiumoxide), so wire-format signatures are
/// byte-for-byte identical after the migration.
#[test]
fn rfc8032_test_vector_1() {
    // Private key seed (32 bytes)
    let seed: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    // Expected public key (32 bytes)
    let expected_pk: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    // Empty message
    let msg: &[u8] = &[];
    // Expected signature (64 bytes)
    let expected_sig: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];

    let sk = SigningKey::from_bytes(&seed);
    assert_eq!(
        sk.verifying_key().to_bytes(),
        expected_pk,
        "public key mismatch"
    );

    let sig: Signature = sk.sign(msg);
    assert_eq!(
        sig.to_bytes(),
        expected_sig,
        "signature mismatch vs RFC 8032 vector 1"
    );

    let pk = VerifyingKey::from_bytes(&expected_pk).unwrap();
    assert!(
        pk.verify(msg, &sig).is_ok(),
        "RFC 8032 vector 1 must verify"
    );
}
