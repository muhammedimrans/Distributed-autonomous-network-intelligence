//! Release 9 — Phase R9-1 — RustCrypto migration verification tests.
//!
//! Verifies that all crypto primitives used by Zero Protocol are provided by
//! RustCrypto crates (no sodiumoxide). Checks functional correctness of each
//! primitive that replaced a sodiumoxide equivalent.

use zero_protocol::crypto;

// ---------------------------------------------------------------------------
// Test 1: Ed25519 sign + verify round-trip
// ---------------------------------------------------------------------------

#[test]
fn ed25519_sign_verify_roundtrip() {
    use ed25519_dalek::{Signer, SigningKey, Verifier};
    let mut rng = rand::thread_rng();
    let sk = SigningKey::generate(&mut rng);
    let vk = sk.verifying_key();
    let msg = b"zero-protocol-test-message-release9";
    let sig = sk.sign(msg);
    assert!(
        vk.verify(msg, &sig).is_ok(),
        "Ed25519 verify must succeed for valid signature"
    );
    // Tampered message must fail
    let mut bad_msg = msg.to_vec();
    bad_msg[0] ^= 0xFF;
    assert!(
        vk.verify(&bad_msg, &sig).is_err(),
        "Ed25519 verify must fail for tampered message"
    );
}

// ---------------------------------------------------------------------------
// Test 2: X25519 key exchange produces matching shared secret
// ---------------------------------------------------------------------------

#[test]
fn x25519_ecdh_produces_shared_secret() {
    use rand::rngs::OsRng;
    use x25519_dalek::{PublicKey, StaticSecret};

    let alice_sk = StaticSecret::random_from_rng(OsRng);
    let alice_pk = PublicKey::from(&alice_sk);

    let bob_sk = StaticSecret::random_from_rng(OsRng);
    let bob_pk = PublicKey::from(&bob_sk);

    let alice_shared = alice_sk.diffie_hellman(&bob_pk);
    let bob_shared = bob_sk.diffie_hellman(&alice_pk);

    assert_eq!(
        alice_shared.as_bytes(),
        bob_shared.as_bytes(),
        "X25519 ECDH must produce the same shared secret on both sides"
    );
    // Ensure it's not the zero key
    assert_ne!(
        alice_shared.as_bytes(),
        &[0u8; 32],
        "X25519 shared secret must not be the zero key"
    );
}

// ---------------------------------------------------------------------------
// Test 3: ChaCha20-Poly1305 encrypt + decrypt round-trip
// ---------------------------------------------------------------------------

#[test]
fn chacha20poly1305_encrypt_decrypt() {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };

    let key = Key::from_slice(&[0x42u8; 32]);
    let cipher = XChaCha20Poly1305::new(key);
    let nonce = XNonce::from_slice(&[0x24u8; 24]);
    let plaintext = b"release-9-chacha20-test";

    let ciphertext = cipher.encrypt(nonce, plaintext.as_ref()).expect("encrypt");
    let decrypted = cipher.decrypt(nonce, ciphertext.as_ref()).expect("decrypt");

    assert_eq!(
        decrypted, plaintext,
        "Decrypted plaintext must match original"
    );
    assert_ne!(
        ciphertext, plaintext,
        "Ciphertext must differ from plaintext"
    );
    assert!(
        ciphertext.len() > plaintext.len(),
        "AEAD ciphertext includes 16-byte Poly1305 tag"
    );
}

// ---------------------------------------------------------------------------
// Test 4: BLAKE2b produces deterministic output
// ---------------------------------------------------------------------------

#[test]
fn blake2b_deterministic() {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };

    let input = b"zero-protocol-deterministic-test";
    let mut h1 = Blake2bVar::new(32).unwrap();
    h1.update(input);
    let mut out1 = [0u8; 32];
    h1.finalize_variable(&mut out1).unwrap();

    let mut h2 = Blake2bVar::new(32).unwrap();
    h2.update(input);
    let mut out2 = [0u8; 32];
    h2.finalize_variable(&mut out2).unwrap();

    assert_eq!(out1, out2, "BLAKE2b must be deterministic");
    assert_ne!(out1, [0u8; 32], "BLAKE2b output must not be all-zero");
}

// ---------------------------------------------------------------------------
// Test 5: No sodiumoxide dependency
// ---------------------------------------------------------------------------

#[test]
fn no_sodiumoxide_dependency() {
    let cargo_toml = include_str!("../Cargo.toml");
    assert!(
        !cargo_toml.contains("sodiumoxide"),
        "sodiumoxide must not be a dependency — it was removed in Release 9"
    );
}

// ---------------------------------------------------------------------------
// Test 6: No sodiumoxide in source files
// ---------------------------------------------------------------------------

#[test]
fn no_sodiumoxide_in_source() {
    // Check a sample of key source files for sodiumoxide imports
    let files = [
        include_str!("../src/crypto.rs"),
        include_str!("../src/legacy/sphinx.rs"),
        include_str!("../src/lib.rs"),
    ];
    for contents in &files {
        assert!(
            !contents.contains("sodiumoxide"),
            "Source file must not reference sodiumoxide"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 7: crypto module is accessible and generate_keypair works
// ---------------------------------------------------------------------------

#[test]
fn crypto_generate_keypair_works() {
    let (pk, sk) = crypto::generate_keypair();
    assert_ne!(pk, [0u8; 32], "Public key must not be zero");
    assert_ne!(sk, [0u8; 32], "Secret key must not be zero");
    assert_ne!(pk, sk, "Public and secret keys must differ");
}

// ---------------------------------------------------------------------------
// Test 8: Session key derivation is symmetric (crypto::client_session /
//          crypto::server_session agree on circuit key)
// ---------------------------------------------------------------------------

#[test]
fn crypto_session_keys_agree() {
    let (client_pk, client_sk) = crypto::generate_keypair();
    let (server_pk, server_sk) = crypto::generate_keypair();

    let client_keys = crypto::client_session(&client_pk, &client_sk, &server_pk).unwrap();
    let server_keys = crypto::server_session(&server_pk, &server_sk, &client_pk).unwrap();

    assert_eq!(
        client_keys.circuit_key, server_keys.circuit_key,
        "Client and server must derive the same circuit key"
    );
    assert_eq!(
        client_keys.transport_send, server_keys.transport_recv,
        "Client tx must equal server rx"
    );
    assert_eq!(
        client_keys.transport_recv, server_keys.transport_send,
        "Client rx must equal server tx"
    );
}

// ---------------------------------------------------------------------------
// Test 9: Argon2id is accessible (confirms argon2 crate is present)
// ---------------------------------------------------------------------------

#[test]
fn argon2_accessible() {
    use argon2::{Algorithm, Argon2, Params, Version};
    // Use minimum params so the test is fast
    let params = Params::new(1024, 1, 1, Some(32)).expect("valid Argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = b"testsalt12345678";
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(b"password", salt, &mut out)
        .expect("Argon2id hash must succeed");
    assert_ne!(out, [0u8; 32], "Argon2id output must not be all-zero");
}

// ---------------------------------------------------------------------------
// Test 10: subtle constant-time eq works correctly
// ---------------------------------------------------------------------------

#[test]
fn subtle_constant_time_eq() {
    use subtle::ConstantTimeEq;
    let a = [0x42u8; 32];
    let b = [0x42u8; 32];
    let c = [0x43u8; 32];
    assert!(bool::from(a.ct_eq(&b)), "Identical slices must be equal");
    assert!(
        !bool::from(a.ct_eq(&c)),
        "Different slices must not be equal"
    );
}
