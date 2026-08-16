//! Phase B key protection integration tests.
//!
//! Covers: Argon2id roundtrip, DPAPI roundtrip (Windows only),
//! plaintext migration detection, restart behaviour, incorrect passphrase.

use zero_protocol::key_protect;

// ── Argon2id roundtrip ────────────────────────────────────────────────────────

#[test]
fn argon2id_roundtrip_ed25519_seed() {
    let key_hex = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
    let passphrase = b"correct horse battery staple";
    let blob = key_protect::encrypt_argon2(key_hex, passphrase);
    let decrypted = key_protect::decrypt_argon2(&blob, passphrase)
        .expect("Argon2id decrypt must succeed with correct passphrase");
    assert_eq!(&decrypted, key_hex);
}

#[test]
fn argon2id_roundtrip_x25519_pair() {
    let content = b"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20:\
                    a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    let passphrase = b"x25519 test passphrase";
    let blob = key_protect::encrypt_argon2(content, passphrase);
    let decrypted = key_protect::decrypt_argon2(&blob, passphrase).expect("decrypt x25519 pair");
    assert_eq!(&decrypted, content);
}

#[test]
fn argon2id_roundtrip_binary_tls_key() {
    // Simulate raw DER private key bytes (binary, not text)
    let key_der: Vec<u8> = (0u8..=255).collect();
    let passphrase = b"tls key passphrase";
    let blob = key_protect::encrypt_argon2(&key_der, passphrase);
    let decrypted = key_protect::decrypt_argon2(&blob, passphrase).expect("decrypt binary DER");
    assert_eq!(decrypted, key_der);
}

// ── Incorrect passphrase ──────────────────────────────────────────────────────

#[test]
fn incorrect_passphrase_returns_none() {
    let data = b"private key material must not leak";
    let blob = key_protect::encrypt_argon2(data, b"correct passphrase");
    let result = key_protect::decrypt_argon2(&blob, b"wrong passphrase");
    assert!(
        result.is_none(),
        "decrypt_argon2 must return None for wrong passphrase"
    );
}

#[test]
fn empty_passphrase_does_not_decrypt_nonempty_passphrase_blob() {
    let data = b"key";
    let blob = key_protect::encrypt_argon2(data, b"real pass");
    assert!(key_protect::decrypt_argon2(&blob, b"").is_none());
}

// ── Plaintext detection and migration ────────────────────────────────────────

#[test]
fn plaintext_hex_not_detected_as_protected() {
    let hex_seed = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
    assert!(
        !key_protect::is_protected(hex_seed),
        "plaintext hex seed must not look protected"
    );
}

#[test]
fn plaintext_pk_sk_pair_not_detected_as_protected() {
    let pair = b"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20:\
                  a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    assert!(!key_protect::is_protected(pair));
}

#[test]
fn plaintext_to_protected_migration_path() {
    // Simulate exactly what node.rs does on first load of a legacy plaintext key
    let plaintext_key = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";

    // Step 1: file is plaintext → is_protected returns false
    assert!(!key_protect::is_protected(plaintext_key));

    // Step 2: wrap with Argon2id (migration)
    let passphrase = b"migration passphrase";
    let protected = key_protect::encrypt_argon2(plaintext_key, passphrase);
    assert!(
        key_protect::is_protected(&protected),
        "after migration the blob must carry the ZKP header"
    );

    // Step 3: simulate restart — is_protected → true → decrypt
    let loaded =
        key_protect::decrypt_argon2(&protected, passphrase).expect("must decrypt after migration");
    assert_eq!(&loaded, plaintext_key, "key content must survive migration");
}

// ── Restart behaviour ─────────────────────────────────────────────────────────

#[test]
fn restart_protected_blob_loads_same_content() {
    let original = b"node_ed25519_seed_64hex_chars_here_aaaaaaaaaaaaaaaaaaaaaaaaaaaa0000";
    let passphrase = b"stable passphrase";

    // First startup: encrypt and write
    let blob_v1 = key_protect::encrypt_argon2(original, passphrase);
    assert!(key_protect::is_protected(&blob_v1));

    // Restart: read blob, decrypt
    let after_restart =
        key_protect::decrypt_argon2(&blob_v1, passphrase).expect("key must load after restart");
    assert_eq!(&after_restart, original);

    // Second restart: re-protect (fresh salt) and load again
    let blob_v2 = key_protect::encrypt_argon2(&after_restart, passphrase);
    assert_ne!(blob_v1, blob_v2, "each protect call uses a fresh salt");
    let after_restart2 =
        key_protect::decrypt_argon2(&blob_v2, passphrase).expect("key must load on second restart");
    assert_eq!(
        &after_restart2, original,
        "key identity preserved across restarts"
    );
}

// ── Blob integrity ────────────────────────────────────────────────────────────

#[test]
fn tampered_blob_returns_none() {
    let mut blob = key_protect::encrypt_argon2(b"important key", b"pass");
    *blob.last_mut().unwrap() ^= 0xFF;
    assert!(key_protect::decrypt_argon2(&blob, b"pass").is_none());
}

#[test]
fn short_blob_returns_none() {
    let blob = key_protect::encrypt_argon2(b"key", b"pass");
    assert!(key_protect::decrypt_argon2(&blob[..40], b"pass").is_none());
}

#[test]
fn is_protected_detects_magic_header() {
    let blob = key_protect::encrypt_argon2(b"data", b"pass");
    assert!(key_protect::is_protected(&blob));
    // Starts with ZKP\x01
    assert_eq!(&blob[..4], b"ZKP\x01");
    // Method byte
    assert_eq!(blob[4], key_protect::METHOD_ARGON2);
}

// ── DPAPI roundtrip (Windows only) ────────────────────────────────────────────

#[test]
#[cfg(target_os = "windows")]
fn dpapi_roundtrip_ed25519_seed() {
    let key_hex = b"a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9";
    let blob = key_protect::encrypt_dpapi(key_hex).expect("DPAPI must be available on Windows");
    assert!(key_protect::is_protected(&blob));
    assert_eq!(blob[4], key_protect::METHOD_DPAPI);
    let decrypted = key_protect::decrypt_dpapi(&blob).expect("DPAPI decrypt must succeed");
    assert_eq!(&decrypted, key_hex);
}

#[test]
#[cfg(target_os = "windows")]
fn dpapi_roundtrip_x25519_pair() {
    let content = b"pk_hexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhex0000:\
                    sk_hexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhexhex0000";
    let blob = key_protect::encrypt_dpapi(content).expect("DPAPI encrypt x25519");
    let decrypted = key_protect::decrypt_dpapi(&blob).expect("DPAPI decrypt x25519");
    assert_eq!(&decrypted, content);
}

#[test]
#[cfg(target_os = "windows")]
fn dpapi_roundtrip_binary_der() {
    let key_der: Vec<u8> = (0u8..=127).collect();
    let blob = key_protect::encrypt_dpapi(&key_der).expect("DPAPI encrypt DER");
    let decrypted = key_protect::decrypt_dpapi(&blob).expect("DPAPI decrypt DER");
    assert_eq!(decrypted, key_der);
}

#[test]
#[cfg(target_os = "windows")]
fn dpapi_protect_unprotect_via_dispatch_api() {
    // protect() on Windows always uses DPAPI (no passphrase env var required)
    let plaintext = b"dispatch api windows test";
    let blob = key_protect::protect(plaintext).expect("protect() must succeed on Windows");
    assert_eq!(blob[4], key_protect::METHOD_DPAPI);
    let loaded = key_protect::unprotect(&blob).expect("unprotect() must succeed on Windows");
    assert_eq!(&loaded, plaintext);
}

#[test]
#[cfg(target_os = "windows")]
fn dpapi_wrong_blob_returns_none() {
    // Craft a blob with DPAPI method byte but garbage payload
    let mut garbage = b"ZKP\x01\x02".to_vec();
    garbage.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(key_protect::decrypt_dpapi(&garbage).is_none());
}
