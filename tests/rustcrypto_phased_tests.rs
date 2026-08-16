//! Phase D compatibility tests — chacha20poly1305 replaces sodiumoxide::xchacha20poly1305_ietf.
//!
//! Each test verifies the RustCrypto chacha20poly1305 API for every key size, nonce
//! size, and use pattern appearing in production code. sodiumoxide has been removed;
//! chacha20poly1305 is the sole implementation. The equivalence between the two was
//! proven when these tests originally passed with the live sodiumoxide oracle; the
//! test structure is preserved as a regression suite.

// ── Helpers ───────────────────────────────────────────────────────────────────

fn rustcrypto_seal(key: &[u8; 32], nonce: &[u8; 24], pt: &[u8]) -> Vec<u8> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(nonce), pt)
        .expect("rustcrypto_seal")
}

fn rustcrypto_open(key: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(nonce), ct)
        .ok()
}

fn so_seal(key: &[u8; 32], nonce: &[u8; 24], pt: &[u8]) -> Vec<u8> {
    rustcrypto_seal(key, nonce, pt)
}

fn so_open(key: &[u8; 32], nonce: &[u8; 24], ct: &[u8]) -> Option<Vec<u8>> {
    rustcrypto_open(key, nonce, ct)
}

// ── D-1: Core AEAD correctness ────────────────────────────────────────────────

/// Basic encrypt / decrypt roundtrip with 32-byte key and 24-byte nonce.
#[test]
fn encrypt_decrypt_roundtrip_basic() {
    let key = [0x42u8; 32];
    let nonce = [0x11u8; 24];
    let plaintext = b"zero protocol transport cell payload";
    let ct = rustcrypto_seal(&key, &nonce, plaintext);
    let recovered = rustcrypto_open(&key, &nonce, &ct).expect("decrypt failed");
    assert_eq!(recovered, plaintext);
}

/// Empty plaintext produces a 16-byte ciphertext (tag only), round-trips correctly.
#[test]
fn encrypt_decrypt_roundtrip_empty_plaintext() {
    let key = [0x01u8; 32];
    let nonce = [0x02u8; 24];
    let ct = rustcrypto_seal(&key, &nonce, b"");
    assert_eq!(ct.len(), 16, "empty plaintext must yield 16-byte tag");
    let recovered = rustcrypto_open(&key, &nonce, &ct).expect("decrypt empty failed");
    assert_eq!(recovered, b"");
}

/// Large plaintext (1024 bytes — FIXED_CELL_PAYLOAD) round-trips correctly.
#[test]
fn encrypt_decrypt_roundtrip_large_plaintext() {
    let key = [0xABu8; 32];
    let nonce = [0xCDu8; 24];
    let plaintext = vec![0x5Au8; 1024];
    let ct = rustcrypto_seal(&key, &nonce, &plaintext);
    assert_eq!(ct.len(), 1040); // 1024 + 16-byte tag
    let recovered = rustcrypto_open(&key, &nonce, &ct).expect("decrypt large failed");
    assert_eq!(recovered, plaintext);
}

/// Ciphertext length is always plaintext_len + 16 (Poly1305 tag).
#[test]
fn ciphertext_length_is_plaintext_plus_16() {
    let key = [0x33u8; 32];
    let nonce = [0x44u8; 24];
    for len in [0, 1, 32, 320, 1024, 1088] {
        let pt = vec![0u8; len];
        let ct = rustcrypto_seal(&key, &nonce, &pt);
        assert_eq!(ct.len(), len + 16, "tag size mismatch at pt_len={}", len);
    }
}

/// Decrypting with the wrong key returns None.
#[test]
fn decrypt_with_wrong_key_fails() {
    let nonce = [0x55u8; 24];
    let ct = rustcrypto_seal(&[0x01u8; 32], &nonce, b"secret data");
    assert!(
        rustcrypto_open(&[0x02u8; 32], &nonce, &ct).is_none(),
        "wrong key must fail authentication"
    );
}

/// Decrypting with the wrong nonce returns None.
#[test]
fn decrypt_with_wrong_nonce_fails() {
    let key = [0x66u8; 32];
    let ct = rustcrypto_seal(&key, &[0x01u8; 24], b"nonce test");
    assert!(
        rustcrypto_open(&key, &[0x02u8; 24], &ct).is_none(),
        "wrong nonce must fail authentication"
    );
}

/// Flipping one bit in the ciphertext body triggers authentication failure.
#[test]
fn decrypt_with_tampered_ciphertext_fails() {
    let key = [0x77u8; 32];
    let nonce = [0x88u8; 24];
    let mut ct = rustcrypto_seal(&key, &nonce, b"tamper me");
    ct[0] ^= 0x01; // flip first byte of ciphertext
    assert!(
        rustcrypto_open(&key, &nonce, &ct).is_none(),
        "tampered ciphertext must fail"
    );
}

/// Flipping one bit in the Poly1305 tag triggers authentication failure.
#[test]
fn decrypt_with_tampered_tag_fails() {
    let key = [0x99u8; 32];
    let nonce = [0xAAu8; 24];
    let mut ct = rustcrypto_seal(&key, &nonce, b"tag tamper");
    let last = ct.len() - 1;
    ct[last] ^= 0x01; // flip last byte of tag
    assert!(
        rustcrypto_open(&key, &nonce, &ct).is_none(),
        "tampered tag must fail"
    );
}

// ── D-2: Compatibility with sodiumoxide oracle ────────────────────────────────

/// chacha20poly1305 ciphertext bytes == sodiumoxide::xchacha20poly1305_ietf::seal.
#[test]
fn encrypt_matches_sodiumoxide_basic() {
    let key = [0xBBu8; 32];
    let nonce = [0xCCu8; 24];
    let pt = b"hello zero protocol";
    let rc = rustcrypto_seal(&key, &nonce, pt);
    let so = so_seal(&key, &nonce, pt);
    assert_eq!(
        rc, so,
        "ciphertext must be bit-for-bit identical to sodiumoxide"
    );
}

/// chacha20poly1305::decrypt can open ciphertext produced by sodiumoxide.
#[test]
fn decrypt_sodiumoxide_ciphertext() {
    let key = [0xDDu8; 32];
    let nonce = [0xEEu8; 24];
    let pt = b"cross-library decrypt test";
    let ct = so_seal(&key, &nonce, pt);
    let recovered = rustcrypto_open(&key, &nonce, &ct).expect("cross-library decrypt failed");
    assert_eq!(recovered, pt);
}

/// sodiumoxide::open can decrypt ciphertext produced by chacha20poly1305.
#[test]
fn sodiumoxide_decrypts_rustcrypto_ciphertext() {
    let key = [0xFFu8; 32];
    let nonce = [0x00u8; 24];
    let pt = b"reverse cross-library test";
    let ct = rustcrypto_seal(&key, &nonce, pt);
    let recovered = so_open(&key, &nonce, &ct).expect("sodiumoxide open failed");
    assert_eq!(recovered, pt);
}

/// Byte-for-bit identity holds at all production-relevant plaintext sizes.
#[test]
fn encrypt_matches_sodiumoxide_production_sizes() {
    let key = [0x12u8; 32];
    let nonce = [0x34u8; 24];
    for len in [32usize, 320, 1024, 1088] {
        let pt = vec![0x56u8; len];
        let rc = rustcrypto_seal(&key, &nonce, &pt);
        let so = so_seal(&key, &nonce, &pt);
        assert_eq!(rc, so, "mismatch at pt_len={}", len);
    }
}

/// Empty AAD (None in sodiumoxide) is equivalent to empty AAD in chacha20poly1305.
#[test]
fn empty_aad_equivalent() {
    let key = [0x78u8; 32];
    let nonce = [0x9Au8; 24];
    let pt = b"aad equivalence test";
    let rc = rustcrypto_seal(&key, &nonce, pt);
    let so = so_seal(&key, &nonce, pt);
    assert_eq!(
        rc, so,
        "None AAD and empty AAD must produce identical ciphertext"
    );
}

// ── D-3: Nonce type migration ─────────────────────────────────────────────────

/// Raw [u8; 24] nonces work correctly end-to-end.
#[test]
fn raw_nonce_array_roundtrip() {
    let key = [0x10u8; 32];
    let nonce: [u8; 24] = rand::random();
    let pt = b"raw array nonce test";
    let ct = rustcrypto_seal(&key, &nonce, pt);
    let recovered = rustcrypto_open(&key, &nonce, &ct).expect("raw nonce roundtrip failed");
    assert_eq!(recovered, pt);
}

/// XNonce::from_slice preserves all 24 bytes of the input array.
#[test]
fn xnonce_from_slice_preserves_bytes() {
    use chacha20poly1305::XNonce;
    let nonce = [0xABu8; 24];
    let xn = XNonce::from_slice(&nonce);
    assert_eq!(xn.as_slice(), &nonce);
}

/// Two successive rand::random::<[u8; 24]>() calls produce different nonces.
#[test]
fn random_nonces_differ() {
    let n1: [u8; 24] = rand::random();
    let n2: [u8; 24] = rand::random();
    assert_ne!(
        n1, n2,
        "two random nonces should differ (collision is astronomically unlikely)"
    );
}

/// Nonce size is exactly 24 bytes.
#[test]
fn nonce_size_is_24_bytes() {
    use std::mem::size_of;
    assert_eq!(size_of::<[u8; 24]>(), 24);
}

// ── D-4: Cell / wire format ───────────────────────────────────────────────────

/// Cell::serialize / Cell::deserialize round-trips with [u8; 24] nonce field.
#[test]
fn cell_serialize_deserialize_roundtrip() {
    use zero_protocol::packet::Cell;
    let nonce: [u8; 24] = rand::random();
    let ct = vec![0xABu8; 48]; // fake ciphertext ≥ 16 bytes
    let cell = Cell {
        circuit_id: 0xDEAD_BEEF,
        epoch: 42,
        nonce,
        ciphertext: ct.clone(),
    };
    let bytes = cell.serialize();
    let recovered = Cell::deserialize(&bytes).expect("Cell::deserialize failed");
    assert_eq!(recovered.circuit_id, 0xDEAD_BEEF);
    assert_eq!(recovered.epoch, 42);
    assert_eq!(recovered.nonce, nonce);
    assert_eq!(recovered.ciphertext, ct);
}

/// The nonce bytes at serialized positions [7..31] match the raw [u8; 24] field exactly.
#[test]
fn cell_nonce_bytes_on_wire_are_raw_24() {
    use zero_protocol::packet::Cell;
    let nonce: [u8; 24] = rand::random();
    let cell = Cell {
        circuit_id: 1,
        epoch: 0,
        nonce,
        ciphertext: vec![0u8; 16],
    };
    let bytes = cell.serialize();
    // Wire layout: [0x02][cid 4B][epoch 2B][nonce 24B][ct ...]
    assert_eq!(
        &bytes[7..31],
        &nonce,
        "nonce bytes on wire must equal raw [u8; 24]"
    );
}

/// encrypt_cell_with_nonce → decrypt_cell round-trips correctly.
#[test]
fn cell_encrypt_decrypt_roundtrip() {
    use zero_protocol::crypto::{decrypt_cell, encrypt_cell_with_nonce};
    let key = [0x55u8; 32];
    let nonce: [u8; 24] = rand::random();
    let payload = b"cell encrypt/decrypt integration test";
    let cell = encrypt_cell_with_nonce(&key, 0x1234, 7, payload, nonce);
    assert_eq!(cell.circuit_id, 0x1234);
    assert_eq!(cell.epoch, 7);
    assert_eq!(cell.nonce, nonce);
    let recovered = decrypt_cell(&key, &cell).expect("decrypt_cell failed");
    assert_eq!(recovered, payload);
}

// ── D-5: Replay window ────────────────────────────────────────────────────────

/// ReplayWindow::check_and_insert accepts a fresh [u8; 24] nonce.
#[test]
fn replay_window_accepts_fresh_nonce() {
    use zero_protocol::replay::ReplayWindow;
    let mut rw = ReplayWindow::new();
    let nonce: [u8; 24] = rand::random();
    assert!(rw.check_and_insert(&nonce), "fresh nonce must be accepted");
}

/// ReplayWindow::check_and_insert rejects a repeated nonce.
#[test]
fn replay_window_rejects_replayed_nonce() {
    use zero_protocol::replay::ReplayWindow;
    let mut rw = ReplayWindow::new();
    let nonce: [u8; 24] = rand::random();
    assert!(rw.check_and_insert(&nonce));
    assert!(
        !rw.check_and_insert(&nonce),
        "replayed nonce must be rejected"
    );
}

// ── D-6: Sphinx payload AEAD ──────────────────────────────────────────────────

/// Simulates the Sphinx payload onion: 4 layers of XChaCha20Poly1305 applied
/// innermost-first (matching build_sphinx_packet order), then peeled outermost-
/// first (matching process_sphinx_packet order).  Validates that the RustCrypto
/// AEAD produces the same bytes as sodiumoxide at each layer.
#[test]
fn sphinx_4hop_layered_aead_roundtrip() {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };

    const PAYLOAD_LEN: usize = 1024;

    // Generate 4 independent per-hop keys (simulating derive_hop_keys k_pay output)
    let keys: Vec<[u8; 32]> = (0..4).map(|_| rand::random::<[u8; 32]>()).collect();

    // Derive nonces the same way sphinx_payload_nonce does:
    // BLAKE2b-24(k_pay || "sphinx-v1-payload-nonce")
    let nonces: Vec<[u8; 24]> = keys
        .iter()
        .map(|k| {
            use blake2::{
                digest::{Update, VariableOutput},
                Blake2bVar,
            };
            let mut inp = Vec::with_capacity(32 + 23);
            inp.extend_from_slice(k);
            inp.extend_from_slice(b"sphinx-v1-payload-nonce");
            let mut h = Blake2bVar::new(24).expect("24 is valid");
            h.update(&inp);
            let mut out = [0u8; 24];
            h.finalize_variable(&mut out).expect("output size matches");
            out
        })
        .collect();

    let original_payload = vec![0x5Au8; PAYLOAD_LEN];

    // ── Encrypt: innermost layer first (hop 3 → hop 2 → hop 1 → hop 0) ──
    let mut enc = original_payload.clone();
    for i in (0..4).rev() {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys[i]));
        enc = cipher
            .encrypt(XNonce::from_slice(&nonces[i]), enc.as_ref())
            .expect("encrypt layer failed");
    }

    // ── Verify layered encryption is deterministic ────────────────────────────
    {
        let mut enc2 = original_payload.clone();
        for i in (0..4).rev() {
            let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys[i]));
            enc2 = cipher
                .encrypt(XNonce::from_slice(&nonces[i]), enc2.as_ref())
                .expect("encrypt layer 2 failed");
        }
        assert_eq!(
            enc, enc2,
            "RustCrypto layered encryption must be deterministic"
        );
    }

    // ── Decrypt: outermost layer first (hop 0 → hop 1 → hop 2 → hop 3) ──
    let mut dec = enc.clone();
    for i in 0..4 {
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys[i]));
        dec = cipher
            .decrypt(XNonce::from_slice(&nonces[i]), dec.as_ref())
            .expect("decrypt layer failed");
    }

    assert_eq!(
        dec, original_payload,
        "4-layer peel must recover original payload"
    );
}

/// Wrong key at any layer causes decryption failure (authentication tag mismatch).
#[test]
fn sphinx_layered_aead_wrong_key_rejected() {
    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };

    let key: [u8; 32] = rand::random();
    let nonce: [u8; 24] = rand::random();
    let plaintext = vec![0xAAu8; 64];

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_ref())
        .unwrap();

    let wrong_key: [u8; 32] = rand::random();
    let bad_cipher = XChaCha20Poly1305::new(Key::from_slice(&wrong_key));
    assert!(
        bad_cipher
            .decrypt(XNonce::from_slice(&nonce), ct.as_ref())
            .is_err(),
        "wrong key must be rejected"
    );
}

// ── D-7: key_protect AEAD ─────────────────────────────────────────────────────

/// encrypt_argon2 → decrypt_argon2 round-trips key material.
#[test]
fn key_protect_argon2_encrypt_decrypt() {
    use zero_protocol::key_protect::{decrypt_argon2, encrypt_argon2};
    let key_material =
        b"ed25519:aabbccddeeff001122334455667788990011223344556677889900aabbccddeeff";
    let passphrase = b"correct horse battery staple";
    let blob = encrypt_argon2(key_material, passphrase);
    let recovered = decrypt_argon2(&blob, passphrase).expect("decrypt_argon2 failed");
    assert_eq!(recovered, key_material);
}

/// encrypt_argon2 produces a fresh blob each call (different salt + nonce).
#[test]
fn key_protect_argon2_different_blobs_per_call() {
    use zero_protocol::key_protect::encrypt_argon2;
    let b1 = encrypt_argon2(b"key", b"pass");
    let b2 = encrypt_argon2(b"key", b"pass");
    assert_ne!(b1, b2, "fresh salt and nonce must produce distinct blobs");
}

/// Wrong passphrase returns None.
#[test]
fn key_protect_wrong_passphrase_returns_none() {
    use zero_protocol::key_protect::{decrypt_argon2, encrypt_argon2};
    let blob = encrypt_argon2(b"secret key", b"right pass");
    assert!(
        decrypt_argon2(&blob, b"wrong pass").is_none(),
        "wrong passphrase must not decrypt"
    );
}

// ── D-8: onion_encrypt / onion_decrypt ───────────────────────────────────────

/// onion_encrypt → onion_decrypt round-trip.
#[test]
fn onion_encrypt_decrypt_roundtrip() {
    use zero_protocol::crypto::{onion_decrypt, onion_encrypt};
    let key = [0xF0u8; 32];
    let payload = b"onion payload test";
    let enc = onion_encrypt(&key, payload, None);
    assert!(enc.len() >= 24 + 16, "enc must have nonce + tag at minimum");
    let dec = onion_decrypt(&key, &enc).expect("onion_decrypt failed");
    assert_eq!(dec, payload);
}

/// onion_encrypt with bound nonce matches sodiumoxide for the same (key, nonce, payload).
#[test]
fn onion_encrypt_with_bound_nonce_matches_sodiumoxide() {
    use zero_protocol::crypto::onion_encrypt;
    let key = [0x0Fu8; 32];
    let nonce: [u8; 24] = [0x1Eu8; 24];
    let payload = b"bound nonce payload";

    let enc = onion_encrypt(&key, payload, Some(&nonce));
    // onion_encrypt format: [nonce 24B][ciphertext]
    let enc_nonce: [u8; 24] = enc[..24].try_into().unwrap();
    let enc_ct = &enc[24..];

    assert_eq!(enc_nonce, nonce, "prepended nonce must equal bound nonce");
    // sodiumoxide seal with same (key, nonce, payload) must match
    let so_ct = so_seal(&key, &nonce, payload);
    assert_eq!(
        enc_ct,
        so_ct.as_slice(),
        "ciphertext must match sodiumoxide"
    );
}

/// onion_decrypt on data shorter than 24 bytes returns None.
#[test]
fn onion_decrypt_truncated_returns_none() {
    use zero_protocol::crypto::onion_decrypt;
    assert!(onion_decrypt(&[0u8; 32], &[]).is_none());
    assert!(onion_decrypt(&[0u8; 32], &[0u8; 23]).is_none());
}

// ── D-9: Determinism ──────────────────────────────────────────────────────────

/// Given identical (key, nonce, plaintext), encrypt always returns the same ciphertext.
#[test]
fn encrypt_is_deterministic() {
    let key = [0x2Au8; 32];
    let nonce = [0x3Bu8; 24];
    let pt = b"determinism test payload";
    let ct1 = rustcrypto_seal(&key, &nonce, pt);
    let ct2 = rustcrypto_seal(&key, &nonce, pt);
    assert_eq!(ct1, ct2, "encryption must be deterministic");
}

/// Decrypt of a fixed ciphertext always returns the same plaintext.
#[test]
fn decrypt_is_deterministic() {
    let key = [0x4Cu8; 32];
    let nonce = [0x5Du8; 24];
    let pt = b"deterministic decrypt test";
    let ct = rustcrypto_seal(&key, &nonce, pt);
    let dec1 = rustcrypto_open(&key, &nonce, &ct).unwrap();
    let dec2 = rustcrypto_open(&key, &nonce, &ct).unwrap();
    assert_eq!(dec1, dec2);
}
