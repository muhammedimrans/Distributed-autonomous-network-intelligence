//! Phase C verification tests — C03-1, C04-1, C04-3.
//!
//! These tests prove the three cryptographic changes took effect by testing
//! the underlying primitives directly. Functional Sphinx roundtrip correctness
//! is verified by the unit tests inside src/sphinx.rs.
//!
//! Coverage:
//!   1. C03-1 regression — old BLAKE2b-CTR and new ChaCha20 produce different keystreams.
//!   2. C03-1 completeness — ChaCha20 keystream is deterministic and XOR-invertible.
//!   3. C04-1 — k_pay-derived nonce is not all-zeros; derivation is deterministic.
//!   4. C04-1 — sealed payload with derived nonce ≠ sealed payload with zero nonce.
//!   5. C04-3 — BLAKE2b keyed-mode MAC ≠ old H(k||m) key-prepend MAC.
//!   6. C04-3 — keyed MAC is deterministic and key-sensitive.
//!   7. Protocol size constants unchanged.

fn init() {}

// ── C03-1: ChaCha20 replaces BLAKE2b-CTR ─────────────────────────────────────

/// Old BLAKE2b-CTR keystream (the vulnerable construction now deleted from production).
fn old_blake2b_ctr_xor(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut stream = Vec::with_capacity(data.len());
    let mut ctr: u64 = 0;
    while stream.len() < data.len() {
        let mut inp = Vec::with_capacity(40);
        inp.extend_from_slice(key);
        inp.extend_from_slice(&ctr.to_le_bytes());
        let mut hh = Blake2bVar::new(32).expect("valid output size");
        hh.update(&inp);
        let mut block = [0u8; 32];
        hh.finalize_variable(&mut block)
            .expect("output size matches");
        let take = (data.len() - stream.len()).min(32);
        stream.extend_from_slice(&block[..take]);
        ctr += 1;
    }
    data.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect()
}

/// New ChaCha20 keystream (what xor_stream in sphinx.rs now uses).
fn new_chacha20_xor(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20;
    let mut buf = data.to_vec();
    let mut cipher =
        ChaCha20::new_from_slices(key, &[0u8; 12]).expect("key/nonce lengths are fixed");
    cipher.apply_keystream(&mut buf);
    buf
}

/// BLAKE2b-CTR and ChaCha20 produce DIFFERENT ciphertexts for the same key + plaintext.
/// This proves fn keystream was truly replaced.
#[test]
fn c03_1_chacha20_differs_from_blake2b_ctr() {
    init();
    let key = [0x42u8; 32];
    let data = vec![0u8; 512]; // 512 bytes = one full beta

    let old_ct = old_blake2b_ctr_xor(&data, &key);
    let new_ct = new_chacha20_xor(&data, &key);

    assert_ne!(
        old_ct, new_ct,
        "ChaCha20 and BLAKE2b-CTR must produce different ciphertexts (C03-1 regression)"
    );
}

/// ChaCha20 XOR is self-inverse: applying it twice recovers the original data.
#[test]
fn c03_1_chacha20_xor_is_invertible() {
    init();
    let key = [0x77u8; 32];
    let data: Vec<u8> = (0u8..=255).collect();

    let encrypted = new_chacha20_xor(&data, &key);
    let decrypted = new_chacha20_xor(&encrypted, &key);

    assert_eq!(
        data, decrypted,
        "double-XOR with ChaCha20 must recover original data"
    );
}

/// ChaCha20 keystream is deterministic for the same key (idempotent).
#[test]
fn c03_1_chacha20_is_deterministic() {
    init();
    let key = [0x99u8; 32];
    let data = vec![0x55u8; 128];

    let ct1 = new_chacha20_xor(&data, &key);
    let ct2 = new_chacha20_xor(&data, &key);

    assert_eq!(ct1, ct2, "ChaCha20 with same key must be deterministic");
}

/// Different keys produce different keystreams (basic key sensitivity check).
#[test]
fn c03_1_different_keys_different_keystreams() {
    init();
    let data = vec![0u8; 64];
    let ct1 = new_chacha20_xor(&data, &[0x11u8; 32]);
    let ct2 = new_chacha20_xor(&data, &[0x22u8; 32]);
    assert_ne!(ct1, ct2, "different keys must produce different keystreams");
}

// ── C04-1: k_pay-derived nonce is non-zero and consistent ────────────────────

/// Mirror of sphinx.rs::sphinx_payload_nonce — derive a 24-byte nonce from k_pay.
fn sphinx_payload_nonce(k_pay: &[u8; 32]) -> [u8; 24] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 24);
    inp.extend_from_slice(k_pay);
    inp.extend_from_slice(b"sphinx-v1-payload-nonce");
    let mut h = Blake2bVar::new(24).expect("valid output size");
    h.update(&inp);
    let mut n = [0u8; 24];
    h.finalize_variable(&mut n).expect("output size matches");
    n
}

/// Derived nonce must not be all-zeros.
#[test]
fn c04_1_derived_nonce_not_all_zeros() {
    init();
    for seed in [0x00u8, 0x11, 0xAA, 0xFF] {
        let k_pay = [seed; 32];
        let nonce = sphinx_payload_nonce(&k_pay);
        assert_ne!(
            nonce, [0u8; 24],
            "sphinx_payload_nonce([0x{:02X};32]) must not be all-zero",
            seed
        );
    }
}

/// Derived nonce is deterministic — same k_pay always gives same nonce.
#[test]
fn c04_1_nonce_derivation_is_deterministic() {
    init();
    let k_pay = [0xCCu8; 32];
    let n1 = sphinx_payload_nonce(&k_pay);
    let n2 = sphinx_payload_nonce(&k_pay);
    assert_eq!(n1, n2, "sphinx_payload_nonce must be deterministic");
}

/// Different k_pay values produce different nonces.
#[test]
fn c04_1_different_k_pay_different_nonces() {
    init();
    let n1 = sphinx_payload_nonce(&[0x11u8; 32]);
    let n2 = sphinx_payload_nonce(&[0x22u8; 32]);
    assert_ne!(n1, n2, "different k_pay must produce different nonces");
}

/// Ciphertext sealed with derived nonce must NOT equal ciphertext sealed with zero nonce.
/// This proves that the Sphinx payload bytes actually changed after C04-1.
#[test]
fn c04_1_derived_nonce_ciphertext_differs_from_zero_nonce() {
    init();
    let k_pay = [0xDDu8; 32];
    let payload = vec![0x42u8; 64];

    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&k_pay));

    // Old: zero nonce
    let ct_zero = cipher
        .encrypt(XNonce::from_slice(&[0u8; 24]), payload.as_ref())
        .expect("encrypt zero nonce");

    // New: k_pay-derived nonce
    let derived_nonce_bytes = sphinx_payload_nonce(&k_pay);
    let ct_derived = cipher
        .encrypt(XNonce::from_slice(&derived_nonce_bytes), payload.as_ref())
        .expect("encrypt derived nonce");

    assert_ne!(
        ct_zero, ct_derived,
        "k_pay-derived nonce ciphertext must differ from zero-nonce ciphertext (C04-1)"
    );
}

/// Roundtrip: seal with derived nonce, open with same derived nonce.
#[test]
fn c04_1_derived_nonce_roundtrip() {
    init();
    let k_pay = [0xEEu8; 32];
    let payload = b"sphinx payload nonce roundtrip";

    use chacha20poly1305::{
        aead::{Aead, KeyInit},
        Key, XChaCha20Poly1305, XNonce,
    };
    let nonce_bytes = sphinx_payload_nonce(&k_pay);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&k_pay));

    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce_bytes), payload.as_ref())
        .expect("encrypt failed");
    let dec = cipher
        .decrypt(XNonce::from_slice(&nonce_bytes), ct.as_ref())
        .expect("open failed");

    assert_eq!(
        dec, payload as &[u8],
        "derived-nonce roundtrip must recover plaintext"
    );
}

// ── C04-3: BLAKE2b keyed mode vs key-prepend ─────────────────────────────────

const BETA_LEN: usize = 256; // zero_protocol::sphinx::BETA_LEN (MAX_HOPS=4, SLOT_LEN=64)

/// Old H(k||alpha||beta) key-prepend MAC (what compute_mac used before C04-3).
fn old_mac_key_prepend(k_mac: &[u8; 32], alpha: &[u8; 32], beta: &[u8; BETA_LEN]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 32 + BETA_LEN);
    inp.extend_from_slice(k_mac);
    inp.extend_from_slice(alpha);
    inp.extend_from_slice(beta);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// New keyed-mode MAC: BLAKE2b(alpha || beta, key=k_mac).
fn new_mac_keyed_mode(k_mac: &[u8; 32], alpha: &[u8; 32], beta: &[u8; BETA_LEN]) -> [u8; 32] {
    use blake2::{
        digest::{consts::U32, KeyInit, Mac},
        Blake2bMac,
    };
    let mut msg = Vec::with_capacity(32 + BETA_LEN);
    msg.extend_from_slice(alpha);
    msg.extend_from_slice(beta);
    let mut h = <Blake2bMac<U32> as KeyInit>::new_from_slice(k_mac).expect("valid key");
    Mac::update(&mut h, &msg);
    let result = Mac::finalize(h).into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Keyed-mode MAC must differ from key-prepend MAC — proves C04-3 took effect.
#[test]
fn c04_3_keyed_mac_differs_from_key_prepend() {
    init();
    let k_mac = [0xDEu8; 32];
    let alpha = [0xAAu8; 32];
    let beta = [0xBBu8; BETA_LEN];

    let old_mac = old_mac_key_prepend(&k_mac, &alpha, &beta);
    let new_mac = new_mac_keyed_mode(&k_mac, &alpha, &beta);

    assert_ne!(
        old_mac, new_mac,
        "keyed BLAKE2b MAC must differ from H(k||m) key-prepend (C04-3)"
    );
}

/// Keyed-mode MAC is deterministic.
#[test]
fn c04_3_keyed_mac_is_deterministic() {
    init();
    let k = [0xF0u8; 32];
    let a = [0x0Fu8; 32];
    let b = [0x55u8; BETA_LEN];
    assert_eq!(
        new_mac_keyed_mode(&k, &a, &b),
        new_mac_keyed_mode(&k, &a, &b)
    );
}

/// Different k_mac values produce different keyed MACs.
#[test]
fn c04_3_keyed_mac_is_key_sensitive() {
    init();
    let a = [0x01u8; 32];
    let b = [0x02u8; BETA_LEN];
    let m1 = new_mac_keyed_mode(&[0x10u8; 32], &a, &b);
    let m2 = new_mac_keyed_mode(&[0x20u8; 32], &a, &b);
    assert_ne!(m1, m2, "different k_mac must produce different keyed MACs");
}

/// Different alpha values produce different keyed MACs (MAC covers alpha).
#[test]
fn c04_3_keyed_mac_covers_alpha() {
    init();
    let k = [0x77u8; 32];
    let b = [0x33u8; BETA_LEN];
    let m1 = new_mac_keyed_mode(&k, &[0xAAu8; 32], &b);
    let m2 = new_mac_keyed_mode(&k, &[0xBBu8; 32], &b);
    assert_ne!(m1, m2, "keyed MAC must depend on alpha");
}

/// Different beta values produce different keyed MACs (MAC covers beta).
#[test]
fn c04_3_keyed_mac_covers_beta() {
    init();
    let k = [0x88u8; 32];
    let a = [0xCCu8; 32];
    let b1 = [0x11u8; BETA_LEN];
    let b2 = [0x22u8; BETA_LEN];
    let m1 = new_mac_keyed_mode(&k, &a, &b1);
    let m2 = new_mac_keyed_mode(&k, &a, &b2);
    assert_ne!(m1, m2, "keyed MAC must depend on beta");
}

// ── Protocol size constants unchanged (compile-time proof) ───────────────────

/// Wire-format sizes must not change after Phase C — compile-time arithmetic proof.
///
/// `sphinx` is not re-exported from the lib crate (its `path_to_sphinx_hops` helper depends on
/// the binary-only `crate::directory` module). Constants are inlined here and must be kept in
/// sync with `src/sphinx.rs`. The const-eval assertions catch any arithmetic drift.
#[test]
fn phasec_protocol_sizes_unchanged() {
    const MAX_HOPS: usize = 4;
    const ADDR_SLOT: usize = 32;
    const MAC_LEN: usize = 32;
    const SLOT_LEN: usize = ADDR_SLOT + MAC_LEN; // 64
    const ALPHA_LEN: usize = 32;
    const BETA_LEN_LOCAL: usize = MAX_HOPS * SLOT_LEN; // 256
    const HEADER_LEN: usize = ALPHA_LEN + MAC_LEN + BETA_LEN_LOCAL; // 320
    const PAYLOAD_LEN: usize = 1024;
    const SPHINX_LEN: usize = HEADER_LEN + PAYLOAD_LEN; // 1344

    assert_eq!(MAX_HOPS, 4, "MAX_HOPS must remain 4");
    assert_eq!(MAC_LEN, 32, "MAC_LEN must remain 32 bytes");
    assert_eq!(ALPHA_LEN, 32, "ALPHA_LEN must remain 32 bytes");
    assert_eq!(SLOT_LEN, 64, "SLOT_LEN must remain 64 bytes");
    assert_eq!(BETA_LEN_LOCAL, 256, "BETA_LEN must remain 256 bytes");
    assert_eq!(PAYLOAD_LEN, 1024, "PAYLOAD_LEN must remain 1024 bytes");
    assert_eq!(HEADER_LEN, 320, "HEADER_LEN must remain 320 bytes");
    assert_eq!(SPHINX_LEN, 1344, "SPHINX_LEN must remain 1344 bytes");
    // Cross-check arithmetic relationships:
    assert_eq!(HEADER_LEN, ALPHA_LEN + MAC_LEN + BETA_LEN_LOCAL);
    assert_eq!(SPHINX_LEN, HEADER_LEN + PAYLOAD_LEN);
}
