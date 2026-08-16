//! Obfs4-Lite nonce remediation tests (C03-2 fix).
//!
//! Test set covers:
//!   1. Keystream reuse regression — old BLAKE2b-CTR produced identical
//!      keystream on every call; proven by an inline reference implementation.
//!   2. Per-packet uniqueness — new design produces different ciphertext for
//!      every call even with identical key + plaintext.
//!   3. Roundtrip correctness — unwrap(wrap(p)) == p for all cases.
//!   4. Determinism — same (key, nonce) always produces the same ciphertext.
//!   5. Truncation and short-packet rejection.
//!   6. Nonce tampering corrupts decryption (nonce integrity).
//!   7. Wrong-key magic rejection.
//!   8. Fuzz cases with random payloads.
//!   9. Transport roundtrip via the unified wrap/unwrap API.

use zero_protocol::transport::{obfs4_unwrap, obfs4_wrap};

fn init() {}

// ── Regression: old BLAKE2b-CTR keystream reuse ───────────────────────────────

/// Reference implementation of the old (broken) BLAKE2b-CTR keystream.
/// Counter resets to 0 on every call → every packet in a session gets the
/// same keystream → classic two-time pad.
fn old_obfs4_keystream(shared_key: &[u8; 32], length: usize) -> Vec<u8> {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut stream = Vec::with_capacity(length);
    let mut ctr: u64 = 0;
    while stream.len() < length {
        let mut inp = Vec::with_capacity(40);
        inp.extend_from_slice(shared_key);
        inp.extend_from_slice(b"obfs4-stream");
        inp.extend_from_slice(&ctr.to_le_bytes());
        let mut hh = Blake2bVar::new(32).expect("valid output size");
        hh.update(&inp);
        let mut block = [0u8; 32];
        hh.finalize_variable(&mut block)
            .expect("output size matches");
        let take = (length - stream.len()).min(32);
        stream.extend_from_slice(&block[..take]);
        ctr += 1;
    }
    stream
}

/// Proves the OLD vulnerability: BLAKE2b-CTR with counter reset to 0
/// produces an identical keystream for every call with the same key.
/// Two-time pad: XOR of two ciphertexts reveals XOR of plaintexts.
#[test]
fn regression_old_blake2b_ctr_reuses_keystream() {
    init();
    let key = [0x42u8; 32];
    let ks1 = old_obfs4_keystream(&key, 64);
    let ks2 = old_obfs4_keystream(&key, 64);
    assert_eq!(
        ks1, ks2,
        "OLD behavior: BLAKE2b-CTR must produce identical keystream (demonstrates the vulnerability)"
    );
    // Consequence: XOR of two ciphertexts leaks XOR of plaintexts
    let p1 = b"sensitive plaintext 111111111111";
    let p2 = b"other plaintext   222222222222222";
    let c1: Vec<u8> = p1.iter().zip(ks1.iter()).map(|(a, b)| a ^ b).collect();
    let c2: Vec<u8> = p2.iter().zip(ks2.iter()).map(|(a, b)| a ^ b).collect();
    let c1_xor_c2: Vec<u8> = c1.iter().zip(c2.iter()).map(|(a, b)| a ^ b).collect();
    let p1_xor_p2: Vec<u8> = p1.iter().zip(p2.iter()).map(|(a, b)| a ^ b).collect();
    // Without knowing the key, the attacker recovers p1 XOR p2 from ciphertexts alone
    assert_eq!(
        c1_xor_c2, p1_xor_p2,
        "C1 XOR C2 == P1 XOR P2 — two-time pad confirmed in old implementation"
    );
}

// ── New behavior: per-packet nonce ────────────────────────────────────────────

/// Same plaintext + same key + different (random) nonce → different ciphertext.
/// Calls obfs4_wrap twice; each invocation generates a fresh random nonce so
/// the wrapped bytes differ.
#[test]
fn new_behavior_different_nonce_each_wrap() {
    init();
    let key = [0x11u8; 32];
    let payload = b"identical plaintext for both wraps";

    let w1 = obfs4_wrap(payload, &key);
    let w2 = obfs4_wrap(payload, &key);

    // Magic (first 4 bytes) is deterministic per key — must match.
    assert_eq!(
        &w1[..4],
        &w2[..4],
        "magic bytes must be identical for same key"
    );

    // Nonce (bytes 4..28) must differ between packets.
    assert_ne!(
        &w1[4..28],
        &w2[4..28],
        "nonces must differ between packets (per-packet randomness)"
    );

    // Ciphertext beyond magic must differ (different nonce → different keystream).
    assert_ne!(
        &w1[4..],
        &w2[4..],
        "ciphertext must differ per packet even for same key + plaintext"
    );
}

/// New behavior: keystream is NOT reused — same key, two packets, the
/// XOR of the two ciphertexts must NOT equal the XOR of the plaintexts.
/// (If keystreams were the same, XOR of ciphertexts == XOR of plaintexts.)
#[test]
fn new_behavior_no_keystream_reuse() {
    init();
    let key = [0x33u8; 32];
    let p1 = b"first message  aaaaaaaaaaaaaaa";
    let p2 = b"second message bbbbbbbbbbbbbbb";

    let w1 = obfs4_wrap(p1, &key);
    let w2 = obfs4_wrap(p2, &key);

    // Extract scrambled payload (after magic 4B + nonce 24B + len 4B = 32B)
    let c1 = &w1[32..];
    let c2 = &w2[32..];

    let p1_xor_p2: Vec<u8> = p1.iter().zip(p2.iter()).map(|(a, b)| a ^ b).collect();
    let c1_xor_c2: Vec<u8> = c1.iter().zip(c2.iter()).map(|(a, b)| a ^ b).collect();

    // With different nonces, c1 XOR c2 != p1 XOR p2 (keystreams differ).
    assert_ne!(
        c1_xor_c2, p1_xor_p2,
        "new implementation: C1 XOR C2 must NOT equal P1 XOR P2 (keystreams differ)"
    );
}

// ── Required: same nonce + same key => deterministic output ──────────────────

/// If the same nonce and key are used, XChaCha20 must produce the same
/// ciphertext.  We test this by taking a wrapped packet, manually duplicating
/// the nonce field into a second packet with a freshly-constructed body, and
/// verifying both decrypt to the same plaintext when given the same key.
///
/// More directly: construct two wire packets with the same (key, nonce, plaintext)
/// using chacha20's XChaCha20 API directly and verify they match.
#[test]
fn same_nonce_same_key_deterministic() {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::XChaCha20;

    init();

    let key_bytes = [0x55u8; 32];
    let nonce_bytes = [0xAAu8; 24];
    let payload = b"determinism test payload 12345";

    let apply = |plaintext: &[u8]| -> Vec<u8> {
        let mut buf = plaintext.to_vec();
        let mut cipher =
            XChaCha20::new_from_slices(&key_bytes, &nonce_bytes).expect("fixed lengths");
        cipher.apply_keystream(&mut buf);
        buf
    };

    let c1 = apply(payload);
    let c2 = apply(payload);

    assert_eq!(
        c1, c2,
        "XChaCha20 must be deterministic for (key, nonce, plaintext)"
    );

    // Round-trip: XOR again with same key+nonce recovers plaintext
    let recovered = apply(&c1);
    assert_eq!(
        recovered,
        &payload[..],
        "double-XOR must recover original plaintext"
    );
}

// ── Required: roundtrip correctness ──────────────────────────────────────────

/// unwrap(wrap(payload)) == payload for a typical short packet.
#[test]
fn obfs4_roundtrip_short() {
    init();
    let key = [0xBBu8; 32];
    let payload = b"short roundtrip test";
    let wrapped = obfs4_wrap(payload, &key);
    let recovered = obfs4_unwrap(&wrapped, &key).expect("roundtrip unwrap failed");
    assert_eq!(recovered, &payload[..]);
}

/// roundtrip with a 1344-byte payload (Sphinx wire size).
#[test]
fn obfs4_roundtrip_sphinx_sized() {
    init();
    let key = [0xCCu8; 32];
    let payload: Vec<u8> = (0u16..1344).map(|i| i as u8).collect();
    let wrapped = obfs4_wrap(&payload, &key);
    let recovered = obfs4_unwrap(&wrapped, &key).expect("sphinx-sized roundtrip failed");
    assert_eq!(recovered, payload);
}

/// Roundtrip with an empty payload (zero-length body).
#[test]
fn obfs4_roundtrip_empty_payload() {
    init();
    let key = [0xDDu8; 32];
    let payload: &[u8] = &[];
    let wrapped = obfs4_wrap(payload, &key);
    // Wire format: 32 bytes of header + 0 bytes of payload
    assert_eq!(
        wrapped.len(),
        32,
        "empty-payload wrap must be exactly 32 bytes"
    );
    let recovered = obfs4_unwrap(&wrapped, &key).expect("empty roundtrip failed");
    assert_eq!(recovered, payload);
}

/// Roundtrip preserving exact byte values (all-zeros payload).
#[test]
fn obfs4_roundtrip_all_zeros_payload() {
    init();
    let key = [0xEEu8; 32];
    let payload = vec![0u8; 256];
    let wrapped = obfs4_wrap(&payload, &key);
    let recovered = obfs4_unwrap(&wrapped, &key).expect("all-zeros roundtrip failed");
    assert_eq!(recovered, payload);
}

// ── Required: malformed / truncated rejection ─────────────────────────────────

/// Packets shorter than the 32-byte header must be rejected.
#[test]
fn obfs4_truncated_header_rejected() {
    let key = [0x01u8; 32];
    assert!(obfs4_unwrap(&[], &key).is_none(), "empty must be rejected");
    assert!(
        obfs4_unwrap(&[0u8; 4], &key).is_none(),
        "4 bytes must be rejected"
    );
    assert!(
        obfs4_unwrap(&[0u8; 27], &key).is_none(),
        "27 bytes must be rejected"
    );
    assert!(
        obfs4_unwrap(&[0u8; 31], &key).is_none(),
        "31 bytes (one under new minimum) must be rejected"
    );
}

/// A packet whose declared payload_len exceeds available bytes must be rejected.
#[test]
fn obfs4_truncated_payload_rejected() {
    init();
    let key = [0x02u8; 32];
    let payload = b"complete payload here";
    let mut wrapped = obfs4_wrap(payload, &key);

    // Inflate the declared payload_len to exceed actual data
    let inflated: u32 = (payload.len() as u32) + 100;
    wrapped[28..32].copy_from_slice(&inflated.to_be_bytes());

    assert!(
        obfs4_unwrap(&wrapped, &key).is_none(),
        "packet with declared length exceeding data must be rejected"
    );
}

/// Wrong-key magic mismatch must be rejected.
#[test]
fn obfs4_wrong_key_rejected_nonce_format() {
    init();
    let key1 = [0x10u8; 32];
    let key2 = [0x20u8; 32];
    let payload = b"secret data";
    let wrapped = obfs4_wrap(payload, &key1);
    assert!(
        obfs4_unwrap(&wrapped, &key2).is_none(),
        "wrong key must produce magic mismatch → None"
    );
}

// ── Required: nonce tampering corrupts decryption ────────────────────────────

/// Flipping one byte in the nonce field must produce wrong plaintext.
/// The magic still matches so unwrap succeeds, but the decrypted bytes differ.
#[test]
fn obfs4_nonce_tamper_corrupts_decryption() {
    init();
    let key = [0x77u8; 32];
    let payload = b"nonce integrity test payload";
    let mut wrapped = obfs4_wrap(payload, &key);

    // Flip one byte inside the nonce field (bytes 4..28)
    wrapped[10] ^= 0xFF;

    let recovered = obfs4_unwrap(&wrapped, &key).expect("magic still matches");
    assert_ne!(
        recovered,
        &payload[..],
        "tampered nonce must produce wrong decryption output"
    );
}

// ── Required: fuzz cases ──────────────────────────────────────────────────────

/// Wrap and unwrap random payloads of varying lengths.
#[test]
fn obfs4_fuzz_random_payloads() {
    init();
    use rand::RngCore;
    let key = [0x99u8; 32];
    let mut rng = rand::thread_rng();

    for len in [1, 7, 32, 64, 128, 512, 1024, 1344, 4096] {
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);
        let wrapped = obfs4_wrap(&payload, &key);
        let recovered = obfs4_unwrap(&wrapped, &key)
            .unwrap_or_else(|| panic!("fuzz roundtrip failed for len={}", len));
        assert_eq!(recovered, payload, "fuzz roundtrip mismatch at len={}", len);
    }
}

/// Wrap and unwrap with multiple distinct random keys.
#[test]
fn obfs4_fuzz_random_keys() {
    init();
    use rand::RngCore;
    let mut rng = rand::thread_rng();
    let payload = b"fixed plaintext for key fuzz";

    for _ in 0..16 {
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let wrapped = obfs4_wrap(payload, &key);
        let recovered = obfs4_unwrap(&wrapped, &key).expect("fuzz key roundtrip failed");
        assert_eq!(recovered, &payload[..]);
    }
}

// ── Wire format checks ────────────────────────────────────────────────────────

/// Verify the exact wire layout: [magic 4B][nonce 24B][payload_len 4B][payload].
#[test]
fn obfs4_wire_format_layout() {
    init();
    let key = [0xF0u8; 32];
    let payload = b"wire format check";
    let wrapped = obfs4_wrap(payload, &key);

    // Total length = 4 + 24 + 4 + payload.len()
    assert_eq!(
        wrapped.len(),
        32 + payload.len(),
        "wire length must be 32 (header) + payload.len()"
    );

    // payload_len field (bytes 28..32) must match actual payload length
    let declared_len = u32::from_be_bytes(wrapped[28..32].try_into().unwrap()) as usize;
    assert_eq!(
        declared_len,
        payload.len(),
        "declared payload_len field must equal actual payload size"
    );
}

/// The nonce field (bytes 4..28) must be random across calls, not all-zero.
#[test]
fn obfs4_nonce_field_is_not_zero() {
    init();
    let key = [0xA0u8; 32];
    let payload = b"nonce not zero";

    // Very high probability the nonce is non-zero for any random 24-byte value
    let wrapped = obfs4_wrap(payload, &key);
    let nonce = &wrapped[4..28];
    assert_ne!(
        nonce, &[0u8; 24],
        "nonce field must not be all-zeros (random nonce expected)"
    );
}

// ── Transport roundtrip via unified API ──────────────────────────────────────

/// Transport-level wrap/unwrap roundtrip using the public obfs4 API directly
/// (simulates what node.rs and client.rs do at runtime).
#[test]
fn obfs4_transport_roundtrip_node_client_scenario() {
    init();
    // Simulate a Sphinx cell (1344 bytes) wrapped for L3 transport
    let session_key = [0x42u8; 32];
    let sphinx_cell: Vec<u8> = (0u16..1344).map(|i| (i * 7) as u8).collect();

    // Client sends
    let on_wire = obfs4_wrap(&sphinx_cell, &session_key);
    assert_eq!(
        on_wire.len(),
        32 + 1344,
        "wire packet must be 1376 bytes for a 1344-byte Sphinx cell"
    );

    // Node receives
    let recovered = obfs4_unwrap(&on_wire, &session_key).expect("node unwrap failed");
    assert_eq!(recovered, sphinx_cell, "recovered cell must match original");
}
