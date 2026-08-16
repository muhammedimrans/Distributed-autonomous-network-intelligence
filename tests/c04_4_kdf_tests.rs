//! C04-4 verification tests — BLAKE2b KDF tree for Sphinx hop keys.
//!
//! These tests prove that:
//!   1. All five new key derivations produce different values from the old derivations.
//!   2. All five new derivations are deterministic.
//!   3. All five new keys are distinct from each other (no label collision).
//!   4. Labels are prefix-free.
//!
//! `derive_hop_keys` is private to sphinx.rs. These tests use inline reference
//! implementations of both old and new constructions — the same approach used in
//! tests/crypto03_04_phasec_tests.rs. Full Sphinx roundtrip correctness is verified
//! by the unit tests inside src/sphinx.rs (which have module-level access).

fn init() {}

fn blake2b_var(input: &[u8], n: usize) -> Vec<u8> {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut h = Blake2bVar::new(n).expect("valid output size");
    h.update(input);
    let mut out = vec![0u8; n];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

// ── Reference implementations of OLD derivation (pre-C04-4) ──────────────────

fn old_k_enc(ss: &[u8; 32]) -> [u8; 32] {
    // First 32 bytes of BLAKE2b-64(ss || "sphinx-v1")
    let mut inp = Vec::with_capacity(41);
    inp.extend_from_slice(ss);
    inp.extend_from_slice(b"sphinx-v1");
    let h = blake2b_var(&inp, 64);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

fn old_k_mac(ss: &[u8; 32]) -> [u8; 32] {
    // Last 32 bytes of BLAKE2b-64(ss || "sphinx-v1")
    let mut inp = Vec::with_capacity(41);
    inp.extend_from_slice(ss);
    inp.extend_from_slice(b"sphinx-v1");
    let h = blake2b_var(&inp, 64);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[32..]);
    out
}

fn old_k_blind(ss: &[u8; 32]) -> [u8; 32] {
    // First 32 bytes of BLAKE2b-64(ss || "sphinx-v1-2")
    let mut inp = Vec::with_capacity(44);
    inp.extend_from_slice(ss);
    inp.extend_from_slice(b"sphinx-v1-2");
    let h = blake2b_var(&inp, 64);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

fn old_k_pay(ss: &[u8; 32]) -> [u8; 32] {
    // Last 32 bytes of BLAKE2b-64(ss || "sphinx-v1-2")
    let mut inp = Vec::with_capacity(44);
    inp.extend_from_slice(ss);
    inp.extend_from_slice(b"sphinx-v1-2");
    let h = blake2b_var(&inp, 64);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[32..]);
    out
}

fn old_k_reply(ss: &[u8; 32]) -> [u8; 32] {
    // BLAKE2b-32(ss || "sphinx-v1-reply")
    let mut inp = Vec::with_capacity(47);
    inp.extend_from_slice(ss);
    inp.extend_from_slice(b"sphinx-v1-reply");
    let h = blake2b_var(&inp, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..]);
    out
}

// ── Reference implementations of NEW derivation (C04-4) ──────────────────────

fn new_derive(ss: &[u8; 32], label: &[u8]) -> [u8; 32] {
    // BLAKE2b-32(ss || label) — one independent call per key
    let mut inp = Vec::with_capacity(32 + label.len());
    inp.extend_from_slice(ss);
    inp.extend_from_slice(label);
    let h = blake2b_var(&inp, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..]);
    out
}

// ── C04-4 regression: new derivation differs from old ────────────────────────

/// k_enc: new label "zero-sphinx-v1-enc" with BLAKE2b-32 ≠ old first-half of BLAKE2b-64("sphinx-v1")
#[test]
fn c04_4_k_enc_differs_from_old() {
    init();
    for seed in [0x00u8, 0x42, 0xAA, 0xFF] {
        let ss = [seed; 32];
        assert_ne!(
            old_k_enc(&ss),
            new_derive(&ss, b"zero-sphinx-v1-enc"),
            "C04-4: k_enc must differ from old derivation for seed 0x{:02X}",
            seed
        );
    }
}

/// k_mac: new label "zero-sphinx-v1-mac" ≠ old second-half of BLAKE2b-64("sphinx-v1")
#[test]
fn c04_4_k_mac_differs_from_old() {
    init();
    for seed in [0x00u8, 0x42, 0xAA, 0xFF] {
        let ss = [seed; 32];
        assert_ne!(
            old_k_mac(&ss),
            new_derive(&ss, b"zero-sphinx-v1-mac"),
            "C04-4: k_mac must differ from old derivation for seed 0x{:02X}",
            seed
        );
    }
}

/// k_blind: new label "zero-sphinx-v1-blind" ≠ old first-half of BLAKE2b-64("sphinx-v1-2")
#[test]
fn c04_4_k_blind_differs_from_old() {
    init();
    for seed in [0x00u8, 0x42, 0xAA, 0xFF] {
        let ss = [seed; 32];
        assert_ne!(
            old_k_blind(&ss),
            new_derive(&ss, b"zero-sphinx-v1-blind"),
            "C04-4: k_blind must differ from old derivation for seed 0x{:02X}",
            seed
        );
    }
}

/// k_pay: new label "zero-sphinx-v1-pay" ≠ old second-half of BLAKE2b-64("sphinx-v1-2")
#[test]
fn c04_4_k_pay_differs_from_old() {
    init();
    for seed in [0x00u8, 0x42, 0xAA, 0xFF] {
        let ss = [seed; 32];
        assert_ne!(
            old_k_pay(&ss),
            new_derive(&ss, b"zero-sphinx-v1-pay"),
            "C04-4: k_pay must differ from old derivation for seed 0x{:02X}",
            seed
        );
    }
}

/// k_reply: new label "zero-sphinx-v1-reply" ≠ old "sphinx-v1-reply"
/// (both use BLAKE2b-32; only the label string differs)
#[test]
fn c04_4_k_reply_differs_from_old() {
    init();
    for seed in [0x00u8, 0x42, 0xAA, 0xFF] {
        let ss = [seed; 32];
        assert_ne!(
            old_k_reply(&ss),
            new_derive(&ss, b"zero-sphinx-v1-reply"),
            "C04-4: k_reply must differ from old derivation for seed 0x{:02X}",
            seed
        );
    }
}

// ── C04-4 completeness: new derivations are deterministic ────────────────────

/// All five new key derivations are deterministic (same input → same output).
#[test]
fn c04_4_all_keys_deterministic() {
    init();
    let ss = [0x55u8; 32];
    let labels: &[(&[u8], &str)] = &[
        (b"zero-sphinx-v1-enc", "k_enc"),
        (b"zero-sphinx-v1-mac", "k_mac"),
        (b"zero-sphinx-v1-blind", "k_blind"),
        (b"zero-sphinx-v1-pay", "k_pay"),
        (b"zero-sphinx-v1-reply", "k_reply"),
    ];
    for (label, name) in labels {
        let k1 = new_derive(&ss, label);
        let k2 = new_derive(&ss, label);
        assert_eq!(k1, k2, "{} derivation must be deterministic", name);
    }
}

// ── C04-4 label hygiene: all five keys are distinct ──────────────────────────

/// No two keys share the same value for any given shared secret.
/// Proves the five labels are non-colliding under BLAKE2b.
#[test]
fn c04_4_all_keys_are_distinct() {
    init();
    let ss = [0x33u8; 32];
    let k_enc = new_derive(&ss, b"zero-sphinx-v1-enc");
    let k_mac = new_derive(&ss, b"zero-sphinx-v1-mac");
    let k_blind = new_derive(&ss, b"zero-sphinx-v1-blind");
    let k_pay = new_derive(&ss, b"zero-sphinx-v1-pay");
    let k_reply = new_derive(&ss, b"zero-sphinx-v1-reply");

    assert_ne!(k_enc, k_mac, "k_enc must differ from k_mac");
    assert_ne!(k_enc, k_blind, "k_enc must differ from k_blind");
    assert_ne!(k_enc, k_pay, "k_enc must differ from k_pay");
    assert_ne!(k_enc, k_reply, "k_enc must differ from k_reply");
    assert_ne!(k_mac, k_blind, "k_mac must differ from k_blind");
    assert_ne!(k_mac, k_pay, "k_mac must differ from k_pay");
    assert_ne!(k_mac, k_reply, "k_mac must differ from k_reply");
    assert_ne!(k_blind, k_pay, "k_blind must differ from k_pay");
    assert_ne!(k_blind, k_reply, "k_blind must differ from k_reply");
    assert_ne!(k_pay, k_reply, "k_pay must differ from k_reply");
}

/// Key-sensitivity: different shared secrets produce different derived keys.
#[test]
fn c04_4_keys_are_key_sensitive() {
    init();
    let ss1 = [0x11u8; 32];
    let ss2 = [0x22u8; 32];
    for label in [
        b"zero-sphinx-v1-enc".as_slice(),
        b"zero-sphinx-v1-mac",
        b"zero-sphinx-v1-blind",
        b"zero-sphinx-v1-pay",
        b"zero-sphinx-v1-reply",
    ] {
        assert_ne!(
            new_derive(&ss1, label),
            new_derive(&ss2, label),
            "label {:?}: different shared secrets must produce different keys",
            label
        );
    }
}

// ── Label prefix-freedom check ───────────────────────────────────────────────

/// No new label is a byte-prefix of another.
/// BLAKE2b is not vulnerable to prefix confusion, but this documents label hygiene.
#[test]
fn c04_4_labels_are_prefix_free() {
    let labels: &[&[u8]] = &[
        b"zero-sphinx-v1-enc",
        b"zero-sphinx-v1-mac",
        b"zero-sphinx-v1-blind",
        b"zero-sphinx-v1-pay",
        b"zero-sphinx-v1-reply",
    ];
    for (i, a) in labels.iter().enumerate() {
        for (j, b) in labels.iter().enumerate() {
            if i == j {
                continue;
            }
            assert!(
                !a.starts_with(b) && !b.starts_with(a),
                "labels {:?} and {:?} must not be prefixes of each other",
                a,
                b
            );
        }
    }
}
