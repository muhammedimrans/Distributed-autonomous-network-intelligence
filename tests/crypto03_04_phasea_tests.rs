//! CRYPTO-03/04 Phase A integration tests — pq_auth_derive_circuit_key domain
//! separation (C04-2).
//!
//! Test set covers:
//!   1. Characterisation: the new labelled KDF produces different output than the
//!      old bare BLAKE2b(ss_x || ss_pq) (proves the label was actually applied).
//!   2. Client/server agreement: same shared-secret inputs → same circuit_key.
//!   3. Input sensitivity: distinct inputs → distinct outputs.
//!   4. Output length: always 32 bytes.
//!   5. Label prefix: output differs from a KDF that uses any other label.
//!   6. Input-order sensitivity: swapping ss_x and ss_pq changes the key.

use zero_protocol::pq_kdf::pq_auth_derive_circuit_key;

fn init() {}

// ── Characterisation reference ────────────────────────────────────────────────

/// Replicates the old (pre-Phase-A) KDF: BLAKE2b-256(ss_x || ss_pq), no label.
/// Used only as a reference to confirm the migration changed the output.
fn old_kdf_no_label(ss_x: &[u8; 32], ss_pq: &[u8; 32]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(ss_pq);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&ikm);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

// ── Required tests ────────────────────────────────────────────────────────────

/// C04-2 characterisation: the labelled KDF must produce a different output than
/// the old bare BLAKE2b(ss_x || ss_pq).  If this test fails the label was not
/// applied.
#[test]
fn pq_kdf_domain_label_changes_output() {
    init();
    let ss_x = [0xAAu8; 32];
    let ss_pq = [0xBBu8; 32];

    let old = old_kdf_no_label(&ss_x, &ss_pq);
    let new = pq_auth_derive_circuit_key(&ss_x, &ss_pq);

    assert_ne!(
        old, new,
        "C04-2: labelled KDF must differ from unlabelled BLAKE2b(ss_x || ss_pq)"
    );
}

/// Client and server both call pq_auth_derive_circuit_key with the same shared
/// secrets.  They must derive identical circuit keys.
#[test]
fn pq_kdf_client_server_agree_after_label() {
    init();
    let ss_x = [0x11u8; 32];
    let ss_pq = [0x22u8; 32];

    let client_key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);
    let server_key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);

    assert_eq!(
        client_key, server_key,
        "client and server must derive identical circuit_key from the same (ss_x, ss_pq)"
    );
}

/// Different (ss_x, ss_pq) pairs must produce different circuit keys.
#[test]
fn pq_kdf_different_inputs_different_outputs() {
    init();
    let ss_x_a = [0x01u8; 32];
    let ss_pq_a = [0x02u8; 32];
    let ss_x_b = [0x03u8; 32];
    let ss_pq_b = [0x04u8; 32];

    let key_a = pq_auth_derive_circuit_key(&ss_x_a, &ss_pq_a);
    let key_b = pq_auth_derive_circuit_key(&ss_x_b, &ss_pq_b);

    assert_ne!(
        key_a, key_b,
        "distinct shared secrets must produce distinct circuit keys"
    );
}

// ── Additional correctness tests ──────────────────────────────────────────────

/// Output must always be exactly 32 bytes.
#[test]
fn pq_kdf_output_is_32_bytes() {
    init();
    let ss_x = [0xCCu8; 32];
    let ss_pq = [0xDDu8; 32];
    let key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);
    assert_eq!(key.len(), 32, "circuit_key must be 32 bytes");
}

/// Swapping ss_x and ss_pq must produce a different key (the label alone does
/// not neutralise input-order sensitivity, but input-order matters here
/// because ss_x and ss_pq are semantically distinct).
#[test]
fn pq_kdf_input_order_matters() {
    init();
    let ss_x = [0x55u8; 32];
    let ss_pq = [0x66u8; 32];

    let forward = pq_auth_derive_circuit_key(&ss_x, &ss_pq);
    let swapped = pq_auth_derive_circuit_key(&ss_pq, &ss_x);

    assert_ne!(
        forward, swapped,
        "swapping ss_x and ss_pq must produce a different key"
    );
}

/// The KDF must produce a different output for a different label (guards against
/// accidentally using a different label string in future code).
#[test]
fn pq_kdf_label_specificity() {
    init();
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };

    let ss_x = [0x77u8; 32];
    let ss_pq = [0x88u8; 32];

    // Construct a KDF with a similar but different label
    let wrong_label = b"zero-pq-v2-ck:";
    let mut ikm_wrong = Vec::with_capacity(wrong_label.len() + 64);
    ikm_wrong.extend_from_slice(wrong_label);
    ikm_wrong.extend_from_slice(&ss_x);
    ikm_wrong.extend_from_slice(&ss_pq);
    let mut key_wrong = [0u8; 32];
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&ikm_wrong);
    h.finalize_variable(&mut key_wrong)
        .expect("output size matches");

    let key_correct = pq_auth_derive_circuit_key(&ss_x, &ss_pq);

    assert_ne!(
        key_correct, key_wrong,
        "the exact label string must be \"zero-pq-v1-ck:\" — any variation changes the output"
    );
}

/// Determinism: two consecutive calls with the same inputs must return the same key.
#[test]
fn pq_kdf_is_deterministic() {
    init();
    let ss_x = [0x99u8; 32];
    let ss_pq = [0xFFu8; 32];

    let k1 = pq_auth_derive_circuit_key(&ss_x, &ss_pq);
    let k2 = pq_auth_derive_circuit_key(&ss_x, &ss_pq);
    assert_eq!(k1, k2, "KDF must be deterministic");
}

/// All-zero inputs still produce a non-zero, labelled output.
#[test]
fn pq_kdf_zero_inputs_produce_nonzero_output() {
    init();
    let ss_x = [0u8; 32];
    let ss_pq = [0u8; 32];
    let key = pq_auth_derive_circuit_key(&ss_x, &ss_pq);
    assert_ne!(
        key, [0u8; 32],
        "KDF output must not be all-zeros even for all-zero inputs"
    );
}
