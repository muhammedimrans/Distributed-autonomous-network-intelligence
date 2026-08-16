//! Phase 1B PQ-authenticated circuit-key derivation.
//!
//! Single canonical implementation used by both the client (daemon.rs) and the
//! server (node.rs). Exposing it as a library module allows integration tests to
//! verify both sides derive identical keys from the same shared secrets.

/// Derive the 256-bit circuit key for a 0x31 (PQ-authenticated) handshake.
///
/// ```text
/// circuit_key = BLAKE2b-256("zero-pq-v1-ck:" || ss_x || ss_pq)
/// ```
///
/// The `"zero-pq-v1-ck:"` label (C04-2 fix) provides domain separation from
/// other BLAKE2b KDFs that consume 64 bytes of shared-secret material.
/// Without the label, `BLAKE2b(ss_x || ss_pq)` is structurally identical to
/// any other 64-byte unkeyed BLAKE2b call in the protocol.
pub fn pq_auth_derive_circuit_key(ss_x: &[u8; 32], ss_pq: &[u8; 32]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    const LABEL: &[u8] = b"zero-pq-v1-ck:";
    let mut ikm = Vec::with_capacity(LABEL.len() + 64);
    ikm.extend_from_slice(LABEL);
    ikm.extend_from_slice(ss_x);
    ikm.extend_from_slice(ss_pq);
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&ikm);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}
