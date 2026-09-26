//! Post-quantum key derivation functions (C04-2 domain-separation fix).
//!
//! All hybrid shared-secret combinations use BLAKE2b-256 with explicit domain strings.

use blake2::{
    digest::{consts::U32, Digest},
    Blake2b,
};

/// Phase 1B KDF: circuit_key = BLAKE2b-256("zero-pq-v1-ck:" || ss_x || ss_pq).
///
/// Domain string `b"zero-pq-v1-ck:"` (15 bytes) ensures domain separation from other
/// uses of the shared secrets.
pub fn pq_auth_derive_circuit_key(ss_x: &[u8; 32], ss_pq: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(b"zero-pq-v1-ck:");
    hasher.update(ss_x);
    hasher.update(ss_pq);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}
