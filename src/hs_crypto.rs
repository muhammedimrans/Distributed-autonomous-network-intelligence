//! Hidden-service reply-key/MAC primitives, relocated out of `sphinx.rs`
//! (ADR 0036, `document/decisions/0036-hs-reply-mac-independence.md`).
//!
//! This is a pure relocation, not a redesign: both functions are moved
//! verbatim, same bodies, same signatures. `sphinx.rs` retains
//! `verify_reply_mac` (calls back into `compute_reply_mac` here) and every
//! other Sphinx-packet-format function; only these two functions moved,
//! because hidden services depend on them without depending on anything
//! else Sphinx-packet-specific in `sphinx.rs`. See the ADR for why this
//! removes HS's incidental dependency on `sphinx.rs` surviving, without
//! making HS "V3-native" in any sense.

/// Compute a 32-byte BLAKE2b MAC over `body` keyed by `k_reply`.
/// Domain-separated to prevent cross-protocol confusion.
pub fn compute_reply_mac(k_reply: &[u8; 32], body: &[u8]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 19 + body.len());
    inp.extend_from_slice(k_reply);
    inp.extend_from_slice(b"sphinx-v1-reply-mac");
    inp.extend_from_slice(body);
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// Derive a reply-authentication key for the classical relay path (MSG_RELAY).
/// Uses the circuit's shared secret and a domain separator distinct from the
/// Sphinx per-hop k_reply to prevent cross-context confusion.
pub fn derive_relay_reply_key(circuit_key: &[u8; 32]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 22);
    inp.extend_from_slice(circuit_key);
    inp.extend_from_slice(b"zero-v1-relay-reply-v1");
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut k = [0u8; 32];
    h.finalize_variable(&mut k).expect("output size matches");
    k
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Golden-value test (ADR 0036 Phase 2 requirement): before this
    /// relocation, no test anywhere in the tree called the *real*
    /// `derive_relay_reply_key`/`compute_reply_mac` with a fixed input and
    /// asserted a fixed expected output — `tests/w2_crypto_fix_tests.rs`
    /// only exercises its own, independent mirror implementation, and
    /// every other test reaches these functions only indirectly through
    /// full HS/relay traffic flows. Fixed input, fixed expected output,
    /// computed once from the implementation as it stood immediately after
    /// this move and hardcoded here — any future change to either
    /// function's behavior (not just its location) will be caught by this
    /// test, closing that gap.
    #[test]
    fn golden_values_for_relay_reply_key_and_mac() {
        let circuit_key: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];
        let relay_key = derive_relay_reply_key(&circuit_key);
        assert_eq!(
            relay_key,
            [
                0xf5, 0x3b, 0x53, 0xf9, 0x91, 0xa5, 0x2b, 0xf5, 0x3a, 0x30, 0x09, 0x53, 0xce, 0x64,
                0xfb, 0xaf, 0x97, 0x18, 0x47, 0x56, 0x2d, 0x90, 0x58, 0x9c, 0x2c, 0x84, 0x61, 0x75,
                0x63, 0x71, 0xf5, 0x8d,
            ],
            "derive_relay_reply_key output changed for a fixed input — this \
             must stay byte-identical across the ADR 0036 relocation"
        );

        let body: Vec<u8> = (0u8..64).collect();
        let mac = compute_reply_mac(&relay_key, &body);
        assert_eq!(
            mac,
            [
                0xb4, 0xc1, 0x5c, 0xb1, 0x97, 0xc6, 0xc0, 0xd9, 0x43, 0x7a, 0xaf, 0x2e, 0xe9, 0x8a,
                0xb8, 0xf4, 0x8e, 0xce, 0x01, 0x96, 0x16, 0x42, 0x07, 0x0d, 0xc4, 0x53, 0xf4, 0x39,
                0x99, 0x43, 0x91, 0xb3,
            ],
            "compute_reply_mac output changed for a fixed input — this must \
             stay byte-identical across the ADR 0036 relocation"
        );

        // Cross-check against sphinx.rs's own verify_reply_mac, which now
        // calls back into compute_reply_mac here (ADR 0036) — proves the
        // call-path change didn't alter what verify_reply_mac accepts.
        assert!(crate::sphinx::verify_reply_mac(&relay_key, &body, &mac));
    }
}
