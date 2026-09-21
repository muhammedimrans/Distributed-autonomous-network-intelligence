//! Shared classical onion-layer builder (Code Health Audit finding D4).
//!
//! `vpn.rs` and `client.rs` each carried their own copy of this function —
//! confirmed byte-for-byte identical in logic (only `client.rs`'s harmless
//! `assert_eq!(n, sessions.len())` and a cosmetic parameter name differed).
//! Consolidated here; both call sites now delegate. Zero behavior change —
//! the assert was already implied by both originals' `sessions[n - 1]`/
//! `sessions[i]` indexing (an out-of-bounds `sessions` would already panic
//! in both, just with a different message/location).

use crate::crypto::{self, SessionKeys};
use crate::packet::RelayPayload;

/// Layer `ip_pkt` in reverse-hop order: innermost = exit's `RelayPayload::Data`,
/// each hop outward wraps the previous blob in a `RelayPayload::Hop` and
/// re-encrypts with that hop's `circuit_key`. `hops[i+1]` is embedded as the
/// next-hop address for relay `i`'s wrapper.
pub fn build_onion(hops: &[String], sessions: &[SessionKeys], ip_pkt: &[u8]) -> Vec<u8> {
    let n = hops.len();
    assert_eq!(n, sessions.len());

    let exit_payload = RelayPayload::Data(ip_pkt.to_vec()).serialize();
    let mut blob = crypto::onion_encrypt(&sessions[n - 1].circuit_key, &exit_payload, None);

    for i in (0..n - 1).rev() {
        let relay = RelayPayload::Hop {
            next_hop: hops[i + 1].clone(),
            inner_onion: blob,
        }
        .serialize();
        blob = crypto::onion_encrypt(&sessions[i].circuit_key, &relay, None);
    }

    blob
}
