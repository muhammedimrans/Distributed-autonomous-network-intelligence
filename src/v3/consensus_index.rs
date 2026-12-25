//! ADR 0028 — local, verified-consensus-backed index a relay uses to
//! resolve an `EXTEND` message's `next_hop_fingerprint` and to reverse-
//! resolve an upstream peer's address to its consensus identity.
//!
//! Built from the same `directory::NodeList` every relay already fetches
//! (`DirectoryClient::fetch_nodes()`) — this module only retains and
//! indexes it; it adds no new consensus field, no new fetch path, and no
//! new trust source. Per CLAUDE.md's relay-key-handling invariant, this is
//! the ONLY place next-hop identity or address is ever resolved from —
//! never from the wire.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use zeroize::Zeroizing;

use crate::directory::{NodeList, RemoteNode};

/// Decode a `"b2:" + 64-hex-char` fingerprint string into the raw 32-byte
/// digest `fingerprint_from_ml_dsa65_pk` computes. Returns `None` for any
/// malformed or empty fingerprint (nodes sourced outside verified consensus
/// carry an empty fingerprint by convention — see `RemoteNode::fingerprint`).
pub(crate) fn fingerprint_string_to_digest(s: &str) -> Option<[u8; 32]> {
    let hex_part = s.strip_prefix("b2:").unwrap_or(s);
    let bytes = hex::decode(hex_part).ok()?;
    <[u8; 32]>::try_from(bytes).ok()
}

/// Local, per-relay index over the verified consensus's node list —
/// resolves a next-hop fingerprint to its consensus record, and reverse-
/// resolves a peer address to its consensus record (used to decide whether
/// an upstream/downstream peer is itself a relay for link-key purposes).
#[derive(Default)]
pub(crate) struct ConsensusNodeIndex {
    by_fingerprint: HashMap<[u8; 32], RemoteNode>,
    by_address: HashMap<SocketAddr, RemoteNode>,
    /// Keys of this relay's links to others (ADR 0028), once computed. Every cell
    /// needs one and it takes a key exchange. They belong to this consensus and go
    /// with it, so a relay that is no longer listed cannot use its old one.
    link_keys: Mutex<HashMap<SocketAddr, Zeroizing<[u8; 32]>>>,
}

impl ConsensusNodeIndex {
    pub(crate) fn build(list: &NodeList) -> Self {
        let mut by_fingerprint = HashMap::new();
        let mut by_address = HashMap::new();
        let all = list
            .guards
            .iter()
            .chain(list.relays.iter())
            .chain(list.mix_nodes.iter())
            .chain(list.exits.iter());
        for node in all {
            if let Some(digest) = fingerprint_string_to_digest(&node.fingerprint) {
                by_fingerprint.insert(digest, node.clone());
            }
            if let Ok(addr) = node.address.parse::<SocketAddr>() {
                by_address.insert(addr, node.clone());
            }
        }
        Self {
            by_fingerprint,
            by_address,
            link_keys: Mutex::default(),
        }
    }

    /// The `header_mac` key for the link to `peer`, who is a relay in this
    /// consensus: `None` if not, and `Some(None)` if its key is unusable. There is
    /// one index for each relay, so `my_sk` is always the same.
    pub(crate) fn link_key(
        &self,
        peer: &SocketAddr,
        my_sk: &[u8; 32],
        my_fingerprint: &[u8; 32],
    ) -> Option<Option<[u8; 32]>> {
        let node = self.by_address.get(peer)?;
        let mut known = self.link_keys.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = known.get(peer) {
            return Some(Some(**key));
        }
        let key = hex::decode(&node.x25519_pk)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .zip(fingerprint_string_to_digest(&node.fingerprint))
            .and_then(|(theirs, fingerprint)| {
                crate::handshake_runtime::derive_link_hdr_key(
                    my_sk,
                    &theirs,
                    my_fingerprint,
                    &fingerprint,
                )
            });
        if let Some(key) = key {
            known.insert(*peer, Zeroizing::new(key));
        }
        Some(key)
    }

    /// ADR 0028 §10/§12: resolve `next_hop_fingerprint` against this
    /// relay's own verified consensus. Returns `None` for an unknown
    /// fingerprint — caller MUST fail closed (silent discard).
    pub(crate) fn resolve_fingerprint(&self, digest: &[u8; 32]) -> Option<&RemoteNode> {
        self.by_fingerprint.get(digest)
    }

    /// Reverse-resolve a physical peer address to its consensus identity —
    /// used only to decide whether header_mac for a session should be
    /// verified against the client-shared session key (peer not a known
    /// relay — i.e. hop 0's real client) or the static-ECDH link key (peer
    /// is a known relay — hop 1+ forwarding). Never used for anything else;
    /// this is a local classification, not a trust decision.
    pub(crate) fn resolve_address(&self, addr: &SocketAddr) -> Option<&RemoteNode> {
        self.by_address.get(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(fingerprint: &str, address: &str) -> RemoteNode {
        RemoteNode {
            public_key: String::new(),
            address: address.to_string(),
            node_type: "relay".to_string(),
            bandwidth: 0,
            uptime: 0.0,
            weight: 0,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: fingerprint.to_string(),
            family: vec![],
            stake: Default::default(),
            revoked: false,
            network_attribution: None,
        }
    }

    #[test]
    fn test_fingerprint_string_to_digest_roundtrip() {
        let digest = crate::descriptor::fingerprint_digest_from_ml_dsa65_pk(b"test-key");
        let s = crate::descriptor::fingerprint_from_ml_dsa65_pk(b"test-key");
        assert_eq!(fingerprint_string_to_digest(&s), Some(digest));
    }

    #[test]
    fn test_fingerprint_string_to_digest_rejects_malformed() {
        assert_eq!(fingerprint_string_to_digest(""), None);
        assert_eq!(fingerprint_string_to_digest("b2:not-hex"), None);
        assert_eq!(fingerprint_string_to_digest("b2:aabb"), None); // too short
    }

    /// Both ends of a link compute the same key, a repeated question gets the same
    /// answer, and a relay that left the consensus gets none.
    #[test]
    fn link_keys_belong_to_their_consensus() {
        use x25519_dalek::{PublicKey, StaticSecret};
        let relay = |n: u8| {
            let fingerprint = crate::descriptor::fingerprint_from_ml_dsa65_pk(&[n]);
            let mut r = node(&fingerprint, &format!("192.0.2.{n}:9001"));
            r.x25519_pk = hex::encode(PublicKey::from(&StaticSecret::from([n; 32])).as_bytes());
            let digest = fingerprint_string_to_digest(&fingerprint).unwrap();
            (r.address.parse::<SocketAddr>().unwrap(), digest, r)
        };
        let ((a, fa, ra), (b, fb, rb)) = (relay(1), relay(2));
        let index = |nodes: Vec<RemoteNode>| {
            ConsensusNodeIndex::build(&NodeList {
                relays: nodes,
                guards: vec![],
                mix_nodes: vec![],
                exits: vec![],
                online_nodes: 0,
                total_nodes: 0,
            })
        };
        let both = index(vec![ra.clone(), rb]);
        let at_a = both.link_key(&b, &[1; 32], &fa).unwrap().unwrap();
        assert_eq!(both.link_key(&b, &[1; 32], &fa), Some(Some(at_a)));
        assert_eq!(both.link_key(&a, &[2; 32], &fb), Some(Some(at_a)));
        assert_eq!(index(vec![ra]).link_key(&b, &[1; 32], &fa), None);
    }

    #[test]
    fn test_index_resolves_by_fingerprint_and_address() {
        let fp_str = crate::descriptor::fingerprint_from_ml_dsa65_pk(b"mix1-key");
        let fp_digest = fingerprint_string_to_digest(&fp_str).unwrap();
        let list = NodeList {
            guards: vec![],
            relays: vec![node(&fp_str, "127.0.0.1:9101")],
            mix_nodes: vec![],
            exits: vec![],
            online_nodes: 1,
            total_nodes: 1,
        };
        let idx = ConsensusNodeIndex::build(&list);

        let resolved = idx.resolve_fingerprint(&fp_digest).expect("must resolve");
        assert_eq!(resolved.address, "127.0.0.1:9101");

        let addr: SocketAddr = "127.0.0.1:9101".parse().unwrap();
        let by_addr = idx.resolve_address(&addr).expect("must reverse-resolve");
        assert_eq!(by_addr.fingerprint, fp_str);
    }

    #[test]
    fn test_index_unknown_fingerprint_and_address_resolve_to_none() {
        let idx = ConsensusNodeIndex::build(&NodeList {
            guards: vec![],
            relays: vec![],
            mix_nodes: vec![],
            exits: vec![],
            online_nodes: 0,
            total_nodes: 0,
        });
        assert!(idx.resolve_fingerprint(&[0x42u8; 32]).is_none());
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(idx.resolve_address(&addr).is_none());
    }

    #[test]
    fn test_index_skips_nodes_with_empty_fingerprint() {
        // A node without a consensus identity must never be indexed as a resolvable next hop.
        let list = NodeList {
            guards: vec![node("", "127.0.0.1:9201")],
            relays: vec![],
            mix_nodes: vec![],
            exits: vec![],
            online_nodes: 1,
            total_nodes: 1,
        };
        let idx = ConsensusNodeIndex::build(&list);
        assert_eq!(idx.by_fingerprint.len(), 0);
        // Address is still indexed (harmless — resolve_address is only a
        // local relay-vs-client classification, not a trust decision), but
        // resolve_fingerprint is the only path used for next-hop trust.
        let addr: SocketAddr = "127.0.0.1:9201".parse().unwrap();
        assert!(idx.resolve_address(&addr).is_some());
    }
}
