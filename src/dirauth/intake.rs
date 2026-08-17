//! DirAuth-side descriptor intake — C3-2.
//!
//! Converts a dual-signature-verified [`RelayDescriptor`] (§3.2, self-
//! published by a relay via `relay_publish::build_self_descriptor`) into the
//! [`RelayListing`] shape a DirAuth includes in its own [`ConsensusVote`]
//! (§2.3, `ConsensusVoteContent.relays`). Pure transformation over already-
//! specified, already-implemented structures (JCS canonicalization,
//! `dual_sign`/`dual_verify`) — introduces no new wire format.
//!
//! The network channel a DirAuth would use to *receive* a submitted
//! descriptor from a relay operator is not implemented anywhere in this
//! repository (see `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md`
//! Decision 3 item 4) — this module covers the step immediately after
//! receipt: verify, then ingest. It does not open a listener or a new
//! endpoint.
//!
//! [`RelayDescriptor`]: crate::descriptor::RelayDescriptor
//! [`ConsensusVote`]: super::vote::ConsensusVote

use crate::descriptor::RelayDescriptor;

use super::vote::RelayListing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntakeError {
    /// `RelayDescriptor::verify()` returned false — the descriptor's dual
    /// signature does not cover its own claimed content, or was not
    /// produced by the identity keys it claims. Never ingested.
    InvalidSignature,
}

impl std::fmt::Display for IntakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSignature => {
                write!(f, "relay descriptor failed dual-signature verification")
            }
        }
    }
}

impl std::error::Error for IntakeError {}

/// Verify `desc`'s dual signature, then copy its content into a
/// `RelayListing` — the shape a DirAuth places into its own vote.
///
/// Refuses to ingest an unverified descriptor: a DirAuth must never propose
/// a relay's key material (including `onion_keys.ml_kem_768`) into
/// consensus voting without having independently checked that material was
/// actually signed by that relay's own identity keys — CLAUDE.md "Relay key
/// handling": never verify against a key read off the wire without an
/// independent check.
pub fn ingest_relay_descriptor(desc: &RelayDescriptor) -> Result<RelayListing, IntakeError> {
    if !desc.verify() {
        return Err(IntakeError::InvalidSignature);
    }
    Ok(RelayListing {
        fingerprint: desc.fingerprint.clone(),
        roles: desc.roles.clone(),
        identity: desc.identity.clone(),
        onion_keys: desc.onion_keys.clone(),
        endpoints: desc.endpoints.clone(),
        capabilities: desc.capabilities.clone(),
        exit_policy: desc.exit_policy.clone(),
        bandwidth: desc.bandwidth.clone(),
        family: desc.family.clone(),
        contact: desc.contact.clone(),
        stake: desc.stake.clone(),
        version: desc.version.clone(),
        published: desc.published.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_install::{generate_identity, NodeRole};
    use crate::relay_publish::build_self_descriptor;

    #[test]
    fn ingest_carries_real_ml_kem_768_into_listing() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.20:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let listing = ingest_relay_descriptor(&desc).expect("verified descriptor must ingest");
        assert_eq!(listing.onion_keys.ml_kem_768, identity.ml_kem_768_pk);
        assert_eq!(listing.fingerprint, desc.fingerprint);
    }

    #[test]
    fn ingest_rejects_tampered_descriptor() {
        let identity = generate_identity(NodeRole::Mix, "203.0.113.21:9002".to_string());
        let mut desc = build_self_descriptor(&identity).expect("build");
        // Tamper the onion key after signing — the classic "swap the key,
        // keep the signature bytes" attack this must reject.
        desc.onion_keys.ml_kem_768 = hex::encode(vec![0xEEu8; crate::crypto::MLKEM768_EK_SIZE]);
        let err = ingest_relay_descriptor(&desc).unwrap_err();
        assert_eq!(err, IntakeError::InvalidSignature);
    }

    #[test]
    fn ingest_rejects_unsigned_descriptor() {
        let identity = generate_identity(NodeRole::Exit, "203.0.113.22:9003".to_string());
        let mut desc = build_self_descriptor(&identity).expect("build");
        desc.signatures.clear();
        let err = ingest_relay_descriptor(&desc).unwrap_err();
        assert_eq!(err, IntakeError::InvalidSignature);
    }
}
