//! P3 — Guard-bound, non-transferable increments. Binds each increment to
//! the Guard's existing long-term relay identity key and requires
//! bilateral (client + Guard) spend authorization. Reuses the existing
//! dual-sign primitive (`crate::crypto::dual_sign`/`dual_verify`, wrapped
//! by [`super::identity`]) rather than inventing a new one
//! (`PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2, P3: "reuse existing
//! mature signing/key primitives... do not invent a new cryptographic
//! primitive").
//!
//! Unbound/bearer construction was explicitly disqualified during design:
//! it would violate B′'s own non-transferability property by construction,
//! not merely score lower. This module has no API that lets an increment
//! be redeemed by anything other than the exact Guard it was bound to.

use super::denomination::Denomination;
use super::identity::{self, DualPublicKey};
use super::version::ProtocolVersion;
use crate::crypto::DualSignature;
use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};

/// The Guard's existing long-term relay identity — the same key material
/// already used for relay descriptor signing. This module does not mint a
/// new Guard-identity concept.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct GuardId(pub DualPublicKey);

/// A client credential's issuance-bound signing identity.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ClientCredentialId(pub DualPublicKey);

/// Bilateral spend authorization: both the client and the bound Guard must
/// sign the same increment-closure message before it is eligible for
/// redemption. Neither signature alone is sufficient.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GuardBoundIncrement {
    pub guard: GuardId,
    pub client_credential: ClientCredentialId,
    pub value: Denomination,
    pub epoch_id: u64,
    /// Per-increment uniqueness material, chosen by the client and bound
    /// into the signed message. Without this, two distinct increments
    /// closed by the same client to the same Guard within the same epoch
    /// — always possible under P1's single, fixed denomination — would
    /// sign identical bytes and collide onto the same nullifier. This
    /// field is what makes every increment individually distinguishable
    /// for P8's duplicate-detection requirement; it was a latent gap in
    /// the original binding message, closed as part of implementing P8.
    pub nonce: [u8; 16],
    /// P9 — the version whose domain-separation tag this message was
    /// signed under. Part of the signed bytes (see `binding_message`), so
    /// a version cannot be spoofed after the fact: claiming a different
    /// `version` here breaks both signatures.
    pub version: ProtocolVersion,
    pub client_sig: DualSignature,
    pub guard_sig: DualSignature,
}

/// `pub` rather than private: reused directly by `#[cfg(test)] mod
/// tests` and by external verification harnesses to build real signed
/// fixtures without duplicating this logic. A pure, stateless function —
/// exposing it carries no security implication; `verify_bilateral` and
/// `nullifier` are the operations that actually matter and remain the
/// only way to validate or key a real increment.
pub fn binding_message(
    version: ProtocolVersion,
    guard: &GuardId,
    client: &ClientCredentialId,
    value: Denomination,
    epoch_id: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
    // Domain-separated, non-transferable, version-bound binding message:
    // (version, guard, client, value, epoch, nonce). Binding the version
    // tag and the Guard identity into the signed message is what makes a
    // signature meaningless if replayed against a different version or a
    // different Guard (P9, P3).
    let mut m = version.tag("increment");
    m.extend_from_slice(&guard.0.ml_dsa65);
    m.extend_from_slice(&guard.0.ed25519);
    m.extend_from_slice(&client.0.ml_dsa65);
    m.extend_from_slice(&client.0.ed25519);
    m.extend_from_slice(&value.0.to_be_bytes());
    m.extend_from_slice(&epoch_id.to_be_bytes());
    m.extend_from_slice(nonce);
    m
}

impl GuardBoundIncrement {
    /// Verifies both signatures cover the same (version, guard, client,
    /// value, epoch, nonce) tuple. Does NOT check that
    /// `guard`/`client_credential` are legitimate, currently-admitted
    /// identities — per CLAUDE.md's relay-key-handling invariant, that
    /// check is the caller's responsibility (verified consensus /
    /// credential issuance), kept out of this module by design. Also does
    /// NOT check version-policy eligibility (whether this version is
    /// currently accepted for new increments or redemption) — that is a
    /// separate, policy-level question answered by
    /// `version::VersionPolicy`, not a cryptographic one.
    pub fn verify_bilateral(&self) -> bool {
        let msg = binding_message(
            self.version,
            &self.guard,
            &self.client_credential,
            self.value,
            self.epoch_id,
            &self.nonce,
        );
        identity::verify(&self.guard.0, &msg, &self.guard_sig)
            && identity::verify(&self.client_credential.0, &msg, &self.client_sig)
    }

    /// Redemption is valid only if the redeeming Guard's identity matches
    /// the bound Guard exactly. There is no transfer path in this API —
    /// Guard A can never redeem Guard B's increment.
    pub fn redeemable_by(&self, redeeming_guard: &GuardId) -> bool {
        &self.guard == redeeming_guard
    }

    /// Deterministic nullifier derived from the full signed content
    /// (version, guard, client, value, epoch, nonce) via BLAKE2b-256 — the
    /// same primitive already used elsewhere in the codebase (e.g.
    /// `dirauth/sr.rs`'s commit-reveal beacon), not a new one. Two
    /// independently-authorized increments never collide (distinct
    /// nonces); a replayed submission of the exact same increment always
    /// maps to the same nullifier, which is exactly the double-spend
    /// property P8/I-1 need.
    pub fn nullifier(&self) -> super::accounting::Nullifier {
        let msg = binding_message(
            self.version,
            &self.guard,
            &self.client_credential,
            self.value,
            self.epoch_id,
            &self.nonce,
        );
        let mut h = Blake2bVar::new(32).expect("32");
        h.update(&msg);
        let mut out = [0u8; 32];
        let _ = h.finalize_variable(&mut out);
        super::accounting::Nullifier(out.to_vec())
    }
}
