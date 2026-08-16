//! Consensus vote — ADR 0005 §1 (`zero-consensus-vote`).
//!
//! Signing: JCS(content excluding `signatures[]`) → [`crate::crypto::dual_sign`].
//! Dual-verify required (AND). Does not reimplement crypto primitives.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use super::sr::{SrCommit, SrReveal};
use crate::crypto::{dual_sign, dual_verify, DualSignature, MLDSA65_SEED_LEN};
use crate::descriptor::{
    Bandwidth, Endpoint, ExitPolicy, IdentityKey, OnionKeys, SignatureEntry, Stake, ALG_ED25519,
    ALG_ML_DSA65,
};

/// §3.2-shaped relay listing inside a vote or consensus (no signatures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayListing {
    pub fingerprint: String,
    pub roles: Vec<String>,
    pub identity: Vec<IdentityKey>,
    pub onion_keys: OnionKeys,
    pub endpoints: Vec<Endpoint>,
    pub capabilities: Vec<String>,
    pub exit_policy: ExitPolicy,
    pub bandwidth: Bandwidth,
    pub family: Vec<String>,
    pub contact: String,
    pub stake: Stake,
    pub version: String,
    pub published: String,
}

/// ADR 0010 §2 — DirAuth-computed AS/provider/country for one relay, as a
/// single voter's claim inside `network_attribution`. Never populated from
/// anything the relay itself asserts — see ADR 0010 §1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNetworkInfo {
    pub fingerprint: String,
    /// 4-byte ASN (RFC 6793).
    pub as_number: u32,
    /// MAY be empty if the lookup dataset has no clean organization
    /// mapping for this ASN — `as_number`/`country` MUST NOT be present
    /// with a placeholder value under the same rule (ADR 0010 §2): if
    /// either is unknown, omit the entry entirely rather than encode it
    /// partially.
    pub provider: String,
    /// ISO 3166-1 alpha-2, uppercase.
    pub country: String,
}

/// Unsigned vote content (JCS signing input).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusVoteContent {
    pub doc_type: String,
    pub schema: u32,
    pub period: u64,
    pub voter: String,
    pub protocol_versions: Vec<String>,
    pub min_client_version: String,
    pub params: BTreeMap<String, u64>,
    pub relays: Vec<RelayListing>,
    pub families: Vec<Vec<String>>,
    pub bandwidth_weights: BTreeMap<String, u64>,
    /// ADR 0007 commit for target period (null during reveal-only votes).
    #[serde(default)]
    pub shared_random_commit: Option<SrCommit>,
    /// ADR 0007 reveal (null on commit-period vote).
    #[serde(default)]
    pub shared_random_reveal: Option<SrReveal>,
    pub revocations: Vec<String>,
    /// ADR 0010 — this voter's DirAuth-computed AS/provider/country claims.
    /// `#[serde(default)]` for the same backward-compat reason as
    /// `shared_random_commit`/`shared_random_reveal`: added after the
    /// original vote schema, existing vote/consensus fixtures predate it.
    #[serde(default)]
    pub network_attribution: Vec<RelayNetworkInfo>,
}

/// Full dual-signed vote document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusVote {
    pub doc_type: String,
    pub schema: u32,
    pub period: u64,
    pub voter: String,
    pub protocol_versions: Vec<String>,
    pub min_client_version: String,
    pub params: BTreeMap<String, u64>,
    pub relays: Vec<RelayListing>,
    pub families: Vec<Vec<String>>,
    pub bandwidth_weights: BTreeMap<String, u64>,
    #[serde(default)]
    pub shared_random_commit: Option<SrCommit>,
    #[serde(default)]
    pub shared_random_reveal: Option<SrReveal>,
    pub revocations: Vec<String>,
    /// ADR 0010 — see `ConsensusVoteContent::network_attribution`.
    #[serde(default)]
    pub network_attribution: Vec<RelayNetworkInfo>,
    pub signatures: Vec<SignatureEntry>,
}

impl ConsensusVote {
    /// `ConsensusVoteContent` is NOT derived from this struct — every
    /// field here that should be covered by the dual signature MUST be
    /// copied here explicitly. Nothing enforces that automatically; see
    /// `ConsensusDocument::canonical_bytes`'s `Body<'a>` for the same
    /// caution on the consensus-document side.
    pub fn content(&self) -> ConsensusVoteContent {
        ConsensusVoteContent {
            doc_type: self.doc_type.clone(),
            schema: self.schema,
            period: self.period,
            voter: self.voter.clone(),
            protocol_versions: self.protocol_versions.clone(),
            min_client_version: self.min_client_version.clone(),
            params: self.params.clone(),
            relays: self.relays.clone(),
            families: self.families.clone(),
            bandwidth_weights: self.bandwidth_weights.clone(),
            shared_random_commit: self.shared_random_commit.clone(),
            shared_random_reveal: self.shared_random_reveal.clone(),
            revocations: self.revocations.clone(),
            network_attribution: self.network_attribution.clone(),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json_canonicalizer::to_vec(&self.content()).map_err(|e| format!("JCS: {e}"))
    }

    /// Dual-sign content; `key_id` on both entries = `voter`.
    pub fn sign(
        &mut self,
        ml_dsa65_seed: &[u8; MLDSA65_SEED_LEN],
        ed25519_seed: &[u8; 32],
    ) -> Result<(), String> {
        let canonical = self.canonical_bytes()?;
        let dual = dual_sign(ml_dsa65_seed, ed25519_seed, &canonical)
            .ok_or_else(|| "dual_sign failed".to_string())?;
        self.signatures = vec![
            SignatureEntry {
                alg: ALG_ML_DSA65.to_string(),
                key_id: self.voter.clone(),
                sig: hex::encode(&dual.ml_dsa65),
            },
            SignatureEntry {
                alg: ALG_ED25519.to_string(),
                key_id: self.voter.clone(),
                sig: hex::encode(dual.ed25519),
            },
        ];
        Ok(())
    }

    /// Verify both signatures; `key_id` MUST equal `voter`.
    pub fn verify(&self, ml_dsa65_pk: &[u8], ed25519_pk: &[u8; 32]) -> bool {
        if self.signatures.iter().any(|s| s.key_id != self.voter) {
            return false;
        }
        let ml_sig = match self.signatures.iter().find(|s| s.alg == ALG_ML_DSA65) {
            Some(s) => match hex::decode(&s.sig) {
                Ok(b) => b,
                Err(_) => return false,
            },
            None => return false,
        };
        let ed_sig = match self.signatures.iter().find(|s| s.alg == ALG_ED25519) {
            Some(s) => match hex::decode(&s.sig) {
                Ok(b) => match <[u8; 64]>::try_from(b) {
                    Ok(a) => a,
                    Err(_) => return false,
                },
                Err(_) => return false,
            },
            None => return false,
        };
        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        dual_verify(
            ml_dsa65_pk,
            ed25519_pk,
            &canonical,
            &DualSignature {
                ml_dsa65: ml_sig,
                ed25519: ed_sig,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ed25519_generate_keypair, ml_dsa65_generate_keypair};
    use std::collections::BTreeMap;

    fn sample_vote(voter: &str) -> ConsensusVote {
        ConsensusVote {
            doc_type: "zero-consensus-vote".into(),
            schema: 3,
            period: 918342,
            voter: voter.into(),
            protocol_versions: vec!["3.0".into()],
            min_client_version: "3.0.0".into(),
            params: BTreeMap::from([("path_len_l2".into(), 3u64)]),
            relays: vec![],
            families: vec![],
            bandwidth_weights: BTreeMap::new(),
            shared_random_commit: None,
            shared_random_reveal: None,
            revocations: vec![],
            network_attribution: vec![],
            signatures: vec![],
        }
    }

    #[test]
    fn vote_dual_sign_verify_roundtrip() {
        let ml = ml_dsa65_generate_keypair();
        let (ed_pk, ed_sk) = ed25519_generate_keypair();
        let mut v = sample_vote("da-01");
        v.sign(&ml.seed, &ed_sk).expect("sign");
        assert_eq!(v.signatures.len(), 2);
        assert!(v.verify(&ml.verifying_key, &ed_pk));
        // Tamper Ed25519 alone → fail.
        let mut bad = v.clone();
        let sig = &mut bad
            .signatures
            .iter_mut()
            .find(|s| s.alg == ALG_ED25519)
            .unwrap()
            .sig;
        let mut b = hex::decode(&*sig).unwrap();
        b[0] ^= 1;
        *sig = hex::encode(b);
        assert!(!bad.verify(&ml.verifying_key, &ed_pk));
    }
}
