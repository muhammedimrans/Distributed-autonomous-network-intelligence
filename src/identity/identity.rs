//! Node identity — deterministic NodeID, Ed25519-anchored key bundle.
//!
//! Phase 1A: implements NodeIdentity and NodeKeyBundle.
//! NodeID = BLAKE2b-128(ed25519_pk).
//! KeyBundle proves the Ed25519 key owns both the X25519 and ML-KEM keys.
#![allow(dead_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

// ---------------------------------------------------------------------------
// NodeID computation
// ---------------------------------------------------------------------------

/// Compute a 16-byte node identifier from an Ed25519 public key.
/// NodeID = BLAKE2b(input=ed25519_pk, output_length=16, no key).
pub fn compute_node_id(ed25519_pk: &[u8; 32]) -> [u8; 16] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut h = Blake2bVar::new(16).expect("16 is a valid BLAKE2b output size");
    h.update(ed25519_pk);
    let mut out = [0u8; 16];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

// ---------------------------------------------------------------------------
// IdentityAlgorithm
// ---------------------------------------------------------------------------

/// The signing algorithm used for this identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityAlgorithm {
    Ed25519,
    /// Placeholder for ML-DSA-65 (FIPS 204) — not yet implemented.
    MlDsa65,
    /// Catch-all for future algorithm bytes not known to this version.
    Reserved(u8),
}

// ---------------------------------------------------------------------------
// NodeIdentity
// ---------------------------------------------------------------------------

/// A resolved node identity with stable NodeID derived from the Ed25519 key.
#[derive(Debug, Clone)]
pub struct NodeIdentity {
    pub node_id: [u8; 16],
    pub ed25519_pk: [u8; 32],
    pub created_at: u64,
    pub algorithm: IdentityAlgorithm,
}

impl NodeIdentity {
    /// Create a NodeIdentity from an Ed25519 public key.
    pub fn from_ed25519_pk(pk: &[u8; 32], created_at: u64) -> Self {
        let node_id = compute_node_id(pk);
        Self {
            node_id,
            ed25519_pk: *pk,
            created_at,
            algorithm: IdentityAlgorithm::Ed25519,
        }
    }

    /// Return the node ID as a human-readable hex string with a hyphen
    /// in the middle: e.g. `"aabbccdd-eeff0011"` (8+1+8 = 17 chars).
    pub fn display_id(&self) -> String {
        let hex = hex::encode(self.node_id);
        // hex is 32 chars; split at 16 for first 8 bytes
        format!("{}-{}", &hex[..16], &hex[16..])
    }
}

// ---------------------------------------------------------------------------
// NodeKeyBundle
// ---------------------------------------------------------------------------

/// A bundle of all three public keys anchored by an Ed25519 signature.
///
/// The signed message is:
///   b"ZERO_KEY_BUNDLE_V1" || ed25519_pk[32] || x25519_pk[32] || mlkem_ek_fp[32]
/// Total message length: 18 + 32 + 32 + 32 = 114 bytes.
#[derive(Debug, Clone)]
pub struct NodeKeyBundle {
    pub ed25519_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem_ek_fp: [u8; 32],
    pub signature: [u8; 64],
}

impl NodeKeyBundle {
    const PREFIX: &'static [u8] = b"ZERO_KEY_BUNDLE_V1";

    /// Build the message that is signed over.
    fn bundle_message(
        ed25519_pk: &[u8; 32],
        x25519_pk: &[u8; 32],
        mlkem_ek_fp: &[u8; 32],
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(18 + 32 + 32 + 32);
        msg.extend_from_slice(Self::PREFIX);
        msg.extend_from_slice(ed25519_pk);
        msg.extend_from_slice(x25519_pk);
        msg.extend_from_slice(mlkem_ek_fp);
        msg
    }

    /// Sign a key bundle with the Ed25519 signing key (seed).
    /// Returns `Err` if the signing key is invalid.
    pub fn sign(
        ed25519_sk_seed: &[u8; 32],
        x25519_pk: &[u8; 32],
        mlkem_ek_fp: &[u8; 32],
    ) -> Result<Self, String> {
        let signing_key = SigningKey::from_bytes(ed25519_sk_seed);
        let ed25519_pk_bytes: [u8; 32] = signing_key.verifying_key().to_bytes();

        let msg = Self::bundle_message(&ed25519_pk_bytes, x25519_pk, mlkem_ek_fp);
        let sig: Signature = signing_key.sign(&msg);
        let sig_bytes = sig.to_bytes();

        Ok(Self {
            ed25519_pk: ed25519_pk_bytes,
            x25519_pk: *x25519_pk,
            mlkem_ek_fp: *mlkem_ek_fp,
            signature: sig_bytes,
        })
    }

    /// Verify the bundle signature against the embedded Ed25519 public key.
    pub fn verify(&self) -> bool {
        let pk_arr = match VerifyingKey::from_bytes(&self.ed25519_pk) {
            Ok(pk) => pk,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&self.signature);
        let msg = Self::bundle_message(&self.ed25519_pk, &self.x25519_pk, &self.mlkem_ek_fp);
        pk_arr.verify(&msg, &sig).is_ok()
    }

    /// Serialise to bytes: ed25519_pk[32] || x25519_pk[32] || mlkem_ek_fp[32] || sig[64]
    /// = 160 bytes total.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(&self.ed25519_pk);
        out.extend_from_slice(&self.x25519_pk);
        out.extend_from_slice(&self.mlkem_ek_fp);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Deserialise from 160 bytes.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() != 160 {
            return None;
        }
        let mut ed25519_pk = [0u8; 32];
        let mut x25519_pk = [0u8; 32];
        let mut mlkem_ek_fp = [0u8; 32];
        let mut signature = [0u8; 64];
        ed25519_pk.copy_from_slice(&data[0..32]);
        x25519_pk.copy_from_slice(&data[32..64]);
        mlkem_ek_fp.copy_from_slice(&data[64..96]);
        signature.copy_from_slice(&data[96..160]);
        Some(Self {
            ed25519_pk,
            x25519_pk,
            mlkem_ek_fp,
            signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn init() {}

    /// Helper: generate a random Ed25519 signing key seed.
    fn random_seed() -> [u8; 32] {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        seed
    }

    #[test]
    fn test_node_id_generation() {
        init();
        let pk1 = [0x01u8; 32];
        let pk2 = [0x02u8; 32];

        // Returns exactly 16 bytes
        let id1 = compute_node_id(&pk1);
        assert_eq!(id1.len(), 16, "NodeID must be exactly 16 bytes");

        // Deterministic: same key → same id
        let id1b = compute_node_id(&pk1);
        assert_eq!(id1, id1b, "Same key must always produce the same NodeID");

        // Different key → different id (collision-resistant)
        let id2 = compute_node_id(&pk2);
        assert_ne!(id1, id2, "Different keys must produce different NodeIDs");
    }

    #[test]
    fn test_bundle_sign_verify() {
        init();
        let seed = random_seed();
        let x25519_pk = [0xAAu8; 32];
        let mlkem_ek_fp = [0xBBu8; 32];

        let bundle =
            NodeKeyBundle::sign(&seed, &x25519_pk, &mlkem_ek_fp).expect("signing must succeed");
        assert!(bundle.verify(), "freshly signed bundle must verify OK");

        // Round-trip through bytes
        let bytes = bundle.to_bytes();
        assert_eq!(bytes.len(), 160);
        let decoded = NodeKeyBundle::from_bytes(&bytes).expect("from_bytes must succeed");
        assert!(decoded.verify(), "decoded bundle must also verify OK");
    }

    #[test]
    fn test_bundle_tamper_rejected() {
        init();
        let seed = random_seed();
        let x25519_pk = [0xAAu8; 32];
        let mlkem_ek_fp = [0xBBu8; 32];

        let mut bundle =
            NodeKeyBundle::sign(&seed, &x25519_pk, &mlkem_ek_fp).expect("signing must succeed");

        // Tamper with the x25519_pk field
        bundle.x25519_pk[0] ^= 0xFF;
        assert!(!bundle.verify(), "tampered bundle must not verify");
    }

    #[test]
    fn test_bundle_with_trailing_garbage_rejected() {
        // Finding B: from_bytes() must require exactly 160 bytes.
        init();
        let seed = random_seed();
        let bundle =
            NodeKeyBundle::sign(&seed, &[0xAAu8; 32], &[0xBBu8; 32]).expect("signing must succeed");
        let mut bytes = bundle.to_bytes();
        assert_eq!(bytes.len(), 160);

        // One extra byte → rejected
        bytes.push(0xFF);
        assert!(
            NodeKeyBundle::from_bytes(&bytes).is_none(),
            "bundle with trailing garbage must be rejected (exact 160 bytes required)"
        );

        // One byte short → also rejected
        let short = &bundle.to_bytes()[..159];
        assert!(
            NodeKeyBundle::from_bytes(short).is_none(),
            "bundle shorter than 160 bytes must be rejected"
        );
    }

    #[test]
    fn test_identity_algorithm_variants() {
        // Finding D: IdentityAlgorithm must have Ed25519, MlDsa65, and Reserved(u8) variants.
        init();
        let pk = [0x42u8; 32];
        let id = NodeIdentity::from_ed25519_pk(&pk, 1_000_000);
        assert_eq!(id.algorithm, IdentityAlgorithm::Ed25519);

        // Future variants must be constructable
        let _ml = IdentityAlgorithm::MlDsa65;
        let _res = IdentityAlgorithm::Reserved(0x10);

        // Variants must be distinguishable
        assert_ne!(IdentityAlgorithm::Ed25519, IdentityAlgorithm::MlDsa65);
        assert_ne!(
            IdentityAlgorithm::Ed25519,
            IdentityAlgorithm::Reserved(0x10)
        );
        assert_ne!(
            IdentityAlgorithm::MlDsa65,
            IdentityAlgorithm::Reserved(0x10)
        );
        assert_eq!(
            IdentityAlgorithm::Reserved(0x10),
            IdentityAlgorithm::Reserved(0x10)
        );
        assert_ne!(
            IdentityAlgorithm::Reserved(0x10),
            IdentityAlgorithm::Reserved(0x20)
        );
    }
}
