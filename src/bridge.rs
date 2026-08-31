//! Bridge descriptor architecture and offline DirAuth verification for Zero Protocol v3.0 (ADR 0012).
//!
//! Bridges are unlisted guards distributed out-of-band to censored clients.
//! Descriptors are signed offline by Directory Authorities (DirAuths) with dual
//! ML-DSA-65 and Ed25519 signatures over RFC 8785 JSON Canonicalization Scheme (JCS).
//! Partition slicing uses HMAC-SHA-256 to distribute isolated bridge subsets.
#![allow(dead_code)]

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;

use crate::crypto::{dual_sign, dual_verify, DualSignature, MLDSA65_SEED_LEN};
use crate::transport::{TransportError, TransportId};

// ── Types & Schema ──────────────────────────────────────────────────────────

pub const BRIDGE_DOC_TYPE: &str = "zero-bridge-descriptor";
pub const BRIDGE_SCHEMA_VERSION: u32 = 3;

/// Advertised transport configuration on an unlisted bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTransportEntry {
    /// 1-byte transport ID as hex or integer (e.g. 0x02 for OBFS, 0x03 for TLS13)
    pub id: u8,
    pub name: String,
    pub endpoint: String,
    #[serde(default)]
    pub params: HashMap<String, String>,
}

/// Bridge descriptor content (canonical signing payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDescriptorContent {
    pub doc_type: String,
    pub schema: u32,
    pub bridge_id: String,
    pub transports: Vec<BridgeTransportEntry>,
    /// Hex-encoded ML-DSA-65 public identity key (1952 bytes)
    pub identity_ml_dsa65: String,
    /// Hex-encoded Ed25519 public identity key (32 bytes)
    pub identity_ed25519: String,
    /// Expiration timestamp in seconds since UNIX epoch
    pub valid_until: u64,
}

/// Dual signature attached to a bridge descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirAuthSignature {
    pub auth_id: String,
    /// Hex-encoded ML-DSA-65 signature bytes (3309 bytes)
    pub sig_ml_dsa65: String,
    /// Hex-encoded Ed25519 signature bytes (64 bytes)
    pub sig_ed25519: String,
}

/// Full signed bridge descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDescriptor {
    #[serde(flatten)]
    pub content: BridgeDescriptorContent,
    pub dirauth_signature: DirAuthSignature,
}

impl BridgeDescriptor {
    /// Compute RFC 8785 Canonical JSON bytes of the descriptor content.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json_canonicalizer::to_vec(&self.content)
    }

    /// Sign a bridge descriptor content with DirAuth dual keys.
    pub fn sign_content(
        content: BridgeDescriptorContent,
        auth_id: String,
        dirauth_ml_dsa65_seed: &[u8; MLDSA65_SEED_LEN],
        dirauth_ed25519_seed: &[u8; 32],
    ) -> Result<Self, TransportError> {
        let canonical_bytes = serde_json_canonicalizer::to_vec(&content)
            .map_err(|_| TransportError::BridgeAuthFailed)?;

        let dual_sig = dual_sign(
            dirauth_ml_dsa65_seed,
            dirauth_ed25519_seed,
            &canonical_bytes,
        )
        .ok_or(TransportError::BridgeAuthFailed)?;

        Ok(Self {
            content,
            dirauth_signature: DirAuthSignature {
                auth_id,
                sig_ml_dsa65: hex::encode(&dual_sig.ml_dsa65),
                sig_ed25519: hex::encode(&dual_sig.ed25519),
            },
        })
    }

    /// Verify descriptor signature completely offline against DirAuth public keys.
    pub fn verify_signature(
        &self,
        dirauth_ml_dsa65_pk: &[u8],
        dirauth_ed25519_pk: &[u8; 32],
        now_ts: u64,
    ) -> Result<(), TransportError> {
        // 1. Check validity period
        if now_ts > self.content.valid_until {
            return Err(TransportError::BridgeAuthFailed);
        }

        // 2. Decode signatures
        let sig_ml_dsa65 = hex::decode(&self.dirauth_signature.sig_ml_dsa65)
            .map_err(|_| TransportError::BridgeAuthFailed)?;
        let sig_ed25519_vec = hex::decode(&self.dirauth_signature.sig_ed25519)
            .map_err(|_| TransportError::BridgeAuthFailed)?;

        if sig_ed25519_vec.len() != 64 {
            return Err(TransportError::BridgeAuthFailed);
        }
        let mut sig_ed25519 = [0u8; 64];
        sig_ed25519.copy_from_slice(&sig_ed25519_vec);

        let dual_sig = DualSignature {
            ml_dsa65: sig_ml_dsa65,
            ed25519: sig_ed25519,
        };

        // 3. Re-canonicalize payload
        let canonical_bytes = self
            .canonical_bytes()
            .map_err(|_| TransportError::BridgeAuthFailed)?;

        // 4. Perform dual signature verification
        if !dual_verify(
            dirauth_ml_dsa65_pk,
            dirauth_ed25519_pk,
            &canonical_bytes,
            &dual_sig,
        ) {
            return Err(TransportError::BridgeAuthFailed);
        }

        Ok(())
    }

    /// Find an endpoint by transport ID.
    pub fn find_transport(&self, transport_id: TransportId) -> Option<&BridgeTransportEntry> {
        self.content
            .transports
            .iter()
            .find(|t| t.id == transport_id.as_u8())
    }
}

// ── Partition Slicing (Sybil-Resistant Bridge Distribution) ──────────────────

type HmacSha256 = Hmac<Sha256>;

/// Partition a pool of bridges into deterministic, isolated slices.
///
/// Each user token / invitation credential maps to exactly one slice index $k$,
/// preventing adversaries from harvesting the full bridge pool in a single run.
pub struct BridgePartition;

impl BridgePartition {
    /// Compute the slice index `k in 0..num_slices` for a user distributor token.
    pub fn user_slice_index(
        distributor_token: &[u8],
        pool_secret: &[u8],
        num_slices: usize,
    ) -> usize {
        if num_slices == 0 {
            return 0;
        }
        let mut mac =
            HmacSha256::new_from_slice(pool_secret).expect("HMAC can take key of any size");
        mac.update(distributor_token);
        let result = mac.finalize().into_bytes();
        let val = u64::from_be_bytes(result[0..8].try_into().unwrap());
        (val as usize) % num_slices
    }

    /// Select bridge subset assigned to a specific slice.
    pub fn slice_bridges<'a>(
        bridges: &'a [BridgeDescriptor],
        slice_idx: usize,
        num_slices: usize,
    ) -> Vec<&'a BridgeDescriptor> {
        if num_slices <= 1 {
            return bridges.iter().collect();
        }
        bridges
            .iter()
            .enumerate()
            .filter(|(i, _)| (*i % num_slices) == slice_idx)
            .map(|(_, b)| b)
            .collect()
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{ed25519_generate_keypair, ml_dsa65_generate_keypair};

    #[test]
    fn test_bridge_descriptor_sign_and_verify_roundtrip() {
        let ml_kp = ml_dsa65_generate_keypair();
        let (ed_pk, ed_sk) = ed25519_generate_keypair();

        let mut params = HashMap::new();
        params.insert("obfs_key".to_string(), "0123456789abcdef".to_string());

        let content = BridgeDescriptorContent {
            doc_type: BRIDGE_DOC_TYPE.to_string(),
            schema: BRIDGE_SCHEMA_VERSION,
            bridge_id: "9b1e4c7a2d8f01b3".to_string(),
            transports: vec![BridgeTransportEntry {
                id: TransportId::Obfs.as_u8(),
                name: "OBFS".to_string(),
                endpoint: "198.51.100.42:9002".to_string(),
                params,
            }],
            identity_ml_dsa65: hex::encode(&ml_kp.verifying_key),
            identity_ed25519: hex::encode(&ed_pk),
            valid_until: 2000000000,
        };

        let signed_desc = BridgeDescriptor::sign_content(
            content,
            "auth-01-berlin".to_string(),
            &ml_kp.seed,
            &ed_sk,
        )
        .expect("signing failed");

        // Verify valid signature
        assert!(signed_desc
            .verify_signature(&ml_kp.verifying_key, &ed_pk, 1700000000)
            .is_ok());

        // Verify expired fails
        assert!(signed_desc
            .verify_signature(&ml_kp.verifying_key, &ed_pk, 2100000000)
            .is_err());

        // Verify tampered content fails
        let mut tampered = signed_desc.clone();
        tampered.content.bridge_id = "tampered_id".to_string();
        assert!(tampered
            .verify_signature(&ml_kp.verifying_key, &ed_pk, 1700000000)
            .is_err());
    }

    #[test]
    fn test_bridge_partition_distribution() {
        let pool_secret = b"zero-bridge-pool-salt-2026";
        let user_token_a = b"invite-token-user-alice-42";
        let user_token_b = b"invite-token-user-bob-99";

        let slice_a = BridgePartition::user_slice_index(user_token_a, pool_secret, 16);
        let slice_b = BridgePartition::user_slice_index(user_token_b, pool_secret, 16);

        assert!(slice_a < 16);
        assert!(slice_b < 16);
        // Deterministic check
        assert_eq!(
            slice_a,
            BridgePartition::user_slice_index(user_token_a, pool_secret, 16)
        );
    }
}
