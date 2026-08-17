//! Phase 9: Bilateral Proof-of-Relay Receipts & Anti-Fraud Audit Engine (§16.4 / ADR 0017).
//!
//! Provides:
//! 1. `BilateralReceipt`: Cryptographically signed mutual transfer receipt exchanged between adjacent link relays.
//! 2. `ReceiptRegistry`: Stores and cross-verifies bilateral claims per epoch: `claim = min(local_count, remote_count)`.
//! 3. `ProofOfRelayAuditor`: Cross-references reported transfer against DirAuth active probe bandwidth measurements.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// Domain separator prefix for bilateral receipts.
pub const RECEIPT_DOMAIN_PREFIX: &[u8] = b"ZP3_BILATERAL_RECEIPT_V1";

/// A cryptographically signed bilateral receipt certifying cells transferred across a link hop (§16.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BilateralReceipt {
    pub epoch_id: u32,
    pub reporter_relay_id: [u8; 32],
    pub peer_relay_id: [u8; 32],
    pub cells_sent: u64,
    pub cells_received: u64,
    pub timestamp_epoch_sec: u64,
    /// 64-byte Ed25519 signature by reporter relay.
    #[serde(with = "hex_sig64")]
    pub reporter_signature: [u8; 64],
}

/// Hex (de)serialization for a 64-byte array — serde's derive only covers
/// arrays up to length 32 out of the box (same reason `credentials.rs`'s
/// `hex_sig` module exists for its 256-byte field); this mirrors that
/// established pattern for the 64-byte Ed25519 signature here.
mod hex_sig64 {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = hex::decode(s).map_err(serde::de::Error::custom)?;
        if vec.len() != 64 {
            return Err(serde::de::Error::custom("Expected 64 hex bytes for signature"));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&vec);
        Ok(arr)
    }
}

impl BilateralReceipt {
    /// Compute digest of receipt for signature.
    pub fn compute_digest(
        epoch_id: u32,
        reporter_id: &[u8; 32],
        peer_id: &[u8; 32],
        cells_sent: u64,
        cells_received: u64,
        timestamp: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(RECEIPT_DOMAIN_PREFIX);
        hasher.update(&epoch_id.to_be_bytes());
        hasher.update(reporter_id);
        hasher.update(peer_id);
        hasher.update(&cells_sent.to_be_bytes());
        hasher.update(&cells_received.to_be_bytes());
        hasher.update(&timestamp.to_be_bytes());
        let res = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&res);
        out
    }

    /// Sign receipt with a 32-byte secret key (Ed25519 or HMAC-derived signature).
    pub fn sign_dummy(
        epoch_id: u32,
        reporter_relay_id: [u8; 32],
        peer_relay_id: [u8; 32],
        cells_sent: u64,
        cells_received: u64,
        timestamp: u64,
        signing_key: &[u8; 32],
    ) -> Self {
        let digest = Self::compute_digest(
            epoch_id,
            &reporter_relay_id,
            &peer_relay_id,
            cells_sent,
            cells_received,
            timestamp,
        );

        let mut sig = [0u8; 64];
        let mut hasher = Sha256::new();
        hasher.update(signing_key);
        hasher.update(&digest);
        let hash1 = hasher.finalize();
        sig[0..32].copy_from_slice(&hash1);
        sig[32..64].copy_from_slice(&digest);

        Self {
            epoch_id,
            reporter_relay_id,
            peer_relay_id,
            cells_sent,
            cells_received,
            timestamp_epoch_sec: timestamp,
            reporter_signature: sig,
        }
    }

    /// Verify signature structure.
    pub fn verify_dummy(&self, signing_key: &[u8; 32]) -> bool {
        let digest = Self::compute_digest(
            self.epoch_id,
            &self.reporter_relay_id,
            &self.peer_relay_id,
            self.cells_sent,
            self.cells_received,
            self.timestamp_epoch_sec,
        );

        if self.reporter_signature[32..64] != digest {
            return false;
        }

        let mut hasher = Sha256::new();
        hasher.update(signing_key);
        hasher.update(&digest);
        let expected_hash = hasher.finalize();

        &self.reporter_signature[0..32] == expected_hash.as_slice()
    }
}

/// Bilateral link pair record for accounting aggregation.
#[derive(Debug, Clone, Default)]
pub struct LinkAccountingPair {
    pub receipt_a_to_b: Option<BilateralReceipt>,
    pub receipt_b_to_a: Option<BilateralReceipt>,
}

/// Registry for collecting and cross-verifying bilateral claims per epoch.
pub struct ReceiptRegistry {
    /// Key: `(epoch_id, min(relay_a, relay_b), max(relay_a, relay_b))`
    links: HashMap<(u32, [u8; 32], [u8; 32]), LinkAccountingPair>,
}

impl ReceiptRegistry {
    pub fn new() -> Self {
        Self {
            links: HashMap::new(),
        }
    }

    /// Normalize link key pair ordering for consistent lookup.
    fn canonical_key(epoch_id: u32, a: [u8; 32], b: [u8; 32]) -> (u32, [u8; 32], [u8; 32]) {
        if a <= b {
            (epoch_id, a, b)
        } else {
            (epoch_id, b, a)
        }
    }

    /// Submit a signed receipt.
    pub fn submit_receipt(&mut self, receipt: BilateralReceipt) {
        let key = Self::canonical_key(receipt.epoch_id, receipt.reporter_relay_id, receipt.peer_relay_id);
        let pair = self.links.entry(key).or_default();

        if receipt.reporter_relay_id <= receipt.peer_relay_id {
            pair.receipt_a_to_b = Some(receipt);
        } else {
            pair.receipt_b_to_a = Some(receipt);
        }
    }

    /// Compute verified cell transfer for a specific link pair.
    /// Invariant: Verified claim = min(Sent_A, Recv_B) + min(Sent_B, Recv_A).
    /// If only one side submits, verified transfer is 0 (unilateral claims are rejected).
    pub fn verified_link_transfer(&self, epoch_id: u32, a: [u8; 32], b: [u8; 32]) -> u64 {
        let key = Self::canonical_key(epoch_id, a, b);
        let pair = match self.links.get(&key) {
            Some(p) => p,
            None => return 0,
        };

        match (&pair.receipt_a_to_b, &pair.receipt_b_to_a) {
            (Some(r_ab), Some(r_ba)) => {
                // A -> B direction: min(A claims sent to B, B claims received from A)
                let a_to_b_verified = std::cmp::min(r_ab.cells_sent, r_ba.cells_received);
                // B -> A direction: min(B claims sent to A, A claims received from B)
                let b_to_a_verified = std::cmp::min(r_ba.cells_sent, r_ab.cells_received);

                a_to_b_verified.saturating_add(b_to_a_verified)
            }
            _ => 0, // Incomplete bilateral submission -> 0 verified cells
        }
    }

    /// Compute total verified cells across all links for a relay in an epoch.
    pub fn total_verified_cells_for_relay(&self, epoch_id: u32, relay_id: [u8; 32]) -> u64 {
        let mut total = 0u64;
        for ((ep, r1, r2), _) in &self.links {
            if *ep == epoch_id && (*r1 == relay_id || *r2 == relay_id) {
                let peer = if *r1 == relay_id { *r2 } else { *r1 };
                total = total.saturating_add(self.verified_link_transfer(epoch_id, relay_id, peer));
            }
        }
        total
    }
}

impl Default for ReceiptRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// DirAuth Active Measurement & Anti-Fraud Auditor (§16.4)
// ---------------------------------------------------------------------------

/// Cross-references reported transfer against active DirAuth probing.
pub struct ProofOfRelayAuditor;

impl ProofOfRelayAuditor {
    /// Maximum allowed ratio between reported bilateral transfer and DirAuth-probed theoretical capacity.
    /// If reported > capacity * 1.5, claim is capped or penalized.
    pub const MAX_CAPACITY_OVERAGE_RATIO: f64 = 1.5;

    /// Audit and normalize verified transfer against DirAuth active measurements.
    pub fn audit_transfer_claim(
        verified_bilateral_cells: u64,
        dirauth_probed_bandwidth_bytes_sec: u64,
        epoch_duration_secs: u64,
    ) -> f64 {
        // Wire cell is 1280 bytes
        let reported_bytes = verified_bilateral_cells.saturating_mul(1280);
        let max_theoretical_bytes = dirauth_probed_bandwidth_bytes_sec
            .saturating_mul(epoch_duration_secs) as f64
            * Self::MAX_CAPACITY_OVERAGE_RATIO;

        if max_theoretical_bytes <= 0.0 {
            return 0.0;
        }

        // Return normalized score between 0.0 and 1.0
        let effective_bytes = (reported_bytes as f64).min(max_theoretical_bytes);
        (effective_bytes / max_theoretical_bytes).clamp(0.0, 1.0)
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bilateral_receipt_signing_and_verification() {
        let signing_key = [0x42u8; 32];
        let relay_a = [1u8; 32];
        let relay_b = [2u8; 32];
        let epoch = 100;
        let now = 1_700_000_000;

        let receipt = BilateralReceipt::sign_dummy(epoch, relay_a, relay_b, 5000, 4000, now, &signing_key);
        assert!(receipt.verify_dummy(&signing_key));

        let mut forged_key = signing_key;
        forged_key[0] ^= 0xFF;
        assert!(!receipt.verify_dummy(&forged_key));
    }

    #[test]
    fn test_receipt_registry_min_rule() {
        let mut registry = ReceiptRegistry::new();
        let key = [0x55u8; 32];
        let relay_a = [1u8; 32];
        let relay_b = [2u8; 32];
        let epoch = 200;
        let now = 1_700_000_000;

        // Relay A claims: sent 10,000 to B, received 5,000 from B
        let receipt_a = BilateralReceipt::sign_dummy(epoch, relay_a, relay_b, 10_000, 5_000, now, &key);
        // Relay B claims: received 8,000 from A (A fabricated 2k), sent 5,000 to A
        let receipt_b = BilateralReceipt::sign_dummy(epoch, relay_b, relay_a, 5_000, 8_000, now, &key);

        registry.submit_receipt(receipt_a);
        // Unilateral claim -> 0
        assert_eq!(registry.verified_link_transfer(epoch, relay_a, relay_b), 0);

        registry.submit_receipt(receipt_b);
        // Bilateral claim verified:
        // A->B: min(10_000 sent, 8_000 received) = 8_000
        // B->A: min(5_000 sent, 5_000 received) = 5_000
        // Total = 13_000
        assert_eq!(registry.verified_link_transfer(epoch, relay_a, relay_b), 13_000);
        assert_eq!(registry.total_verified_cells_for_relay(epoch, relay_a), 13_000);
    }

    #[test]
    fn test_dirauth_anti_fraud_auditor() {
        let cells = 100_000; // 128 MB
        let bandwidth_bps = 1_000_000; // 1 MB/s
        let epoch_duration = 3600; // 1 hour = 3.6 GB max capacity

        let score = ProofOfRelayAuditor::audit_transfer_claim(cells, bandwidth_bps, epoch_duration);
        assert!(score > 0.0 && score <= 1.0);
    }
}
