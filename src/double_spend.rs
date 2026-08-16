//! Epoch-Scoped Double-Spend Registry and Spent-Token Store (§6.2 / ADR 0015).
//!
//! Provides:
//! 1. Fast Bloom Filter pre-filter with SipHash/Sha256 hashers for constant-time rejection.
//! 2. Exact Spent-Nonce Registry indexed by 30-day epoch timestamp.
//! 3. Epoch Manager handling active, grace, and expired epoch rollover.
//! 4. Memory-bounded pruning preventing Guard memory exhaustion.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sha2::{Digest, Sha256};

use crate::credentials::{AnonymousToken, EPOCH_DURATION_SECS, TierClass};

/// Maximum allowable epoch grace period (seconds) to handle clock skew across nodes (1 hour).
pub const EPOCH_GRACE_PERIOD_SECS: u64 = 3600;

/// Bloom filter size in bytes (128 KB = 1,048,576 bits) per active epoch store.
pub const BLOOM_FILTER_BYTES: usize = 128 * 1024;
pub const BLOOM_FILTER_BITS: usize = BLOOM_FILTER_BYTES * 8;

// ---------------------------------------------------------------------------
// Epoch Bloom Filter
// ---------------------------------------------------------------------------

/// Constant-memory Bloom Filter for rapid negative-lookup filtering of spent token nonces.
#[derive(Clone)]
pub struct EpochBloomFilter {
    bits: Vec<u8>,
}

impl EpochBloomFilter {
    /// Create a new empty Bloom filter sized for the epoch.
    pub fn new() -> Self {
        Self {
            bits: vec![0u8; BLOOM_FILTER_BYTES],
        }
    }

    /// Compute 3 independent bit indices for a 16-byte nonce using SHA-256 derivation.
    fn bit_indices(nonce: &[u8; 16]) -> [usize; 3] {
        let mut hasher = Sha256::new();
        hasher.update(b"ZP3_BLOOM_NONCE:");
        hasher.update(nonce);
        let digest = hasher.finalize();

        let h1 = u32::from_be_bytes(digest[0..4].try_into().unwrap()) as usize;
        let h2 = u32::from_be_bytes(digest[4..8].try_into().unwrap()) as usize;
        let h3 = u32::from_be_bytes(digest[8..12].try_into().unwrap()) as usize;

        [
            h1 % BLOOM_FILTER_BITS,
            h2 % BLOOM_FILTER_BITS,
            h3 % BLOOM_FILTER_BITS,
        ]
    }

    /// Insert a nonce into the filter.
    pub fn insert(&mut self, nonce: &[u8; 16]) {
        for idx in Self::bit_indices(nonce) {
            let byte_idx = idx / 8;
            let bit_idx = idx % 8;
            self.bits[byte_idx] |= 1 << bit_idx;
        }
    }

    /// Check if nonce might be present (returns false if definitely not spent).
    pub fn might_contain(&self, nonce: &[u8; 16]) -> bool {
        for idx in Self::bit_indices(nonce) {
            let byte_idx = idx / 8;
            let bit_idx = idx % 8;
            if (self.bits[byte_idx] & (1 << bit_idx)) == 0 {
                return false;
            }
        }
        true
    }

    /// Clear all bits.
    pub fn clear(&mut self) {
        self.bits.fill(0);
    }
}

impl Default for EpochBloomFilter {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Epoch Spent Store
// ---------------------------------------------------------------------------

/// Spent nonce storage container for a single 30-day epoch.
#[derive(Default)]
pub struct EpochSpentStore {
    /// Epoch identifier (Unix start seconds).
    pub epoch_id: u32,
    /// Fast Bloom filter.
    pub filter: EpochBloomFilter,
    /// Exact hash set of all 16-byte spent nonces in this epoch.
    pub nonces: HashSet<[u8; 16]>,
    /// Total successful admissions in this epoch.
    pub admissions_count: u64,
}

impl EpochSpentStore {
    pub fn new(epoch_id: u32) -> Self {
        Self {
            epoch_id,
            filter: EpochBloomFilter::new(),
            nonces: HashSet::new(),
            admissions_count: 0,
        }
    }

    /// Attempt to spend a nonce. Returns `Ok(())` if unspent, `Err` if already spent.
    pub fn spend_nonce(&mut self, nonce: &[u8; 16]) -> Result<(), &'static str> {
        // Fast path: if Bloom filter definitely does not contain it, it's unspent
        if !self.filter.might_contain(nonce) {
            self.filter.insert(nonce);
            self.nonces.insert(*nonce);
            self.admissions_count += 1;
            return Ok(());
        }

        // Slow path: check exact hash set
        if self.nonces.contains(nonce) {
            return Err("Token double-spend rejected: nonce already redeemed in active epoch");
        }

        // False positive in filter: add to exact set
        self.nonces.insert(*nonce);
        self.admissions_count += 1;
        Ok(())
    }

    /// Check if nonce has been spent.
    pub fn is_spent(&self, nonce: &[u8; 16]) -> bool {
        if !self.filter.might_contain(nonce) {
            return false;
        }
        self.nonces.contains(nonce)
    }

    /// Number of unique tokens redeemed in this epoch.
    pub fn len(&self) -> usize {
        self.nonces.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nonces.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Double-Spend Registry (§6.2 / ADR 0015)
// ---------------------------------------------------------------------------

/// Thread-safe, epoch-managed double-spend registry held by Guard nodes.
pub struct DoubleSpendRegistry {
    /// Mapping of epoch_id -> EpochSpentStore.
    epochs: RwLock<HashMap<u32, EpochSpentStore>>,
    /// Total double-spend attempts detected and rejected.
    rejections_count: std::sync::atomic::AtomicU64,
}

impl DoubleSpendRegistry {
    /// Initialize a new double-spend registry.
    pub fn new() -> Self {
        Self {
            epochs: RwLock::new(HashMap::new()),
            rejections_count: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Validate and atomically redeem an anonymous token against the registry.
    ///
    /// Checks:
    /// 1. Epoch time validity with grace period tolerance.
    /// 2. Double-spend prevention against active epoch spent store.
    pub fn redeem_token(&self, token: &AnonymousToken, now_secs: u64) -> Result<(), &'static str> {
        let epoch_start = token.epoch_id as u64;
        let epoch_end = epoch_start.saturating_add(EPOCH_DURATION_SECS);

        // Bounds check with clock-skew grace period
        if now_secs + EPOCH_GRACE_PERIOD_SECS < epoch_start {
            self.rejections_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err("Token rejected: epoch is in the future");
        }
        if now_secs > epoch_end.saturating_add(EPOCH_GRACE_PERIOD_SECS) {
            self.rejections_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Err("Token rejected: epoch has expired");
        }

        let mut map = self.epochs.write().unwrap();
        let store = map
            .entry(token.epoch_id)
            .or_insert_with(|| EpochSpentStore::new(token.epoch_id));

        match store.spend_nonce(&token.nonce) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.rejections_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(e)
            }
        }
    }

    /// Check if a token nonce is spent without redeeming it.
    pub fn is_token_spent(&self, epoch_id: u32, nonce: &[u8; 16]) -> bool {
        let map = self.epochs.read().unwrap();
        if let Some(store) = map.get(&epoch_id) {
            store.is_spent(nonce)
        } else {
            false
        }
    }

    /// Prune old epochs whose validity plus grace period is in the past.
    /// Returns the number of pruned epoch stores.
    pub fn prune_expired_epochs(&self, now_secs: u64) -> usize {
        let mut map = self.epochs.write().unwrap();
        let initial_len = map.len();
        map.retain(|&epoch_id, _| {
            let epoch_end = (epoch_id as u64).saturating_add(EPOCH_DURATION_SECS + EPOCH_GRACE_PERIOD_SECS);
            now_secs < epoch_end
        });
        initial_len - map.len()
    }

    /// Get total rejections metric.
    pub fn total_rejections(&self) -> u64 {
        self.rejections_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Total active epochs tracked in memory.
    pub fn active_epoch_count(&self) -> usize {
        self.epochs.read().unwrap().len()
    }
}

impl Default for DoubleSpendRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bloom_filter_insert_and_contains() {
        let mut filter = EpochBloomFilter::new();
        let nonce_a = [0x11u8; 16];
        let nonce_b = [0x22u8; 16];

        assert!(!filter.might_contain(&nonce_a));
        assert!(!filter.might_contain(&nonce_b));

        filter.insert(&nonce_a);
        assert!(filter.might_contain(&nonce_a));
        assert!(!filter.might_contain(&nonce_b));
    }

    #[test]
    fn test_epoch_spent_store_double_spend() {
        let mut store = EpochSpentStore::new(1000);
        let nonce = [0xAAu8; 16];

        // First spend must succeed
        assert!(store.spend_nonce(&nonce).is_ok());
        assert_eq!(store.len(), 1);
        assert!(store.is_spent(&nonce));

        // Second spend must fail
        let res = store.spend_nonce(&nonce);
        assert!(res.is_err());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn test_registry_redemption_and_expiration() {
        let registry = DoubleSpendRegistry::new();
        let epoch_id = 1_000_000u32;
        let now = epoch_id as u64 + 500; // middle of epoch

        let token = AnonymousToken {
            epoch_id,
            tier_class: TierClass::Standard,
            nonce: [0x55; 16],
            signature: [0x00; 256],
        };

        // 1. Valid first spend
        assert!(registry.redeem_token(&token, now).is_ok());

        // 2. Immediate double-spend attempt
        assert!(registry.redeem_token(&token, now).is_err());
        assert_eq!(registry.total_rejections(), 1);

        // 3. Expired token attempt
        let expired_token = AnonymousToken {
            epoch_id: 100,
            tier_class: TierClass::Standard,
            nonce: [0x99; 16],
            signature: [0x00; 256],
        };
        assert!(registry.redeem_token(&expired_token, now).is_err());
        assert_eq!(registry.total_rejections(), 2);
    }

    #[test]
    fn test_prune_expired_epochs() {
        let registry = DoubleSpendRegistry::new();
        let epoch_old = 1_000u32;
        let epoch_new = 10_000_000u32;
        let now = epoch_new as u64 + 1000;

        let token_old = AnonymousToken {
            epoch_id: epoch_old,
            tier_class: TierClass::Standard,
            nonce: [1; 16],
            signature: [0; 256],
        };
        let token_new = AnonymousToken {
            epoch_id: epoch_new,
            tier_class: TierClass::Standard,
            nonce: [2; 16],
            signature: [0; 256],
        };

        // Populate old epoch (using grace timestamp) and new epoch
        let _ = registry.redeem_token(&token_old, (epoch_old as u64) + 100);
        let _ = registry.redeem_token(&token_new, now);
        assert_eq!(registry.active_epoch_count(), 2);

        // Pruning at `now` should remove `epoch_old`
        let pruned = registry.prune_expired_epochs(now);
        assert_eq!(pruned, 1);
        assert_eq!(registry.active_epoch_count(), 1);
    }
}
