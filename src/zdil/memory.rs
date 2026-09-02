//! Zero Distributed Intelligence Layer (ZDIL) Tier 2 Local Memory Store.
//!
//! Governed by ADR-0021, ADR-0024, ADR-0025, and ADR-0026.
//! Handles crash-safe, deterministic, bounded storage of Merkle Knowledge States
//! and Knowledge Deltas with zeroization of sensitive buffers and strictly enforced
//! privacy schemas.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::zdil::ring_buffer::EphemeralRingBuffer;
use crate::zdil::types::{
    AsnTransportRanking, CanaryPhase, CanaryState, ConsensusPoissonParams, KnowledgeDelta,
    MerkleKnowledgeState, TransportObservation, ZdilTransportId, POISSON_LAMBDA_INV_DEFAULT_MS,
    ZDIL_PROTOCOL_VERSION,
};

/// Default file name for the Tier 2 persistent knowledge DB.
pub const ZDIL_DB_FILE: &str = "zdil_knowledge.db";

/// Retention window: retain the last 24 consensus epochs (ADR-0021 / ADR-0025).
pub const MAX_PERSISTED_EPOCHS: usize = 24;

/// Schema version identifier for Tier 2 persistent snapshots.
pub const ZDIL_SCHEMA_VERSION: u32 = 1;

/// Tier 3 compiled constant default for Poisson lambda inverse delay (ms).
pub const TIER3_DEFAULT_POISSON_LAMBDA_INV_MS: u64 = POISSON_LAMBDA_INV_DEFAULT_MS;

/// Tier 3 compiled constant default transport rankings for fallback.
pub fn tier3_default_transport_rankings() -> Vec<AsnTransportRanking> {
    vec![AsnTransportRanking {
        asn: 0, // Fallback ASN
        ranking: vec![
            ZdilTransportId::Tls13,
            ZdilTransportId::Quic,
            ZdilTransportId::RawUdp,
        ],
    }]
}

/// Tier 3 compiled constant fallback MerkleKnowledgeState.
pub fn tier3_fallback_state() -> MerkleKnowledgeState {
    MerkleKnowledgeState {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        epoch: 0,
        timestamp_bucket: 0,
        transport_rankings: tier3_default_transport_rankings(),
        poisson_parameters: ConsensusPoissonParams {
            recommended_lambda_inv_ms: TIER3_DEFAULT_POISSON_LAMBDA_INV_MS,
        },
        merkle_root: None,
    }
}

/// Persistent snapshot schema saved to Tier 2 storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Tier2KnowledgeSnapshot {
    pub schema_version: u32,
    pub node_id: String,
    pub active_epoch: u64,
    pub canary_state: CanaryState,
    pub epoch_history: BTreeMap<u64, MerkleKnowledgeState>,
    pub local_delta_history: BTreeMap<u64, KnowledgeDelta>,
    pub last_updated: i64,
}

impl Default for Tier2KnowledgeSnapshot {
    fn default() -> Self {
        let mut history = BTreeMap::new();
        let fallback = tier3_fallback_state();
        history.insert(0, fallback);

        Self {
            schema_version: ZDIL_SCHEMA_VERSION,
            node_id: String::new(),
            active_epoch: 0,
            canary_state: CanaryState::default(),
            epoch_history: history,
            local_delta_history: BTreeMap::new(),
            last_updated: 0,
        }
    }
}

/// Operational statistics for the Multi-Tier Memory Store.
#[derive(Debug, Default)]
pub struct ZdilMemoryMetrics {
    pub tier1_ingested: AtomicU64,
    pub tier1_evicted_ttl: AtomicU64,
    pub tier2_state_saves: AtomicU64,
    pub tier2_rollbacks: AtomicU64,
    pub tier3_fallbacks: AtomicU64,
}

/// Complete multi-tier memory subsystem combining Tier 1 (Ephemeral RAM)
/// and Tier 2 (Persistent Local Snapshot Store), backed by Tier 3 (Compiled Constants).
pub struct MultiTierMemoryStore {
    db_path: PathBuf,
    pub tier1_telemetry: EphemeralRingBuffer<TransportObservation>,
    snapshot: RwLock<Tier2KnowledgeSnapshot>,
    metrics: Arc<ZdilMemoryMetrics>,
}

impl MultiTierMemoryStore {
    /// Initialize or load the multi-tier memory store for a node.
    pub fn new(node_id: &str, capacity: usize, ttl_seconds: u64) -> Self {
        let db_path = Self::default_db_path();
        Self::load_or_create(node_id, db_path, capacity, ttl_seconds)
    }

    /// Creates an in-memory instance for testing without touching disk.
    pub fn new_in_memory(node_id: &str) -> Self {
        let snapshot = Tier2KnowledgeSnapshot {
            node_id: node_id.to_string(),
            last_updated: Self::unix_now(),
            ..Default::default()
        };
        Self {
            db_path: PathBuf::from("/dev/null"),
            tier1_telemetry: EphemeralRingBuffer::new(1024, 30),
            snapshot: RwLock::new(snapshot),
            metrics: Arc::new(ZdilMemoryMetrics::default()),
        }
    }

    /// Load store from a specified path or initialize a fresh default on disk corruption/absence.
    pub fn load_or_create(node_id: &str, path: PathBuf, capacity: usize, ttl_seconds: u64) -> Self {
        let snapshot = if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(content) => match serde_json::from_str::<Tier2KnowledgeSnapshot>(&content) {
                    Ok(mut snap) if snap.schema_version == ZDIL_SCHEMA_VERSION => {
                        snap.node_id = node_id.to_string();
                        snap
                    }
                    _ => {
                        eprintln!(
                            "[zdil::memory] Corrupt or outdated schema in {} — initializing fresh",
                            path.display()
                        );
                        Tier2KnowledgeSnapshot {
                            node_id: node_id.to_string(),
                            last_updated: Self::unix_now(),
                            ..Default::default()
                        }
                    }
                },
                Err(_) => Tier2KnowledgeSnapshot {
                    node_id: node_id.to_string(),
                    last_updated: Self::unix_now(),
                    ..Default::default()
                },
            }
        } else {
            Tier2KnowledgeSnapshot {
                node_id: node_id.to_string(),
                last_updated: Self::unix_now(),
                ..Default::default()
            }
        };

        Self {
            db_path: path,
            tier1_telemetry: EphemeralRingBuffer::new(capacity, ttl_seconds),
            snapshot: RwLock::new(snapshot),
            metrics: Arc::new(ZdilMemoryMetrics::default()),
        }
    }

    pub fn default_db_path() -> PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zero_protocol")
            .join(ZDIL_DB_FILE)
    }

    // ── Tier 1 Operations (Ephemeral, In-Memory Only) ─────────────────────────

    /// Ingest transient observation into Tier 1 Ring Buffer.
    pub fn record_observation(&self, obs: TransportObservation) {
        self.metrics.tier1_ingested.fetch_add(1, Ordering::Relaxed);
        self.tier1_telemetry.push(obs);
    }

    /// Extract valid telemetry for aggregation while zeroizing internal storage.
    pub fn drain_tier1_observations(&self) -> Vec<TransportObservation> {
        self.tier1_telemetry.drain_valid()
    }

    /// Explicitly zeroize and clear all transient Tier 1 state.
    pub fn clear_tier1(&self) {
        self.tier1_telemetry.clear_and_zeroize();
    }

    // ── Tier 2 Operations (Persistent, Atomic, Bounded) ──────────────────────

    /// Persists a newly verified consensus Merkle Knowledge State snapshot.
    pub fn commit_consensus_state(&self, state: MerkleKnowledgeState) -> Result<(), String> {
        let epoch = state.epoch;
        {
            let mut snap = self
                .snapshot
                .write()
                .map_err(|_| "lock poisoned".to_string())?;
            snap.epoch_history.insert(epoch, state);
            snap.active_epoch = epoch;

            // Enforce bounded retention: keep maximum 24 epochs
            while snap.epoch_history.len() > MAX_PERSISTED_EPOCHS {
                if let Some(oldest_key) = snap.epoch_history.keys().next().copied() {
                    snap.epoch_history.remove(&oldest_key);
                }
            }

            snap.last_updated = Self::unix_now();
        }

        self.metrics
            .tier2_state_saves
            .fetch_add(1, Ordering::Relaxed);
        self.save_to_disk()
    }

    /// Stages a candidate `MerkleKnowledgeState` into Tier 2 epoch history for
    /// later retrieval and promotion, without activating it (`active_epoch` is
    /// left untouched). Used by the canary rollout controller (ADR-0025 §3) to
    /// persist a staged candidate ahead of its evaluation window, so that a
    /// crash/restart can recover it via `get_epoch_state`/`get_snapshot` and a
    /// subsequent promotion can commit it via `commit_consensus_state`.
    pub fn stage_epoch_state(&self, state: MerkleKnowledgeState) -> Result<(), String> {
        let epoch = state.epoch;
        {
            let mut snap = self
                .snapshot
                .write()
                .map_err(|_| "lock poisoned".to_string())?;
            snap.epoch_history.insert(epoch, state);

            // Enforce bounded retention: keep maximum MAX_PERSISTED_EPOCHS epochs
            while snap.epoch_history.len() > MAX_PERSISTED_EPOCHS {
                if let Some(oldest_key) = snap.epoch_history.keys().next().copied() {
                    snap.epoch_history.remove(&oldest_key);
                }
            }

            snap.last_updated = Self::unix_now();
        }

        self.save_to_disk()
    }

    /// Store a locally generated Knowledge Delta for the epoch.
    pub fn record_local_delta(&self, epoch: u64, delta: KnowledgeDelta) -> Result<(), String> {
        {
            let mut snap = self
                .snapshot
                .write()
                .map_err(|_| "lock poisoned".to_string())?;
            snap.local_delta_history.insert(epoch, delta);

            while snap.local_delta_history.len() > MAX_PERSISTED_EPOCHS {
                if let Some(oldest_key) = snap.local_delta_history.keys().next().copied() {
                    snap.local_delta_history.remove(&oldest_key);
                }
            }

            snap.last_updated = Self::unix_now();
        }

        self.save_to_disk()
    }

    /// Update the canary rollout state.
    pub fn update_canary_state(&self, canary: CanaryState) -> Result<(), String> {
        {
            let mut snap = self
                .snapshot
                .write()
                .map_err(|_| "lock poisoned".to_string())?;
            snap.canary_state = canary;
            snap.last_updated = Self::unix_now();
        }
        self.save_to_disk()
    }

    /// Perform automated rollback to previous epoch snapshot (ADR-0025).
    pub fn rollback_to_previous_epoch(&self) -> Result<MerkleKnowledgeState, String> {
        let mut snap = self
            .snapshot
            .write()
            .map_err(|_| "lock poisoned".to_string())?;
        let current_epoch = snap.active_epoch;

        // Find the most recent epoch prior to active_epoch
        let prev_epoch_opt = snap
            .epoch_history
            .range(..current_epoch)
            .next_back()
            .map(|(k, _)| *k);

        if let Some(prev_epoch) = prev_epoch_opt {
            snap.active_epoch = prev_epoch;
            snap.canary_state.phase = CanaryPhase::RolledBack;
            snap.last_updated = Self::unix_now();

            let state = snap
                .epoch_history
                .get(&prev_epoch)
                .cloned()
                .ok_or_else(|| "Previous epoch state missing".to_string())?;

            self.metrics.tier2_rollbacks.fetch_add(1, Ordering::Relaxed);
            drop(snap);
            let _ = self.save_to_disk();
            Ok(state)
        } else {
            // Fallback to Tier 3 constants if no earlier epoch is available
            self.metrics.tier3_fallbacks.fetch_add(1, Ordering::Relaxed);
            snap.canary_state.phase = CanaryPhase::RolledBack;
            snap.last_updated = Self::unix_now();
            let fallback = tier3_fallback_state();
            drop(snap);
            let _ = self.save_to_disk();
            Ok(fallback)
        }
    }

    /// Get current active MerkleKnowledgeState.
    pub fn active_knowledge_state(&self) -> MerkleKnowledgeState {
        let snap = self.snapshot.read().expect("lock poisoned");
        if let Some(state) = snap.epoch_history.get(&snap.active_epoch) {
            state.clone()
        } else {
            tier3_fallback_state()
        }
    }

    /// Returns the currently active, bounded runtime parameter snapshot.
    pub fn active_parameters(&self) -> crate::zdil::params::ActiveZdilParameters {
        crate::zdil::params::ActiveZdilParameters::from_knowledge_state_safe(
            &self.active_knowledge_state(),
        )
    }

    /// Retrieve a historical snapshot by epoch.
    pub fn get_epoch_state(&self, epoch: u64) -> Option<MerkleKnowledgeState> {
        let snap = self.snapshot.read().expect("lock poisoned");
        snap.epoch_history.get(&epoch).cloned()
    }

    /// Retrieve local delta for an epoch.
    pub fn get_local_delta(&self, epoch: u64) -> Option<KnowledgeDelta> {
        let snap = self.snapshot.read().expect("lock poisoned");
        snap.local_delta_history.get(&epoch).cloned()
    }

    /// Get snapshot copy for inspection/status reporting.
    pub fn get_snapshot(&self) -> Tier2KnowledgeSnapshot {
        let snap = self.snapshot.read().expect("lock poisoned");
        snap.clone()
    }

    /// Atomically flush the Tier 2 state to disk using a temporary file.
    pub fn save_to_disk(&self) -> Result<(), String> {
        if self.db_path == Path::new("/dev/null") {
            return Ok(());
        }

        let snap = self
            .snapshot
            .read()
            .map_err(|_| "lock poisoned".to_string())?;
        if let Some(parent) = self.db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        let json = serde_json::to_string_pretty(&*snap).map_err(|e| e.to_string())?;
        let tmp_path = self.db_path.with_extension("tmp");

        // Atomic write: write to temp file then rename
        std::fs::write(&tmp_path, json).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp_path, &self.db_path).map_err(|e| e.to_string())?;

        Ok(())
    }

    fn unix_now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_tier2_commit_and_retention_limit() {
        let store = MultiTierMemoryStore::new_in_memory("node-1");

        for epoch in 1..=30 {
            let state = MerkleKnowledgeState {
                protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
                epoch,
                timestamp_bucket: epoch * 3600,
                transport_rankings: vec![],
                poisson_parameters: ConsensusPoissonParams {
                    recommended_lambda_inv_ms: 50,
                },
                merkle_root: None,
            };
            store.commit_consensus_state(state).unwrap();
        }

        let snap = store.get_snapshot();
        assert_eq!(snap.active_epoch, 30);
        assert_eq!(snap.epoch_history.len(), MAX_PERSISTED_EPOCHS);
        // Oldest retained epoch must be 30 - 24 + 1 = 7
        assert_eq!(*snap.epoch_history.keys().next().unwrap(), 7);
        assert_eq!(*snap.epoch_history.keys().last().unwrap(), 30);
    }

    #[test]
    fn test_tier2_rollback() {
        let store = MultiTierMemoryStore::new_in_memory("node-1");

        let state1 = MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch: 10,
            timestamp_bucket: 10 * 3600,
            transport_rankings: vec![],
            poisson_parameters: ConsensusPoissonParams {
                recommended_lambda_inv_ms: 40,
            },
            merkle_root: None,
        };
        let state2 = MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch: 11,
            timestamp_bucket: 11 * 3600,
            transport_rankings: vec![],
            poisson_parameters: ConsensusPoissonParams {
                recommended_lambda_inv_ms: 60,
            },
            merkle_root: None,
        };

        store.commit_consensus_state(state1).unwrap();
        store.commit_consensus_state(state2).unwrap();
        assert_eq!(store.active_knowledge_state().epoch, 11);

        // Perform rollback
        let rolled_back = store.rollback_to_previous_epoch().unwrap();
        assert_eq!(rolled_back.epoch, 10);
        assert_eq!(store.active_knowledge_state().epoch, 10);
    }

    #[test]
    fn test_tier2_atomic_persistence_and_recovery() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        {
            let store = MultiTierMemoryStore::load_or_create("node-test", path.clone(), 100, 30);
            let state = MerkleKnowledgeState {
                protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
                epoch: 42,
                timestamp_bucket: 42 * 3600,
                transport_rankings: vec![],
                poisson_parameters: ConsensusPoissonParams {
                    recommended_lambda_inv_ms: 35,
                },
                merkle_root: None,
            };
            store.commit_consensus_state(state).unwrap();
        }

        // Recover from disk
        let recovered = MultiTierMemoryStore::load_or_create("node-test", path, 100, 30);
        let active = recovered.active_knowledge_state();
        assert_eq!(active.epoch, 42);
        assert_eq!(active.poisson_parameters.recommended_lambda_inv_ms, 35);
    }

    #[test]
    fn test_tier2_corrupt_file_graceful_recovery() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();

        // Write corrupt JSON
        std::fs::write(&path, b"not valid json {{{").unwrap();

        let store = MultiTierMemoryStore::load_or_create("node-corrupt-test", path, 100, 30);
        let active = store.active_knowledge_state();
        assert_eq!(active.epoch, 0); // Fallback epoch 0
    }

    // Moved here (2026-09-02, final V3 closure audit) from the external
    // `tests/phase1f_zdil_sync_tests.rs` integration-test crate: simulating
    // memory-store corruption requires writing directly to this struct's
    // private `snapshot` field, which is reachable from `memory`'s own test
    // module (same defining module) but not from `zdil::sync` (a sibling
    // module) nor from any external `tests/*.rs` crate (Rust privacy is
    // enforced per-module, not merely per-crate). This is the correct test
    // level for a case that needs direct access to this private field.
    #[test]
    fn test_startup_integrity_verification_and_recovery() {
        use crate::zdil::aggregation::KnowledgeMerkleTree;
        use crate::zdil::sync::KnowledgeStateSynchronizer;
        use std::sync::Arc;

        // Real Merkle root, matching `KnowledgeMerkleTree::verify_state_root`'s
        // own re-derivation exactly — `verify_startup_integrity` genuinely
        // recomputes and checks this, so a placeholder string root would
        // already fail verification before the deliberate corruption step
        // below, defeating the point of the test.
        fn make_valid_snapshot(epoch: u64, lambda_inv: u64) -> MerkleKnowledgeState {
            let rankings = vec![];
            let poisson = ConsensusPoissonParams {
                recommended_lambda_inv_ms: lambda_inv,
            };
            let root = KnowledgeMerkleTree::compute_state_merkle_root(&rankings, &poisson).unwrap();
            MerkleKnowledgeState {
                protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
                epoch,
                timestamp_bucket: epoch * 3600,
                transport_rankings: rankings,
                poisson_parameters: poisson,
                merkle_root: Some(root),
            }
        }

        let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-startup-test"));

        // 1. Commit valid epoch 1
        store
            .commit_consensus_state(make_valid_snapshot(1, 35))
            .unwrap();

        // 2. Commit valid epoch 2
        store
            .commit_consensus_state(make_valid_snapshot(2, 45))
            .unwrap();

        let synchronizer = KnowledgeStateSynchronizer::new(store.clone());

        // Normal startup: active state is valid
        let active = synchronizer.verify_startup_integrity().unwrap();
        assert_eq!(active.epoch, 2);

        // Simulate disk/memory corruption of active state root in memory store
        {
            let mut snap = store.snapshot.write().unwrap();
            if let Some(st) = snap.epoch_history.get_mut(&2) {
                st.merkle_root = Some("corrupted_root_hash".to_string());
            }
        }

        // Startup integrity detects corruption and automatically rolls back to epoch 1
        let recovered = synchronizer.verify_startup_integrity().unwrap();
        assert_eq!(recovered.epoch, 1);
        assert_eq!(store.active_knowledge_state().epoch, 1);
    }
}
