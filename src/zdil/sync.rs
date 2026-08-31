//! Zero Distributed Intelligence Layer (ZDIL) Phase 1F:
//! Relay & Client Knowledge State Fetch, Verification, and Tier 2 Synchronization.
//!
//! Governed strictly by:
//! - ADR-0005 (Consensus Aggregation Determinism)
//! - ADR-0008 (In-Network Consensus Fetch)
//! - ADR-0020 (Privacy-Preserving Telemetry)
//! - ADR-0021 (Tiered Knowledge Memory State)
//! - ADR-0022 (Knowledge Delta Schema & Authentication)
//! - ADR-0023 (DirAuth Knowledge Aggregation & Merkle Root)
//! - ADR-0026 (Threat Model & Poisoning Defense)
//!
//! Scope & Invariants:
//! 1. Strictly authenticates DirAuth consensus and verifies the optional `merkle_knowledge_root`.
//! 2. Bounded raw snapshot parsing (max 512 KiB).
//! 3. Re-derives canonical RFC 8785 representation and computes Merkle root via Phase 1E.
//! 4. Byte-for-byte / hex-for-hex root matching against verified DirAuth consensus.
//! 5. Freshness & anti-rollback checks (rejects stale snapshots and unwarranted future jumps).
//! 6. Atomically commits verified snapshots to Tier 2 persistent memory with 24-epoch retention.
//! 7. Fallback recovery on corruption or verification failure — never corrupts active memory state.
//! 8. Thread-safe atomic execution across concurrent fetch requests.
//! 9. Strictly zero logging or storage of client IPs, destination IPs, circuits, or user telemetry.

use std::fmt;
use std::sync::{Arc, Mutex};

use crate::dirauth::consensus::ConsensusDocument;
use crate::dirauth::trust::{TrustedAuthoritySet, MAX_PERIOD_JUMP};
use crate::dirauth::verify::{verify_consensus_raw, ConsensusVerifyError};
use crate::zdil::aggregation::{AggregationError, KnowledgeMerkleTree};
use crate::zdil::memory::MultiTierMemoryStore;
use crate::zdil::types::{MerkleKnowledgeState, ValidationError, ZDIL_PROTOCOL_VERSION};

/// Maximum allowable size for raw JSON Merkle Knowledge State snapshot (512 KiB).
pub const MAX_KNOWLEDGE_SNAPSHOT_BYTES: usize = 512 * 1024;

// ── Sync Error Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnowledgeSyncError {
    /// Consensus document verification failure (DirAuth signatures, quorum, or window).
    ConsensusVerification(ConsensusVerifyError),
    /// Consensus document is missing the required `merkle_knowledge_root`.
    MissingMerkleRootInConsensus,
    /// Raw snapshot payload exceeds maximum allowed size limit.
    SnapshotTooLarge { size: usize, limit: usize },
    /// Deserialization failure on JSON snapshot.
    SnapshotParse(String),
    /// Schema, parameter bounds, or range validation failure.
    Validation(ValidationError),
    /// Snapshot epoch does not match the consensus document period.
    EpochConsensusMismatch {
        snapshot_epoch: u64,
        consensus_period: u64,
    },
    /// Stale snapshot epoch rejected (attempted period rollback).
    EpochRollback {
        snapshot_epoch: u64,
        active_epoch: u64,
    },
    /// Unexpected future epoch jump exceeding allowable maximum.
    EpochJump {
        snapshot_epoch: u64,
        active_epoch: u64,
        max_jump: u64,
    },
    /// Computed Merkle root does not match consensus `merkle_knowledge_root`.
    MerkleRootMismatch { expected: String, computed: String },
    /// Canonical RFC 8785 serialization failure during Merkle verification.
    CanonicalizationFailed(String),
    /// Tier 2 persistent memory commit failure.
    PersistenceFailed(String),
    /// Concurrent synchronization lock was poisoned or unavailable.
    ConcurrencyError(String),
}

impl From<ConsensusVerifyError> for KnowledgeSyncError {
    fn from(err: ConsensusVerifyError) -> Self {
        Self::ConsensusVerification(err)
    }
}

impl From<ValidationError> for KnowledgeSyncError {
    fn from(err: ValidationError) -> Self {
        Self::Validation(err)
    }
}

impl From<AggregationError> for KnowledgeSyncError {
    fn from(err: AggregationError) -> Self {
        match err {
            AggregationError::Validation(v) => Self::Validation(v),
            AggregationError::CanonicalizationFailed(c) => Self::CanonicalizationFailed(c),
            AggregationError::MerkleRootMismatch { expected, computed } => {
                Self::MerkleRootMismatch { expected, computed }
            }
            AggregationError::MissingMerkleRoot => Self::MissingMerkleRootInConsensus,
            AggregationError::PersistenceFailed(p) => Self::PersistenceFailed(p),
            other => Self::CanonicalizationFailed(other.to_string()),
        }
    }
}

impl fmt::Display for KnowledgeSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConsensusVerification(e) => write!(f, "consensus verification failed: {e}"),
            Self::MissingMerkleRootInConsensus => {
                write!(
                    f,
                    "verified consensus document does not contain a merkle_knowledge_root"
                )
            }
            Self::SnapshotTooLarge { size, limit } => {
                write!(
                    f,
                    "snapshot payload too large: {size} bytes > {limit} byte limit"
                )
            }
            Self::SnapshotParse(s) => write!(f, "failed to parse knowledge snapshot: {s}"),
            Self::Validation(e) => write!(f, "knowledge snapshot validation error: {e}"),
            Self::EpochConsensusMismatch {
                snapshot_epoch,
                consensus_period,
            } => {
                write!(
                    f,
                    "snapshot epoch {snapshot_epoch} does not match consensus period {consensus_period}"
                )
            }
            Self::EpochRollback {
                snapshot_epoch,
                active_epoch,
            } => {
                write!(
                    f,
                    "snapshot epoch {snapshot_epoch} is older than active epoch {active_epoch}"
                )
            }
            Self::EpochJump {
                snapshot_epoch,
                active_epoch,
                max_jump,
            } => {
                write!(
                    f,
                    "snapshot epoch jump too large: from {active_epoch} to {snapshot_epoch} (max {max_jump})"
                )
            }
            Self::MerkleRootMismatch { expected, computed } => {
                write!(
                    f,
                    "merkle root mismatch: consensus expected '{expected}', computed '{computed}'"
                )
            }
            Self::CanonicalizationFailed(s) => write!(f, "canonicalization error: {s}"),
            Self::PersistenceFailed(s) => write!(f, "failed to commit snapshot to Tier 2: {s}"),
            Self::ConcurrencyError(s) => write!(f, "concurrency error during sync: {s}"),
        }
    }
}

impl std::error::Error for KnowledgeSyncError {}

// ── Synchronization Outcome ─────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnowledgeSyncOutcome {
    /// Newly validated knowledge state was atomically committed to Tier 2 memory.
    Updated { epoch: u64, merkle_root: String },
    /// Snapshot is identical to the currently active verified epoch (idempotent no-op).
    Unchanged { epoch: u64, merkle_root: String },
}

// ── Knowledge Snapshot Verifier (Pure Verification Engine) ──────────────────

/// Pure verification logic for candidate knowledge snapshots.
pub struct KnowledgeSnapshotVerifier;

impl KnowledgeSnapshotVerifier {
    /// Verifies candidate raw snapshot bytes against expected consensus root and active state.
    ///
    /// Steps:
    /// 1. Bounds check on input bytes (`MAX_KNOWLEDGE_SNAPSHOT_BYTES`).
    /// 2. Deserialize JSON into `MerkleKnowledgeState`.
    /// 3. Schema & range validation (`validate()`).
    /// 4. Epoch alignment: `snapshot.epoch == consensus_period`.
    /// 5. Freshness check: reject rollbacks (`snapshot.epoch < active_epoch`),
    ///    check jump bounds (`snapshot.epoch - active_epoch <= MAX_PERIOD_JUMP`).
    /// 6. Recompute Merkle root via Phase 1E canonical tree derivation.
    /// 7. Assert `computed_root == expected_consensus_root`.
    pub fn verify_snapshot_raw(
        raw_snapshot: &[u8],
        expected_root: &str,
        consensus_period: u64,
        active_epoch: u64,
    ) -> Result<MerkleKnowledgeState, KnowledgeSyncError> {
        // 1. Size limit enforcement
        if raw_snapshot.len() > MAX_KNOWLEDGE_SNAPSHOT_BYTES {
            return Err(KnowledgeSyncError::SnapshotTooLarge {
                size: raw_snapshot.len(),
                limit: MAX_KNOWLEDGE_SNAPSHOT_BYTES,
            });
        }

        // 2. Parse JSON
        let mut state: MerkleKnowledgeState = serde_json::from_slice(raw_snapshot)
            .map_err(|e| KnowledgeSyncError::SnapshotParse(e.to_string()))?;

        // 3. Syntactic & structural validation
        state.validate()?;

        if state.protocol_version != ZDIL_PROTOCOL_VERSION {
            return Err(KnowledgeSyncError::Validation(
                ValidationError::InvalidProtocolVersion(state.protocol_version),
            ));
        }

        // 4. Epoch consensus alignment
        if state.epoch != consensus_period {
            return Err(KnowledgeSyncError::EpochConsensusMismatch {
                snapshot_epoch: state.epoch,
                consensus_period,
            });
        }

        // 5. Epoch freshness & jump rules
        if active_epoch > 0 {
            if state.epoch < active_epoch {
                return Err(KnowledgeSyncError::EpochRollback {
                    snapshot_epoch: state.epoch,
                    active_epoch,
                });
            }
            if state.epoch > active_epoch && (state.epoch - active_epoch) > MAX_PERIOD_JUMP {
                return Err(KnowledgeSyncError::EpochJump {
                    snapshot_epoch: state.epoch,
                    active_epoch,
                    max_jump: MAX_PERIOD_JUMP,
                });
            }
        }

        // 6. Merkle root recomputation via Phase 1E
        let computed_root = KnowledgeMerkleTree::compute_state_merkle_root(
            &state.transport_rankings,
            &state.poisson_parameters,
        )?;

        // 7. Exact hex matching against consensus root
        if computed_root != expected_root {
            return Err(KnowledgeSyncError::MerkleRootMismatch {
                expected: expected_root.to_string(),
                computed: computed_root,
            });
        }

        // If snapshot contained internal merkle_root, verify it matches as well
        if let Some(ref inner_root) = state.merkle_root {
            if inner_root != expected_root {
                return Err(KnowledgeSyncError::MerkleRootMismatch {
                    expected: expected_root.to_string(),
                    computed: inner_root.clone(),
                });
            }
        } else {
            state.merkle_root = Some(computed_root);
        }

        Ok(state)
    }
}

// ── Relay & Client Knowledge State Synchronizer ─────────────────────────────

/// High-level synchronizer managing consensus authentication, snapshot verification,
/// atomic persistence, crash recovery, and thread-safe execution.
pub struct KnowledgeStateSynchronizer {
    memory_store: Arc<MultiTierMemoryStore>,
    sync_lock: Mutex<()>,
}

impl KnowledgeStateSynchronizer {
    /// Creates a new synchronizer instance wrapping a node's `MultiTierMemoryStore`.
    pub fn new(memory_store: Arc<MultiTierMemoryStore>) -> Self {
        Self {
            memory_store,
            sync_lock: Mutex::new(()),
        }
    }

    /// Access the underlying memory store.
    pub fn memory_store(&self) -> &MultiTierMemoryStore {
        &self.memory_store
    }

    /// Verifies the node's startup integrity by checking the currently active Tier 2 snapshot.
    /// If corrupted or missing root, rolls back to previous known-good epoch or Tier 3 fallback.
    pub fn verify_startup_integrity(&self) -> Result<MerkleKnowledgeState, KnowledgeSyncError> {
        let _guard = self
            .sync_lock
            .lock()
            .map_err(|e| KnowledgeSyncError::ConcurrencyError(e.to_string()))?;

        let active = self.memory_store.active_knowledge_state();
        if active.epoch == 0 {
            // Tier 3 default fallback state is always valid
            return Ok(active);
        }

        // Verify Merkle integrity of active state
        match KnowledgeMerkleTree::verify_state_root(&active) {
            Ok(()) => Ok(active),
            Err(_) => {
                eprintln!(
                    "[zdil::sync] Active Tier 2 state for epoch {} failed Merkle verification — rolling back",
                    active.epoch
                );
                let recovered = self
                    .memory_store
                    .rollback_to_previous_epoch()
                    .map_err(KnowledgeSyncError::PersistenceFailed)?;
                Ok(recovered)
            }
        }
    }

    /// Synchronizes knowledge state from a pre-verified `ConsensusDocument` and raw snapshot bytes.
    pub fn synchronize_from_verified_consensus(
        &self,
        consensus: &ConsensusDocument,
        raw_snapshot: &[u8],
    ) -> Result<KnowledgeSyncOutcome, KnowledgeSyncError> {
        let _guard = self
            .sync_lock
            .lock()
            .map_err(|e| KnowledgeSyncError::ConcurrencyError(e.to_string()))?;

        let expected_root = consensus
            .merkle_knowledge_root
            .as_deref()
            .ok_or(KnowledgeSyncError::MissingMerkleRootInConsensus)?;

        let current_active = self.memory_store.active_knowledge_state();
        let current_active_epoch = current_active.epoch;

        // Check if consensus represents the exact active epoch with matching root (idempotent)
        if consensus.period == current_active_epoch {
            if let Some(ref current_root) = current_active.merkle_root {
                if current_root == expected_root {
                    return Ok(KnowledgeSyncOutcome::Unchanged {
                        epoch: current_active_epoch,
                        merkle_root: current_root.clone(),
                    });
                }
            }
        }

        // Verify candidate snapshot
        let verified_state = KnowledgeSnapshotVerifier::verify_snapshot_raw(
            raw_snapshot,
            expected_root,
            consensus.period,
            current_active_epoch,
        )?;

        let state_root = verified_state
            .merkle_root
            .clone()
            .unwrap_or_else(|| expected_root.to_string());

        // Atomically commit to Tier 2 memory
        self.memory_store
            .commit_consensus_state(verified_state)
            .map_err(KnowledgeSyncError::PersistenceFailed)?;

        Ok(KnowledgeSyncOutcome::Updated {
            epoch: consensus.period,
            merkle_root: state_root,
        })
    }

    /// Full end-to-end synchronization:
    /// Authenticates raw consensus document against trusted authorities, verifies the snapshot,
    /// and commits to Tier 2 memory.
    pub fn synchronize_from_raw_consensus_and_snapshot(
        &self,
        raw_consensus: &[u8],
        raw_snapshot: &[u8],
        trusted_authorities: &TrustedAuthoritySet,
        current_consensus_period: u64,
        prev_consensus_hash: Option<&[u8; 32]>,
        now_unix: u64,
    ) -> Result<KnowledgeSyncOutcome, KnowledgeSyncError> {
        // Step 1: Verify consensus document using V3 DirAuth rules
        let consensus_doc = verify_consensus_raw(
            raw_consensus,
            trusted_authorities,
            current_consensus_period,
            prev_consensus_hash,
            now_unix,
        )?;

        // Step 2: Synchronize validated state
        self.synchronize_from_verified_consensus(&consensus_doc, raw_snapshot)
    }
}
