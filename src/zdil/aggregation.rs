//! Zero Distributed Intelligence Layer (ZDIL) Phase 1E: Directory Authority Knowledge Aggregation and Merkle State Generation.
//!
//! Governed strictly by:
//! - ADR-0020 (Privacy-Preserving Telemetry)
//! - ADR-0021 (Tiered Knowledge Memory State)
//! - ADR-0022 (Knowledge Delta Schema and Authentication)
//! - ADR-0023 (DirAuth Knowledge Aggregation and Merkle Root)
//! - ADR-0026 (Threat Model and Model-Poisoning Defense)
//!
//! Features:
//! 1. Strictly collects and filters verified, admitted, non-replayed `KnowledgeDelta` records (Phase 1D).
//! 2. Deterministic 20% Symmetric Trimmed Mean aggregation per transport type per ASN (ADR-0023 §3.1, ADR-0026 §3.2).
//! 3. Median aggregation for Poisson parameters with safety clamps [25ms, 75ms].
//! 4. Minimum quorum check (k=5 valid deltas per epoch) with fallback retention (ADR-0023 §6).
//! 5. Deterministic Blake2b-256 Merkle Radix Tree state commitment.
//! 6. Canonical RFC 8785 (JCS) serialization and byte-for-byte reproducibility.
//! 7. Direct integration with Tier 2 persistent memory store.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde::{Deserialize, Serialize};
use serde_json_canonicalizer::to_vec;

use crate::zdil::delta::{
    AdmittedNodeRegistry, DeltaError, DeltaReplayTracker, KnowledgeDeltaVerifier,
};
use crate::zdil::memory::MultiTierMemoryStore;
use crate::zdil::types::{
    AsnTransportRanking, ConsensusPoissonParams, KnowledgeDelta, MerkleKnowledgeState,
    ValidationError, ZdilTransportId, POISSON_LAMBDA_INV_DEFAULT_MS, POISSON_LAMBDA_INV_MAX_MS,
    POISSON_LAMBDA_INV_MIN_MS, ZDIL_PROTOCOL_VERSION,
};

/// Minimum number of valid, admitted deltas required to compute a new aggregate epoch (ADR-0023 §6).
pub const ZDIL_MIN_DELTAS_FOR_AGGREGATION: usize = 5;

/// Trimming fraction for coordinate-wise symmetric trimmed mean (ADR-0023 §3.1 / ADR-0026 §3.2).
pub const ZDIL_TRIM_FRACTION: f64 = 0.20;

/// Merkle tree domain separation prefixes.
pub const MERKLE_DOMAIN_LEAF0: &[u8] = b"zero-zdil-merkle-leaf-0:";
pub const MERKLE_DOMAIN_LEAF1: &[u8] = b"zero-zdil-merkle-leaf-1:";
pub const MERKLE_DOMAIN_ROOT: &[u8] = b"zero-zdil-merkle-root:";

// ── Aggregation Error Types ─────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregationError {
    /// Schema or type validation error.
    Validation(ValidationError),
    /// Delta admission or verification failure.
    DeltaAdmission(DeltaError),
    /// Insufficient valid deltas to form consensus quorum.
    InsufficientDeltas { received: usize, required: usize },
    /// Epoch mismatch between deltas and target aggregation epoch.
    EpochMismatch { delta_epoch: u64, target_epoch: u64 },
    /// Canonical RFC 8785 serialization failure.
    CanonicalizationFailed(String),
    /// Merkle root verification mismatch.
    MerkleRootMismatch { expected: String, computed: String },
    /// Missing Merkle root in state when verification was requested.
    MissingMerkleRoot,
    /// Persistence error when storing to Tier 2 memory.
    PersistenceFailed(String),
}

impl From<ValidationError> for AggregationError {
    fn from(err: ValidationError) -> Self {
        Self::Validation(err)
    }
}

impl From<DeltaError> for AggregationError {
    fn from(err: DeltaError) -> Self {
        Self::DeltaAdmission(err)
    }
}

impl fmt::Display for AggregationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(e) => write!(f, "validation error in aggregation: {e}"),
            Self::DeltaAdmission(e) => write!(f, "delta admission error: {e}"),
            Self::InsufficientDeltas { received, required } => {
                write!(
                    f,
                    "insufficient deltas: received {received}, required {required}"
                )
            }
            Self::EpochMismatch {
                delta_epoch,
                target_epoch,
            } => {
                write!(
                    f,
                    "delta epoch {delta_epoch} does not match target epoch {target_epoch}"
                )
            }
            Self::CanonicalizationFailed(e) => write!(f, "canonicalization failed: {e}"),
            Self::MerkleRootMismatch { expected, computed } => {
                write!(
                    f,
                    "merkle root mismatch: expected '{expected}', computed '{computed}'"
                )
            }
            Self::MissingMerkleRoot => write!(f, "merkle root is missing from knowledge state"),
            Self::PersistenceFailed(e) => write!(f, "failed to persist knowledge snapshot: {e}"),
        }
    }
}

impl std::error::Error for AggregationError {}

// ── Cryptographic Hashing Helper ────────────────────────────────────────────

/// Computes Blake2b-256 hash over data with domain separation.
pub fn blake2b_256(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = Blake2bVar::new(32).expect("32 is valid Blake2b output length");
    h.update(domain);
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out)
        .expect("output length matches");
    out
}

// ── Statistical Aggregation Helpers (ADR-0023 §3.1 & ADR-0026 §3.2) ─────────

/// Computes the 20% Symmetric Trimmed Mean of a slice of f64 values.
///
/// Formalism (ADR-0026 §3.2):
/// Given sorted X = {x_1, ..., x_N}:
/// Trim count k = floor(alpha * N) where alpha = 0.20.
/// TrimmedMean = sum(x_{k+1} ... x_{N-k}) / (N - 2k).
///
/// If N < 5, k = 0, averaging all values.
/// Returns score rounded to 4 decimal places.
pub fn compute_20pct_trimmed_mean(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let n = sorted.len();
    let k = ((n as f64) * ZDIL_TRIM_FRACTION).floor() as usize;

    let included = &sorted[k..(n - k)];
    if included.is_empty() {
        return 0.0;
    }

    let sum: f64 = included.iter().sum();
    let mean = sum / (included.len() as f64);

    // Round deterministically to 4 decimal places (same as DP perturbation representation)
    (mean * 10_000.0).round() / 10_000.0
}

/// Computes the integer Median of a slice of u64 values.
///
/// If empty, returns default 42ms.
/// If even count, uses lower median or average of middle two (integer division).
pub fn compute_median_delay(values: &[u64]) -> u64 {
    if values.is_empty() {
        return POISSON_LAMBDA_INV_DEFAULT_MS;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();

    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2
    }
}

// ── Merkle Radix Tree State Commitment (ADR-0023 §3.2) ──────────────────────

/// Pure functions for Merkle Radix Tree generation and verification.
pub struct KnowledgeMerkleTree;

impl KnowledgeMerkleTree {
    /// Computes the 32-byte hash for Leaf 0 (Transport Rankings).
    pub fn compute_leaf0_hash(
        rankings: &[AsnTransportRanking],
    ) -> Result<[u8; 32], AggregationError> {
        // `to_vec::<S: Serialize>` requires `S: Sized`; `[AsnTransportRanking]`
        // is unsized, so serialize an owned `Vec` clone instead (identical
        // JSON array output, since `Vec<T>` and `[T]` serialize the same way).
        let jcs_bytes = to_vec(&rankings.to_vec()).map_err(|e| {
            AggregationError::CanonicalizationFailed(format!("leaf0 JCS error: {e}"))
        })?;
        Ok(blake2b_256(MERKLE_DOMAIN_LEAF0, &jcs_bytes))
    }

    /// Computes the 32-byte hash for Leaf 1 (Poisson Parameters).
    pub fn compute_leaf1_hash(
        poisson: &ConsensusPoissonParams,
    ) -> Result<[u8; 32], AggregationError> {
        let jcs_bytes = to_vec(poisson).map_err(|e| {
            AggregationError::CanonicalizationFailed(format!("leaf1 JCS error: {e}"))
        })?;
        Ok(blake2b_256(MERKLE_DOMAIN_LEAF1, &jcs_bytes))
    }

    /// Derives the 32-byte Merkle root from Leaf 0 and Leaf 1 hashes.
    pub fn compute_root_hash(leaf0: &[u8; 32], leaf1: &[u8; 32]) -> [u8; 32] {
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(leaf0);
        combined[32..].copy_from_slice(leaf1);
        blake2b_256(MERKLE_DOMAIN_ROOT, &combined)
    }

    /// Derives the hex-encoded 32-byte Merkle root directly from state contents.
    pub fn compute_state_merkle_root(
        rankings: &[AsnTransportRanking],
        poisson: &ConsensusPoissonParams,
    ) -> Result<String, AggregationError> {
        let leaf0 = Self::compute_leaf0_hash(rankings)?;
        let leaf1 = Self::compute_leaf1_hash(poisson)?;
        let root = Self::compute_root_hash(&leaf0, &leaf1);
        Ok(hex::encode(root))
    }

    /// Verifies that a `MerkleKnowledgeState`'s `merkle_root` strictly matches its contents.
    pub fn verify_state_root(state: &MerkleKnowledgeState) -> Result<(), AggregationError> {
        let expected = state
            .merkle_root
            .as_ref()
            .ok_or(AggregationError::MissingMerkleRoot)?;

        let computed =
            Self::compute_state_merkle_root(&state.transport_rankings, &state.poisson_parameters)?;

        if expected != &computed {
            return Err(AggregationError::MerkleRootMismatch {
                expected: expected.clone(),
                computed,
            });
        }
        Ok(())
    }
}

// ── Directory Authority Knowledge Aggregator (Pure Consensus Engine) ────────

/// Directory Authority Knowledge Aggregator.
///
/// Implements the deterministic pure function:
/// `MerkleKnowledgeState = Aggregate(Epoch, AdmittedKnowledgeDeltas)`
pub struct DirAuthKnowledgeAggregator;

impl DirAuthKnowledgeAggregator {
    /// Pure aggregation function across verified, admitted Knowledge Deltas for a given epoch.
    ///
    /// Pipeline:
    /// 1. Verifies epoch matching and minimum delta threshold ($k \ge 5$).
    /// 2. Deterministically sorts deltas by `node_id` to guarantee arrival-order invariance.
    /// 3. Collects all observed ASNs and transports.
    /// 4. Computes 20% Symmetric Trimmed Mean per transport type for each ASN.
    /// 5. Ranks transports per ASN by descending score with deterministic tie-breaking (TLS 1.3 > QUIC > Raw UDP).
    /// 6. Computes median of recommended Poisson delay parameters and clamps to [25ms, 75ms].
    /// 7. Computes Merkle Radix Tree root hash (Leaf 0 = Transport Rankings, Leaf 1 = Poisson Parameters).
    /// 8. Produces fully populated, canonical `MerkleKnowledgeState`.
    pub fn aggregate_admitted_deltas(
        target_epoch: u64,
        deltas: &[KnowledgeDelta],
        previous_state: Option<&MerkleKnowledgeState>,
    ) -> Result<MerkleKnowledgeState, AggregationError> {
        // Enforce epoch alignment on all input deltas
        for delta in deltas {
            if delta.epoch != target_epoch {
                return Err(AggregationError::EpochMismatch {
                    delta_epoch: delta.epoch,
                    target_epoch,
                });
            }
        }

        // Quorum check: if fewer than k=5 valid deltas, retain previous epoch's state (ADR-0023 §6)
        if deltas.len() < ZDIL_MIN_DELTAS_FOR_AGGREGATION {
            if let Some(prev) = previous_state {
                let mut fallback_state = prev.clone();
                fallback_state.epoch = target_epoch;
                fallback_state.timestamp_bucket = target_epoch * 3600;
                // Recompute root for new epoch/timestamp
                let root = KnowledgeMerkleTree::compute_state_merkle_root(
                    &fallback_state.transport_rankings,
                    &fallback_state.poisson_parameters,
                )?;
                fallback_state.merkle_root = Some(root);
                return Ok(fallback_state);
            } else {
                return Err(AggregationError::InsufficientDeltas {
                    received: deltas.len(),
                    required: ZDIL_MIN_DELTAS_FOR_AGGREGATION,
                });
            }
        }

        // Deterministic sorting of deltas by node_id to ensure order independence
        let mut sorted_deltas = deltas.to_vec();
        sorted_deltas.sort_by(|a, b| a.node_id.cmp(&b.node_id));

        // 1. Group DP success rates by (ASN, TransportId)
        let mut asn_set = BTreeSet::new();
        let mut rates_map: BTreeMap<(u32, ZdilTransportId), Vec<f64>> = BTreeMap::new();
        let mut poisson_delays: Vec<u64> = Vec::with_capacity(sorted_deltas.len());

        for delta in &sorted_deltas {
            for obs in &delta.transport_observations {
                asn_set.insert(obs.asn);
                rates_map
                    .entry((obs.asn, obs.transport_id))
                    .or_default()
                    .push(obs.success_rate_dp);
            }
            poisson_delays.push(delta.poisson_observations.recommended_lambda_inv_ms);
        }

        // 2. Compute 20% trimmed mean and rank transports per ASN
        let all_transports = [
            ZdilTransportId::Tls13,
            ZdilTransportId::Quic,
            ZdilTransportId::RawUdp,
        ];

        let mut transport_rankings = Vec::new();

        for asn in asn_set {
            let mut scores: Vec<(ZdilTransportId, f64, usize)> = Vec::new();

            for (order_idx, &t) in all_transports.iter().enumerate() {
                let rate_vec = rates_map.get(&(asn, t));
                let score = match rate_vec {
                    Some(v) if !v.is_empty() => compute_20pct_trimmed_mean(v),
                    _ => 0.0,
                };
                scores.push((t, score, order_idx));
            }

            // Sort by descending trimmed score, then by default transport order for deterministic tie-breaking
            scores.sort_by(|a, b| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.2.cmp(&b.2))
            });

            let ranking: Vec<ZdilTransportId> = scores.into_iter().map(|(t, _, _)| t).collect();

            transport_rankings.push(AsnTransportRanking { asn, ranking });
        }

        // 3. Compute Median Poisson delay and clamp to [25ms, 75ms]
        let median_delay = compute_median_delay(&poisson_delays);
        let clamped_delay =
            median_delay.clamp(POISSON_LAMBDA_INV_MIN_MS, POISSON_LAMBDA_INV_MAX_MS);

        let poisson_parameters = ConsensusPoissonParams {
            recommended_lambda_inv_ms: clamped_delay,
        };

        // 4. Derive Merkle Radix Tree Root Hash
        let merkle_root = KnowledgeMerkleTree::compute_state_merkle_root(
            &transport_rankings,
            &poisson_parameters,
        )?;

        let state = MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch: target_epoch,
            timestamp_bucket: target_epoch * 3600,
            transport_rankings,
            poisson_parameters,
            merkle_root: Some(merkle_root),
        };

        state.validate()?;
        Ok(state)
    }

    /// Full end-to-end consensus ingestion:
    /// Takes raw unverified candidate deltas, runs Phase 1D admission & anti-replay checks,
    /// and performs deterministic aggregation into a verified Merkle Knowledge State.
    pub fn ingest_and_aggregate(
        target_epoch: u64,
        candidate_deltas: &[KnowledgeDelta],
        registry: &dyn AdmittedNodeRegistry,
        anti_replay: &mut DeltaReplayTracker,
        max_epoch_drift: u64,
        previous_state: Option<&MerkleKnowledgeState>,
    ) -> Result<MerkleKnowledgeState, AggregationError> {
        let mut admitted_deltas = Vec::new();

        for delta in candidate_deltas {
            // Run Phase 1D admission gate
            match KnowledgeDeltaVerifier::verify_and_admit(
                delta,
                registry,
                anti_replay,
                target_epoch,
                max_epoch_drift,
            ) {
                Ok(()) => admitted_deltas.push(delta.clone()),
                Err(err) => {
                    // Log or drop unadmitted/replayed/stale/tampered deltas
                    eprintln!(
                        "[dirauth::zdil] Rejected candidate delta from node '{}': {err}",
                        delta.node_id
                    );
                }
            }
        }

        Self::aggregate_admitted_deltas(target_epoch, &admitted_deltas, previous_state)
    }

    /// Commits a generated or verified MerkleKnowledgeState into a node's local Tier 2 memory store.
    pub fn commit_to_memory_store(
        state: &MerkleKnowledgeState,
        store: &MultiTierMemoryStore,
    ) -> Result<(), AggregationError> {
        KnowledgeMerkleTree::verify_state_root(state)?;
        store
            .commit_consensus_state(state.clone())
            .map_err(AggregationError::PersistenceFailed)
    }
}
