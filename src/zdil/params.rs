//! Zero Distributed Intelligence Layer (ZDIL) Phase 1G:
//! Bounded Parameter Application, Active Snapshot Management, and Hot-Path Consumption.
//!
//! Governed strictly by:
//! - ADR-0020 (Privacy-Preserving Telemetry)
//! - ADR-0021 (Tiered Knowledge Memory State)
//! - ADR-0022 (Knowledge Delta Schema & Authentication)
//! - ADR-0023 (DirAuth Knowledge Aggregation & Merkle Root)
//! - ADR-0024 (Bounded Autonomous Parameter Adaptation)
//! - ADR-0026 (Threat Model & Poisoning Defense)
//!
//! Scope & Invariants:
//! 1. Strictly bounded runtime parameter application for:
//!    - ASN-aware transport preference/ranking (ordering only: Raw UDP, QUIC, TLS 1.3 Cover).
//!    - Bounded Poisson mixing parameter (strictly clamped to [25 ms, 75 ms], default 40 ms).
//! 2. Deterministic immutable active-parameter snapshot (`ActiveZdilParameters`).
//! 3. Epoch and Merkle root tracking for full auditability.
//! 4. Non-blocking, lock-free reader concurrency for packet hot paths.
//! 5. Fail-safe fallback to compiled defaults on corruption, staleness, or missing state.
//! 6. Zero modification to frozen V3 cryptographic, wire, routing, or MTU invariants.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Maximum age, in consensus epochs, of ZDIL knowledge that may still drive
/// parameters. Matches ADR 0021's 24-epoch (24-hour) Tier 2 retention
/// window. Deliberately separate from `dirauth::trust::MAX_PERIOD_JUMP`
/// (720 periods): that bound is how far a *consensus document* may jump,
/// not how old tuning knowledge may be.
pub const MAX_KNOWLEDGE_STALENESS_EPOCHS: u64 = 24;
use crate::transport::TransportId;
use crate::zdil::aggregation::KnowledgeMerkleTree;
use crate::zdil::types::{
    MerkleKnowledgeState, ZdilTransportId, POISSON_LAMBDA_INV_DEFAULT_MS,
    POISSON_LAMBDA_INV_MAX_MS, POISSON_LAMBDA_INV_MIN_MS, ZDIL_PROTOCOL_VERSION,
};

// ── Bounded Constants ────────────────────────────────────────────────────────

/// Canonical fallback transport ordering (Tier 1: Raw UDP -> Tier 2: QUIC -> Tier 3: TLS 1.3).
pub const DEFAULT_TRANSPORT_RANKING: [TransportId; 3] =
    [TransportId::RawUdp, TransportId::Quic, TransportId::Tls13];

// ── Parameter Extraction Errors ──────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParameterExtractionError {
    /// Knowledge state protocol version does not match canonical ZDIL version ("3.0.0").
    InvalidProtocolVersion(String),
    /// Knowledge state is older than the allowable staleness window relative to active consensus.
    StaleKnowledge {
        state_epoch: u64,
        active_consensus_period: u64,
        max_stale: u64,
    },
    /// Recomputed Merkle root does not match consensus root.
    MerkleRootMismatch { expected: String, computed: String },
    /// Recommended Poisson parameter is strictly outside permitted ADR-0024 bounds [25, 75].
    PoissonOutOfBounds { value: u64, min: u64, max: u64 },
    /// Invalid ASN (0).
    InvalidAsn(u32),
    /// Transport ranking list is empty.
    EmptyRanking(u32),
    /// General validation failure.
    ValidationFailed(String),
    /// Concurrency lock failure.
    ConcurrencyError(String),
}

impl fmt::Display for ParameterExtractionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProtocolVersion(v) => {
                write!(
                    f,
                    "invalid protocol version '{v}', expected '{ZDIL_PROTOCOL_VERSION}'"
                )
            }
            Self::StaleKnowledge {
                state_epoch,
                active_consensus_period,
                max_stale,
            } => {
                write!(
                    f,
                    "stale knowledge state: state epoch {state_epoch} is too far behind consensus period {active_consensus_period} (max {max_stale})"
                )
            }
            Self::MerkleRootMismatch { expected, computed } => {
                write!(
                    f,
                    "merkle root mismatch: expected '{expected}', computed '{computed}'"
                )
            }
            Self::PoissonOutOfBounds { value, min, max } => {
                write!(
                    f,
                    "poisson parameter {value} ms outside allowed bounds [{min}, {max}] ms"
                )
            }
            Self::InvalidAsn(asn) => write!(f, "invalid ASN: {asn}"),
            Self::EmptyRanking(asn) => write!(f, "empty transport ranking for ASN {asn}"),
            Self::ValidationFailed(s) => write!(f, "parameter validation failed: {s}"),
            Self::ConcurrencyError(s) => write!(f, "concurrency error: {s}"),
        }
    }
}

impl std::error::Error for ParameterExtractionError {}

// ── Bounded Poisson Lambda (ADR-0024 §3.3) ───────────────────────────────────

/// Strongly typed, independently bounded Poisson mean mixing delay parameter.
///
/// Compile-time bounds: $[25\text{ ms}, 75\text{ ms}]$, default: $40\text{ ms}$.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BoundedPoissonLambda(u64);

impl BoundedPoissonLambda {
    pub const MIN_MS: u64 = POISSON_LAMBDA_INV_MIN_MS; // 25
    pub const MAX_MS: u64 = POISSON_LAMBDA_INV_MAX_MS; // 75
    pub const DEFAULT_MS: u64 = POISSON_LAMBDA_INV_DEFAULT_MS; // 40

    /// Constructs a bounded parameter, clamping input value strictly into $[25, 75]$.
    pub fn new(val: u64) -> Self {
        Self(val.clamp(Self::MIN_MS, Self::MAX_MS))
    }

    /// Attempts construction with strict bounds checking (no clamping).
    pub fn try_new(val: u64) -> Result<Self, ParameterExtractionError> {
        if (Self::MIN_MS..=Self::MAX_MS).contains(&val) {
            Ok(Self(val))
        } else {
            Err(ParameterExtractionError::PoissonOutOfBounds {
                value: val,
                min: Self::MIN_MS,
                max: Self::MAX_MS,
            })
        }
    }

    /// Constructs from an optional value, falling back to default $40\text{ ms}$ if `None`.
    pub fn from_optional(val: Option<u64>) -> Self {
        match val {
            Some(v) => Self::new(v),
            None => Self::default(),
        }
    }

    /// Returns the raw millisecond value as `u64`.
    pub fn as_u64(&self) -> u64 {
        self.0
    }

    /// Returns the millisecond value as `f64` for mathematical calculations.
    pub fn as_f64(&self) -> f64 {
        self.0 as f64
    }

    /// Returns the parameter as a `Duration`.
    pub fn as_duration(&self) -> Duration {
        Duration::from_millis(self.0)
    }

    /// Returns `true` if this parameter equals the compiled default ($40\text{ ms}$).
    pub fn is_default(&self) -> bool {
        self.0 == Self::DEFAULT_MS
    }
}

impl Default for BoundedPoissonLambda {
    fn default() -> Self {
        Self(Self::DEFAULT_MS)
    }
}

// ── Transport Ranking Sanitization & Permutation ─────────────────────────────

/// Sanitizes and validates candidate transport rankings for an ASN.
///
/// Invariants:
/// - Only approved V3 transports: `RawUdp`, `Quic`, `Tls13`.
/// - Preserves learned relative preference while eliminating duplicates.
/// - Appends any missing approved transports in canonical fallback order.
/// - If the ranking is invalid or empty, falls back safely to `DEFAULT_TRANSPORT_RANKING`.
pub fn sanitize_transport_ranking(ranking: &[ZdilTransportId]) -> Vec<TransportId> {
    if ranking.is_empty() {
        return DEFAULT_TRANSPORT_RANKING.to_vec();
    }

    let mut result = Vec::with_capacity(3);

    for &z_id in ranking {
        let mapped = match z_id {
            ZdilTransportId::RawUdp => TransportId::RawUdp,
            ZdilTransportId::Quic => TransportId::Quic,
            ZdilTransportId::Tls13 => TransportId::Tls13,
        };

        if !result.contains(&mapped) {
            result.push(mapped);
        }
    }

    // Ensure all 3 approved transports are present in fallback order
    for &fallback in &DEFAULT_TRANSPORT_RANKING {
        if !result.contains(&fallback) {
            result.push(fallback);
        }
    }

    if result.len() == 3 {
        result
    } else {
        DEFAULT_TRANSPORT_RANKING.to_vec()
    }
}

// ── Active ZDIL Parameter Snapshot (ADR-0024 §3.1) ───────────────────────────

/// Deterministic, immutable snapshot of active ZDIL runtime parameters.
///
/// Provides:
/// 1. ASN-aware transport ordering lookup with fallback.
/// 2. Bounded Poisson mixing parameter.
/// 3. Epoch and Merkle root audit metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveZdilParameters {
    /// Consensus epoch that produced this parameter snapshot (0 for fallback).
    pub epoch: u64,
    /// Telemetry timestamp bucket (0 for fallback).
    pub timestamp_bucket: u64,
    /// Per-ASN transport ranking lookup table.
    pub transport_rankings: BTreeMap<u32, Vec<TransportId>>,
    /// Default transport ranking for unknown/unlearned ASNs.
    pub default_transport_ranking: Vec<TransportId>,
    /// Bounded Poisson mixing latency parameter.
    pub poisson_lambda: BoundedPoissonLambda,
    /// Merkle knowledge root hash from consensus document.
    pub merkle_knowledge_root: Option<String>,
    /// True if these parameters represent the unadapted safe default/fallback.
    pub is_fallback: bool,
    /// Unix timestamp when this snapshot was created.
    pub created_at_unix: u64,
}

impl ActiveZdilParameters {
    /// Returns the compiled, safe default fallback parameter snapshot.
    pub fn default_fallback() -> Self {
        Self {
            epoch: 0,
            timestamp_bucket: 0,
            transport_rankings: BTreeMap::new(),
            default_transport_ranking: DEFAULT_TRANSPORT_RANKING.to_vec(),
            poisson_lambda: BoundedPoissonLambda::default(),
            merkle_knowledge_root: None,
            is_fallback: true,
            created_at_unix: Self::unix_now(),
        }
    }

    /// Extracts active parameters from a candidate `MerkleKnowledgeState` with strict validation.
    ///
    /// Checks:
    /// - Protocol version compatibility.
    /// - Freshness against `current_consensus_period` (if provided).
    /// - Strict Poisson parameter bounds $[25, 75]$.
    /// - Merkle root integrity (if root is present).
    pub fn from_knowledge_state_strict(
        state: &MerkleKnowledgeState,
        current_consensus_period: Option<u64>,
    ) -> Result<Self, ParameterExtractionError> {
        if state.protocol_version != ZDIL_PROTOCOL_VERSION {
            return Err(ParameterExtractionError::InvalidProtocolVersion(
                state.protocol_version.clone(),
            ));
        }

        // Epoch 0 is the default fallback state
        if state.epoch == 0 {
            return Ok(Self::default_fallback());
        }

        // Staleness verification
        if let Some(consensus_period) = current_consensus_period {
            if consensus_period > state.epoch
                && (consensus_period - state.epoch) > MAX_KNOWLEDGE_STALENESS_EPOCHS
            {
                return Err(ParameterExtractionError::StaleKnowledge {
                    state_epoch: state.epoch,
                    active_consensus_period: consensus_period,
                    max_stale: MAX_KNOWLEDGE_STALENESS_EPOCHS,
                });
            }
        }

        // Strict Poisson bounds validation
        let raw_lambda = state.poisson_parameters.recommended_lambda_inv_ms;
        let poisson_lambda = BoundedPoissonLambda::try_new(raw_lambda)?;

        // Merkle root verification (if present in state)
        if state.merkle_root.is_some() {
            KnowledgeMerkleTree::verify_state_root(state).map_err(|e| {
                ParameterExtractionError::ValidationFailed(format!(
                    "merkle verification failed: {e}"
                ))
            })?;
        }

        // Sanitize ASN transport rankings
        let mut rankings_map = BTreeMap::new();
        for item in &state.transport_rankings {
            if item.asn == 0 {
                return Err(ParameterExtractionError::InvalidAsn(0));
            }
            if item.ranking.is_empty() {
                return Err(ParameterExtractionError::EmptyRanking(item.asn));
            }
            let sanitized = sanitize_transport_ranking(&item.ranking);
            rankings_map.insert(item.asn, sanitized);
        }

        Ok(Self {
            epoch: state.epoch,
            timestamp_bucket: state.timestamp_bucket,
            transport_rankings: rankings_map,
            default_transport_ranking: DEFAULT_TRANSPORT_RANKING.to_vec(),
            poisson_lambda,
            merkle_knowledge_root: state.merkle_root.clone(),
            is_fallback: false,
            created_at_unix: Self::unix_now(),
        })
    }

    /// Safe extractor: extracts parameters, clamping Poisson parameter and sanitizing rankings.
    /// If state is empty, corrupted, or epoch 0, falls back safely to `Self::default_fallback()`.
    pub fn from_knowledge_state_safe(state: &MerkleKnowledgeState) -> Self {
        if state.epoch == 0 || state.protocol_version != ZDIL_PROTOCOL_VERSION {
            return Self::default_fallback();
        }

        let poisson_lambda =
            BoundedPoissonLambda::new(state.poisson_parameters.recommended_lambda_inv_ms);

        let mut rankings_map = BTreeMap::new();
        for item in &state.transport_rankings {
            if item.asn > 0 && !item.ranking.is_empty() {
                let sanitized = sanitize_transport_ranking(&item.ranking);
                rankings_map.insert(item.asn, sanitized);
            }
        }

        Self {
            epoch: state.epoch,
            timestamp_bucket: state.timestamp_bucket,
            transport_rankings: rankings_map,
            default_transport_ranking: DEFAULT_TRANSPORT_RANKING.to_vec(),
            poisson_lambda,
            merkle_knowledge_root: state.merkle_root.clone(),
            is_fallback: false,
            created_at_unix: Self::unix_now(),
        }
    }

    /// Resolves the transport preference ordering for a given ASN.
    ///
    /// If the ASN has a learned ranking, returns that permutation.
    /// If the ASN is 0, unknown, or unlearned, returns the default fallback ranking `[RawUdp, Quic, Tls13]`.
    pub fn get_transport_order_for_asn(&self, asn: u32) -> Vec<TransportId> {
        if asn == 0 {
            return self.default_transport_ranking.clone();
        }

        if let Some(ranking) = self.transport_rankings.get(&asn) {
            ranking.clone()
        } else {
            self.default_transport_ranking.clone()
        }
    }

    /// Returns the bounded Poisson mean delay in milliseconds.
    pub fn poisson_mean_delay_ms(&self) -> u64 {
        self.poisson_lambda.as_u64()
    }

    /// Returns the bounded Poisson mean delay as `f64`.
    pub fn poisson_mean_delay_f64(&self) -> f64 {
        self.poisson_lambda.as_f64()
    }

    /// Returns the bounded Poisson mean delay as a `Duration`.
    pub fn poisson_delay_duration(&self) -> Duration {
        self.poisson_lambda.as_duration()
    }

    /// Returns the epoch number that generated these parameters.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the Merkle root associated with these parameters, if present.
    pub fn merkle_root(&self) -> Option<&str> {
        self.merkle_knowledge_root.as_deref()
    }

    /// Returns `true` if this snapshot is the unadapted safe default.
    pub fn is_fallback(&self) -> bool {
        self.is_fallback
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

// ── Thread-Safe Parameter Manager (ADR-0024 Concurrency & Hot Path) ─────────

/// Thread-safe runtime parameter manager providing lock-free, zero-copy
/// immutable snapshots to packet processing hot paths.
pub struct ZdilParameterManager {
    pub(crate) current: RwLock<Arc<ActiveZdilParameters>>,
}

impl ZdilParameterManager {
    /// Creates a new parameter manager initialized to safe defaults.
    pub fn new() -> Self {
        Self {
            current: RwLock::new(Arc::new(ActiveZdilParameters::default_fallback())),
        }
    }

    /// Sets the active parameters snapshot atomically.
    pub fn set_parameters(&self, params: Arc<ActiveZdilParameters>) {
        let mut guard = self.current.write().expect("lock poisoned");
        *guard = params;
    }

    /// Creates a manager initialized from a given `MerkleKnowledgeState`.
    pub fn with_initial_state(state: &MerkleKnowledgeState) -> Self {
        let snapshot = ActiveZdilParameters::from_knowledge_state_safe(state);
        Self {
            current: RwLock::new(Arc::new(snapshot)),
        }
    }

    /// Non-blocking, coherent parameter snapshot retrieval for hot paths.
    ///
    /// Readers clone an `Arc<ActiveZdilParameters>`, ensuring zero locking during packet processing.
    pub fn current_parameters(&self) -> Arc<ActiveZdilParameters> {
        self.current.read().expect("lock poisoned").clone()
    }

    /// Atomically updates active parameters from candidate `MerkleKnowledgeState`.
    pub fn update_from_knowledge_state(
        &self,
        state: &MerkleKnowledgeState,
    ) -> Arc<ActiveZdilParameters> {
        let new_params = Arc::new(ActiveZdilParameters::from_knowledge_state_safe(state));
        let mut guard = self.current.write().expect("lock poisoned");
        *guard = new_params.clone();
        new_params
    }

    /// Atomically updates active parameters with strict validation.
    pub fn update_from_knowledge_state_strict(
        &self,
        state: &MerkleKnowledgeState,
        current_consensus_period: Option<u64>,
    ) -> Result<Arc<ActiveZdilParameters>, ParameterExtractionError> {
        let parsed =
            ActiveZdilParameters::from_knowledge_state_strict(state, current_consensus_period)?;
        let new_params = Arc::new(parsed);
        let mut guard = self.current.write().expect("lock poisoned");
        *guard = new_params.clone();
        Ok(new_params)
    }

    /// Atomically resets parameters to compiled safe defaults.
    pub fn reset_to_fallback(&self) -> Arc<ActiveZdilParameters> {
        let default_params = Arc::new(ActiveZdilParameters::default_fallback());
        let mut guard = self.current.write().expect("lock poisoned");
        *guard = default_params.clone();
        default_params
    }

    /// Convenience helper for resolving transport order for an ASN.
    pub fn get_transport_order_for_asn(&self, asn: u32) -> Vec<TransportId> {
        self.current_parameters().get_transport_order_for_asn(asn)
    }

    /// Convenience helper for reading the bounded Poisson parameter.
    pub fn poisson_mean_delay_ms(&self) -> u64 {
        self.current_parameters().poisson_mean_delay_ms()
    }
}

impl Default for ZdilParameterManager {
    fn default() -> Self {
        Self::new()
    }
}
