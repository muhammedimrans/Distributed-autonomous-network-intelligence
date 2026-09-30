//! Zero Distributed Intelligence Layer (ZDIL) Phase 1 Subsystem.
//!
//! Subsystem for privacy-preserving network telemetry, BFT knowledge aggregation,
//! bounded parameter tuning, and automated canary rollbacks.
//!
//! Governed by ADRs 0019–0026 on top of the frozen Zero Protocol V3 core.

pub mod aggregation;
pub mod canary;
pub mod delta;
pub mod fetch;
pub mod memory;
pub mod params;
pub mod privacy_filter;
pub mod ring_buffer;
pub mod runtime;
pub mod sync;
pub mod types;

pub use aggregation::{
    compute_20pct_trimmed_mean, compute_median_delay, AggregationError, DirAuthKnowledgeAggregator,
    KnowledgeMerkleTree, MERKLE_DOMAIN_LEAF0, MERKLE_DOMAIN_LEAF1, MERKLE_DOMAIN_ROOT,
    ZDIL_MIN_DELTAS_FOR_AGGREGATION, ZDIL_TRIM_FRACTION,
};
pub use canary::{
    ActiveCanaryState, CanaryEvaluationDecision, CanaryRolloutController, HealthMetricsSnapshot,
    RollbackReason, CANARY_EVALUATION_WINDOW_SECS, CANARY_FLAPPING_SUPPRESSION_EPOCHS,
    CANARY_MIN_OBSERVATION_COUNT, CANARY_TRAFFIC_FRACTION, MAX_CELL_DROP_RATIO,
    MAX_CIRCUIT_SUCCESS_DROP_RATIO, MAX_HANDSHAKE_LATENCY_REGRESSION, MAX_REPLAY_SURGE_RATIO,
};
pub use delta::{
    AdmittedNodeRegistry, DeltaError, DeltaReplayTracker, InMemoryNodeRegistry,
    KnowledgeDeltaSigner, KnowledgeDeltaVerifier,
};
pub use fetch::{
    fetch_and_adopt as fetch_and_adopt_knowledge, KnowledgeFetchOutcome, KNOWLEDGE_PATH,
};
pub use memory::{
    tier3_default_transport_rankings, tier3_fallback_state, MultiTierMemoryStore,
    Tier2KnowledgeSnapshot, ZdilMemoryMetrics, MAX_PERSISTED_EPOCHS,
    TIER3_DEFAULT_POISSON_LAMBDA_INV_MS, ZDIL_DB_FILE, ZDIL_SCHEMA_VERSION,
};
pub use params::{
    sanitize_transport_ranking, ActiveZdilParameters, BoundedPoissonLambda,
    ParameterExtractionError, ZdilParameterManager, DEFAULT_TRANSPORT_RANKING,
};
pub use privacy_filter::{
    compute_epoch, compute_timestamp_bucket, is_bucket_boundary, ApprovedTelemetryRecord,
    AsnResolver, DifferentialPrivacyEngine, OfflineAsnResolver, PrivacyAuditMetrics,
    RawHandshakeObservation, RawLinkDropObservation, RawQueueLatencyObservation,
    TelemetryPrivacyPipeline, ASN_OTHER, MAX_LATENCY_SAMPLES_PER_BUCKET, ZDIL_DP_EPSILON,
    ZDIL_DP_SCALE,
};
pub use ring_buffer::{
    EphemeralRingBuffer, RingBufferEntry, RingBufferStats, TIER1_DEFAULT_CAPACITY,
    TIER1_MAX_CAPACITY, TIER1_MAX_TTL_SECS, TIER1_MIN_TTL_SECS,
};
pub use runtime::{
    active as active_zdil_params, adopt_verified_knowledge_state, apply_consensus_knowledge_root,
    KnowledgeUpdate,
};
pub use sync::{
    KnowledgeSnapshotVerifier, KnowledgeStateSynchronizer, KnowledgeSyncError,
    KnowledgeSyncOutcome, MAX_KNOWLEDGE_SNAPSHOT_BYTES,
};
pub use types::{
    AsnTransportRanking, CanaryPhase, CanaryState, ConsensusPoissonParams, KnowledgeDelta,
    KnowledgeDeltaContent, MerkleKnowledgeState, PoissonObservation, SampleCountBucket,
    TransportObservation, ValidationError, ZdilTransportId, K_ANONYMITY_MIN_SAMPLES,
    POISSON_LAMBDA_INV_DEFAULT_MS, POISSON_LAMBDA_INV_MAX_MS, POISSON_LAMBDA_INV_MIN_MS,
    ZDIL_PROTOCOL_VERSION,
};
