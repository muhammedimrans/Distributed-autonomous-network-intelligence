//! Zero Distributed Intelligence Layer (ZDIL) Phase 1H:
//! Canary Rollout and Automated Rollback Controller.
//!
//! Governed strictly by:
//! - ADR-0021 (Tiered Knowledge Memory State)
//! - ADR-0024 (Bounded Autonomous Parameter Adaptation)
//! - ADR-0025 (Canary Rollout and Automatic Rollback)
//! - ADR-0026 (ZDIL Threat Model and Model-Poisoning Defense)
//!
//! Scope & Invariants:
//! 1. Bounded canary rollout applied strictly to 10% of outgoing probes/test circuits.
//! 2. Deterministic baseline vs canary health evaluation (Circuit success, Cell drop ratio,
//!    Handshake latency regression, Replay window violations surge).
//! 3. Deterministic decision gates: Promotion (100% activation) or Automatic Rollback (to previous validated snapshot).
//! 4. Crash-safety: Pending canary state is safely inspected on restart, never promoting ambiguous states.
//! 5. Anti-flapping: Cooldown/suppression prevents thrashing failed candidate epochs/roots.
//! 6. Zero modification to frozen V3 cryptographic, wire, routing, or MTU invariants.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use crate::zdil::memory::MultiTierMemoryStore;
use crate::zdil::params::{ActiveZdilParameters, ParameterExtractionError, ZdilParameterManager};
use crate::zdil::types::{CanaryPhase, CanaryState, MerkleKnowledgeState};

// ── ADR-0025 Bounded Constants & Thresholds ─────────────────────────────────

/// Canary traffic fraction: 10% (0.10) applied to outgoing probes / test circuits (ADR-0025 §3).
pub const CANARY_TRAFFIC_FRACTION: f64 = 0.10;

/// Canary evaluation window in seconds (15 minutes = 900 seconds) (ADR-0025 §3).
pub const CANARY_EVALUATION_WINDOW_SECS: u64 = 900;

/// Minimum required total canary observations before an evaluation decision can be finalized.
pub const CANARY_MIN_OBSERVATION_COUNT: u64 = 30;

/// Circuit Build Success Rate Drop Threshold (ADR-0025 §3.1):
/// Failure if Canary Success Rate drops > 3.0% (0.03) below Baseline.
pub const MAX_CIRCUIT_SUCCESS_DROP_RATIO: f64 = 0.030; // 3.0%

/// WireCell Drop Ratio Threshold (ADR-0025 §3.1):
/// Failure if WireCell Drop Ratio > 2.5% (0.025) in canary window.
pub const MAX_CELL_DROP_RATIO: f64 = 0.025; // 2.5%

/// Transport Handshake p95 Latency Regression Threshold (ADR-0025 §3.1):
/// Failure if Canary p95 Latency increases > 35% (1.35x) relative to Baseline.
pub const MAX_HANDSHAKE_LATENCY_REGRESSION: f64 = 1.35; // +35%

/// Replay Window Violations Surge Threshold (ADR-0025 §3.1):
/// Failure if Replay Violation Surge > 5.0x normal baseline rate.
pub const MAX_REPLAY_SURGE_RATIO: f64 = 5.0; // 5x

/// Floating-point comparison tolerance for the four threshold checks in
/// `check_metric_failure`. A value exactly AT a threshold (e.g. a 3.0% drop
/// computed as `1.0 - 970.0/1000.0`) is not always bit-exact in `f64` —
/// `970.0/1000.0` alone carries ~2.7e-17 of representation error — which
/// without this tolerance could tip an intentionally-passing boundary case
/// into a spurious rollback. Far smaller than any real regression this
/// mechanism is meant to catch (parts-per-quadrillion vs. percentage
/// points), so it does not loosen the actual ADR-0025 §3.1 thresholds.
const THRESHOLD_EPSILON: f64 = 1e-9;

/// Anti-flapping suppression cooldown window in epochs (ADR-0025 / ADR-0026).
/// Suppressed candidates cannot be re-evaluated within this cooldown.
pub const CANARY_FLAPPING_SUPPRESSION_EPOCHS: u64 = 3;

// ── Baseline and Canary Metrics Records ──────────────────────────────────────

/// Aggregate privacy-safe health observation window metrics.
/// Strictly excludes client IPs, destination IPs, circuit IDs, and packet payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthMetricsSnapshot {
    /// Total circuit build attempts.
    pub circuit_build_attempts: u64,
    /// Successful circuit creations.
    pub circuit_build_successes: u64,
    /// Total cells transferred across window.
    pub total_cells_received: u64,
    /// Dropped cells observed.
    pub dropped_cells: u64,
    /// p95 Handshake completion latency in milliseconds.
    pub p95_handshake_latency_ms: f64,
    /// Replay filter rejection counter surge ratio relative to background rate.
    pub replay_surge_ratio: f64,
}

impl HealthMetricsSnapshot {
    /// Computes the circuit build success rate in [0.0, 1.0].
    pub fn circuit_success_rate(&self) -> f64 {
        if self.circuit_build_attempts == 0 {
            1.0
        } else {
            (self.circuit_build_successes as f64) / (self.circuit_build_attempts as f64)
        }
    }

    /// Computes the cell drop ratio in [0.0, 1.0].
    pub fn cell_drop_ratio(&self) -> f64 {
        if self.total_cells_received == 0 {
            0.0
        } else {
            (self.dropped_cells as f64) / (self.total_cells_received as f64)
        }
    }

    /// Total observations count in this health snapshot.
    pub fn total_observations(&self) -> u64 {
        self.circuit_build_attempts + self.total_cells_received
    }
}

impl Default for HealthMetricsSnapshot {
    fn default() -> Self {
        Self {
            circuit_build_attempts: 0,
            circuit_build_successes: 0,
            total_cells_received: 0,
            dropped_cells: 0,
            p95_handshake_latency_ms: 50.0,
            replay_surge_ratio: 1.0,
        }
    }
}

// ── Canary Rollout Reasons & Diagnostics ────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollbackReason {
    /// Circuit build success rate dropped > 3.0% below baseline.
    CircuitSuccessDropExceeded {
        baseline_rate: u32, // rate * 10000 (basis points for deterministic equality)
        canary_rate: u32,
        allowed_drop: u32,
    },
    /// WireCell drop ratio exceeded 2.5%.
    CellDropRatioExceeded {
        observed_ratio_bp: u32, // ratio * 10000
        threshold_bp: u32,
    },
    /// Handshake p95 latency increased > 35% compared to baseline.
    LatencyRegressionExceeded {
        baseline_p95_ms: u32,
        canary_p95_ms: u32,
    },
    /// Replay filter rejection surge exceeded 5x baseline.
    ReplaySurgeExceeded {
        surge_ratio_tenth: u32, // ratio * 10
        threshold_tenth: u32,
    },
    /// Evaluation timed out or consensus rejected the candidate epoch.
    ConsensusRejected(String),
    /// Node restarted during evaluation; pending candidate safely discarded.
    RestartDuringEvaluation,
    /// Manual operator or emergency override.
    EmergencyOverride(String),
}

impl fmt::Display for RollbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CircuitSuccessDropExceeded {
                baseline_rate,
                canary_rate,
                allowed_drop,
            } => {
                write!(
                    f,
                    "circuit build success dropped: baseline {baseline_rate}bp, canary {canary_rate}bp, max allowed drop {allowed_drop}bp"
                )
            }
            Self::CellDropRatioExceeded {
                observed_ratio_bp,
                threshold_bp,
            } => {
                write!(
                    f,
                    "cell drop ratio {observed_ratio_bp}bp exceeded threshold {threshold_bp}bp"
                )
            }
            Self::LatencyRegressionExceeded {
                baseline_p95_ms,
                canary_p95_ms,
            } => {
                write!(
                    f,
                    "handshake latency regression: baseline {baseline_p95_ms}ms, canary {canary_p95_ms}ms"
                )
            }
            Self::ReplaySurgeExceeded {
                surge_ratio_tenth,
                threshold_tenth,
            } => {
                write!(
                    f,
                    "replay surge {surge_ratio_tenth}/10 exceeded threshold {threshold_tenth}/10"
                )
            }
            Self::ConsensusRejected(msg) => write!(f, "consensus rejected candidate: {msg}"),
            Self::RestartDuringEvaluation => write!(f, "node restart occurred during evaluation"),
            Self::EmergencyOverride(msg) => write!(f, "emergency rollback override: {msg}"),
        }
    }
}

// ── Canary Decision Outcome ─────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CanaryEvaluationDecision {
    /// Insufficient samples observed; continue evaluation.
    NeedsMoreObservations { current_count: u64, required: u64 },
    /// Evaluation window still active and all metrics healthy.
    EvaluatingHealthy {
        elapsed_secs: u64,
        remaining_secs: u64,
    },
    /// All deterministic criteria met; candidate promoted to active snapshot.
    Promote {
        epoch: u64,
        merkle_root: Option<String>,
    },
    /// One or more criteria failed; candidate rolled back to previous snapshot.
    Rollback {
        epoch: u64,
        merkle_root: Option<String>,
        reason: RollbackReason,
    },
}

// ── In-Memory & Persistent Canary State Machine ─────────────────────────────

/// Full deterministic runtime state of the canary controller.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActiveCanaryState {
    /// Target epoch under evaluation or currently active.
    pub candidate_epoch: u64,
    /// Merkle knowledge root of the candidate state.
    pub candidate_root: Option<String>,
    /// Candidate parameters undergoing canary evaluation.
    pub candidate_parameters: Option<ActiveZdilParameters>,
    /// Previous confirmed-good parameter snapshot for atomic rollback.
    pub baseline_parameters: ActiveZdilParameters,
    /// Baseline metrics measured before canary activation.
    pub baseline_metrics: HealthMetricsSnapshot,
    /// Live canary metrics accumulated during the evaluation window.
    pub canary_metrics: HealthMetricsSnapshot,
    /// Timestamp (unix secs) when evaluation started.
    pub evaluation_start_unix: u64,
    /// Timestamp (unix secs) when evaluation must conclude.
    pub evaluation_end_unix: u64,
    /// Current phase in lifecycle.
    pub phase: CanaryPhase,
    /// Reason for rollback, if rolled back.
    pub last_rollback_reason: Option<RollbackReason>,
}

impl Default for ActiveCanaryState {
    fn default() -> Self {
        Self {
            candidate_epoch: 0,
            candidate_root: None,
            candidate_parameters: None,
            baseline_parameters: ActiveZdilParameters::default_fallback(),
            baseline_metrics: HealthMetricsSnapshot::default(),
            canary_metrics: HealthMetricsSnapshot::default(),
            evaluation_start_unix: 0,
            evaluation_end_unix: 0,
            phase: CanaryPhase::Promoted,
            last_rollback_reason: None,
        }
    }
}

// ── Canary Controller (ADR-0025 & ADR-0026) ─────────────────────────────────

/// Thread-safe, deterministic Canary Staging and Automated Rollback Controller.
pub struct CanaryRolloutController {
    state: RwLock<ActiveCanaryState>,
    suppressed_epochs: RwLock<BTreeSet<u64>>,
    param_manager: Arc<ZdilParameterManager>,
    memory_store: Arc<MultiTierMemoryStore>,
    canary_probes_counter: AtomicU64,
}

impl CanaryRolloutController {
    /// Initializes a canary controller with connected parameter manager and Tier 2 memory store.
    pub fn new(
        param_manager: Arc<ZdilParameterManager>,
        memory_store: Arc<MultiTierMemoryStore>,
    ) -> Self {
        // Recover state safely on startup
        let initial_state = Self::recover_state_on_startup(&memory_store, &param_manager);

        Self {
            state: RwLock::new(initial_state),
            suppressed_epochs: RwLock::new(BTreeSet::new()),
            param_manager,
            memory_store,
            canary_probes_counter: AtomicU64::new(0),
        }
    }

    /// Crash/Restart Recovery (ADR-0025 §3.2 & Failure Modes):
    /// On restart, inspect pending canary state. If node was mid-evaluation, safely discard
    /// the unconfirmed candidate and recover the last confirmed-good active state.
    fn recover_state_on_startup(
        store: &MultiTierMemoryStore,
        param_mgr: &ZdilParameterManager,
    ) -> ActiveCanaryState {
        let snap = store.get_snapshot();
        let confirmed_state = store.active_knowledge_state();
        let baseline_params = ActiveZdilParameters::from_knowledge_state_safe(&confirmed_state);

        // If stored state was evaluating, mark it safely as RolledBack due to restart
        let (phase, rollback_reason) = if snap.canary_state.phase == CanaryPhase::Evaluating {
            (
                CanaryPhase::RolledBack,
                Some(RollbackReason::RestartDuringEvaluation),
            )
        } else {
            (snap.canary_state.phase, None)
        };

        // Ensure parameter manager is synchronized with the confirmed baseline
        param_mgr.update_from_knowledge_state(&confirmed_state);

        ActiveCanaryState {
            candidate_epoch: confirmed_state.epoch,
            candidate_root: confirmed_state.merkle_root.clone(),
            candidate_parameters: None,
            baseline_parameters: baseline_params,
            baseline_metrics: HealthMetricsSnapshot::default(),
            canary_metrics: HealthMetricsSnapshot::default(),
            evaluation_start_unix: 0,
            evaluation_end_unix: 0,
            phase,
            last_rollback_reason: rollback_reason,
        }
    }

    /// Starts a canary evaluation stage for a verified `MerkleKnowledgeState`.
    ///
    /// Validation & Rejection criteria:
    /// - Candidate epoch is 0 or matches active epoch.
    /// - Candidate epoch is suppressed due to recent rollback (anti-flapping).
    /// - Strict Phase 1G bounded validation fails.
    pub fn stage_candidate(
        &self,
        candidate_state: &MerkleKnowledgeState,
        baseline_metrics: HealthMetricsSnapshot,
        now_unix: u64,
    ) -> Result<(), ParameterExtractionError> {
        // 1. Check anti-flapping suppression
        {
            let suppressed = self.suppressed_epochs.read().expect("lock poisoned");
            if suppressed.contains(&candidate_state.epoch) {
                return Err(ParameterExtractionError::ValidationFailed(format!(
                    "candidate epoch {} is suppressed due to recent rollback",
                    candidate_state.epoch
                )));
            }
        }

        // 2. Strict Phase 1G parameter validation
        let candidate_params =
            ActiveZdilParameters::from_knowledge_state_strict(candidate_state, None)?;

        let mut state = self.state.write().expect("lock poisoned");

        // Reject if identical epoch is already being evaluated or already promoted
        if state.candidate_epoch == candidate_state.epoch && state.phase == CanaryPhase::Promoted {
            return Err(ParameterExtractionError::ValidationFailed(format!(
                "epoch {} already promoted",
                candidate_state.epoch
            )));
        }

        // Set baseline from current active parameters
        let current_baseline = self.param_manager.current_parameters().as_ref().clone();

        state.candidate_epoch = candidate_state.epoch;
        state.candidate_root = candidate_state.merkle_root.clone();
        state.candidate_parameters = Some(candidate_params);
        state.baseline_parameters = current_baseline;
        state.baseline_metrics = baseline_metrics;
        state.canary_metrics = HealthMetricsSnapshot::default();
        state.evaluation_start_unix = now_unix;
        state.evaluation_end_unix = now_unix + CANARY_EVALUATION_WINDOW_SECS;
        state.phase = CanaryPhase::Evaluating;
        state.last_rollback_reason = None;

        // Persist evaluating canary state in Tier 2
        let canary_record = CanaryState {
            epoch: candidate_state.epoch,
            phase: CanaryPhase::Evaluating,
            evaluation_start_timestamp: now_unix,
            circuit_build_success_rate: state.baseline_metrics.circuit_success_rate(),
            cell_drop_ratio: state.baseline_metrics.cell_drop_ratio(),
            handshake_latency_regression: 1.0,
        };
        let _ = self.memory_store.update_canary_state(canary_record);
        let _ = self.memory_store.stage_epoch_state(candidate_state.clone());

        Ok(())
    }

    /// Determines if a specific circuit / probe probe should use candidate canary parameters.
    ///
    /// Invariant (ADR-0025 §3): Exactly 10% of outgoing probes / test circuits use canary.
    /// 90% of traffic continues on baseline parameters.
    pub fn should_use_canary(&self, is_test_probe: bool) -> bool {
        if !is_test_probe {
            return false;
        }

        let state = self.state.read().expect("lock poisoned");
        if state.phase != CanaryPhase::Evaluating || state.candidate_parameters.is_none() {
            return false;
        }

        // Deterministic sampling: 1 in 10 test probes (10%)
        let count = self.canary_probes_counter.fetch_add(1, Ordering::Relaxed);
        count.is_multiple_of(10)
    }

    /// Resolves active parameters for a given probe / connection context.
    /// If canary applies, returns Arc to candidate snapshot; otherwise returns Arc to baseline snapshot.
    pub fn resolve_parameters_for_context(
        &self,
        is_canary_probe: bool,
    ) -> Arc<ActiveZdilParameters> {
        let state = self.state.read().expect("lock poisoned");
        if is_canary_probe && state.phase == CanaryPhase::Evaluating {
            if let Some(ref candidate) = state.candidate_parameters {
                return Arc::new(candidate.clone());
            }
        }
        self.param_manager.current_parameters()
    }

    /// Records live health observation into canary window.
    pub fn record_canary_observation(&self, metrics: &HealthMetricsSnapshot) {
        let mut state = self.state.write().expect("lock poisoned");
        if state.phase != CanaryPhase::Evaluating {
            return;
        }

        state.canary_metrics.circuit_build_attempts += metrics.circuit_build_attempts;
        state.canary_metrics.circuit_build_successes += metrics.circuit_build_successes;
        state.canary_metrics.total_cells_received += metrics.total_cells_received;
        state.canary_metrics.dropped_cells += metrics.dropped_cells;
        // Keep latest p95 and surge
        if metrics.p95_handshake_latency_ms > 0.0 {
            state.canary_metrics.p95_handshake_latency_ms = metrics.p95_handshake_latency_ms;
        }
        if metrics.replay_surge_ratio > 0.0 {
            state.canary_metrics.replay_surge_ratio = metrics.replay_surge_ratio;
        }
    }

    /// Evaluates current canary metrics against baseline and executes decision gate.
    ///
    /// Purely deterministic decision evaluation (ADR-0025 §3.1).
    pub fn evaluate_and_decide(&self, now_unix: u64) -> CanaryEvaluationDecision {
        let mut state = self.state.write().expect("lock poisoned");

        if state.phase != CanaryPhase::Evaluating {
            return match state.phase {
                CanaryPhase::Promoted => CanaryEvaluationDecision::Promote {
                    epoch: state.candidate_epoch,
                    merkle_root: state.candidate_root.clone(),
                },
                CanaryPhase::RolledBack | CanaryPhase::SafeFallback => {
                    CanaryEvaluationDecision::Rollback {
                        epoch: state.candidate_epoch,
                        merkle_root: state.candidate_root.clone(),
                        reason: state
                            .last_rollback_reason
                            .clone()
                            .unwrap_or(RollbackReason::EmergencyOverride("unknown".to_string())),
                    }
                }
                CanaryPhase::Evaluating => unreachable!(),
            };
        }

        let total_obs = state.canary_metrics.total_observations();

        // 1. Check for immediate failure thresholds (can fail early even before min observations)
        if let Some(reason) =
            Self::check_metric_failure(&state.baseline_metrics, &state.canary_metrics)
        {
            // Immediate rollback
            let epoch = state.candidate_epoch;
            let root = state.candidate_root.clone();
            self.execute_rollback_locked(&mut state, reason.clone());
            return CanaryEvaluationDecision::Rollback {
                epoch,
                merkle_root: root,
                reason,
            };
        }

        // 2. If healthy but insufficient samples, require more observations
        if total_obs < CANARY_MIN_OBSERVATION_COUNT {
            return CanaryEvaluationDecision::NeedsMoreObservations {
                current_count: total_obs,
                required: CANARY_MIN_OBSERVATION_COUNT,
            };
        }

        // 3. Check if evaluation window has elapsed
        if now_unix < state.evaluation_end_unix {
            return CanaryEvaluationDecision::EvaluatingHealthy {
                elapsed_secs: now_unix.saturating_sub(state.evaluation_start_unix),
                remaining_secs: state.evaluation_end_unix.saturating_sub(now_unix),
            };
        }

        // 4. All metrics passed and evaluation window complete -> Promote!
        let epoch = state.candidate_epoch;
        let root = state.candidate_root.clone();
        self.execute_promotion_locked(&mut state);

        CanaryEvaluationDecision::Promote {
            epoch,
            merkle_root: root,
        }
    }

    /// Pure evaluation check of baseline vs canary metrics.
    pub fn check_metric_failure(
        baseline: &HealthMetricsSnapshot,
        canary: &HealthMetricsSnapshot,
    ) -> Option<RollbackReason> {
        let baseline_success = baseline.circuit_success_rate();
        let canary_success = canary.circuit_success_rate();

        // Only test circuit drop if we actually had attempts in canary
        if canary.circuit_build_attempts > 0 {
            let drop = baseline_success - canary_success;
            if drop > MAX_CIRCUIT_SUCCESS_DROP_RATIO + THRESHOLD_EPSILON {
                return Some(RollbackReason::CircuitSuccessDropExceeded {
                    baseline_rate: (baseline_success * 10000.0) as u32,
                    canary_rate: (canary_success * 10000.0) as u32,
                    allowed_drop: (MAX_CIRCUIT_SUCCESS_DROP_RATIO * 10000.0) as u32,
                });
            }
        }

        // WireCell drop ratio > 2.5%
        if canary.total_cells_received > 0 {
            let cell_drop = canary.cell_drop_ratio();
            if cell_drop > MAX_CELL_DROP_RATIO + THRESHOLD_EPSILON {
                return Some(RollbackReason::CellDropRatioExceeded {
                    observed_ratio_bp: (cell_drop * 10000.0) as u32,
                    threshold_bp: (MAX_CELL_DROP_RATIO * 10000.0) as u32,
                });
            }
        }

        // Handshake latency regression > +35% (1.35x)
        if baseline.p95_handshake_latency_ms > 0.0 && canary.p95_handshake_latency_ms > 0.0 {
            let ratio = canary.p95_handshake_latency_ms / baseline.p95_handshake_latency_ms;
            if ratio > MAX_HANDSHAKE_LATENCY_REGRESSION + THRESHOLD_EPSILON {
                return Some(RollbackReason::LatencyRegressionExceeded {
                    baseline_p95_ms: baseline.p95_handshake_latency_ms as u32,
                    canary_p95_ms: canary.p95_handshake_latency_ms as u32,
                });
            }
        }

        // Replay surge > 5x
        if canary.replay_surge_ratio > MAX_REPLAY_SURGE_RATIO {
            return Some(RollbackReason::ReplaySurgeExceeded {
                surge_ratio_tenth: (canary.replay_surge_ratio * 10.0) as u32,
                threshold_tenth: (MAX_REPLAY_SURGE_RATIO * 10.0) as u32,
            });
        }

        None
    }

    /// Executes atomic candidate promotion to active runtime state.
    fn execute_promotion_locked(&self, state: &mut ActiveCanaryState) {
        if let Some(ref candidate) = state.candidate_parameters {
            // 1. Atomic pointer swap on ZdilParameterManager
            let mut guard = self.param_manager.current.write().expect("lock poisoned");
            *guard = Arc::new(candidate.clone());
            drop(guard);

            // 2. Commit promoted state to Tier 2 memory store
            if let Some(committed_state) = self.memory_store.get_epoch_state(state.candidate_epoch)
            {
                let _ = self.memory_store.commit_consensus_state(committed_state);
            }

            state.phase = CanaryPhase::Promoted;
            state.baseline_parameters = candidate.clone();
            state.candidate_parameters = None;
        }
    }

    /// Executes atomic rollback to previous validated parameter snapshot.
    fn execute_rollback_locked(&self, state: &mut ActiveCanaryState, reason: RollbackReason) {
        // 1. Atomic pointer swap reverting to baseline parameters
        let mut guard = self.param_manager.current.write().expect("lock poisoned");
        *guard = Arc::new(state.baseline_parameters.clone());
        drop(guard);

        // 2. Anti-flapping: Add failed epoch to suppression set
        let mut suppressed = self.suppressed_epochs.write().expect("lock poisoned");
        suppressed.insert(state.candidate_epoch);
        // Retain only recent cooldown window
        if suppressed.len() > (CANARY_FLAPPING_SUPPRESSION_EPOCHS as usize) {
            let oldest = *suppressed.iter().next().unwrap();
            suppressed.remove(&oldest);
        }
        drop(suppressed);

        // 3. Update state machine
        state.phase = CanaryPhase::RolledBack;
        state.last_rollback_reason = Some(reason);
        state.candidate_parameters = None;

        // 4. Update Tier 2 memory store
        let _ = self.memory_store.rollback_to_previous_epoch();
    }

    /// Direct atomic rollback execution (for tests or manual overrides).
    pub fn force_rollback(&self, reason: RollbackReason) {
        let mut state = self.state.write().expect("lock poisoned");
        self.execute_rollback_locked(&mut state, reason);
    }

    /// Returns a copy of the current active canary state for inspection.
    pub fn current_state(&self) -> ActiveCanaryState {
        self.state.read().expect("lock poisoned").clone()
    }

    /// Returns `true` if a candidate epoch is currently suppressed under anti-flapping rules.
    pub fn is_epoch_suppressed(&self, epoch: u64) -> bool {
        self.suppressed_epochs
            .read()
            .expect("lock poisoned")
            .contains(&epoch)
    }
}
