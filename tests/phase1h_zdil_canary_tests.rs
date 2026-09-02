//! Integration and Conformance Tests for ZDIL Phase 1H:
//! Canary Rollout, Automated Evaluation, Atomic Promotion, and Instant Rollback.
//!
//! Governed strictly by ADR-0021, ADR-0024, ADR-0025, and ADR-0026.

use std::sync::Arc;
use std::time::Duration;

use zero_protocol::transport::TransportId;
use zero_protocol::zdil::aggregation::KnowledgeMerkleTree;
use zero_protocol::zdil::canary::*;
use zero_protocol::zdil::memory::MultiTierMemoryStore;
use zero_protocol::zdil::params::*;
use zero_protocol::zdil::types::*;

/// Helper to create a valid MerkleKnowledgeState for testing.
fn make_test_state(
    epoch: u64,
    asn: u32,
    ranking: Vec<ZdilTransportId>,
    lambda_inv: u64,
) -> MerkleKnowledgeState {
    let rankings = vec![AsnTransportRanking { asn, ranking }];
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

/// Helper to set up a test controller environment.
fn setup_controller() -> (
    CanaryRolloutController,
    Arc<ZdilParameterManager>,
    Arc<MultiTierMemoryStore>,
) {
    let param_mgr = Arc::new(ZdilParameterManager::new());
    let memory_store = Arc::new(MultiTierMemoryStore::new_in_memory("node-canary-test"));
    let controller =
        CanaryRolloutController::new(Arc::clone(&param_mgr), Arc::clone(&memory_store));
    (controller, param_mgr, memory_store)
}

// ── 1. Valid Candidate Enters Canary ────────────────────────────────────────

#[test]
fn test_1_valid_candidate_enters_canary() {
    let (controller, param_mgr, _store) = setup_controller();

    let candidate = make_test_state(
        100,
        13335,
        vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
        35,
    );
    let baseline_metrics = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 99, // 99%
        total_cells_received: 1000,
        dropped_cells: 5, // 0.5%
        p95_handshake_latency_ms: 45.0,
        replay_surge_ratio: 1.0,
    };

    let res = controller.stage_candidate(&candidate, baseline_metrics, 1000);
    assert!(res.is_ok());

    let state = controller.current_state();
    assert_eq!(state.candidate_epoch, 100);
    assert_eq!(state.phase, CanaryPhase::Evaluating);
    assert_eq!(state.evaluation_start_unix, 1000);
    assert_eq!(
        state.evaluation_end_unix,
        1000 + CANARY_EVALUATION_WINDOW_SECS
    );

    // Active parameter snapshot in param_mgr remains unchanged baseline until promotion
    assert_eq!(param_mgr.current_parameters().epoch(), 0);
}

// ── 2. Canary Activation Is Atomic & Scoped (10% Test Probes) ───────────────

#[test]
fn test_2_canary_activation_atomic_and_scoped() {
    let (controller, param_mgr, _store) = setup_controller();

    let candidate = make_test_state(
        101,
        13335,
        vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
        35,
    );
    controller
        .stage_candidate(&candidate, HealthMetricsSnapshot::default(), 2000)
        .unwrap();

    // Normal non-test traffic must NEVER use canary
    for _ in 0..100 {
        assert!(!controller.should_use_canary(false));
        let params = controller.resolve_parameters_for_context(false);
        assert_eq!(params.epoch(), 0); // baseline
    }

    // Test probes: exactly 1 in 10 (10%) must use canary
    let mut canary_count = 0;
    for _ in 0..100 {
        if controller.should_use_canary(true) {
            canary_count += 1;
            let params = controller.resolve_parameters_for_context(true);
            assert_eq!(params.epoch(), 101); // candidate params
        } else {
            let params = controller.resolve_parameters_for_context(false);
            assert_eq!(params.epoch(), 0); // baseline
        }
    }
    assert_eq!(canary_count, 10); // 10 out of 100 = exactly 10%
}

// ── 3. Healthy Candidate Promotion ──────────────────────────────────────────

#[test]
fn test_3_healthy_candidate_promotion() {
    let (controller, param_mgr, store) = setup_controller();

    let candidate = make_test_state(
        102,
        13335,
        vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
        30,
    );
    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 98,
        total_cells_received: 1000,
        dropped_cells: 5,
        p95_handshake_latency_ms: 40.0,
        replay_surge_ratio: 1.0,
    };
    controller
        .stage_candidate(&candidate, baseline, 3000)
        .unwrap();

    // Record healthy canary metrics (50 attempts, 49 successes = 98%, 0 drops, 42ms p95)
    let canary_obs = HealthMetricsSnapshot {
        circuit_build_attempts: 50,
        circuit_build_successes: 49,
        total_cells_received: 500,
        dropped_cells: 2,               // 0.4% drop
        p95_handshake_latency_ms: 42.0, // +5% regression < 35% limit
        replay_surge_ratio: 1.1,
    };
    controller.record_canary_observation(&canary_obs);

    // Evaluate before window expires
    let dec_early = controller.evaluate_and_decide(3000 + 500);
    assert!(matches!(
        dec_early,
        CanaryEvaluationDecision::EvaluatingHealthy { .. }
    ));

    // Evaluate at/after window expiry (3000 + 900)
    let dec_final = controller.evaluate_and_decide(3000 + 900);
    assert_eq!(
        dec_final,
        CanaryEvaluationDecision::Promote {
            epoch: 102,
            merkle_root: candidate.merkle_root.clone(),
        }
    );

    // Param manager must now be atomically updated to candidate parameters
    assert_eq!(param_mgr.current_parameters().epoch(), 102);
    assert_eq!(param_mgr.poisson_mean_delay_ms(), 30);

    // Store state must be active
    assert_eq!(store.active_knowledge_state().epoch, 102);
}

// ── 4. Failed Candidate Rollback (Circuit Success Drop > 3%) ─────────────────

#[test]
fn test_4_failed_candidate_rollback_circuit_drop() {
    let (controller, param_mgr, _store) = setup_controller();

    let candidate = make_test_state(103, 13335, vec![ZdilTransportId::Quic], 50);
    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 99, // 99%
        total_cells_received: 1000,
        dropped_cells: 5,
        p95_handshake_latency_ms: 40.0,
        replay_surge_ratio: 1.0,
    };
    controller
        .stage_candidate(&candidate, baseline, 4000)
        .unwrap();

    // Canary exhibits circuit success drop (50 attempts, 45 successes = 90%; drop = 9% > 3%)
    let bad_obs = HealthMetricsSnapshot {
        circuit_build_attempts: 50,
        circuit_build_successes: 45,
        total_cells_received: 500,
        dropped_cells: 2,
        p95_handshake_latency_ms: 41.0,
        replay_surge_ratio: 1.0,
    };
    controller.record_canary_observation(&bad_obs);

    let dec = controller.evaluate_and_decide(4000 + 100);
    match dec {
        CanaryEvaluationDecision::Rollback { epoch, reason, .. } => {
            assert_eq!(epoch, 103);
            assert!(matches!(
                reason,
                RollbackReason::CircuitSuccessDropExceeded { .. }
            ));
        }
        _ => panic!("Expected rollback decision"),
    }

    // Invariant: active parameters remain baseline
    assert_eq!(param_mgr.current_parameters().epoch(), 0);
    assert_eq!(controller.current_state().phase, CanaryPhase::RolledBack);
}

// ── 5. Exact Threshold Boundary Tests ───────────────────────────────────────

#[test]
fn test_5_exact_threshold_boundaries() {
    // 1. Circuit success drop threshold: allowed <= 3.0% (0.03)
    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 1000, // 100%
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 50.0,
        replay_surge_ratio: 1.0,
    };

    // Exactly 3.0% drop: 970 / 1000 = 97.0% -> Passes
    let canary_at_limit = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 970,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 50.0,
        replay_surge_ratio: 1.0,
    };
    assert!(CanaryRolloutController::check_metric_failure(&baseline, &canary_at_limit).is_none());

    // 3.1% drop: 969 / 1000 = 96.9% -> Fails
    let canary_over_limit = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 969,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 50.0,
        replay_surge_ratio: 1.0,
    };
    assert!(matches!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_over_limit),
        Some(RollbackReason::CircuitSuccessDropExceeded { .. })
    ));
}

// ── 6. Cell Drop Ratio Threshold (> 2.5%) ───────────────────────────────────

#[test]
fn test_6_cell_drop_ratio_failure() {
    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 5,
        p95_handshake_latency_ms: 50.0,
        replay_surge_ratio: 1.0,
    };

    // Exactly 2.5% drop: 25 / 1000 = 0.025 -> Passes
    let canary_at_boundary = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 25,
        p95_handshake_latency_ms: 50.0,
        replay_surge_ratio: 1.0,
    };
    assert!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_at_boundary).is_none()
    );

    // 2.6% drop: 26 / 1000 = 0.026 -> Fails
    let canary_failing = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 26,
        p95_handshake_latency_ms: 50.0,
        replay_surge_ratio: 1.0,
    };
    assert!(matches!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_failing),
        Some(RollbackReason::CellDropRatioExceeded { .. })
    ));
}

// ── 7. Latency Regression & Replay Surge Thresholds ─────────────────────────

#[test]
fn test_7_latency_and_replay_surge_failures() {
    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 100.0,
        replay_surge_ratio: 1.0,
    };

    // 1. Latency: 135.0ms (1.35x = +35%) -> Passes
    let canary_lat_pass = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 135.0,
        replay_surge_ratio: 1.0,
    };
    assert!(CanaryRolloutController::check_metric_failure(&baseline, &canary_lat_pass).is_none());

    // 136.0ms (1.36x = +36%) -> Fails
    let canary_lat_fail = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 136.0,
        replay_surge_ratio: 1.0,
    };
    assert!(matches!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_lat_fail),
        Some(RollbackReason::LatencyRegressionExceeded { .. })
    ));

    // 2. Replay surge: 5.0x -> Passes
    let canary_replay_pass = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 100.0,
        replay_surge_ratio: 5.0,
    };
    assert!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_replay_pass).is_none()
    );

    // 5.1x -> Fails
    let canary_replay_fail = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 100,
        total_cells_received: 1000,
        dropped_cells: 0,
        p95_handshake_latency_ms: 100.0,
        replay_surge_ratio: 5.1,
    };
    assert!(matches!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_replay_fail),
        Some(RollbackReason::ReplaySurgeExceeded { .. })
    ));
}

// ── 8. Insufficient Observations Handling ───────────────────────────────────

#[test]
fn test_8_insufficient_observations_delays_promotion() {
    let (controller, _param_mgr, _store) = setup_controller();

    let candidate = make_test_state(104, 13335, vec![ZdilTransportId::Quic], 40);
    controller
        .stage_candidate(&candidate, HealthMetricsSnapshot::default(), 5000)
        .unwrap();

    // Only 10 observations (threshold is 30)
    let few_obs = HealthMetricsSnapshot {
        circuit_build_attempts: 5,
        circuit_build_successes: 5,
        total_cells_received: 5,
        dropped_cells: 0,
        p95_handshake_latency_ms: 40.0,
        replay_surge_ratio: 1.0,
    };
    controller.record_canary_observation(&few_obs);

    // Even after window expiry, cannot promote without minimum observations
    let dec = controller.evaluate_and_decide(5000 + 1000);
    assert_eq!(
        dec,
        CanaryEvaluationDecision::NeedsMoreObservations {
            current_count: 10,
            required: CANARY_MIN_OBSERVATION_COUNT,
        }
    );
}

// ── 9. Stale and Invalid Candidate Rejection ────────────────────────────────

#[test]
fn test_9_stale_and_invalid_candidate_rejection() {
    let (controller, _param_mgr, _store) = setup_controller();

    // Invalid protocol version
    let mut bad_version = make_test_state(105, 13335, vec![ZdilTransportId::Quic], 40);
    bad_version.protocol_version = "2.0.0".to_string();
    assert!(controller
        .stage_candidate(&bad_version, HealthMetricsSnapshot::default(), 6000)
        .is_err());

    // Out-of-bounds Poisson parameter (80ms > 75ms)
    let mut bad_lambda = make_test_state(106, 13335, vec![ZdilTransportId::Quic], 80);
    assert!(controller
        .stage_candidate(&bad_lambda, HealthMetricsSnapshot::default(), 6000)
        .is_err());

    // Invalid ASN 0
    let mut bad_asn = make_test_state(107, 0, vec![ZdilTransportId::Quic], 40);
    assert!(controller
        .stage_candidate(&bad_asn, HealthMetricsSnapshot::default(), 6000)
        .is_err());
}

// ── 10. Crash/Restart Recovery During Canary ────────────────────────────────

#[test]
fn test_10_crash_recovery_during_canary_discards_unpromoted_candidate() {
    let param_mgr = Arc::new(ZdilParameterManager::new());
    let memory_store = Arc::new(MultiTierMemoryStore::new_in_memory("node-crash-test"));

    // Commit baseline epoch 50
    let state50 = make_test_state(50, 13335, vec![ZdilTransportId::Quic], 40);
    memory_store.commit_consensus_state(state50).unwrap();

    let controller1 =
        CanaryRolloutController::new(Arc::clone(&param_mgr), Arc::clone(&memory_store));

    // Stage candidate epoch 51
    let state51 = make_test_state(51, 13335, vec![ZdilTransportId::Tls13], 30);
    controller1
        .stage_candidate(&state51, HealthMetricsSnapshot::default(), 7000)
        .unwrap();
    assert_eq!(controller1.current_state().phase, CanaryPhase::Evaluating);

    // Simulate crash/restart by constructing a new controller over the same store
    let controller2 =
        CanaryRolloutController::new(Arc::clone(&param_mgr), Arc::clone(&memory_store));

    // Recovery must discard unpromoted candidate epoch 51 and revert to confirmed epoch 50
    let recovered_state = controller2.current_state();
    assert_eq!(recovered_state.phase, CanaryPhase::RolledBack);
    assert_eq!(
        recovered_state.last_rollback_reason,
        Some(RollbackReason::RestartDuringEvaluation)
    );
    assert_eq!(param_mgr.current_parameters().epoch(), 50);
}

// ── 11. Anti-Flapping Failed Candidate Suppression ──────────────────────────

#[test]
fn test_11_anti_flapping_failed_candidate_suppression() {
    let (controller, _param_mgr, _store) = setup_controller();

    let candidate = make_test_state(108, 13335, vec![ZdilTransportId::Quic], 40);
    controller
        .stage_candidate(&candidate, HealthMetricsSnapshot::default(), 8000)
        .unwrap();

    // Trigger rollback
    controller.force_rollback(RollbackReason::EmergencyOverride("test".to_string()));
    assert!(controller.is_epoch_suppressed(108));

    // Immediate reapplication of epoch 108 must be rejected by anti-flapping defense
    let reapply_err = controller
        .stage_candidate(&candidate, HealthMetricsSnapshot::default(), 8100)
        .expect_err("must reject suppressed candidate");

    assert!(matches!(
        reapply_err,
        ParameterExtractionError::ValidationFailed(_)
    ));
}

// ── 12. Sequential Epoch Arrivals ───────────────────────────────────────────

#[test]
fn test_12_two_different_epochs_in_sequence() {
    let (controller, param_mgr, _store) = setup_controller();

    // Epoch 109 promoted
    let state1 = make_test_state(109, 13335, vec![ZdilTransportId::Quic], 40);
    controller
        .stage_candidate(&state1, HealthMetricsSnapshot::default(), 9000)
        .unwrap();
    controller.record_canary_observation(&HealthMetricsSnapshot {
        circuit_build_attempts: 50,
        circuit_build_successes: 50,
        total_cells_received: 500,
        dropped_cells: 0,
        p95_handshake_latency_ms: 40.0,
        replay_surge_ratio: 1.0,
    });
    let dec1 = controller.evaluate_and_decide(9000 + 900);
    assert!(matches!(dec1, CanaryEvaluationDecision::Promote { .. }));
    assert_eq!(param_mgr.current_parameters().epoch(), 109);

    // Epoch 110 arrives next hour
    let state2 = make_test_state(110, 13335, vec![ZdilTransportId::Tls13], 35);
    controller
        .stage_candidate(&state2, HealthMetricsSnapshot::default(), 9000 + 3600)
        .unwrap();
    assert_eq!(controller.current_state().candidate_epoch, 110);
    assert_eq!(controller.current_state().phase, CanaryPhase::Evaluating);

    // Epoch 109 remains active in param_mgr while 110 evaluates
    assert_eq!(param_mgr.current_parameters().epoch(), 109);
}

// ── 13. Knowledge Root Mismatch Rejection ───────────────────────────────────

#[test]
fn test_13_knowledge_root_mismatch_rejection() {
    let (controller, _param_mgr, _store) = setup_controller();

    let mut state = make_test_state(111, 13335, vec![ZdilTransportId::Quic], 40);
    // Tamper with root
    state.merkle_root =
        Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string());

    let err = controller
        .stage_candidate(&state, HealthMetricsSnapshot::default(), 10000)
        .expect_err("must reject corrupted merkle root");

    assert!(matches!(err, ParameterExtractionError::ValidationFailed(_)));
}

// ── 14. Frozen Core Non-Interference Assertion ───────────────────────────────

#[test]
fn test_14_v3_frozen_core_non_interference() {
    // Assert the wire constants CLAUDE.md's own frozen table specifies
    // remain untouched by ZDIL work — checked against their real current
    // names (this test previously referenced four top-level constant names
    // — WIRE_CELL_PAYLOAD_SIZE, CELL_ENCRYPTED_HEADER_SIZE,
    // TOTAL_WIRE_CELL_SIZE, HANDSHAKE_RECORD_LEN — that do not exist
    // anywhere in the current crate and whose asserted values (1320, 32,
    // 1352, 256) do not correspond to any entry in CLAUDE.md's actual
    // frozen table either; rewritten here to check the table's real
    // entries under their real names instead of reviving stale, untraceable
    // numbers).
    assert_eq!(
        zero_protocol::handshake_codec::CELL_PAYLOAD_LEN,
        1280,
        "CLAUDE.md frozen table: Cell payload"
    );
    assert_eq!(
        zero_protocol::wire_cell::TRANSPORT_HEADER_LEN,
        16,
        "CLAUDE.md frozen table: Transport header"
    );
    assert_eq!(
        zero_protocol::wire_cell::ROUTING_HEADER_LEN,
        24,
        "CLAUDE.md frozen table: Routing header"
    );
    assert_eq!(
        zero_protocol::wire_cell::CELL_TOTAL_LEN,
        1320,
        "CLAUDE.md frozen table: Cell total"
    );
    assert_eq!(
        zero_protocol::mtu::INNER_MTU_BYTES,
        1220,
        "CLAUDE.md frozen table: Inner MTU"
    );
    assert_eq!(
        zero_protocol::wire_cell::PROTOCOL_VERSION,
        0x30,
        "CLAUDE.md frozen table: Protocol version byte"
    );
}

// ── 15. Independent State-Machine Verification ──────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndependentCanaryState {
    Idle,
    Evaluating,
    Promoted,
    RolledBack,
}

struct IndependentStateMachine {
    state: IndependentCanaryState,
    baseline_success: f64,
    canary_success: f64,
    canary_drop: f64,
    latency_multiplier: f64,
    observations: u64,
    elapsed_secs: u64,
}

impl IndependentStateMachine {
    fn new(baseline_success: f64) -> Self {
        Self {
            state: IndependentCanaryState::Idle,
            baseline_success,
            canary_success: 1.0,
            canary_drop: 0.0,
            latency_multiplier: 1.0,
            observations: 0,
            elapsed_secs: 0,
        }
    }

    fn start_canary(&mut self) {
        self.state = IndependentCanaryState::Evaluating;
    }

    fn evaluate(&mut self) -> IndependentCanaryState {
        if self.state != IndependentCanaryState::Evaluating {
            return self.state;
        }

        // Rule 1: Circuit drop > 3.0% -> Rollback
        if (self.baseline_success - self.canary_success) > 0.030 {
            self.state = IndependentCanaryState::RolledBack;
            return self.state;
        }

        // Rule 2: Cell drop > 2.5% -> Rollback
        if self.canary_drop > 0.025 {
            self.state = IndependentCanaryState::RolledBack;
            return self.state;
        }

        // Rule 3: Latency regression > 1.35x -> Rollback
        if self.latency_multiplier > 1.35 {
            self.state = IndependentCanaryState::RolledBack;
            return self.state;
        }

        // Rule 4: Observations >= 30 and time >= 900s -> Promoted
        if self.observations >= 30 && self.elapsed_secs >= 900 {
            self.state = IndependentCanaryState::Promoted;
            return self.state;
        }

        IndependentCanaryState::Evaluating
    }
}

#[test]
fn test_15_independent_state_machine_verification() {
    // Case A: IDLE -> CANARY -> PROMOTED
    let mut sm_a = IndependentStateMachine::new(0.99);
    sm_a.start_canary();
    sm_a.canary_success = 0.985; // 0.5% drop < 3%
    sm_a.canary_drop = 0.008; // 0.8% drop < 2.5%
    sm_a.latency_multiplier = 1.10; // 10% increase < 35%
    sm_a.observations = 50;
    sm_a.elapsed_secs = 900;
    assert_eq!(sm_a.evaluate(), IndependentCanaryState::Promoted);

    // Case B: IDLE -> CANARY -> ROLLED_BACK (High Drop)
    let mut sm_b = IndependentStateMachine::new(0.99);
    sm_b.start_canary();
    sm_b.canary_drop = 0.035; // 3.5% drop > 2.5%
    assert_eq!(sm_b.evaluate(), IndependentCanaryState::RolledBack);

    // Case C: IDLE -> CANARY -> ROLLED_BACK (High Latency)
    let mut sm_c = IndependentStateMachine::new(0.99);
    sm_c.start_canary();
    sm_c.latency_multiplier = 1.45; // 45% increase > 35%
    assert_eq!(sm_c.evaluate(), IndependentCanaryState::RolledBack);

    // Case D: IDLE -> CANARY -> ROLLED_BACK (Circuit Success Drop)
    let mut sm_d = IndependentStateMachine::new(0.99);
    sm_d.start_canary();
    sm_d.canary_success = 0.94; // 5% drop > 3%
    assert_eq!(sm_d.evaluate(), IndependentCanaryState::RolledBack);
}
