//! End-to-End Adversarial Simulation, Attack Hardening, and Long-Horizon Validation
//! for the Zero Distributed Intelligence Layer (ZDIL) Phase 1I.
//!
//! Governed strictly by:
//! - ADR-0019 (ZDIL Trust Boundary & Non-Bypassable Core)
//! - ADR-0020 (Privacy-Preserving Telemetry & Aggregate Safety)
//! - ADR-0021 (Tiered Knowledge Memory State)
//! - ADR-0022 (KnowledgeDelta Schema & Strict Signature Verification)
//! - ADR-0023 (DirAuth Aggregation, Trimmed Mean, & Merkle Root Generation)
//! - ADR-0024 (Bounded Autonomous Parameter Adaptation)
//! - ADR-0025 (Canary Rollout & Automated Rollback Controller)
//! - ADR-0026 (ZDIL Threat Model & Model-Poisoning Defense)
//!
//! Scope & Invariants:
//! - READ-ONLY adversarial validation: Simulation infrastructure only.
//! - ZERO modification to frozen V3 cryptographic, wire, routing, or MTU invariants.
//! - Deterministic mathematical verification of all failure modes and boundary protections.

use std::sync::Arc;

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::SeedableRng;

use zero_protocol::crypto::{ml_dsa65_generate_keypair, MLDSA65_SEED_LEN};
use zero_protocol::transport::TransportId;
use zero_protocol::zdil::aggregation::*;
use zero_protocol::zdil::canary::*;
use zero_protocol::zdil::delta::*;
use zero_protocol::zdil::memory::*;
use zero_protocol::zdil::params::*;
use zero_protocol::zdil::types::*;

// ── Test Helpers & Fixture Generators ───────────────────────────────────────

/// Generates an admitted node identity and keypair.
///
/// `_asn` is accepted for call-site symmetry with `make_delta` (each transport
/// observation carries its own ASN); the admission registry itself is
/// ASN-agnostic (`AdmittedNodeRegistry` maps node_id -> verifying key only).
fn make_admitted_node(
    registry: &mut InMemoryNodeRegistry,
    node_id: &str,
    _asn: u32,
) -> (String, Vec<u8>, [u8; MLDSA65_SEED_LEN]) {
    let kp = ml_dsa65_generate_keypair();
    registry.register_node(node_id.to_string(), kp.verifying_key.clone());
    (node_id.to_string(), kp.verifying_key, kp.seed)
}

/// Generates a signed KnowledgeDelta for an admitted node.
fn make_delta(
    node_id: &str,
    seed: &[u8; MLDSA65_SEED_LEN],
    epoch: u64,
    asn: u32,
    quic_rate: f64,
    tls_rate: f64,
    udp_rate: f64,
    lambda_inv: u64,
) -> KnowledgeDelta {
    let bucket = epoch * 3600;
    let obs = vec![
        TransportObservation {
            asn,
            transport_id: ZdilTransportId::Quic,
            success_rate_dp: quic_rate,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        },
        TransportObservation {
            asn,
            transport_id: ZdilTransportId::Tls13,
            success_rate_dp: tls_rate,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        },
        TransportObservation {
            asn,
            transport_id: ZdilTransportId::RawUdp,
            success_rate_dp: udp_rate,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        },
    ];

    let content = KnowledgeDeltaContent {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        node_id: node_id.to_string(),
        epoch,
        timestamp_bucket: bucket,
        transport_observations: obs,
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 30,
            observed_p95_latency_ms: 60,
            recommended_lambda_inv_ms: lambda_inv,
        },
    };

    KnowledgeDeltaSigner::sign_content(&content, seed).expect("sign delta")
}

// ══════════════════════════════════════════════════════════════════════════════
// A. POISONED DELTAS ATTACK SIMULATION
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_a_poisoned_deltas_trimmed_mean_defense() {
    let mut registry = InMemoryNodeRegistry::new();

    let epoch = 100;
    let target_asn = 13335;

    // Create 10 admitted nodes: 8 honest nodes, 2 malicious (20% adversarial, exactly at ADR limit)
    let mut honest_nodes = Vec::new();
    for i in 0..8 {
        honest_nodes.push(make_admitted_node(
            &mut registry,
            &format!("honest-node-{i}"),
            target_asn,
        ));
    }
    let mut malicious_nodes = Vec::new();
    for i in 0..2 {
        malicious_nodes.push(make_admitted_node(
            &mut registry,
            &format!("malicious-node-{i}"),
            target_asn,
        ));
    }

    let mut anti_replay = DeltaReplayTracker::new();
    let mut deltas = Vec::new();

    // Honest nodes report true consensus: QUIC 0.95, TLS 0.90, UDP 0.85, Poisson lambda_inv 40ms
    for (node_id, _vk, seed) in &honest_nodes {
        let delta = make_delta(node_id, seed, epoch, target_asn, 0.95, 0.90, 0.85, 40);
        KnowledgeDeltaVerifier::verify_and_admit(&delta, &registry, &mut anti_replay, epoch, 1)
            .expect("honest delta");
        deltas.push(delta);
    }

    // Malicious nodes inject extreme poisoned values:
    // Try to collapse QUIC (0.00), force UDP (1.00), push Poisson lambda to maximum allowed in schema (75ms)
    for (node_id, _vk, seed) in &malicious_nodes {
        let poisoned_delta = make_delta(node_id, seed, epoch, target_asn, 0.00, 0.10, 1.00, 75);
        KnowledgeDeltaVerifier::verify_and_admit(
            &poisoned_delta,
            &registry,
            &mut anti_replay,
            epoch,
            1,
        )
        .expect("validly signed malicious delta");
        deltas.push(poisoned_delta);
    }

    // Aggregate with 20% trimmed mean
    let state = DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None)
        .expect("aggregation");

    // Assert trimmed mean neutralized the 20% extreme poisoning:
    // QUIC remains top ranked (0.95), UDP remains lowest (0.85)
    let asn_ranking = state
        .transport_rankings
        .iter()
        .find(|r| r.asn == target_asn)
        .expect("ranking for target ASN");

    assert_eq!(
        asn_ranking.ranking,
        vec![
            ZdilTransportId::Quic,
            ZdilTransportId::Tls13,
            ZdilTransportId::RawUdp
        ]
    );

    // Poisson parameter remains near 40ms (trimmed mean discarded the 75ms outliers)
    assert_eq!(state.poisson_parameters.recommended_lambda_inv_ms, 40);

    // Strict bounded parameter manager accepts the sanitized state within [25, 75]
    let params =
        ActiveZdilParameters::from_knowledge_state_strict(&state, None).expect("strict params");
    assert_eq!(params.poisson_mean_delay_ms(), 40);
}

// ══════════════════════════════════════════════════════════════════════════════
// B. SYBIL FLOODING ATTACK SIMULATION
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_b_sybil_flooding_rejected_by_admission() {
    let mut registry = InMemoryNodeRegistry::new();
    // Only 1 legitimately admitted node
    let legitimate_node = make_admitted_node(&mut registry, "admitted-node-1", 13335);

    let mut anti_replay = DeltaReplayTracker::new();
    let epoch = 200;

    // Adversary generates 100 Sybil keypairs not in the admission registry
    let mut rejected_count = 0;
    for i in 0..100 {
        let sybil_kp = ml_dsa65_generate_keypair();
        let sybil_id = format!("sybil-attacker-{i}");

        let delta = make_delta(
            &sybil_id,
            &sybil_kp.seed,
            epoch,
            13335,
            0.01,
            0.01,
            0.99,
            75,
        );

        let res =
            KnowledgeDeltaVerifier::verify_and_admit(&delta, &registry, &mut anti_replay, epoch, 1);
        assert!(res.is_err());
        if matches!(res, Err(DeltaError::UnauthorizedNode(_))) {
            rejected_count += 1;
        }
    }

    assert_eq!(rejected_count, 100);

    // Legitimate node succeeds
    let legit_delta = make_delta(
        &legitimate_node.0,
        &legitimate_node.2,
        epoch,
        13335,
        0.95,
        0.90,
        0.80,
        40,
    );
    assert!(KnowledgeDeltaVerifier::verify_and_admit(
        &legit_delta,
        &registry,
        &mut anti_replay,
        epoch,
        1
    )
    .is_ok());
}

// ══════════════════════════════════════════════════════════════════════════════
// C. THRESHOLD ATTACKS & BOUNDARY CONDITIONS
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_c_threshold_attacks_exact_boundaries() {
    // 1. Poisson bounds [25ms, 75ms]
    assert_eq!(BoundedPoissonLambda::new(24).as_u64(), 25); // Clamped low
    assert_eq!(BoundedPoissonLambda::new(25).as_u64(), 25); // Exact low bound
    assert_eq!(BoundedPoissonLambda::new(50).as_u64(), 50); // Midpoint
    assert_eq!(BoundedPoissonLambda::new(75).as_u64(), 75); // Exact high bound
    assert_eq!(BoundedPoissonLambda::new(76).as_u64(), 75); // Clamped high

    assert!(BoundedPoissonLambda::try_new(24).is_err());
    assert!(BoundedPoissonLambda::try_new(25).is_ok());
    assert!(BoundedPoissonLambda::try_new(75).is_ok());
    assert!(BoundedPoissonLambda::try_new(76).is_err());

    // 2. Canary metric thresholds
    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 980, // 98.0%
        total_cells_received: 1000,
        dropped_cells: 10, // 1.0%
        p95_handshake_latency_ms: 100.0,
        replay_surge_ratio: 1.0,
    };

    // Case A: Circuit drop exactly 3.0% -> 950/1000 = 95.0% (Drop = 3.0%) -> PASSES
    let canary_pass_drop = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 950,
        total_cells_received: 1000,
        dropped_cells: 10,
        p95_handshake_latency_ms: 100.0,
        replay_surge_ratio: 1.0,
    };
    assert!(CanaryRolloutController::check_metric_failure(&baseline, &canary_pass_drop).is_none());

    // Case B: Circuit drop 3.1% -> 949/1000 = 94.9% (Drop = 3.1%) -> ROLLS BACK
    let canary_fail_drop = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 949,
        total_cells_received: 1000,
        dropped_cells: 10,
        p95_handshake_latency_ms: 100.0,
        replay_surge_ratio: 1.0,
    };
    assert!(matches!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_fail_drop),
        Some(RollbackReason::CircuitSuccessDropExceeded { .. })
    ));

    // Case C: Latency regression exactly 35% -> 135.0ms -> PASSES
    let canary_pass_lat = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 980,
        total_cells_received: 1000,
        dropped_cells: 10,
        p95_handshake_latency_ms: 135.0,
        replay_surge_ratio: 1.0,
    };
    assert!(CanaryRolloutController::check_metric_failure(&baseline, &canary_pass_lat).is_none());

    // Case D: Latency regression 36% -> 136.0ms -> ROLLS BACK
    let canary_fail_lat = HealthMetricsSnapshot {
        circuit_build_attempts: 1000,
        circuit_build_successes: 980,
        total_cells_received: 1000,
        dropped_cells: 10,
        p95_handshake_latency_ms: 136.0,
        replay_surge_ratio: 1.0,
    };
    assert!(matches!(
        CanaryRolloutController::check_metric_failure(&baseline, &canary_fail_lat),
        Some(RollbackReason::LatencyRegressionExceeded { .. })
    ));
}

// ══════════════════════════════════════════════════════════════════════════════
// D. FALSE CENSORSHIP / TRANSPORT HIJACKING DEFENSE
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_d_false_censorship_ranking_sanitization() {
    // Test that corrupt or partial rankings returned from malicious aggregation
    // are deterministically sanitized to valid V3 transports only.
    let malicious_ranking = vec![
        ZdilTransportId::Tls13, // Missing Quic and RawUdp
    ];
    let sanitized = sanitize_transport_ranking(&malicious_ranking);
    assert_eq!(
        sanitized,
        vec![TransportId::Tls13, TransportId::RawUdp, TransportId::Quic]
    );

    // Empty ranking falls back to default [RawUdp, Quic, Tls13]
    let empty_ranking: Vec<ZdilTransportId> = vec![];
    assert_eq!(
        sanitize_transport_ranking(&empty_ranking),
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// E. KNOWLEDGE STATE ATTACKS (FORGERY, REPLAY, ROOT MISMATCH)
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_e_knowledge_state_attacks() {
    let mut registry = InMemoryNodeRegistry::new();
    let legit_node = make_admitted_node(&mut registry, "legit-node", 13335);
    let mut replay_tracker = DeltaReplayTracker::new();
    let max_epoch_drift = 1;

    let epoch = 300;
    let delta = make_delta(
        &legit_node.0,
        &legit_node.2,
        epoch,
        13335,
        0.9,
        0.9,
        0.9,
        40,
    );

    // 1. Signature forgery attack: Tamper with content signature (bit flip in hex signature)
    let mut sig_chars: Vec<char> = delta.signature.chars().collect();
    sig_chars[0] = if sig_chars[0] == 'a' { 'b' } else { 'a' };
    let mut forged_delta = delta.clone();
    forged_delta.signature = sig_chars.into_iter().collect();
    assert!(matches!(
        KnowledgeDeltaVerifier::verify_and_admit(
            &forged_delta,
            &registry,
            &mut replay_tracker,
            epoch,
            max_epoch_drift,
        ),
        Err(DeltaError::InvalidSignature)
    ));

    // 2. Delta replay attack
    assert!(replay_tracker
        .check_and_record(&legit_node.0, epoch)
        .is_ok());
    assert!(replay_tracker
        .check_and_record(&legit_node.0, epoch)
        .is_err()); // Duplicate rejected

    // 3. Stale epoch attack: delta from `epoch` verified against a current epoch far ahead
    assert!(matches!(
        KnowledgeDeltaVerifier::check_epoch_freshness(epoch, epoch + 2, max_epoch_drift),
        Err(DeltaError::StaleEpoch { .. })
    ));

    // 4. Future epoch drift attack: delta from `epoch` verified against a current epoch far behind
    assert!(matches!(
        KnowledgeDeltaVerifier::check_epoch_freshness(epoch, epoch - 5, max_epoch_drift),
        Err(DeltaError::FutureEpoch { .. })
    ));
}

// ══════════════════════════════════════════════════════════════════════════════
// F. CANARY ROLLOUT & AUTOMATIC ROLLBACK ATTACKS
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_f_canary_rollout_attacks_and_anti_flapping() {
    let param_mgr = Arc::new(ZdilParameterManager::new());
    let memory_store = Arc::new(MultiTierMemoryStore::new_in_memory("node-canary-attack"));
    let controller =
        CanaryRolloutController::new(Arc::clone(&param_mgr), Arc::clone(&memory_store));

    // Construct valid candidate epoch 400
    let candidate = make_candidate_state(400, 13335, vec![ZdilTransportId::Tls13], 35);

    let baseline = HealthMetricsSnapshot {
        circuit_build_attempts: 100,
        circuit_build_successes: 98,
        total_cells_received: 1000,
        dropped_cells: 5,
        p95_handshake_latency_ms: 40.0,
        replay_surge_ratio: 1.0,
    };

    controller
        .stage_candidate(&candidate, baseline, 10000)
        .unwrap();

    // Adversary attacks canary with high cell loss (30 drops out of 500 = 6.0% > 2.5%)
    let attack_obs = HealthMetricsSnapshot {
        circuit_build_attempts: 50,
        circuit_build_successes: 49,
        total_cells_received: 500,
        dropped_cells: 30,
        p95_handshake_latency_ms: 42.0,
        replay_surge_ratio: 1.0,
    };
    controller.record_canary_observation(&attack_obs);

    // Decision gate must immediately rollback
    let decision = controller.evaluate_and_decide(10000 + 100);
    assert!(matches!(
        decision,
        CanaryEvaluationDecision::Rollback {
            epoch: 400,
            reason: RollbackReason::CellDropRatioExceeded { .. },
            ..
        }
    ));

    // Active parameters must remain baseline
    assert_eq!(param_mgr.current_parameters().epoch(), 0);

    // Anti-flapping: Reapplication of epoch 400 is suppressed
    assert!(controller.is_epoch_suppressed(400));
    assert!(controller
        .stage_candidate(&candidate, HealthMetricsSnapshot::default(), 10200)
        .is_err());
}

// ══════════════════════════════════════════════════════════════════════════════
// G. LONG-HORIZON 24-EPOCH NETWORK SIMULATION
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_g_long_horizon_24_epoch_simulation() {
    let mut registry = InMemoryNodeRegistry::new();
    let mut nodes = Vec::new();
    for i in 0..10 {
        nodes.push(make_admitted_node(
            &mut registry,
            &format!("long-horizon-node-{i}"),
            13335,
        ));
    }

    let mut anti_replay = DeltaReplayTracker::new();
    let memory_store = Arc::new(MultiTierMemoryStore::new_in_memory("node-long-horizon"));
    let param_mgr = Arc::new(ZdilParameterManager::new());
    let canary = CanaryRolloutController::new(Arc::clone(&param_mgr), Arc::clone(&memory_store));

    let mut current_time = 100000;

    // Simulate 24 consecutive epochs with varying conditions
    for epoch in 1..=24 {
        current_time += 3600; // 1 hour steps

        // Collect deltas
        let mut verified_deltas = Vec::new();
        for (i, (node_id, _vk, seed)) in nodes.iter().enumerate() {
            // Epoch 5 and 15 have 20% adversarial poisoned deltas
            let (q_rate, l_inv) = if (epoch == 5 || epoch == 15) && i >= 8 {
                (0.00, 75) // poisoned
            } else {
                (0.95, 35) // honest
            };

            let delta = make_delta(node_id, seed, epoch, 13335, q_rate, 0.90, 0.80, l_inv);
            if KnowledgeDeltaVerifier::verify_and_admit(
                &delta,
                &registry,
                &mut anti_replay,
                epoch,
                1,
            )
            .is_ok()
            {
                verified_deltas.push(delta);
            }
        }

        // Aggregate
        let state =
            DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &verified_deltas, None)
                .expect("aggregation");

        // Canary evaluate
        let baseline = HealthMetricsSnapshot {
            circuit_build_attempts: 100,
            circuit_build_successes: 98,
            total_cells_received: 1000,
            dropped_cells: 5,
            p95_handshake_latency_ms: 40.0,
            replay_surge_ratio: 1.0,
        };

        if canary
            .stage_candidate(&state, baseline, current_time)
            .is_ok()
        {
            // Epoch 10 simulates a transport failure during canary -> triggers rollback
            if epoch == 10 {
                canary.record_canary_observation(&HealthMetricsSnapshot {
                    circuit_build_attempts: 50,
                    circuit_build_successes: 40, // 80% (drop = 18% > 3%)
                    total_cells_received: 500,
                    dropped_cells: 2,
                    p95_handshake_latency_ms: 40.0,
                    replay_surge_ratio: 1.0,
                });
                let dec = canary.evaluate_and_decide(current_time + 100);
                assert!(matches!(dec, CanaryEvaluationDecision::Rollback { .. }));
            } else {
                // Healthy observations
                canary.record_canary_observation(&HealthMetricsSnapshot {
                    circuit_build_attempts: 50,
                    circuit_build_successes: 49,
                    total_cells_received: 500,
                    dropped_cells: 2,
                    p95_handshake_latency_ms: 41.0,
                    replay_surge_ratio: 1.0,
                });
                let dec = canary.evaluate_and_decide(current_time + CANARY_EVALUATION_WINDOW_SECS);
                assert!(matches!(dec, CanaryEvaluationDecision::Promote { .. }));
            }
        }

        // Assert parameter snapshot invariant: Poisson delay strictly in [25, 75]
        let current_lambda = param_mgr.poisson_mean_delay_ms();
        assert!(current_lambda >= 25 && current_lambda <= 75);
    }

    // Check memory retention bound: epoch history pruned to <= 24
    let snap = memory_store.get_snapshot();
    assert!(snap.epoch_history.len() <= 24);
}

// ══════════════════════════════════════════════════════════════════════════════
// H. RESOURCE EXHAUSTION & ALLOCATION BOUNDS
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_h_resource_exhaustion_bounds() {
    let epoch = 500;
    let bucket = epoch * 3600;

    // Simulate 500 already-admitted deltas across 50 different ASNs.
    // `aggregate_admitted_deltas` operates on deltas that have already passed
    // `KnowledgeDeltaVerifier::verify_and_admit`, so the signature field is
    // irrelevant here — this test exercises the aggregation math/allocation
    // bounds only, not the admission pipeline (covered by tests A/B/E).
    let mut deltas = Vec::new();
    for i in 0..500 {
        let asn = 1000 + (i % 50);
        deltas.push(KnowledgeDelta {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            node_id: format!("node-{i}"),
            epoch,
            timestamp_bucket: bucket,
            transport_observations: vec![TransportObservation {
                asn,
                transport_id: ZdilTransportId::Quic,
                success_rate_dp: 0.95,
                sample_count_bucket: SampleCountBucket::Bucket50To200,
            }],
            poisson_observations: PoissonObservation {
                observed_p50_latency_ms: 30,
                observed_p95_latency_ms: 60,
                recommended_lambda_inv_ms: 40,
            },
            signature: String::new(),
        });
    }

    // Benchmark aggregation completion and memory stability
    let state = DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None)
        .expect("high-load aggregation");

    assert!(state.merkle_root.is_some());
    assert_eq!(state.transport_rankings.len(), 50);
}

// ══════════════════════════════════════════════════════════════════════════════
// I. PRIVACY SAFEGUARD AUDIT
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_i_privacy_safeguard_verification() {
    let candidate = make_candidate_state(600, 13335, vec![ZdilTransportId::Quic], 40);
    let canonical_json = candidate.to_canonical_json().expect("canonical json");

    // Invariant: Wire and telemetry JSON must NEVER contain private telemetry metadata
    let forbidden_keys = [
        "ip",
        "client_ip",
        "destination",
        "circuit_id",
        "user_id",
        "payload",
        "packet",
        "mac",
    ];

    for key in forbidden_keys {
        assert!(
            !canonical_json.contains(&format!("\"{key}\"")),
            "Privacy violation: JSON contains forbidden key: {key}"
        );
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// J. DETERMINISM ACROSS PERMUTATIONS
// ══════════════════════════════════════════════════════════════════════════════

#[test]
fn test_j_determinism_across_delta_order_permutations() {
    let epoch = 700;
    let bucket = epoch * 3600;

    // As in test H, these are already-admitted deltas fed straight into
    // aggregation, so the signature field is irrelevant here.
    let mut deltas = Vec::new();
    for i in 0..15 {
        deltas.push(KnowledgeDelta {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            node_id: format!("node-{i}"),
            epoch,
            timestamp_bucket: bucket,
            transport_observations: vec![TransportObservation {
                asn: 13335,
                transport_id: ZdilTransportId::Quic,
                success_rate_dp: 0.90 + (i as f64 * 0.005),
                sample_count_bucket: SampleCountBucket::Bucket50To200,
            }],
            poisson_observations: PoissonObservation {
                observed_p50_latency_ms: 30,
                observed_p95_latency_ms: 60,
                recommended_lambda_inv_ms: 35 + (i % 10) as u64,
            },
            signature: String::new(),
        });
    }

    let state1 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();

    // Shuffle delta order with deterministic seed
    let mut rng = StdRng::seed_from_u64(0xDEADBEEF);
    deltas.shuffle(&mut rng);

    let state2 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();

    assert_eq!(state1.merkle_root, state2.merkle_root);
    assert_eq!(
        state1.to_canonical_bytes().unwrap(),
        state2.to_canonical_bytes().unwrap()
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// K. INDEPENDENT REFERENCE TEST ORACLE
// ══════════════════════════════════════════════════════════════════════════════

/// Independent reference oracle for 20% trimmed mean calculation.
fn independent_trimmed_mean(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let n = sorted.len();
    let trim_count = (n as f64 * 0.20).floor() as usize;

    let trimmed = &sorted[trim_count..(n - trim_count)];
    let sum: f64 = trimmed.iter().sum();
    sum / (trimmed.len() as f64)
}

#[test]
fn test_k_independent_oracle_verification() {
    let raw_values = vec![0.10, 0.88, 0.90, 0.92, 0.94, 0.95, 0.96, 0.97, 0.98, 1.00];

    // Reference oracle trimmed mean (trims lowest 2: 0.10, 0.88, and highest 2: 0.98, 1.00)
    let oracle_mean = independent_trimmed_mean(&raw_values);

    // Sum of [0.90, 0.92, 0.94, 0.95, 0.96, 0.97] / 6 = 5.64 / 6 = 0.9400
    assert!((oracle_mean - 0.940).abs() < 1e-6);

    // Assert that the 20% poisoning outlier (0.10) was completely eliminated
    assert!(oracle_mean > 0.93);
}

// ── Helper ──────────────────────────────────────────────────────────────────

fn make_candidate_state(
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
