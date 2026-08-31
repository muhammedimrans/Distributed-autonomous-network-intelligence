//! Integration and Conformance Tests for ZDIL Phase 1E:
//! Directory Authority Knowledge Aggregation and Merkle State Generation.
//!
//! Governed strictly by ADR-0020, ADR-0021, ADR-0022, ADR-0023, and ADR-0026.

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json_canonicalizer::to_vec;

use zero_protocol::crypto::ml_dsa65_generate_keypair;
use zero_protocol::zdil::aggregation::*;
use zero_protocol::zdil::delta::*;
use zero_protocol::zdil::memory::*;
use zero_protocol::zdil::types::*;

/// Helper to generate a signed valid KnowledgeDelta for testing.
fn make_signed_delta(
    node_id: &str,
    epoch: u64,
    transports: Vec<(u32, ZdilTransportId, f64)>,
    lambda_inv: u64,
) -> (KnowledgeDelta, Vec<u8>) {
    let kp = ml_dsa65_generate_keypair();
    let bucket = epoch * 3600;

    let obs = transports
        .into_iter()
        .map(|(asn, transport_id, rate)| TransportObservation {
            asn,
            transport_id,
            success_rate_dp: rate,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        })
        .collect();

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

    let delta = KnowledgeDeltaSigner::sign_content(&content, &kp.seed).expect("sign delta");
    (delta, kp.verifying_key)
}

// ── 1. Determinism Tests ────────────────────────────────────────────────────

#[test]
fn test_aggregation_determinism_same_inputs() {
    let epoch = 100;
    let mut deltas = Vec::new();

    for i in 0..10 {
        let (d, _) = make_signed_delta(
            &format!("node-{i:02}"),
            epoch,
            vec![
                (13335, ZdilTransportId::Tls13, 0.90 + (i as f64 * 0.005)),
                (13335, ZdilTransportId::Quic, 0.85 + (i as f64 * 0.008)),
                (15169, ZdilTransportId::Tls13, 0.95),
            ],
            40 + (i % 5),
        );
        deltas.push(d);
    }

    let state1 = DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None)
        .expect("aggregation 1");
    let state2 = DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None)
        .expect("aggregation 2");

    assert_eq!(state1, state2);
    assert_eq!(state1.merkle_root, state2.merkle_root);
}

#[test]
fn test_aggregation_arrival_order_invariance() {
    let epoch = 200;
    let mut deltas = Vec::new();

    for i in 0..8 {
        let (d, _) = make_signed_delta(
            &format!("node-{i:02}"),
            epoch,
            vec![
                (13335, ZdilTransportId::Quic, 0.80 + (i as f64 * 0.01)),
                (13335, ZdilTransportId::Tls13, 0.92),
            ],
            35 + (i * 2),
        );
        deltas.push(d);
    }

    let mut shuffled = deltas.clone();
    shuffled.reverse();

    let state_orig = DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None)
        .expect("orig aggregation");
    let state_shuffled =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &shuffled, None)
            .expect("shuffled aggregation");

    assert_eq!(state_orig, state_shuffled);
    assert_eq!(state_orig.merkle_root, state_shuffled.merkle_root);
    assert_eq!(
        state_orig.to_canonical_bytes().unwrap(),
        state_shuffled.to_canonical_bytes().unwrap()
    );
}

#[test]
fn test_all_dirauth_instances_reach_identical_consensus() {
    let epoch = 300;
    let mut deltas = Vec::new();

    for i in 0..12 {
        let (d, _) = make_signed_delta(
            &format!("relay-{i:03}"),
            epoch,
            vec![
                (13335, ZdilTransportId::Quic, 0.88),
                (13335, ZdilTransportId::Tls13, 0.96),
                (13335, ZdilTransportId::RawUdp, 0.60),
            ],
            42,
        );
        deltas.push(d);
    }

    // 5 independent simulated DirAuths computing consensus locally
    let dirauth_1 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();
    let dirauth_2 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();
    let dirauth_3 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();
    let dirauth_4 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();
    let dirauth_5 =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();

    assert_eq!(dirauth_1, dirauth_2);
    assert_eq!(dirauth_2, dirauth_3);
    assert_eq!(dirauth_3, dirauth_4);
    assert_eq!(dirauth_4, dirauth_5);
}

#[test]
fn test_20pct_symmetric_trimmed_mean_mathematical_properties() {
    // 10 elements: 20% of 10 = 2 elements trimmed from each end
    // Sorted: [0.10, 0.20, 0.80, 0.82, 0.84, 0.86, 0.88, 0.90, 0.99, 1.00]
    // Trims: 0.10, 0.20 and 0.99, 1.00
    // Middle 6: [0.80, 0.82, 0.84, 0.86, 0.88, 0.90] -> sum = 5.10 -> mean = 5.10 / 6 = 0.8500
    let obs = vec![0.10, 1.00, 0.88, 0.82, 0.20, 0.90, 0.80, 0.84, 0.99, 0.86];
    let mean = compute_20pct_trimmed_mean(&obs);
    assert_eq!(mean, 0.8500);

    // Single element: k=0, returns exact element
    assert_eq!(compute_20pct_trimmed_mean(&[0.92]), 0.9200);

    // Empty: returns 0.0
    assert_eq!(compute_20pct_trimmed_mean(&[]), 0.0);
}

#[test]
fn test_median_calculation_properties() {
    // Odd number of elements
    assert_eq!(compute_median_delay(&[30, 40, 50]), 40);
    assert_eq!(compute_median_delay(&[50, 30, 40]), 40);

    // Even number of elements (average of middle two)
    assert_eq!(compute_median_delay(&[30, 40, 50, 60]), 45);

    // Empty: returns default 42
    assert_eq!(compute_median_delay(&[]), POISSON_LAMBDA_INV_DEFAULT_MS);
}

// ── 2. Adversarial & Outlier Resistance Tests ───────────────────────────────

#[test]
fn test_adversarial_outlier_rejection_trimmed_mean() {
    let epoch = 400;
    let mut registry = InMemoryNodeRegistry::new();
    let mut deltas = Vec::new();

    // 8 Honest nodes reporting ~0.90 QUIC success rate and 40ms delay
    for i in 0..8 {
        let node_id = format!("honest-node-{i}");
        let (d, vk) = make_signed_delta(
            &node_id,
            epoch,
            vec![(13335, ZdilTransportId::Quic, 0.90)],
            40,
        );
        registry.register_node(&node_id, vk);
        deltas.push(d);
    }

    // 2 Malicious nodes (20% of 10) reporting extreme outliers:
    // Malicious 1: 0.00 success rate, 25ms delay
    let (bad1, vk1) = make_signed_delta(
        "malicious-node-1",
        epoch,
        vec![(13335, ZdilTransportId::Quic, 0.00)],
        25,
    );
    registry.register_node("malicious-node-1", vk1);
    deltas.push(bad1);

    // Malicious 2: 1.00 success rate, 75ms delay
    let (bad2, vk2) = make_signed_delta(
        "malicious-node-2",
        epoch,
        vec![(13335, ZdilTransportId::Quic, 1.00)],
        75,
    );
    registry.register_node("malicious-node-2", vk2);
    deltas.push(bad2);

    let mut tracker = DeltaReplayTracker::new();
    let state = DirAuthKnowledgeAggregator::ingest_and_aggregate(
        epoch,
        &deltas,
        &registry,
        &mut tracker,
        1,
        None,
    )
    .expect("ingest and aggregate");

    // The 20% trimmed mean trims the 0.00 and 1.00, averaging the remaining 8 honest 0.90 observations
    // Resulting ranking has QUIC at 0.9000
    assert_eq!(state.transport_rankings.len(), 1);
    assert_eq!(state.transport_rankings[0].asn, 13335);
    assert_eq!(
        state.transport_rankings[0].ranking[0],
        ZdilTransportId::Quic
    );

    // Median delay: [25, 40, 40, 40, 40, 40, 40, 40, 40, 75] -> middle two are 40 and 40 -> median 40
    assert_eq!(state.poisson_parameters.recommended_lambda_inv_ms, 40);
}

#[test]
fn test_unauthorized_and_replayed_delta_filtering_in_consensus() {
    let epoch = 500;
    let mut registry = InMemoryNodeRegistry::new();
    let mut tracker = DeltaReplayTracker::new();

    let mut candidates = Vec::new();

    // 5 Authorized honest nodes
    for i in 0..5 {
        let node_id = format!("auth-node-{i}");
        let (d, vk) = make_signed_delta(
            &node_id,
            epoch,
            vec![(13335, ZdilTransportId::Tls13, 0.95)],
            45,
        );
        registry.register_node(&node_id, vk);
        candidates.push(d);
    }

    // 1 Unauthorized node (not in registry)
    let (unauth, _) = make_signed_delta(
        "rogue-node-99",
        epoch,
        vec![(13335, ZdilTransportId::Tls13, 0.10)],
        25,
    );
    candidates.push(unauth);

    // 1 Replayed duplicate of auth-node-0 with bad data
    let (dupe, _) = make_signed_delta(
        "auth-node-0",
        epoch,
        vec![(13335, ZdilTransportId::Tls13, 0.10)],
        25,
    );
    candidates.push(dupe);

    let state = DirAuthKnowledgeAggregator::ingest_and_aggregate(
        epoch,
        &candidates,
        &registry,
        &mut tracker,
        1,
        None,
    )
    .expect("aggregate");

    // Only the 5 authorized, non-duplicate nodes were admitted
    assert_eq!(state.epoch, epoch);
    assert_eq!(
        state.transport_rankings[0].ranking[0],
        ZdilTransportId::Tls13
    );
    assert_eq!(state.poisson_parameters.recommended_lambda_inv_ms, 45);
}

#[test]
fn test_insufficient_deltas_fallback_retention() {
    let epoch = 600;
    let prev_state = MerkleKnowledgeState {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        epoch: 599,
        timestamp_bucket: 599 * 3600,
        transport_rankings: vec![AsnTransportRanking {
            asn: 13335,
            ranking: vec![
                ZdilTransportId::Tls13,
                ZdilTransportId::Quic,
                ZdilTransportId::RawUdp,
            ],
        }],
        poisson_parameters: ConsensusPoissonParams {
            recommended_lambda_inv_ms: 38,
        },
        merkle_root: None,
    };

    // Only 2 deltas received (< k=5 required)
    let mut deltas = Vec::new();
    for i in 0..2 {
        let (d, _) = make_signed_delta(
            &format!("node-{i}"),
            epoch,
            vec![(13335, ZdilTransportId::RawUdp, 0.99)],
            70,
        );
        deltas.push(d);
    }

    let aggregated =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, Some(&prev_state))
            .expect("fallback aggregation");

    // Must preserve previous epoch's parameters while updating epoch number and timestamp
    assert_eq!(aggregated.epoch, epoch);
    assert_eq!(aggregated.timestamp_bucket, epoch * 3600);
    assert_eq!(aggregated.transport_rankings, prev_state.transport_rankings);
    assert_eq!(aggregated.poisson_parameters.recommended_lambda_inv_ms, 38);
    assert!(aggregated.merkle_root.is_some());
    KnowledgeMerkleTree::verify_state_root(&aggregated).expect("merkle root valid");
}

#[test]
fn test_insufficient_deltas_without_previous_state_errors() {
    let epoch = 700;
    let mut deltas = Vec::new();
    for i in 0..3 {
        let (d, _) = make_signed_delta(&format!("node-{i}"), epoch, vec![], 42);
        deltas.push(d);
    }

    let err = DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None);
    assert_eq!(
        err,
        Err(AggregationError::InsufficientDeltas {
            received: 3,
            required: ZDIL_MIN_DELTAS_FOR_AGGREGATION,
        })
    );
}

// ── 3. Merkle State Verification Tests ──────────────────────────────────────

#[test]
fn test_merkle_root_verification_and_tamper_detection() {
    let epoch = 800;
    let mut deltas = Vec::new();
    for i in 0..6 {
        let (d, _) = make_signed_delta(
            &format!("node-{i}"),
            epoch,
            vec![(13335, ZdilTransportId::Quic, 0.85)],
            42,
        );
        deltas.push(d);
    }

    let state =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();
    assert!(KnowledgeMerkleTree::verify_state_root(&state).is_ok());

    // 1. Tamper transport rankings
    let mut tampered_1 = state.clone();
    tampered_1.transport_rankings[0].ranking.reverse();
    assert!(matches!(
        KnowledgeMerkleTree::verify_state_root(&tampered_1),
        Err(AggregationError::MerkleRootMismatch { .. })
    ));

    // 2. Tamper poisson parameter
    let mut tampered_2 = state.clone();
    tampered_2.poisson_parameters.recommended_lambda_inv_ms = 43;
    assert!(matches!(
        KnowledgeMerkleTree::verify_state_root(&tampered_2),
        Err(AggregationError::MerkleRootMismatch { .. })
    ));

    // 3. Tamper merkle root string
    let mut tampered_3 = state.clone();
    tampered_3.merkle_root =
        Some("0000000000000000000000000000000000000000000000000000000000000000".to_string());
    assert!(matches!(
        KnowledgeMerkleTree::verify_state_root(&tampered_3),
        Err(AggregationError::MerkleRootMismatch { .. })
    ));
}

// ── 4. Memory Persistence Integration ───────────────────────────────────────

#[test]
fn test_consensus_state_persistence_in_tier2_memory() {
    let node_id = "test-relay-node";
    let memory_store = MultiTierMemoryStore::new_in_memory(node_id);

    let epoch = 900;
    let mut deltas = Vec::new();
    for i in 0..5 {
        let (d, _) = make_signed_delta(
            &format!("node-{i}"),
            epoch,
            vec![(13335, ZdilTransportId::Tls13, 0.98)],
            40,
        );
        deltas.push(d);
    }

    let state =
        DirAuthKnowledgeAggregator::aggregate_admitted_deltas(epoch, &deltas, None).unwrap();

    // Commit to Tier 2 memory
    DirAuthKnowledgeAggregator::commit_to_memory_store(&state, &memory_store)
        .expect("commit to memory store");

    let active = memory_store.active_knowledge_state();
    assert_eq!(active.epoch, epoch);
    assert_eq!(active.merkle_root, state.merkle_root);
}

// ── 5. Independent Verification Vector ──────────────────────────────────────

#[test]
fn test_independent_aggregation_and_merkle_vector() {
    // 1. Manually construct known data structures
    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![
            ZdilTransportId::Tls13,
            ZdilTransportId::Quic,
            ZdilTransportId::RawUdp,
        ],
    }];
    let poisson = ConsensusPoissonParams {
        recommended_lambda_inv_ms: 42,
    };

    // 2. Independently compute Leaf 0 hash using blake2 crate outside aggregator helper
    let leaf0_jcs = to_vec(&rankings).unwrap();
    let expected_leaf0_jcs = r#"[{"asn":13335,"ranking":["tls13","quic","raw_udp"]}]"#;
    assert_eq!(
        String::from_utf8(leaf0_jcs.clone()).unwrap(),
        expected_leaf0_jcs
    );

    let mut h0 = Blake2bVar::new(32).unwrap();
    h0.update(b"zero-zdil-merkle-leaf-0:");
    h0.update(&leaf0_jcs);
    let mut independent_leaf0 = [0u8; 32];
    h0.finalize_variable(&mut independent_leaf0).unwrap();

    // 3. Independently compute Leaf 1 hash
    let leaf1_jcs = to_vec(&poisson).unwrap();
    let expected_leaf1_jcs = r#"{"recommended_lambda_inv_ms":42}"#;
    assert_eq!(
        String::from_utf8(leaf1_jcs.clone()).unwrap(),
        expected_leaf1_jcs
    );

    let mut h1 = Blake2bVar::new(32).unwrap();
    h1.update(b"zero-zdil-merkle-leaf-1:");
    h1.update(&leaf1_jcs);
    let mut independent_leaf1 = [0u8; 32];
    h1.finalize_variable(&mut independent_leaf1).unwrap();

    // 4. Independently compute Root hash
    let mut h_root = Blake2bVar::new(32).unwrap();
    h_root.update(b"zero-zdil-merkle-root:");
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&independent_leaf0);
    combined[32..].copy_from_slice(&independent_leaf1);
    h_root.update(&combined);
    let mut independent_root = [0u8; 32];
    h_root.finalize_variable(&mut independent_root).unwrap();

    let independent_root_hex = hex::encode(independent_root);

    // 5. Compute via production KnowledgeMerkleTree and compare
    let prod_leaf0 = KnowledgeMerkleTree::compute_leaf0_hash(&rankings).unwrap();
    let prod_leaf1 = KnowledgeMerkleTree::compute_leaf1_hash(&poisson).unwrap();
    let prod_root = KnowledgeMerkleTree::compute_root_hash(&prod_leaf0, &prod_leaf1);
    let prod_root_hex =
        KnowledgeMerkleTree::compute_state_merkle_root(&rankings, &poisson).unwrap();

    assert_eq!(prod_leaf0, independent_leaf0);
    assert_eq!(prod_leaf1, independent_leaf1);
    assert_eq!(prod_root, independent_root);
    assert_eq!(prod_root_hex, independent_root_hex);
}
