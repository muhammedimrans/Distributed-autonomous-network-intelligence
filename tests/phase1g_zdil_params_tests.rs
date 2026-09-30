//! Integration and Conformance Tests for ZDIL Phase 1G:
//! Bounded Parameter Application, Active Snapshot Management, and Hot-Path Consumption.
//!
//! Governed strictly by ADR-0005, ADR-0008, ADR-0020, ADR-0021, ADR-0023, ADR-0024, and ADR-0026.

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde_json_canonicalizer::to_vec;

use zero_protocol::traffic_shaping::PoissonDelay;
use zero_protocol::transport::TransportId;
use zero_protocol::transport_selector::TransportSelector;
use zero_protocol::zdil::aggregation::KnowledgeMerkleTree;
use zero_protocol::zdil::memory::MultiTierMemoryStore;
use zero_protocol::zdil::params::*;
use zero_protocol::zdil::types::*;

/// Helper to create a valid MerkleKnowledgeState for testing.
fn make_test_knowledge_state(
    epoch: u64,
    rankings: Vec<AsnTransportRanking>,
    lambda_inv: u64,
) -> MerkleKnowledgeState {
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

// ── 1. Valid Learned Transport Ranking ───────────────────────────────────────

#[test]
fn test_valid_learned_transport_ranking() {
    let rankings = vec![
        AsnTransportRanking {
            asn: 13335,
            ranking: vec![
                ZdilTransportId::Tls13,
                ZdilTransportId::Quic,
                ZdilTransportId::RawUdp,
            ],
        },
        AsnTransportRanking {
            asn: 15169,
            ranking: vec![
                ZdilTransportId::Quic,
                ZdilTransportId::RawUdp,
                ZdilTransportId::Tls13,
            ],
        },
    ];
    let state = make_test_knowledge_state(100, rankings, 42);
    let params = ActiveZdilParameters::from_knowledge_state_strict(&state, None)
        .expect("strict extraction must succeed");

    assert_eq!(params.epoch(), 100);
    assert!(!params.is_fallback());
    assert_eq!(params.poisson_mean_delay_ms(), 42);

    // ASN 13335 learned ranking: TLS13 -> QUIC -> RawUdp
    let order_13335 = params.get_transport_order_for_asn(13335);
    assert_eq!(
        order_13335,
        vec![TransportId::Tls13, TransportId::Quic, TransportId::RawUdp]
    );

    // ASN 15169 learned ranking: QUIC -> RawUdp -> TLS13
    let order_15169 = params.get_transport_order_for_asn(15169);
    assert_eq!(
        order_15169,
        vec![TransportId::Quic, TransportId::RawUdp, TransportId::Tls13]
    );
}

// ── 2. Unknown / Unlearned ASN Fallback ──────────────────────────────────────

#[test]
fn test_unknown_asn_fallback_to_default() {
    let rankings = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
    }];
    let state = make_test_knowledge_state(101, rankings, 35);
    let params = ActiveZdilParameters::from_knowledge_state_safe(&state);

    // Known ASN returns learned preference
    assert_eq!(
        params.get_transport_order_for_asn(13335),
        vec![TransportId::Tls13, TransportId::Quic, TransportId::RawUdp]
    );

    // Unknown ASN 99999 falls back to default [RawUdp, Quic, Tls13]
    assert_eq!(
        params.get_transport_order_for_asn(99999),
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );

    // ASN 0 falls back to default
    assert_eq!(
        params.get_transport_order_for_asn(0),
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );
}

// ── 3. Learned Poisson Parameter Within Bounds ──────────────────────────────

#[test]
fn test_learned_poisson_parameter_within_bounds() {
    for val in [25, 30, 40, 50, 60, 75] {
        let state = make_test_knowledge_state(102, vec![], val);
        let params = ActiveZdilParameters::from_knowledge_state_strict(&state, None)
            .expect("must accept valid bounds");

        assert_eq!(params.poisson_mean_delay_ms(), val);
        assert_eq!(params.poisson_delay_duration(), Duration::from_millis(val));
        assert!((params.poisson_mean_delay_f64() - (val as f64)).abs() < 1e-6);
    }
}

// ── 4. Below-Minimum Parameter Clamping & Rejection ─────────────────────────

#[test]
fn test_below_minimum_poisson_parameter() {
    // 1. Strict extraction rejects below-minimum (e.g. 10 ms < 25 ms)
    let state = make_test_knowledge_state(103, vec![], 25);
    let mut bad_state = state.clone();
    bad_state.poisson_parameters.recommended_lambda_inv_ms = 10; // below 25

    let err = ActiveZdilParameters::from_knowledge_state_strict(&bad_state, None)
        .expect_err("strict must reject below-min");

    assert_eq!(
        err,
        ParameterExtractionError::PoissonOutOfBounds {
            value: 10,
            min: 25,
            max: 75
        }
    );

    // 2. Safe extractor clamps to MIN_MS (25 ms)
    let safe_params = ActiveZdilParameters::from_knowledge_state_safe(&bad_state);
    assert_eq!(safe_params.poisson_mean_delay_ms(), 25);

    // 3. Direct BoundedPoissonLambda instantiation
    let clamped = BoundedPoissonLambda::new(0);
    assert_eq!(clamped.as_u64(), 25);
}

// ── 5. Above-Maximum Parameter Clamping & Rejection ─────────────────────────

#[test]
fn test_above_maximum_poisson_parameter() {
    // 1. Strict extraction rejects above-maximum (e.g. 100 ms > 75 ms)
    let state = make_test_knowledge_state(104, vec![], 50);
    let mut bad_state = state.clone();
    bad_state.poisson_parameters.recommended_lambda_inv_ms = 120; // above 75

    let err = ActiveZdilParameters::from_knowledge_state_strict(&bad_state, None)
        .expect_err("strict must reject above-max");

    assert_eq!(
        err,
        ParameterExtractionError::PoissonOutOfBounds {
            value: 120,
            min: 25,
            max: 75
        }
    );

    // 2. Safe extractor clamps to MAX_MS (75 ms)
    let safe_params = ActiveZdilParameters::from_knowledge_state_safe(&bad_state);
    assert_eq!(safe_params.poisson_mean_delay_ms(), 75);

    // 3. Direct BoundedPoissonLambda instantiation
    let clamped = BoundedPoissonLambda::new(10000);
    assert_eq!(clamped.as_u64(), 75);
}

// ── 6. Stale Knowledge Handling ─────────────────────────────────────────────

#[test]
fn test_stale_knowledge_rejection() {
    let state = make_test_knowledge_state(10, vec![], 40);

    // Active consensus is epoch 40 (diff = 30 > MAX_PERIOD_JUMP = 24)
    let err = ActiveZdilParameters::from_knowledge_state_strict(&state, Some(40))
        .expect_err("must reject stale knowledge");

    assert_eq!(
        err,
        ParameterExtractionError::StaleKnowledge {
            state_epoch: 10,
            active_consensus_period: 40,
            max_stale: 24,
        }
    );
}

// ── 7. Missing Knowledge (Epoch 0 / Empty Store) ─────────────────────────────

#[test]
fn test_missing_knowledge_fallback() {
    let default_state = MerkleKnowledgeState {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        epoch: 0,
        timestamp_bucket: 0,
        transport_rankings: vec![],
        poisson_parameters: ConsensusPoissonParams {
            recommended_lambda_inv_ms: 40,
        },
        merkle_root: None,
    };

    let params = ActiveZdilParameters::from_knowledge_state_safe(&default_state);
    assert!(params.is_fallback());
    assert_eq!(params.epoch(), 0);
    assert_eq!(params.poisson_mean_delay_ms(), 40);
    assert_eq!(
        params.get_transport_order_for_asn(13335),
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );
}

// ── 8. Corrupted Knowledge State ────────────────────────────────────────────

#[test]
fn test_corrupted_knowledge_state_fallback() {
    let mut state = make_test_knowledge_state(105, vec![], 40);
    // Tamper with Merkle root to simulate corruption
    state.merkle_root =
        Some("0000000000000000000000000000000000000000000000000000000000000000".to_string());

    // Strict extraction fails
    let err = ActiveZdilParameters::from_knowledge_state_strict(&state, None)
        .expect_err("strict must detect corrupted root");
    assert!(matches!(err, ParameterExtractionError::ValidationFailed(_)));

    // Manager with corrupted state safely initializes with defaults or updates
    let manager = ZdilParameterManager::new();
    assert!(manager.current_parameters().is_fallback());
}

// ── 9. Inconsistent Parameter Snapshot Prevention ───────────────────────────

#[test]
fn test_inconsistent_parameter_snapshot_prevention() {
    let manager = ZdilParameterManager::new();

    // Snapshot at t0
    let snap0 = manager.current_parameters();
    assert_eq!(snap0.epoch(), 0);

    // Update to epoch 1
    let rankings1 = vec![AsnTransportRanking {
        asn: 13335,
        ranking: vec![ZdilTransportId::Quic, ZdilTransportId::Tls13],
    }];
    let state1 = make_test_knowledge_state(1, rankings1, 30);
    manager.update_from_knowledge_state(&state1);

    // snap0 remains 100% immutable and consistent
    assert_eq!(snap0.epoch(), 0);
    assert_eq!(snap0.poisson_mean_delay_ms(), 40);
    assert_eq!(
        snap0.get_transport_order_for_asn(13335),
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );

    // New read sees epoch 1 atomically
    let snap1 = manager.current_parameters();
    assert_eq!(snap1.epoch(), 1);
    assert_eq!(snap1.poisson_mean_delay_ms(), 30);
    assert_eq!(
        snap1.get_transport_order_for_asn(13335),
        vec![TransportId::Quic, TransportId::Tls13, TransportId::RawUdp]
    );
}

// ── 10. Atomic Concurrent Reads ─────────────────────────────────────────────

#[test]
fn test_atomic_concurrent_reads_no_torn_state() {
    let manager = Arc::new(ZdilParameterManager::new());
    let mut handles = Vec::new();

    // Spawn 10 reader threads hammering current_parameters()
    for _ in 0..10 {
        let mgr = Arc::clone(&manager);
        handles.push(thread::spawn(move || {
            for _ in 0..1000 {
                let params = mgr.current_parameters();
                let epoch = params.epoch();
                let poisson = params.poisson_mean_delay_ms();
                let order = params.get_transport_order_for_asn(13335);

                // Invariant: epoch and poisson must match atomically (no torn state)
                match epoch {
                    0 => {
                        assert_eq!(poisson, 40);
                        assert_eq!(order[0], TransportId::RawUdp);
                    }
                    10 => {
                        assert_eq!(poisson, 35);
                        assert_eq!(order[0], TransportId::Tls13);
                    }
                    20 => {
                        assert_eq!(poisson, 65);
                        assert_eq!(order[0], TransportId::Quic);
                    }
                    _ => panic!("Unexpected epoch {epoch}"),
                }
            }
        }));
    }

    // Writer thread updating state between epoch 10 and 20
    let mgr_writer = Arc::clone(&manager);
    let writer_handle = thread::spawn(move || {
        for cycle in 0..100 {
            let (epoch, lambda, transport) = if cycle % 2 == 0 {
                (10, 35, ZdilTransportId::Tls13)
            } else {
                (20, 65, ZdilTransportId::Quic)
            };

            let state = make_test_knowledge_state(
                epoch,
                vec![AsnTransportRanking {
                    asn: 13335,
                    ranking: vec![transport],
                }],
                lambda,
            );
            mgr_writer.update_from_knowledge_state(&state);
            thread::yield_now();
        }
    });

    writer_handle.join().unwrap();
    for h in handles {
        h.join().unwrap();
    }
}

// ── 11. Parameter Epoch Tracking ────────────────────────────────────────────

#[test]
fn test_parameter_epoch_and_root_tracking() {
    let state = make_test_knowledge_state(500, vec![], 55);
    let expected_root = state.merkle_root.clone().unwrap();

    let params = ActiveZdilParameters::from_knowledge_state_safe(&state);
    assert_eq!(params.epoch(), 500);
    assert_eq!(params.merkle_root(), Some(expected_root.as_str()));
    assert_eq!(params.poisson_mean_delay_ms(), 55);
}

// ── 12. Safe Default Fallback ───────────────────────────────────────────────

#[test]
fn test_safe_default_fallback_invariants() {
    let fallback = ActiveZdilParameters::default_fallback();

    assert_eq!(fallback.epoch(), 0);
    assert!(fallback.is_fallback());
    assert_eq!(fallback.poisson_mean_delay_ms(), 40);
    assert_eq!(fallback.merkle_root(), None);
    assert_eq!(
        fallback.get_transport_order_for_asn(12345),
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );
}

// ── 13. Transport Ranking Deterministic Ordering ────────────────────────────

#[test]
fn test_transport_ranking_sanitization_deterministic() {
    // 1. Incomplete ranking -> missing transports appended in canonical fallback order
    let incomplete = vec![ZdilTransportId::Tls13];
    let sanitized = sanitize_transport_ranking(&incomplete);
    assert_eq!(
        sanitized,
        vec![TransportId::Tls13, TransportId::RawUdp, TransportId::Quic]
    );

    // 2. Duplicate ranking -> deduplicated while preserving order
    let dupes = vec![
        ZdilTransportId::Quic,
        ZdilTransportId::Quic,
        ZdilTransportId::RawUdp,
    ];
    let sanitized_dupes = sanitize_transport_ranking(&dupes);
    assert_eq!(
        sanitized_dupes,
        vec![TransportId::Quic, TransportId::RawUdp, TransportId::Tls13]
    );

    // 3. Empty ranking -> default fallback
    let empty = sanitize_transport_ranking(&[]);
    assert_eq!(
        empty,
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );
}

// ── 14. Runtime Consumption via TransportSelector & PoissonDelay ─────────────

#[test]
fn test_runtime_consumption_transport_selector_and_poisson() {
    let rankings = vec![AsnTransportRanking {
        asn: 7018, // AT&T
        ranking: vec![
            ZdilTransportId::Quic,
            ZdilTransportId::Tls13,
            ZdilTransportId::RawUdp,
        ],
    }];
    let state = make_test_knowledge_state(200, rankings, 50);
    let params = ActiveZdilParameters::from_knowledge_state_safe(&state);

    // 1. Test TransportSelector ASN-aware order resolution
    let selector = TransportSelector::new();
    // A LEARNED ranking is consensus-supplied, so it is stated in the
    // shared transport vocabulary and may legitimately name `Quic` — ZDIL
    // validates the vocabulary (ADR 0024 §3.1's approved set), not which
    // transports this build happens to implement. Unchanged by ADR 0044.
    let order_learned = selector.select_order_for_asn(Some(7018), Some(&params));
    assert_eq!(
        order_learned,
        vec![TransportId::Quic, TransportId::Tls13, TransportId::RawUdp]
    );

    // ...and that is safe precisely because the two layers are separate:
    // the ranking may name a transport with no implementation, and the
    // selector refuses to construct it rather than substituting another
    // carrier (ADR 0044). A client handed this ranking falls through to
    // the next entry instead of being put on a transport it did not choose.
    assert!(
        TransportSelector::create_transport(TransportId::Quic, None).is_err(),
        "a consensus-supplied ranking must not be able to conjure an \
         unimplemented transport into existence"
    );
    for id in [TransportId::Tls13, TransportId::RawUdp] {
        assert!(TransportSelector::create_transport(id, Some([0u8; 32])).is_ok());
    }

    // An UNLEARNED ASN still goes through ZDIL, which answers with its own
    // DEFAULT_TRANSPORT_RANKING — the vocabulary-level default, which still
    // names Quic. Same layering as above: ZDIL names, the selector refuses
    // what it cannot build. Noted in ADR 0044 §6: these are two different
    // defaults and they no longer agree.
    let order_unlearned = selector.select_order_for_asn(Some(9999), Some(&params));
    assert_eq!(
        order_unlearned,
        vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13]
    );

    let order_no_params = selector.select_order_for_asn(Some(7018), None);
    assert_eq!(
        order_no_params,
        vec![TransportId::RawUdp, TransportId::Tls13]
    );

    // 2. Test PoissonDelay consumption
    let delay = PoissonDelay::sample_with_zdil_params(&params, Duration::from_secs(1));
    assert!(delay <= Duration::from_secs(1));
}

// ── 15. Memory Store Integration ────────────────────────────────────────────

#[test]
fn test_memory_store_active_parameters_integration() {
    let store = Arc::new(MultiTierMemoryStore::new_in_memory("node-param-test"));

    // Initial state is default fallback
    let p0 = store.active_parameters();
    assert_eq!(p0.epoch(), 0);
    assert!(p0.is_fallback());
    assert_eq!(p0.poisson_mean_delay_ms(), 40);

    // Commit epoch 1
    let state1 = make_test_knowledge_state(1, vec![], 60);
    store.commit_consensus_state(state1).unwrap();

    let p1 = store.active_parameters();
    assert_eq!(p1.epoch(), 1);
    assert!(!p1.is_fallback());
    assert_eq!(p1.poisson_mean_delay_ms(), 60);
}

// ── 16. Independent Verification Vector ─────────────────────────────────────

#[test]
fn test_independent_parameter_application_vector() {
    // 1. Known MerkleKnowledgeState provided
    let raw_rankings = vec![
        AsnTransportRanking {
            asn: 13335,
            ranking: vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
        },
        AsnTransportRanking {
            asn: 15169,
            ranking: vec![ZdilTransportId::Quic, ZdilTransportId::RawUdp],
        },
    ];
    let raw_poisson = ConsensusPoissonParams {
        recommended_lambda_inv_ms: 33,
    };

    // 2. Calculate expected transport rankings independently
    // ASN 13335: [Tls13, Quic] -> [Tls13, Quic, RawUdp]
    let expected_order_13335 = vec![TransportId::Tls13, TransportId::Quic, TransportId::RawUdp];
    // ASN 15169: [Quic, RawUdp] -> [Quic, RawUdp, Tls13]
    let expected_order_15169 = vec![TransportId::Quic, TransportId::RawUdp, TransportId::Tls13];
    // Unknown ASN: [RawUdp, Quic, Tls13]
    let expected_order_default = vec![TransportId::RawUdp, TransportId::Quic, TransportId::Tls13];

    // 3. Calculate expected bounded Poisson parameter independently
    let expected_bounded_poisson_ms = 33u64.clamp(25, 75);
    assert_eq!(expected_bounded_poisson_ms, 33);

    // Calculate independent Merkle root
    let leaf0_jcs = to_vec(&raw_rankings).unwrap();
    let mut h0 = Blake2bVar::new(32).unwrap();
    h0.update(b"zero-zdil-merkle-leaf-0:");
    h0.update(&leaf0_jcs);
    let mut leaf0 = [0u8; 32];
    h0.finalize_variable(&mut leaf0).unwrap();

    let leaf1_jcs = to_vec(&raw_poisson).unwrap();
    let mut h1 = Blake2bVar::new(32).unwrap();
    h1.update(b"zero-zdil-merkle-leaf-1:");
    h1.update(&leaf1_jcs);
    let mut leaf1 = [0u8; 32];
    h1.finalize_variable(&mut leaf1).unwrap();

    let mut h_root = Blake2bVar::new(32).unwrap();
    h_root.update(b"zero-zdil-merkle-root:");
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&leaf0);
    combined[32..].copy_from_slice(&leaf1);
    h_root.update(&combined);
    let mut root_bytes = [0u8; 32];
    h_root.finalize_variable(&mut root_bytes).unwrap();
    let expected_root_hex = hex::encode(root_bytes);

    let state = MerkleKnowledgeState {
        protocol_version: "3.0.0".to_string(),
        epoch: 777,
        timestamp_bucket: 777 * 3600,
        transport_rankings: raw_rankings,
        poisson_parameters: raw_poisson,
        merkle_root: Some(expected_root_hex.clone()),
    };

    // 4. Runtime reads the validated state
    let runtime_params = ActiveZdilParameters::from_knowledge_state_strict(&state, None)
        .expect("runtime extraction must succeed");

    // 5. Output matches independent calculation exactly
    assert_eq!(runtime_params.epoch(), 777);
    assert_eq!(
        runtime_params.merkle_root(),
        Some(expected_root_hex.as_str())
    );
    assert_eq!(
        runtime_params.poisson_mean_delay_ms(),
        expected_bounded_poisson_ms
    );
    assert_eq!(
        runtime_params.get_transport_order_for_asn(13335),
        expected_order_13335
    );
    assert_eq!(
        runtime_params.get_transport_order_for_asn(15169),
        expected_order_15169
    );
    assert_eq!(
        runtime_params.get_transport_order_for_asn(99999),
        expected_order_default
    );
}
