//! Integration and conformance tests for ZDIL Phase 1B: Local Multi-Tier Memory Store.
//!
//! Governed by ADR-0020, ADR-0021, ADR-0024, ADR-0025, and ADR-0026.

use std::sync::Arc;
use tempfile::NamedTempFile;
use zero_protocol::zdil::memory::*;
use zero_protocol::zdil::ring_buffer::*;
use zero_protocol::zdil::types::*;
use zeroize::Zeroize;

#[test]
fn test_tier1_ring_buffer_concurrency_and_bounds() {
    let ring = Arc::new(EphemeralRingBuffer::<TransportObservation>::new(50, 10));
    let mut handles = Vec::new();

    for t in 0..4 {
        let ring_clone = ring.clone();
        handles.push(std::thread::spawn(move || {
            for i in 0..25 {
                let obs = TransportObservation {
                    asn: 1000 + t as u32,
                    transport_id: ZdilTransportId::Quic,
                    success_rate_dp: if i % 2 == 0 { 1.0 } else { 0.0 },
                    sample_count_bucket: SampleCountBucket::Bucket50To200,
                };
                ring_clone.push(obs);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // 100 total items pushed into capacity 50 ring buffer -> length clamped to 50
    assert_eq!(ring.len(), 50);
    let stats = ring.stats();
    assert_eq!(stats.total_inserted, 100);
    assert_eq!(stats.total_evicted_capacity, 50);

    // Drain valid
    let drained = ring.drain_valid();
    assert_eq!(drained.len(), 50);
    assert_eq!(ring.len(), 0);
}

#[test]
fn test_tier1_explicit_zeroization() {
    #[derive(Clone, Default)]
    struct SensitiveTelemetry {
        bytes: Vec<u8>,
    }

    impl Zeroize for SensitiveTelemetry {
        fn zeroize(&mut self) {
            self.bytes.zeroize();
        }
    }

    let ring = EphemeralRingBuffer::<SensitiveTelemetry>::new(10, 30);
    ring.push(SensitiveTelemetry {
        bytes: vec![0xFF; 64],
    });
    assert_eq!(ring.len(), 1);

    ring.clear_and_zeroize();
    assert_eq!(ring.len(), 0);
    assert!(ring.is_empty());
}

#[test]
fn test_tier2_retention_window_24_epochs() {
    let store = MultiTierMemoryStore::new_in_memory("relay-node-alpha");

    for epoch in 1..=50 {
        let state = MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch,
            timestamp_bucket: epoch * 3600,
            transport_rankings: vec![AsnTransportRanking {
                asn: 13335,
                ranking: vec![ZdilTransportId::Tls13, ZdilTransportId::Quic],
            }],
            poisson_parameters: ConsensusPoissonParams {
                recommended_lambda_inv_ms: 42,
            },
            merkle_root: Some(format!("{:02x}", epoch)),
        };
        store.commit_consensus_state(state).unwrap();
    }

    let snap = store.get_snapshot();
    assert_eq!(snap.active_epoch, 50);
    assert_eq!(snap.epoch_history.len(), MAX_PERSISTED_EPOCHS);
    assert_eq!(*snap.epoch_history.keys().next().unwrap(), 27); // 50 - 24 + 1 = 27
    assert_eq!(*snap.epoch_history.keys().last().unwrap(), 50);

    // Verify lookup of kept and evicted epochs
    assert!(store.get_epoch_state(50).is_some());
    assert!(store.get_epoch_state(27).is_some());
    assert!(store.get_epoch_state(26).is_none());
}

#[test]
fn test_tier2_rollback_state_machine() {
    let store = MultiTierMemoryStore::new_in_memory("relay-node-beta");

    let s1 = MerkleKnowledgeState {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        epoch: 100,
        timestamp_bucket: 100 * 3600,
        transport_rankings: vec![],
        poisson_parameters: ConsensusPoissonParams {
            recommended_lambda_inv_ms: 45,
        },
        merkle_root: Some("01".to_string()),
    };
    let s2 = MerkleKnowledgeState {
        protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
        epoch: 101,
        timestamp_bucket: 101 * 3600,
        transport_rankings: vec![],
        poisson_parameters: ConsensusPoissonParams {
            recommended_lambda_inv_ms: 70,
        },
        merkle_root: Some("02".to_string()),
    };

    store.commit_consensus_state(s1).unwrap();
    store.commit_consensus_state(s2).unwrap();

    assert_eq!(store.active_knowledge_state().epoch, 101);

    // Trigger canary rollback
    let rolled_back = store.rollback_to_previous_epoch().unwrap();
    assert_eq!(rolled_back.epoch, 100);
    assert_eq!(rolled_back.poisson_parameters.recommended_lambda_inv_ms, 45);
    assert_eq!(store.active_knowledge_state().epoch, 100);

    let snap = store.get_snapshot();
    assert_eq!(snap.canary_state.phase, CanaryPhase::RolledBack);
}

#[test]
fn test_tier2_crash_safe_atomic_recovery() {
    let tmp = NamedTempFile::new().unwrap();
    let db_path = tmp.path().to_path_buf();

    // Session 1: Commit delta and state
    {
        let store =
            MultiTierMemoryStore::load_or_create("relay-node-gamma", db_path.clone(), 100, 30);
        let state = MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch: 200,
            timestamp_bucket: 200 * 3600,
            transport_rankings: vec![],
            poisson_parameters: ConsensusPoissonParams {
                recommended_lambda_inv_ms: 50,
            },
            merkle_root: Some("aa".to_string()),
        };
        store.commit_consensus_state(state).unwrap();

        let delta = KnowledgeDelta {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            node_id: "a".repeat(64),
            epoch: 200,
            timestamp_bucket: 200 * 3600,
            transport_observations: vec![TransportObservation {
                asn: 15169,
                transport_id: ZdilTransportId::Quic,
                success_rate_dp: 0.95,
                sample_count_bucket: SampleCountBucket::Bucket200Plus,
            }],
            poisson_observations: PoissonObservation {
                observed_p50_latency_ms: 30,
                observed_p95_latency_ms: 50,
                recommended_lambda_inv_ms: 48,
            },
            signature: "b".repeat(128),
        };
        store.record_local_delta(200, delta).unwrap();
    }

    // Session 2: Reload and verify persistence
    let reloaded = MultiTierMemoryStore::load_or_create("relay-node-gamma", db_path, 100, 30);
    assert_eq!(reloaded.active_knowledge_state().epoch, 200);

    let delta = reloaded
        .get_local_delta(200)
        .expect("Local delta must exist");
    assert_eq!(delta.epoch, 200);
    assert_eq!(delta.transport_observations.len(), 1);
}

#[test]
fn test_tier2_corrupt_file_graceful_recovery_and_tier3_fallback() {
    let tmp = NamedTempFile::new().unwrap();
    let db_path = tmp.path().to_path_buf();

    std::fs::write(&db_path, b"GARBAGE NON-JSON DATA").unwrap();

    let store = MultiTierMemoryStore::load_or_create("node-fallback", db_path, 100, 30);
    let state = store.active_knowledge_state();
    assert_eq!(state.epoch, 0);
    assert_eq!(
        state.poisson_parameters.recommended_lambda_inv_ms,
        TIER3_DEFAULT_POISSON_LAMBDA_INV_MS
    );
}

#[test]
fn test_privacy_schema_guardrails() {
    // Assert that Tier 1 and Tier 2 strictly operate on approved types
    let obs = TransportObservation {
        asn: 13335,
        transport_id: ZdilTransportId::Tls13,
        success_rate_dp: 0.99,
        sample_count_bucket: SampleCountBucket::Bucket50To200,
    };

    let json = serde_json::to_string(&obs).unwrap();
    // Guardrail: no field *name* identifies an IP, port, circuit, payload or
    // per-packet timestamp. Checked on parsed keys, not raw substrings —
    // "transport_id" legitimately contains the letters "port".
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    fn keys(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    out.push(k.clone());
                    keys(v, out);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| keys(v, out)),
            _ => {}
        }
    }
    let mut all = Vec::new();
    keys(&value, &mut all);
    for k in &all {
        // Coarse, bucketed values (e.g. the hourly `timestamp_bucket`) are
        // the approved aggregate form, not per-packet data.
        if k.ends_with("_bucket") {
            continue;
        }
        let parts: Vec<&str> = k.split('_').collect();
        for bad in [
            "ip",
            "port",
            "circuit",
            "payload",
            "timestamp",
            "addr",
            "sni",
            "domain",
        ] {
            assert!(!parts.contains(&bad), "forbidden field name `{k}`");
        }
    }
}
