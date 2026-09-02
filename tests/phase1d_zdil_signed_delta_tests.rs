//! Integration and conformance tests for ZDIL Phase 1D: Signed Knowledge Delta Pipeline.
//!
//! Governed strictly by ADR-0020, ADR-0021, ADR-0022, and ADR-0026.

use rand::rngs::StdRng;
use rand::SeedableRng;
use serde_json_canonicalizer::to_vec;

use zero_protocol::crypto::{
    ml_dsa65_generate_keypair, ml_dsa65_sign, ml_dsa65_signing_key_from_seed, ml_dsa65_verify,
    MLDSA65_PK_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
};
use zero_protocol::zdil::delta::*;
use zero_protocol::zdil::privacy_filter::*;
use zero_protocol::zdil::types::*;

#[test]
fn test_canonicalization_byte_for_byte_vector() {
    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: "04a1f93b8e72".to_string(),
        epoch: 14028,
        timestamp_bucket: 1786953600,
        transport_observations: vec![
            TransportObservation {
                asn: 13335,
                transport_id: ZdilTransportId::Quic,
                success_rate_dp: 0.88,
                sample_count_bucket: SampleCountBucket::Bucket50To200,
            },
            TransportObservation {
                asn: 13335,
                transport_id: ZdilTransportId::Tls13,
                success_rate_dp: 0.99,
                sample_count_bucket: SampleCountBucket::Bucket200Plus,
            },
        ],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 38,
            observed_p95_latency_ms: 62,
            recommended_lambda_inv_ms: 42,
        },
    };

    let canonical_bytes = content
        .to_canonical_bytes()
        .expect("canonicalization failed");
    let canonical_str = String::from_utf8(canonical_bytes.clone()).expect("valid utf-8");

    let expected_str = r#"{"epoch":14028,"node_id":"04a1f93b8e72","poisson_observations":{"observed_p50_latency_ms":38,"observed_p95_latency_ms":62,"recommended_lambda_inv_ms":42},"protocol_version":"3.0.0","timestamp_bucket":1786953600,"transport_observations":[{"asn":13335,"sample_count_bucket":"50_to_200","success_rate_dp":0.88,"transport_id":"quic"},{"asn":13335,"sample_count_bucket":"200_plus","success_rate_dp":0.99,"transport_id":"tls13"}]}"#;

    assert_eq!(canonical_str, expected_str);
    assert_eq!(canonical_bytes, expected_str.as_bytes());
}

#[test]
fn test_knowledge_delta_signing_from_approved_telemetry() {
    let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
    let mut rng = StdRng::seed_from_u64(98765);
    let bucket = 1786953600; // Epoch 496376

    // Ingest 60 QUIC samples for ASN 13335
    for _ in 0..60 {
        pipeline.ingest_handshake(RawHandshakeObservation {
            raw_ip: None,
            asn_hint: Some(13335),
            port: None,
            circuit_id: None,
            stream_id: None,
            sni_or_domain: None,
            raw_payload: None,
            transport: ZdilTransportId::Quic,
            success: true,
            timestamp_secs: bucket + 10,
        });
    }

    // Ingest latency samples
    for i in 0..60 {
        pipeline.ingest_latency(RawQueueLatencyObservation {
            latency_ms: 40 + (i % 10),
            circuit_id: Some(1234),
            timestamp_secs: bucket + 20,
        });
    }

    let approved = pipeline.flush_approved_record(&mut rng);
    assert!(approved.validate().is_ok());

    let kp = ml_dsa65_generate_keypair();
    let node_id = "node-alpha-777";

    let delta = KnowledgeDeltaSigner::sign_approved_telemetry(&approved, node_id, &kp.seed)
        .expect("signing must succeed");

    assert_eq!(delta.protocol_version, ZDIL_PROTOCOL_VERSION);
    assert_eq!(delta.node_id, node_id);
    assert_eq!(delta.timestamp_bucket, bucket);
    assert_eq!(delta.epoch, compute_epoch(bucket));
    assert_eq!(delta.signature.len(), MLDSA65_SIG_LEN * 2); // Hex encoded 3309 bytes

    // Direct cryptographic check
    KnowledgeDeltaVerifier::verify_signature_only(&delta, &kp.verifying_key)
        .expect("signature must verify");
}

#[test]
fn test_full_admission_and_verification_pipeline() {
    let kp = ml_dsa65_generate_keypair();
    let node_id = "node-04a1f93b8e";
    let bucket = 1786953600;
    let epoch = compute_epoch(bucket);

    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: node_id.to_string(),
        epoch,
        timestamp_bucket: bucket,
        transport_observations: vec![TransportObservation {
            asn: 15169,
            transport_id: ZdilTransportId::Tls13,
            success_rate_dp: 0.95,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        }],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 30,
            observed_p95_latency_ms: 55,
            recommended_lambda_inv_ms: 35,
        },
    };

    let delta =
        KnowledgeDeltaSigner::sign_content(&content, &kp.seed).expect("signing must succeed");

    let mut registry = InMemoryNodeRegistry::new();
    registry.register_node(node_id, kp.verifying_key.clone());

    let mut anti_replay = DeltaReplayTracker::new();

    // Verify and admit
    KnowledgeDeltaVerifier::verify_and_admit(&delta, &registry, &mut anti_replay, epoch, 1)
        .expect("delta must be admitted");

    // Verify replay rejection in same epoch
    let replay_err =
        KnowledgeDeltaVerifier::verify_and_admit(&delta, &registry, &mut anti_replay, epoch, 1);
    assert_eq!(
        replay_err,
        Err(DeltaError::ReplayedSubmission {
            node_id: node_id.to_string(),
            epoch,
        })
    );
}

#[test]
fn test_tampered_content_rejection() {
    let kp = ml_dsa65_generate_keypair();
    let node_id = "node-tamper-target";
    let bucket = 3600;
    let epoch = 1;

    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: node_id.to_string(),
        epoch,
        timestamp_bucket: bucket,
        transport_observations: vec![TransportObservation {
            asn: 13335,
            transport_id: ZdilTransportId::Quic,
            success_rate_dp: 0.90,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        }],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 40,
            observed_p95_latency_ms: 60,
            recommended_lambda_inv_ms: 45,
        },
    };

    let delta = KnowledgeDeltaSigner::sign_content(&content, &kp.seed).unwrap();

    // 1. Tamper success rate
    let mut tampered_1 = delta.clone();
    tampered_1.transport_observations[0].success_rate_dp = 0.50;
    assert_eq!(
        KnowledgeDeltaVerifier::verify_signature_only(&tampered_1, &kp.verifying_key),
        Err(DeltaError::InvalidSignature)
    );

    // 2. Tamper recommended lambda
    let mut tampered_2 = delta.clone();
    tampered_2.poisson_observations.recommended_lambda_inv_ms = 46;
    assert_eq!(
        KnowledgeDeltaVerifier::verify_signature_only(&tampered_2, &kp.verifying_key),
        Err(DeltaError::InvalidSignature)
    );

    // 3. Tamper node_id
    let mut tampered_3 = delta.clone();
    tampered_3.node_id = "node-tamper-target-evil".to_string();
    assert_eq!(
        KnowledgeDeltaVerifier::verify_signature_only(&tampered_3, &kp.verifying_key),
        Err(DeltaError::InvalidSignature)
    );

    // 4. Tamper transport_id
    let mut tampered_4 = delta.clone();
    tampered_4.transport_observations[0].transport_id = ZdilTransportId::RawUdp;
    assert_eq!(
        KnowledgeDeltaVerifier::verify_signature_only(&tampered_4, &kp.verifying_key),
        Err(DeltaError::InvalidSignature)
    );
}

#[test]
fn test_tampered_signature_rejection() {
    let kp = ml_dsa65_generate_keypair();
    let node_id = "node-sig-tamper";
    let bucket = 7200;
    let epoch = 2;

    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: node_id.to_string(),
        epoch,
        timestamp_bucket: bucket,
        transport_observations: vec![],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 20,
            observed_p95_latency_ms: 30,
            recommended_lambda_inv_ms: 25,
        },
    };

    let delta = KnowledgeDeltaSigner::sign_content(&content, &kp.seed).unwrap();

    // 1. Bit flip in hex signature
    let mut sig_chars: Vec<char> = delta.signature.chars().collect();
    sig_chars[10] = if sig_chars[10] == 'a' { 'b' } else { 'a' };
    let mut tampered_sig = delta.clone();
    tampered_sig.signature = sig_chars.into_iter().collect();

    assert_eq!(
        KnowledgeDeltaVerifier::verify_signature_only(&tampered_sig, &kp.verifying_key),
        Err(DeltaError::InvalidSignature)
    );

    // 2. Truncated signature
    let mut truncated_sig = delta.clone();
    truncated_sig.signature = delta.signature[..100].to_string();
    assert!(matches!(
        KnowledgeDeltaVerifier::verify_signature_only(&truncated_sig, &kp.verifying_key),
        Err(DeltaError::InvalidSignatureLength { .. })
    ));

    // 3. Non-hex characters in signature
    let mut invalid_hex = delta.clone();
    invalid_hex.signature = format!("{}ZZZZ", &delta.signature[..delta.signature.len() - 4]);
    assert!(matches!(
        KnowledgeDeltaVerifier::verify_signature_only(&invalid_hex, &kp.verifying_key),
        Err(DeltaError::InvalidSignatureHex(_))
    ));
}

#[test]
fn test_wrong_node_key_rejection() {
    let kp1 = ml_dsa65_generate_keypair();
    let kp2 = ml_dsa65_generate_keypair();

    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: "node-legit".to_string(),
        epoch: 1,
        timestamp_bucket: 3600,
        transport_observations: vec![],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 25,
            observed_p95_latency_ms: 40,
            recommended_lambda_inv_ms: 30,
        },
    };

    let delta = KnowledgeDeltaSigner::sign_content(&content, &kp1.seed).unwrap();

    // Verify against kp2 verifying key
    assert_eq!(
        KnowledgeDeltaVerifier::verify_signature_only(&delta, &kp2.verifying_key),
        Err(DeltaError::InvalidSignature)
    );
}

#[test]
fn test_unauthorized_node_rejection() {
    let kp = ml_dsa65_generate_keypair();
    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: "node-unauthorized".to_string(),
        epoch: 1,
        timestamp_bucket: 3600,
        transport_observations: vec![],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 25,
            observed_p95_latency_ms: 40,
            recommended_lambda_inv_ms: 30,
        },
    };

    let delta = KnowledgeDeltaSigner::sign_content(&content, &kp.seed).unwrap();
    let registry = InMemoryNodeRegistry::new(); // Empty registry
    let mut tracker = DeltaReplayTracker::new();

    let err = KnowledgeDeltaVerifier::verify_and_admit(&delta, &registry, &mut tracker, 1, 1);
    assert_eq!(
        err,
        Err(DeltaError::UnauthorizedNode(
            "node-unauthorized".to_string()
        ))
    );
}

#[test]
fn test_stale_and_future_epoch_rejection() {
    let kp = ml_dsa65_generate_keypair();
    let node_id = "node-stale-test";
    let mut registry = InMemoryNodeRegistry::new();
    registry.register_node(node_id, kp.verifying_key.clone());

    // Current epoch = 100, max_drift = 1 (valid epochs: 99, 100, 101)

    // Stale: epoch 90
    let stale_bucket = 90 * 3600;
    let stale_content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: node_id.to_string(),
        epoch: 90,
        timestamp_bucket: stale_bucket,
        transport_observations: vec![],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 25,
            observed_p95_latency_ms: 40,
            recommended_lambda_inv_ms: 30,
        },
    };
    let stale_delta = KnowledgeDeltaSigner::sign_content(&stale_content, &kp.seed).unwrap();
    let mut tracker = DeltaReplayTracker::new();
    let stale_err =
        KnowledgeDeltaVerifier::verify_and_admit(&stale_delta, &registry, &mut tracker, 100, 1);
    assert_eq!(
        stale_err,
        Err(DeltaError::StaleEpoch {
            delta_epoch: 90,
            current_epoch: 100,
        })
    );

    // Future: epoch 110
    let future_bucket = 110 * 3600;
    let future_content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: node_id.to_string(),
        epoch: 110,
        timestamp_bucket: future_bucket,
        transport_observations: vec![],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 25,
            observed_p95_latency_ms: 40,
            recommended_lambda_inv_ms: 30,
        },
    };
    let future_delta = KnowledgeDeltaSigner::sign_content(&future_content, &kp.seed).unwrap();
    let future_err =
        KnowledgeDeltaVerifier::verify_and_admit(&future_delta, &registry, &mut tracker, 100, 1);
    assert_eq!(
        future_err,
        Err(DeltaError::FutureEpoch {
            delta_epoch: 110,
            current_epoch: 100,
        })
    );
}

#[test]
fn test_unaligned_timestamp_bucket_rejection() {
    let kp = ml_dsa65_generate_keypair();
    let unaligned_bucket = 3600 + 123; // Not multiple of 900
    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: "node-unaligned".to_string(),
        epoch: 1,
        timestamp_bucket: unaligned_bucket,
        transport_observations: vec![],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 25,
            observed_p95_latency_ms: 40,
            recommended_lambda_inv_ms: 30,
        },
    };

    let sign_err = KnowledgeDeltaSigner::sign_content(&content, &kp.seed);
    assert_eq!(
        sign_err,
        Err(DeltaError::UnalignedTimestampBucket(unaligned_bucket))
    );
}

#[test]
fn test_anti_replay_tracker_pruning() {
    let mut tracker = DeltaReplayTracker::new();

    assert!(tracker.check_and_record("node-1", 10).is_ok());
    assert!(tracker.check_and_record("node-2", 10).is_ok());
    assert!(tracker.check_and_record("node-1", 11).is_ok());
    assert_eq!(tracker.len(), 3);

    // Duplicate check
    assert_eq!(
        tracker.check_and_record("node-1", 10),
        Err(DeltaError::ReplayedSubmission {
            node_id: "node-1".to_string(),
            epoch: 10,
        })
    );

    // Prune epochs < 11
    tracker.prune_older_than(11);
    assert_eq!(tracker.len(), 1);
    assert!(!tracker.has_submitted("node-1", 10));
    assert!(tracker.has_submitted("node-1", 11));
}

#[test]
fn test_independent_recomputed_vector_verification() {
    // Deterministic fixed seed (32 bytes)
    let fixed_seed: [u8; MLDSA65_SEED_LEN] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32,
        0x10, 0x55, 0xAA, 0x55, 0xAA, 0x33, 0xCC, 0x33, 0xCC, 0x0F, 0xF0, 0x0F, 0xF0, 0xA5, 0x5A,
        0xA5, 0x5A,
    ];

    let sk = ml_dsa65_signing_key_from_seed(&fixed_seed);
    use ml_dsa::Keypair;
    let vk_bytes = sk.verifying_key().encode().as_slice().to_vec();
    assert_eq!(vk_bytes.len(), MLDSA65_PK_LEN);

    let content = KnowledgeDeltaContent {
        protocol_version: "3.0.0".to_string(),
        node_id: "deterministic-vector-node".to_string(),
        epoch: 1000,
        timestamp_bucket: 3600000,
        transport_observations: vec![TransportObservation {
            asn: 13335,
            transport_id: ZdilTransportId::Quic,
            success_rate_dp: 0.92,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        }],
        poisson_observations: PoissonObservation {
            observed_p50_latency_ms: 35,
            observed_p95_latency_ms: 55,
            recommended_lambda_inv_ms: 40,
        },
    };

    // 1. Independently compute canonical JSON bytes outside signing pipeline
    let direct_canonical_bytes = to_vec(&content).expect("canonicalization failed");
    let canonical_str = String::from_utf8(direct_canonical_bytes.clone()).unwrap();

    let expected_canonical_str = r#"{"epoch":1000,"node_id":"deterministic-vector-node","poisson_observations":{"observed_p50_latency_ms":35,"observed_p95_latency_ms":55,"recommended_lambda_inv_ms":40},"protocol_version":"3.0.0","timestamp_bucket":3600000,"transport_observations":[{"asn":13335,"sample_count_bucket":"50_to_200","success_rate_dp":0.92,"transport_id":"quic"}]}"#;
    assert_eq!(canonical_str, expected_canonical_str);

    // 2. Independently sign canonical bytes using ml_dsa65_sign
    let independent_sig = ml_dsa65_sign(&fixed_seed, &direct_canonical_bytes).unwrap();
    assert_eq!(independent_sig.len(), MLDSA65_SIG_LEN);

    // 3. Construct KnowledgeDelta using signer pipeline and compare
    let delta = KnowledgeDeltaSigner::sign_content(&content, &fixed_seed).unwrap();

    assert_eq!(delta.signature, hex::encode(&independent_sig));

    // 4. Verify using KnowledgeDeltaVerifier
    KnowledgeDeltaVerifier::verify_signature_only(&delta, &vk_bytes)
        .expect("independent verification must succeed");
}
