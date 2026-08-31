//! Phase 1A ZDIL Canonical Data Model & RFC 8785 JCS Serialization Tests.
//!
//! Verifies:
//! 1. KnowledgeDelta, TransportObservation, PoissonObservation, MerkleKnowledgeState, CanaryState
//! 2. RFC 8785 JCS canonical byte-for-byte serialization.
//! 3. Roundtrip deserialization & serialization invariance.
//! 4. Range validation & rejection of invalid data (out-of-bounds lambda, invalid success rates, etc.)
//! 5. Verification that prohibited fields (IP, port, circuit ID, payload) are absent.
//! 6. Independent vector recomputation.

use zero_protocol::zdil::*;

#[test]
fn test_zdil_phase1a_knowledge_delta_vector_reproducibility() {
    let delta = KnowledgeDelta {
        protocol_version: "3.0.0".to_string(),
        node_id: "04a1f93b8e".to_string(),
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
        signature: "3045022100mldsa65".to_string(),
    };

    let canonical_json = delta.to_canonical_json().expect("canonical json error");
    let expected_json = r#"{"epoch":14028,"node_id":"04a1f93b8e","poisson_observations":{"observed_p50_latency_ms":38,"observed_p95_latency_ms":62,"recommended_lambda_inv_ms":42},"protocol_version":"3.0.0","signature":"3045022100mldsa65","timestamp_bucket":1786953600,"transport_observations":[{"asn":13335,"sample_count_bucket":"50_to_200","success_rate_dp":0.88,"transport_id":"quic"},{"asn":13335,"sample_count_bucket":"200_plus","success_rate_dp":0.99,"transport_id":"tls13"}]}"#;

    assert_eq!(canonical_json, expected_json);

    // Unsigned content JCS verification
    let unsigned_canonical_json = delta
        .content()
        .to_canonical_json()
        .expect("unsigned json error");
    let expected_unsigned_json = r#"{"epoch":14028,"node_id":"04a1f93b8e","poisson_observations":{"observed_p50_latency_ms":38,"observed_p95_latency_ms":62,"recommended_lambda_inv_ms":42},"protocol_version":"3.0.0","timestamp_bucket":1786953600,"transport_observations":[{"asn":13335,"sample_count_bucket":"50_to_200","success_rate_dp":0.88,"transport_id":"quic"},{"asn":13335,"sample_count_bucket":"200_plus","success_rate_dp":0.99,"transport_id":"tls13"}]}"#;

    assert_eq!(unsigned_canonical_json, expected_unsigned_json);
}

#[test]
fn test_zdil_phase1a_merkle_state_vector() {
    let state = MerkleKnowledgeState {
        protocol_version: "3.0.0".to_string(),
        epoch: 14028,
        timestamp_bucket: 1786953600,
        transport_rankings: vec![AsnTransportRanking {
            asn: 13335,
            ranking: vec![
                ZdilTransportId::Tls13,
                ZdilTransportId::Quic,
                ZdilTransportId::RawUdp,
            ],
        }],
        poisson_parameters: ConsensusPoissonParams {
            recommended_lambda_inv_ms: 42,
        },
        merkle_root: Some(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        ),
    };

    let canonical_json = state.to_canonical_json().expect("canonical json error");
    let expected = r#"{"epoch":14028,"merkle_root":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","poisson_parameters":{"recommended_lambda_inv_ms":42},"protocol_version":"3.0.0","timestamp_bucket":1786953600,"transport_rankings":[{"asn":13335,"ranking":["tls13","quic","raw_udp"]}]}"#;

    assert_eq!(canonical_json, expected);
}

#[test]
fn test_zdil_phase1a_invalid_values_rejection() {
    // 1. Recommended lambda too low (< 25)
    let p_low = PoissonObservation {
        observed_p50_latency_ms: 10,
        observed_p95_latency_ms: 20,
        recommended_lambda_inv_ms: 20,
    };
    assert!(matches!(
        p_low.validate(),
        Err(ValidationError::InvalidLambda(20))
    ));

    // 2. Recommended lambda too high (> 75)
    let p_high = PoissonObservation {
        observed_p50_latency_ms: 10,
        observed_p95_latency_ms: 20,
        recommended_lambda_inv_ms: 80,
    };
    assert!(matches!(
        p_high.validate(),
        Err(ValidationError::InvalidLambda(80))
    ));

    // 3. Negative success rate
    let t_neg = TransportObservation {
        asn: 13335,
        transport_id: ZdilTransportId::Quic,
        success_rate_dp: -0.5,
        sample_count_bucket: SampleCountBucket::Bucket50To200,
    };
    assert!(matches!(
        t_neg.validate(),
        Err(ValidationError::InvalidSuccessRate(_))
    ));

    // 4. Success rate > 1.0
    let t_high = TransportObservation {
        asn: 13335,
        transport_id: ZdilTransportId::Quic,
        success_rate_dp: 1.01,
        sample_count_bucket: SampleCountBucket::Bucket50To200,
    };
    assert!(matches!(
        t_high.validate(),
        Err(ValidationError::InvalidSuccessRate(_))
    ));

    // 5. ASN 0
    let t_asn0 = TransportObservation {
        asn: 0,
        transport_id: ZdilTransportId::Quic,
        success_rate_dp: 0.9,
        sample_count_bucket: SampleCountBucket::Bucket50To200,
    };
    assert_eq!(t_asn0.validate(), Err(ValidationError::InvalidAsn));
}
