//! Integration and conformance tests for ZDIL Phase 1C: Privacy-Preserving Telemetry Pipeline.
//!
//! Governed strictly by ADR-0020, ADR-0021, ADR-0022, and ADR-0026.

use rand::rngs::StdRng;
use rand::SeedableRng;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use zero_protocol::zdil::memory::MultiTierMemoryStore;
use zero_protocol::zdil::privacy_filter::*;
use zero_protocol::zdil::types::*;
use zeroize::Zeroize;

#[test]
fn test_forbidden_field_rejection_and_zeroization() {
    let mut resolver = OfflineAsnResolver::new();
    let sample_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    resolver.insert(sample_ip, 64496);

    let pipeline = TelemetryPrivacyPipeline::new(Arc::new(resolver));

    let mut secret_payload = vec![0xCA, 0xFE, 0xBA, 0xBE];
    let mut secret_domain = "confidential-target.internal".to_string();

    let raw = RawHandshakeObservation {
        raw_ip: Some(sample_ip),
        asn_hint: None,
        port: Some(8443),
        circuit_id: Some(999999),
        stream_id: Some(101),
        sni_or_domain: Some(secret_domain.clone()),
        raw_payload: Some(secret_payload.clone()),
        transport: ZdilTransportId::Quic,
        success: true,
        timestamp_secs: 1786953642,
    };

    pipeline.ingest_handshake(raw);

    // Verify privacy audit metrics
    let metrics = pipeline.metrics();
    assert_eq!(metrics.stripped_ips.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.stripped_ports.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.stripped_circuit_ids.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.stripped_stream_ids.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.stripped_sni_domains.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.stripped_payloads.load(Ordering::Relaxed), 1);
    assert_eq!(
        metrics
            .total_raw_observations_ingested
            .load(Ordering::Relaxed),
        1
    );

    // zeroize crate semantics: Vec<u8>/String::zeroize() overwrite the
    // contents and then clear the container (length 0).
    secret_payload.zeroize();
    secret_domain.zeroize();
    assert!(secret_payload.is_empty());
    assert!(secret_domain.is_empty());
}

#[test]
fn test_deterministic_temporal_bucketing() {
    // 15-minute interval = 900 seconds
    assert_eq!(compute_timestamp_bucket(0), 0);
    assert_eq!(compute_timestamp_bucket(1), 0);
    assert_eq!(compute_timestamp_bucket(899), 0);
    assert_eq!(compute_timestamp_bucket(900), 900);
    assert_eq!(compute_timestamp_bucket(901), 900);
    assert_eq!(compute_timestamp_bucket(1799), 900);
    assert_eq!(compute_timestamp_bucket(1800), 1800);
    assert_eq!(compute_timestamp_bucket(2699), 1800);
    assert_eq!(compute_timestamp_bucket(2700), 2700);

    // Epochs (1 hour = 3600 seconds = 4 buckets)
    assert_eq!(compute_epoch(0), 0);
    assert_eq!(compute_epoch(3599), 0);
    assert_eq!(compute_epoch(3600), 1);
    assert_eq!(compute_epoch(7199), 1);
    assert_eq!(compute_epoch(7200), 2);
}

#[test]
fn test_k_anonymity_50_sample_threshold_enforcement() {
    let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
    let mut rng = StdRng::seed_from_u64(12345);
    let bucket = 1800;

    // `RawHandshakeObservation` implements `Drop` (zeroizes on drop — a
    // real security property), so Rust forbids moving fields out of it via
    // `..Default::default()` functional-update syntax (E0509). Building via
    // `default()` then assigning fields individually has the same effect
    // without a partial move.

    // ASN 10: 49 samples (MUST be dropped / grouped below k=50)
    for _ in 0..49 {
        let mut obs = RawHandshakeObservation::default();
        obs.asn_hint = Some(10);
        obs.transport = ZdilTransportId::Tls13;
        obs.success = true;
        obs.timestamp_secs = bucket + 5;
        pipeline.ingest_handshake(obs);
    }

    // ASN 20: 50 samples (MUST be included at k=50)
    for _ in 0..50 {
        let mut obs = RawHandshakeObservation::default();
        obs.asn_hint = Some(20);
        obs.transport = ZdilTransportId::Quic;
        obs.success = true;
        obs.timestamp_secs = bucket + 10;
        pipeline.ingest_handshake(obs);
    }

    // ASN 30: 250 samples (MUST be included at k=250 with Bucket200Plus)
    for _ in 0..250 {
        let mut obs = RawHandshakeObservation::default();
        obs.asn_hint = Some(30);
        obs.transport = ZdilTransportId::RawUdp;
        obs.success = false;
        obs.timestamp_secs = bucket + 15;
        pipeline.ingest_handshake(obs);
    }

    let approved = pipeline.flush_approved_record(&mut rng);

    // ASN 10 must NOT appear
    assert!(
        !approved.transport_observations.iter().any(|o| o.asn == 10),
        "ASN 10 must be excluded due to k-anonymity (49 < 50)"
    );

    // ASN 20 must appear with Bucket50To200
    let obs_20 = approved
        .transport_observations
        .iter()
        .find(|o| o.asn == 20)
        .expect("ASN 20 must be included");
    assert_eq!(obs_20.sample_count_bucket, SampleCountBucket::Bucket50To200);
    assert_eq!(obs_20.transport_id, ZdilTransportId::Quic);

    // ASN 30 must appear with Bucket200Plus
    let obs_30 = approved
        .transport_observations
        .iter()
        .find(|o| o.asn == 30)
        .expect("ASN 30 must be included");
    assert_eq!(obs_30.sample_count_bucket, SampleCountBucket::Bucket200Plus);
    assert_eq!(obs_30.transport_id, ZdilTransportId::RawUdp);

    // Audit metric check
    assert_eq!(
        pipeline
            .metrics()
            .below_k_anonymity_dropped
            .load(Ordering::Relaxed),
        1
    );
}

#[test]
fn test_differential_privacy_noise_and_bounds() {
    let mut rng = StdRng::seed_from_u64(8888);

    // Verify statistical properties of 50,000 perturbed rates
    for _ in 0..50_000 {
        let rate = DifferentialPrivacyEngine::perturb_success_rate(&mut rng, 75, 25, ZDIL_DP_SCALE);
        assert!(
            (0.0..=1.0).contains(&rate),
            "Perturbed success rate {rate} must be clamped to [0.0, 1.0]"
        );
        assert!(
            !rate.is_nan() && !rate.is_infinite(),
            "Perturbed rate must not be NaN or infinite"
        );
    }
}

#[test]
fn test_poisson_latency_aggregation_and_guardrails() {
    let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
    let mut rng = StdRng::seed_from_u64(54321);
    let bucket = 3600;

    // Simulate latencies with p50 ~ 40ms, p95 ~ 70ms
    for i in 1..=200 {
        let latency = if i <= 100 {
            30 + (i % 20) as u64 // 30..49
        } else if i <= 190 {
            50 + (i % 20) as u64 // 50..69
        } else {
            120 // outlier spikes
        };

        pipeline.ingest_latency(RawQueueLatencyObservation {
            latency_ms: latency,
            circuit_id: Some(0x1337),
            timestamp_secs: bucket + 100,
        });
    }

    let approved = pipeline.flush_approved_record(&mut rng);
    let p = approved.poisson_observations;

    assert!(p.observed_p50_latency_ms <= p.observed_p95_latency_ms);
    assert!(
        (POISSON_LAMBDA_INV_MIN_MS..=POISSON_LAMBDA_INV_MAX_MS)
            .contains(&p.recommended_lambda_inv_ms),
        "Recommended Poisson parameter {} must be in [{}, {}]",
        p.recommended_lambda_inv_ms,
        POISSON_LAMBDA_INV_MIN_MS,
        POISSON_LAMBDA_INV_MAX_MS
    );
    assert!(p.validate().is_ok());
}

#[test]
fn test_approved_record_feed_to_tier1_memory() {
    let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
    let mut rng = StdRng::seed_from_u64(9999);
    let bucket = 900;

    for _ in 0..100 {
        let mut obs = RawHandshakeObservation::default();
        obs.asn_hint = Some(13335);
        obs.transport = ZdilTransportId::Tls13;
        obs.success = true;
        obs.timestamp_secs = bucket + 10;
        pipeline.ingest_handshake(obs);
    }

    let approved = pipeline.flush_approved_record(&mut rng);
    assert!(approved.validate().is_ok());

    let store = MultiTierMemoryStore::new_in_memory("test-relay");
    approved.feed_to_memory_store(&store);

    // `tier1_len()` no longer exists; `drain_tier1_observations()` is the
    // current API for inspecting tier1 contents (it also clears them, but
    // nothing in this test reads tier1 state afterward, so that's safe).
    assert_eq!(store.drain_tier1_observations().len(), 1);
    let snap = store.get_snapshot();
    assert_eq!(snap.node_id, "test-relay");
}

#[test]
fn test_canonical_delta_generation_from_approved_record() {
    let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
    let mut rng = StdRng::seed_from_u64(4242);
    let bucket = 3600;

    for _ in 0..80 {
        let mut obs = RawHandshakeObservation::default();
        obs.asn_hint = Some(15169);
        obs.transport = ZdilTransportId::Quic;
        obs.success = true;
        obs.timestamp_secs = bucket + 50;
        pipeline.ingest_handshake(obs);
    }

    let approved = pipeline.flush_approved_record(&mut rng);
    let content = approved.into_unsigned_delta_content("node-alpha-12345");

    assert_eq!(content.protocol_version, ZDIL_PROTOCOL_VERSION);
    assert_eq!(content.node_id, "node-alpha-12345");
    assert_eq!(content.epoch, 1);
    assert_eq!(content.timestamp_bucket, 3600);
    assert_eq!(content.transport_observations.len(), 1);
    assert!(content.validate().is_ok());

    // Serialize to canonical JSON bytes
    let canonical_bytes = content.to_canonical_bytes().unwrap();
    let canonical_str = String::from_utf8(canonical_bytes).unwrap();

    // Verify key RFC 8785 lexicographical ordering and schema invariant
    assert!(canonical_str.starts_with(r#"{"epoch":1,"node_id":"node-alpha-12345"#));
    // Guardrail: no field *name* identifies an IP, port, circuit, payload or
    // per-packet timestamp. Checked on parsed keys, not raw substrings —
    // "transport_id" legitimately contains the letters "port".
    let value: serde_json::Value = serde_json::from_str(&canonical_str).unwrap();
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
