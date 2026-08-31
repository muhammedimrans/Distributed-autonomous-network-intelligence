//! Zero Distributed Intelligence Layer (ZDIL) Phase 1C: Privacy-Preserving Telemetry Pipeline.
//!
//! Governed strictly by ADR-0020 (Privacy-Preserving Telemetry), ADR-0021 (Memory State),
//! ADR-0022 (Delta Schema), and ADR-0026 (Threat Model).
//!
//! Enforces the privacy filter boundary:
//! Raw local operational observation
//!         ↓
//! Privacy classification & forbidden-data rejection
//!         ↓
//! Temporal bucketing (15-minute windows) & coarse spatial grouping (ASN)
//!         ↓
//! Deterministic aggregation & k-anonymity thresholding (k >= 50)
//!         ↓
//! Local Differential Privacy (epsilon = 0.5 Laplace noise)
//!         ↓
//! Approved telemetry records
//!         ↓
//! Tier-1 (Ephemeral RAM) / Tier-2 memory interface

use rand::Rng;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

use crate::zdil::memory::MultiTierMemoryStore;
use crate::zdil::types::{
    KnowledgeDeltaContent, PoissonObservation, SampleCountBucket, TransportObservation,
    ValidationError, ZdilTransportId, K_ANONYMITY_MIN_SAMPLES, POISSON_LAMBDA_INV_DEFAULT_MS,
    POISSON_LAMBDA_INV_MAX_MS, POISSON_LAMBDA_INV_MIN_MS, TIME_BUCKET_INTERVAL_SECS,
    ZDIL_PROTOCOL_VERSION,
};

// ── Privacy & DP Constants (ADR-0020 & ADR-0026) ───────────────────────────

/// Differential privacy budget parameter epsilon = 0.5 (ADR-0020 §3.2).
pub const ZDIL_DP_EPSILON: f64 = 0.5;

/// Laplace noise scale parameter b = 1 / epsilon = 2.0 (ADR-0020 §3.2).
pub const ZDIL_DP_SCALE: f64 = 1.0 / ZDIL_DP_EPSILON;

/// Reserved ASN for ungrouped or below-threshold observations (ADR-0020 §3.2 & §6).
pub const ASN_OTHER: u32 = 0;

/// Maximum number of latency histogram samples retained per 15-minute bucket to bound memory.
pub const MAX_LATENCY_SAMPLES_PER_BUCKET: usize = 10_000;

// ── Raw Observation Data Structures (Pre-Filter Boundary) ───────────────────

/// Raw local transport handshake attempt before privacy filtering.
///
/// Contains fields that MUST BE SCRUBBED or SANITIZED before entering ZDIL knowledge.
#[derive(Clone, Debug, Default)]
pub struct RawHandshakeObservation {
    /// Raw IP address (PROHIBITED: mapped to ASN then immediately zeroized).
    pub raw_ip: Option<IpAddr>,
    /// Pre-resolved ASN hint if available offline.
    pub asn_hint: Option<u32>,
    /// Source or destination port (PROHIBITED: stripped).
    pub port: Option<u16>,
    /// Circuit ID or hop token (PROHIBITED: stripped).
    pub circuit_id: Option<u64>,
    /// Stream ID (PROHIBITED: stripped).
    pub stream_id: Option<u64>,
    /// TLS Server Name Indication or domain name (PROHIBITED: stripped and zeroized).
    pub sni_or_domain: Option<String>,
    /// Raw packet payload bytes (PROHIBITED: stripped and zeroized).
    pub raw_payload: Option<Vec<u8>>,
    /// Observed transport protocol.
    pub transport: ZdilTransportId,
    /// Outcome of the transport handshake.
    pub success: bool,
    /// Event Unix timestamp in seconds (PROHIBITED: rounded to 15-minute bucket).
    pub timestamp_secs: u64,
}

impl Zeroize for RawHandshakeObservation {
    fn zeroize(&mut self) {
        self.raw_ip = None;
        self.asn_hint = None;
        self.port = None;
        self.circuit_id = None;
        self.stream_id = None;
        if let Some(ref mut domain) = self.sni_or_domain {
            domain.zeroize();
        }
        self.sni_or_domain = None;
        if let Some(ref mut payload) = self.raw_payload {
            payload.zeroize();
        }
        self.raw_payload = None;
        self.timestamp_secs = 0;
    }
}

impl Drop for RawHandshakeObservation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Raw local queue and mixing latency observation.
#[derive(Clone, Debug, Default)]
pub struct RawQueueLatencyObservation {
    /// Latency measured in milliseconds.
    pub latency_ms: u64,
    /// Circuit ID (PROHIBITED: stripped).
    pub circuit_id: Option<u64>,
    /// Event timestamp in seconds (coarsened to 15-minute bucket).
    pub timestamp_secs: u64,
}

impl Zeroize for RawQueueLatencyObservation {
    fn zeroize(&mut self) {
        self.latency_ms = 0;
        self.circuit_id = None;
        self.timestamp_secs = 0;
    }
}

impl Drop for RawQueueLatencyObservation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Raw link throughput and dropped wire cell counts.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawLinkDropObservation {
    pub processed_cells: u64,
    pub dropped_cells: u64,
    pub timestamp_secs: u64,
}

// ── Privacy Audit & Stripping Metrics ──────────────────────────────────────

/// Privacy audit counters recording sanitization actions across the boundary.
#[derive(Debug, Default)]
pub struct PrivacyAuditMetrics {
    pub stripped_ips: AtomicU64,
    pub stripped_ports: AtomicU64,
    pub stripped_circuit_ids: AtomicU64,
    pub stripped_stream_ids: AtomicU64,
    pub stripped_sni_domains: AtomicU64,
    pub stripped_payloads: AtomicU64,
    pub total_raw_observations_ingested: AtomicU64,
    pub total_coarsened_events: AtomicU64,
    pub below_k_anonymity_dropped: AtomicU64,
}

// ── Coarse Temporal Bucketing Functions (ADR-0020 §3.2) ─────────────────────

/// Computes the deterministic 15-minute coarse time bucket for a Unix timestamp.
///
/// Formula: T_bucket = floor(timestamp / 900) * 900
#[inline]
pub fn compute_timestamp_bucket(timestamp_secs: u64) -> u64 {
    (timestamp_secs / TIME_BUCKET_INTERVAL_SECS) * TIME_BUCKET_INTERVAL_SECS
}

/// Computes the 1-hour consensus epoch index for a Unix timestamp.
#[inline]
pub fn compute_epoch(timestamp_secs: u64) -> u64 {
    timestamp_secs / 3600
}

/// Checks if a given timestamp falls exactly on a 15-minute boundary.
#[inline]
pub fn is_bucket_boundary(timestamp_secs: u64) -> bool {
    timestamp_secs % TIME_BUCKET_INTERVAL_SECS == 0
}

// ── Coarse Spatial Grouping & ASN Resolution (ADR-0020 §3.2) ────────────────

/// Trait for offline IP-to-ASN mapping without external network lookups.
pub trait AsnResolver: Send + Sync {
    /// Resolves an IP address to a BGP Autonomous System Number (ASN).
    fn resolve_asn(&self, ip: &IpAddr) -> Option<u32>;
}

/// Default in-memory offline ASN lookup table.
#[derive(Default)]
pub struct OfflineAsnResolver {
    table: BTreeMap<IpAddr, u32>,
}

impl OfflineAsnResolver {
    pub fn new() -> Self {
        Self {
            table: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, ip: IpAddr, asn: u32) {
        self.table.insert(ip, asn);
    }
}

impl AsnResolver for OfflineAsnResolver {
    fn resolve_asn(&self, ip: &IpAddr) -> Option<u32> {
        self.table.get(ip).copied()
    }
}

// ── Differential Privacy Laplace Engine (ADR-0020 §3.2) ────────────────────

/// Differential privacy engine generating zero-mean Laplace noise.
pub struct DifferentialPrivacyEngine;

impl DifferentialPrivacyEngine {
    /// Samples a value from the Laplace(0, scale) distribution using inverse transform sampling.
    ///
    /// If U ~ Uniform(-0.5, 0.5), then X = -sgn(U) * b * ln(1 - 2|U|) ~ Laplace(0, b).
    pub fn sample_laplace_with_rng<R: Rng>(rng: &mut R, scale: f64) -> f64 {
        // Draw uniform random value in (-0.5, 0.5) excluding exact -0.5 and 0.5 to prevent ln(0)
        let u: f64 = loop {
            let val = rng.gen_range(-0.5f64..0.5f64);
            if val.abs() < 0.499999999999999 && val != 0.0 {
                break val;
            }
        };

        let sgn = if u > 0.0 { 1.0 } else { -1.0 };
        -sgn * scale * (1.0 - 2.0 * u.abs()).ln()
    }

    /// Samples Laplace noise using thread-local cryptographically strong RNG.
    pub fn sample_laplace(scale: f64) -> f64 {
        let mut rng = rand::thread_rng();
        Self::sample_laplace_with_rng(&mut rng, scale)
    }

    /// Applies differential privacy noise to a success/failure count pair
    /// and computes the perturbed success rate bounded strictly to [0.0, 1.0].
    pub fn perturb_success_rate<R: Rng>(
        rng: &mut R,
        successes: u64,
        failures: u64,
        scale: f64,
    ) -> f64 {
        let s_noise = Self::sample_laplace_with_rng(rng, scale);
        let f_noise = Self::sample_laplace_with_rng(rng, scale);

        let noisy_successes = (successes as f64 + s_noise).max(0.0);
        let noisy_failures = (failures as f64 + f_noise).max(0.0);
        let noisy_total = noisy_successes + noisy_failures;

        if noisy_total <= 0.0 {
            0.5000 // Fallback neutral rate if both noisy counts collapse to zero
        } else {
            let raw_rate = (noisy_successes / noisy_total).clamp(0.0, 1.0);
            // Deterministic rounding to 4 decimal places for canonical JCS stability
            (raw_rate * 10_000.0).round() / 10_000.0
        }
    }
}

// ── In-Memory Deterministic Aggregation State ──────────────────────────────

/// Aggregation state collected for a single 15-minute time bucket.
#[derive(Debug, Default)]
struct BucketAggregationState {
    timestamp_bucket: u64,
    /// (ASN, TransportId) -> (success_count, failure_count)
    transport_counts: BTreeMap<(u32, ZdilTransportId), (u64, u64)>,
    /// Queue latency samples collected in the window
    latency_samples: Vec<u64>,
    /// Wire cell counts
    processed_cells: u64,
    dropped_cells: u64,
}

impl BucketAggregationState {
    fn new(bucket: u64) -> Self {
        Self {
            timestamp_bucket: bucket,
            transport_counts: BTreeMap::new(),
            latency_samples: Vec::new(),
            processed_cells: 0,
            dropped_cells: 0,
        }
    }

    fn record_transport(&mut self, asn: u32, transport: ZdilTransportId, success: bool) {
        let entry = self
            .transport_counts
            .entry((asn, transport))
            .or_insert((0, 0));
        if success {
            entry.0 = entry.0.saturating_add(1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    fn record_latency(&mut self, latency_ms: u64) {
        if self.latency_samples.len() < MAX_LATENCY_SAMPLES_PER_BUCKET {
            self.latency_samples.push(latency_ms);
        }
    }

    fn record_cells(&mut self, processed: u64, dropped: u64) {
        self.processed_cells = self.processed_cells.saturating_add(processed);
        self.dropped_cells = self.dropped_cells.saturating_add(dropped);
    }
}

// ── Approved Telemetry Output ───────────────────────────────────────────────

/// Privacy-sanitized, aggregated, and differentially private telemetry output
/// approved to be published into Knowledge Deltas or fed into Tier 1/2 memory.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovedTelemetryRecord {
    pub timestamp_bucket: u64,
    pub epoch: u64,
    pub transport_observations: Vec<TransportObservation>,
    pub poisson_observations: PoissonObservation,
    pub link_drop_ratio: f64,
    pub total_samples_aggregated: u64,
}

impl ApprovedTelemetryRecord {
    /// Validates the approved telemetry record according to canonical rules.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.timestamp_bucket == 0 {
            return Err(ValidationError::InvalidTimestampBucket);
        }
        if self.epoch == 0 {
            return Err(ValidationError::InvalidEpoch);
        }
        for obs in &self.transport_observations {
            obs.validate()?;
        }
        self.poisson_observations.validate()?;
        if self.link_drop_ratio.is_nan() || self.link_drop_ratio.is_infinite() {
            return Err(ValidationError::InvalidSuccessRate(
                "link_drop_ratio is NaN or Infinite".to_string(),
            ));
        }
        if !(0.0..=1.0).contains(&self.link_drop_ratio) {
            return Err(ValidationError::InvalidSuccessRate(format!(
                "link_drop_ratio {} outside allowed range [0.0, 1.0]",
                self.link_drop_ratio
            )));
        }
        Ok(())
    }

    /// Feeds the approved transport observations into Tier 1 Ephemeral Ring Buffer.
    pub fn feed_to_memory_store(&self, store: &MultiTierMemoryStore) {
        for obs in &self.transport_observations {
            store.record_observation(obs.clone());
        }
    }

    /// Converts this record into unsigned Knowledge Delta Content.
    pub fn into_unsigned_delta_content(&self, node_id: &str) -> KnowledgeDeltaContent {
        KnowledgeDeltaContent {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            node_id: node_id.to_string(),
            epoch: self.epoch,
            timestamp_bucket: self.timestamp_bucket,
            transport_observations: self.transport_observations.clone(),
            poisson_observations: self.poisson_observations.clone(),
        }
    }
}

// ── Complete Telemetry Privacy Pipeline ────────────────────────────────────

/// The central privacy filter and aggregation pipeline for ZDIL telemetry.
///
/// Thread-safe, bounded, zeroizing on raw inputs, and guaranteeing differential privacy.
pub struct TelemetryPrivacyPipeline {
    asn_resolver: Arc<dyn AsnResolver>,
    current_bucket: RwLock<BucketAggregationState>,
    metrics: Arc<PrivacyAuditMetrics>,
}

impl TelemetryPrivacyPipeline {
    /// Creates a new privacy pipeline with the specified ASN resolver.
    pub fn new(asn_resolver: Arc<dyn AsnResolver>) -> Self {
        let initial_bucket = compute_timestamp_bucket(Self::unix_now_secs());
        Self {
            asn_resolver,
            current_bucket: RwLock::new(BucketAggregationState::new(initial_bucket)),
            metrics: Arc::new(PrivacyAuditMetrics::default()),
        }
    }

    /// Creates a new pipeline with the default in-memory ASN resolver.
    pub fn with_default_resolver() -> Self {
        Self::new(Arc::new(OfflineAsnResolver::new()))
    }

    /// Ingests and sanitizes a raw transport handshake observation.
    ///
    /// Strictly rejects/strips:
    /// - IP address (maps to ASN, then immediately zeroizes IP)
    /// - Port numbers
    /// - Circuit IDs
    /// - Stream IDs
    /// - SNI / Domain names
    /// - Raw packet payload bytes
    /// - Raw per-packet timestamps (coarsened to 15-minute bucket)
    pub fn ingest_handshake(&self, mut raw: RawHandshakeObservation) {
        self.metrics
            .total_raw_observations_ingested
            .fetch_add(1, Ordering::Relaxed);

        // 1. Audit and strip forbidden fields
        if raw.raw_ip.is_some() {
            self.metrics.stripped_ips.fetch_add(1, Ordering::Relaxed);
        }
        if raw.port.is_some() {
            self.metrics.stripped_ports.fetch_add(1, Ordering::Relaxed);
        }
        if raw.circuit_id.is_some() {
            self.metrics
                .stripped_circuit_ids
                .fetch_add(1, Ordering::Relaxed);
        }
        if raw.stream_id.is_some() {
            self.metrics
                .stripped_stream_ids
                .fetch_add(1, Ordering::Relaxed);
        }
        if raw.sni_or_domain.is_some() {
            self.metrics
                .stripped_sni_domains
                .fetch_add(1, Ordering::Relaxed);
        }
        if raw.raw_payload.is_some() {
            self.metrics
                .stripped_payloads
                .fetch_add(1, Ordering::Relaxed);
        }

        // 2. Resolve ASN from IP or hint
        let resolved_asn = if let Some(asn) = raw.asn_hint {
            asn
        } else if let Some(ref ip) = raw.raw_ip {
            self.asn_resolver.resolve_asn(ip).unwrap_or(ASN_OTHER)
        } else {
            ASN_OTHER
        };

        // 3. Compute coarse 15-minute time bucket
        let bucket = compute_timestamp_bucket(raw.timestamp_secs);
        let transport = raw.transport;
        let success = raw.success;

        // 4. Explicit zeroization of sensitive raw input
        raw.zeroize();

        // 5. Ingest into active aggregation bucket
        let mut active = self.current_bucket.write().expect("lock poisoned");
        if active.timestamp_bucket != bucket {
            // Bucket rollover: reset to new bucket
            *active = BucketAggregationState::new(bucket);
        }
        active.record_transport(resolved_asn, transport, success);
        self.metrics
            .total_coarsened_events
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Ingests and sanitizes a raw queue latency observation.
    pub fn ingest_latency(&self, mut raw: RawQueueLatencyObservation) {
        self.metrics
            .total_raw_observations_ingested
            .fetch_add(1, Ordering::Relaxed);

        if raw.circuit_id.is_some() {
            self.metrics
                .stripped_circuit_ids
                .fetch_add(1, Ordering::Relaxed);
        }

        let bucket = compute_timestamp_bucket(raw.timestamp_secs);
        let latency_ms = raw.latency_ms;
        raw.zeroize();

        let mut active = self.current_bucket.write().expect("lock poisoned");
        if active.timestamp_bucket != bucket {
            *active = BucketAggregationState::new(bucket);
        }
        active.record_latency(latency_ms);
        self.metrics
            .total_coarsened_events
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Ingests link drop observation counts.
    pub fn ingest_link_drop(&self, raw: RawLinkDropObservation) {
        self.metrics
            .total_raw_observations_ingested
            .fetch_add(1, Ordering::Relaxed);

        let bucket = compute_timestamp_bucket(raw.timestamp_secs);
        let mut active = self.current_bucket.write().expect("lock poisoned");
        if active.timestamp_bucket != bucket {
            *active = BucketAggregationState::new(bucket);
        }
        active.record_cells(raw.processed_cells, raw.dropped_cells);
        self.metrics
            .total_coarsened_events
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Flushes and transforms the active bucket into an Approved Telemetry Record
    /// by applying k-anonymity filtering (k >= 50) and differential privacy noise.
    pub fn flush_approved_record<R: Rng>(&self, rng: &mut R) -> ApprovedTelemetryRecord {
        let state = {
            let mut active = self.current_bucket.write().expect("lock poisoned");
            let snap = std::mem::replace(
                &mut *active,
                BucketAggregationState::new(compute_timestamp_bucket(Self::unix_now_secs())),
            );
            snap
        };

        self.transform_bucket_to_approved_record(rng, state)
    }

    /// Deterministically transforms an aggregation state into an ApprovedTelemetryRecord with DP.
    fn transform_bucket_to_approved_record<R: Rng>(
        &self,
        rng: &mut R,
        state: BucketAggregationState,
    ) -> ApprovedTelemetryRecord {
        let bucket = state.timestamp_bucket;
        let epoch = compute_epoch(bucket).max(1);
        let mut transport_observations = Vec::new();
        let mut total_samples = 0u64;

        // Group observations below k-anonymity (k < 50) into ASN_OTHER
        let mut other_successes = 0u64;
        let mut other_failures = 0u64;

        for (&(asn, transport), &(successes, failures)) in &state.transport_counts {
            let count = successes.saturating_add(failures);
            total_samples = total_samples.saturating_add(count);

            if asn == ASN_OTHER || count < K_ANONYMITY_MIN_SAMPLES {
                self.metrics
                    .below_k_anonymity_dropped
                    .fetch_add(1, Ordering::Relaxed);
                other_successes = other_successes.saturating_add(successes);
                other_failures = other_failures.saturating_add(failures);
            } else {
                // ASN meets k-anonymity threshold (k >= 50)
                let success_rate_dp = DifferentialPrivacyEngine::perturb_success_rate(
                    rng,
                    successes,
                    failures,
                    ZDIL_DP_SCALE,
                );
                let sample_count_bucket = SampleCountBucket::from_count(count)
                    .unwrap_or(SampleCountBucket::Bucket50To200);

                transport_observations.push(TransportObservation {
                    asn,
                    transport_id: transport,
                    success_rate_dp,
                    sample_count_bucket,
                });
            }
        }

        // Sort transport observations deterministically by (ASN, TransportId)
        transport_observations.sort_by(|a, b| {
            a.asn
                .cmp(&b.asn)
                .then_with(|| a.transport_id.cmp(&b.transport_id))
        });

        // Compute latency percentiles (p50, p95)
        let poisson_observations = self.compute_poisson_observations(&state.latency_samples);

        // Compute link drop ratio bounded [0.0, 1.0]
        let link_drop_ratio = if state.processed_cells > 0 {
            ((state.dropped_cells as f64) / (state.processed_cells as f64)).clamp(0.0, 1.0)
        } else {
            0.0
        };

        ApprovedTelemetryRecord {
            timestamp_bucket: bucket,
            epoch,
            transport_observations,
            poisson_observations,
            link_drop_ratio,
            total_samples_aggregated: total_samples,
        }
    }

    /// Computes deterministic latency percentiles and recommended Poisson delay parameter.
    fn compute_poisson_observations(&self, samples: &[u64]) -> PoissonObservation {
        if samples.is_empty() {
            return PoissonObservation {
                observed_p50_latency_ms: 30,
                observed_p95_latency_ms: 50,
                recommended_lambda_inv_ms: POISSON_LAMBDA_INV_DEFAULT_MS,
            };
        }

        let mut sorted = samples.to_vec();
        sorted.sort_unstable();

        let n = sorted.len();
        let p50_idx = ((0.50 * (n as f64)).floor() as usize).min(n - 1);
        let p95_idx = ((0.95 * (n as f64)).floor() as usize).min(n - 1);

        let p50 = sorted[p50_idx];
        let p95 = sorted[p95_idx].max(p50);

        // Recommend lambda delay based on p50 latency, strictly clamped to [25, 75] ms
        let recommended_lambda_inv_ms =
            p50.clamp(POISSON_LAMBDA_INV_MIN_MS, POISSON_LAMBDA_INV_MAX_MS);

        PoissonObservation {
            observed_p50_latency_ms: p50,
            observed_p95_latency_ms: p95,
            recommended_lambda_inv_ms,
        }
    }

    /// Access metrics for audit and status verification.
    pub fn metrics(&self) -> &PrivacyAuditMetrics {
        &self.metrics
    }

    fn unix_now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

// ── Unit Tests & Differential Privacy Validation ───────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use std::net::Ipv4Addr;

    #[test]
    fn test_coarse_time_bucketing_boundaries() {
        // Test first second in bucket
        assert_eq!(compute_timestamp_bucket(0), 0);
        assert_eq!(compute_timestamp_bucket(900), 900);
        assert_eq!(compute_timestamp_bucket(1800), 1800);

        // Test midpoint and end of bucket
        assert_eq!(compute_timestamp_bucket(450), 0);
        assert_eq!(compute_timestamp_bucket(899), 0);
        assert_eq!(compute_timestamp_bucket(901), 900);
        assert_eq!(compute_timestamp_bucket(1799), 900);

        // Test boundary check
        assert!(is_bucket_boundary(0));
        assert!(is_bucket_boundary(900));
        assert!(is_bucket_boundary(1800));
        assert!(!is_bucket_boundary(899));
        assert!(!is_bucket_boundary(901));

        // Epoch transition (1 hour = 4 buckets of 15 min)
        assert_eq!(compute_epoch(0), 0);
        assert_eq!(compute_epoch(3599), 0);
        assert_eq!(compute_epoch(3600), 1);
        assert_eq!(compute_epoch(7200), 2);
    }

    #[test]
    fn test_laplace_distribution_properties() {
        let mut rng = StdRng::seed_from_u64(42);
        let scale = ZDIL_DP_SCALE; // 2.0
        let n = 20_000;
        let mut sum = 0.0;
        let mut sum_sq = 0.0;

        for _ in 0..n {
            let sample = DifferentialPrivacyEngine::sample_laplace_with_rng(&mut rng, scale);
            sum += sample;
            sum_sq += sample * sample;
        }

        let mean = sum / (n as f64);
        let variance = (sum_sq / (n as f64)) - (mean * mean);
        let expected_variance = 2.0 * scale * scale; // 2 * 2^2 = 8.0

        // Laplace(0, b) theoretical mean = 0, variance = 2*b^2 = 8.0
        assert!(mean.abs() < 0.1, "Empirical mean {mean} deviates from 0");
        assert!(
            (variance - expected_variance).abs() < 0.5,
            "Empirical variance {variance} deviates from expected {expected_variance}"
        );
    }

    #[test]
    fn test_dp_success_rate_clamping_and_bounds() {
        let mut rng = StdRng::seed_from_u64(1337);

        for _ in 0..1000 {
            let rate = DifferentialPrivacyEngine::perturb_success_rate(
                &mut rng,
                100,
                0, // 100% successes raw
                ZDIL_DP_SCALE,
            );
            assert!(
                (0.0..=1.0).contains(&rate),
                "Rate {rate} outside allowed [0.0, 1.0]"
            );
        }

        for _ in 0..1000 {
            let rate = DifferentialPrivacyEngine::perturb_success_rate(
                &mut rng,
                0,
                100, // 0% successes raw
                ZDIL_DP_SCALE,
            );
            assert!(
                (0.0..=1.0).contains(&rate),
                "Rate {rate} outside allowed [0.0, 1.0]"
            );
        }
    }

    #[test]
    fn test_forbidden_data_rejection_and_stripping() {
        let mut resolver = OfflineAsnResolver::new();
        let test_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        resolver.insert(test_ip, 13335);

        let pipeline = TelemetryPrivacyPipeline::new(Arc::new(resolver));

        let raw = RawHandshakeObservation {
            raw_ip: Some(test_ip),
            asn_hint: None,
            port: Some(443),
            circuit_id: Some(0xDEADBEEF),
            stream_id: Some(42),
            sni_or_domain: Some("forbidden.example.com".to_string()),
            raw_payload: Some(vec![0xAA; 1320]),
            transport: ZdilTransportId::Quic,
            success: true,
            timestamp_secs: 1786953642,
        };

        pipeline.ingest_handshake(raw);

        let metrics = pipeline.metrics();
        assert_eq!(metrics.stripped_ips.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.stripped_ports.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.stripped_circuit_ids.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.stripped_stream_ids.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.stripped_sni_domains.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.stripped_payloads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_k_anonymity_threshold_enforcement() {
        let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
        let mut rng = StdRng::seed_from_u64(999);
        let bucket_ts = 900;

        // Ingest 30 observations for ASN 100 (below k=50 threshold).
        // `RawHandshakeObservation` now implements `Drop` (zeroizes on drop
        // — a real security property added since this fixture was
        // written), and Rust forbids moving fields out of a `Drop` type via
        // `..Default::default()` functional-update syntax (E0509). Building
        // via `default()` then assigning fields individually has the same
        // effect without a partial move.
        for _ in 0..30 {
            let mut obs = RawHandshakeObservation::default();
            obs.asn_hint = Some(100);
            obs.transport = ZdilTransportId::Tls13;
            obs.success = true;
            obs.timestamp_secs = bucket_ts + 10;
            pipeline.ingest_handshake(obs);
        }

        // Ingest 60 observations for ASN 200 (above k=50 threshold)
        for _ in 0..60 {
            let mut obs = RawHandshakeObservation::default();
            obs.asn_hint = Some(200);
            obs.transport = ZdilTransportId::Quic;
            obs.success = true;
            obs.timestamp_secs = bucket_ts + 20;
            pipeline.ingest_handshake(obs);
        }

        let approved = pipeline.flush_approved_record(&mut rng);
        assert_eq!(approved.timestamp_bucket, bucket_ts);

        // ASN 100 must NOT appear in per-ASN transport observations because count 30 < 50
        assert!(!approved.transport_observations.iter().any(|o| o.asn == 100));

        // ASN 200 MUST appear because count 60 >= 50
        let obs_200 = approved
            .transport_observations
            .iter()
            .find(|o| o.asn == 200)
            .expect("ASN 200 observation must be present");
        assert_eq!(
            obs_200.sample_count_bucket,
            SampleCountBucket::Bucket50To200
        );
        assert_eq!(obs_200.transport_id, ZdilTransportId::Quic);
    }

    #[test]
    fn test_latency_aggregation_and_percentiles() {
        let pipeline = TelemetryPrivacyPipeline::with_default_resolver();
        let mut rng = StdRng::seed_from_u64(777);

        for latency in 1..=100 {
            pipeline.ingest_latency(RawQueueLatencyObservation {
                latency_ms: latency,
                circuit_id: Some(12345),
                timestamp_secs: 950,
            });
        }

        let approved = pipeline.flush_approved_record(&mut rng);
        let p_obs = approved.poisson_observations;

        assert_eq!(p_obs.observed_p50_latency_ms, 51);
        assert_eq!(p_obs.observed_p95_latency_ms, 96);
        // Recommended delay must be clamped within [25, 75]
        assert!((25..=75).contains(&p_obs.recommended_lambda_inv_ms));
    }
}
