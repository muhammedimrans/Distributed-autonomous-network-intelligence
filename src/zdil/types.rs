//! Zero Distributed Intelligence Layer (ZDIL) Phase 1A Data Models.
//!
//! Canonical schemas, RFC 8785 JCS serialization, validation rules,
//! and test vectors for ZDIL Phase 1 (ADR 0019 – ADR 0026).

use serde::{Deserialize, Serialize};
use serde_json_canonicalizer::to_vec;
use std::fmt;

// ── Constants & Limits (ADR-0022 & ADR-0024) ────────────────────────────────

/// Canonical protocol version string for ZDIL Phase 1.
pub const ZDIL_PROTOCOL_VERSION: &str = "3.0.0";

/// Minimum allowed Poisson mean hold delay in milliseconds (ADR-0024 §3.1).
pub const POISSON_LAMBDA_INV_MIN_MS: u64 = 25;

/// Maximum allowed Poisson mean hold delay in milliseconds (ADR-0024 §3.1).
pub const POISSON_LAMBDA_INV_MAX_MS: u64 = 75;

/// Default Poisson mean hold delay in milliseconds.
pub const POISSON_LAMBDA_INV_DEFAULT_MS: u64 = 40;

/// Minimum observations count required for k-anonymity threshold (ADR-0020 §3.2).
pub const K_ANONYMITY_MIN_SAMPLES: u64 = 50;

/// Epoch interval in seconds (1 hour = 3600 seconds).
pub const EPOCH_INTERVAL_SECS: u64 = 3600;

/// Coarse telemetry time bucket interval in seconds (15 minutes = 900 seconds).
pub const TIME_BUCKET_INTERVAL_SECS: u64 = 900;

// ── Validation Errors ───────────────────────────────────────────────────────

/// Validation errors for ZDIL canonical structures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    InvalidProtocolVersion(String),
    EmptyNodeId,
    InvalidEpoch,
    InvalidTimestampBucket,
    InvalidAsn,
    InvalidSuccessRate(String),
    InvalidLambda(u64),
    InvalidLatencyOrdering { p50: u64, p95: u64 },
    EmptySignature,
    EmptyTransportRanking,
    SerializationError(String),
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProtocolVersion(v) => write!(f, "invalid protocol version: '{v}', expected '{ZDIL_PROTOCOL_VERSION}'"),
            Self::EmptyNodeId => write!(f, "node_id cannot be empty"),
            Self::InvalidEpoch => write!(f, "epoch must be greater than zero"),
            Self::InvalidTimestampBucket => write!(f, "timestamp_bucket must be greater than zero"),
            Self::InvalidAsn => write!(f, "asn must be greater than zero"),
            Self::InvalidSuccessRate(msg) => write!(f, "invalid success_rate_dp: {msg}"),
            Self::InvalidLambda(val) => write!(
                f,
                "recommended_lambda_inv_ms ({val}) outside permitted range [{POISSON_LAMBDA_INV_MIN_MS}, {POISSON_LAMBDA_INV_MAX_MS}]"
            ),
            Self::InvalidLatencyOrdering { p50, p95 } => {
                write!(f, "observed_p50_latency_ms ({p50}) cannot exceed observed_p95_latency_ms ({p95})")
            }
            Self::EmptySignature => write!(f, "signature cannot be empty"),
            Self::EmptyTransportRanking => write!(f, "transport ranking list cannot be empty"),
            Self::SerializationError(e) => write!(f, "canonical serialization error: {e}"),
        }
    }
}

impl std::error::Error for ValidationError {}

// ── Enums ───────────────────────────────────────────────────────────────────

/// Supported transport identifiers in ZDIL telemetry and parameter ranking.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ZdilTransportId {
    #[default]
    RawUdp,
    Quic,
    Tls13,
}

impl ZdilTransportId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RawUdp => "raw_udp",
            Self::Quic => "quic",
            Self::Tls13 => "tls13",
        }
    }
}

impl fmt::Display for ZdilTransportId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Coarse discrete sample count bucket for differential privacy and k-anonymity (ADR-0020 & ADR-0022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleCountBucket {
    #[serde(rename = "50_to_200")]
    Bucket50To200,
    #[serde(rename = "200_plus")]
    Bucket200Plus,
}

impl SampleCountBucket {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Bucket50To200 => "50_to_200",
            Self::Bucket200Plus => "200_plus",
        }
    }

    pub fn from_count(count: u64) -> Option<Self> {
        if count < K_ANONYMITY_MIN_SAMPLES {
            None
        } else if count <= 200 {
            Some(Self::Bucket50To200)
        } else {
            Some(Self::Bucket200Plus)
        }
    }
}

impl fmt::Display for SampleCountBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── Telemetry & Observation Schemas (ADR-0020 & ADR-0022) ──────────────────

/// Privacy-preserving transport health observation per ASN.
///
/// Strictly excludes client IP, destination IP, port, and circuit ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransportObservation {
    pub asn: u32,
    pub transport_id: ZdilTransportId,
    pub success_rate_dp: f64,
    pub sample_count_bucket: SampleCountBucket,
}

impl TransportObservation {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.asn == 0 {
            return Err(ValidationError::InvalidAsn);
        }
        if self.success_rate_dp.is_nan() || self.success_rate_dp.is_infinite() {
            return Err(ValidationError::InvalidSuccessRate(
                "value is NaN or Infinite".to_string(),
            ));
        }
        if !(0.0..=1.0).contains(&self.success_rate_dp) {
            return Err(ValidationError::InvalidSuccessRate(format!(
                "value {} outside allowed range [0.0, 1.0]",
                self.success_rate_dp
            )));
        }
        Ok(())
    }
}

impl zeroize::Zeroize for TransportObservation {
    fn zeroize(&mut self) {
        self.asn = 0;
        self.success_rate_dp = 0.0;
    }
}

/// Node-local queue and mixing latency observations with recommended parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoissonObservation {
    pub observed_p50_latency_ms: u64,
    pub observed_p95_latency_ms: u64,
    pub recommended_lambda_inv_ms: u64,
}

impl PoissonObservation {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.observed_p50_latency_ms > self.observed_p95_latency_ms {
            return Err(ValidationError::InvalidLatencyOrdering {
                p50: self.observed_p50_latency_ms,
                p95: self.observed_p95_latency_ms,
            });
        }
        if !(POISSON_LAMBDA_INV_MIN_MS..=POISSON_LAMBDA_INV_MAX_MS)
            .contains(&self.recommended_lambda_inv_ms)
        {
            return Err(ValidationError::InvalidLambda(
                self.recommended_lambda_inv_ms,
            ));
        }
        Ok(())
    }
}

impl zeroize::Zeroize for PoissonObservation {
    fn zeroize(&mut self) {
        self.observed_p50_latency_ms = 0;
        self.observed_p95_latency_ms = 0;
        self.recommended_lambda_inv_ms = 0;
    }
}

// ── Knowledge Delta (ADR-0022) ──────────────────────────────────────────────

/// Unsigned content of a Knowledge Delta.
///
/// This is the exact payload canonicalized with RFC 8785 JCS prior to ML-DSA-65 signing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeDeltaContent {
    pub protocol_version: String,
    pub node_id: String,
    pub epoch: u64,
    pub timestamp_bucket: u64,
    pub transport_observations: Vec<TransportObservation>,
    pub poisson_observations: PoissonObservation,
}

impl KnowledgeDeltaContent {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_version != ZDIL_PROTOCOL_VERSION {
            return Err(ValidationError::InvalidProtocolVersion(
                self.protocol_version.clone(),
            ));
        }
        if self.node_id.trim().is_empty() {
            return Err(ValidationError::EmptyNodeId);
        }
        if self.epoch == 0 {
            return Err(ValidationError::InvalidEpoch);
        }
        if self.timestamp_bucket == 0 {
            return Err(ValidationError::InvalidTimestampBucket);
        }
        for obs in &self.transport_observations {
            obs.validate()?;
        }
        self.poisson_observations.validate()?;
        Ok(())
    }

    /// Serializes unsigned content into RFC 8785 canonical bytes for signing.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ValidationError> {
        self.validate()?;
        to_vec(self).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }

    /// Serializes unsigned content into RFC 8785 canonical JSON string.
    pub fn to_canonical_json(&self) -> Result<String, ValidationError> {
        let bytes = self.to_canonical_bytes()?;
        String::from_utf8(bytes).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }
}

/// Fully authenticated Knowledge Delta submitted to Directory Authorities.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeDelta {
    pub protocol_version: String,
    pub node_id: String,
    pub epoch: u64,
    pub timestamp_bucket: u64,
    pub transport_observations: Vec<TransportObservation>,
    pub poisson_observations: PoissonObservation,
    pub signature: String,
}

impl KnowledgeDelta {
    /// Extracts the unsigned content for canonical hashing / verification.
    pub fn content(&self) -> KnowledgeDeltaContent {
        KnowledgeDeltaContent {
            protocol_version: self.protocol_version.clone(),
            node_id: self.node_id.clone(),
            epoch: self.epoch,
            timestamp_bucket: self.timestamp_bucket,
            transport_observations: self.transport_observations.clone(),
            poisson_observations: self.poisson_observations.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        self.content().validate()?;
        if self.signature.trim().is_empty() {
            return Err(ValidationError::EmptySignature);
        }
        Ok(())
    }

    /// Serializes the complete Knowledge Delta into RFC 8785 canonical bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ValidationError> {
        self.validate()?;
        to_vec(self).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }

    /// Serializes the complete Knowledge Delta into RFC 8785 canonical JSON string.
    pub fn to_canonical_json(&self) -> Result<String, ValidationError> {
        let bytes = self.to_canonical_bytes()?;
        String::from_utf8(bytes).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }
}

// ── Merkle Knowledge State & Consensus Schemas (ADR-0021 & ADR-0023) ────────

/// Per-ASN transport preference hierarchy determined by DirAuth trimmed mean consensus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnTransportRanking {
    pub asn: u32,
    pub ranking: Vec<ZdilTransportId>,
}

impl AsnTransportRanking {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.asn == 0 {
            return Err(ValidationError::InvalidAsn);
        }
        if self.ranking.is_empty() {
            return Err(ValidationError::EmptyTransportRanking);
        }
        Ok(())
    }
}

/// Consensus-aggregated Poisson mixing delay parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusPoissonParams {
    pub recommended_lambda_inv_ms: u64,
}

impl ConsensusPoissonParams {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(POISSON_LAMBDA_INV_MIN_MS..=POISSON_LAMBDA_INV_MAX_MS)
            .contains(&self.recommended_lambda_inv_ms)
        {
            return Err(ValidationError::InvalidLambda(
                self.recommended_lambda_inv_ms,
            ));
        }
        Ok(())
    }
}

impl Default for ConsensusPoissonParams {
    fn default() -> Self {
        Self {
            recommended_lambda_inv_ms: POISSON_LAMBDA_INV_DEFAULT_MS,
        }
    }
}

/// Consensus Merkle Knowledge State payload (Tier 2 local persistent knowledge state).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MerkleKnowledgeState {
    pub protocol_version: String,
    pub epoch: u64,
    pub timestamp_bucket: u64,
    pub transport_rankings: Vec<AsnTransportRanking>,
    pub poisson_parameters: ConsensusPoissonParams,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merkle_root: Option<String>,
}

impl MerkleKnowledgeState {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.protocol_version != ZDIL_PROTOCOL_VERSION {
            return Err(ValidationError::InvalidProtocolVersion(
                self.protocol_version.clone(),
            ));
        }
        if self.epoch == 0 {
            return Err(ValidationError::InvalidEpoch);
        }
        if self.timestamp_bucket == 0 {
            return Err(ValidationError::InvalidTimestampBucket);
        }
        for tr in &self.transport_rankings {
            tr.validate()?;
        }
        self.poisson_parameters.validate()?;
        Ok(())
    }

    /// Serializes the state into RFC 8785 canonical bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ValidationError> {
        self.validate()?;
        to_vec(self).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }

    /// Serializes the state into RFC 8785 canonical JSON string.
    pub fn to_canonical_json(&self) -> Result<String, ValidationError> {
        let bytes = self.to_canonical_bytes()?;
        String::from_utf8(bytes).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }
}

// ── Canary Rollout State (ADR-0025) ─────────────────────────────────────────

/// Canary progression status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryPhase {
    Evaluating,
    Promoted,
    RolledBack,
    SafeFallback,
}

/// Canary evaluation and rollback record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryState {
    pub epoch: u64,
    pub phase: CanaryPhase,
    pub evaluation_start_timestamp: u64,
    pub circuit_build_success_rate: f64,
    pub cell_drop_ratio: f64,
    pub handshake_latency_regression: f64,
}

impl CanaryState {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.epoch == 0 {
            return Err(ValidationError::InvalidEpoch);
        }
        if self.circuit_build_success_rate.is_nan() || self.circuit_build_success_rate.is_infinite()
        {
            return Err(ValidationError::InvalidSuccessRate(
                "circuit_build_success_rate is NaN or Infinite".to_string(),
            ));
        }
        if self.cell_drop_ratio.is_nan() || self.cell_drop_ratio.is_infinite() {
            return Err(ValidationError::InvalidSuccessRate(
                "cell_drop_ratio is NaN or Infinite".to_string(),
            ));
        }
        if self.handshake_latency_regression.is_nan()
            || self.handshake_latency_regression.is_infinite()
        {
            return Err(ValidationError::InvalidSuccessRate(
                "handshake_latency_regression is NaN or Infinite".to_string(),
            ));
        }
        Ok(())
    }

    /// Serializes the canary state into RFC 8785 canonical bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ValidationError> {
        self.validate()?;
        to_vec(self).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }

    /// Serializes the canary state into RFC 8785 canonical JSON string.
    pub fn to_canonical_json(&self) -> Result<String, ValidationError> {
        let bytes = self.to_canonical_bytes()?;
        String::from_utf8(bytes).map_err(|e| ValidationError::SerializationError(e.to_string()))
    }
}

impl Default for CanaryState {
    fn default() -> Self {
        Self {
            epoch: 0,
            phase: CanaryPhase::Promoted,
            evaluation_start_timestamp: 0,
            circuit_build_success_rate: 1.0,
            cell_drop_ratio: 0.0,
            handshake_latency_regression: 1.0,
        }
    }
}

// ── Unit Tests & Test Vectors ───────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Canonical Test Vector 1: KnowledgeDelta
    const VECTOR_KNOWLEDGE_DELTA_JSON: &str = r#"{"epoch":14028,"node_id":"04a1f93b8e","poisson_observations":{"observed_p50_latency_ms":38,"observed_p95_latency_ms":62,"recommended_lambda_inv_ms":42},"protocol_version":"3.0.0","signature":"3045022100mldsa65","timestamp_bucket":1786953600,"transport_observations":[{"asn":13335,"sample_count_bucket":"50_to_200","success_rate_dp":0.88,"transport_id":"quic"},{"asn":13335,"sample_count_bucket":"200_plus","success_rate_dp":0.99,"transport_id":"tls13"}]}"#;

    // Canonical Test Vector 2: MerkleKnowledgeState
    const VECTOR_MERKLE_STATE_JSON: &str = r#"{"epoch":14028,"merkle_root":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","poisson_parameters":{"recommended_lambda_inv_ms":42},"protocol_version":"3.0.0","timestamp_bucket":1786953600,"transport_rankings":[{"asn":13335,"ranking":["tls13","quic","raw_udp"]}]}"#;

    // Canonical Test Vector 3: CanaryState
    const VECTOR_CANARY_STATE_JSON: &str = r#"{"cell_drop_ratio":0.005,"circuit_build_success_rate":0.992,"epoch":14028,"evaluation_start_timestamp":1786953600,"handshake_latency_regression":1.02,"phase":"evaluating"}"#;

    #[test]
    fn test_canonical_knowledge_delta_serialization() {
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

        let jcs_json = delta.to_canonical_json().expect("canonical json failed");
        assert_eq!(jcs_json, VECTOR_KNOWLEDGE_DELTA_JSON);

        // Round-trip deserialization test
        let deserialized: KnowledgeDelta =
            serde_json::from_str(&jcs_json).expect("deserialization failed");
        assert_eq!(deserialized, delta);
    }

    #[test]
    fn test_canonical_merkle_state_serialization() {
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

        let jcs_json = state.to_canonical_json().expect("canonical json failed");
        assert_eq!(jcs_json, VECTOR_MERKLE_STATE_JSON);

        // Round-trip
        let deserialized: MerkleKnowledgeState =
            serde_json::from_str(&jcs_json).expect("deserialization failed");
        assert_eq!(deserialized, state);
    }

    #[test]
    fn test_canonical_canary_state_serialization() {
        let canary = CanaryState {
            epoch: 14028,
            phase: CanaryPhase::Evaluating,
            evaluation_start_timestamp: 1786953600,
            circuit_build_success_rate: 0.992,
            cell_drop_ratio: 0.005,
            handshake_latency_regression: 1.02,
        };

        let jcs_json = canary.to_canonical_json().expect("canonical json failed");
        assert_eq!(jcs_json, VECTOR_CANARY_STATE_JSON);

        // Round-trip
        let deserialized: CanaryState =
            serde_json::from_str(&jcs_json).expect("deserialization failed");
        assert_eq!(deserialized, canary);
    }

    #[test]
    fn test_independent_recomputation_of_canonical_vector() {
        // Independently manually format fields in UTF-16 code point sort order according to RFC 8785:
        // Keys of KnowledgeDeltaContent:
        // 1. "epoch": 100
        // 2. "node_id": "test_node"
        // 3. "poisson_observations": {"observed_p50_latency_ms":30,"observed_p95_latency_ms":50,"recommended_lambda_inv_ms":35}
        // 4. "protocol_version": "3.0.0"
        // 5. "timestamp_bucket": 900
        // 6. "transport_observations": []
        let expected_manual = r#"{"epoch":100,"node_id":"test_node","poisson_observations":{"observed_p50_latency_ms":30,"observed_p95_latency_ms":50,"recommended_lambda_inv_ms":35},"protocol_version":"3.0.0","timestamp_bucket":900,"transport_observations":[]}"#;

        let content = KnowledgeDeltaContent {
            protocol_version: "3.0.0".to_string(),
            node_id: "test_node".to_string(),
            epoch: 100,
            timestamp_bucket: 900,
            transport_observations: vec![],
            poisson_observations: PoissonObservation {
                observed_p50_latency_ms: 30,
                observed_p95_latency_ms: 50,
                recommended_lambda_inv_ms: 35,
            },
        };

        let canonical = content.to_canonical_json().unwrap();
        assert_eq!(canonical, expected_manual);
    }

    #[test]
    fn test_negative_lambda_validation() {
        // Lambda below minimum (24 ms < 25 ms)
        let low_obs = PoissonObservation {
            observed_p50_latency_ms: 20,
            observed_p95_latency_ms: 30,
            recommended_lambda_inv_ms: 24,
        };
        assert_eq!(low_obs.validate(), Err(ValidationError::InvalidLambda(24)));

        // Lambda above maximum (76 ms > 75 ms)
        let high_obs = PoissonObservation {
            observed_p50_latency_ms: 20,
            observed_p95_latency_ms: 30,
            recommended_lambda_inv_ms: 76,
        };
        assert_eq!(high_obs.validate(), Err(ValidationError::InvalidLambda(76)));

        // Inverted p50 > p95 latency
        let inverted_latency = PoissonObservation {
            observed_p50_latency_ms: 60,
            observed_p95_latency_ms: 40,
            recommended_lambda_inv_ms: 40,
        };
        assert_eq!(
            inverted_latency.validate(),
            Err(ValidationError::InvalidLatencyOrdering { p50: 60, p95: 40 })
        );
    }

    #[test]
    fn test_negative_success_rate_validation() {
        // Out of bounds (< 0.0)
        let obs_low = TransportObservation {
            asn: 13335,
            transport_id: ZdilTransportId::RawUdp,
            success_rate_dp: -0.01,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        };
        assert!(obs_low.validate().is_err());

        // Out of bounds (> 1.0)
        let obs_high = TransportObservation {
            asn: 13335,
            transport_id: ZdilTransportId::RawUdp,
            success_rate_dp: 1.05,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        };
        assert!(obs_high.validate().is_err());

        // NaN
        let obs_nan = TransportObservation {
            asn: 13335,
            transport_id: ZdilTransportId::RawUdp,
            success_rate_dp: f64::NAN,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        };
        assert!(obs_nan.validate().is_err());

        // ASN == 0
        let obs_zero_asn = TransportObservation {
            asn: 0,
            transport_id: ZdilTransportId::RawUdp,
            success_rate_dp: 0.95,
            sample_count_bucket: SampleCountBucket::Bucket50To200,
        };
        assert_eq!(obs_zero_asn.validate(), Err(ValidationError::InvalidAsn));
    }

    #[test]
    fn test_negative_protocol_version_validation() {
        let bad_version = KnowledgeDeltaContent {
            protocol_version: "2.0.0".to_string(),
            node_id: "test_node".to_string(),
            epoch: 1,
            timestamp_bucket: 900,
            transport_observations: vec![],
            poisson_observations: PoissonObservation {
                observed_p50_latency_ms: 30,
                observed_p95_latency_ms: 50,
                recommended_lambda_inv_ms: 40,
            },
        };
        assert_eq!(
            bad_version.validate(),
            Err(ValidationError::InvalidProtocolVersion("2.0.0".to_string()))
        );
    }
}
