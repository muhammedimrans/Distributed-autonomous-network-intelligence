//! Zero Distributed Intelligence Layer (ZDIL) Phase 1D: Signed Knowledge Delta Pipeline.
//!
//! Governed strictly by:
//! - ADR-0020 (Privacy-Preserving Telemetry)
//! - ADR-0021 (Tiered Knowledge Memory State)
//! - ADR-0022 (Knowledge Delta Schema and Authentication)
//! - ADR-0026 (Threat Model and Adversarial Resilience)
//!
//! Connects privacy-filtered telemetry (`ApprovedTelemetryRecord`) to canonical `KnowledgeDeltaContent`,
//! performs deterministic RFC 8785 (JCS) canonicalization, signs with post-quantum ML-DSA-65,
//! and provides strict admission, validation, anti-replay, and cryptographic verification pipelines.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::crypto::{
    ml_dsa65_sign, ml_dsa65_verify, MLDSA65_PK_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN,
};
use crate::zdil::privacy_filter::{compute_epoch, is_bucket_boundary, ApprovedTelemetryRecord};
use crate::zdil::types::{
    KnowledgeDelta, KnowledgeDeltaContent, ValidationError, ZDIL_PROTOCOL_VERSION,
};

// ── Delta Errors ────────────────────────────────────────────────────────────

/// Comprehensive error types for the Knowledge Delta signing and verification pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaError {
    /// Schema validation error from canonical ZDIL types.
    Validation(ValidationError),
    /// Malformed JSON or JSON parsing error.
    MalformedJson(String),
    /// Protocol version mismatch.
    UnsupportedProtocolVersion(String),
    /// Node identifier is empty or whitespace.
    EmptyNodeId,
    /// Node is not admitted in current consensus directory.
    UnauthorizedNode(String),
    /// Invalid epoch value or reason.
    InvalidEpoch { epoch: u64, reason: String },
    /// Epoch does not correspond to the timestamp bucket.
    EpochBucketMismatch { epoch: u64, bucket_epoch: u64 },
    /// Timestamp bucket is not aligned to the 15-minute (900s) boundary.
    UnalignedTimestampBucket(u64),
    /// Signature is not valid hex.
    InvalidSignatureHex(String),
    /// Signature byte length does not match ML-DSA-65 (3309 bytes).
    InvalidSignatureLength { expected: usize, actual: usize },
    /// Cryptographic ML-DSA-65 signature verification failure.
    InvalidSignature,
    /// Duplicate delta submitted by node in same epoch (ADR-0022 §3.2).
    ReplayedSubmission { node_id: String, epoch: u64 },
    /// Delta epoch is older than allowed consensus window.
    StaleEpoch {
        delta_epoch: u64,
        current_epoch: u64,
    },
    /// Delta epoch is ahead of allowed consensus window.
    FutureEpoch {
        delta_epoch: u64,
        current_epoch: u64,
    },
    /// Signing operation failed.
    SigningFailed(String),
    /// Canonical RFC 8785 serialization failed.
    CanonicalizationFailed(String),
}

impl From<ValidationError> for DeltaError {
    fn from(err: ValidationError) -> Self {
        Self::Validation(err)
    }
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation(e) => write!(f, "delta validation error: {e}"),
            Self::MalformedJson(e) => write!(f, "malformed JSON in knowledge delta: {e}"),
            Self::UnsupportedProtocolVersion(v) => {
                write!(
                    f,
                    "unsupported protocol version '{v}', expected '{ZDIL_PROTOCOL_VERSION}'"
                )
            }
            Self::EmptyNodeId => write!(f, "node_id cannot be empty"),
            Self::UnauthorizedNode(id) => {
                write!(f, "node '{id}' is not admitted in consensus directory")
            }
            Self::InvalidEpoch { epoch, reason } => write!(f, "invalid epoch {epoch}: {reason}"),
            Self::EpochBucketMismatch {
                epoch,
                bucket_epoch,
            } => {
                write!(
                    f,
                    "epoch {epoch} does not match timestamp bucket epoch {bucket_epoch}"
                )
            }
            Self::UnalignedTimestampBucket(ts) => {
                write!(f, "timestamp_bucket {ts} is not aligned to 900s boundary")
            }
            Self::InvalidSignatureHex(e) => write!(f, "signature is not valid hex: {e}"),
            Self::InvalidSignatureLength { expected, actual } => {
                write!(
                    f,
                    "signature length {actual} bytes does not match expected {expected} bytes"
                )
            }
            Self::InvalidSignature => write!(f, "ML-DSA-65 signature verification failed"),
            Self::ReplayedSubmission { node_id, epoch } => {
                write!(
                    f,
                    "duplicate delta submission for node '{node_id}' in epoch {epoch}"
                )
            }
            Self::StaleEpoch {
                delta_epoch,
                current_epoch,
            } => {
                write!(
                    f,
                    "stale delta epoch {delta_epoch} (current epoch: {current_epoch})"
                )
            }
            Self::FutureEpoch {
                delta_epoch,
                current_epoch,
            } => {
                write!(
                    f,
                    "future delta epoch {delta_epoch} (current epoch: {current_epoch})"
                )
            }
            Self::SigningFailed(e) => write!(f, "failed to sign knowledge delta: {e}"),
            Self::CanonicalizationFailed(e) => write!(f, "canonicalization failed: {e}"),
        }
    }
}

impl std::error::Error for DeltaError {}

// ── Node Identity Registry Trait & Implementation ──────────────────────────

/// Lookup provider for admitted node identity public keys.
pub trait AdmittedNodeRegistry: Send + Sync {
    /// Returns the ML-DSA-65 verifying key (1952 bytes) for an admitted node, or `None`.
    fn get_verifying_key(&self, node_id: &str) -> Option<Vec<u8>>;

    /// Returns `true` if the node is admitted in the active consensus.
    fn is_admitted(&self, node_id: &str) -> bool {
        self.get_verifying_key(node_id).is_some()
    }
}

/// In-memory implementation of `AdmittedNodeRegistry` for testing and directory authorities.
#[derive(Debug, Default, Clone)]
pub struct InMemoryNodeRegistry {
    nodes: HashMap<String, Vec<u8>>,
}

impl InMemoryNodeRegistry {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
        }
    }

    /// Registers or updates an admitted node's ML-DSA-65 verifying key.
    pub fn register_node(&mut self, node_id: impl Into<String>, verifying_key: Vec<u8>) {
        self.nodes.insert(node_id.into(), verifying_key);
    }

    /// Removes a node from the admitted registry.
    pub fn unregister_node(&mut self, node_id: &str) -> Option<Vec<u8>> {
        self.nodes.remove(node_id)
    }

    /// Clears all admitted nodes.
    pub fn clear(&mut self) {
        self.nodes.clear();
    }

    /// Count of admitted nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns true if empty.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl AdmittedNodeRegistry for InMemoryNodeRegistry {
    fn get_verifying_key(&self, node_id: &str) -> Option<Vec<u8>> {
        self.nodes.get(node_id).cloned()
    }
}

// ── Anti-Replay & Submission Tracker (ADR-0022 §3.2) ───────────────────────

/// Tracks submissions per epoch to enforce the "One Delta Per Epoch" rule (ADR-0022 §3.2).
#[derive(Debug, Default, Clone)]
pub struct DeltaReplayTracker {
    /// Set of (epoch, node_id) pairs that have already submitted a valid delta.
    submitted_entries: HashSet<(u64, String)>,
}

impl DeltaReplayTracker {
    pub fn new() -> Self {
        Self {
            submitted_entries: HashSet::new(),
        }
    }

    /// Checks if a submission from `node_id` in `epoch` is fresh. If fresh, records it.
    /// If duplicate, returns `Err(DeltaError::ReplayedSubmission)`.
    pub fn check_and_record(&mut self, node_id: &str, epoch: u64) -> Result<(), DeltaError> {
        let key = (epoch, node_id.to_string());
        if self.submitted_entries.contains(&key) {
            Err(DeltaError::ReplayedSubmission {
                node_id: node_id.to_string(),
                epoch,
            })
        } else {
            self.submitted_entries.insert(key);
            Ok(())
        }
    }

    /// Returns whether a node has already submitted for an epoch without mutating.
    pub fn has_submitted(&self, node_id: &str, epoch: u64) -> bool {
        self.submitted_entries
            .contains(&(epoch, node_id.to_string()))
    }

    /// Prunes tracked submissions for epochs strictly older than `cutoff_epoch`.
    pub fn prune_older_than(&mut self, cutoff_epoch: u64) {
        self.submitted_entries
            .retain(|(epoch, _)| *epoch >= cutoff_epoch);
    }

    /// Total active tracked submissions.
    pub fn len(&self) -> usize {
        self.submitted_entries.len()
    }

    /// Returns true if tracker has no entries.
    pub fn is_empty(&self) -> bool {
        self.submitted_entries.is_empty()
    }
}

// ── Knowledge Delta Signer Pipeline ────────────────────────────────────────

/// Signs Knowledge Deltas from privacy-filtered telemetry.
pub struct KnowledgeDeltaSigner;

impl KnowledgeDeltaSigner {
    /// Creates and signs a `KnowledgeDelta` from an `ApprovedTelemetryRecord`.
    ///
    /// Pipeline:
    /// 1. Converts approved record into unsigned `KnowledgeDeltaContent`.
    /// 2. Validates schema and range rules.
    /// 3. Canonicalizes unsigned content to RFC 8785 JCS bytes.
    /// 4. Signs canonical bytes using ML-DSA-65 seed.
    /// 5. Hex-encodes signature and returns `KnowledgeDelta`.
    pub fn sign_approved_telemetry(
        approved: &ApprovedTelemetryRecord,
        node_id: &str,
        seed: &[u8; MLDSA65_SEED_LEN],
    ) -> Result<KnowledgeDelta, DeltaError> {
        // Enforce approved record validity
        approved.validate().map_err(DeltaError::Validation)?;

        let content = approved.into_unsigned_delta_content(node_id);
        Self::sign_content(&content, seed)
    }

    /// Signs an existing `KnowledgeDeltaContent` with the node's ML-DSA-65 seed.
    pub fn sign_content(
        content: &KnowledgeDeltaContent,
        seed: &[u8; MLDSA65_SEED_LEN],
    ) -> Result<KnowledgeDelta, DeltaError> {
        // 1. Strict schema and range validation
        content.validate().map_err(DeltaError::Validation)?;

        // 2. Alignment validation
        if !is_bucket_boundary(content.timestamp_bucket) {
            return Err(DeltaError::UnalignedTimestampBucket(
                content.timestamp_bucket,
            ));
        }
        let expected_epoch = compute_epoch(content.timestamp_bucket);
        if content.epoch != expected_epoch && expected_epoch != 0 {
            return Err(DeltaError::EpochBucketMismatch {
                epoch: content.epoch,
                bucket_epoch: expected_epoch,
            });
        }

        // 3. RFC 8785 JCS Canonicalization of unsigned content
        let canonical_bytes = content
            .to_canonical_bytes()
            .map_err(|e| DeltaError::CanonicalizationFailed(e.to_string()))?;

        // 4. ML-DSA-65 signing over canonical bytes
        let sig_bytes = ml_dsa65_sign(seed, &canonical_bytes)
            .ok_or_else(|| DeltaError::SigningFailed("ML-DSA-65 signing failed".to_string()))?;

        if sig_bytes.len() != MLDSA65_SIG_LEN {
            return Err(DeltaError::InvalidSignatureLength {
                expected: MLDSA65_SIG_LEN,
                actual: sig_bytes.len(),
            });
        }

        // 5. Hex encode signature and produce signed KnowledgeDelta
        let signature_hex = hex::encode(sig_bytes);

        Ok(KnowledgeDelta {
            protocol_version: content.protocol_version.clone(),
            node_id: content.node_id.clone(),
            epoch: content.epoch,
            timestamp_bucket: content.timestamp_bucket,
            transport_observations: content.transport_observations.clone(),
            poisson_observations: content.poisson_observations.clone(),
            signature: signature_hex,
        })
    }
}

// ── Knowledge Delta Verifier Pipeline ──────────────────────────────────────

/// Verifies and authenticates incoming Knowledge Deltas.
pub struct KnowledgeDeltaVerifier;

impl KnowledgeDeltaVerifier {
    /// Comprehensive verification pipeline for an incoming `KnowledgeDelta`.
    ///
    /// Enforces all ADR-0022 invariants:
    /// 1. Schema & Range validation (protocol_version, epoch > 0, bucket > 0, Poisson clamp [25, 75], DP rates [0, 1]).
    /// 2. Timestamp bucket 900s boundary alignment.
    /// 3. Epoch alignment with timestamp bucket.
    /// 4. Epoch freshness window (`[current_epoch - max_drift, current_epoch + max_drift]`).
    /// 5. Node admission gating (node must exist in consensus directory).
    /// 6. Anti-replay verification (one submission per node per epoch).
    /// 7. Cryptographic ML-DSA-65 signature verification over RFC 8785 canonical unsigned bytes.
    pub fn verify_and_admit(
        delta: &KnowledgeDelta,
        registry: &dyn AdmittedNodeRegistry,
        anti_replay: &mut DeltaReplayTracker,
        current_epoch: u64,
        max_epoch_drift: u64,
    ) -> Result<(), DeltaError> {
        // 1. Syntactic and range validation
        Self::validate_delta_syntax(delta)?;

        // 2. Epoch freshness window check
        Self::check_epoch_freshness(delta.epoch, current_epoch, max_epoch_drift)?;

        // 3. Node admission check
        let verifying_key = registry
            .get_verifying_key(&delta.node_id)
            .ok_or_else(|| DeltaError::UnauthorizedNode(delta.node_id.clone()))?;

        if verifying_key.len() != MLDSA65_PK_LEN {
            return Err(DeltaError::UnauthorizedNode(format!(
                "Node '{}' has invalid verifying key length ({} != {})",
                delta.node_id,
                verifying_key.len(),
                MLDSA65_PK_LEN
            )));
        }

        // 4. Anti-replay check (One Delta Per Epoch)
        if anti_replay.has_submitted(&delta.node_id, delta.epoch) {
            return Err(DeltaError::ReplayedSubmission {
                node_id: delta.node_id.clone(),
                epoch: delta.epoch,
            });
        }

        // 5. Cryptographic signature verification over RFC 8785 canonical bytes
        Self::verify_signature_only(delta, &verifying_key)?;

        // 6. Record in anti-replay tracker once cryptographically confirmed
        anti_replay.check_and_record(&delta.node_id, delta.epoch)?;

        Ok(())
    }

    /// Verifies syntax and internal structural consistency without mutating anti-replay or querying admission.
    pub fn validate_delta_syntax(delta: &KnowledgeDelta) -> Result<(), DeltaError> {
        // Protocol version check
        if delta.protocol_version != ZDIL_PROTOCOL_VERSION {
            return Err(DeltaError::UnsupportedProtocolVersion(
                delta.protocol_version.clone(),
            ));
        }

        if delta.node_id.trim().is_empty() {
            return Err(DeltaError::EmptyNodeId);
        }

        if delta.epoch == 0 {
            return Err(DeltaError::InvalidEpoch {
                epoch: 0,
                reason: "epoch must be greater than zero".to_string(),
            });
        }

        if delta.timestamp_bucket == 0 {
            return Err(DeltaError::Validation(
                ValidationError::InvalidTimestampBucket,
            ));
        }

        // 15-minute boundary alignment check
        if !is_bucket_boundary(delta.timestamp_bucket) {
            return Err(DeltaError::UnalignedTimestampBucket(delta.timestamp_bucket));
        }

        // Timestamp bucket to epoch alignment check
        let bucket_epoch = compute_epoch(delta.timestamp_bucket);
        if delta.epoch != bucket_epoch && bucket_epoch != 0 {
            return Err(DeltaError::EpochBucketMismatch {
                epoch: delta.epoch,
                bucket_epoch,
            });
        }

        // Validate nested observations
        let content = delta.content();
        content.validate().map_err(DeltaError::Validation)?;

        // Signature hex and length pre-checks
        if delta.signature.trim().is_empty() {
            return Err(DeltaError::Validation(ValidationError::EmptySignature));
        }

        let sig_bytes = hex::decode(&delta.signature)
            .map_err(|e| DeltaError::InvalidSignatureHex(e.to_string()))?;

        if sig_bytes.len() != MLDSA65_SIG_LEN {
            return Err(DeltaError::InvalidSignatureLength {
                expected: MLDSA65_SIG_LEN,
                actual: sig_bytes.len(),
            });
        }

        Ok(())
    }

    /// Validates the ML-DSA-65 signature against the given verifying key.
    ///
    /// Critical invariant: Canonicalizes `delta.content()` using RFC 8785 and verifies
    /// over the exact canonical bytes. Never verifies over non-canonical or outer JSON.
    pub fn verify_signature_only(
        delta: &KnowledgeDelta,
        verifying_key: &[u8],
    ) -> Result<(), DeltaError> {
        if verifying_key.len() != MLDSA65_PK_LEN {
            return Err(DeltaError::InvalidSignature);
        }

        let sig_bytes = hex::decode(&delta.signature)
            .map_err(|e| DeltaError::InvalidSignatureHex(e.to_string()))?;

        if sig_bytes.len() != MLDSA65_SIG_LEN {
            return Err(DeltaError::InvalidSignatureLength {
                expected: MLDSA65_SIG_LEN,
                actual: sig_bytes.len(),
            });
        }

        // Re-extract unsigned content and canonicalize via RFC 8785
        let content = delta.content();
        let canonical_bytes = content
            .to_canonical_bytes()
            .map_err(|e| DeltaError::CanonicalizationFailed(e.to_string()))?;

        // Cryptographic verification
        if !ml_dsa65_verify(verifying_key, &canonical_bytes, &sig_bytes) {
            return Err(DeltaError::InvalidSignature);
        }

        Ok(())
    }

    /// Checks if delta epoch is within acceptable drift window relative to current consensus epoch.
    pub fn check_epoch_freshness(
        delta_epoch: u64,
        current_epoch: u64,
        max_drift: u64,
    ) -> Result<(), DeltaError> {
        if delta_epoch + max_drift < current_epoch {
            return Err(DeltaError::StaleEpoch {
                delta_epoch,
                current_epoch,
            });
        }
        if delta_epoch > current_epoch + max_drift {
            return Err(DeltaError::FutureEpoch {
                delta_epoch,
                current_epoch,
            });
        }
        Ok(())
    }

    /// Parses and verifies a raw JSON string payload into a valid `KnowledgeDelta`.
    pub fn parse_and_verify(
        json_str: &str,
        registry: &dyn AdmittedNodeRegistry,
        anti_replay: &mut DeltaReplayTracker,
        current_epoch: u64,
        max_epoch_drift: u64,
    ) -> Result<KnowledgeDelta, DeltaError> {
        let delta: KnowledgeDelta =
            serde_json::from_str(json_str).map_err(|e| DeltaError::MalformedJson(e.to_string()))?;

        Self::verify_and_admit(
            &delta,
            registry,
            anti_replay,
            current_epoch,
            max_epoch_drift,
        )?;

        Ok(delta)
    }
}
