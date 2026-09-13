//! PG-5 DEV_TEST_ONLY capacity measurement + Admin-DA-side probing.
//!
//! Fulfills the scaffold intent of ADR 0009's `MeasurementRecord`
//! (`dirauth/measure.rs` was never built — confirmed by this session's own
//! gap audits) with a DEV_TEST_ONLY implementation: [`MeasurementRecord`]
//! binds a measured capacity to a relay fingerprint, a consensus period
//! (the exact same `u64 = unix_hour` semantics [`ConsensusVote::period`]
//! already uses — no new time concept), and the measuring Admin DA's own
//! identity, dual-signed with the same [`crate::crypto::dual_sign`]
//! primitive every other signed artifact in this codebase uses. No new
//! cryptographic primitive is introduced.
//!
//! **This is NOT the production module ADR 0009 anticipated.** Every
//! numeric default here is `DEV_TEST_ONLY`. Production capacity
//! measurement and probing remain unimplemented and ungoverned — see
//! `document/V3_MASTER.md`'s PG-5 governance-decision-package and
//! `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md`.
//!
//! ## What changed in the existing flow
//!
//! Previously, `DevAdminDaState::produce_vote()` copied `bandwidth.measured_mbps`
//! verbatim from whatever a relay claimed in its own self-published
//! `RelayDescriptor` (`dirauth::intake::ingest_relay_descriptor` is a pure
//! transformation — it never overrides that field). This module adds
//! [`crate::dirauth::dev_admin_da::DevAdminDaState::record_measurement`],
//! which OVERWRITES the stored listing's `measured_mbps` with a value the
//! Admin DA independently measured and signed proof of — `produce_vote()`
//! itself needed no change; it already reads from the same stored listing.
//!
//! ## Where the measurement evidence goes
//!
//! `MeasurementRecord` is deliberately NOT added to `ConsensusVote` or
//! `ConsensusDocument` — CLAUDE.md rule 2 requires an ADR for any `spec/`
//! change, and neither type is `spec/`-frozen schema this task is
//! authorized to touch. Instead, evidence travels the same way votes do
//! in this dev harness: a new, additive `GET /measurements?period=N`
//! endpoint on the Admin DA process (`dev_pg5_process.rs`), serving this
//! module's own already-specified-by-this-module JSON shape — not a new
//! *consensus* wire format, just a new *dev-harness-internal* one, exactly
//! the same category of addition as that module's existing `GET /vote`.

#![cfg(any(feature = "dev-fixtures", feature = "authority-live"))]

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;

use crate::crypto::{dual_sign, dual_verify, DualSignature, MLDSA65_SEED_LEN};
use crate::descriptor::{SignatureEntry, ALG_ED25519, ALG_ML_DSA65};

// ---------------------------------------------------------------------------
// DEV_TEST_ONLY bounds — freshness, plausibility. None of these are
// production values; every one is named accordingly.
// ---------------------------------------------------------------------------

/// A measurement older than this (wall-clock, independent of period) is
/// stale even if it happens to still name the "current" period — bounds
/// how long a single probe result may be relied on before a fresh one is
/// required. DEV_TEST_ONLY: production freshness policy is
/// governance-gated, not decided here.
pub const DEV_TEST_ONLY_MEASUREMENT_MAX_AGE_SECS: u64 = 3600;

/// Sanity bounds a DEV_TEST_ONLY measured value must fall within to be
/// accepted at all — catches malformed/absurd values (a probe bug, not a
/// real network condition). NOT an anti-fraud control and NOT a
/// production bandwidth range.
pub const DEV_TEST_ONLY_MIN_PLAUSIBLE_MBPS: u64 = 0;
pub const DEV_TEST_ONLY_MAX_PLAUSIBLE_MBPS: u64 = 100_000;

/// DEV_TEST_ONLY probe parameters — a small fixed payload and a short
/// timeout, sized for a loopback/LAN dev test, not a real network.
pub const DEV_TEST_ONLY_PROBE_PAYLOAD_BYTES: usize = 262_144; // 256 KiB
pub const DEV_TEST_ONLY_PROBE_TIMEOUT_SECS: u64 = 5;

// ---------------------------------------------------------------------------
// MeasurementRecord — signed, bound to relay + period + measurer.
// ---------------------------------------------------------------------------

/// Unsigned measurement content — JCS signing input. Mirrors
/// `ConsensusVote`'s own content/signatures split
/// ([`super::vote::ConsensusVoteContent`]) so the sign/verify pattern is
/// identical to every other signed artifact in this codebase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementRecordContent {
    pub doc_type: String,
    pub schema: u32,
    /// The relay this measurement is about — §3.2 fingerprint format.
    pub target_fingerprint: String,
    /// Same `u64 = unix_hour` period semantics as `ConsensusVote::period`
    /// — the measurement is scoped to one consensus period, not a
    /// separately-invented expiry concept.
    pub period: u64,
    /// The Admin DA that performed this measurement — its `key_id`,
    /// same identifier space as `ConsensusVote::voter`.
    pub measurer: String,
    /// Wall-clock time the probe completed — independent of `period`,
    /// used for the freshness check `period` alone cannot express (a
    /// measurement can name the right period yet still be old).
    pub measured_at_unix: u64,
    pub duration_ms: u64,
    pub measured_mbps: u64,
}

/// Full dual-signed measurement record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementRecord {
    pub doc_type: String,
    pub schema: u32,
    pub target_fingerprint: String,
    pub period: u64,
    pub measurer: String,
    pub measured_at_unix: u64,
    pub duration_ms: u64,
    pub measured_mbps: u64,
    pub signatures: Vec<SignatureEntry>,
}

impl MeasurementRecord {
    pub fn content(&self) -> MeasurementRecordContent {
        MeasurementRecordContent {
            doc_type: self.doc_type.clone(),
            schema: self.schema,
            target_fingerprint: self.target_fingerprint.clone(),
            period: self.period,
            measurer: self.measurer.clone(),
            measured_at_unix: self.measured_at_unix,
            duration_ms: self.duration_ms,
            measured_mbps: self.measured_mbps,
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        serde_json_canonicalizer::to_vec(&self.content()).map_err(|e| format!("JCS: {e}"))
    }

    /// Build and dual-sign a fresh record. Not `pub` beyond this crate —
    /// the only intended callers are `DevAdminDaState::record_measurement`
    /// (production-shaped path) and this module's own tests (which need
    /// to construct forged/tampered records deliberately).
    pub(crate) fn new_signed(
        target_fingerprint: String,
        period: u64,
        measurer: String,
        measured_at_unix: u64,
        duration_ms: u64,
        measured_mbps: u64,
        ml_dsa65_seed: &[u8; MLDSA65_SEED_LEN],
        ed25519_seed: &[u8; 32],
    ) -> Result<Self, String> {
        let mut record = Self {
            doc_type: "zero-dev-measurement".to_string(),
            schema: 1,
            target_fingerprint,
            period,
            measurer,
            measured_at_unix,
            duration_ms,
            measured_mbps,
            signatures: vec![],
        };
        let canonical = record.canonical_bytes()?;
        let dual = dual_sign(ml_dsa65_seed, ed25519_seed, &canonical).ok_or("dual_sign failed")?;
        record.signatures = vec![
            SignatureEntry {
                alg: ALG_ML_DSA65.to_string(),
                key_id: record.measurer.clone(),
                sig: hex::encode(&dual.ml_dsa65),
            },
            SignatureEntry {
                alg: ALG_ED25519.to_string(),
                key_id: record.measurer.clone(),
                sig: hex::encode(dual.ed25519),
            },
        ];
        Ok(record)
    }

    /// Verify both signatures; `key_id` on each MUST equal `measurer` —
    /// same shape as `ConsensusVote::verify`.
    pub fn verify_signature(&self, ml_dsa65_pk: &[u8], ed25519_pk: &[u8; 32]) -> bool {
        if self.signatures.iter().any(|s| s.key_id != self.measurer) {
            return false;
        }
        let Some(ml_sig) = self
            .signatures
            .iter()
            .find(|s| s.alg == ALG_ML_DSA65)
            .and_then(|s| hex::decode(&s.sig).ok())
        else {
            return false;
        };
        let Some(ed_sig) = self
            .signatures
            .iter()
            .find(|s| s.alg == ALG_ED25519)
            .and_then(|s| hex::decode(&s.sig).ok())
            .and_then(|b| <[u8; 64]>::try_from(b).ok())
        else {
            return false;
        };
        let Ok(canonical) = self.canonical_bytes() else {
            return false;
        };
        dual_verify(
            ml_dsa65_pk,
            ed25519_pk,
            &canonical,
            &DualSignature {
                ml_dsa65: ml_sig,
                ed25519: ed_sig,
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Validation — the full checklist §6/§7/§9 of the task require, as one
// pure, reusable function. Called by the Admin DA on its own freshly-
// produced record (defense in depth) AND by the Trust Anchor on every
// piece of evidence it receives — the same code path, not two.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasurementError {
    WrongRelay { expected: String, found: String },
    WrongPeriod { expected: u64, found: u64 },
    Stale { age_secs: u64, max_age_secs: u64 },
    Malformed { detail: String },
    InvalidSignature,
    UnauthorizedMeasurer { measurer: String },
    ImplausibleValue { measured_mbps: u64 },
}

impl std::fmt::Display for MeasurementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongRelay { expected, found } => {
                write!(f, "measurement targets '{found}', expected '{expected}'")
            }
            Self::WrongPeriod { expected, found } => {
                write!(
                    f,
                    "measurement period {found} does not match expected period {expected}"
                )
            }
            Self::Stale {
                age_secs,
                max_age_secs,
            } => {
                write!(
                    f,
                    "measurement is {age_secs}s old, exceeds max age {max_age_secs}s"
                )
            }
            Self::Malformed { detail } => write!(f, "malformed measurement: {detail}"),
            Self::InvalidSignature => write!(f, "measurement signature invalid"),
            Self::UnauthorizedMeasurer { measurer } => {
                write!(f, "measurer '{measurer}' is not an authorized admin DA")
            }
            Self::ImplausibleValue { measured_mbps } => {
                write!(
                    f,
                    "measured_mbps={measured_mbps} outside DEV_TEST_ONLY plausible bounds"
                )
            }
        }
    }
}

impl std::error::Error for MeasurementError {}

/// The full validation checklist: relay identity, period, signer
/// authorization, signature, freshness, plausibility. `now_unix` is
/// injected (this codebase's established convention) so freshness is
/// deterministic in tests.
pub fn validate_measurement(
    record: &MeasurementRecord,
    expected_fingerprint: &str,
    expected_period: u64,
    now_unix: u64,
    measurer_ml_dsa65_pk: &[u8],
    measurer_ed25519_pk: &[u8; 32],
) -> Result<(), MeasurementError> {
    if record.doc_type != "zero-dev-measurement" || record.schema != 1 {
        return Err(MeasurementError::Malformed {
            detail: format!(
                "unexpected doc_type/schema: {}/{}",
                record.doc_type, record.schema
            ),
        });
    }
    if record.target_fingerprint != expected_fingerprint {
        return Err(MeasurementError::WrongRelay {
            expected: expected_fingerprint.to_string(),
            found: record.target_fingerprint.clone(),
        });
    }
    if record.period != expected_period {
        return Err(MeasurementError::WrongPeriod {
            expected: expected_period,
            found: record.period,
        });
    }
    // `measured_mbps < DEV_TEST_ONLY_MIN_PLAUSIBLE_MBPS` is a no-op today
    // (the floor is 0, and the type is unsigned) but is kept explicit so
    // this stays a two-sided bounds check if the floor is ever raised.
    #[allow(clippy::absurd_extreme_comparisons)]
    if record.measured_mbps < DEV_TEST_ONLY_MIN_PLAUSIBLE_MBPS
        || record.measured_mbps > DEV_TEST_ONLY_MAX_PLAUSIBLE_MBPS
    {
        return Err(MeasurementError::ImplausibleValue {
            measured_mbps: record.measured_mbps,
        });
    }
    if !record.verify_signature(measurer_ml_dsa65_pk, measurer_ed25519_pk) {
        return Err(MeasurementError::InvalidSignature);
    }
    let age_secs = now_unix.saturating_sub(record.measured_at_unix);
    if age_secs > DEV_TEST_ONLY_MEASUREMENT_MAX_AGE_SECS {
        return Err(MeasurementError::Stale {
            age_secs,
            max_age_secs: DEV_TEST_ONLY_MEASUREMENT_MAX_AGE_SECS,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The probe itself.
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ProbeError {
    Timeout,
    Unreachable { detail: String },
    ConnectionRefused,
    InvalidResponse { detail: String },
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "probe timed out"),
            Self::Unreachable { detail } => write!(f, "probe target unreachable: {detail}"),
            Self::ConnectionRefused => write!(f, "probe target refused connection"),
            Self::InvalidResponse { detail } => {
                write!(f, "probe target sent invalid response: {detail}")
            }
        }
    }
}

impl std::error::Error for ProbeError {}

/// MEASUREMENT METHOD = DEV_TEST_ONLY.
///
/// Connects to `addr` over real TCP, writes a fixed `payload_bytes`
/// payload, and measures wall-clock time until the same number of bytes
/// echo back — `measured_mbps = payload_bytes * 8 / elapsed_seconds /
/// 1_000_000`, a genuine (not fabricated) throughput sample of whatever
/// TCP path exists between this process and `addr`.
///
/// **Known limitations, stated plainly (do not remove this comment when
/// editing this function):**
/// - This is a controlled-network measurement (a single TCP round-trip
///   over whatever path happens to connect the two processes running
///   this dev/test — typically loopback or a LAN), not a global Internet
///   bandwidth oracle. A single sample says nothing about the relay's
///   capacity from a real client's vantage point.
/// - It is vulnerable to path-specific conditions (the prober's own
///   network segment, one-off congestion, virtualization overhead) — a
///   single measurement is not representative, which is exactly why
///   §5 of this task requires the EXISTING lower-median aggregation
///   across multiple independent Admin DAs, not trusting one sample.
/// - It targets a `start_dev_probe_echo_server` DEV_TEST_ONLY echo
///   endpoint (see below), never the real V3 relay wire protocol — this
///   function proves the measurement PIPELINE end-to-end with a real
///   socket and real elapsed time, not real V3 relay traffic capacity.
/// - It is not sufficient for production anti-fraud by itself, and it is
///   not, and must never become, a basis for slashing.
pub async fn probe_capacity_dev_test_only(
    addr: SocketAddr,
    payload_bytes: usize,
    timeout: Duration,
) -> Result<(u64, u64), ProbeError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let probe_fut = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::ConnectionRefused {
                ProbeError::ConnectionRefused
            } else {
                ProbeError::Unreachable {
                    detail: e.to_string(),
                }
            }
        })?;

        let payload = vec![0xAB_u8; payload_bytes];
        let start = std::time::Instant::now();
        stream
            .write_all(&payload)
            .await
            .map_err(|e| ProbeError::Unreachable {
                detail: e.to_string(),
            })?;

        let mut received = 0usize;
        let mut buf = vec![0u8; 65536];
        while received < payload_bytes {
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| ProbeError::Unreachable {
                    detail: e.to_string(),
                })?;
            if n == 0 {
                return Err(ProbeError::InvalidResponse {
                    detail: format!("connection closed after {received}/{payload_bytes} bytes"),
                });
            }
            received += n;
        }
        let elapsed = start.elapsed();
        let duration_ms = elapsed.as_millis().max(1) as u64;
        let mbps = ((payload_bytes as u128) * 8 * 1000 / (duration_ms as u128) / 1_000_000) as u64;
        Ok((mbps, duration_ms))
    };

    match tokio::time::timeout(timeout, probe_fut).await {
        Ok(result) => result,
        Err(_) => Err(ProbeError::Timeout),
    }
}

/// A trivial TCP echo server standing in for "a relay's network path"
/// during a DEV_TEST_ONLY probe — deliberately NOT the real V3 relay
/// wire protocol (see `probe_capacity_dev_test_only`'s doc comment).
/// Never wired into `node_loop.rs`; a real relay process does not run
/// this.
pub async fn start_dev_probe_echo_server(
    bind: &str,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((mut conn, _)) => {
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        loop {
                            match conn.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if conn.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dirauth::dev_admin_da::{dev_admin_da_seeds, DevAdminDaIdentity};

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn signed_record(
        fp: &str,
        period: u64,
        measurer_index: u8,
        measured_at: u64,
        mbps: u64,
    ) -> (MeasurementRecord, DevAdminDaIdentity) {
        let identity = DevAdminDaIdentity::dev_fixture(measurer_index);
        let (ml_seed, ed_seed) = dev_admin_da_seeds(measurer_index);
        let record = MeasurementRecord::new_signed(
            fp.to_string(),
            period,
            identity.key_id.clone(),
            measured_at,
            1234,
            mbps,
            &ml_seed,
            &ed_seed,
        )
        .expect("sign");
        (record, identity)
    }

    /// Item 1 — measurement creation.
    #[test]
    fn test_1_measurement_creation() {
        let (record, _id) = signed_record("b2:aa", 500, 1, now(), 100);
        assert_eq!(record.target_fingerprint, "b2:aa");
        assert_eq!(record.period, 500);
        assert_eq!(record.measured_mbps, 100);
        assert_eq!(record.signatures.len(), 2);
    }

    /// Item 2 — relay identity binding.
    #[test]
    fn test_2_relay_identity_binding() {
        let (record, id) = signed_record("b2:aa", 500, 1, now(), 100);
        let result = validate_measurement(
            &record,
            "b2:aa",
            500,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        assert!(result.is_ok());
    }

    /// Item 3 — DA identity binding (measurer field == signer).
    #[test]
    fn test_3_da_identity_binding() {
        let (record, _id) = signed_record("b2:aa", 500, 3, now(), 100);
        assert_eq!(record.measurer, "admin-da-03");
    }

    /// Item 4 — signature verification (valid case + tamper detection).
    #[test]
    fn test_4_signature_verification() {
        let (record, id) = signed_record("b2:aa", 500, 1, now(), 100);
        assert!(record.verify_signature(&id.ml_dsa65_pk, &id.ed25519_pk));
        let mut tampered = record.clone();
        tampered.measured_mbps = 999;
        assert!(!tampered.verify_signature(&id.ml_dsa65_pk, &id.ed25519_pk));
    }

    /// Item 5 — wrong relay rejection.
    #[test]
    fn test_5_wrong_relay_rejected() {
        let (record, id) = signed_record("b2:aa", 500, 1, now(), 100);
        let result = validate_measurement(
            &record,
            "b2:bb",
            500,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        assert!(matches!(result, Err(MeasurementError::WrongRelay { .. })));
    }

    /// Item 6 — wrong DA rejection (verifying against the wrong pubkeys).
    #[test]
    fn test_6_wrong_da_rejected() {
        let (record, _id) = signed_record("b2:aa", 500, 1, now(), 100);
        let wrong_id = DevAdminDaIdentity::dev_fixture(2);
        let result = validate_measurement(
            &record,
            "b2:aa",
            500,
            now(),
            &wrong_id.ml_dsa65_pk,
            &wrong_id.ed25519_pk,
        );
        assert!(matches!(result, Err(MeasurementError::InvalidSignature)));
    }

    /// Item 7 — wrong period rejection.
    #[test]
    fn test_7_wrong_period_rejected() {
        let (record, id) = signed_record("b2:aa", 500, 1, now(), 100);
        let result = validate_measurement(
            &record,
            "b2:aa",
            501,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        assert!(matches!(result, Err(MeasurementError::WrongPeriod { .. })));
    }

    /// Item 8 — stale measurement rejection.
    #[test]
    fn test_8_stale_measurement_rejected() {
        let old_time = now().saturating_sub(DEV_TEST_ONLY_MEASUREMENT_MAX_AGE_SECS + 100);
        let (record, id) = signed_record("b2:aa", 500, 1, old_time, 100);
        let result = validate_measurement(
            &record,
            "b2:aa",
            500,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        assert!(matches!(result, Err(MeasurementError::Stale { .. })));
    }

    /// Item 12 — malformed measurement.
    #[test]
    fn test_12_malformed_measurement_rejected() {
        let (mut record, id) = signed_record("b2:aa", 500, 1, now(), 100);
        record.schema = 99; // malformed after the fact (signature now also invalid, but schema check fires first)
        let result = validate_measurement(
            &record,
            "b2:aa",
            500,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        assert!(matches!(result, Err(MeasurementError::Malformed { .. })));
    }

    /// Item 13 — tampered measurement (value changed post-signing, but
    /// kept within DEV_TEST_ONLY plausible bounds so the signature check
    /// — not the plausibility check — is what's actually being proven).
    #[test]
    fn test_13_tampered_measurement_rejected() {
        let (mut record, id) = signed_record("b2:aa", 500, 1, now(), 100);
        record.measured_mbps = 999; // tamper, still "plausible"
        let result = validate_measurement(
            &record,
            "b2:aa",
            500,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        // Tampering changes canonical bytes, so the signature check fails.
        assert!(matches!(result, Err(MeasurementError::InvalidSignature)));
    }

    /// Item 20 — DEV_TEST_ONLY guardrail: implausible value rejected even
    /// with a valid signature over it.
    #[test]
    fn test_20_implausible_value_rejected() {
        let (record, id) =
            signed_record("b2:aa", 500, 1, now(), DEV_TEST_ONLY_MAX_PLAUSIBLE_MBPS + 1);
        let result = validate_measurement(
            &record,
            "b2:aa",
            500,
            now(),
            &id.ml_dsa65_pk,
            &id.ed25519_pk,
        );
        assert!(matches!(
            result,
            Err(MeasurementError::ImplausibleValue { .. })
        ));
    }

    // -----------------------------------------------------------------
    // Real probe tests — against the real DEV_TEST_ONLY echo server,
    // real TCP, real elapsed time.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_real_probe_against_echo_server_measures_something_real() {
        let (addr, _handle) = start_dev_probe_echo_server("127.0.0.1:0").await.unwrap();
        let (mbps, duration_ms) = probe_capacity_dev_test_only(addr, 65536, Duration::from_secs(5))
            .await
            .expect("probe succeeds against a real echo server");
        assert!(duration_ms > 0);
        // Loopback is fast but not infinite — this just proves a real
        // number came back, not a specific value (path-dependent, see
        // this function's own doc comment on limitations).
        let _ = mbps;
    }

    /// Probe timeout.
    #[tokio::test]
    async fn test_probe_timeout() {
        // A TCP listener that never reads/echoes anything will cause the
        // client write to eventually block (once OS buffers fill) or the
        // read-back to simply never complete — either way this proves
        // the timeout path fires rather than hanging forever.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Accept and hold the connection open without ever reading —
            // simulates an unresponsive relay.
            if let Ok((_conn, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        let result =
            probe_capacity_dev_test_only(addr, 50_000_000, Duration::from_millis(300)).await;
        assert!(matches!(result, Err(ProbeError::Timeout)));
    }

    /// Connection refused (no listener at all).
    #[tokio::test]
    async fn test_probe_connection_refused() {
        // Bind then immediately drop to free the port but make refusal
        // likely; use an address with nothing listening.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let result = probe_capacity_dev_test_only(addr, 1024, Duration::from_secs(2)).await;
        assert!(matches!(
            result,
            Err(ProbeError::ConnectionRefused) | Err(ProbeError::Unreachable { .. })
        ));
    }

    /// Invalid response — peer closes before echoing everything back.
    #[tokio::test]
    async fn test_probe_invalid_response_short_close() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut conn, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).await; // read some, echo nothing, then close
            }
        });
        let result = probe_capacity_dev_test_only(addr, 65536, Duration::from_secs(3)).await;
        // Depending on exact timing, the client's own write may itself
        // observe the peer's close (mapped to `Unreachable`) or the
        // write may complete before the close is visible, in which case
        // the subsequent short read-back is caught as `InvalidResponse`
        // — either way, the fail-closed property under test is that a
        // peer that doesn't echo everything back is never reported as a
        // successful measurement.
        assert!(matches!(
            result,
            Err(ProbeError::InvalidResponse { .. }) | Err(ProbeError::Unreachable { .. })
        ));
    }
}
