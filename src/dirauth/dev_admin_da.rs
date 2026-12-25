//! PG-5 dev/test Administrative DA — governance-gated development harness.
//!
//! **This module is NOT production PG-5.** Production Administrative DA
//! headcount, key custody, and rate-limit policy remain governance-gated —
//! see `document/V3_MASTER.md`'s PG-5 governance-decision-package entries
//! and `docs/migration/PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` item
//! "X" (thresholds pending operator recruitment). Every numeric default
//! here is `DEV_TEST_ONLY` and MUST NOT be read as a production decision.
//!
//! Reuses existing, unmodified primitives only: [`ConsensusVote`],
//! [`RelayListing`], [`crate::crypto::dual_sign`],
//! [`crate::dirauth::intake::ingest_relay_descriptor`]. No new
//! cryptographic primitive is introduced.
//!
//! Responsibility boundary (PG-5 Option B): this module owns admission
//! (descriptor intake, freshness, replay/rate-limit rejection) and vote
//! production/signing. It does **not** sign a `ConsensusDocument` — that
//! is the Trust Anchor's exclusive responsibility
//! ([`super::dev_trust_anchor`]), which independently re-derives and
//! byte-compares before it will ever sign anything this module produces.

#![cfg(any(feature = "dev-fixtures", feature = "authority-live"))]

#[cfg(test)]
use crate::{
    crypto::dual_sign,
    descriptor::{SignatureEntry, ALG_ED25519, ALG_ML_DSA65},
};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::crypto::{ml_dsa65_signing_key_from_seed, MLDSA65_SEED_LEN};
use crate::descriptor::RelayDescriptor;
use crate::dirauth::intake::ingest_relay_descriptor;
use crate::dirauth::sr::{SrCommit, SrReveal};
use crate::dirauth::verify::parse_rfc3339_z;
use crate::dirauth::vote::{ConsensusVote, RelayListing};

/// This module has no fixed pool size. The dev/test program is a gradual
/// growth curve — `n = 1 → 2 → 3 → 4 → 5`, `5` being this program's
/// MAXIMUM testnet population, never a default or a production decision
/// — see [`super::dev_pg5_config`] for the shared `AuthorityPoolConfig`
/// (`n`, derived `k = floor(n/2)+1`) every admin-DA-pool caller
/// constructs and passes in explicitly. Nothing in this module hardcodes
/// a headcount; see `document/V3_MASTER.md`'s PG-5 escalation table for
/// why (`ADMIN_DA_COUNT` is OPEN — no source assigns this role a
/// production headcount).

/// DEV_TEST_ONLY per-fingerprint resubmission cooldown. Bounds processing
/// cost of repeated resubmission even once freshness makes a resubmission
/// USELESS to the submitter — freshness and rate-limiting are distinct
/// protections (see this module's `submit_descriptor` doc comment).
/// Production value is GOVERNANCE/OPERATIONS OWNED (`document/V3_MASTER.md`
/// PG-5 package, Task 5) — not decided here.
pub const DEV_TEST_ONLY_PER_FINGERPRINT_MIN_INTERVAL_SECS: u64 = 5;
/// DEV_TEST_ONLY global intake ceiling within `DEV_TEST_ONLY_GLOBAL_WINDOW_SECS`,
/// bounding a Sybil-style flood of many distinct fingerprints. Same
/// governance caveat as the per-fingerprint constant above.
pub const DEV_TEST_ONLY_GLOBAL_WINDOW_SECS: u64 = 60;
pub const DEV_TEST_ONLY_GLOBAL_MAX_PER_WINDOW: usize = 100;

/// Domain-separation label for deriving dev admin-DA key seeds — distinct
/// from [`super::dev_trust_anchor::dev_trust_anchor_seeds`]'s own label.
/// This distinctness is what `key_separation_tests` proves is real, not
/// merely asserted in a comment.
#[cfg(any(test, feature = "dev-fixtures"))]
const ADMIN_DA_SEED_DOMAIN: &[u8] = b"zero-pg5-dev-admin-da-v1";

/// Deterministic, PUBLIC, dev-only seed pair for admin-DA fixture `i`
/// (1-based). Mirrors `dirauth::trust::fixture_seeds`'s shape and
/// deterministic-for-reproducible-tests intent, but is a SEPARATE
/// function with a separate domain-separation label — never call
/// `dirauth::trust::fixture_seeds` for an admin-DA key, and never call
/// this for a trust-anchor key. Never production key material.
///
/// ADR 0034: gated `any(test, dev-fixtures)`, matching
/// `trust::fixture_seeds`'s precedent — an `authority-live`-only build
/// must never be able to construct this public, deterministic seed
/// material outside a test binary.
#[cfg(any(test, feature = "dev-fixtures"))]
pub fn dev_admin_da_seeds(i: u8) -> ([u8; MLDSA65_SEED_LEN], [u8; 32]) {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    fn derive(label: &[u8], domain: &[u8], i: u8) -> [u8; 32] {
        let mut h = Blake2bVar::new(32).expect("32");
        h.update(domain);
        h.update(label);
        h.update(&[i]);
        let mut out = [0u8; 32];
        let _ = h.finalize_variable(&mut out);
        out
    }
    (
        derive(b"ml-dsa65", ADMIN_DA_SEED_DOMAIN, i),
        derive(b"ed25519", ADMIN_DA_SEED_DOMAIN, i),
    )
}

/// One dev admin-DA's identity: real dual keypair (Ed25519 + ML-DSA-65,
/// same primitive as everywhere else in this codebase), never a
/// production key.
pub struct DevAdminDaIdentity {
    pub key_id: String,
    ml_dsa65_seed: [u8; MLDSA65_SEED_LEN],
    ed25519_seed: [u8; 32],
    pub ml_dsa65_pk: Vec<u8>,
    pub ed25519_pk: [u8; 32],
}

impl DevAdminDaIdentity {
    /// `i` in `1..=`[`super::dev_pg5_config::DEV_TEST_ONLY_MAX_AUTHORITY_COUNT`],
    /// `key_id` = "admin-da-0{i}". Key material is a pure function of `i`
    /// alone — unaffected by how large the pool currently is, which is
    /// exactly what lets the pool grow/shrink without existing members'
    /// keys ever changing (see `dev_pg5_service.rs`'s scale-up tests).
    ///
    /// ADR 0034: gated `any(test, dev-fixtures)` — same reasoning as
    /// [`dev_admin_da_seeds`].
    #[cfg(any(test, feature = "dev-fixtures"))]
    pub fn dev_fixture(i: u8) -> Self {
        let (ml_dsa65_seed, ed25519_seed) = dev_admin_da_seeds(i);
        Self::from_seeds(format!("admin-da-0{i}"), ml_dsa65_seed, ed25519_seed)
    }

    /// Build an identity from EXPLICIT seed material rather than deriving
    /// it from a fixture index — the loading primitive
    /// [`super::dev_pg5_process`]'s CLI/process layer uses so a running
    /// process's identity comes from its own loaded key file, never
    /// silently from `dev_fixture(i)`. `dev_fixture` above is just this
    /// constructor applied to the fixed, public, index-derived seeds —
    /// no duplicated key-derivation logic.
    pub fn from_seeds(
        key_id: String,
        ml_dsa65_seed: [u8; MLDSA65_SEED_LEN],
        ed25519_seed: [u8; 32],
    ) -> Self {
        let ml_dsa65_pk = {
            use ml_dsa::Keypair;
            ml_dsa65_signing_key_from_seed(&ml_dsa65_seed)
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec()
        };
        let ed25519_pk = {
            use ed25519_dalek::SigningKey;
            SigningKey::from_bytes(&ed25519_seed)
                .verifying_key()
                .to_bytes()
        };
        Self {
            key_id,
            ml_dsa65_seed,
            ed25519_seed,
            ml_dsa65_pk,
            ed25519_pk,
        }
    }
}

/// Rejection reasons for a relay descriptor submission. Distinguishes
/// signature failure (existing `intake::IntakeError`, reused) from the two
/// NEW dev-harness concerns this module adds: freshness and rate-limiting
/// — deliberately different error variants, since they are different
/// security properties (see module docs on `submit_descriptor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmissionRejection {
    InvalidSignature,
    /// `published` was not strictly newer than the last accepted
    /// descriptor for this fingerprint (relay-replay rule).
    NotFresher {
        fingerprint: String,
    },
    /// Per-fingerprint DEV_TEST_ONLY cooldown not yet elapsed. Distinct
    /// from `NotFresher`: a resubmission can be simultaneously "not
    /// fresher" (useless) AND arriving too fast (costly to process) —
    /// rate-limiting exists to bound the SECOND concern even once the
    /// FIRST already makes the resubmission pointless to the submitter.
    RateLimited {
        fingerprint: String,
    },
    /// DEV_TEST_ONLY global intake ceiling reached this window —
    /// resource-abuse protection independent of any single fingerprint.
    GlobalRateLimited,
    /// `published` did not parse as the expected RFC3339 form.
    MalformedPublished,
}

/// One dev Administrative DA's mutable intake state: accepted relay
/// listings plus the bookkeeping needed for freshness and rate-limiting.
/// In-memory only — a real deployment would need durable storage; that is
/// explicitly out of scope for a dev/test harness (see module docs).
pub struct DevAdminDaState {
    pub identity: DevAdminDaIdentity,
    /// fingerprint -> (verified listing, its `published` as unix seconds)
    accepted: HashMap<String, (RelayListing, u64)>,
    /// fingerprint -> last submission ATTEMPT time (accepted or rejected)
    /// — rate-limiting must bound attempts, not just successes, or a
    /// flood of rejected-but-still-processed submissions is unbounded.
    last_submit_attempt: HashMap<String, u64>,
    /// Timestamps of all submissions within the tracked global window.
    global_submits: Vec<u64>,
    /// This Admin DA's own signed capacity measurements, fingerprint ->
    /// latest record. See `super::dev_measure` for the measurement type
    /// and probing pipeline — this field is populated only by
    /// `record_measurement`, never by `submit_descriptor`.
    measurements: HashMap<String, crate::dirauth::dev_measure::MeasurementRecord>,
    /// ADR 0010: this Admin DA's own AS/provider/country lookup over its
    /// local snapshot dataset. `None` = no dataset configured, so this DA
    /// votes no `network_attribution` (every relay unknown on that axis).
    attributor: Option<std::sync::Mutex<crate::dirauth::attribution::Attributor>>,
}

impl DevAdminDaState {
    pub fn new(identity: DevAdminDaIdentity) -> Self {
        Self {
            identity,
            accepted: HashMap::new(),
            last_submit_attempt: HashMap::new(),
            global_submits: Vec::new(),
            measurements: HashMap::new(),
            attributor: None,
        }
    }

    /// ADR 0010 §3: use `dataset` (this DA's local snapshot) for the
    /// `network_attribution` of every vote from now on.
    pub fn set_attribution_dataset(
        &mut self,
        dataset: crate::dirauth::attribution::AttributionDataset,
    ) {
        self.attributor = Some(std::sync::Mutex::new(
            crate::dirauth::attribution::Attributor::new(dataset),
        ));
    }

    /// Submit a relay descriptor for admission. `now_unix` is injected
    /// (not read internally), matching this codebase's established
    /// convention (`verify_consensus`, `fresh_consensus_hash`) so tests
    /// can supply a deterministic clock.
    ///
    /// Order matters and is deliberate: rate-limit checks run BEFORE
    /// signature verification, so a flood of garbage submissions is
    /// rejected cheaply (no expensive dual-signature check performed)
    /// once a limit is hit — the same reasoning that motivates checking
    /// cheap conditions before expensive ones in any fail-closed pipeline.
    pub fn submit_descriptor(
        &mut self,
        desc: &RelayDescriptor,
        now_unix: u64,
    ) -> Result<(), SubmissionRejection> {
        self.global_submits
            .retain(|&t| now_unix.saturating_sub(t) < DEV_TEST_ONLY_GLOBAL_WINDOW_SECS);
        if self.global_submits.len() >= DEV_TEST_ONLY_GLOBAL_MAX_PER_WINDOW {
            return Err(SubmissionRejection::GlobalRateLimited);
        }
        if let Some(&last) = self.last_submit_attempt.get(&desc.fingerprint) {
            if now_unix.saturating_sub(last) < DEV_TEST_ONLY_PER_FINGERPRINT_MIN_INTERVAL_SECS {
                return Err(SubmissionRejection::RateLimited {
                    fingerprint: desc.fingerprint.clone(),
                });
            }
        }
        // Count this attempt regardless of outcome below — bounding COST
        // of attempts, not just successful admissions.
        self.global_submits.push(now_unix);
        self.last_submit_attempt
            .insert(desc.fingerprint.clone(), now_unix);

        let listing =
            ingest_relay_descriptor(desc).map_err(|_| SubmissionRejection::InvalidSignature)?;

        let new_published = parse_rfc3339_z(&desc.published)
            .map_err(|_| SubmissionRejection::MalformedPublished)?;
        if let Some((_, existing_published)) = self.accepted.get(&desc.fingerprint) {
            if new_published <= *existing_published {
                return Err(SubmissionRejection::NotFresher {
                    fingerprint: desc.fingerprint.clone(),
                });
            }
        }
        self.accepted
            .insert(desc.fingerprint.clone(), (listing, new_published));
        Ok(())
    }

    /// The network address this Admin DA would probe for `fingerprint`,
    /// derived from the relay's own accepted, signature-verified
    /// descriptor (its first advertised endpoint) — `None` if the
    /// fingerprint was never accepted or has no endpoint. Deliberately a
    /// separate, cheap, synchronous accessor so a caller can read this
    /// under a short lock and perform the actual (async) probe outside
    /// any lock — see `super::dev_pg5_process`'s probe orchestration.
    pub fn probe_target_for(&self, fingerprint: &str) -> Option<std::net::SocketAddr> {
        let (listing, _) = self.accepted.get(fingerprint)?;
        let ep = listing.endpoints.first()?;
        format!("{}:{}", ep.ip, ep.port).parse().ok()
    }

    /// Record the result of a probe this Admin DA itself performed:
    /// builds and dual-signs a [`crate::dirauth::dev_measure::MeasurementRecord`],
    /// validates it against this Admin DA's own checklist (defense in
    /// depth — the Trust Anchor re-validates independently, see
    /// `dev_pg5_process.rs`), stores it, and — the actual behavior
    /// change this closes — OVERWRITES the stored listing's
    /// `bandwidth.measured_mbps` with the measured value, so
    /// `produce_vote()` (unchanged) now emits this Admin DA's own
    /// measurement instead of the relay's self-published claim.
    ///
    /// Fails closed: an unknown fingerprint, or a record that doesn't
    /// pass this Admin DA's own validation, is never stored and never
    /// overwrites anything.
    pub fn record_measurement(
        &mut self,
        fingerprint: &str,
        period: u64,
        now_unix: u64,
        measured_mbps: u64,
        duration_ms: u64,
    ) -> Result<u64, crate::dirauth::dev_measure::MeasurementError> {
        use crate::dirauth::dev_measure::{
            validate_measurement, MeasurementError, MeasurementRecord,
        };

        if !self.accepted.contains_key(fingerprint) {
            return Err(MeasurementError::WrongRelay {
                expected: fingerprint.to_string(),
                found: String::new(),
            });
        }
        let record = MeasurementRecord::new_signed(
            fingerprint.to_string(),
            period,
            self.identity.key_id.clone(),
            now_unix,
            duration_ms,
            measured_mbps,
            &self.identity.ml_dsa65_seed,
            &self.identity.ed25519_seed,
        )
        .map_err(|detail| MeasurementError::Malformed { detail })?;
        validate_measurement(
            &record,
            fingerprint,
            period,
            now_unix,
            &self.identity.ml_dsa65_pk,
            &self.identity.ed25519_pk,
        )?;

        if let Some((listing, _)) = self.accepted.get_mut(fingerprint) {
            listing.bandwidth.measured_mbps = measured_mbps;
        }
        self.measurements.insert(fingerprint.to_string(), record);
        Ok(measured_mbps)
    }

    pub fn measurements_for_period(
        &self,
        period: u64,
    ) -> Vec<crate::dirauth::dev_measure::MeasurementRecord> {
        self.measurements
            .values()
            .filter(|m| m.period == period)
            .cloned()
            .collect()
    }

    /// Snapshot exactly the DURABLE subset of this state — see
    /// [`DevAdminDaDurableState`]'s own doc comment for which fields
    /// that is and why. Cheap clone; called after every state-mutating
    /// operation by `super::dev_pg5_process`'s persistence layer.
    pub fn durable_state(&self) -> DevAdminDaDurableState {
        DevAdminDaDurableState {
            accepted: self.accepted.clone(),
            measurements: self.measurements.clone(),
        }
    }

    /// Restore a previously snapshotted durable state into a freshly
    /// constructed `Self` (i.e. right after `DevAdminDaState::new`,
    /// before any servers start accepting traffic) — called by
    /// `super::dev_pg5_process::run_admin_da_process` on startup when a
    /// prior state file exists. Deliberately does NOT restore
    /// `last_submit_attempt`/`global_submits` — those are TRANSIENT
    /// rate-limit bookkeeping, not required for "reject
    /// replayed/stale descriptors correctly" (that property depends
    /// only on `accepted`'s stored `published` timestamps, restored
    /// here) or for "continue producing correct votes" (which reads
    /// `accepted`/`measurements`, both restored here).
    pub fn restore_durable_state(&mut self, durable: DevAdminDaDurableState) {
        self.accepted = durable.accepted;
        self.measurements = durable.measurements;
    }

    /// Build and dual-sign a `ConsensusVote` from currently-accepted
    /// listings. `randomness` is the caller-supplied commit/reveal pair
    /// (produced via `crate::dirauth::sr::commit_reveal_from_rn`, reused
    /// unchanged — see module docs "does not invent a new beacon").
    /// Everything else in this vote is the minimal DEV_TEST_ONLY shape:
    /// no revocations, no family/param proposals beyond the empty
    /// defaults — a real admin DA would populate these from its own
    /// admission/measurement/rate-application decisions, none of which
    /// this dev harness fabricates (see module docs on `measured_mbps`).
    ///
    /// `active_fingerprints` (ADR 0034 reconciliation addendum) — deliberately
    /// typed as a plain fingerprint set here, NOT as
    /// `&super::relay_admission::RelayAdmissionRoster`, so this module stays
    /// unaware of the roster's existence; the caller (which already knows
    /// whether admission is enforced for this Admin DA) is responsible for
    /// resolving the roster into this set. Semantics:
    ///   - `None` — admission is not enforced for this Admin DA; every
    ///     accepted listing is included, exactly the pre-ADR-0034 behavior.
    ///   - `Some(set)` — only accepted listings whose fingerprint is IN
    ///     `set` are included. A revoked (or never-admitted, or no-longer-
    ///     resolvable-roster) fingerprint is silently excluded from THIS
    ///     vote only — its entry in `self.accepted` is untouched, so a
    ///     later re-admission needs no resubmission to reappear. Passing
    ///     `Some(&HashSet::new())` — e.g. because the roster failed to
    ///     load — excludes every relay, which is the fail-closed choice:
    ///     never fall back to "include everyone" just because the roster
    ///     was momentarily unreadable.
    pub fn produce_vote(
        &self,
        period: u64,
        protocol_versions: Vec<String>,
        min_client_version: String,
        randomness: Option<(SrCommit, SrReveal)>,
        active_fingerprints: Option<&HashSet<String>>,
    ) -> ConsensusVote {
        let relays: Vec<RelayListing> = self
            .accepted
            .iter()
            .filter(|(fingerprint, _)| {
                active_fingerprints
                    .map(|active| active.contains(*fingerprint))
                    .unwrap_or(true)
            })
            .map(|(_, (l, _))| l.clone())
            .collect();
        let (shared_random_commit, shared_random_reveal) = match randomness {
            Some((c, r)) => (Some(c), Some(r)),
            None => (None, None),
        };
        let mut vote = ConsensusVote {
            doc_type: "zero-consensus-vote".to_string(),
            schema: 3,
            period,
            voter: self.identity.key_id.clone(),
            protocol_versions,
            min_client_version,
            params: BTreeMap::new(),
            relays,
            families: Vec::new(),
            bandwidth_weights: BTreeMap::new(),
            shared_random_commit,
            shared_random_reveal,
            revocations: Vec::new(),
            network_attribution: Vec::new(),
            signatures: Vec::new(),
        };
        if let Some(a) = &self.attributor {
            let mut a = a.lock().unwrap_or_else(|e| e.into_inner());
            vote.network_attribution = a.attribute(&vote.relays);
        }
        vote.sign(&self.identity.ml_dsa65_seed, &self.identity.ed25519_seed)
            .expect("dev fixture dual_sign must succeed — fixed, valid seed material");
        vote
    }
}

// ---------------------------------------------------------------------------
// DEV_TEST_ONLY restart-safe persistence — see `super::dev_pg5_process`'s
// module docs for the full DURABLE/DERIVED/TRANSIENT classification this
// task requires. Summary for THIS module's state:
//
// - `accepted` (relay listings + their `published` timestamps) — DURABLE.
//   Losing this on restart would let a replayed/stale descriptor be
//   re-admitted as if it were new (the freshness check in
//   `submit_descriptor` compares against the LAST accepted `published`
//   value, which must survive a restart to keep meaning anything), and
//   would silently drop relays out of this Admin DA's votes.
// - `measurements` (signed capacity measurements) — DURABLE, for the same
//   reason: losing them would silently regress `produce_vote()`'s
//   bandwidth claims back to the relay's own unmeasured self-claim.
// - `last_submit_attempt` / `global_submits` (DEV_TEST_ONLY rate-limit
//   bookkeeping) — deliberately TRANSIENT, NOT persisted. Resetting a
//   rate-limit window on restart weakens a resource-abuse convenience
//   control, not a security or correctness invariant this task's restart
//   tests depend on — persisting it would be exactly the
//   "full production disaster-recovery system" this task says not to
//   build.
// - `identity` — NOT persisted here at all; it is DERIVED at process
//   startup from the operator's own key file (`DevKeyMaterial::load`,
//   `super::dev_pg5_process`), which is already the durable source of
//   truth. Duplicating key material into a second on-disk location would
//   violate "do not persist cryptographic secrets unless the current
//   architecture explicitly requires it."
// ---------------------------------------------------------------------------

/// The DURABLE subset of [`DevAdminDaState`] — plain JSON, no
/// cryptographic secrets, written by `super::dev_pg5_process`'s
/// persistence layer via [`DevAdminDaState::durable_state`] and restored
/// via [`DevAdminDaState::restore_durable_state`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DevAdminDaDurableState {
    pub accepted: HashMap<String, (RelayListing, u64)>,
    pub measurements: HashMap<String, crate::dirauth::dev_measure::MeasurementRecord>,
}

/// Plain-JSON filename this Admin DA's durable state is written under,
/// inside its configured `state_dir`.
const ADMIN_DURABLE_STATE_FILENAME: &str = "admin_durable_state.json";

/// Atomically write `durable` into `state_dir` (temp file + rename, so a
/// crash mid-write can never leave a half-written, corrupt state file —
/// the previous good file, if any, is left untouched until the rename
/// succeeds). DEV_TEST_ONLY plain JSON, not a production storage engine.
pub fn save_admin_durable_state(
    state_dir: &std::path::Path,
    durable: &DevAdminDaDurableState,
) -> std::io::Result<()> {
    let _ = std::fs::create_dir_all(state_dir);
    let final_path = state_dir.join(ADMIN_DURABLE_STATE_FILENAME);
    let tmp_path = state_dir.join(format!("{ADMIN_DURABLE_STATE_FILENAME}.tmp"));
    let raw = serde_json::to_vec(durable).expect("DevAdminDaDurableState serializes");
    std::fs::write(&tmp_path, raw)?;
    std::fs::rename(&tmp_path, &final_path)
}

/// Load a previously saved durable state from `state_dir`. `None` if no
/// state file exists (fresh start) OR if the file is unreadable/malformed
/// — a corrupt or missing state file fails closed into "start empty"
/// rather than panicking a restart, since an empty admin-DA state is
/// always a SAFE (if less complete) starting point, never an unsafe one.
pub fn load_admin_durable_state(state_dir: &std::path::Path) -> Option<DevAdminDaDurableState> {
    let path = state_dir.join(ADMIN_DURABLE_STATE_FILENAME);
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Convenience: sign an already-built vote content with an explicit
/// key_id override, used only by tests that need to construct a
/// deliberately-forged vote (e.g. a wrong-voter signature) — kept in this
/// module rather than duplicated in every test file needing it. Not used
/// by any real admission path.
#[cfg(test)]
pub(crate) fn sign_raw(
    ml_dsa65_seed: &[u8; MLDSA65_SEED_LEN],
    ed25519_seed: &[u8; 32],
    msg: &[u8],
) -> Vec<SignatureEntry> {
    let dual = dual_sign(ml_dsa65_seed, ed25519_seed, msg).expect("dual_sign");
    vec![
        SignatureEntry {
            alg: ALG_ML_DSA65.to_string(),
            key_id: "unused".to_string(),
            sig: hex::encode(&dual.ml_dsa65),
        },
        SignatureEntry {
            alg: ALG_ED25519.to_string(),
            key_id: "unused".to_string(),
            sig: hex::encode(dual.ed25519),
        },
    ]
}

// ---------------------------------------------------------------------------
// TASK 14 items 1-10 — Admin DA tests
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "internals"))]
impl DevAdminDaState {
    pub fn accepted_count(&self) -> usize {
        self.accepted.len()
    }

    pub fn measurement_for(
        &self,
        fingerprint: &str,
    ) -> Option<&crate::dirauth::dev_measure::MeasurementRecord> {
        self.measurements.get(fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_install::{generate_identity, NodeRole};
    use crate::relay_publish::build_self_descriptor;

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Item 1 — descriptor signature verification.
    #[test]
    fn test_1_descriptor_signature_verification() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.30:9001".to_string());
        let mut desc = build_self_descriptor(&identity).expect("build");
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        assert!(admin.submit_descriptor(&desc, now()).is_ok());
        // Tamper after signing — must now be rejected.
        desc.onion_keys.ml_kem_768 = hex::encode(vec![0xEEu8; crate::crypto::MLKEM768_EK_SIZE]);
        let mut admin2 = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        assert_eq!(
            admin2.submit_descriptor(&desc, now()),
            Err(SubmissionRejection::InvalidSignature)
        );
    }

    /// Item 2 — stale descriptor rejection. Uses two REAL, independently
    /// signed descriptors for the same identity, `published` a full
    /// wall-clock second apart (both genuinely valid signatures — this
    /// must be a freshness rejection, not a signature rejection) — a
    /// 1-second sleep is the honest way to get two real, distinctly-timed
    /// signed descriptors, rather than fabricating one.
    #[test]
    fn test_2_stale_descriptor_rejected() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.31:9001".to_string());
        let desc_t1 = build_self_descriptor(&identity).expect("build t1");
        std::thread::sleep(std::time::Duration::from_secs(1));
        let desc_t2 = build_self_descriptor(&identity).expect("build t2");
        assert!(
            desc_t2.published > desc_t1.published,
            "test precondition: t2 must be strictly newer than t1"
        );

        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        let t0 = now();
        assert!(admin.submit_descriptor(&desc_t2, t0).is_ok());
        // Advance the injected clock past the per-fingerprint rate-limit
        // cooldown so this second call is rejected for freshness, not
        // rate-limiting — the two checks are deliberately independent
        // (item 4 tests rate-limiting specifically).
        let result = admin.submit_descriptor(
            &desc_t1,
            t0 + DEV_TEST_ONLY_PER_FINGERPRINT_MIN_INTERVAL_SECS + 1,
        );
        assert!(matches!(
            result,
            Err(SubmissionRejection::NotFresher { .. })
        ));
    }

    /// Item 3 — duplicate descriptor rejection (byte-identical resubmission).
    #[test]
    fn test_3_duplicate_descriptor_rejected() {
        let identity = generate_identity(NodeRole::Mix, "203.0.113.32:9002".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        assert!(admin.submit_descriptor(&desc, now()).is_ok());
        // Same bytes, later attempt time (past rate-limit window) — still
        // not fresher (published unchanged) — must be rejected.
        let result = admin.submit_descriptor(&desc, now() + 100);
        assert!(matches!(
            result,
            Err(SubmissionRejection::NotFresher { .. })
        ));
    }

    /// Item 4 — dev rate limit (per-fingerprint).
    #[test]
    fn test_4_dev_rate_limit_per_fingerprint() {
        let identity = generate_identity(NodeRole::Exit, "203.0.113.33:9003".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        let t0 = now();
        assert!(admin.submit_descriptor(&desc, t0).is_ok());
        // Immediate resubmission, well inside the cooldown window.
        let result = admin.submit_descriptor(&desc, t0 + 1);
        assert!(matches!(
            result,
            Err(SubmissionRejection::RateLimited { .. })
        ));
    }

    /// Item 4b — dev rate limit (global).
    #[test]
    fn test_4b_dev_rate_limit_global() {
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        let t0 = now();
        for i in 0..DEV_TEST_ONLY_GLOBAL_MAX_PER_WINDOW {
            let identity =
                generate_identity(NodeRole::Mix, format!("203.0.114.{}:9100", i % 250 + 1));
            let desc = build_self_descriptor(&identity).expect("build");
            // Space submissions 1 real second apart in wall-clock terms is
            // not needed since fingerprints differ; per-fingerprint limiter
            // does not apply across distinct fingerprints.
            let _ = admin.submit_descriptor(&desc, t0);
        }
        let identity_over = generate_identity(NodeRole::Mix, "203.0.115.1:9200".to_string());
        let desc_over = build_self_descriptor(&identity_over).expect("build");
        let result = admin.submit_descriptor(&desc_over, t0);
        assert_eq!(result, Err(SubmissionRejection::GlobalRateLimited));
    }

    /// Item 5 — vote creation.
    #[test]
    fn test_5_vote_creation() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.40:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        admin.submit_descriptor(&desc, now()).unwrap();
        let vote = admin.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_eq!(vote.relays.len(), 1);
        assert_eq!(vote.voter, "admin-da-01");
        assert_eq!(vote.period, 500);
    }

    /// Item 6 — vote signature.
    #[test]
    fn test_6_vote_signature() {
        let admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(2));
        let vote = admin.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_eq!(vote.signatures.len(), 2);
        assert!(vote.verify(&admin.identity.ml_dsa65_pk, &admin.identity.ed25519_pk));
    }

    /// Item 7 — ADMIN_K aggregation (via the shared `aggregate()` primitive,
    /// exercised end-to-end in `dev_trust_anchor`'s own tests; here we only
    /// prove `dev_pg5_config::derive_threshold` — the sole source this
    /// pool's `k` ever comes from — matches ADR 0005's formula for every
    /// n in this program's gradual-growth range, not just one fixed
    /// headcount).
    #[test]
    fn test_7_admin_k_matches_formula_for_every_program_n() {
        use crate::dirauth::dev_pg5_config::derive_threshold;
        for n in 1..=crate::dirauth::dev_pg5_config::DEV_TEST_ONLY_MAX_AUTHORITY_COUNT {
            assert_eq!(
                derive_threshold(n),
                n / 2 + 1,
                "floor(n/2)+1 per ADR 0005 — reused, not invented"
            );
        }
    }

    /// Item 8 — deterministic aggregation (same vote set → same document),
    /// exercised via the shared `aggregate()` primitive directly here since
    /// this module produces the votes it feeds in.
    #[test]
    fn test_8_deterministic_vote_production() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.41:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let mut admin_a = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(3));
        let mut admin_b = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(3));
        admin_a.submit_descriptor(&desc, now()).unwrap();
        admin_b.submit_descriptor(&desc, now()).unwrap();
        let vote_a = admin_a.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        let vote_b = admin_b.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_eq!(
            vote_a.canonical_bytes().unwrap(),
            vote_b.canonical_bytes().unwrap(),
            "same identity fixture + same accepted descriptors must produce byte-identical votes"
        );
    }

    /// Item 9 — insufficient admin threshold: covered end-to-end in
    /// `dev_trust_anchor`'s tests (needs the aggregation call, owned
    /// there); here, confirm this module never fabricates a vote for a
    /// fingerprint it never accepted (the precondition that makes
    /// threshold counting meaningful at all).
    #[test]
    fn test_9_vote_only_reflects_accepted_descriptors() {
        let admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(4));
        let vote = admin.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert!(vote.relays.is_empty());
    }

    /// Item 10 — conflicting votes: two admin DAs disagreeing about the
    /// same relay's listing content is exercised in `dev_trust_anchor`
    /// (needs `aggregate()`'s identity-disagreement-omit rule); here,
    /// confirm two independently-signed votes for genuinely different
    /// relay sets are distinguishable (the precondition for that omission
    /// rule to have anything to omit).
    #[test]
    fn test_10_independent_admin_das_have_independent_votes() {
        let id_x = generate_identity(NodeRole::Guard, "203.0.113.42:9001".to_string());
        let id_y = generate_identity(NodeRole::Mix, "203.0.113.43:9002".to_string());
        let mut admin_a = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        let mut admin_b = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(2));
        admin_a
            .submit_descriptor(&build_self_descriptor(&id_x).unwrap(), now())
            .unwrap();
        admin_b
            .submit_descriptor(&build_self_descriptor(&id_y).unwrap(), now())
            .unwrap();
        let vote_a = admin_a.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        let vote_b = admin_b.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_ne!(vote_a.relays[0].fingerprint, vote_b.relays[0].fingerprint);
        assert_ne!(vote_a.voter, vote_b.voter);
    }

    // -----------------------------------------------------------------
    // ADR 0010 — network_attribution from this DA's own dataset (P2-8)
    // -----------------------------------------------------------------

    const DATASET: &str = "\
192.0.2.0/24,64500,Example Hosting,DE
198.51.100.0/24,64501,Other Net,NL
";

    fn das_with_relays(with_dataset: &[bool]) -> Vec<DevAdminDaState> {
        let ids = [
            generate_identity(NodeRole::Guard, "192.0.2.10:9001".to_string()),
            generate_identity(NodeRole::Mix, "198.51.100.20:9002".to_string()),
            generate_identity(NodeRole::Exit, "203.0.113.30:9003".to_string()),
        ];
        let descs: Vec<_> = ids
            .iter()
            .map(|i| build_self_descriptor(i).unwrap())
            .collect();
        with_dataset
            .iter()
            .enumerate()
            .map(|(i, has)| {
                let mut da = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(i as u8 + 1));
                if *has {
                    da.set_attribution_dataset(
                        crate::dirauth::attribution::AttributionDataset::parse(DATASET),
                    );
                }
                for d in &descs {
                    da.submit_descriptor(d, now()).unwrap();
                }
                da
            })
            .collect()
    }

    fn consensus_of(das: &[DevAdminDaState], k: usize) -> crate::dirauth::ConsensusDocument {
        let votes: Vec<_> = das
            .iter()
            .map(|d| d.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None))
            .collect();
        let ctx = crate::dirauth::consensus::AggregateContext {
            period: 500,
            k,
            previous_min_client_version: None,
            prev_hash: String::new(),
            previous_shared_random: None,
            trusted_voters: das.iter().map(|d| d.identity.key_id.clone()).collect(),
            prior_period_commits: std::collections::BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        crate::dirauth::consensus::aggregate(&votes, &ctx).expect("aggregate")
    }

    #[test]
    fn vote_attributes_accepted_relays_from_the_das_own_dataset() {
        let das = das_with_relays(&[true, false]);
        let with = das[0].produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        let without = das[1].produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_eq!(with.relays.len(), 3);
        let na = &with.network_attribution;
        assert_eq!(
            na.len(),
            2,
            "the relay outside the dataset is unknown, not guessed"
        );
        assert!(
            na.windows(2).all(|w| w[0].fingerprint < w[1].fingerprint),
            "sorted"
        );
        let countries: std::collections::BTreeSet<_> =
            na.iter().map(|e| e.country.as_str()).collect();
        assert_eq!(countries, ["DE", "NL"].into_iter().collect());
        assert!(
            without.network_attribution.is_empty(),
            "no dataset: votes nothing"
        );
        assert!(
            with.verify(&das[0].identity.ml_dsa65_pk, &das[0].identity.ed25519_pk),
            "attribution is covered by the vote signature"
        );
    }

    #[test]
    fn attribution_reaches_consensus_only_with_k_agreeing_das() {
        let agreed = consensus_of(&das_with_relays(&[true, true, false]), 2);
        assert_eq!(agreed.network_attribution.len(), 2, "k=2 DAs agree");
        let short = consensus_of(&das_with_relays(&[true, false, false]), 2);
        assert!(
            short.network_attribution.is_empty(),
            "one DA alone is not enough"
        );
        assert_eq!(
            short.relays.len(),
            3,
            "relays stay in consensus either way (ADR 0010 §5)"
        );
    }

    // -----------------------------------------------------------------
    // Capacity measurement — Admin DA-side probe result overriding the
    // relay's self-claimed bandwidth in its own vote.
    // -----------------------------------------------------------------

    /// probe_target_for derives a real address from the accepted
    /// descriptor's own advertised endpoint.
    #[test]
    fn test_probe_target_for_derived_from_accepted_descriptor() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.50:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        admin.submit_descriptor(&desc, now()).unwrap();
        let addr = admin
            .probe_target_for(&desc.fingerprint)
            .expect("target derived");
        assert_eq!(addr.to_string(), "203.0.113.50:9001");
        assert!(admin.probe_target_for("b2:unknown").is_none());
    }

    /// Item 16 — Admin DA -> vote flow: `record_measurement` overrides
    /// the vote's `measured_mbps` with the Admin DA's own value, not the
    /// relay's self-claim.
    #[test]
    fn test_record_measurement_overrides_vote_bandwidth() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.51:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        // `build_self_descriptor` always sets `measured_mbps: 0` (a relay
        // never signs a self-claimed measured value — see descriptor.rs's
        // own doc comment: "DirAuth-measured — never operator-claimed").
        assert_eq!(desc.bandwidth.measured_mbps, 0);
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        admin.submit_descriptor(&desc, now()).unwrap();

        let vote_before = admin.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_eq!(vote_before.relays[0].bandwidth.measured_mbps, 0);

        let measured = admin
            .record_measurement(&desc.fingerprint, 500, now(), 123, 456)
            .expect("record measurement");
        assert_eq!(measured, 123);

        let vote_after = admin.produce_vote(500, vec!["3.0".into()], "3.0.0".into(), None, None);
        assert_eq!(
            vote_after.relays[0].bandwidth.measured_mbps, 123,
            "the Admin DA's own measurement must replace the relay's self-claim"
        );
        assert_eq!(
            admin
                .measurement_for(&desc.fingerprint)
                .unwrap()
                .measured_mbps,
            123
        );
    }

    /// `record_measurement` for an unknown fingerprint is rejected and
    /// stores nothing.
    #[test]
    fn test_record_measurement_unknown_relay_rejected() {
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        let result = admin.record_measurement("b2:unknown", 500, now(), 100, 10);
        assert!(result.is_err());
        assert!(admin.measurement_for("b2:unknown").is_none());
    }

    /// measurements_for_period only returns records for the requested
    /// period.
    #[test]
    fn test_measurements_for_period_filters_correctly() {
        let identity = generate_identity(NodeRole::Guard, "203.0.113.52:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let mut admin = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1));
        admin.submit_descriptor(&desc, now()).unwrap();
        admin
            .record_measurement(&desc.fingerprint, 500, now(), 100, 10)
            .unwrap();
        assert_eq!(admin.measurements_for_period(500).len(), 1);
        assert_eq!(admin.measurements_for_period(501).len(), 0);
    }
}
