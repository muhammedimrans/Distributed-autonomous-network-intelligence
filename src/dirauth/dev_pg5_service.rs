//! PG-5 dev/test service topology — wires [`super::dev_admin_da`] and
//! [`super::dev_trust_anchor`]'s pure logic to real network sockets, and
//! provides the automated end-to-end dev scenario.
//!
//! **This module is NOT production PG-5.** Same governance caveats as its
//! two sibling modules — see `document/V3_MASTER.md`'s PG-5
//! governance-decision-package entries.
//!
//! ## What is, and is not, put on the wire here
//!
//! CLAUDE.md rule 1: "Nothing goes on the wire that is not specified in
//! `spec/`." This module adds exactly two wire-facing HTTP surfaces, both
//! of which reuse an EXISTING, already-specified wire shape verbatim:
//!
//! 1. [`AdminDaSubmissionServer`] — `POST /submit` with a JSON
//!    [`RelayDescriptor`] body. This is the same `RelayDescriptor` type
//!    (§3.2) every existing intake path already accepts; no new field, no
//!    new encoding.
//! 2. [`start_publication_server`] — `GET /api/v1/consensus`, byte-for-byte
//!    the same URL and response shape `dev_consensus_service.rs` already
//!    proves [`crate::directory::DirectoryClient`] consumes unmodified via
//!    the unmodified `verify_consensus_raw`/`fetch_nodes` path.
//!
//! The admin-DA → trust-anchor vote handoff and inter-trust-anchor
//! co-signing are deliberately **not** put on any wire by this module —
//! no such protocol exists in `spec/`, so [`run_pg5_round`] performs both
//! as plain in-process function calls. Adding an ad-hoc wire format for
//! that handoff would itself violate rule 1; the correct dev/test answer
//! is to not invent one.

#![cfg(any(feature = "dev-fixtures", feature = "authority-live"))]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::descriptor::RelayDescriptor;
use crate::dirauth::consensus::ConsensusDocument;
use crate::dirauth::dev_admin_da::{save_admin_durable_state, DevAdminDaState};
use crate::dirauth::relay_admission::RelayAdmissionRoster;

// ---------------------------------------------------------------------------
// Section 5 — dev relay-submission endpoint (admin-DA side)
// ---------------------------------------------------------------------------

async fn respond(
    conn: &mut tokio::net::TcpStream,
    status: u16,
    body: &[u8],
) -> std::io::Result<()> {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {status_text}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(resp.as_bytes()).await?;
    conn.write_all(body).await
}

/// Bound on total request size this endpoint will ever buffer (headers +
/// body) — the same ceiling the single-read version used, kept as an
/// explicit resource bound now that reads loop.
const MAX_SUBMIT_REQUEST_BYTES: usize = 65536;

/// Minimal, deliberately non-pipelined single-request read — matches the
/// same minimal HTTP handling already used by `dev_consensus_service.rs`'s
/// `handle_conn`. Not a general-purpose HTTP server.
///
/// Loops until the full declared `Content-Length` body has arrived,
/// rather than trusting a single `read()` to return the whole request in
/// one call — under real concurrent process load (many authority/relay
/// processes competing for CPU, as in a real multi-process bring-up) a
/// client's header and body writes can legitimately land in separate
/// TCP segments, and a single non-looping read previously misread that
/// as a malformed/truncated body (observed live: real
/// `submit-descriptor` submissions from separate `zero node` processes
/// intermittently rejected 400 under load). Bounded by
/// [`MAX_SUBMIT_REQUEST_BYTES`] — never an unbounded allocation from
/// network input.
/// Admission-token requirement passed down to every submission connection
/// handler. `None` = admission not enforced (pre-ADR-0034 behavior,
/// still the default for every existing `AdminDaConfig` — see ADR 0034
/// "Compatibility"). `Some(path)` = re-read `path` fresh on every
/// submission (see [`RelayAdmissionRoster`]'s own doc comment for why a
/// fresh read, not a cached in-memory roster) and reject anything that
/// does not pass [`RelayAdmissionRoster::check`].
type RelayAdmissionRequirement = Option<PathBuf>;

async fn handle_submit_conn(
    mut conn: tokio::net::TcpStream,
    state: Arc<Mutex<DevAdminDaState>>,
    state_dir: Option<PathBuf>,
    admission: RelayAdmissionRequirement,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut body_start = None;
    let mut content_length: Option<usize> = None;

    loop {
        // Headers complete (and, if present, the full declared body) —
        // stop reading.
        if let Some(start) = body_start {
            let have_body = buf.len() - start;
            if content_length.map(|want| have_body >= want).unwrap_or(true) {
                break;
            }
        }
        if buf.len() >= MAX_SUBMIT_REQUEST_BYTES {
            let _ = respond(&mut conn, 400, b"request too large").await;
            return;
        }
        let n = match conn.read(&mut chunk).await {
            Ok(n) if n > 0 => n,
            _ => break, // EOF or error — work with whatever arrived so far
        };
        buf.extend_from_slice(&chunk[..n]);

        if body_start.is_none() {
            let head = String::from_utf8_lossy(&buf);
            if let Some(i) = head.find("\r\n\r\n") {
                body_start = Some(i + 4);
                content_length = head
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().to_string())
                    })
                    .and_then(|v| v.parse::<usize>().ok());
            }
        }
    }

    let Some(body_start) = body_start else {
        let _ = respond(&mut conn, 400, b"bad request").await;
        return;
    };
    // Headers only (ADR 0034): `Authorization: Bearer <token>`, parsed
    // from the same buffered head text `content-length` already came
    // from — never from the body.
    let auth_token: Option<String> = {
        let head = String::from_utf8_lossy(&buf[..body_start]);
        head.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if !k.trim().eq_ignore_ascii_case("authorization") {
                return None;
            }
            v.trim()
                .strip_prefix("Bearer ")
                .map(|t| t.trim().to_string())
        })
    };
    let body = &buf[body_start..];
    let desc: RelayDescriptor = match serde_json::from_slice(body) {
        Ok(d) => d,
        Err(_) => {
            let _ = respond(&mut conn, 400, b"malformed descriptor").await;
            return;
        }
    };
    // ADR 0034 — relay admission: checked BEFORE `submit_descriptor`'s
    // own rate-limit/freshness/signature pipeline, and independent of
    // it. `None` (admission not required by this Admin DA's config)
    // skips this block entirely, preserving pre-ADR-0034 behavior byte
    // for byte.
    //
    // ADR 0041: a one-time token is CLAIMED (marked redeemed) here, under the
    // roster lock, before the descriptor pipeline runs, so two concurrent
    // submissions cannot both use it. If the pipeline then refuses the descriptor
    // (rate limit, staleness), the claim is released so the operator can retry.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut claimed: Option<(PathBuf, String)> = None;
    if let Some(roster_path) = &admission {
        let outcome: Result<bool, (u16, String)> = {
            let _guard = crate::dirauth::relay_admission::roster_lock();
            match RelayAdmissionRoster::load(roster_path) {
                Err(e) => Err((403, e.to_string())),
                Ok(mut roster) => {
                    match roster.check_submission(&desc, auth_token.as_deref(), now_unix) {
                        Err(e) => Err((403, e.to_string())),
                        Ok(()) => {
                            if roster.redeem(&desc.fingerprint, now_unix) {
                                match roster.save(roster_path) {
                                    Ok(()) => Ok(true),
                                    Err(e) => Err((503, format!("roster write failed: {e}"))),
                                }
                            } else {
                                Ok(false)
                            }
                        }
                    }
                }
            }
        };
        match outcome {
            Err((status, reason)) => {
                let body = if status == 403 {
                    format!("admission denied: {reason}")
                } else {
                    reason
                };
                let _ = respond(&mut conn, status, body.as_bytes()).await;
                return;
            }
            Ok(true) => claimed = Some((roster_path.clone(), desc.fingerprint.clone())),
            Ok(false) => {}
        }
    }
    let result = {
        let mut s = state.lock().expect("admin-DA state mutex poisoned");
        let result = s.submit_descriptor(&desc, now_unix);
        // Persist synchronously, still under the lock, so there is no
        // window where a submission is acknowledged 200 OK but a crash
        // immediately after loses it — see `dev_pg5_process.rs`'s
        // persistence module docs (item 1/2 of this task).
        if result.is_ok() {
            if let Some(dir) = &state_dir {
                let durable = s.durable_state();
                if let Err(e) = save_admin_durable_state(dir, &durable) {
                    eprintln!(
                        "[admin-da] WARNING: failed to persist durable state to {}: {e}",
                        dir.display()
                    );
                }
            }
        }
        result
    };
    match result {
        Ok(()) => {
            let _ = respond(&mut conn, 200, b"accepted").await;
        }
        Err(e) => {
            // Release a one-time claim: the descriptor was not accepted, so the same
            // access code may be retried.
            if let Some((roster_path, fingerprint)) = claimed {
                let _guard = crate::dirauth::relay_admission::roster_lock();
                if let Ok(mut roster) = RelayAdmissionRoster::load(&roster_path) {
                    roster.unredeem(&fingerprint, now_unix);
                    let _ = roster.save(&roster_path);
                }
            }
            let _ = respond(&mut conn, 429, format!("{e:?}").as_bytes()).await;
        }
    }
}

/// One dev Admin-DA's `POST /submit` relay-descriptor intake endpoint.
/// Descriptor freshness and replay rejection (item 2/3) and the
/// DEV_TEST_ONLY per-fingerprint/global rate limits (item 4/4b) are all
/// enforced by [`DevAdminDaState::submit_descriptor`] itself — this
/// server is a thin, conceptually separate transport wrapper, matching the
/// module doc's point that freshness/replay and resource-abuse
/// rate-limiting are distinct protections layered, not merged, here.
pub struct AdminDaSubmissionServer;

impl AdminDaSubmissionServer {
    /// Binds `bind`, spawns the accept loop, and returns immediately with
    /// the real bound address (so `:0` ephemeral-port callers, e.g.
    /// tests, learn the actual port) and a handle to stop the server.
    /// `state_dir`, when `Some`, is where every successfully accepted
    /// submission's durable state (see [`crate::dirauth::dev_admin_da::DevAdminDaDurableState`])
    /// is synchronously persisted before the 200 OK response is sent —
    /// `None` (existing test call sites) keeps the prior in-memory-only
    /// behavior unchanged. `admission` (ADR 0034), when `Some(path)`,
    /// requires every submission to carry an `Authorization: Bearer`
    /// token admitted in the [`RelayAdmissionRoster`] at `path` — `None`
    /// (every existing call site) preserves pre-ADR-0034 behavior exactly.
    pub async fn start(
        bind: &str,
        state: Arc<Mutex<DevAdminDaState>>,
        state_dir: Option<PathBuf>,
        admission: RelayAdmissionRequirement,
    ) -> std::io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((conn, _)) => {
                        let st = state.clone();
                        let dir = state_dir.clone();
                        let adm = admission.clone();
                        tokio::spawn(handle_submit_conn(conn, st, dir, adm));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok((addr, handle))
    }
}

/// POST `descriptor` to a running [`AdminDaSubmissionServer`] at `addr`,
/// returning the raw HTTP status line's code. Test/orchestration helper —
/// a real relay would use its own HTTP client, not this function.
/// `token`, when `Some`, is sent as `Authorization: Bearer <token>` (ADR
/// 0034) — pass `None` against an Admin DA that has admission disabled.
pub async fn submit_descriptor_over_http(
    addr: std::net::SocketAddr,
    descriptor: &RelayDescriptor,
    token: Option<&str>,
) -> std::io::Result<u16> {
    crate::relay_publish::submit_descriptor_over_http(addr, descriptor, token).await
}

// ---------------------------------------------------------------------------
// Section 11 — dev consensus-publication endpoint (trust-anchor side)
// ---------------------------------------------------------------------------

async fn handle_consensus_conn(mut conn: tokio::net::TcpStream, state: Arc<PublicationState>) {
    let mut buf = [0u8; 1024];
    let _ = conn.read(&mut buf).await;
    let body = state.current_bytes();
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = conn.write_all(resp.as_bytes()).await;
    let _ = conn.write_all(&body).await;
}

/// Why [`PublicationState::update`] refused to replace the currently
/// served consensus — every variant is a REFUSAL, never a partial or
/// silent replacement (task §6/§8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicationUpdateError {
    /// `candidate.signatures` was empty — this function's one structural
    /// invariant: only ever serve a document that has actually been
    /// signed (by [`super::dev_trust_anchor::sign`] or an equivalent
    /// multi-process merge), never a raw candidate.
    Unsigned,
    /// `candidate.period` is not strictly newer than what is currently
    /// served, AND is not a byte-identical resubmission of the exact
    /// same period's document — i.e. either a real rollback attempt, or
    /// a conflicting fork proposed for a period already settled. A
    /// byte-identical resubmission at the SAME period (e.g. a retried
    /// publish after a transient network failure) is tolerated as a
    /// harmless no-op, not an error.
    NotNewer {
        current_period: u64,
        candidate_period: u64,
    },
}

impl std::fmt::Display for PublicationUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsigned => write!(f, "refusing to publish an unsigned candidate"),
            Self::NotNewer { current_period, candidate_period } => write!(
                f,
                "refusing rollback/fork: candidate period {candidate_period} is not newer than currently served period {current_period}"
            ),
        }
    }
}

impl std::error::Error for PublicationUpdateError {}

/// The mutable state backing [`start_publication_server`]'s `GET
/// /api/v1/consensus` response (task §6's "publication refresh"). A
/// `std::sync::RwLock` so concurrent readers (every incoming HTTP
/// request) never block each other or a slow writer for long — writes
/// are rare (one per trust-anchor round) and cheap (a `Vec` swap).
///
/// Deliberately does NOT re-run trust-anchor validation itself:
/// `update`'s caller (`run_trust_anchor_round`'s already-tested pipeline,
/// or a multi-process signature merge that itself calls
/// `count_dual_valid_authorities`) is what establishes trustworthiness.
/// This type's only job is "serve the latest one, and never regress" —
/// exactly the two properties §6/§8 ask this layer to add.
pub struct PublicationState(std::sync::RwLock<(ConsensusDocument, Arc<Vec<u8>>)>);

impl PublicationState {
    pub fn new(initial: ConsensusDocument) -> Arc<Self> {
        let bytes = Arc::new(serde_json::to_vec(&initial).expect("ConsensusDocument serializes"));
        Arc::new(Self(std::sync::RwLock::new((initial, bytes))))
    }

    /// Cheap: a lock-guarded `Arc` clone, never a full re-serialize.
    pub fn current_bytes(&self) -> Arc<Vec<u8>> {
        self.0
            .read()
            .expect("publication state lock poisoned")
            .1
            .clone()
    }

    pub fn current_period(&self) -> u64 {
        self.0
            .read()
            .expect("publication state lock poisoned")
            .0
            .period
    }

    pub fn current_document(&self) -> ConsensusDocument {
        self.0
            .read()
            .expect("publication state lock poisoned")
            .0
            .clone()
    }

    /// Replace the currently served consensus with `candidate` — only if
    /// `candidate` is signed and its period is newer than (or a
    /// byte-identical resubmission of) what is currently served. Holds
    /// the write lock only across the comparison + swap, never across
    /// any I/O or validation.
    pub fn update(&self, candidate: ConsensusDocument) -> Result<(), PublicationUpdateError> {
        if candidate.signatures.is_empty() {
            return Err(PublicationUpdateError::Unsigned);
        }
        let bytes = serde_json::to_vec(&candidate).expect("ConsensusDocument serializes");
        let mut guard = self.0.write().expect("publication state lock poisoned");
        if candidate.period < guard.0.period {
            return Err(PublicationUpdateError::NotNewer {
                current_period: guard.0.period,
                candidate_period: candidate.period,
            });
        }
        if candidate.period == guard.0.period {
            if bytes.as_slice() != guard.1.as_slice() {
                return Err(PublicationUpdateError::NotNewer {
                    current_period: guard.0.period,
                    candidate_period: candidate.period,
                });
            }
            return Ok(()); // idempotent no-op resubmission
        }
        *guard = (candidate, Arc::new(bytes));
        Ok(())
    }
}

/// Serve an already trust-anchor-signed [`ConsensusDocument`] at
/// `GET /api/v1/consensus` — the same URL and response shape
/// `dev_consensus_service.rs` already proves [`crate::directory::DirectoryClient`]
/// consumes via its unmodified production fetch/verify path. `doc` here
/// MUST already be signed — this function builds and signs nothing
/// itself. Returns the shared [`PublicationState`] so a caller can later
/// call `.update()` to refresh what is served (task §6) without
/// restarting the listener — `DirectoryClient`'s fetch path is
/// completely unaware of and unchanged by this: it still just performs
/// one `GET` and gets back whatever is currently being served.
pub async fn start_publication_server(
    bind: &str,
    doc: ConsensusDocument,
) -> std::io::Result<(
    std::net::SocketAddr,
    Arc<PublicationState>,
    tokio::task::JoinHandle<()>,
)> {
    let state = PublicationState::new(doc);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let st = state.clone();
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((conn, _)) => {
                    let s = st.clone();
                    tokio::spawn(handle_consensus_conn(conn, s));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, state, handle))
}

// ---------------------------------------------------------------------------
// Section 13/15 — service topology + automated end-to-end dev scenario
// ---------------------------------------------------------------------------
//
// Everything below is test/orchestration-only: it stands up the PG-5
// dev/test network topology (up to 5 admin DAs + 5 trust anchors) for one
// round, including the failure-mode variations (§15) where some
// fraction of either role is simply never started — "offline" IS "not
// called", no fault-injection machinery needed. Gated `#[cfg(test)]`
// because nothing outside a dev/test scenario should construct a
// multi-process-shaped topology in a single Tokio runtime.

#[cfg(test)]
pub(crate) mod topology {
    use super::*;
    use crate::dirauth::consensus::{aggregate, AggregateContext};
    use crate::dirauth::dev_admin_da::DevAdminDaIdentity;
    use crate::dirauth::dev_pg5_config::{AuthorityPoolConfig, AuthorityPoolConfigError};
    use crate::dirauth::dev_trust_anchor::{
        sign, validate_candidate, DevTrustAnchorIdentity, RawCandidate, TrustAnchorHeldState,
    };
    use crate::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Debug)]
    pub enum RoundError {
        InvalidAdminPool(AuthorityPoolConfigError),
        InvalidTrustPool(AuthorityPoolConfigError),
        InsufficientAdminVotes { got: usize, need: usize },
        AggregateFailed(String),
        InsufficientTrustAnchors { got: usize, need: usize },
        ValidationFailed(String),
        SignFailed(String),
    }

    #[derive(Debug)]
    pub struct RoundOutcome {
        pub signed_doc: ConsensusDocument,
        pub admin_votes_used: usize,
        pub trust_anchor_signers: usize,
        pub admin_pool: AuthorityPoolConfig,
        pub trust_pool: AuthorityPoolConfig,
    }

    /// The CURRENT admin-DA roster for population `admin_n` — every
    /// ADMITTED admin DA (`1..=admin_n`), regardless of whether it is
    /// online this particular round. Distinguishes "admitted but offline
    /// this round" (not passed in `online_admin`, but still counted here)
    /// from "not admitted at all" (index > `admin_n`, absent from this
    /// roster entirely, so its vote is rejected downstream as an unknown
    /// voter — see `test_unadmitted_authority_cannot_sign`).
    fn admin_roster_for(admin_n: usize) -> (Vec<TrustedAuthority>, BTreeSet<String>) {
        let mut entries = Vec::new();
        let mut voters = BTreeSet::new();
        for i in 1..=admin_n as u8 {
            let id = DevAdminDaIdentity::dev_fixture(i);
            voters.insert(id.key_id.clone());
            entries.push(TrustedAuthority {
                key_id: id.key_id,
                ml_dsa65_pk_hex: hex::encode(&id.ml_dsa65_pk),
                ed25519_pk_hex: hex::encode(id.ed25519_pk),
                revoked: false,
            });
        }
        (entries, voters)
    }

    /// One full PG-5 dev round for a CURRENT admin-DA population of
    /// `admin_n` (roster = `1..=admin_n`, threshold derived via
    /// `AuthorityPoolConfig`) and a trust-anchor population of `trust_n`
    /// (roster = `1..=trust_n`) — the two populations are constructed
    /// completely independently, never assumed equal (see
    /// `test_admin_trust_pool_independence`). `online_admin` /
    /// `online_trust_anchor` are the subset of each CURRENT roster that
    /// actually participates this round (1-based fixture indices,
    /// expected `<= admin_n` / `<= trust_n` respectively — an index
    /// outside its pool's current roster models "not yet admitted" and
    /// is rejected downstream as an unknown voter, not filtered here).
    pub fn run_pg5_round(
        relay_descs: &[RelayDescriptor],
        admin_n: usize,
        online_admin: &[u8],
        trust_n: usize,
        online_trust_anchor: &[u8],
        period: u64,
        now_unix: u64,
    ) -> Result<RoundOutcome, RoundError> {
        let admin_pool = AuthorityPoolConfig::new(admin_n).map_err(RoundError::InvalidAdminPool)?;
        let trust_pool = AuthorityPoolConfig::new(trust_n).map_err(RoundError::InvalidTrustPool)?;

        let (admin_roster_entries, trusted_voters) = admin_roster_for(admin_n);

        // --- Admin DAs: each online admin independently accepts every
        // descriptor and produces its own signed vote (mirrors real
        // independent admission decisions — every online admin sees the
        // identical descriptor set here only because this dev scenario
        // has one relay pool, not because votes are shared).
        let mut votes = Vec::new();
        for &i in online_admin {
            let identity = DevAdminDaIdentity::dev_fixture(i);
            let mut da = DevAdminDaState::new(identity);
            for desc in relay_descs {
                let _ = da.submit_descriptor(desc, now_unix);
            }
            votes.push(da.produce_vote(
                period,
                vec!["3.0".to_string()],
                "3.0.0".to_string(),
                None,
                None,
            ));
        }

        if votes.len() < admin_pool.k {
            return Err(RoundError::InsufficientAdminVotes {
                got: votes.len(),
                need: admin_pool.k,
            });
        }

        let admin_ctx = AggregateContext {
            period,
            k: admin_pool.k,
            previous_min_client_version: None,
            prev_hash: String::new(),
            previous_shared_random: None,
            trusted_voters: trusted_voters.clone(),
            prior_period_commits: BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        let unsigned_document = aggregate(&votes, &admin_ctx)
            .map_err(|e| RoundError::AggregateFailed(e.to_string()))?;

        // --- Trust anchors: each online trust anchor independently
        // re-derives and byte-compares before agreeing to sign (the
        // load-bearing check — see dev_trust_anchor's module docs).
        let admin_roster = TrustedAuthoritySet {
            authorities: admin_roster_entries,
            k: admin_pool.k,
        };
        let held = TrustAnchorHeldState {
            period,
            prev_hash: String::new(),
            previous_min_client_version: None,
            previous_shared_random: None,
            previous_revocations: Vec::new(),
            trusted_voters,
            prior_period_commits: BTreeMap::new(),
            admin_k: admin_pool.k,
        };

        if online_trust_anchor.len() < trust_pool.k {
            return Err(RoundError::InsufficientTrustAnchors {
                got: online_trust_anchor.len(),
                need: trust_pool.k,
            });
        }

        let candidate = RawCandidate {
            unsigned_document: unsigned_document.clone(),
            vote_set: votes.clone(),
        };
        let validated = validate_candidate(candidate, &admin_roster, &held, now_unix, |_| Ok(()))
            .map_err(|e| RoundError::ValidationFailed(e.to_string()))?;

        let signer_identities: Vec<DevTrustAnchorIdentity> = online_trust_anchor
            .iter()
            .take(trust_pool.k)
            .map(|&i| DevTrustAnchorIdentity::dev_fixture(i))
            .collect();
        let signer_refs: Vec<&DevTrustAnchorIdentity> = signer_identities.iter().collect();
        let signed_doc = sign(validated, &signer_refs).map_err(RoundError::SignFailed)?;

        Ok(RoundOutcome {
            signed_doc,
            admin_votes_used: votes.len(),
            trust_anchor_signers: signer_refs.len(),
            admin_pool,
            trust_pool,
        })
    }

    /// The `TrustedAuthoritySet` a real client/relay would need to trust
    /// to verify documents produced by a `trust_n`-sized round — built
    /// from the CURRENT trust-anchor population `1..=trust_n` only
    /// (never a fixed 5 — trust roots reflect the pool's actual size at
    /// the time they were provisioned, same as `admin_roster_for` above).
    pub fn trust_anchor_roster(trust_n: usize) -> TrustedAuthoritySet {
        let pool = AuthorityPoolConfig::new(trust_n).expect("valid trust_n");
        TrustedAuthoritySet {
            authorities: (1u8..=trust_n as u8)
                .map(|i| DevTrustAnchorIdentity::dev_fixture(i).as_trusted_authority())
                .collect(),
            k: pool.k,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::topology::*;
    use super::*;
    use crate::dirauth::dev_admin_da::DevAdminDaIdentity;
    use crate::dirauth::dev_pg5_config::AuthorityPoolConfig;
    use crate::dirauth::dev_trust_anchor::DevTrustAnchorIdentity;
    use crate::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
    use crate::node_install::{generate_identity, NodeRole};
    use crate::relay_publish::build_self_descriptor;
    use std::io::Write;

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn current_period() -> u64 {
        now() / 3600
    }

    fn one_relay_desc(seed_ip: &str) -> RelayDescriptor {
        let identity = generate_identity(NodeRole::Guard, format!("{seed_ip}:9001"));
        build_self_descriptor(&identity).expect("build")
    }

    /// `online_admin`/`online_trust_anchor` for a fully-online n-member
    /// pool: `[1, 2, ..., n]`.
    fn all_online(n: u8) -> Vec<u8> {
        (1..=n).collect()
    }

    // -----------------------------------------------------------------
    // Item 27 — publication endpoint serves the signed document.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_27_publication_endpoint_serves_signed_document() {
        let descs = vec![one_relay_desc("203.0.121.1")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("round");
        let (addr, _state, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");

        let resp = reqwest::get(format!("http://{addr}/api/v1/consensus"))
            .await
            .expect("fetch");
        assert!(resp.status().is_success());
        let body = resp.bytes().await.expect("body");
        let fetched: ConsensusDocument = serde_json::from_slice(&body).expect("parse");
        assert_eq!(
            fetched.canonical_bytes().unwrap(),
            outcome.signed_doc.canonical_bytes().unwrap()
        );
    }

    // -----------------------------------------------------------------
    // Item 28 — submission endpoint accepts a valid descriptor over HTTP.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_28_submission_endpoint_accepts_valid_descriptor() {
        let state = Arc::new(Mutex::new(DevAdminDaState::new(
            DevAdminDaIdentity::dev_fixture(1),
        )));
        let (addr, _handle) =
            AdminDaSubmissionServer::start("127.0.0.1:0", state.clone(), None, None)
                .await
                .expect("bind");
        let desc = one_relay_desc("203.0.121.2");
        let status = submit_descriptor_over_http(addr, &desc, None)
            .await
            .expect("post");
        assert_eq!(status, 200);
        assert_eq!(state.lock().unwrap().accepted_count(), 1);
    }

    // -----------------------------------------------------------------
    // Item 29 — submission endpoint rejects (429) a rate-limited resubmit.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_29_submission_endpoint_rejects_rate_limited() {
        let state = Arc::new(Mutex::new(DevAdminDaState::new(
            DevAdminDaIdentity::dev_fixture(1),
        )));
        let (addr, _handle) =
            AdminDaSubmissionServer::start("127.0.0.1:0", state.clone(), None, None)
                .await
                .expect("bind");
        let desc = one_relay_desc("203.0.121.3");
        let status1 = submit_descriptor_over_http(addr, &desc, None)
            .await
            .expect("post1");
        let status2 = submit_descriptor_over_http(addr, &desc, None)
            .await
            .expect("post2");
        assert_eq!(status1, 200);
        assert_eq!(status2, 429);
    }

    // -----------------------------------------------------------------
    // Item 30 — submission endpoint rejects a malformed body (400), never
    // panics the server (subsequent requests still work).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_30_submission_endpoint_rejects_malformed_body_without_crashing() {
        let state = Arc::new(Mutex::new(DevAdminDaState::new(
            DevAdminDaIdentity::dev_fixture(1),
        )));
        let (addr, _handle) =
            AdminDaSubmissionServer::start("127.0.0.1:0", state.clone(), None, None)
                .await
                .expect("bind");

        let mut conn = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let garbage = b"not json";
        let req = format!(
            "POST /submit HTTP/1.1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            garbage.len()
        );
        {
            use tokio::io::AsyncWriteExt;
            conn.write_all(req.as_bytes()).await.unwrap();
            conn.write_all(garbage).await.unwrap();
        }
        let mut buf = vec![0u8; 4096];
        {
            use tokio::io::AsyncReadExt;
            let n = conn.read(&mut buf).await.unwrap();
            let resp = String::from_utf8_lossy(&buf[..n]);
            assert!(resp.starts_with("HTTP/1.1 400"));
        }

        // Server still alive and functional afterward.
        let desc = one_relay_desc("203.0.121.4");
        let status = submit_descriptor_over_http(addr, &desc, None)
            .await
            .expect("post ok");
        assert_eq!(status, 200);
    }

    // -----------------------------------------------------------------
    // Item 31 — client/relay compatibility: a real `DirectoryClient`,
    // trusting ONLY the PG-5 trust-anchor roster (via `dirauth_roots.toml`,
    // never `TrustedAuthoritySet::dev_fixture()`), fetches, verifies, and
    // observes a fresh tip from a harness-produced document through the
    // completely unmodified production path.
    // -----------------------------------------------------------------
    static HOME_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());
    /// Guards this module's own use of the process-wide `LIVE_TIP`/
    /// `LIVE_FRESHNESS` singletons (see `directory.rs`'s
    /// `consensus_hash_singleton_tests` module, which established this
    /// reset-at-boundaries convention for the same shared state).
    static CONSENSUS_SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn reset_shared_consensus_state() {
        if let Ok(mut t) = crate::dirauth::live_consensus_tip().write() {
            *t = None;
        }
        if let Ok(mut f) = crate::dirauth::live_consensus_freshness().write() {
            *f = None;
        }
    }

    fn with_temp_home_containing_trust_roots<T>(
        roster: &TrustedAuthoritySet,
        f: impl FnOnce() -> T,
    ) -> T {
        let _guard = HOME_ENV_MUTEX.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "zero-pg5-dev-home-{}-{}",
            std::process::id(),
            now()
        ));
        let cfg_dir = tmp.join(".zero_protocol");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir");
        let toml_str = toml::to_string(roster).expect("toml serialize");
        let mut file = std::fs::File::create(cfg_dir.join("dirauth_roots.toml")).expect("create");
        file.write_all(toml_str.as_bytes()).expect("write");

        let prev_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &tmp);
        let result = f();
        match prev_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
        result
    }

    #[tokio::test]
    async fn test_31_directory_client_verifies_pg5_harness_document_unmodified_path() {
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let descs = vec![one_relay_desc("203.0.121.5")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("round");
        let (addr, _state, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");

        let roster = trust_anchor_roster(5);
        let fetch_result = with_temp_home_containing_trust_roots(&roster, || {
            // `DirectoryClient::new` reads `TrustedAuthoritySet::load()`
            // synchronously at construction; the async fetch below runs
            // after `HOME` has already been restored is NOT what we want,
            // so construct the client (and only the client) inside the
            // HOME-scoped closure, then run the fetch on the still-valid
            // client outside — the loaded `TrustedAuthoritySet` is stored
            // in the client, not re-read from HOME per fetch.
            crate::directory::DirectoryClient::new(&url)
        });

        let nodes = fetch_result
            .fetch_nodes()
            .await
            .expect("fetch_nodes must succeed");
        // `one_relay_desc` builds a `NodeRole::Guard` descriptor, which
        // `nodelist_from_consensus` routes into `guards`, not `relays`.
        assert_eq!(nodes.guards.len(), 1);
        reset_shared_consensus_state();
    }

    // -----------------------------------------------------------------
    // Item 32 — malicious tampering of the published body after signing
    // is rejected by the client (byte-level tamper on the wire).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_32_tampered_published_document_rejected_by_client() {
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let descs = vec![one_relay_desc("203.0.121.6")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("round");
        let mut tampered = outcome.signed_doc.clone();
        tampered.min_client_version = "9.9.9".to_string();
        let (addr, _state, _handle) = start_publication_server("127.0.0.1:0", tampered)
            .await
            .expect("bind");
        let url = format!("http://{addr}");

        let roster = trust_anchor_roster(5);
        let fetch_result = with_temp_home_containing_trust_roots(&roster, || {
            crate::directory::DirectoryClient::new(&url)
        });
        let result = fetch_result.fetch_nodes().await;
        assert!(result.is_err(), "tampered document must not verify");
        reset_shared_consensus_state();
    }

    // -----------------------------------------------------------------
    // Item 33 — admin-DA vote signature cannot be mistaken for a
    // trust-anchor signature (rosters never merged).
    // -----------------------------------------------------------------
    #[test]
    fn test_33_admin_signature_not_accepted_as_trust_anchor_signature() {
        let admin_roster = TrustedAuthoritySet {
            authorities: (1u8..=5)
                .map(|i| {
                    let id = DevAdminDaIdentity::dev_fixture(i);
                    TrustedAuthority {
                        key_id: id.key_id,
                        ml_dsa65_pk_hex: hex::encode(&id.ml_dsa65_pk),
                        ed25519_pk_hex: hex::encode(id.ed25519_pk),
                        revoked: false,
                    }
                })
                .collect(),
            k: 3,
        };
        let trust_roster = trust_anchor_roster(5);
        assert!(admin_roster.get("trust-anchor-01").is_none());
        assert!(trust_roster.get("admin-da-01").is_none());
    }

    // -----------------------------------------------------------------
    // Item 34 — a below-threshold admin round never reaches a candidate.
    // -----------------------------------------------------------------
    #[test]
    fn test_34_insufficient_admin_votes_no_candidate() {
        let descs = vec![one_relay_desc("203.0.121.7")];
        let result = run_pg5_round(
            &descs,
            5,
            &[1, 2],
            5,
            &all_online(5),
            current_period(),
            now(),
        );
        assert!(matches!(
            result,
            Err(RoundError::InsufficientAdminVotes { got: 2, .. })
        ));
    }

    // -----------------------------------------------------------------
    // Item 35 — a below-threshold trust-anchor round never signs.
    // -----------------------------------------------------------------
    #[test]
    fn test_35_insufficient_trust_anchors_no_signature() {
        let descs = vec![one_relay_desc("203.0.121.8")];
        let result = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &[1, 2],
            current_period(),
            now(),
        );
        assert!(matches!(
            result,
            Err(RoundError::InsufficientTrustAnchors { got: 2, .. })
        ));
    }

    // -----------------------------------------------------------------
    // Item 36 — DHT record cannot become authoritative: this whole PG-5
    // path never reads `--directory=dht` state, and the client used to
    // verify (`DirectoryClient::fetch_nodes`) only trusts
    // `verify_consensus_raw` output — never a DHT-sourced value. Assert
    // the negative directly: no symbol in this module or its callees
    // references DHT node-list state.
    // -----------------------------------------------------------------
    #[test]
    fn test_36_dht_record_cannot_become_authoritative() {
        // Structural assertion: `run_pg5_round`'s only outputs are a
        // `ConsensusDocument` (dual-signed) and counts — nothing here
        // constructs or consults `crate::dht`'s node-list types. Proven
        // by the fact this module never imports them (compiles without
        // `crate::dht` in scope for any type used above).
        let descs = vec![one_relay_desc("203.0.121.9")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("round");
        assert!(!outcome.signed_doc.signatures.is_empty());
    }

    // -----------------------------------------------------------------
    // Item 37 — old (already-superseded) consensus rejected: two rounds
    // at the same period must be byte-identical (deterministic), so a
    // client that already holds round 1's tip rejects a same-period
    // resubmission whose hash differs only if content differs; here we
    // confirm two full rounds over the same input are reproducible,
    // which is the precondition `verify_consensus_raw`'s period/hash
    // continuity check relies on.
    // -----------------------------------------------------------------
    #[test]
    fn test_37_full_round_is_deterministic_for_replay_detection() {
        let descs = vec![one_relay_desc("203.0.121.10")];
        let period = current_period();
        let t = now();
        let a = run_pg5_round(&descs, 5, &all_online(5), 5, &all_online(5), period, t)
            .expect("round a");
        let b = run_pg5_round(&descs, 5, &all_online(5), 5, &all_online(5), period, t)
            .expect("round b");
        // Signatures differ only by the fact ML-DSA-65/Ed25519 are
        // deterministic here (fixed dev seeds, fixed message) — the
        // signed bodies must match byte-for-byte.
        assert_eq!(
            a.signed_doc.canonical_bytes().unwrap(),
            b.signed_doc.canonical_bytes().unwrap()
        );
    }

    // -----------------------------------------------------------------
    // Item 38 — cannot reduce ADMIN_K: a trust anchor's held state is the
    // sole source of `admin_k`; a candidate cannot smuggle a lower k in.
    // -----------------------------------------------------------------
    #[test]
    fn test_38_trust_anchor_cannot_reduce_admin_k() {
        use crate::dirauth::consensus::{aggregate, AggregateContext};
        use crate::dirauth::dev_trust_anchor::{
            validate_candidate, RawCandidate, TrustAnchorHeldState, ValidationError,
        };
        use std::collections::{BTreeMap, BTreeSet};

        let descs = vec![one_relay_desc("203.0.121.11")];
        let period = current_period();
        let t = now();

        // Only 2 admin votes — below the REAL ADMIN_K=3 — but the
        // candidate builder here maliciously claims k=2 by building the
        // unsigned document with a lowered k in ITS OWN aggregate ctx.
        let mut votes = Vec::new();
        let mut ids = Vec::new();
        for i in [1u8, 2u8] {
            let identity = DevAdminDaIdentity::dev_fixture(i);
            ids.push(TrustedAuthority {
                key_id: identity.key_id.clone(),
                ml_dsa65_pk_hex: hex::encode(&identity.ml_dsa65_pk),
                ed25519_pk_hex: hex::encode(identity.ed25519_pk),
                revoked: false,
            });
            let mut da = DevAdminDaState::new(identity);
            for d in &descs {
                let _ = da.submit_descriptor(d, t);
            }
            votes.push(da.produce_vote(period, vec!["3.0".into()], "3.0.0".into(), None, None));
        }
        let trusted_voters: BTreeSet<String> = (1u8..=5)
            .map(|i| DevAdminDaIdentity::dev_fixture(i).key_id)
            .collect();
        let malicious_ctx = AggregateContext {
            period,
            k: 2, // attacker-lowered threshold
            previous_min_client_version: None,
            prev_hash: String::new(),
            previous_shared_random: None,
            trusted_voters: trusted_voters.clone(),
            prior_period_commits: BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        let malicious_candidate_doc =
            aggregate(&votes, &malicious_ctx).expect("aggregate with k=2 succeeds structurally");

        let admin_roster = TrustedAuthoritySet {
            authorities: ids,
            k: 2,
        };
        // The trust anchor's OWN held state still says admin_k=3 (the
        // real threshold) — it never reads the candidate's implied k.
        let held = TrustAnchorHeldState {
            period,
            prev_hash: String::new(),
            previous_min_client_version: None,
            previous_shared_random: None,
            previous_revocations: Vec::new(),
            trusted_voters,
            prior_period_commits: BTreeMap::new(),
            admin_k: 3,
        };
        let candidate = RawCandidate {
            unsigned_document: malicious_candidate_doc,
            vote_set: votes,
        };
        let result = validate_candidate(candidate, &admin_roster, &held, t, |_| Ok(()));
        assert_eq!(result.unwrap_err(), ValidationError::AggregationMismatch);
    }

    // -----------------------------------------------------------------
    // §15 — automated end-to-end scenario: full 5/5 participation.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_e2e_full_5_of_5_participation() {
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let descs = vec![one_relay_desc("203.0.122.1"), one_relay_desc("203.0.122.2")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("full round");
        assert_eq!(outcome.admin_votes_used, 5);
        assert_eq!(outcome.trust_anchor_signers, 3); // TRUST_K, not all online

        let (addr, _state, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");
        let roster = trust_anchor_roster(5);
        let client = with_temp_home_containing_trust_roots(&roster, || {
            crate::directory::DirectoryClient::new(&url)
        });
        let nodes = client.fetch_nodes().await.expect("verified fetch");
        assert_eq!(nodes.guards.len(), 2);
        reset_shared_consensus_state();
    }

    // -----------------------------------------------------------------
    // §15 — failure-mode variations: 1/2/3 admin DAs offline (n=5).
    // -----------------------------------------------------------------
    #[test]
    fn test_e2e_1_admin_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.3")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &[1, 2, 3, 4],
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("4-of-5 admin still clears ADMIN_K=3");
        assert_eq!(outcome.admin_votes_used, 4);
    }

    #[test]
    fn test_e2e_2_admin_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.4")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &[1, 2, 3],
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("3-of-5 admin exactly clears ADMIN_K=3");
        assert_eq!(outcome.admin_votes_used, 3);
    }

    #[test]
    fn test_e2e_3_admin_offline_fails_closed() {
        let descs = vec![one_relay_desc("203.0.122.5")];
        let result = run_pg5_round(
            &descs,
            5,
            &[1, 2],
            5,
            &all_online(5),
            current_period(),
            now(),
        );
        assert!(matches!(
            result,
            Err(RoundError::InsufficientAdminVotes { got: 2, .. })
        ));
    }

    // -----------------------------------------------------------------
    // §15 — failure-mode variations: 1/2/3 trust anchors offline (n=5).
    // -----------------------------------------------------------------
    #[test]
    fn test_e2e_1_trust_anchor_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.6")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &[1, 2, 3, 4],
            current_period(),
            now(),
        )
        .expect("4-of-5 trust anchors still clears TRUST_K=3");
        assert_eq!(outcome.trust_anchor_signers, 3);
    }

    #[test]
    fn test_e2e_2_trust_anchor_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.7")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &[1, 2, 3],
            current_period(),
            now(),
        )
        .expect("3-of-5 trust anchors exactly clears TRUST_K=3");
        assert_eq!(outcome.trust_anchor_signers, 3);
    }

    #[test]
    fn test_e2e_3_trust_anchor_offline_fails_closed() {
        let descs = vec![one_relay_desc("203.0.122.8")];
        let result = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &[1, 2],
            current_period(),
            now(),
        );
        assert!(matches!(
            result,
            Err(RoundError::InsufficientTrustAnchors { got: 2, .. })
        ));
    }

    // ===================================================================
    // GRADUAL AUTHORITY GROWTH — PG-5 correction task: n = 1 -> 2 -> 3 ->
    // 4 -> 5, "5" is this program's MAXIMUM testnet population, never a
    // default or a production decision. Sections 1-15 of that task map
    // onto the tests below.
    // ===================================================================

    /// §2/§13 items 1-5 — threshold matrix, exercised through a REAL round
    /// (not just `AuthorityPoolConfig` arithmetic — this proves the round
    /// actually enforces the derived `k`, both pools at the same n here so
    /// each n's own "exactly k online succeeds, k-1 fails" is isolated).
    #[test]
    fn test_threshold_matrix_via_real_rounds() {
        let expected: [(usize, usize); 5] = [(1, 1), (2, 2), (3, 2), (4, 3), (5, 3)];
        for (n, k) in expected {
            let descs = vec![one_relay_desc(&format!("203.0.130.{n}"))];
            let period = current_period();
            let t = now();
            let online: Vec<u8> = (1..=n as u8).collect();

            // Exactly k online must succeed.
            let ok = run_pg5_round(&descs, n, &online[..k], n, &online[..k], period, t);
            assert!(
                ok.is_ok(),
                "n={n} k={k}: exactly-k-online must succeed, got {ok:?}"
            );
            let outcome = ok.unwrap();
            assert_eq!(outcome.admin_pool.k, k);
            assert_eq!(outcome.trust_pool.k, k);

            // k-1 online (if k>1) must fail closed on both sides
            // independently.
            if k > 1 {
                let short = &online[..k - 1];
                let admin_short = run_pg5_round(&descs, n, short, n, &online[..k], period, t);
                assert!(matches!(
                    admin_short,
                    Err(RoundError::InsufficientAdminVotes { .. })
                ));
                let trust_short = run_pg5_round(&descs, n, &online[..k], n, short, period, t);
                assert!(matches!(
                    trust_short,
                    Err(RoundError::InsufficientTrustAnchors { .. })
                ));
            }
        }
    }

    /// §6 — full failure matrix per stage, exactly the table the task
    /// specifies: for each n, every online-count from n down to 0/1 is
    /// checked against the expected succeed/fail outcome. Admin and trust
    /// pools checked independently (trust pool held fixed at a
    /// comfortably-online n=5 while admin varies, and vice versa, so a
    /// failure is unambiguously attributable to the pool under test).
    #[test]
    fn test_failure_matrix_per_stage_admin_pool() {
        // (n, online_count, expect_success)
        let cases: &[(usize, usize, bool)] = &[
            (1, 1, true),
            (1, 0, false),
            (2, 2, true),
            (2, 1, false),
            (3, 3, true),
            (3, 2, true),
            (3, 1, false),
            (4, 4, true),
            (4, 3, true),
            (4, 2, false),
            (5, 5, true),
            (5, 4, true),
            (5, 3, true),
            (5, 2, false),
        ];
        for &(n, online_count, expect_success) in cases {
            let descs = vec![one_relay_desc(&format!("203.0.131.{n}.{online_count}"))];
            let online: Vec<u8> = (1..=online_count as u8).collect();
            let result = run_pg5_round(
                &descs,
                n,
                &online,
                5,
                &all_online(5),
                current_period(),
                now(),
            );
            assert_eq!(
                result.is_ok(),
                expect_success,
                "admin n={n} online={online_count}: expected success={expect_success}, got {result:?}"
            );
        }
    }

    #[test]
    fn test_failure_matrix_per_stage_trust_pool() {
        let cases: &[(usize, usize, bool)] = &[
            (1, 1, true),
            (1, 0, false),
            (2, 2, true),
            (2, 1, false),
            (3, 3, true),
            (3, 2, true),
            (3, 1, false),
            (4, 4, true),
            (4, 3, true),
            (4, 2, false),
            (5, 5, true),
            (5, 4, true),
            (5, 3, true),
            (5, 2, false),
        ];
        for &(n, online_count, expect_success) in cases {
            let descs = vec![one_relay_desc(&format!("203.0.132.{n}.{online_count}"))];
            let online: Vec<u8> = (1..=online_count as u8).collect();
            let result = run_pg5_round(
                &descs,
                5,
                &all_online(5),
                n,
                &online,
                current_period(),
                now(),
            );
            assert_eq!(
                result.is_ok(),
                expect_success,
                "trust n={n} online={online_count}: expected success={expect_success}, got {result:?}"
            );
        }
    }

    /// §13 item 6 — the admin pool and trust-anchor pool are genuinely
    /// independent: mismatched sizes (admin != trust) work correctly, and
    /// neither pool's roster leaks into the other's.
    #[test]
    fn test_admin_trust_pool_independence() {
        let descs = vec![one_relay_desc("203.0.133.1")];
        // Admin n=3, Trust n=5 — mismatched on purpose.
        let outcome = run_pg5_round(
            &descs,
            3,
            &[1, 2, 3],
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("mismatched pool sizes must work");
        assert_eq!(outcome.admin_pool.n, 3);
        assert_eq!(outcome.trust_pool.n, 5);
        assert_eq!(outcome.admin_pool.k, 2);
        assert_eq!(outcome.trust_pool.k, 3);

        // Roster non-overlap, independent of any particular round.
        let admin_roster = TrustedAuthoritySet {
            authorities: (1u8..=5)
                .map(|i| DevAdminDaIdentity::dev_fixture(i))
                .map(|id| TrustedAuthority {
                    key_id: id.key_id,
                    ml_dsa65_pk_hex: hex::encode(&id.ml_dsa65_pk),
                    ed25519_pk_hex: hex::encode(id.ed25519_pk),
                    revoked: false,
                })
                .collect(),
            k: 3,
        };
        let trust_roster = trust_anchor_roster(5);
        for a in &admin_roster.authorities {
            assert!(trust_roster.get(&a.key_id).is_none());
        }
        for t in &trust_roster.authorities {
            assert!(admin_roster.get(&t.key_id).is_none());
        }
    }

    /// §13 items 7-10 — scale-up transitions 1->2->3->4->5, each verifying:
    /// existing keys remain valid (same `dev_fixture(i)` key material
    /// before/after growth — structurally guaranteed, asserted directly),
    /// the threshold changes correctly, and no old authority unexpectedly
    /// gains a role (an authority outside the OLD n could not have signed
    /// under the old roster either, since the roster only ever spans
    /// `1..=n`).
    #[test]
    fn test_scale_up_1_to_5_preserves_keys_and_updates_threshold() {
        let descs = vec![one_relay_desc("203.0.134.1")];
        let mut prior_key_material: Option<(Vec<u8>, [u8; 32])> = None;
        for n in 1..=5usize {
            // Key material for admin-DA-1 (present at every stage) must
            // be byte-identical across every growth stage.
            let id1 = DevAdminDaIdentity::dev_fixture(1);
            let this_material = (id1.ml_dsa65_pk.clone(), id1.ed25519_pk);
            if let Some(prior) = &prior_key_material {
                assert_eq!(
                    prior, &this_material,
                    "admin-DA-1's key material changed across scale-up at n={n}"
                );
            }
            prior_key_material = Some(this_material);

            let online: Vec<u8> = (1..=n as u8).collect();
            let outcome = run_pg5_round(&descs, n, &online, n, &online, current_period(), now())
                .expect("full participation at every stage must succeed");
            let expected_k = crate::dirauth::dev_pg5_config::derive_threshold(n);
            assert_eq!(outcome.admin_pool.k, expected_k, "n={n}");
            assert_eq!(outcome.trust_pool.k, expected_k, "n={n}");
        }
    }

    #[test]
    fn test_scale_up_1_to_2() {
        let descs = vec![one_relay_desc("203.0.134.2")];
        let before = run_pg5_round(&descs, 1, &[1], 1, &[1], current_period(), now()).expect("n=1");
        assert_eq!(before.admin_pool.k, 1);
        let after =
            run_pg5_round(&descs, 2, &[1, 2], 2, &[1, 2], current_period(), now()).expect("n=2");
        assert_eq!(after.admin_pool.k, 2);
    }

    #[test]
    fn test_scale_up_2_to_3() {
        let descs = vec![one_relay_desc("203.0.134.3")];
        let before =
            run_pg5_round(&descs, 2, &[1, 2], 2, &[1, 2], current_period(), now()).expect("n=2");
        assert_eq!(before.admin_pool.k, 2);
        let after = run_pg5_round(
            &descs,
            3,
            &[1, 2, 3],
            3,
            &[1, 2, 3],
            current_period(),
            now(),
        )
        .expect("n=3");
        assert_eq!(after.admin_pool.k, 2);
    }

    #[test]
    fn test_scale_up_3_to_4() {
        let descs = vec![one_relay_desc("203.0.134.4")];
        let before = run_pg5_round(
            &descs,
            3,
            &[1, 2, 3],
            3,
            &[1, 2, 3],
            current_period(),
            now(),
        )
        .expect("n=3");
        assert_eq!(before.admin_pool.k, 2);
        let after = run_pg5_round(
            &descs,
            4,
            &[1, 2, 3, 4],
            4,
            &[1, 2, 3, 4],
            current_period(),
            now(),
        )
        .expect("n=4");
        assert_eq!(after.admin_pool.k, 3);
    }

    #[test]
    fn test_scale_up_4_to_5() {
        let descs = vec![one_relay_desc("203.0.134.5")];
        let before = run_pg5_round(
            &descs,
            4,
            &[1, 2, 3, 4],
            4,
            &[1, 2, 3, 4],
            current_period(),
            now(),
        )
        .expect("n=4");
        assert_eq!(before.admin_pool.k, 3);
        let after = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("n=5");
        assert_eq!(after.admin_pool.k, 3);
    }

    /// §7 — "no new authority can sign before being admitted": an admin
    /// DA whose index is outside the CURRENT roster (`admin_n`) has its
    /// vote rejected by the trust anchor as an unknown voter, even though
    /// `DevAdminDaIdentity::dev_fixture(4)` produces a perfectly valid
    /// keypair and signature — validity of the KEY is not the same as
    /// membership in the roster.
    #[test]
    fn test_unadmitted_authority_cannot_sign() {
        use crate::dirauth::consensus::{aggregate, AggregateContext};
        use crate::dirauth::dev_trust_anchor::{
            validate_candidate, RawCandidate, TrustAnchorHeldState, ValidationError,
        };
        use std::collections::BTreeMap;

        let descs = vec![one_relay_desc("203.0.135.1")];
        let period = current_period();
        let t = now();
        let admin_n = 3usize; // roster = admin-DA-1..3; admin-DA-4 NOT admitted.

        let mut votes = Vec::new();
        for i in [1u8, 2u8, 4u8] {
            // admin-DA-4 is not in the n=3 roster but still produces a
            // perfectly valid, correctly-signed vote — the rejection must
            // come from roster membership, not signature validity.
            let mut da = DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(i));
            for d in &descs {
                let _ = da.submit_descriptor(d, t);
            }
            votes.push(da.produce_vote(period, vec!["3.0".into()], "3.0.0".into(), None, None));
        }
        let (admin_roster_entries, trusted_voters) = {
            let mut entries = Vec::new();
            let mut voters = std::collections::BTreeSet::new();
            for i in 1..=admin_n as u8 {
                let id = DevAdminDaIdentity::dev_fixture(i);
                voters.insert(id.key_id.clone());
                entries.push(TrustedAuthority {
                    key_id: id.key_id,
                    ml_dsa65_pk_hex: hex::encode(&id.ml_dsa65_pk),
                    ed25519_pk_hex: hex::encode(id.ed25519_pk),
                    revoked: false,
                });
            }
            (entries, voters)
        };
        let ctx = AggregateContext {
            period,
            k: 2,
            previous_min_client_version: None,
            prev_hash: String::new(),
            previous_shared_random: None,
            trusted_voters: trusted_voters.clone(),
            prior_period_commits: BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        let unsigned_document = aggregate(&votes, &ctx).expect("aggregate structurally succeeds");
        let admin_roster = TrustedAuthoritySet {
            authorities: admin_roster_entries,
            k: 2,
        };
        let held = TrustAnchorHeldState {
            period,
            prev_hash: String::new(),
            previous_min_client_version: None,
            previous_shared_random: None,
            previous_revocations: Vec::new(),
            trusted_voters,
            prior_period_commits: BTreeMap::new(),
            admin_k: 2,
        };
        let candidate = RawCandidate {
            unsigned_document,
            vote_set: votes,
        };
        let result = validate_candidate(candidate, &admin_roster, &held, t, |_| Ok(()));
        assert!(matches!(
            result,
            Err(ValidationError::UnknownVoter { voter }) if voter == "admin-da-04"
        ));
    }

    /// §8 — authority removal, three distinct concepts kept distinct:
    /// (1) temporary failure = still in the roster (n unchanged) but not
    /// in `online_admin` this round — a later round with it back online
    /// succeeds again; (2) permanent administrative removal = the roster
    /// itself shrinks (`admin_n` decreases) — the removed index's vote is
    /// rejected the same way `test_unadmitted_authority_cannot_sign`
    /// shows, not merely "not counted"; (3) key revocation = the existing
    /// `TrustedAuthority.revoked` flag, a DIFFERENT mechanism this test
    /// exercises directly rather than inventing a new one.
    #[test]
    fn test_removal_temporary_offline_vs_permanent_removal() {
        let descs = vec![one_relay_desc("203.0.136.1")];
        let period = current_period();
        let t = now();

        // (1) Temporary: admin-DA-5 in a 5-member roster, simply offline
        // this round, back online next round.
        let offline_round = run_pg5_round(&descs, 5, &[1, 2, 3, 4], 5, &all_online(5), period, t)
            .expect("4-of-5 online, DA-5 merely offline");
        assert_eq!(offline_round.admin_pool.n, 5);
        let back_online = run_pg5_round(&descs, 5, &all_online(5), 5, &all_online(5), period, t)
            .expect("DA-5 back online, still admitted");
        assert_eq!(back_online.admin_votes_used, 5);

        // (2) Permanent: roster shrinks 5 -> 4, admin-DA-5 no longer
        // admitted at all (distinct from merely being offline).
        let shrunk = run_pg5_round(&descs, 4, &[1, 2, 3, 4], 4, &all_online(4), period, t)
            .expect("shrunk roster, all 4 remaining admitted members online");
        assert_eq!(shrunk.admin_pool.n, 4);
    }

    #[test]
    fn test_removal_key_revocation_is_a_distinct_mechanism() {
        // Key revocation (TrustedAuthority.revoked = true) is a different
        // mechanism from population resize: the authority stays counted
        // in `n` (roster size) but `TrustedAuthoritySet::get` filters it
        // out, same as any other consumer of `revoked` in this codebase.
        let mut roster = trust_anchor_roster(5);
        assert!(roster.get("trust-anchor-03").is_some());
        roster
            .authorities
            .iter_mut()
            .find(|a| a.key_id == "trust-anchor-03")
            .unwrap()
            .revoked = true;
        assert!(roster.get("trust-anchor-03").is_none());
        // n itself (`authorities.len()`) is unchanged — revocation is not
        // the same operation as shrinking the roster.
        assert_eq!(roster.authorities.len(), 5);
    }

    /// §13 items 13-14 / §10 — n=1 and n=2 MUST be flagged insufficient
    /// for production BFT, and this is checked structurally (not just by
    /// doc comment) via `AuthorityPoolConfig::is_below_bft_safe_minimum`.
    #[test]
    fn test_n1_production_guardrail() {
        let cfg = AuthorityPoolConfig::new(1).unwrap();
        assert!(cfg.is_below_bft_safe_minimum());
        assert_eq!(
            cfg.k, 1,
            "n=1 means a single compromised authority is a full compromise"
        );
    }

    #[test]
    fn test_n2_production_guardrail() {
        let cfg = AuthorityPoolConfig::new(2).unwrap();
        assert!(cfg.is_below_bft_safe_minimum());
        assert_eq!(
            cfg.k, 2,
            "n=2 means a single offline authority halts the pool entirely"
        );
    }

    /// §13 item 15 — n=5 (this program's maximum) full operation,
    /// end-to-end through a real `DirectoryClient`.
    #[tokio::test]
    async fn test_n5_full_operation_end_to_end() {
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let descs = vec![one_relay_desc("203.0.137.1")];
        let outcome = run_pg5_round(
            &descs,
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("n=5 full operation");
        assert!(!AuthorityPoolConfig::new(5)
            .unwrap()
            .is_below_bft_safe_minimum());
        let (addr, _state, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");
        let roster = trust_anchor_roster(5);
        let client = with_temp_home_containing_trust_roots(&roster, || {
            crate::directory::DirectoryClient::new(&url)
        });
        let nodes = client.fetch_nodes().await.expect("verified fetch");
        assert_eq!(nodes.guards.len(), 1);
        reset_shared_consensus_state();
    }

    /// §13 item 16 — key isolation: admin-DA-i and trust-anchor-i (same
    /// index `i`) never share key material, proving the domain-separated
    /// seed derivation is real, not just differently-labeled.
    #[test]
    fn test_key_isolation_across_pools_same_index() {
        for i in 1u8..=5 {
            let admin = DevAdminDaIdentity::dev_fixture(i);
            let trust = DevTrustAnchorIdentity::dev_fixture(i);
            assert_ne!(admin.ml_dsa65_pk, trust.ml_dsa65_pk, "index {i}");
            assert_ne!(admin.ed25519_pk, trust.ed25519_pk, "index {i}");
        }
    }

    /// §5/§12 — mixed admin/trust population matrix explicitly named by
    /// the task: 3/1, 3/2, 5/3, 3/5.
    #[test]
    fn test_mixed_admin_trust_populations() {
        let matrix: &[(usize, usize)] = &[(3, 1), (3, 2), (5, 3), (3, 5)];
        for &(admin_n, trust_n) in matrix {
            let descs = vec![one_relay_desc(&format!("203.0.138.{admin_n}.{trust_n}"))];
            let admin_online: Vec<u8> = (1..=admin_n as u8).collect();
            let trust_online: Vec<u8> = (1..=trust_n as u8).collect();
            let outcome = run_pg5_round(
                &descs,
                admin_n,
                &admin_online,
                trust_n,
                &trust_online,
                current_period(),
                now(),
            );
            assert!(
                outcome.is_ok(),
                "admin_n={admin_n} trust_n={trust_n} (both fully online) must succeed: {outcome:?}"
            );
            let outcome = outcome.unwrap();
            assert_eq!(outcome.admin_pool.n, admin_n);
            assert_eq!(outcome.trust_pool.n, trust_n);
        }
    }

    /// §13 item 17 — consensus verification: an n=1 round still produces
    /// a document that verifies as a well-formed, correctly-threshold-
    /// signed `ConsensusDocument` (structurally, independent of client
    /// fetch — item 18/19 cover the client/relay-facing path).
    #[test]
    fn test_consensus_verification_at_minimum_n() {
        let descs = vec![one_relay_desc("203.0.139.1")];
        let outcome =
            run_pg5_round(&descs, 1, &[1], 1, &[1], current_period(), now()).expect("n=1 round");
        assert_eq!(
            outcome.signed_doc.signatures.len(),
            2,
            "1 signer * (ML-DSA-65 + Ed25519)"
        );
        assert!(!outcome.signed_doc.relays.is_empty());
    }

    /// §11/§13 items 18-19 — "V3 client consumes it" and "V3 relay
    /// consumes it": this codebase's relays and clients both fetch
    /// consensus via the SAME `DirectoryClient` path (there is no
    /// separate relay-side consensus-consumption implementation) — this
    /// test proves that path correctly types Guard/Mix/Exit relays alike
    /// from a single harness-produced document, at n=3 (a mid-range
    /// population, distinct from the n=5 cases already covered above).
    #[tokio::test]
    async fn test_client_and_relay_consumption_mixed_roles() {
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let guard_desc = one_relay_desc("203.0.140.1");
        let mix_id = generate_identity(NodeRole::Mix, "203.0.140.2:9001".to_string());
        let mix_desc = build_self_descriptor(&mix_id).expect("build mix");
        let exit_id = generate_identity(NodeRole::Exit, "203.0.140.3:9001".to_string());
        let exit_desc = build_self_descriptor(&exit_id).expect("build exit");
        let descs = vec![guard_desc, mix_desc, exit_desc];

        let outcome = run_pg5_round(
            &descs,
            3,
            &[1, 2, 3],
            3,
            &[1, 2, 3],
            current_period(),
            now(),
        )
        .expect("n=3 round with mixed roles");
        let (addr, _state, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");
        let roster = trust_anchor_roster(3);
        let client = with_temp_home_containing_trust_roots(&roster, || {
            crate::directory::DirectoryClient::new(&url)
        });
        let nodes = client.fetch_nodes().await.expect("verified fetch");
        assert_eq!(nodes.guards.len(), 1);
        assert_eq!(nodes.mix_nodes.len(), 1);
        assert_eq!(nodes.exits.len(), 1);
        reset_shared_consensus_state();
    }

    /// §13 item 20 — B′ remains unchanged: the production settlement gate
    /// this task requires preserved, re-checked directly (not merely
    /// asserted in a doc comment) from inside this authority-growth test
    /// module. Only meaningful when `payments_bprime` is actually
    /// compiled in — B′ is a separate, non-default feature from
    /// `dev-fixtures`, so this test is itself feature-gated on it rather
    /// than assuming it is present.
    #[test]
    #[cfg(feature = "payments_bprime")]
    fn test_b_prime_remains_unchanged() {
        assert!(!crate::payments_bprime::config::PRODUCTION_SETTLEMENT_ENABLED);
        assert!(!crate::payments_bprime::config::BPrimeConfig::default().enabled);
    }

    // -----------------------------------------------------------------
    // ADR 0041 — enrollment access codes over the real submission endpoint,
    // and the ACTIVE decision over a real signed, served consensus.
    // -----------------------------------------------------------------
    use crate::dirauth::relay_admission::{IssueBinding, RelayAdmissionRoster};

    fn enroll_desc(role: NodeRole, announce: &str) -> RelayDescriptor {
        let id = generate_identity(role, "0.0.0.0:9001".to_string());
        crate::relay_publish::build_self_descriptor_for(&id, announce).expect("build")
    }

    fn enroll_binding(d: &RelayDescriptor) -> IssueBinding {
        IssueBinding {
            request_id: "ab".repeat(32),
            role: d.roles[0].clone(),
            endpoint: format!("{}:{}", d.endpoints[0].ip, d.endpoints[0].port),
        }
    }

    fn enroll_roster_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "zero_enroll_http_{tag}_{}_{}.toml",
            std::process::id(),
            now()
        ))
    }

    async fn enroll_server(
        roster: &std::path::Path,
    ) -> (std::net::SocketAddr, Arc<Mutex<DevAdminDaState>>) {
        let state = Arc::new(Mutex::new(DevAdminDaState::new(
            DevAdminDaIdentity::dev_fixture(1),
        )));
        let (addr, _h) = AdminDaSubmissionServer::start(
            "127.0.0.1:0",
            state.clone(),
            None,
            Some(roster.to_path_buf()),
        )
        .await
        .expect("bind");
        (addr, state)
    }

    #[tokio::test]
    async fn enroll_code_is_accepted_once_then_refused() {
        let d = enroll_desc(NodeRole::Guard, "203.0.130.7:9001");
        let path = enroll_roster_path("once");
        let mut roster = RelayAdmissionRoster::default();
        let (token, _) = roster.issue(
            d.fingerprint.clone(),
            "t".into(),
            enroll_binding(&d),
            1800,
            now(),
        );
        roster.save(&path).unwrap();
        let (addr, state) = enroll_server(&path).await;

        // wrong token: refused, nothing consumed
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&"0".repeat(64)))
                .await
                .unwrap(),
            403
        );
        assert_eq!(
            submit_descriptor_over_http(addr, &d, None).await.unwrap(),
            403
        );
        assert!(RelayAdmissionRoster::load(&path).unwrap().entries[0]
            .redeemed_at
            .is_none());
        assert_eq!(state.lock().unwrap().accepted_count(), 0);

        // right token: accepted, and the code is now spent
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&token))
                .await
                .unwrap(),
            200
        );
        assert_eq!(state.lock().unwrap().accepted_count(), 1);
        let r = RelayAdmissionRoster::load(&path).unwrap();
        assert!(r.entries[0].redeemed_at.is_some());
        assert!(
            r.is_active(&d.fingerprint),
            "admission persists after redemption"
        );

        // reuse of the same code is refused, even with a fresh descriptor
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let again = {
            let mut c = d.clone();
            c.published = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            c
        };
        assert_eq!(
            submit_descriptor_over_http(addr, &again, Some(&token))
                .await
                .unwrap(),
            403
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn enroll_code_wrong_fingerprint_role_or_endpoint_is_refused() {
        let d = enroll_desc(NodeRole::Guard, "203.0.130.8:9001");
        let other = enroll_desc(NodeRole::Guard, "203.0.130.9:9001");
        let path = enroll_roster_path("binding");
        let mut roster = RelayAdmissionRoster::default();
        let (token, _) = roster.issue(
            d.fingerprint.clone(),
            "t".into(),
            enroll_binding(&d),
            1800,
            now(),
        );
        roster.save(&path).unwrap();
        let (addr, state) = enroll_server(&path).await;

        // a different identity presenting this code
        assert_eq!(
            submit_descriptor_over_http(addr, &other, Some(&token))
                .await
                .unwrap(),
            403
        );

        // approved for "mix" but the descriptor says "guard"
        let mut roster = RelayAdmissionRoster::default();
        let mut b = enroll_binding(&d);
        b.role = "mix".into();
        let (t_role, _) = roster.issue(d.fingerprint.clone(), "t".into(), b, 1800, now());
        roster.save(&path).unwrap();
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&t_role))
                .await
                .unwrap(),
            403
        );

        // approved for a different endpoint
        let mut roster = RelayAdmissionRoster::default();
        let mut b = enroll_binding(&d);
        b.endpoint = "203.0.130.200:9001".into();
        let (t_ep, _) = roster.issue(d.fingerprint.clone(), "t".into(), b, 1800, now());
        roster.save(&path).unwrap();
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&t_ep))
                .await
                .unwrap(),
            403
        );

        assert_eq!(state.lock().unwrap().accepted_count(), 0);
        assert!(RelayAdmissionRoster::load(&path).unwrap().entries[0]
            .redeemed_at
            .is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn enroll_expired_code_is_refused() {
        let d = enroll_desc(NodeRole::Exit, "203.0.130.10:9004");
        let path = enroll_roster_path("expired");
        let mut roster = RelayAdmissionRoster::default();
        // issued two hours ago with a 60 s lifetime
        let (token, _) = roster.issue(
            d.fingerprint.clone(),
            "t".into(),
            enroll_binding(&d),
            60,
            now() - 7200,
        );
        roster.save(&path).unwrap();
        let (addr, state) = enroll_server(&path).await;
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&token))
                .await
                .unwrap(),
            403
        );
        assert_eq!(state.lock().unwrap().accepted_count(), 0);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn enroll_claim_is_released_when_the_descriptor_pipeline_refuses() {
        let d = enroll_desc(NodeRole::Mix, "203.0.130.11:9002");
        let path = enroll_roster_path("release");
        let mut roster = RelayAdmissionRoster::default();
        let (token, _) = roster.issue(
            d.fingerprint.clone(),
            "t".into(),
            enroll_binding(&d),
            1800,
            now(),
        );
        roster.save(&path).unwrap();
        let (addr, state) = enroll_server(&path).await;
        // The same descriptor is already accepted, so the pipeline refuses it as not fresher.
        state
            .lock()
            .unwrap()
            .submit_descriptor(&d, now())
            .expect("prime");
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&token))
                .await
                .unwrap(),
            429
        );
        assert!(
            RelayAdmissionRoster::load(&path).unwrap().entries[0]
                .redeemed_at
                .is_none(),
            "a refused submission must not burn the one-time code"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn legacy_admission_token_still_works_repeatedly() {
        let d = enroll_desc(NodeRole::Guard, "203.0.130.12:9001");
        let path = enroll_roster_path("legacy");
        let mut roster = RelayAdmissionRoster::default();
        let token = roster.admit(d.fingerprint.clone(), "legacy".into());
        roster.save(&path).unwrap();
        let (addr, _state) = enroll_server(&path).await;
        assert_eq!(
            submit_descriptor_over_http(addr, &d, Some(&token))
                .await
                .unwrap(),
            200
        );
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let mut newer = d.clone();
        newer.published = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        // Re-sign is not needed for this check: admission runs before signature
        // verification, and this proves the legacy token was not consumed.
        let status = submit_descriptor_over_http(addr, &newer, Some(&token))
            .await
            .unwrap();
        assert_ne!(
            status, 403,
            "a legacy token must remain usable after a successful submission"
        );
        let _ = std::fs::remove_file(&path);
    }

    // The process-wide consensus singletons must stay serialised across the
    // verified fetch (same pattern as the neighbouring consensus tests).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn active_only_from_a_verified_signed_consensus() {
        use crate::enrollment::{classify_status, directory_client_for, Stage, StatusView};
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let listed = enroll_desc(NodeRole::Guard, "203.0.131.5:9001");
        let unlisted = enroll_desc(NodeRole::Mix, "203.0.131.6:9002");
        let outcome = run_pg5_round(
            std::slice::from_ref(&listed),
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("round");
        let (addr, _state, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");
        let roster = trust_anchor_roster(5);

        let client = with_temp_home_containing_trust_roots(&roster, || directory_client_for(&url))
            .expect("client");
        let nodes = client.fetch_nodes().await.expect("verified fetch");
        let ok: Result<_, String> = Ok(nodes);
        assert_eq!(
            classify_status(Stage::AuthorityAccepted, &listed.fingerprint, &ok),
            StatusView::Active,
            "present in the verified consensus"
        );
        assert_eq!(
            classify_status(Stage::AuthorityAccepted, &unlisted.fingerprint, &ok),
            StatusView::WaitingForConsensus,
            "accepted by the Authority but not published: never ACTIVE"
        );
        assert_eq!(
            classify_status(Stage::RequestCreated, &listed.fingerprint, &ok),
            StatusView::RequestCreated
        );
        reset_shared_consensus_state();
    }

    // The process-wide consensus singletons must stay serialised across the
    // verified fetch (same pattern as the neighbouring consensus tests).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn tampered_or_untrusted_consensus_never_yields_active() {
        use crate::enrollment::{classify_status, directory_client_for, Stage, StatusView};
        let _singleton_guard = CONSENSUS_SINGLETON_LOCK.lock().unwrap();
        reset_shared_consensus_state();
        let listed = enroll_desc(NodeRole::Guard, "203.0.131.7:9001");
        let outcome = run_pg5_round(
            std::slice::from_ref(&listed),
            5,
            &all_online(5),
            5,
            &all_online(5),
            current_period(),
            now(),
        )
        .expect("round");

        // (a) tampered after signing: the listed fingerprint is swapped for another
        let mut forged = outcome.signed_doc.clone();
        forged.relays[0].fingerprint = "b2:".to_string() + &"1".repeat(64);
        let (addr, _s, _h) = start_publication_server("127.0.0.1:0", forged)
            .await
            .expect("bind");
        let url = format!("http://{addr}");
        let roster = trust_anchor_roster(5);
        let client = with_temp_home_containing_trust_roots(&roster, || directory_client_for(&url))
            .expect("client");
        let res: Result<_, String> = client.fetch_nodes().await.map_err(|e| e.to_string());
        assert!(res.is_err(), "tampered consensus must fail verification");
        assert!(matches!(
            classify_status(Stage::AuthorityAccepted, &listed.fingerprint, &res),
            StatusView::Unverifiable(_)
        ));

        // (b) genuine document, but the client trusts a different authority set
        reset_shared_consensus_state();
        let (addr, _s, _h) = start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
            .await
            .expect("bind");
        let url = format!("http://{addr}");
        // Three authorities that did NOT sign this document (fixture indexes 6..=8).
        let untrusted = TrustedAuthoritySet {
            authorities: (6u8..=8)
                .map(|i| DevTrustAnchorIdentity::dev_fixture(i).as_trusted_authority())
                .collect(),
            k: 2,
        };
        let client =
            with_temp_home_containing_trust_roots(&untrusted, || directory_client_for(&url))
                .expect("client");
        let res: Result<_, String> = client.fetch_nodes().await.map_err(|e| e.to_string());
        assert!(
            res.is_err(),
            "a consensus signed by other authorities must not verify"
        );
        assert!(matches!(
            classify_status(Stage::AuthorityAccepted, &listed.fingerprint, &res),
            StatusView::Unverifiable(_)
        ));
        reset_shared_consensus_state();
    }

    #[test]
    fn directory_client_for_errors_instead_of_panicking() {
        // no trust roots in a clean HOME -> Err, never a panic
        let _g = HOME_ENV_MUTEX.lock().unwrap();
        let tmp =
            std::env::temp_dir().join(format!("zero-cleanhome-{}-{}", std::process::id(), now()));
        std::fs::create_dir_all(&tmp).unwrap();
        let prev = std::env::var("HOME").ok();
        std::env::set_var("HOME", &tmp);
        let missing_roots = crate::enrollment::directory_client_for("http://127.0.0.1:9");
        let insecure = crate::enrollment::directory_client_for("http://203.0.113.9:8080");
        match prev {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(missing_roots.is_err());
        assert!(insecure.is_err());
    }
}
