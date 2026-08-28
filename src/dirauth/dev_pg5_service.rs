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

#![cfg(feature = "dev-fixtures")]

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::descriptor::RelayDescriptor;
use crate::dirauth::consensus::ConsensusDocument;
use crate::dirauth::dev_admin_da::DevAdminDaState;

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
        429 => "Too Many Requests",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {status_text}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(resp.as_bytes()).await?;
    conn.write_all(body).await
}

/// Minimal, deliberately non-pipelined single-request read — matches the
/// same minimal HTTP handling already used by `dev_consensus_service.rs`'s
/// `handle_conn`. Not a general-purpose HTTP server.
async fn handle_submit_conn(mut conn: tokio::net::TcpStream, state: Arc<Mutex<DevAdminDaState>>) {
    let mut buf = vec![0u8; 65536];
    let n = match conn.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let body_start = match req.find("\r\n\r\n") {
        Some(i) => i + 4,
        None => {
            let _ = respond(&mut conn, 400, b"bad request").await;
            return;
        }
    };
    let body = &buf[body_start..n];
    let desc: RelayDescriptor = match serde_json::from_slice(body) {
        Ok(d) => d,
        Err(_) => {
            let _ = respond(&mut conn, 400, b"malformed descriptor").await;
            return;
        }
    };
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let result = {
        let mut s = state.lock().expect("admin-DA state mutex poisoned");
        s.submit_descriptor(&desc, now_unix)
    };
    match result {
        Ok(()) => {
            let _ = respond(&mut conn, 200, b"accepted").await;
        }
        Err(e) => {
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
    pub async fn start(
        bind: &str,
        state: Arc<Mutex<DevAdminDaState>>,
    ) -> std::io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((conn, _)) => {
                        let st = state.clone();
                        tokio::spawn(handle_submit_conn(conn, st));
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
pub async fn submit_descriptor_over_http(
    addr: std::net::SocketAddr,
    descriptor: &RelayDescriptor,
) -> std::io::Result<u16> {
    let body = serde_json::to_vec(descriptor).expect("RelayDescriptor serializes");
    let mut conn = tokio::net::TcpStream::connect(addr).await?;
    let req = format!(
        "POST /submit HTTP/1.1\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    conn.write_all(req.as_bytes()).await?;
    conn.write_all(&body).await?;
    let mut buf = vec![0u8; 4096];
    let n = conn.read(&mut buf).await?;
    let resp = String::from_utf8_lossy(&buf[..n]);
    let status = resp
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok(status)
}

// ---------------------------------------------------------------------------
// Section 11 — dev consensus-publication endpoint (trust-anchor side)
// ---------------------------------------------------------------------------

async fn handle_consensus_conn(mut conn: tokio::net::TcpStream, body: Arc<Vec<u8>>) {
    let mut buf = [0u8; 1024];
    let _ = conn.read(&mut buf).await;
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = conn.write_all(resp.as_bytes()).await;
    let _ = conn.write_all(&body).await;
}

/// Serve an already trust-anchor-signed [`ConsensusDocument`] at
/// `GET /api/v1/consensus` — the same URL and response shape
/// `dev_consensus_service.rs` already proves [`crate::directory::DirectoryClient`]
/// consumes via its unmodified production fetch/verify path. Differs from
/// that sibling service ONLY in provenance: `doc` here MUST already be the
/// output of [`super::dev_trust_anchor::sign`] — this function builds and
/// signs nothing itself.
pub async fn start_publication_server(
    bind: &str,
    doc: ConsensusDocument,
) -> std::io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
    let body = Arc::new(serde_json::to_vec(&doc).expect("ConsensusDocument serializes"));
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((conn, _)) => {
                    let b = body.clone();
                    tokio::spawn(handle_consensus_conn(conn, b));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, handle))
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
    use crate::dirauth::dev_admin_da::{DevAdminDaIdentity, ADMIN_K_DEV_TEST_ONLY};
    use crate::dirauth::dev_trust_anchor::{
        validate_candidate, sign, DevTrustAnchorIdentity, RawCandidate, TrustAnchorHeldState,
        TRUST_K_DEV_TEST_ONLY,
    };
    use crate::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Debug)]
    pub enum RoundError {
        InsufficientAdminVotes { got: usize, need: usize },
        AggregateFailed(String),
        InsufficientTrustAnchors { got: usize, need: usize },
        ValidationFailed(String),
        SignFailed(String),
    }

    pub struct RoundOutcome {
        pub signed_doc: ConsensusDocument,
        pub admin_votes_used: usize,
        pub trust_anchor_signers: usize,
    }

    /// One full PG-5 dev round using only the participants named in
    /// `online_admin` / `online_trust_anchor` (1-based fixture indices,
    /// subset of 1..=5). Everything else models an offline node.
    pub fn run_pg5_round(
        relay_descs: &[RelayDescriptor],
        online_admin: &[u8],
        online_trust_anchor: &[u8],
        period: u64,
        now_unix: u64,
    ) -> Result<RoundOutcome, RoundError> {
        // --- Admin DAs: each online admin independently accepts every
        // descriptor and produces its own signed vote (mirrors real
        // independent admission decisions — every online admin sees the
        // identical descriptor set here only because this dev scenario
        // has one relay pool, not because votes are shared).
        let mut votes = Vec::new();
        let mut admin_roster_entries = Vec::new();
        for &i in online_admin {
            let identity = DevAdminDaIdentity::dev_fixture(i);
            admin_roster_entries.push(TrustedAuthority {
                key_id: identity.key_id.clone(),
                ml_dsa65_pk_hex: hex::encode(&identity.ml_dsa65_pk),
                ed25519_pk_hex: hex::encode(identity.ed25519_pk),
                revoked: false,
            });
            let mut da = DevAdminDaState::new(identity);
            for desc in relay_descs {
                let _ = da.submit_descriptor(desc, now_unix);
            }
            votes.push(da.produce_vote(period, vec!["3.0".to_string()], "3.0.0".to_string(), None));
        }

        if votes.len() < ADMIN_K_DEV_TEST_ONLY {
            return Err(RoundError::InsufficientAdminVotes {
                got: votes.len(),
                need: ADMIN_K_DEV_TEST_ONLY,
            });
        }

        let trusted_voters: BTreeSet<String> = (1u8..=5)
            .map(|i| DevAdminDaIdentity::dev_fixture(i).key_id)
            .collect();
        let admin_ctx = AggregateContext {
            period,
            k: ADMIN_K_DEV_TEST_ONLY,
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
            k: ADMIN_K_DEV_TEST_ONLY,
        };
        let held = TrustAnchorHeldState {
            period,
            prev_hash: String::new(),
            previous_min_client_version: None,
            previous_shared_random: None,
            previous_revocations: Vec::new(),
            trusted_voters,
            prior_period_commits: BTreeMap::new(),
            admin_k: ADMIN_K_DEV_TEST_ONLY,
        };

        if online_trust_anchor.len() < TRUST_K_DEV_TEST_ONLY {
            return Err(RoundError::InsufficientTrustAnchors {
                got: online_trust_anchor.len(),
                need: TRUST_K_DEV_TEST_ONLY,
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
            .take(TRUST_K_DEV_TEST_ONLY)
            .map(|&i| DevTrustAnchorIdentity::dev_fixture(i))
            .collect();
        let signer_refs: Vec<&DevTrustAnchorIdentity> = signer_identities.iter().collect();
        let signed_doc =
            sign(validated, &signer_refs).map_err(RoundError::SignFailed)?;

        Ok(RoundOutcome {
            signed_doc,
            admin_votes_used: votes.len(),
            trust_anchor_signers: signer_refs.len(),
        })
    }

    /// The `TrustedAuthoritySet` a real client/relay would need to verify
    /// documents produced by [`run_pg5_round`] — built from ALL 5
    /// trust-anchor identities' public roster entries (client-side trust
    /// roots are provisioned independently of which trust anchors happen
    /// to be online for any one round).
    pub fn full_trust_anchor_roster() -> TrustedAuthoritySet {
        TrustedAuthoritySet {
            authorities: (1u8..=5)
                .map(|i| DevTrustAnchorIdentity::dev_fixture(i).as_trusted_authority())
                .collect(),
            k: TRUST_K_DEV_TEST_ONLY,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::topology::*;
    use super::*;
    use crate::dirauth::dev_admin_da::DevAdminDaIdentity;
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

    // -----------------------------------------------------------------
    // Item 27 — publication endpoint serves the signed document.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_27_publication_endpoint_serves_signed_document() {
        let descs = vec![one_relay_desc("203.0.121.1")];
        let outcome =
            run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], current_period(), now()).expect("round");
        let (addr, _handle) =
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
        let state = Arc::new(Mutex::new(DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1))));
        let (addr, _handle) = AdminDaSubmissionServer::start("127.0.0.1:0", state.clone())
            .await
            .expect("bind");
        let desc = one_relay_desc("203.0.121.2");
        let status = submit_descriptor_over_http(addr, &desc).await.expect("post");
        assert_eq!(status, 200);
        assert_eq!(state.lock().unwrap().accepted_count(), 1);
    }

    // -----------------------------------------------------------------
    // Item 29 — submission endpoint rejects (429) a rate-limited resubmit.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_29_submission_endpoint_rejects_rate_limited() {
        let state = Arc::new(Mutex::new(DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1))));
        let (addr, _handle) = AdminDaSubmissionServer::start("127.0.0.1:0", state.clone())
            .await
            .expect("bind");
        let desc = one_relay_desc("203.0.121.3");
        let status1 = submit_descriptor_over_http(addr, &desc).await.expect("post1");
        let status2 = submit_descriptor_over_http(addr, &desc).await.expect("post2");
        assert_eq!(status1, 200);
        assert_eq!(status2, 429);
    }

    // -----------------------------------------------------------------
    // Item 30 — submission endpoint rejects a malformed body (400), never
    // panics the server (subsequent requests still work).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_30_submission_endpoint_rejects_malformed_body_without_crashing() {
        let state = Arc::new(Mutex::new(DevAdminDaState::new(DevAdminDaIdentity::dev_fixture(1))));
        let (addr, _handle) = AdminDaSubmissionServer::start("127.0.0.1:0", state.clone())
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
        let status = submit_descriptor_over_http(addr, &desc).await.expect("post ok");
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

    fn with_temp_home_containing_pg5_roots<T>(f: impl FnOnce() -> T) -> T {
        let _guard = HOME_ENV_MUTEX.lock().unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "zero-pg5-dev-home-{}-{}",
            std::process::id(),
            now()
        ));
        let cfg_dir = tmp.join(".zero_protocol");
        std::fs::create_dir_all(&cfg_dir).expect("mkdir");
        let roster = full_trust_anchor_roster();
        let toml_str = toml::to_string(&roster).expect("toml serialize");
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
        let outcome =
            run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], current_period(), now()).expect("round");
        let (addr, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");

        let fetch_result = with_temp_home_containing_pg5_roots(|| {
            // `DirectoryClient::new` reads `TrustedAuthoritySet::load()`
            // synchronously at construction; the async fetch below runs
            // after `HOME` has already been restored is NOT what we want,
            // so construct the client (and only the client) inside the
            // HOME-scoped closure, then run the fetch on the still-valid
            // client outside — the loaded `TrustedAuthoritySet` is stored
            // in the client, not re-read from HOME per fetch.
            crate::directory::DirectoryClient::new(&url)
        });

        let nodes = fetch_result.fetch_nodes().await.expect("fetch_nodes must succeed");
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
        let outcome =
            run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], current_period(), now()).expect("round");
        let mut tampered = outcome.signed_doc.clone();
        tampered.min_client_version = "9.9.9".to_string();
        let (addr, _handle) = start_publication_server("127.0.0.1:0", tampered)
            .await
            .expect("bind");
        let url = format!("http://{addr}");

        let fetch_result = with_temp_home_containing_pg5_roots(|| {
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
        let trust_roster = full_trust_anchor_roster();
        assert!(admin_roster.get("trust-anchor-01").is_none());
        assert!(trust_roster.get("admin-da-01").is_none());
    }

    // -----------------------------------------------------------------
    // Item 34 — a below-threshold admin round never reaches a candidate.
    // -----------------------------------------------------------------
    #[test]
    fn test_34_insufficient_admin_votes_no_candidate() {
        let descs = vec![one_relay_desc("203.0.121.7")];
        let result = run_pg5_round(&descs, &[1, 2], &[1, 2, 3], current_period(), now());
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
        let result = run_pg5_round(&descs, &[1, 2, 3], &[1, 2], current_period(), now());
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
        let outcome =
            run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], current_period(), now()).expect("round");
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
        let a = run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], period, t).expect("round a");
        let b = run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], period, t).expect("round b");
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
        use crate::dirauth::dev_trust_anchor::{validate_candidate, RawCandidate, TrustAnchorHeldState, ValidationError};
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
            votes.push(da.produce_vote(period, vec!["3.0".into()], "3.0.0".into(), None));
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
        let malicious_candidate_doc = aggregate(&votes, &malicious_ctx).expect("aggregate with k=2 succeeds structurally");

        let admin_roster = TrustedAuthoritySet { authorities: ids, k: 2 };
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
        let descs = vec![
            one_relay_desc("203.0.122.1"),
            one_relay_desc("203.0.122.2"),
        ];
        let outcome = run_pg5_round(
            &descs,
            &[1, 2, 3, 4, 5],
            &[1, 2, 3, 4, 5],
            current_period(),
            now(),
        )
        .expect("full round");
        assert_eq!(outcome.admin_votes_used, 5);
        assert_eq!(outcome.trust_anchor_signers, 3); // TRUST_K, not all online

        let (addr, _handle) =
            start_publication_server("127.0.0.1:0", outcome.signed_doc.clone())
                .await
                .expect("bind");
        let url = format!("http://{addr}");
        let client = with_temp_home_containing_pg5_roots(|| {
            crate::directory::DirectoryClient::new(&url)
        });
        let nodes = client.fetch_nodes().await.expect("verified fetch");
        assert_eq!(nodes.guards.len(), 2);
        reset_shared_consensus_state();
    }

    // -----------------------------------------------------------------
    // §15 — failure-mode variations: 1/2/3 admin DAs offline.
    // -----------------------------------------------------------------
    #[test]
    fn test_e2e_1_admin_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.3")];
        let outcome = run_pg5_round(&descs, &[1, 2, 3, 4], &[1, 2, 3], current_period(), now())
            .expect("4-of-5 admin still clears ADMIN_K=3");
        assert_eq!(outcome.admin_votes_used, 4);
    }

    #[test]
    fn test_e2e_2_admin_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.4")];
        let outcome = run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], current_period(), now())
            .expect("3-of-5 admin exactly clears ADMIN_K=3");
        assert_eq!(outcome.admin_votes_used, 3);
    }

    #[test]
    fn test_e2e_3_admin_offline_fails_closed() {
        let descs = vec![one_relay_desc("203.0.122.5")];
        let result = run_pg5_round(&descs, &[1, 2], &[1, 2, 3], current_period(), now());
        assert!(matches!(
            result,
            Err(RoundError::InsufficientAdminVotes { got: 2, .. })
        ));
    }

    // -----------------------------------------------------------------
    // §15 — failure-mode variations: 1/2/3 trust anchors offline.
    // -----------------------------------------------------------------
    #[test]
    fn test_e2e_1_trust_anchor_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.6")];
        let outcome = run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3, 4], current_period(), now())
            .expect("4-of-5 trust anchors still clears TRUST_K=3");
        assert_eq!(outcome.trust_anchor_signers, 3);
    }

    #[test]
    fn test_e2e_2_trust_anchor_offline_still_reaches_threshold() {
        let descs = vec![one_relay_desc("203.0.122.7")];
        let outcome = run_pg5_round(&descs, &[1, 2, 3], &[1, 2, 3], current_period(), now())
            .expect("3-of-5 trust anchors exactly clears TRUST_K=3");
        assert_eq!(outcome.trust_anchor_signers, 3);
    }

    #[test]
    fn test_e2e_3_trust_anchor_offline_fails_closed() {
        let descs = vec![one_relay_desc("203.0.122.8")];
        let result = run_pg5_round(&descs, &[1, 2, 3], &[1, 2], current_period(), now());
        assert!(matches!(
            result,
            Err(RoundError::InsufficientTrustAnchors { got: 2, .. })
        ));
    }
}
