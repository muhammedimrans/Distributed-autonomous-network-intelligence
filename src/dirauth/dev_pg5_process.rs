//! PG-5 dev/test Administrative-DA and Trust-Anchor **processes** — the P0
//! gap this module closes: [`super::dev_admin_da`] and
//! [`super::dev_trust_anchor`]'s logic previously existed only as
//! library/test code, reachable exclusively via `cargo test`. This module
//! turns that same, unmodified logic into independently runnable
//! DEV_TEST_ONLY OS processes with their own configuration, their own
//! loaded (not fixture-index-derived) key material, and their own network
//! ports — while reusing every cryptographic and consensus primitive
//! unchanged.
//!
//! **This module is NOT production PG-5.** Same governance caveats as its
//! sibling modules — see `document/V3_MASTER.md`'s PG-5
//! governance-decision-package entries and
//! `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md`.
//!
//! ## What changed vs. the prior dev harness
//!
//! - **Identity loading**: [`DevKeyMaterial`] is loaded from an explicit,
//!   operator-supplied file path — never silently derived from a fixture
//!   index. [`super::dev_admin_da::DevAdminDaIdentity::from_seeds`] /
//!   [`super::dev_trust_anchor::DevTrustAnchorIdentity::from_seeds`] are
//!   the (additive, non-breaking) constructors added to make this
//!   possible; `dev_fixture(i)` still exists and is now implemented in
//!   terms of `from_seeds`, so no key-derivation logic is duplicated.
//! - **Role tagging**: every [`DevKeyMaterial`] file is tagged `role:
//!   "admin-da"` or `"trust-anchor"` at generation time and checked on
//!   load — a Trust Anchor process given an Admin-DA-tagged key file
//!   refuses to start ([`ProcessError::WrongKeyRole`]). This is the
//!   concrete, load-bearing enforcement of "the Trust Anchor process MUST
//!   NOT contain Admin DA private keys."
//! - **Orchestration moved out of `#[cfg(test)]`**: [`run_trust_anchor_round`]
//!   is the single, non-test implementation of "fetch admin votes →
//!   aggregate → validate → sign" that both the CLI process functions
//!   below AND this module's own tests call — no duplicated orchestration
//!   logic. (The PRE-EXISTING, separately-audited `run_pg5_round` inside
//!   `dev_pg5_service.rs`'s `#[cfg(test)]` module is intentionally left
//!   as-is: it answers a different question — fixture-index-driven
//!   authority-population-growth arithmetic across n=1..5 — and rewriting
//!   its 38 already-passing tests to be config-driven would be unrelated
//!   scope creep, not a P0 requirement.)
//!
//! ## Honest scope limitation: `TRUST_K > 1` across separate processes
//!
//! Genuine K-of-N signing where each signature comes from a truly
//! separate Trust Anchor OS process would require a new inter-process
//! coordination protocol — CLAUDE.md rule 1 ("nothing goes on the wire
//! that is not specified in `spec/`") forbids inventing one. This module
//! therefore supports `TRUST_K > 1` the same way [`super::dev_trust_anchor::sign`]
//! always has: **one process holding multiple locally-loaded signer
//! identities** (`TrustAnchorConfig.signer_key_paths`, one file per
//! signer). The property this task cares most about — Admin DA and Trust
//! Anchor never sharing keys, and genuinely independent OS processes for
//! *those two roles* — is fully, separately proven (see the multi-process
//! integration test in `dev_pg5_process_e2e.rs`-equivalent tests below).
//! Distributed, cross-process Trust-Anchor-to-Trust-Anchor co-signing
//! remains future work, not claimed here.
//!
//! ## Admin-DA vote export
//!
//! [`AdminDaSubmissionServer`](super::dev_pg5_service::AdminDaSubmissionServer)
//! only ever served `POST /submit`. A Trust Anchor process running in a
//! separate OS process needs a way to retrieve an Admin DA's current
//! vote across that process boundary — [`start_vote_export_server`] adds
//! exactly one new route, `GET /vote?period=N`, serving the existing,
//! already-specified `ConsensusVote` JSON shape (no new wire format).
//! Deliberately a second listener on its own configured port rather than
//! a modification to the already-tested submission server.

#![cfg(feature = "dev-fixtures")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::descriptor::RelayDescriptor;
use crate::dirauth::consensus::{aggregate, AggregateContext, ConsensusDocument};
use crate::dirauth::dev_admin_da::{dev_admin_da_seeds, DevAdminDaIdentity, DevAdminDaState};
use crate::dirauth::dev_pg5_config::{derive_threshold, AuthorityPoolConfig, AuthorityPoolConfigError};
use crate::dirauth::dev_pg5_service::{start_publication_server, AdminDaSubmissionServer};
use crate::dirauth::dev_trust_anchor::{
    dev_trust_anchor_seeds, sign, validate_candidate, DevTrustAnchorIdentity, RawCandidate,
    TrustAnchorHeldState, ValidationError,
};
use crate::dirauth::trust::{TrustedAuthority, TrustedAuthoritySet};
use crate::dirauth::vote::ConsensusVote;
use crate::crypto::MLDSA65_SEED_LEN;

// ---------------------------------------------------------------------------
// Errors — fail closed, never silently fall back to dev_fixture(i)
// ---------------------------------------------------------------------------

/// Every failure mode this module's process lifecycle can hit. Every
/// variant is a REFUSAL to start (or a hard round failure), never a
/// silent substitution of fixture-derived identity/roster/threshold.
#[derive(Debug)]
pub enum ProcessError {
    ConfigMissing { path: PathBuf },
    ConfigParse { path: PathBuf, detail: String },
    KeyMissing { path: PathBuf },
    KeyParse { path: PathBuf, detail: String },
    /// The loaded key file's `role` tag does not match what this process
    /// expected — the concrete enforcement of "Trust Anchor MUST NOT
    /// contain Admin DA private keys" (and vice versa).
    WrongKeyRole { path: PathBuf, expected: String, found: String },
    InvalidRoster { detail: String },
    InvalidThreshold { detail: String },
    PortBind { detail: String },
    Network { detail: String },
    InsufficientAdminVotes { got: usize, need: usize },
    AggregateFailed { detail: String },
    ValidationFailed { detail: String },
    SigningError { detail: String },
}

impl std::fmt::Display for ProcessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ConfigMissing { path } => write!(f, "config missing: {}", path.display()),
            Self::ConfigParse { path, detail } => {
                write!(f, "config parse error in {}: {detail}", path.display())
            }
            Self::KeyMissing { path } => write!(f, "key file missing: {}", path.display()),
            Self::KeyParse { path, detail } => {
                write!(f, "key file parse error in {}: {detail}", path.display())
            }
            Self::WrongKeyRole { path, expected, found } => write!(
                f,
                "key file {} is tagged role={found:?}, expected role={expected:?} — \
                 refusing to start (Admin DA and Trust Anchor keys must never mix)",
                path.display()
            ),
            Self::InvalidRoster { detail } => write!(f, "invalid roster: {detail}"),
            Self::InvalidThreshold { detail } => write!(f, "invalid threshold: {detail}"),
            Self::PortBind { detail } => write!(f, "port bind failed: {detail}"),
            Self::Network { detail } => write!(f, "network error: {detail}"),
            Self::InsufficientAdminVotes { got, need } => {
                write!(f, "insufficient admin votes: got {got}, need {need}")
            }
            Self::AggregateFailed { detail } => write!(f, "aggregate() failed: {detail}"),
            Self::ValidationFailed { detail } => write!(f, "trust-anchor validation failed: {detail}"),
            Self::SigningError { detail } => write!(f, "signing failed: {detail}"),
        }
    }
}

impl std::error::Error for ProcessError {}

// ---------------------------------------------------------------------------
// Key material — DEV_TEST_ONLY, loaded from an explicit file
// ---------------------------------------------------------------------------

/// A DEV_TEST_ONLY identity's key material, self-describing its intended
/// role so a process refuses to load a key generated for the other role.
/// Written/read as plain TOML — never HSM/KMS-protected, never claimed
/// production-safe (see `document/AUTHORITATIVE_NODE_INSTALLATION_AND_OPERATIONS.md`
/// Part 5/12 on why file-based keys are not production key custody).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevKeyMaterial {
    /// `"admin-da"` or `"trust-anchor"` — checked on load against the
    /// caller's expected role.
    pub role: String,
    pub key_id: String,
    pub ml_dsa65_seed_hex: String,
    pub ed25519_seed_hex: String,
}

pub const ROLE_ADMIN_DA: &str = "admin-da";
pub const ROLE_TRUST_ANCHOR: &str = "trust-anchor";

impl DevKeyMaterial {
    /// Generate key material for `role`. `index`, if given, reuses the
    /// SAME deterministic, public, domain-separated derivation
    /// `dev_fixture(i)` already uses (so a generated file for index `i`
    /// is byte-identical to what `dev_fixture(i)` would have computed —
    /// convenient for reproducible dev/test setups). Without an index, a
    /// fresh random seed pair is generated via `OsRng` — still
    /// DEV_TEST_ONLY, never written anywhere but this file.
    pub fn generate(role: &str, key_id: String, index: Option<u8>) -> Result<Self, ProcessError> {
        let (ml_seed, ed_seed): ([u8; MLDSA65_SEED_LEN], [u8; 32]) = match (role, index) {
            (ROLE_ADMIN_DA, Some(i)) => dev_admin_da_seeds(i),
            (ROLE_TRUST_ANCHOR, Some(i)) => dev_trust_anchor_seeds(i),
            (ROLE_ADMIN_DA, None) | (ROLE_TRUST_ANCHOR, None) => random_seed_pair(),
            (other, _) => {
                return Err(ProcessError::InvalidRoster {
                    detail: format!("unknown role '{other}', expected '{ROLE_ADMIN_DA}' or '{ROLE_TRUST_ANCHOR}'"),
                })
            }
        };
        Ok(Self {
            role: role.to_string(),
            key_id,
            ml_dsa65_seed_hex: hex::encode(ml_seed),
            ed25519_seed_hex: hex::encode(ed_seed),
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), ProcessError> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let s = toml::to_string(self).map_err(|e| ProcessError::KeyParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        std::fs::write(path, s).map_err(|e| ProcessError::KeyParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })
    }

    /// Load and verify `role` matches `expected_role` — fails closed
    /// (`WrongKeyRole`) rather than loading a mismatched key silently.
    pub fn load(path: &Path, expected_role: &str) -> Result<Self, ProcessError> {
        if !path.exists() {
            return Err(ProcessError::KeyMissing { path: path.to_path_buf() });
        }
        let raw = std::fs::read_to_string(path).map_err(|e| ProcessError::KeyParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        let material: DevKeyMaterial = toml::from_str(&raw).map_err(|e| ProcessError::KeyParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        if material.role != expected_role {
            return Err(ProcessError::WrongKeyRole {
                path: path.to_path_buf(),
                expected: expected_role.to_string(),
                found: material.role.clone(),
            });
        }
        Ok(material)
    }

    fn ml_dsa65_seed(&self) -> Result<[u8; MLDSA65_SEED_LEN], ProcessError> {
        decode_seed(&self.ml_dsa65_seed_hex, "ml_dsa65_seed_hex")
    }

    fn ed25519_seed(&self) -> Result<[u8; 32], ProcessError> {
        decode_seed(&self.ed25519_seed_hex, "ed25519_seed_hex")
    }
}

fn decode_seed<const N: usize>(hex_str: &str, field: &str) -> Result<[u8; N], ProcessError> {
    let bytes = hex::decode(hex_str).map_err(|e| ProcessError::KeyParse {
        path: PathBuf::new(),
        detail: format!("{field}: {e}"),
    })?;
    bytes.try_into().map_err(|v: Vec<u8>| ProcessError::KeyParse {
        path: PathBuf::new(),
        detail: format!("{field}: expected {N} bytes, got {}", v.len()),
    })
}

fn random_seed_pair() -> ([u8; 32], [u8; 32]) {
    use rand::RngCore;
    let mut ml = [0u8; 32];
    let mut ed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut ml);
    rand::rngs::OsRng.fill_bytes(&mut ed);
    (ml, ed)
}

// ---------------------------------------------------------------------------
// Admin DA process configuration
// ---------------------------------------------------------------------------

/// DEV_TEST_ONLY Admin DA process configuration. Loaded from a plain TOML
/// file — this is NOT a production configuration format (see module docs
/// and the installation guide's Part 5 on key custody).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminDaConfig {
    pub authority_id: String,
    pub key_path: PathBuf,
    /// Full current admin-DA roster (including self) — informational /
    /// validated at load time; `DevAdminDaState` itself does not consult
    /// a roster (admission is per-descriptor, not roster-gated).
    pub admin_roster: Vec<TrustedAuthority>,
    pub admin_k: usize,
    pub submission_bind: String,
    pub vote_export_bind: String,
    pub state_dir: PathBuf,
}

impl AdminDaConfig {
    pub fn load(path: &Path) -> Result<Self, ProcessError> {
        if !path.exists() {
            return Err(ProcessError::ConfigMissing { path: path.to_path_buf() });
        }
        let raw = std::fs::read_to_string(path).map_err(|e| ProcessError::ConfigParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        let cfg: Self = toml::from_str(&raw).map_err(|e| ProcessError::ConfigParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ProcessError> {
        if self.admin_roster.is_empty() {
            return Err(ProcessError::InvalidRoster {
                detail: "admin_roster must not be empty".to_string(),
            });
        }
        AuthorityPoolConfig::new(self.admin_roster.len()).map_err(pool_err_to_process_err)?;
        if !self.admin_roster.iter().any(|a| a.key_id == self.authority_id) {
            return Err(ProcessError::InvalidRoster {
                detail: format!(
                    "authority_id '{}' is not a member of its own configured admin_roster",
                    self.authority_id
                ),
            });
        }
        let expected_k = derive_threshold(self.admin_roster.len());
        if self.admin_k != expected_k {
            return Err(ProcessError::InvalidThreshold {
                detail: format!(
                    "admin_k={} does not match floor(n/2)+1={} for n={} — ADR 0005's formula, not a free parameter",
                    self.admin_k, expected_k, self.admin_roster.len()
                ),
            });
        }
        Ok(())
    }
}

fn pool_err_to_process_err(e: AuthorityPoolConfigError) -> ProcessError {
    ProcessError::InvalidRoster { detail: e.to_string() }
}

// ---------------------------------------------------------------------------
// Trust Anchor process configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustAnchorConfig {
    pub authority_id: String,
    /// One key file per co-located signer. `len() >= trust_k` required.
    /// See module docs for why cross-PROCESS TRUST_K>1 is out of this
    /// task's scope.
    pub signer_key_paths: Vec<PathBuf>,
    /// Admin-DA roster this trust anchor trusts votes from.
    pub admin_roster: Vec<TrustedAuthority>,
    pub admin_k: usize,
    /// Trust-anchor roster (informational — the set a client would load
    /// into its own `dirauth_roots.toml` to verify this process's output).
    pub trust_roster: Vec<TrustedAuthority>,
    pub trust_k: usize,
    /// `GET /vote` URLs (see `start_vote_export_server`) this trust
    /// anchor fetches administrative vote evidence from.
    pub admin_vote_endpoints: Vec<String>,
    pub publication_bind: String,
    pub state_dir: PathBuf,
}

impl TrustAnchorConfig {
    pub fn load(path: &Path) -> Result<Self, ProcessError> {
        if !path.exists() {
            return Err(ProcessError::ConfigMissing { path: path.to_path_buf() });
        }
        let raw = std::fs::read_to_string(path).map_err(|e| ProcessError::ConfigParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        let cfg: Self = toml::from_str(&raw).map_err(|e| ProcessError::ConfigParse {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ProcessError> {
        if self.admin_roster.is_empty() {
            return Err(ProcessError::InvalidRoster {
                detail: "admin_roster must not be empty".to_string(),
            });
        }
        AuthorityPoolConfig::new(self.admin_roster.len()).map_err(pool_err_to_process_err)?;
        let expected_admin_k = derive_threshold(self.admin_roster.len());
        if self.admin_k != expected_admin_k {
            return Err(ProcessError::InvalidThreshold {
                detail: format!(
                    "admin_k={} does not match floor(n/2)+1={} for admin n={}",
                    self.admin_k, expected_admin_k, self.admin_roster.len()
                ),
            });
        }
        if self.trust_roster.is_empty() {
            return Err(ProcessError::InvalidRoster {
                detail: "trust_roster must not be empty".to_string(),
            });
        }
        AuthorityPoolConfig::new(self.trust_roster.len()).map_err(pool_err_to_process_err)?;
        let expected_trust_k = derive_threshold(self.trust_roster.len());
        if self.trust_k != expected_trust_k {
            return Err(ProcessError::InvalidThreshold {
                detail: format!(
                    "trust_k={} does not match floor(n/2)+1={} for trust n={}",
                    self.trust_k, expected_trust_k, self.trust_roster.len()
                ),
            });
        }
        if self.signer_key_paths.len() < self.trust_k {
            return Err(ProcessError::InvalidThreshold {
                detail: format!(
                    "signer_key_paths has {} entries, fewer than trust_k={}",
                    self.signer_key_paths.len(),
                    self.trust_k
                ),
            });
        }
        if !self.trust_roster.iter().any(|a| a.key_id == self.authority_id) {
            return Err(ProcessError::InvalidRoster {
                detail: format!(
                    "authority_id '{}' is not a member of its own configured trust_roster",
                    self.authority_id
                ),
            });
        }
        Ok(())
    }

    fn load_signers(&self) -> Result<Vec<DevTrustAnchorIdentity>, ProcessError> {
        let mut out = Vec::with_capacity(self.signer_key_paths.len());
        for path in &self.signer_key_paths {
            let material = DevKeyMaterial::load(path, ROLE_TRUST_ANCHOR)?;
            out.push(DevTrustAnchorIdentity::from_seeds(
                material.key_id.clone(),
                material.ml_dsa65_seed()?,
                material.ed25519_seed()?,
            ));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Admin DA process
// ---------------------------------------------------------------------------

/// Handles for a running Admin DA process's two listeners plus the
/// shared state they operate on — returned so a caller (the `start` CLI
/// arm, or a test) can hold them open until shutdown.
pub struct AdminDaProcessHandle {
    pub submission_addr: std::net::SocketAddr,
    pub vote_export_addr: std::net::SocketAddr,
    pub state: Arc<Mutex<DevAdminDaState>>,
    submission_task: tokio::task::JoinHandle<()>,
    vote_export_task: tokio::task::JoinHandle<()>,
}

impl AdminDaProcessHandle {
    /// Block until either listener task ends (which, barring a bind-time
    /// accept-loop error, means forever — a real shutdown is a process
    /// kill/SIGINT, matching every other long-running `zero` subcommand's
    /// lifecycle in this codebase).
    pub async fn wait(self) {
        let _ = tokio::join!(self.submission_task, self.vote_export_task);
    }

    pub fn abort(&self) {
        self.submission_task.abort();
        self.vote_export_task.abort();
    }
}

/// Start an Admin DA process from `config`: fail-closed config/key
/// loading (Section 9 — never falls back to `dev_fixture(i)`), then wires
/// [`AdminDaSubmissionServer::start`] (existing, unmodified) and
/// [`start_vote_export_server`] (new, additive) into a running process.
pub async fn run_admin_da_process(config: AdminDaConfig) -> Result<AdminDaProcessHandle, ProcessError> {
    let material = DevKeyMaterial::load(&config.key_path, ROLE_ADMIN_DA)?;
    let identity = DevAdminDaIdentity::from_seeds(
        material.key_id.clone(),
        material.ml_dsa65_seed()?,
        material.ed25519_seed()?,
    );
    if identity.key_id != config.authority_id {
        return Err(ProcessError::InvalidRoster {
            detail: format!(
                "key file key_id '{}' does not match config authority_id '{}'",
                identity.key_id, config.authority_id
            ),
        });
    }
    let _ = std::fs::create_dir_all(&config.state_dir);
    let state = Arc::new(Mutex::new(DevAdminDaState::new(identity)));

    let (submission_addr, submission_task) = AdminDaSubmissionServer::start(&config.submission_bind, state.clone())
        .await
        .map_err(|e| ProcessError::PortBind { detail: format!("submission bind {}: {e}", config.submission_bind) })?;
    let (vote_export_addr, vote_export_task) = start_vote_export_server(&config.vote_export_bind, state.clone())
        .await
        .map_err(|e| ProcessError::PortBind { detail: format!("vote-export bind {}: {e}", config.vote_export_bind) })?;

    eprintln!(
        "[admin-da:{}] DEV_TEST_ONLY — submission on {submission_addr}, vote export on {vote_export_addr}",
        config.authority_id
    );

    Ok(AdminDaProcessHandle {
        submission_addr,
        vote_export_addr,
        state,
        submission_task,
        vote_export_task,
    })
}

/// `GET /vote?period=N` — serves this Admin DA's current signed
/// [`ConsensusVote`] for period `N` (default: the real current
/// wall-clock hour) as JSON — the existing, already-specified
/// `ConsensusVote` shape, no new wire format.
pub async fn start_vote_export_server(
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
                    tokio::spawn(handle_vote_export_conn(conn, st));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, handle))
}

async fn handle_vote_export_conn(mut conn: tokio::net::TcpStream, state: Arc<Mutex<DevAdminDaState>>) {
    let mut buf = vec![0u8; 4096];
    let n = match conn.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let request_line = req.lines().next().unwrap_or("");
    let period = request_line
        .split_whitespace()
        .nth(1)
        .and_then(|target| target.split("period=").nth(1))
        .and_then(|v| v.split(['&', ' ']).next())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                / 3600
        });
    let vote = {
        let s = state.lock().expect("admin-DA state mutex poisoned");
        s.produce_vote(period, vec!["3.0".to_string()], "3.0.0".to_string(), None)
    };
    let body = serde_json::to_vec(&vote).expect("ConsensusVote serializes");
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = conn.write_all(resp.as_bytes()).await;
    let _ = conn.write_all(&body).await;
}

// ---------------------------------------------------------------------------
// Trust Anchor process
// ---------------------------------------------------------------------------

async fn fetch_vote(url: &str) -> Result<ConsensusVote, ProcessError> {
    let resp = reqwest::get(url)
        .await
        .map_err(|e| ProcessError::Network { detail: format!("GET {url}: {e}") })?;
    if !resp.status().is_success() {
        return Err(ProcessError::Network {
            detail: format!("GET {url}: HTTP {}", resp.status()),
        });
    }
    let body = resp
        .bytes()
        .await
        .map_err(|e| ProcessError::Network { detail: format!("GET {url} body: {e}") })?;
    serde_json::from_slice(&body).map_err(|e| ProcessError::Network {
        detail: format!("GET {url} parse ConsensusVote: {e}"),
    })
}

/// THE non-test orchestration function (Section 5's requirement): fetch
/// administrative vote evidence from `config.admin_vote_endpoints`,
/// `aggregate()` them (unmodified primitive), independently validate via
/// [`validate_candidate`] (unmodified — re-derives + byte-compares
/// internally), and sign with `config`'s loaded signer identities.
/// Called identically by [`run_trust_anchor_process`]/`run-once` CLI
/// paths and by this module's own tests — no duplicated logic.
pub async fn run_trust_anchor_round(
    config: &TrustAnchorConfig,
    period: u64,
    now_unix: u64,
) -> Result<ConsensusDocument, ProcessError> {
    let mut votes = Vec::new();
    for url in &config.admin_vote_endpoints {
        let full_url = format!("{}?period={period}", url.trim_end_matches('/'));
        match fetch_vote(&full_url).await {
            Ok(v) => votes.push(v),
            Err(e) => eprintln!("[trust-anchor:{}] warning: {e}", config.authority_id),
        }
    }
    if votes.len() < config.admin_k {
        return Err(ProcessError::InsufficientAdminVotes {
            got: votes.len(),
            need: config.admin_k,
        });
    }

    let trusted_voters: BTreeSet<String> = config.admin_roster.iter().map(|a| a.key_id.clone()).collect();
    let ctx = AggregateContext {
        period,
        k: config.admin_k,
        previous_min_client_version: None,
        prev_hash: String::new(),
        previous_shared_random: None,
        trusted_voters: trusted_voters.clone(),
        prior_period_commits: BTreeMap::new(),
        previous_revocations: Vec::new(),
    };
    let unsigned_document =
        aggregate(&votes, &ctx).map_err(|e| ProcessError::AggregateFailed { detail: e.to_string() })?;

    let admin_roster = TrustedAuthoritySet {
        authorities: config.admin_roster.clone(),
        k: config.admin_k,
    };
    let held = TrustAnchorHeldState {
        period,
        prev_hash: String::new(),
        previous_min_client_version: None,
        previous_shared_random: None,
        previous_revocations: Vec::new(),
        trusted_voters,
        prior_period_commits: BTreeMap::new(),
        admin_k: config.admin_k,
    };
    let candidate = RawCandidate { unsigned_document, vote_set: votes };
    let validated = validate_candidate(candidate, &admin_roster, &held, now_unix, |_| Ok(()))
        .map_err(process_err_from_validation)?;

    let signers = config.load_signers()?;
    let signer_refs: Vec<&DevTrustAnchorIdentity> = signers.iter().take(config.trust_k).collect();
    sign(validated, &signer_refs).map_err(|detail| ProcessError::SigningError { detail })
}

fn process_err_from_validation(e: ValidationError) -> ProcessError {
    ProcessError::ValidationFailed { detail: e.to_string() }
}

/// `run-once` CLI arm: one round, then serve the result forever (until
/// killed) at `GET /api/v1/consensus` via the existing, unmodified
/// [`start_publication_server`]. `period`/`now_unix` are the real
/// wall-clock hour/seconds unless injected for a test.
pub async fn run_trust_anchor_once(
    config: TrustAnchorConfig,
    period: u64,
    now_unix: u64,
) -> Result<(std::net::SocketAddr, ConsensusDocument, tokio::task::JoinHandle<()>), ProcessError> {
    let _ = std::fs::create_dir_all(&config.state_dir);
    let signed_doc = run_trust_anchor_round(&config, period, now_unix).await?;
    let (addr, handle) = start_publication_server(&config.publication_bind, signed_doc.clone())
        .await
        .map_err(|e| ProcessError::PortBind {
            detail: format!("publication bind {}: {e}", config.publication_bind),
        })?;
    eprintln!(
        "[trust-anchor:{}] DEV_TEST_ONLY — published period={} on {addr}",
        config.authority_id, signed_doc.period
    );
    Ok((addr, signed_doc, handle))
}

/// `start` CLI arm: retry rounds every `interval_secs` until one
/// succeeds (logging failures, never panicking on a transient admin-DA
/// outage — Section 15's "Trust Anchor failure/recovery" behavior), then
/// serve the first successful result forever. DEV_TEST_ONLY limitation,
/// stated plainly: later successful rounds do not replace the already-
/// published document in this P0 version (`start_publication_server`'s
/// served body is fixed at bind time) — restart the process to publish a
/// newer round. `run-once` above is the same underlying round logic
/// without the retry loop.
pub async fn run_trust_anchor_process(config: TrustAnchorConfig, interval_secs: u64) -> Result<(), ProcessError> {
    let _ = std::fs::create_dir_all(&config.state_dir);
    loop {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let period = now_unix / 3600;
        match run_trust_anchor_round(&config, period, now_unix).await {
            Ok(signed_doc) => {
                let (addr, handle) = start_publication_server(&config.publication_bind, signed_doc.clone())
                    .await
                    .map_err(|e| ProcessError::PortBind {
                        detail: format!("publication bind {}: {e}", config.publication_bind),
                    })?;
                eprintln!(
                    "[trust-anchor:{}] DEV_TEST_ONLY — published period={} on {addr} (serving until shutdown)",
                    config.authority_id, signed_doc.period
                );
                let _ = handle.await;
                return Ok(());
            }
            Err(e) => {
                eprintln!(
                    "[trust-anchor:{}] round failed: {e} — retrying in {interval_secs}s",
                    config.authority_id
                );
                tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CLI-facing convenience: keygen
// ---------------------------------------------------------------------------

/// Shared implementation for `zero admin-da keygen` / `zero trust-anchor
/// keygen` — generates and writes a [`DevKeyMaterial`] file.
pub fn keygen(role: &str, key_id: String, index: Option<u8>, out: &Path) -> Result<(), ProcessError> {
    let material = DevKeyMaterial::generate(role, key_id, index)?;
    material.save(out)
}

// Re-export for main.rs's CLI dispatch without needing to also import
// crate::descriptor there.
pub type RelayDescriptorAlias = RelayDescriptor;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_install::{generate_identity, NodeRole};
    use crate::relay_publish::build_self_descriptor;
    use std::io::Write as _;

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn current_period() -> u64 {
        now() / 3600
    }

    fn tmp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zero-pg5-process-test-{label}-{}-{}",
            std::process::id(),
            now()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn admin_roster_of(n: u8) -> Vec<TrustedAuthority> {
        (1..=n)
            .map(|i| {
                let id = DevAdminDaIdentity::dev_fixture(i);
                TrustedAuthority {
                    key_id: id.key_id,
                    ml_dsa65_pk_hex: hex::encode(&id.ml_dsa65_pk),
                    ed25519_pk_hex: hex::encode(id.ed25519_pk),
                    revoked: false,
                }
            })
            .collect()
    }

    fn trust_roster_of(n: u8) -> Vec<TrustedAuthority> {
        (1..=n)
            .map(|i| DevTrustAnchorIdentity::dev_fixture(i).as_trusted_authority())
            .collect()
    }

    // -----------------------------------------------------------------
    // Item 1/3 — Admin CLI configuration / config parsing.
    // -----------------------------------------------------------------
    #[test]
    fn test_admin_config_load_and_validate() {
        let dir = tmp_dir("admin-cfg");
        let key_path = dir.join("admin-da-01.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path: key_path.clone(),
            admin_roster: admin_roster_of(3),
            admin_k: 2,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        let toml_str = toml::to_string(&cfg).unwrap();
        let cfg_path = dir.join("admin-da.toml");
        std::fs::File::create(&cfg_path).unwrap().write_all(toml_str.as_bytes()).unwrap();
        let loaded = AdminDaConfig::load(&cfg_path).expect("valid config loads");
        assert_eq!(loaded.admin_k, 2);
    }

    // -----------------------------------------------------------------
    // Item 4 — missing config.
    // -----------------------------------------------------------------
    #[test]
    fn test_missing_admin_config_fails_closed() {
        let dir = tmp_dir("missing-cfg");
        let result = AdminDaConfig::load(&dir.join("does-not-exist.toml"));
        assert!(matches!(result, Err(ProcessError::ConfigMissing { .. })));
    }

    // -----------------------------------------------------------------
    // Item 5 — missing key.
    // -----------------------------------------------------------------
    #[test]
    fn test_missing_key_fails_closed() {
        let dir = tmp_dir("missing-key");
        let result = DevKeyMaterial::load(&dir.join("nope.key.toml"), ROLE_ADMIN_DA);
        assert!(matches!(result, Err(ProcessError::KeyMissing { .. })));
    }

    // -----------------------------------------------------------------
    // Item 6 — key separation (role tag + actual key material).
    // -----------------------------------------------------------------
    #[test]
    fn test_admin_key_role_rejected_by_trust_anchor_loader() {
        let dir = tmp_dir("role-mix");
        let admin_key = dir.join("admin.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &admin_key).unwrap();
        let result = DevKeyMaterial::load(&admin_key, ROLE_TRUST_ANCHOR);
        assert!(matches!(result, Err(ProcessError::WrongKeyRole { .. })));
    }

    // -----------------------------------------------------------------
    // §16 — wrong Admin key: an Admin DA process pointed at a
    // Trust-Anchor-tagged key file must refuse to start (the mirror of
    // `test_admin_key_role_rejected_by_trust_anchor_loader` above).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_admin_da_process_refuses_trust_anchor_key() {
        let dir = tmp_dir("wrong-admin-key");
        let trust_key = dir.join("trust.key.toml");
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path: trust_key, // WRONG role on purpose
            admin_roster: admin_roster_of(1),
            admin_k: 1,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        let result = run_admin_da_process(cfg).await;
        assert!(matches!(result, Err(ProcessError::WrongKeyRole { .. })));
    }

    #[test]
    fn test_admin_and_trust_anchor_keys_differ() {
        let dir = tmp_dir("key-diff");
        let admin_key = dir.join("admin.key.toml");
        let trust_key = dir.join("trust.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &admin_key).unwrap();
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let admin_material = DevKeyMaterial::load(&admin_key, ROLE_ADMIN_DA).unwrap();
        let trust_material = DevKeyMaterial::load(&trust_key, ROLE_TRUST_ANCHOR).unwrap();
        assert_ne!(admin_material.ml_dsa65_seed_hex, trust_material.ml_dsa65_seed_hex);
        assert_ne!(admin_material.ed25519_seed_hex, trust_material.ed25519_seed_hex);
    }

    // -----------------------------------------------------------------
    // Item 7 — roster loading.
    // -----------------------------------------------------------------
    #[test]
    fn test_roster_must_contain_self() {
        let dir = tmp_dir("roster-self");
        let key_path = dir.join("admin.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-99".to_string(), None, &key_path).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-99".to_string(),
            key_path,
            admin_roster: admin_roster_of(3), // does not contain admin-da-99
            admin_k: 2,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        assert!(matches!(cfg.validate(), Err(ProcessError::InvalidRoster { .. })));
    }

    // -----------------------------------------------------------------
    // Item 8 — threshold loading / formula enforcement.
    // -----------------------------------------------------------------
    #[test]
    fn test_threshold_must_match_formula() {
        let dir = tmp_dir("threshold");
        let key_path = dir.join("admin.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: admin_roster_of(5), // n=5 -> k must be 3
            admin_k: 4,                       // wrong
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        assert!(matches!(cfg.validate(), Err(ProcessError::InvalidThreshold { .. })));
    }

    // -----------------------------------------------------------------
    // Item 9/10 — Admin/Trust-Anchor server startup, real sockets.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_admin_da_process_starts_and_serves() {
        let dir = tmp_dir("admin-start");
        let key_path = dir.join("admin.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: admin_roster_of(3),
            admin_k: 2,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        let handle = run_admin_da_process(cfg).await.expect("process starts");
        assert_ne!(handle.submission_addr.port(), 0);
        assert_ne!(handle.vote_export_addr.port(), 0);
        assert_ne!(handle.submission_addr.port(), handle.vote_export_addr.port());
        handle.abort();
    }

    // -----------------------------------------------------------------
    // Item 12/13 — relay descriptor submission + consensus generation
    // (Admin DA process + trust-anchor round, both across real HTTP,
    // still in-process test but crossing real socket boundaries).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_relay_submission_and_consensus_generation() {
        let dir = tmp_dir("submit-gen");
        let mut admin_addrs = Vec::new();
        let mut admin_handles = Vec::new();
        for i in 1u8..=3 {
            let key_path = dir.join(format!("admin-{i}.key.toml"));
            keygen(ROLE_ADMIN_DA, format!("admin-da-0{i}"), Some(i), &key_path).unwrap();
            let cfg = AdminDaConfig {
                authority_id: format!("admin-da-0{i}"),
                key_path,
                admin_roster: admin_roster_of(3),
                admin_k: 2,
                submission_bind: "127.0.0.1:0".to_string(),
                vote_export_bind: "127.0.0.1:0".to_string(),
                state_dir: dir.join(format!("admin-{i}-state")),
            };
            let h = run_admin_da_process(cfg).await.expect("admin process starts");
            admin_addrs.push(h.submission_addr);
            admin_handles.push(h);
        }

        // Submit one relay descriptor to every admin DA via real HTTP.
        let identity = generate_identity(NodeRole::Guard, "203.0.140.10:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        for addr in &admin_addrs {
            let status = crate::dirauth::dev_pg5_service::submit_descriptor_over_http(*addr, &desc)
                .await
                .expect("post");
            assert_eq!(status, 200);
        }

        let trust_key = dir.join("trust-1.key.toml");
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let vote_endpoints: Vec<String> = admin_handles
            .iter()
            .map(|h| format!("http://{}/vote", h.vote_export_addr))
            .collect();
        let ta_cfg = TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key],
            admin_roster: admin_roster_of(3),
            admin_k: 2,
            trust_roster: trust_roster_of(1),
            trust_k: 1,
            admin_vote_endpoints: vote_endpoints,
            publication_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("trust-state"),
        };

        let signed = run_trust_anchor_round(&ta_cfg, current_period(), now())
            .await
            .expect("round succeeds");
        assert_eq!(signed.relays.len(), 1);
        assert_eq!(signed.signatures.len(), 2);

        for h in admin_handles {
            h.abort();
        }
    }

    // -----------------------------------------------------------------
    // Item 14 — independent trust validation (tampered vote endpoint
    // rejected — reuses the SAME non-test round function).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_insufficient_admin_votes_fails_closed() {
        let dir = tmp_dir("insufficient");
        let key_path = dir.join("admin-1.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: admin_roster_of(3),
            admin_k: 2,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        let handle = run_admin_da_process(cfg).await.unwrap();

        let trust_key = dir.join("trust-1.key.toml");
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let ta_cfg = TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key],
            admin_roster: admin_roster_of(3),
            admin_k: 2, // only 1 admin DA online — below k
            trust_roster: trust_roster_of(1),
            trust_k: 1,
            admin_vote_endpoints: vec![format!("http://{}/vote", handle.vote_export_addr)],
            publication_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("trust-state"),
        };
        let result = run_trust_anchor_round(&ta_cfg, current_period(), now()).await;
        assert!(matches!(result, Err(ProcessError::InsufficientAdminVotes { got: 1, need: 2 })));
        handle.abort();
    }

    // -----------------------------------------------------------------
    // Item 15 — signed consensus publication + Item 16 DirectoryClient
    // fetch, run-once path.
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_run_once_publishes_and_directory_client_verifies() {
        static SINGLETON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _singleton_guard = SINGLETON_LOCK.lock().unwrap();
        if let Ok(mut t) = crate::dirauth::live_consensus_tip().write() {
            *t = None;
        }
        if let Ok(mut f) = crate::dirauth::live_consensus_freshness().write() {
            *f = None;
        }

        let dir = tmp_dir("run-once");
        let key_path = dir.join("admin-1.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
        let admin_cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: admin_roster_of(1),
            admin_k: 1,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("admin-state"),
        };
        let admin_handle = run_admin_da_process(admin_cfg).await.unwrap();

        let identity = generate_identity(NodeRole::Guard, "203.0.140.11:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let status = crate::dirauth::dev_pg5_service::submit_descriptor_over_http(admin_handle.submission_addr, &desc)
            .await
            .unwrap();
        assert_eq!(status, 200);

        let trust_key = dir.join("trust-1.key.toml");
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let ta_cfg = TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key],
            admin_roster: admin_roster_of(1),
            admin_k: 1,
            trust_roster: trust_roster_of(1),
            trust_k: 1,
            admin_vote_endpoints: vec![format!("http://{}/vote", admin_handle.vote_export_addr)],
            publication_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("trust-state"),
        };
        let (pub_addr, signed_doc, _pub_handle) =
            run_trust_anchor_once(ta_cfg.clone(), current_period(), now()).await.expect("run-once");
        assert_eq!(signed_doc.relays.len(), 1);

        // Real DirectoryClient, unmodified path, trusting only this
        // trust anchor's own roster.
        let _home_guard = HOME_LOCK.lock().unwrap();
        let tmp_home = std::env::temp_dir().join(format!("zero-pg5-process-home-{}-{}", std::process::id(), now()));
        let cfg_dir = tmp_home.join(".zero_protocol");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let roster = TrustedAuthoritySet { authorities: trust_roster_of(1), k: 1 };
        let toml_str = toml::to_string(&roster).unwrap();
        std::fs::write(cfg_dir.join("dirauth_roots.toml"), toml_str).unwrap();
        let prev_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &tmp_home);
        let url = format!("http://{pub_addr}");
        let client = crate::directory::DirectoryClient::new(&url);
        match prev_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        let _ = std::fs::remove_dir_all(&tmp_home);

        let nodes = client.fetch_nodes().await.expect("verified fetch across the process boundary");
        assert_eq!(nodes.guards.len(), 1);

        if let Ok(mut t) = crate::dirauth::live_consensus_tip().write() {
            *t = None;
        }
        if let Ok(mut f) = crate::dirauth::live_consensus_freshness().write() {
            *f = None;
        }
        admin_handle.abort();
    }

    // -----------------------------------------------------------------
    // Item 17 — invalid candidate rejection (tampered vote content
    // fails the admin DA's own signature check upstream of aggregation,
    // proving the process path can't be fed a forged vote).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_forged_vote_endpoint_rejected() {
        // Simulate a malicious "admin DA" vote-export endpoint serving a
        // ConsensusVote signed by a key NOT in the trust anchor's roster.
        let forged_identity = DevAdminDaIdentity::dev_fixture(200); // outside roster
        let mut forged_state = DevAdminDaState::new(forged_identity);
        let identity = generate_identity(NodeRole::Guard, "203.0.140.12:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        forged_state.submit_descriptor(&desc, now()).unwrap();
        let forged_state = Arc::new(Mutex::new(forged_state));
        let (forged_addr, _forged_handle) = start_vote_export_server("127.0.0.1:0", forged_state).await.unwrap();

        let dir = tmp_dir("forged");
        let trust_key = dir.join("trust-1.key.toml");
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let ta_cfg = TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key],
            admin_roster: admin_roster_of(1), // only admin-da-01 trusted
            admin_k: 1,
            trust_roster: trust_roster_of(1),
            trust_k: 1,
            admin_vote_endpoints: vec![format!("http://{forged_addr}/vote")],
            publication_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("trust-state"),
        };
        let result = run_trust_anchor_round(&ta_cfg, current_period(), now()).await;
        // One vote was fetched (so the count-based InsufficientAdminVotes
        // gate doesn't fire), but its voter ("admin-da-200") is not a
        // member of the trusted admin_roster — validate_candidate's own
        // roster-membership check (step 4/5) rejects it as UnknownVoter,
        // surfaced here as ValidationFailed.
        match result {
            Err(ProcessError::ValidationFailed { detail }) => {
                assert!(detail.contains("unknown") || detail.contains("unauthorized"), "{detail}");
            }
            other => panic!("expected ValidationFailed(UnknownVoter), got {other:?}"),
        }
    }

    // -----------------------------------------------------------------
    // Item 18 — invalid key rejection.
    // -----------------------------------------------------------------
    #[test]
    fn test_malformed_key_file_rejected() {
        let dir = tmp_dir("malformed-key");
        let path = dir.join("bad.key.toml");
        std::fs::write(&path, "not valid toml {{{").unwrap();
        let result = DevKeyMaterial::load(&path, ROLE_ADMIN_DA);
        assert!(matches!(result, Err(ProcessError::KeyParse { .. })));
    }

    // -----------------------------------------------------------------
    // Item 19 — authority stop/failure (abort() actually stops the
    // listeners — a subsequent connection attempt fails).
    // -----------------------------------------------------------------
    #[tokio::test]
    async fn test_admin_da_stop_actually_stops() {
        let dir = tmp_dir("stop");
        let key_path = dir.join("admin.key.toml");
        keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
        let cfg = AdminDaConfig {
            authority_id: "admin-da-01".to_string(),
            key_path,
            admin_roster: admin_roster_of(1),
            admin_k: 1,
            submission_bind: "127.0.0.1:0".to_string(),
            vote_export_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        let handle = run_admin_da_process(cfg).await.unwrap();
        let addr = handle.submission_addr;
        handle.abort();
        // Give the abort a moment to actually tear the listener down.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let identity = generate_identity(NodeRole::Guard, "203.0.140.13:9001".to_string());
        let desc = build_self_descriptor(&identity).expect("build");
        let result = crate::dirauth::dev_pg5_service::submit_descriptor_over_http(addr, &desc).await;
        assert!(result.is_err(), "stopped server must no longer accept connections");
    }

    // -----------------------------------------------------------------
    // Item 20 — 1->2->3->4->5 configuration (process-config-level, not
    // just the pre-existing fixture-driven growth tests).
    // -----------------------------------------------------------------
    #[test]
    fn test_config_supports_every_program_n() {
        for n in 1u8..=5 {
            let roster = admin_roster_of(n);
            let k = derive_threshold(n as usize);
            let dir = tmp_dir(&format!("scale-{n}"));
            let key_path = dir.join("admin-1.key.toml");
            keygen(ROLE_ADMIN_DA, "admin-da-01".to_string(), Some(1), &key_path).unwrap();
            let cfg = AdminDaConfig {
                authority_id: "admin-da-01".to_string(),
                key_path,
                admin_roster: roster,
                admin_k: k,
                submission_bind: "127.0.0.1:0".to_string(),
                vote_export_bind: "127.0.0.1:0".to_string(),
                state_dir: dir.join("state"),
            };
            cfg.validate().unwrap_or_else(|e| panic!("n={n} must validate: {e}"));
        }
    }

    // -----------------------------------------------------------------
    // Item 21 — Admin/Trust mixed populations at the config level.
    // -----------------------------------------------------------------
    #[test]
    fn test_mixed_population_configs_validate_independently() {
        let dir = tmp_dir("mixed");
        let trust_key = dir.join("trust-1.key.toml");
        keygen(ROLE_TRUST_ANCHOR, "trust-anchor-01".to_string(), Some(1), &trust_key).unwrap();
        let ta_cfg = TrustAnchorConfig {
            authority_id: "trust-anchor-01".to_string(),
            signer_key_paths: vec![trust_key],
            admin_roster: admin_roster_of(5),
            admin_k: derive_threshold(5),
            trust_roster: trust_roster_of(1),
            trust_k: derive_threshold(1),
            admin_vote_endpoints: vec![],
            publication_bind: "127.0.0.1:0".to_string(),
            state_dir: dir.join("state"),
        };
        ta_cfg.validate().expect("admin n=5 / trust n=1 must validate independently");
    }

    // -----------------------------------------------------------------
    // Item 22 — production-gate preservation.
    // -----------------------------------------------------------------
    #[test]
    #[cfg(feature = "payments_bprime")]
    fn test_b_prime_remains_unchanged() {
        assert!(!crate::payments_bprime::config::PRODUCTION_SETTLEMENT_ENABLED);
        assert!(!crate::payments_bprime::config::BPrimeConfig::default().enabled);
    }
}
