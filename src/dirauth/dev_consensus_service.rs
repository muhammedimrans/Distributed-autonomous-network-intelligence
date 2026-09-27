//! Development/testnet-only local consensus service.
//!
//! `--directory=dht` mode has no HTTP DirAuth server to fetch a verified
//! consensus from (see `docs/migration/DHT_V3_CONSENSUS_SOURCE_ARCHITECTURE_DECISION.md`),
//! so the V3 handshake's transcript-binding fail-closed check
//! (`live_consensus_tip` empty) blocks every circuit on a real multi-process
//! testnet. This module exposes — as a standalone runnable process instead
//! of a `#[cfg(test)]` helper — exactly the pattern already proven correct
//! by `directory.rs`'s `consensus_hash_singleton_tests::signed_bootstrap_document`:
//! construct a real `ConsensusDocument`, dual-sign it for real with
//! `TrustedAuthoritySet::dev_fixture()`'s `fixture_seeds()`, and serve it
//! over `GET /api/v1/consensus` — the same URL shape `DirectoryClient`
//! already expects. A relay/client pointed at this service with `--dir`
//! populates `live_consensus_tip()` through the exact same, unmodified
//! `verify_consensus_raw`/`fetch_nodes` production code path every other
//! consumer uses. No consensus cryptography is reimplemented here.
//!
//! Relay listings are built from real, already-published `descriptor.json`
//! files via the existing, already-tested
//! `crate::dirauth::intake::ingest_relay_descriptor` — which itself refuses
//! to ingest anything whose dual signature doesn't verify.
//!
//! Compiled only under `--features dev-fixtures` (this whole module, and
//! its CLI subcommand in `main.rs`, are gated on it) — absent entirely from
//! a standard release build, exactly like `TrustedAuthoritySet::dev_fixture`
//! itself. Also requires the operator to explicitly set `ZERO_DEV_DIRAUTH=1`
//! at runtime, the same double-gate (compile feature + explicit env var)
//! already used everywhere else `dev_fixture()` is reachable.

#![cfg(feature = "dev-fixtures")]

use crate::descriptor::{SignatureEntry, ALG_ED25519, ALG_ML_DSA65};
use crate::dirauth::{intake::ingest_relay_descriptor, ConsensusDocument};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// k=3 fixture DirAuth signers — matches `TrustedAuthoritySet::dev_fixture()`'s
/// own `k`, so the served document meets its own trust roots' threshold.
const FIXTURE_SIGNERS: u8 = 3;

pub struct DevConsensusServiceConfig {
    pub bind: String,
    pub relay_descriptor_paths: Vec<std::path::PathBuf>,
}

#[derive(Debug)]
pub enum DevConsensusServiceError {
    DevDirauthNotEnabled,
    Bind(String),
    NoValidRelays,
}

impl std::fmt::Display for DevConsensusServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DevDirauthNotEnabled => write!(
                f,
                "refusing to start: set {}=1 to explicitly opt in to the dev/test \
                 consensus fixture (never for production)",
                crate::dirauth::DEV_DIRAUTH_ENV
            ),
            Self::Bind(e) => write!(f, "bind failed: {e}"),
            Self::NoValidRelays => write!(
                f,
                "no valid relay descriptors ingested — refusing to serve an empty-looking \
                 testnet consensus (pass at least one --relay <descriptor.json>)"
            ),
        }
    }
}

impl std::error::Error for DevConsensusServiceError {}

/// Build a real, k=3 dual-signed `ConsensusDocument` from real relay
/// descriptors, using `TrustedAuthoritySet::dev_fixture()`'s own
/// `fixture_seeds()` — the identical construction
/// `consensus_hash_singleton_tests::signed_bootstrap_document` already
/// proves round-trips through `verify_consensus_raw`.
pub fn build_signed_document(
    relay_descriptor_paths: &[std::path::PathBuf],
) -> Result<ConsensusDocument, DevConsensusServiceError> {
    let mut relays = Vec::new();
    for path in relay_descriptor_paths {
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[dev-consensus] skipping {}: {}", path.display(), e);
                continue;
            }
        };
        let desc = match crate::descriptor::RelayDescriptor::from_json(&raw) {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "[dev-consensus] skipping {}: parse error: {}",
                    path.display(),
                    e
                );
                continue;
            }
        };
        // Reuses the existing DirAuth-side intake path unmodified — refuses
        // any descriptor whose dual signature doesn't verify (never trusts
        // a relay's self-claimed key material without an independent check,
        // per CLAUDE.md "Relay key handling").
        match ingest_relay_descriptor(&desc) {
            Ok(listing) => {
                eprintln!(
                    "[dev-consensus] ingested relay fingerprint={}",
                    listing.fingerprint
                );
                relays.push(listing);
            }
            Err(e) => eprintln!("[dev-consensus] skipping {}: {}", path.display(), e),
        }
    }

    if relays.is_empty() {
        return Err(DevConsensusServiceError::NoValidRelays);
    }

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let period = now / 3600;
    let (valid_from, valid_until) = crate::dirauth::consensus::validity_window(period);

    let mut doc = ConsensusDocument {
        doc_type: "zero-consensus".to_string(),
        schema: 3,
        protocol_versions: vec!["3.0".to_string()],
        min_client_version: "3.0.0".to_string(),
        period,
        valid_from,
        valid_until,
        prev_hash: String::new(),
        params: Default::default(),
        relays,
        families: vec![],
        bandwidth_weights: Default::default(),
        shared_random: String::new(),
        revocations: vec![],
        network_attribution: vec![],
        merkle_knowledge_root: None,
        signatures: vec![],
    };

    let msg = doc
        .canonical_bytes()
        .expect("canonical_bytes on a freshly constructed document cannot fail");
    for i in 1u8..=FIXTURE_SIGNERS {
        let (ml_seed, ed_seed) = crate::dirauth::trust::fixture_seeds(i);
        let dual = crate::crypto::dual_sign(&ml_seed, &ed_seed, &msg)
            .expect("dual_sign with valid fixture seeds cannot fail");
        doc.signatures.push(SignatureEntry {
            alg: ALG_ML_DSA65.to_string(),
            key_id: format!("da-0{i}"),
            sig: hex::encode(&dual.ml_dsa65),
        });
        doc.signatures.push(SignatureEntry {
            alg: ALG_ED25519.to_string(),
            key_id: format!("da-0{i}"),
            sig: hex::encode(dual.ed25519),
        });
    }
    Ok(doc)
}

/// Serve one `GET /api/v1/consensus` connection with `body`.
async fn handle_conn(mut conn: tokio::net::TcpStream, body: std::sync::Arc<Vec<u8>>) {
    let mut buf = [0u8; 1024];
    // Minimal read — the client's request is a bare GET with no body we
    // need to parse; matches consensus_hash_singleton_tests's own
    // deliberately minimal HTTP handling.
    let _ = conn.read(&mut buf).await;
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = conn.write_all(resp.as_bytes()).await;
    let _ = conn.write_all(&body).await;
}

/// Build the document, bind the listener, and spawn the accept loop as a
/// background task — returns immediately with the real bound address (so a
/// caller that passed a `:0` ephemeral port, e.g. a test, can learn the
/// actual port) and the constructed document (for independent assertions).
/// Split out from [`run`] so tests can drive the service without blocking
/// forever on the accept loop.
pub async fn start(
    config: DevConsensusServiceConfig,
) -> Result<
    (
        std::net::SocketAddr,
        ConsensusDocument,
        tokio::task::JoinHandle<()>,
    ),
    DevConsensusServiceError,
> {
    if std::env::var(crate::dirauth::DEV_DIRAUTH_ENV)
        .ok()
        .as_deref()
        != Some("1")
    {
        return Err(DevConsensusServiceError::DevDirauthNotEnabled);
    }
    eprintln!(
        "[dev-consensus] WARNING: serving a {}-signed TrustedAuthoritySet::dev_fixture() \
         consensus — not for production",
        crate::dirauth::DEV_DIRAUTH_ENV
    );

    let doc = build_signed_document(&config.relay_descriptor_paths)?;
    let body = std::sync::Arc::new(serde_json::to_vec(&doc).expect("ConsensusDocument serializes"));
    let listener = tokio::net::TcpListener::bind(&config.bind)
        .await
        .map_err(|e| DevConsensusServiceError::Bind(e.to_string()))?;
    let addr = listener
        .local_addr()
        .map_err(|e| DevConsensusServiceError::Bind(e.to_string()))?;
    eprintln!(
        "[dev-consensus] serving period={} relays={} signatures={} on {}",
        doc.period,
        doc.relays.len(),
        doc.signatures.len(),
        addr
    );

    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((conn, _)) => {
                    let body = body.clone();
                    tokio::spawn(handle_conn(conn, body));
                }
                Err(e) => eprintln!("[dev-consensus] accept error: {e}"),
            }
        }
    });

    Ok((addr, doc, handle))
}

/// Run the dev/test consensus service until the process is killed.
///
/// Fails closed exactly like every other `dev_fixture()` consumer: refuses
/// to start unless `ZERO_DEV_DIRAUTH=1` is explicitly set, and prints the
/// same style of "not for production" warning used elsewhere.
pub async fn run(config: DevConsensusServiceConfig) -> Result<(), DevConsensusServiceError> {
    let (_addr, _doc, handle) = start(config).await?;
    let _ = handle.await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_explicit_dev_dirauth_env_even_under_the_feature() {
        // §5 item 8 — the dev fixture must stay unreachable without the
        // explicit runtime opt-in, even in a --features dev-fixtures build.
        // Guarded like every other test in this codebase that touches the
        // process-global DEV_DIRAUTH_ENV var.
        static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_MUTEX.lock().unwrap();
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(run(DevConsensusServiceConfig {
            bind: "127.0.0.1:0".to_string(),
            relay_descriptor_paths: vec![],
        }));
        assert!(matches!(
            result,
            Err(DevConsensusServiceError::DevDirauthNotEnabled)
        ));
    }
}
