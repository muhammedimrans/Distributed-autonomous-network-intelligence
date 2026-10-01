//! Directory client — used by both nodes and the routing client.
//!
//! Nodes call:   register() on startup, heartbeat() every 60s
//! Clients call: fetch_nodes() to get the live node list for path selection

use std::net::SocketAddr;
use std::time::Duration;

/// Default local directory URL for development
pub const DEFAULT_DIRECTORY_URL: &str = "http://127.0.0.1:8080";

// ---------------------------------------------------------------------------
// Types mirroring the directory server's API
// ---------------------------------------------------------------------------

/// ADR 0010 — resolved AS/provider/country for one relay, already tied
/// to its containing `RemoteNode`/`GuardSetMember` by that struct's own
/// `fingerprint` field. Deliberately no `fingerprint` field here, unlike
/// the per-voter `dirauth::RelayNetworkInfo` this is derived from —
/// carrying a second, redundant fingerprint here would let the two
/// silently disagree with no type-level guard against it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct NetworkAttribution {
    pub as_number: u32,
    pub provider: String,
    pub country: String,
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct RemoteNode {
    pub public_key: String,
    pub address: String,
    pub node_type: String, // "guard" | "relay" | "mix" | "exit"
    pub bandwidth: u32,
    pub uptime: f64,
    pub weight: u32,
    pub online: bool,
    #[serde(default)]
    pub ed25519_pk: String,
    /// Hex-encoded ML-DSA-65 relay identity public key — the same key
    /// `fingerprint` is a BLAKE2b-256 hash of. Empty for nodes sourced
    /// outside verified consensus, same convention as `ed25519_pk`.
    /// Carried through `nodelist_from_consensus` (not previously plumbed
    /// past `RelayDescriptor.identity`) so a B′ prototype bridge can
    /// construct the entry Guard's full dual-key identity
    /// (`payments_bprime::guard_binding::GuardId`) from verified-consensus
    /// data only, per CLAUDE.md's relay-key-handling invariant — never
    /// from a handshake message.
    #[serde(default)]
    pub ml_dsa65_pk: String,
    #[serde(default)]
    pub x25519_pk: String,
    /// 1184 B ML-KEM-768 encapsulation key, hex — same convention as
    /// `x25519_pk` (empty for nodes sourced outside verified consensus;
    /// hex decode + `[u8; 1184]` conversion happens at the handshake call
    /// site, not here, matching how `x25519_pk` is treated elsewhere).
    /// F-032 Layer A.
    #[serde(default)]
    pub ml_kem_768: String,
    /// §4.1 diversity key. Empty for nodes sourced outside verified
    /// consensus (DHT, gossip, seed fallback) — diversity checks never
    /// treat an empty fingerprint as a match (F-034/Phase 3 Part 1).
    #[serde(default)]
    pub fingerprint: String,
    /// Self-declared sibling relay fingerprints (§3.2 `family`), prefixed
    /// `"fp:"` per the architecture's descriptor example.
    #[serde(default)]
    pub family: Vec<String>,
    /// §3.2 stake attestation. `amount` is an opaque string at this layer
    /// (F-023/F-035) — not yet consumed by any weighting formula.
    #[serde(default)]
    pub stake: crate::descriptor::Stake,
    /// Whether `fingerprint` appears in the verified consensus's
    /// `revocations` list (architecture §2.3 schema: `"revocations": [
    /// fingerprints, dirauth key ids ]` — a mixed, undiscriminated array;
    /// matched here against fingerprint format only, `"b2:"` + 64 hex
    /// chars, which is structurally disjoint from DirAuth key_id slugs
    /// like `"da-01"`, so there's no practical collision). Populated by
    /// `nodelist_from_consensus()` only — `false` for nodes sourced
    /// outside verified consensus (DHT, gossip, seed fallback), same
    /// "absence means no signal, not innocence-by-default" caution as
    /// `fingerprint` being empty for those sources. This is
    /// `GuardCheckInput.revoked`'s real data source (F-031/guard-set
    /// wiring) — a caller derives it as a direct field read, no
    /// cross-referencing needed.
    #[serde(default)]
    pub revoked: bool,
    /// ADR 0010 — DirAuth-computed AS/provider/country, `Some` only if a
    /// quorum of DirAuths agreed on one entry for this relay's
    /// fingerprint in the verified consensus's `network_attribution`
    /// (cross-referenced in `nodelist_from_consensus()`, same pattern as
    /// `revoked`). `None` means "unknown on this axis" (ADR 0010 §2) —
    /// covers both nodes sourced outside verified consensus AND a
    /// verified relay with no quorum-agreed entry. Diversity checks
    /// (`violates_diversity`) MUST NOT treat `None` as matching `None` —
    /// same "absence is not innocence, on either side" rule already
    /// applied to `fingerprint`. `Option`, not a sentinel value like this
    /// struct's other fields — deliberate: this is a new field with no
    /// legacy JSON shape to preserve, and ADR 0010 §2's own "absent means
    /// unknown" design is already `Option`-shaped, worth matching
    /// directly even at the cost of one inconsistent field.
    #[serde(default)]
    pub network_attribution: Option<NetworkAttribution>,
}

impl RemoteNode {
    /// C3-2 Step 5 — accurate, explicit V3/PQ capability signal. Same
    /// underlying condition `daemon.rs`'s circuit builder already uses
    /// (`!ml_kem_768.is_empty()`, deliberately left unchanged there per
    /// `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 2 —
    /// this method does not replace or get called from that call site, it
    /// only names the same check so callers don't need to know the field's
    /// raw representation). By the time a node reaches here via
    /// `nodelist_from_consensus`, a non-empty value is already guaranteed
    /// correct-length (see that function's validation) — this method
    /// re-checks length directly so it is also correct for `RemoteNode`
    /// values built by any other path (e.g. `from_dht`, tests).
    pub fn is_v3_capable(&self) -> bool {
        ml_kem_768_hex_is_valid(&self.ml_kem_768)
    }

    /// P0-4 / D-A2: true only when this node carries a consensus-shaped
    /// identity — a `b2:` + 64-hex fingerprint and a 32-byte static X25519
    /// key. Only `nodelist_from_consensus` (verified consensus) produces
    /// such records; DHT NodeAds, gossip peers and hard-coded seeds never
    /// do, so they can never be selected for a V3 circuit.
    pub fn has_consensus_identity(&self) -> bool {
        is_consensus_fingerprint(&self.fingerprint) && is_hex_of_len(&self.x25519_pk, 32)
    }

    pub fn from_dht(desc: &crate::dht::NodeDescriptor) -> Self {
        RemoteNode {
            address: desc.address.clone(),
            public_key: hex::encode(desc.x25519_pk),
            node_type: desc.role.name().to_string(),
            weight: 100,
            bandwidth: 0,
            uptime: 1.0,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            // DHT gossip carries no verified consensus descriptor — §4.1
            // diversity checks never treat these as a match against anything.
            fingerprint: String::new(),
            family: Vec::new(),
            stake: crate::descriptor::Stake::default(),
            // No verified consensus descriptor to check against — see
            // `revoked`'s doc comment above.
            revoked: false,
            // Same reasoning as `revoked` above — no verified consensus
            // descriptor to cross-reference against.
            network_attribution: None,
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct NodeList {
    pub guards: Vec<RemoteNode>,
    pub relays: Vec<RemoteNode>,
    pub mix_nodes: Vec<RemoteNode>,
    pub exits: Vec<RemoteNode>,
    pub online_nodes: u32,
    pub total_nodes: u32,
}

// ---------------------------------------------------------------------------
// DirectoryClient
// ---------------------------------------------------------------------------

/// P1-4 fix: the last verified consensus as `(period, chain_hash, NodeList)`,
/// process-wide like `live_consensus_tip()`.
///
/// The tip is shared by every `DirectoryClient`, so re-verifying the *same*
/// document (same period) is rejected as a period rollback. Without this
/// cache any second fetch in one consensus period failed: `start_vpn`'s own
/// require_v3 fetch, and every health-monitor V3 rebuild within the hour.
type VerifiedNodeListCache = std::sync::Mutex<Option<(u64, [u8; 32], NodeList)>>;

fn verified_nodelist_cache() -> &'static VerifiedNodeListCache {
    static CACHE: std::sync::OnceLock<VerifiedNodeListCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// Serve an unchanged document from the verified cache.
///
/// Returns the cached `NodeList` only when `raw` parses to a document whose
/// period AND canonical chain hash equal the already verified tip — i.e. the
/// directory re-served exactly the document this process already verified.
/// Same period with a different hash is not served from cache (it stays a
/// rejection; that is equivocation territory, not a refresh).
fn cached_nodelist_for_unchanged_doc(
    raw: &[u8],
    held: Option<(u64, [u8; 32])>,
) -> Option<NodeList> {
    let (period, hash) = held?;
    let doc: crate::dirauth::ConsensusDocument = serde_json::from_slice(raw).ok()?;
    if doc.period != period || doc.chain_hash_bytes()? != hash {
        return None;
    }
    let guard = verified_nodelist_cache().lock().ok()?;
    match guard.as_ref() {
        Some((p, h, nl)) if *p == period && *h == hash => Some(nl.clone()),
        _ => None,
    }
}

/// ADR 0008 §3: the raw bytes of the last consensus this process verified
/// itself, which is what a relay may serve to CONSENSUS_REQ. Written only
/// after a full `verify_consensus_raw` success — never from a peer's claim.
type VerifiedDocumentStore = std::sync::Mutex<Option<crate::wire_cell::ConsensusServeCache>>;

fn verified_document_store() -> &'static VerifiedDocumentStore {
    static STORE: std::sync::OnceLock<VerifiedDocumentStore> = std::sync::OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(None))
}

/// The serve cache for CONSENSUS_REQ, only while this process's own
/// verified consensus is still fresh (ADR 0008 §3 "fresh, locally
/// verified"); `None` means the relay must silently discard the REQ.
pub fn fresh_serve_cache(now_unix: u64) -> Option<crate::wire_cell::ConsensusServeCache> {
    let (period, hash) = crate::dirauth::fresh_consensus_tip(now_unix)?;
    let store = verified_document_store().lock().ok()?;
    store
        .as_ref()
        .filter(|c| c.period == period && c.hash == hash)
        .cloned()
}

/// Resolve DirAuth trust roots for a live client.
///
/// Fail closed (F-019): no silent fallback to test keys. Optional
/// `ZERO_DEV_DIRAUTH=1` is honoured **only** when the binary was built with
/// `--features dev-fixtures`.
fn load_trusted_authorities() -> crate::dirauth::TrustedAuthoritySet {
    match crate::dirauth::TrustedAuthoritySet::load() {
        Ok(set) => set,
        Err(e) => {
            #[cfg(feature = "dev-fixtures")]
            {
                if std::env::var(crate::dirauth::DEV_DIRAUTH_ENV)
                    .ok()
                    .as_deref()
                    == Some("1")
                {
                    eprintln!(
                        "[dir] WARNING: {}=1 — using TrustedAuthoritySet::dev_fixture() \
                         (not for production)",
                        crate::dirauth::DEV_DIRAUTH_ENV
                    );
                    return crate::dirauth::TrustedAuthoritySet::dev_fixture();
                }
            }
            panic!("DirAuth trust roots required — {e}");
        }
    }
}

/// Failure modes of [`DirectoryClient::fetch_nodes`] — see F-033.
///
/// Two categories, distinguished by [`is_verification_failure`]:
///   - Network-class (`Unreachable`, `ServerError`, `ReadFailure`): the
///     directory simply didn't answer, or didn't finish answering. Says
///     nothing about trust — falling back to a lower-trust path (seed
///     nodes, DHT) is legitimate resilience on this branch.
///   - Verification-class (`Rejected`, `Equivocation`): a consensus WAS
///     fetched and is affirmatively untrusted. CLAUDE.md: "never
///     downgrade silently" — callers MUST NOT fall back to an unverified
///     path on this branch, regardless of which reason fired.
///
/// [`is_verification_failure`]: DirectoryFetchError::is_verification_failure
#[derive(Debug)]
pub enum DirectoryFetchError {
    /// `.send()` failed outright — no connection to the directory at all.
    Unreachable(reqwest::Error),
    /// Connected; server returned a non-success HTTP status.
    ServerError { status: u16 },
    /// Status was success, but `.bytes()` failed reading the body — a
    /// transport fault mid-transfer, not a trust question.
    ReadFailure(reqwest::Error),
    /// §2.3 steps 2–6 rejected the fetched consensus. Wraps the existing
    /// enum directly — no re-deriving, no re-stringifying.
    Rejected(crate::dirauth::ConsensusVerifyError),
    /// ADR 0006 Part A: two conflicting valid hashes for one period.
    /// Can't fire yet in practice (F-029 — `observations` is fresh at 7
    /// of 8 construction sites) but the variant exists now so F-029's
    /// eventual fix doesn't have to touch this enum again later.
    Equivocation(crate::dirauth::EquivocationDetected),
    /// ADR 0008: an in-network CONSENSUS_RESP was silent or not acceptable.
    InNetwork(crate::consensus_fetch::ConsensusFetchAcceptError),
}

impl DirectoryFetchError {
    /// True for a trust-chain rejection (must never fall back to an
    /// unverified path); false for a network-class failure (fallback to
    /// a lower-trust path is legitimate resilience — see type doc).
    pub fn is_verification_failure(&self) -> bool {
        matches!(
            self,
            Self::Rejected(_)
                | Self::Equivocation(_)
                | Self::InNetwork(crate::consensus_fetch::ConsensusFetchAcceptError::Verify(_))
        )
    }
}

impl std::fmt::Display for DirectoryFetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(e) => write!(f, "directory unreachable: {e}"),
            Self::ServerError { status } => write!(f, "directory server error: HTTP {status}"),
            Self::ReadFailure(e) => write!(f, "directory response read failure: {e}"),
            Self::Rejected(e) => write!(f, "consensus rejected: {e}"),
            Self::Equivocation(e) => write!(f, "{e}"),
            Self::InNetwork(e) => write!(f, "in-network consensus fetch: {e}"),
        }
    }
}

impl std::error::Error for DirectoryFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreachable(e) | Self::ReadFailure(e) => Some(e),
            Self::ServerError { .. }
            | Self::Rejected(_)
            | Self::Equivocation(_)
            | Self::InNetwork(_) => None,
        }
    }
}

pub struct DirectoryClient {
    base_url: String,
    client: reqwest::Client,
    trusted: crate::dirauth::TrustedAuthoritySet,
    /// Tip shared with NAT `0x04` advertise (ADR 0006) — process-wide
    /// singleton (`live_consensus_tip()`), not a fresh `Arc` per
    /// construction, so every `DirectoryClient` instance observes the
    /// same tip (F-029 tip half). Sole source for both the current
    /// consensus period AND hash: `consensus_hash()` and the internal
    /// `current_period`/`prev_hash` continuity read in `fetch_nodes()`
    /// both derive from this single `(period, hash)` pair, not two
    /// separate fields. `last_period` and `last_hash` used to be private
    /// `Mutex`es holding this same pair per-instance; both are deleted,
    /// not just `last_hash` — they were always read and written
    /// together for the same continuity-check purpose, so sharing only
    /// the hash half while leaving period private would have decoupled
    /// them, causing a freshly-constructed instance's `current_period`
    /// (always 0) to diverge from a shared, already-advanced `prev_hash`
    /// and spuriously trip the `PeriodJump` check. See F-029's tracker
    /// entry.
    tip: crate::dirauth::ConsensusTip,
    /// Multi-source hash observations (ADR 0006 Part A).
    observations: std::sync::Arc<std::sync::Mutex<crate::dirauth::ObservedConsensusHashes>>,
    /// P5-6 / ADR 0023: `(period, merkle_knowledge_root)` from the most
    /// recently *verified* consensus, so the async knowledge fetch in
    /// `fetch_nodes` can act on it.
    ///
    /// Written only where `apply_consensus_knowledge_root` is called —
    /// i.e. only on the one path where a document has passed the dual
    /// signature, quorum and period checks. A rejected document never
    /// reaches it, so this can never hand the fetch a root that some
    /// unverified party chose. Cleared when a verified consensus carries
    /// no root, so a withdrawal is a withdrawal.
    last_knowledge_root: std::sync::RwLock<Option<(u64, String)>>,
}

impl DirectoryClient {
    pub fn new(base_url: &str) -> Self {
        if let Err(e) = crate::url_validation::validate_directory_url(base_url) {
            panic!("DirectoryClient::new called with an insecure URL — {e}");
        }
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            trusted: load_trusted_authorities(),
            tip: crate::dirauth::live_consensus_tip(),
            observations: std::sync::Arc::new(std::sync::Mutex::new(
                crate::dirauth::ObservedConsensusHashes::new(),
            )),
            last_knowledge_root: std::sync::RwLock::new(None),
        }
    }

    pub fn consensus_tip(&self) -> crate::dirauth::ConsensusTip {
        self.tip.clone()
    }

    /// The verified consensus hash `handshake_engine::client_complete()`
    /// requires as `consensus_hash`. Reads the shared tip (`live_consensus_tip()`
    /// singleton, F-029) — `None` until some `DirectoryClient` anywhere in
    /// the process has completed a verified fetch.
    pub fn consensus_hash(&self) -> Option<[u8; 32]> {
        self.tip
            .read()
            .ok()
            .and_then(|g| *g)
            .map(|(_period, hash)| hash)
    }

    pub fn observations(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<crate::dirauth::ObservedConsensusHashes>> {
        self.observations.clone()
    }

    /// Record a peer keepalive hash into the observation store (fail closed on conflict).
    pub fn observe_keepalive(
        &self,
        period: u64,
        hash: [u8; 32],
    ) -> Result<(), crate::dirauth::EquivocationDetected> {
        let mut g = self
            .observations
            .lock()
            .map_err(|_| crate::dirauth::EquivocationDetected {
                period,
                hashes: vec![hash],
                sources: vec!["lock-poisoned".into()],
            })?;
        g.observe(
            period,
            hash,
            crate::dirauth::ObservationSource::KeepalivePeer,
        )
    }

    /// Register this node with the directory.
    /// Called once on node startup.
    /// `signing_secret` is the node's Ed25519 secret key hex (32-byte key, hex-encoded).
    pub async fn register(
        &self,
        public_key: &str,
        address: &str,
        node_type: &str,
        bandwidth: u32,
        signing_secret: &str,
        signing_public: &str,
    ) -> Result<(), String> {
        let timestamp = chrono::Utc::now().timestamp();

        // Build canonical registration message
        let msg = registration_message(public_key, address, node_type, timestamp);

        // Sign with Ed25519 private key — directory verifies with signing_public
        let signature = sign_ed25519(signing_secret, &msg)
            .map_err(|e| format!("registration signing failed: {}", e))?;

        // Cross-key binding: prove Ed25519 key owns X25519 key
        let x25519_pk_bytes = hex::decode(public_key).unwrap_or_default();
        let binding_msg = {
            let mut m = b"ZERO_REG_BINDING".to_vec();
            m.extend_from_slice(&x25519_pk_bytes);
            m.extend_from_slice(address.as_bytes());
            m.extend_from_slice(node_type.as_bytes());
            m.extend_from_slice(&timestamp.to_le_bytes());
            m
        };
        let binding_sig = sign_ed25519(signing_secret, &binding_msg)
            .map_err(|e| format!("binding signing failed: {}", e))?;

        let body = serde_json::json!({
            "public_key":          public_key,
            "address":             address,
            "node_type":           node_type,
            "bandwidth":           bandwidth,
            "version":             1,
            "timestamp":           timestamp,
            "signing_key":         signing_public,
            "signature":           signature,
            "x25519_binding_sig":  binding_sig,
        });

        let resp = self
            .client
            .post(format!("{}/api/v1/nodes/register", self.base_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("HTTP error: {}", e))?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let text = resp.text().await.unwrap_or_default();
            Err(format!("Registration failed: {}", text))
        }
    }

    /// Send a heartbeat to keep this node marked online.
    /// Call every 60 seconds.
    /// `signing_secret` is the node's Ed25519 secret key hex.
    /// `signing_public` is the node's Ed25519 public key hex.
    pub async fn heartbeat(
        &self,
        public_key: &str,
        circuits: u32,
        bytes_fwd: u64,
        signing_secret: &str,
        signing_public: &str,
    ) -> Result<(), String> {
        let timestamp = chrono::Utc::now().timestamp();

        let msg = heartbeat_message(public_key, timestamp, circuits, bytes_fwd);
        let signature = sign_ed25519(signing_secret, &msg)
            .map_err(|e| format!("heartbeat signing failed: {}", e))?;

        let body = serde_json::json!({
            "public_key":  public_key,
            "timestamp":   timestamp,
            "circuits":    circuits,
            "bytes_fwd":   bytes_fwd,
            "signing_key": signing_public,
            "signature":   signature,
        });

        let resp = self
            .client
            .post(format!("{}/api/v1/nodes/heartbeat", self.base_url))
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("HTTP error: {}", e))?;

        if resp.status().is_success() {
            Ok(())
        } else {
            let text = resp.text().await.unwrap_or_default();
            Err(format!("Heartbeat failed: {}", text))
        }
    }

    /// Fetch consensus, verify §2.3 steps 1–6, map relays → NodeList.
    pub async fn fetch_nodes(&self) -> Result<NodeList, DirectoryFetchError> {
        let resp = self
            .client
            .get(format!("{}/api/v1/consensus", self.base_url))
            .send()
            .await;

        match resp {
            Ok(r) if r.status().is_success() => {
                let body = r.bytes().await.map_err(DirectoryFetchError::ReadFailure)?;
                let nodes = self
                    .load_verified_raw(&body, crate::dirauth::ObservationSource::DirectoryHttp)?;
                // P5-6 / ADR 0023. Only after the document above verified,
                // and only when the operator turned the fetch on. The
                // knowledge state is not part of the consensus document —
                // the document carries a commitment to it — so opening
                // that commitment is a second, separately verified
                // request. Its outcome cannot fail this call: a
                // directory that will not serve a knowledge state is
                // still a directory that served a valid consensus, and
                // the client simply keeps the parameters
                // `apply_consensus_knowledge_root` already put in force.
                self.sync_knowledge_state().await;
                Ok(nodes)
            }
            Ok(r) => Err(DirectoryFetchError::ServerError {
                status: r.status().as_u16(),
            }),
            Err(e) => Err(DirectoryFetchError::Unreachable(e)),
        }
    }

    /// P5-6 / ADR 0023: open the knowledge commitment carried by the most
    /// recently verified consensus.
    ///
    /// Separate from consensus verification on purpose. A
    /// `merkle_knowledge_root` is a commitment; the state it commits to
    /// lives outside the signed document and has to be fetched and
    /// checked against that root before anything is adopted (ADR 0026:
    /// the knowledge path is attacker-influenceable, so "the consensus
    /// mentioned a root" is not evidence about the state). Every failure
    /// path here is a no-op on the parameters in force.
    pub async fn sync_knowledge_state(&self) -> crate::zdil::KnowledgeFetchOutcome {
        if !crate::config::ZeroConfig::load().zdil_knowledge_sync {
            return crate::zdil::KnowledgeFetchOutcome::Disabled;
        }
        let held = self.last_knowledge_root.read().ok().and_then(|g| g.clone());
        let Some((period, root)) = held else {
            return crate::zdil::KnowledgeFetchOutcome::NoRoot;
        };
        let active_epoch = crate::zdil::active_zdil_params().epoch;
        crate::zdil::fetch_and_adopt_knowledge(
            &self.client,
            &self.base_url,
            Some(root.as_str()),
            period,
            active_epoch,
        )
        .await
    }

    /// Verify raw consensus bytes (from any source) and, only on success,
    /// load them: tip, freshness, observation, params, node list and the
    /// ADR 0008 serve store. The single verify-then-load path for both the
    /// HTTP directory and in-network CONSENSUS_RESP.
    fn load_verified_raw(
        &self,
        body: &[u8],
        source: crate::dirauth::ObservationSource,
    ) -> Result<NodeList, DirectoryFetchError> {
        // current_period and prev_hash MUST come from the same
        // (period, hash) read — see the `tip` field's doc comment
        // for why deriving them from two independent stores would
        // be wrong.
        let held = self.tip.read().ok().and_then(|g| *g);
        let current_period = held.map(|(p, _)| p).unwrap_or(0);
        let prev_hash = held.map(|(_, h)| h);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let doc = match crate::dirauth::verify_consensus_raw(
            body,
            &self.trusted,
            current_period,
            prev_hash.as_ref(),
            now_unix,
        ) {
            Ok(doc) => doc,
            Err(crate::dirauth::ConsensusVerifyError::PeriodRollback { doc, current })
                if doc == current =>
            {
                // Same period re-served: only an identical document
                // (already verified, still inside its validity
                // window) is answered from the cache.
                let fresh = crate::dirauth::fresh_consensus_hash(now_unix).is_some();
                return match cached_nodelist_for_unchanged_doc(body, held) {
                    Some(nl) if fresh => Ok(nl),
                    _ => Err(DirectoryFetchError::Rejected(
                        crate::dirauth::ConsensusVerifyError::PeriodRollback { doc, current },
                    )),
                };
            }
            Err(e) => return Err(DirectoryFetchError::Rejected(e)),
        };

        // Observability: verify_consensus_raw() returning Ok(doc) is
        // the ONLY way to reach this line — it means the dual
        // (ML-DSA-65 + Ed25519) signature check already found >= k
        // distinct trusted authorities valid (dirauth/verify.rs
        // count_dual_valid_authorities), plus period/prev_hash/
        // validity-window checks all passed. Purely an observability
        // line; does not alter verification behavior.
        println!(
            "[directory] ✓ consensus verified & accepted: period={} valid_until={} trust_k={} (ML-DSA-65 + Ed25519 dual-verified against >= k distinct trust anchors)",
            doc.period, doc.valid_until, self.trusted.k
        );

        // P5-6 / ADR 0023: the one place a consensus becomes trusted is the
        // one place ZDIL parameters may change. Reaching here means the
        // dual-signature and period checks above have all passed; this call
        // then decides whether the document's knowledge root is enough to
        // put new parameters in force (it is not, on its own — see
        // `zdil::runtime`).
        crate::zdil::apply_consensus_knowledge_root(doc.merkle_knowledge_root.as_deref());
        if let Ok(mut slot) = self.last_knowledge_root.write() {
            *slot = doc
                .merkle_knowledge_root
                .as_ref()
                .map(|r| (doc.period, r.clone()));
        }

        // Update chain state after successful verify (step 8 "load").
        // Hash computation delegates to `ConsensusDocument::chain_hash_bytes()`
        // (single source of truth shared with any Authority-side
        // `prev_hash` assignment — see that method's doc comment) rather
        // than re-implementing BLAKE2b-over-canonical-bytes here.
        if let Some(out) = doc.chain_hash_bytes() {
            if let Ok(mut tip) = self.tip.write() {
                *tip = Some((doc.period, out));
            }
            // Consensus freshness fix: store this document's own
            // authorized expiry alongside the tip, using the
            // exact same boundary verify_consensus step 6 just
            // checked (`valid_until` + MAX_CLOCK_SKEW_SECS) —
            // never a newly invented duration. Written only on
            // this same successful-fetch path as `tip`, so a
            // rejected replacement (malformed, bad signature,
            // rollback) never touches it either. A parse
            // failure here cannot happen for a document that
            // just passed verify_consensus_raw (which parses
            // this same field via the same helper); skip the
            // write rather than panic if it somehow did — no
            // panics on consensus-derived input, per CLAUDE.md.
            if let Ok(valid_until_unix) = crate::dirauth::verify::parse_rfc3339_z(&doc.valid_until)
            {
                let latest_unix =
                    valid_until_unix.saturating_add(crate::dirauth::MAX_CLOCK_SKEW_SECS);
                if let Ok(mut fresh) = crate::dirauth::live_consensus_freshness().write() {
                    *fresh = Some((doc.period, out, latest_unix));
                }
            }
            if let Ok(mut obs) = self.observations.lock() {
                if let Err(e) = obs.observe(doc.period, out, source.clone()) {
                    return Err(DirectoryFetchError::Equivocation(e));
                }
            }
        }

        crate::consensus_params::apply_verified_params(&doc.params);

        let nl = nodelist_from_consensus(&doc);
        if let (Some(hash), Ok(mut cache)) =
            (doc.chain_hash_bytes(), verified_nodelist_cache().lock())
        {
            *cache = Some((doc.period, hash, nl.clone()));
            if let Ok(mut store) = verified_document_store().lock() {
                *store = Some(crate::wire_cell::ConsensusServeCache {
                    period: doc.period,
                    hash,
                    document: body.to_vec(),
                });
            }
        }
        Ok(nl)
    }

    /// ADR 0008 §4: accept a reassembled CONSENSUS_RESP for a REQ that
    /// carried this process's held `(period, hash)`. `FULL_DOCUMENT` goes
    /// through the same verify-then-load path as HTTP; `UNCHANGED` is
    /// accepted only against the document this process already verified
    /// and only while it is fresh; silence is a non-answer.
    pub fn accept_in_network(
        &self,
        body: Option<&crate::wire_cell::ConsensusRespBody>,
        req_held: Option<(u64, [u8; 32])>,
    ) -> Result<NodeList, DirectoryFetchError> {
        let (req_period, req_hash) = req_held.unwrap_or((0, [0u8; 32]));
        match body {
            None => Err(DirectoryFetchError::InNetwork(
                crate::consensus_fetch::ConsensusFetchAcceptError::Silence,
            )),
            Some(crate::wire_cell::ConsensusRespBody::FullDocument(raw)) => {
                self.load_verified_raw(raw, crate::dirauth::ObservationSource::InNetwork)
            }
            Some(crate::wire_cell::ConsensusRespBody::Unchanged) => {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let held = crate::dirauth::fresh_consensus_tip(now_unix).map(|(period, hash)| {
                    crate::consensus_fetch::HeldVerifiedConsensus { period, hash }
                });
                let cached = verified_nodelist_cache()
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .filter(|(p, h, _)| Some((*p, *h)) == req_held && req_held.is_some());
                match crate::consensus_fetch::accept_consensus_resp(
                    body,
                    held.as_ref(),
                    req_period,
                    &req_hash,
                    &self.trusted,
                    req_period,
                    None,
                    now_unix,
                ) {
                    Ok(_) => cached.map(|(_, _, nl)| nl).ok_or(DirectoryFetchError::InNetwork(
                        crate::consensus_fetch::ConsensusFetchAcceptError::UnchangedWithoutHeldDocument,
                    )),
                    Err(e) => Err(DirectoryFetchError::InNetwork(e)),
                }
            }
        }
    }

    /// The `(period, hash)` to put in a CONSENSUS_REQ: the fresh verified
    /// tip, or zeros when none is held (ADR 0008 §2).
    pub fn held_for_request(&self) -> Option<(u64, [u8; 32])> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        crate::dirauth::fresh_consensus_tip(now_unix)
    }

    /// Check if the directory is reachable.
    pub async fn health_check(&self) -> bool {
        self.client
            .get(format!("{}/health", self.base_url))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

/// Map verified §2.3 relays into legacy NodeList for existing callers.
/// C3-2 Step 5 — parse-boundary validation for a consensus-sourced
/// `onion_keys.ml_kem_768` hex string. Empty stays empty (no capability
/// claimed — the ordinary, expected case for a pre-C3-2 or non-V3 relay).
/// A non-empty value that does not decode to exactly `MLKEM768_EK_SIZE`
/// bytes is treated as absent, not passed through: it is malformed data
/// this repository's own signing pipeline (`relay_publish`) never produces,
/// so letting it flow downstream unchanged risks a panic at the eventual
/// `ml_kem::Encoded::clone_from_slice` call in `crypto::pq_encapsulate`
/// (CLAUDE.md hot-path rule: no panics on network/consensus-derived input).
/// Fail-closed to "no V3 capability" is the same, already-tested fallback
/// this codebase already takes for a relay with no `ml_kem_768` at all —
/// not a new downgrade path.
fn validated_ml_kem_768_hex(raw: &str) -> String {
    if ml_kem_768_hex_is_valid(raw) {
        raw.to_string()
    } else {
        String::new()
    }
}

/// C3-5/C3-6/C3-7 — single source of truth for "is this hex string a real,
/// correctly-encoded, correctly-length ML-KEM-768 encapsulation key",
/// shared by `RemoteNode::is_v3_capable`, `HopInfo::is_v3_capable`, and
/// `validated_ml_kem_768_hex` — do not reimplement this check elsewhere
/// (path-selection modules must call the predicate, not re-derive it).
/// Empty is deliberately `false`, not a separate case: "no capability
/// claimed" and "capability check failed" are both "not V3-capable" from
/// every caller's perspective.
fn ml_kem_768_hex_is_valid(raw: &str) -> bool {
    !raw.is_empty()
        && hex::decode(raw)
            .map(|b| b.len() == crate::crypto::MLKEM768_EK_SIZE)
            .unwrap_or(false)
}

/// `b2:` followed by exactly 64 hex characters — the consensus fingerprint
/// format (`fingerprint_from_ml_dsa65_pk`).
pub(crate) fn is_consensus_fingerprint(fp: &str) -> bool {
    fp.strip_prefix("b2:")
        .map(|h| is_hex_of_len(h, 32))
        .unwrap_or(false)
}

fn is_hex_of_len(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2 && hex::decode(s).is_ok()
}

fn nodelist_from_consensus(doc: &crate::dirauth::ConsensusDocument) -> NodeList {
    let mut nl = NodeList {
        guards: vec![],
        relays: vec![],
        mix_nodes: vec![],
        exits: vec![],
        online_nodes: 0,
        total_nodes: 0,
    };
    // §2.3's `revocations` is a mixed, undiscriminated array of relay
    // fingerprints AND DirAuth key_ids (schema comment: "fingerprints,
    // dirauth key ids") — no type discriminator. Matching by fingerprint
    // format alone is safe: fingerprints are always "b2:" + 64 hex chars
    // (fingerprint_from_ml_dsa65_pk), DirAuth key_ids are short slugs like
    // "da-01" — the two ID spaces are structurally disjoint in practice,
    // confirmed before writing this, not assumed.
    let revoked_fingerprints: std::collections::HashSet<&str> =
        doc.revocations.iter().map(String::as_str).collect();
    // ADR 0010 — network_attribution is a ConsensusDocument-level sibling
    // array (like revocations), not a per-relay RelayListing field, so it
    // needs this same cross-reference-by-fingerprint treatment rather
    // than a direct hand-copy off `r`.
    let network_attribution_by_fp: std::collections::HashMap<
        &str,
        &crate::dirauth::RelayNetworkInfo,
    > = doc
        .network_attribution
        .iter()
        .map(|e| (e.fingerprint.as_str(), e))
        .collect();
    for r in &doc.relays {
        let addr = r
            .endpoints
            .first()
            .map(|e| format!("{}:{}", e.ip, e.port))
            .unwrap_or_else(|| "0.0.0.0:0".into());
        let ed = r
            .identity
            .iter()
            .find(|k| k.alg == "ed25519")
            .map(|k| k.key.clone())
            .unwrap_or_default();
        let ml_dsa65 = r
            .identity
            .iter()
            .find(|k| k.alg == crate::descriptor::ALG_ML_DSA65)
            .map(|k| k.key.clone())
            .unwrap_or_default();
        let x = r.onion_keys.x25519.clone();
        let mlkem = validated_ml_kem_768_hex(&r.onion_keys.ml_kem_768);
        let roles = &r.roles;
        let node = RemoteNode {
            public_key: x.clone(),
            address: addr,
            node_type: if roles.iter().any(|x| x == "exit") {
                "exit".into()
            } else if roles.iter().any(|x| x == "guard") {
                "guard".into()
            } else if roles.iter().any(|x| x == "mix") {
                "mix".into()
            } else {
                "relay".into()
            },
            bandwidth: r.bandwidth.measured_mbps.min(u32::MAX as u64) as u32,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: ed,
            ml_dsa65_pk: ml_dsa65,
            x25519_pk: x,
            ml_kem_768: mlkem,
            fingerprint: r.fingerprint.clone(),
            family: r.family.clone(),
            stake: r.stake.clone(),
            revoked: revoked_fingerprints.contains(r.fingerprint.as_str()),
            network_attribution: network_attribution_by_fp
                .get(r.fingerprint.as_str())
                .map(|e| NetworkAttribution {
                    as_number: e.as_number,
                    provider: e.provider.clone(),
                    country: e.country.clone(),
                }),
        };
        match node.node_type.as_str() {
            "guard" => nl.guards.push(node),
            "exit" => nl.exits.push(node),
            "mix" => nl.mix_nodes.push(node),
            _ => nl.relays.push(node),
        }
    }
    nl.total_nodes =
        (nl.guards.len() + nl.exits.len() + nl.mix_nodes.len() + nl.relays.len()) as u32;
    nl.online_nodes = nl.total_nodes;
    nl
}

// ---------------------------------------------------------------------------
// Path selection — pick nodes for a circuit from the directory list
// ---------------------------------------------------------------------------

/// A resolved circuit path: ordered list of (address, public_key) per hop.
#[derive(Debug, Clone)]
pub struct CircuitPath {
    pub hops: Vec<HopInfo>,
}

#[derive(Debug, Clone)]
pub struct HopInfo {
    pub address: SocketAddr,
    pub public_key: String,
    pub node_type: String,
    pub ed25519_pk: String,
    /// Hex-encoded ML-DSA-65 relay identity public key — see
    /// `RemoteNode.ml_dsa65_pk`'s doc for why this exists. Empty for hops
    /// sourced outside verified consensus.
    pub ml_dsa65_pk: String,
    pub x25519_pk: String,
    /// 1184 B ML-KEM-768 encapsulation key, hex — F-032 Layer B.
    pub ml_kem_768: String,
    /// §4.1 diversity key, carried through from `RemoteNode.fingerprint`
    /// for `client_complete()`'s `relay_fingerprint` argument — F-032
    /// Layer B. Same "empty means unknown" convention as `RemoteNode`.
    pub fingerprint: String,
}

impl HopInfo {
    /// C3-5/C3-6/C3-7 — same predicate as `RemoteNode::is_v3_capable`,
    /// shared via `ml_kem_768_hex_is_valid` (not reimplemented here). Used
    /// by `build_one_circuit_v3`'s callers as a final, defense-in-depth
    /// check on the already-filtered path a `select_path_require_v3` call
    /// produced — see that function's doc comment.
    pub fn is_v3_capable(&self) -> bool {
        ml_kem_768_hex_is_valid(&self.ml_kem_768)
    }
}

/// Select a circuit path for the given privacy level.
/// Uses Phase 5 5-Point Diversity & Path Selection Engine (ADR 0013 / Architecture §4).
pub fn select_path(
    nodes: &NodeList,
    level: u8,        // 1-4
    _use_local: bool, // true = prefer local test nodes
    rep: Option<&crate::reputation::ReputationStore>,
) -> Option<CircuitPath> {
    let profile = crate::path_selection::PathProfile::from_level(level)?;
    let now_ts = chrono::Utc::now().timestamp();

    // In L2+, if a persistent guard set exists or can be created, try using it
    let guard_set = if level >= 2 {
        crate::guard::load_set().or_else(|| {
            if !nodes.guards.is_empty() {
                Some(
                    crate::path_selection::GuardManager::get_or_create_guard_set(
                        &nodes.guards,
                        rep,
                        now_ts,
                    ),
                )
            } else {
                None
            }
        })
    } else {
        None
    };

    match crate::path_selection::PathSelector::select_path(
        profile,
        &nodes.guards,
        &nodes.relays,
        &nodes.mix_nodes,
        &nodes.exits,
        guard_set.as_ref(),
        rep,
        None,
        now_ts,
    ) {
        Ok(hops) => Some(CircuitPath { hops }),
        Err(e) => {
            eprintln!("[path] Path selection failed for L{} profile: {}", level, e);
            None
        }
    }
}

// ---------------------------------------------------------------------------
// C3-5/C3-6/C3-7 — V3 (ML-KEM-768) capability eligibility
// ---------------------------------------------------------------------------

/// Why one candidate was excluded from a `require_v3` eligibility set —
/// independently inspectable, not just a boolean (Step 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V3ExclusionReason {
    /// `onion_keys.ml_kem_768` was never populated (empty string) — the
    /// ordinary case for a pre-C3-2 relay, or one sourced from DHT/gossip/
    /// seed data that structurally carries no capability field at all.
    MissingCapability,
    /// Non-empty but did not decode to exactly `MLKEM768_EK_SIZE` bytes —
    /// malformed/corrupted/truncated data. This repository's own signing
    /// pipeline (`relay_publish`) never produces this; seeing it means the
    /// value did not survive the authenticated path intact.
    MalformedCapability,
    /// P0-4: V3-capable key present, but the node has no consensus identity
    /// (`b2:` fingerprint + static X25519 key) — it came from DHT, gossip or
    /// seed data, which are never a key source for V3 circuits.
    NoConsensusIdentity,
}

impl std::fmt::Display for V3ExclusionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCapability => write!(f, "missing ml_kem_768 capability"),
            Self::MalformedCapability => {
                write!(f, "malformed/invalid-length ml_kem_768 capability")
            }
            Self::NoConsensusIdentity => write!(f, "no verified consensus identity"),
        }
    }
}

/// Independently inspectable classification of every candidate in a
/// `NodeList` against the `require_v3` capability predicate — eligible
/// fingerprints, excluded fingerprints, and *why* each was excluded
/// (Step 9: "do not merely assert a boolean").
#[derive(Debug, Clone, Default)]
pub struct V3EligibilityReport {
    /// Fingerprint (or, if empty/unknown, the address) of every candidate
    /// that passed `is_v3_capable()`.
    pub eligible: Vec<String>,
    /// (identifier, reason) for every candidate that did not.
    pub excluded: Vec<(String, V3ExclusionReason)>,
}

impl V3EligibilityReport {
    fn record(&mut self, n: &RemoteNode) {
        let id = if !n.fingerprint.is_empty() {
            n.fingerprint.clone()
        } else {
            n.address.clone()
        };
        if n.is_v3_capable() && n.has_consensus_identity() {
            self.eligible.push(id);
        } else if n.is_v3_capable() {
            self.excluded
                .push((id, V3ExclusionReason::NoConsensusIdentity));
        } else if n.ml_kem_768.is_empty() {
            self.excluded
                .push((id, V3ExclusionReason::MissingCapability));
        } else {
            self.excluded
                .push((id, V3ExclusionReason::MalformedCapability));
        }
    }
}

/// Classify every candidate across all four role pools of `nodes` against
/// the `require_v3` capability predicate. Pure, synchronous, independent
/// of path selection itself — usable on its own to inspect exactly which
/// relays would be eligible before (or instead of) actually building a
/// path (Step 9 independent verification).
pub fn v3_eligibility_report(nodes: &NodeList) -> V3EligibilityReport {
    let mut report = V3EligibilityReport::default();
    for n in nodes
        .guards
        .iter()
        .chain(nodes.relays.iter())
        .chain(nodes.mix_nodes.iter())
        .chain(nodes.exits.iter())
    {
        report.record(n);
    }
    report
}

/// Error returned by `select_path_require_v3` — always a hard failure,
/// never a signal to fall back to a non-V3 path (CLAUDE.md "never
/// downgrade silently"; this task's Step 5 "HARD FAILURE... no alternative
/// builder").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V3PathError {
    /// After filtering to only V3-capable candidates, at least one required
    /// role (guard/relay-or-mix/exit, per `profile`) had zero eligible
    /// candidates. Carries the pre-filter eligibility counts so the caller
    /// can report *why* (Step 9).
    InsufficientV3Relays {
        eligible_guards: usize,
        eligible_relays_or_mixes: usize,
        eligible_exits: usize,
    },
    /// The underlying diversity/weighting selector rejected every
    /// combination of the (already V3-filtered) candidates — a real
    /// diversity or count failure, not a capability failure.
    Selection(crate::path_selection::PathSelectionError),
    /// Defense-in-depth: `PathSelector::select_path` returned a hop that
    /// is not `is_v3_capable()` despite every input pool having been
    /// pre-filtered. This should be unreachable — surfaced as a hard
    /// error rather than silently accepted if it is ever hit (Step 4:
    /// "Do NOT select a non-V3 hop and defer failure to the handshake").
    NonV3HopSelected { fingerprint_or_address: String },
    /// P0-4: a selected hop could not be re-bound to its verified consensus
    /// record (its keys would otherwise come from a non-consensus source).
    HopNotInConsensus { fingerprint_or_address: String },
}

impl std::fmt::Display for V3PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientV3Relays { eligible_guards, eligible_relays_or_mixes, eligible_exits } => write!(
                f,
                "insufficient V3-capable relays: {} eligible guards, {} eligible relays/mixes, {} eligible exits",
                eligible_guards, eligible_relays_or_mixes, eligible_exits
            ),
            Self::Selection(e) => write!(f, "V3 path selection failed: {e}"),
            Self::NonV3HopSelected { fingerprint_or_address } => write!(
                f,
                "internal error: selected hop {fingerprint_or_address} is not V3-capable \
                 despite pre-filtering — refusing to return this path"
            ),
            Self::HopNotInConsensus { fingerprint_or_address } => write!(
                f,
                "selected hop {fingerprint_or_address} has no verified consensus record — \
                 refusing to use keys from any other source"
            ),
        }
    }
}

impl std::error::Error for V3PathError {}

/// ADR 0039: build a V3 circuit path whose *terminal* hop is a chosen relay —
/// an introduction point or a rendezvous point for a hidden service. Reuses
/// [`select_path_require_v3`] for a diverse guard + middle(s) (so guard
/// pinning, consensus-only keys and V3 filtering all apply), then pins the
/// last hop to the relay at `terminal_addr` (looked up in the verified node
/// list, re-bound from its consensus record, required V3-capable and distinct
/// from the guard). Fail-closed: any miss is an error, never a fallback.
/// Pick a rendezvous point: a V3-capable relay, chosen at random, that is
/// not in `exclude`.
///
/// Random rather than first-in-list on purpose. A deterministic choice
/// would send every client of a given consensus to the same rendezvous
/// point, which both concentrates load and hands one relay a view of an
/// unnecessary share of the network's hidden-service traffic.
///
/// The rendezvous point learns nothing it should not: it sees two
/// circuits and splices ciphertext between them, never the application
/// data or either party's address.
pub fn select_rendezvous_point(
    nodes: &NodeList,
    exclude: &[std::net::SocketAddr],
) -> Option<std::net::SocketAddr> {
    use rand::seq::SliceRandom;
    let candidates: Vec<std::net::SocketAddr> = nodes
        .mix_nodes
        .iter()
        .chain(nodes.relays.iter())
        .chain(nodes.exits.iter())
        .filter(|n| ml_kem_768_hex_is_valid(&n.ml_kem_768))
        .filter_map(|n| n.address.parse::<std::net::SocketAddr>().ok())
        .filter(|a| !exclude.contains(a))
        .collect();
    candidates.choose(&mut rand::thread_rng()).copied()
}

pub fn select_hs_path_to(
    nodes: &NodeList,
    terminal_addr: std::net::SocketAddr,
    level: u8,
    rep: Option<&crate::reputation::ReputationStore>,
) -> Result<CircuitPath, V3PathError> {
    let mut path = select_path_require_v3(nodes, level, rep)?;
    let term = nodes
        .guards
        .iter()
        .chain(nodes.mix_nodes.iter())
        .chain(nodes.relays.iter())
        .chain(nodes.exits.iter())
        .find(|n| n.address.parse::<std::net::SocketAddr>().ok() == Some(terminal_addr))
        .ok_or_else(|| V3PathError::HopNotInConsensus {
            fingerprint_or_address: terminal_addr.to_string(),
        })?;
    if !ml_kem_768_hex_is_valid(&term.ml_kem_768) {
        return Err(V3PathError::NonV3HopSelected {
            fingerprint_or_address: terminal_addr.to_string(),
        });
    }
    if path.hops.first().map(|h| h.address) == Some(terminal_addr) {
        // The terminal must not be this circuit's own guard.
        return Err(V3PathError::NonV3HopSelected {
            fingerprint_or_address: format!("{terminal_addr} is the guard"),
        });
    }
    let term_hop = HopInfo {
        address: terminal_addr,
        public_key: term.public_key.clone(),
        node_type: term.node_type.clone(),
        ed25519_pk: term.ed25519_pk.clone(),
        ml_dsa65_pk: term.ml_dsa65_pk.clone(),
        x25519_pk: term.x25519_pk.clone(),
        ml_kem_768: term.ml_kem_768.clone(),
        fingerprint: term.fingerprint.clone(),
    };
    if let Some(last) = path.hops.last_mut() {
        *last = term_hop;
    }
    Ok(path)
}

/// `require_v3` path selection (C3-5/C3-6, P0-4, P0-5).
///
/// Uses the same diversity/weighting engine as `select_path`
/// (`PathSelector::select_path`, ADR 0013), with these V3 guarantees:
///
/// 1. **Consensus-only candidates (P0-4, D-A2).** Every pool is filtered to
///    nodes that are `is_v3_capable()` *and* `has_consensus_identity()`.
///    DHT NodeAds, gossip peers and seed nodes carry no consensus identity
///    and can never be chosen.
/// 2. **Keys re-bound from the consensus record (P0-4).** After selection
///    every hop's static keys and fingerprint are copied from its verified
///    record, so nothing (e.g. a persisted guard entry) can inject keys.
/// 3. **Persisted guard set (P0-5).** The on-disk guard set is reused,
///    restricted to members that are V3-capable guards in this consensus.
///    If none remain, a fresh set is built from the V3 guard pool and saved.
///    If no mutually diverse set can be built (small testnets), the guard is
///    picked fresh from the pool, as before.
/// 4. Failure is a `Result`, never a silent downgrade.
pub fn select_path_require_v3(
    nodes: &NodeList,
    level: u8,
    rep: Option<&crate::reputation::ReputationStore>,
) -> Result<CircuitPath, V3PathError> {
    let now_ts = chrono::Utc::now().timestamp();
    let guard_set = {
        let v3_guards = v3_pool(&nodes.guards);
        v3_guard_set_from(crate::guard::load_set(), &v3_guards, now_ts).or_else(|| {
            let excluded = crate::guard::load_excluded();
            let set = crate::guard::construct_set(&v3_guards, &excluded.fingerprints, rep)?;
            crate::guard::save_set(&set);
            Some(set)
        })
    };
    select_path_require_v3_with_guard_set(nodes, level, rep, guard_set.as_ref(), now_ts)
}

/// Pure core of [`select_path_require_v3`] — no disk access, so it can be
/// tested with an explicit guard set.
pub(crate) fn select_path_require_v3_with_guard_set(
    nodes: &NodeList,
    level: u8,
    rep: Option<&crate::reputation::ReputationStore>,
    guard_set: Option<&crate::guard::GuardSet>,
    now_ts: i64,
) -> Result<CircuitPath, V3PathError> {
    let profile = crate::path_selection::PathProfile::from_level(level).ok_or(
        V3PathError::Selection(crate::path_selection::PathSelectionError::EmptyPool {
            role: format!("invalid privacy level {level}"),
        }),
    )?;

    let v3_guards = v3_pool(&nodes.guards);
    let v3_relays = v3_pool(&nodes.relays);
    let v3_mixes = v3_pool(&nodes.mix_nodes);
    let v3_exits = v3_pool(&nodes.exits);

    // L1 is a 2-hop (guard -> exit) profile and never consults the
    // relay/mix pool at all (see PathSelector::select_path's
    // PathProfile::L1LowLatency arm) — requiring a non-empty relay/mix
    // pool for it would reject a perfectly satisfiable L1 path.
    let needs_middle_hop = !matches!(profile, crate::path_selection::PathProfile::L1LowLatency);
    if v3_guards.is_empty()
        || v3_exits.is_empty()
        || (needs_middle_hop && v3_relays.is_empty() && v3_mixes.is_empty())
    {
        return Err(V3PathError::InsufficientV3Relays {
            eligible_guards: v3_guards.len(),
            eligible_relays_or_mixes: v3_relays.len() + v3_mixes.len(),
            eligible_exits: v3_exits.len(),
        });
    }

    let hops = crate::path_selection::PathSelector::select_path(
        profile, &v3_guards, &v3_relays, &v3_mixes, &v3_exits, guard_set, rep, None, now_ts,
    )
    .map_err(V3PathError::Selection)?;

    let records: std::collections::HashMap<&str, &RemoteNode> = v3_guards
        .iter()
        .chain(v3_relays.iter())
        .chain(v3_mixes.iter())
        .chain(v3_exits.iter())
        .map(|n| (n.fingerprint.as_str(), n))
        .collect();

    let mut bound = Vec::with_capacity(hops.len());
    for hop in hops {
        let id = if !hop.fingerprint.is_empty() {
            hop.fingerprint.clone()
        } else {
            hop.address.to_string()
        };
        let Some(rec) = records.get(hop.fingerprint.as_str()) else {
            return Err(V3PathError::HopNotInConsensus {
                fingerprint_or_address: id,
            });
        };
        let Ok(address) = rec.address.parse::<SocketAddr>() else {
            return Err(V3PathError::HopNotInConsensus {
                fingerprint_or_address: id,
            });
        };
        let rebound = HopInfo {
            address,
            public_key: rec.x25519_pk.clone(),
            node_type: rec.node_type.clone(),
            ed25519_pk: rec.ed25519_pk.clone(),
            ml_dsa65_pk: rec.ml_dsa65_pk.clone(),
            x25519_pk: rec.x25519_pk.clone(),
            ml_kem_768: rec.ml_kem_768.clone(),
            fingerprint: rec.fingerprint.clone(),
        };
        if !rebound.is_v3_capable() {
            return Err(V3PathError::NonV3HopSelected {
                fingerprint_or_address: id,
            });
        }
        bound.push(rebound);
    }

    Ok(CircuitPath { hops: bound })
}

/// Candidates eligible for a V3 circuit: V3-capable, consensus identity,
/// online and not revoked.
fn v3_pool(nodes: &[RemoteNode]) -> Vec<RemoteNode> {
    nodes
        .iter()
        .filter(|n| n.online && !n.revoked && n.is_v3_capable() && n.has_consensus_identity())
        .cloned()
        .collect()
}

/// P0-5: restrict a persisted guard set to members that are V3-capable
/// guards in the current verified consensus, refreshing their keys from
/// the consensus record. Returns `None` when no connectable (Primary)
/// member remains, so the caller builds a fresh set.
pub(crate) fn v3_guard_set_from(
    persisted: Option<crate::guard::GuardSet>,
    v3_guards: &[RemoteNode],
    now_ts: i64,
) -> Option<crate::guard::GuardSet> {
    let mut set = persisted?;
    set.members.retain_mut(|m| {
        let Some(rec) = v3_guards
            .iter()
            .find(|g| !m.fingerprint.is_empty() && g.fingerprint == m.fingerprint)
        else {
            return false;
        };
        m.address = rec.address.clone();
        m.public_key = rec.x25519_pk.clone();
        m.ml_kem_768 = rec.ml_kem_768.clone();
        m.ml_dsa65_pk = rec.ml_dsa65_pk.clone();
        m.ed25519_pk = rec.ed25519_pk.clone();
        m.family = rec.family.clone();
        m.network_attribution = rec.network_attribution.clone();
        true
    });
    if set.connection_order(now_ts).is_empty() {
        None
    } else {
        Some(set)
    }
}

// The §4.2 stake/bandwidth weighting formulas and the RemoteNode -> HopInfo
// mapper below were superseded in production by
// `path_selection::SublinearWeightCalculator` (identical formulas) and are
// no longer reachable from non-test code — deleted there per CLAUDE.md's
// "delete the path you replaced". Kept here, `#[cfg(test)]`-only, because
// this file's own test modules (`use super::*`) still exercise these exact
// functions directly (RemoteNode -> HopInfo field-mapping correctness, and
// the stake-weighting formula's edge cases) independently of
// path_selection.rs's own coverage.
#[cfg(test)]
fn min_stake_for_role(node_type: &str) -> u64 {
    match node_type {
        "guard" => crate::consensus_params::min_stake_guard(),
        "exit" => crate::consensus_params::min_stake_exit(),
        _ => crate::consensus_params::min_stake_mix(),
    }
}

#[cfg(test)]
fn stake_weight(amount: f64, s_min: u64) -> f64 {
    (amount / s_min as f64).sqrt().min(1.0)
}

#[cfg(test)]
fn stake_factor(n: &RemoteNode) -> f64 {
    if n.stake.amount.is_empty() {
        return 1.0;
    }
    let amount: f64 = n.stake.amount.parse::<f64>().unwrap_or(0.0).max(0.0);
    let s_min = min_stake_for_role(&n.node_type);
    stake_weight(amount, s_min)
}

#[cfg(test)]
fn make_hop(node: &RemoteNode) -> HopInfo {
    HopInfo {
        address: node.address.parse().unwrap(),
        public_key: node.public_key.clone(),
        node_type: node.node_type.clone(),
        ed25519_pk: node.ed25519_pk.clone(),
        ml_dsa65_pk: node.ml_dsa65_pk.clone(),
        x25519_pk: node.x25519_pk.clone(),
        ml_kem_768: node.ml_kem_768.clone(),
        fingerprint: node.fingerprint.clone(),
    }
}

/// Minimal identity a §4.1 diversity check needs. Implemented by
/// `RemoteNode` (path/guard-set candidates) and by `guard::GuardSetMember`
/// (already-committed set members) so `violates_diversity`/`diversity_narrow`
/// have exactly one implementation each — §4.3's guard-set refill (checking
/// a fresh `RemoteNode` candidate against members already locked into a
/// `GuardSet`) needs to compare across those two concrete types without
/// duplicating the rule guard-side.
pub(crate) trait DiversityIdentity {
    fn fingerprint(&self) -> &str;
    fn family(&self) -> &[String];
    fn address(&self) -> &str;
    /// ADR 0010 — `None` means unknown on this axis (no quorum-agreed
    /// consensus entry, or not sourced from verified consensus at all).
    /// `violates_diversity` must never treat `None` as matching `None`.
    fn network_attribution(&self) -> Option<&NetworkAttribution>;
}

impl DiversityIdentity for RemoteNode {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    fn family(&self) -> &[String] {
        &self.family
    }
    fn address(&self) -> &str {
        &self.address
    }
    fn network_attribution(&self) -> Option<&NetworkAttribution> {
        self.network_attribution.as_ref()
    }
}

/// §4.1 mandatory diversity — four of the five rules:
///   - same fingerprint, or a declared-family relationship (either direction)
///   - same IPv4 /16 or IPv6 /32
///   - same autonomous system (§4.1 rule 4, ADR 0010)
///   - same hosting provider (§4.1 rule 5, ADR 0010)
///
/// NOT checked here — positional, not a general no-two-hops rule, so it
/// doesn't fit this function's shape: guard and exit must additionally
/// not share a country, nor an AS with each other or the client's own AS
/// (§4.1's trailing sentence). Needs its own home in `select_path()`,
/// where hop position/role is known; `violates_diversity` has no concept
/// of either. Tracked as its own note, not silently folded in here.
///
/// An empty/unknown fingerprint never matches anything, on either side —
/// nodes sourced outside verified consensus (DHT, gossip, seed fallback)
/// carry no fingerprint and are simply not diversity-checked on that axis.
/// AS/provider follow the identical rule (ADR 0010 §2): `None` on either
/// side never matches, including `None` vs `None` — same "absence is not
/// innocence" reasoning, not a coincidence.
///
/// AS and provider are two independent checks, not one combined
/// comparison — §4.1 lists them as separate rules (4 and 5), so same-AS-
/// different-provider and same-provider-different-AS each independently
/// violate diversity.
///
/// Generic over two independent identity types (not just `Self`) because
/// the guard-set refill case compares a candidate `RemoteNode` against
/// already-chosen `GuardSetMember`s — deliberately not unified into one
/// type, see `GuardSetMember`'s own doc comment.
fn violates_diversity<C: DiversityIdentity, X: DiversityIdentity>(
    candidate: &C,
    chosen: &[&X],
) -> bool {
    chosen.iter().any(|c| {
        let same_fingerprint = !c.fingerprint().is_empty()
            && !candidate.fingerprint().is_empty()
            && c.fingerprint() == candidate.fingerprint();
        let family_hit = c.family().iter().any(|f| f == candidate.fingerprint())
            || candidate.family().iter().any(|f| f == c.fingerprint());
        let (same_as, same_provider) =
            match (c.network_attribution(), candidate.network_attribution()) {
                (Some(a), Some(b)) => (a.as_number == b.as_number, a.provider == b.provider),
                _ => (false, false),
            };
        same_fingerprint
            || family_hit
            || same_subnet(c.address(), candidate.address())
            || same_as
            || same_provider
    })
}

/// Same IPv4 /16 or IPv6 /32. Addresses that fail to parse (or mix families)
/// are treated as not-determined-to-share — this check only ever narrows a
/// candidate pool, so an inconclusive parse must not spuriously reject one.
///
/// Delegates to `net_prefix` (ADR 0035) — single implementation shared with
/// `path_selection::DiversityValidator::same_subnet`. Deliberately NOT
/// feature-gated: this is the persisted-guard-set construction/refill path
/// (`guard::construct_set`/`refill_warm_slot`), which ADR 0035 records as
/// intentionally override-immune — the `testnet-unsafe-diversity` escape
/// hatch applies only to per-circuit path selection, never to this path.
fn same_subnet(a: &str, b: &str) -> bool {
    crate::net_prefix::same_subnet(a, b)
}

/// Narrow `pool` to candidates that don't violate diversity against
/// `chosen`. Feeding the result into `pick_weighted`/`pick_excluding` makes
/// diversity exhaustion fail closed (empty pool → `None` via `?`) rather
/// than degrade — §4.1: "A path that cannot satisfy these constraints MUST
/// fail rather than relax them." This is deliberately a *separate* pre-
/// filter rather than folded into `pick_excluding`'s own `used`-address
/// exclusion, because `pick_excluding` falls back to reusing an address-
/// exhausted pool with just a warning — diversity exhaustion must never
/// hit that same soft fallback.
pub(crate) fn diversity_narrow<'a, C: DiversityIdentity, X: DiversityIdentity>(
    pool: &[&'a C],
    chosen: &[&X],
) -> Vec<&'a C> {
    pool.iter()
        .copied()
        .filter(|n| !violates_diversity(*n, chosen))
        .collect()
}

pub(crate) fn pick_weighted<'a>(nodes: &[&'a RemoteNode]) -> Option<&'a RemoteNode> {
    if nodes.is_empty() {
        return None;
    }

    // Weighted random selection by `weight` field
    let total: u32 = nodes.iter().map(|n| n.weight.max(1)).sum();
    let mut rng_val = rand::random::<u32>() % total.max(1);

    for node in nodes {
        let w = node.weight.max(1);
        if rng_val < w {
            return Some(node);
        }
        rng_val -= w;
    }
    nodes.last().copied()
}

// ---------------------------------------------------------------------------
// Signing helpers (simplified for v1 — production uses proper Ed25519)
// ---------------------------------------------------------------------------

fn registration_message(
    public_key: &str,
    address: &str,
    node_type: &str,
    timestamp: i64,
) -> Vec<u8> {
    // CRYPTO-12: versioned domain separator — "\x00\x01" = NUL + version 1, unambiguous prefix.
    let mut msg = b"ZERO_REG\x00\x01".to_vec();
    msg.extend_from_slice(public_key.as_bytes());
    msg.extend_from_slice(address.as_bytes());
    msg.extend_from_slice(node_type.as_bytes());
    msg.extend_from_slice(&timestamp.to_le_bytes());
    msg
}

fn heartbeat_message(public_key: &str, timestamp: i64, circuits: u32, bytes_fwd: u64) -> Vec<u8> {
    // CRYPTO-12: versioned domain separator — "\x00\x01" = NUL + version 1, unambiguous prefix.
    let mut msg = b"ZERO_HB\x00\x01".to_vec();
    msg.extend_from_slice(public_key.as_bytes());
    msg.extend_from_slice(&timestamp.to_le_bytes());
    msg.extend_from_slice(&circuits.to_le_bytes());
    msg.extend_from_slice(&bytes_fwd.to_le_bytes());
    msg
}

/// Sign a message with an Ed25519 private key.
/// Returns the signature as a hex string (128 chars), or an error if the key is malformed.
/// CRYPTO-09: replaced `.expect()` panic with proper error propagation.
fn sign_ed25519(secret_key_hex: &str, message: &[u8]) -> Result<String, String> {
    use ed25519_dalek::{Signer, SigningKey};
    let sk_bytes =
        hex::decode(secret_key_hex).map_err(|e| format!("invalid signing key hex: {}", e))?;
    let sk_arr: [u8; 32] = sk_bytes
        .try_into()
        .map_err(|_| "signing key must be exactly 32 bytes".to_string())?;
    let signing_key = SigningKey::from_bytes(&sk_arr);
    Ok(hex::encode(signing_key.sign(message).to_bytes()))
}

// ---------------------------------------------------------------------------
// F-031/guard-set wiring, Step A — nodelist_from_consensus() must correctly
// derive RemoteNode::revoked from ConsensusDocument.revocations. This is the
// actual risk (field-wiring: right relay, right field, right list), not the
// HashSet membership check itself (trivially correct) — tested via a real
// minimal ConsensusDocument rather than extracting a separate pure function,
// since a wiring mistake (wrong field compared, computed inside the loop
// instead of once, etc.) is exactly what a pure-function extraction would
// NOT catch.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod f031_revocation_wiring_tests {
    use super::*;
    use crate::descriptor::{Bandwidth, Endpoint, ExitPolicy, IdentityKey, OnionKeys, Stake};
    use crate::dirauth::vote::RelayListing;
    use crate::dirauth::ConsensusDocument;

    fn relay(fingerprint: &str) -> RelayListing {
        RelayListing {
            fingerprint: fingerprint.to_string(),
            roles: vec!["guard".to_string()],
            identity: vec![IdentityKey {
                alg: "ed25519".to_string(),
                key: "aa".repeat(32),
            }],
            onion_keys: OnionKeys {
                x25519: "bb".repeat(32),
                ml_kem_768: String::new(),
            },
            endpoints: vec![Endpoint {
                transport: "raw".to_string(),
                ip: "1.2.3.4".to_string(),
                port: 9001,
                family: "ipv4".to_string(),
            }],
            capabilities: vec![],
            exit_policy: ExitPolicy {
                allow: vec![],
                deny: vec![],
            },
            bandwidth: Bandwidth {
                advertised_mbps: 100,
                measured_mbps: 100,
            },
            family: vec![],
            contact: String::new(),
            stake: Stake::default(),
            version: "3.0.0".to_string(),
            published: "2026-08-11T00:00:00Z".to_string(),
        }
    }

    fn doc_with(relays: Vec<RelayListing>, revocations: Vec<String>) -> ConsensusDocument {
        ConsensusDocument {
            doc_type: "zero-consensus".to_string(),
            schema: 3,
            protocol_versions: vec!["3.0".to_string()],
            min_client_version: "3.0.0".to_string(),
            period: 1,
            valid_from: "2026-08-11T00:00:00Z".to_string(),
            valid_until: "2026-08-11T03:00:00Z".to_string(),
            prev_hash: String::new(),
            params: Default::default(),
            relays,
            families: vec![],
            bandwidth_weights: Default::default(),
            shared_random: String::new(),
            revocations,
            network_attribution: vec![],
            merkle_knowledge_root: None,
            signatures: vec![],
        }
    }

    #[test]
    fn revoked_fingerprint_is_marked_revoked() {
        const REVOKED_FP: &str =
            "b2:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const CLEAN_FP: &str = "b2:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let doc = doc_with(
            vec![relay(REVOKED_FP), relay(CLEAN_FP)],
            vec![REVOKED_FP.to_string()],
        );

        let nl = nodelist_from_consensus(&doc);
        let all_guards = &nl.guards;
        let revoked_node = all_guards
            .iter()
            .find(|n| n.fingerprint == REVOKED_FP)
            .unwrap();
        let clean_node = all_guards
            .iter()
            .find(|n| n.fingerprint == CLEAN_FP)
            .unwrap();

        assert!(
            revoked_node.revoked,
            "fingerprint present in doc.revocations must be marked revoked"
        );
        assert!(
            !clean_node.revoked,
            "fingerprint absent from doc.revocations must not be marked revoked"
        );
    }

    #[test]
    fn dirauth_key_id_in_revocations_does_not_falsely_revoke_a_relay() {
        // §2.3's revocations array is mixed (fingerprints + DirAuth
        // key_ids, no discriminator — see the doc comment on
        // RemoteNode::revoked). A key_id-shaped entry like "da-01" must
        // never accidentally match a relay fingerprint, which is always
        // "b2:" + 64 hex chars — structurally disjoint by construction,
        // confirmed here rather than just asserted in a comment.
        const FP: &str = "b2:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let doc = doc_with(vec![relay(FP)], vec!["da-01".to_string()]);

        let nl = nodelist_from_consensus(&doc);
        let node = nl.guards.iter().find(|n| n.fingerprint == FP).unwrap();
        assert!(
            !node.revoked,
            "a DirAuth key_id in revocations must not falsely revoke a relay"
        );
    }

    #[test]
    fn empty_revocations_marks_nothing_revoked() {
        const FP: &str = "b2:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let doc = doc_with(vec![relay(FP)], vec![]);

        let nl = nodelist_from_consensus(&doc);
        let node = nl.guards.iter().find(|n| n.fingerprint == FP).unwrap();
        assert!(!node.revoked);
    }
}

/// ADR 0010's `network_attribution` — same cross-reference-by-fingerprint
/// pattern as F-031's `revoked` (see `f031_revocation_wiring_tests` above),
/// proving `nodelist_from_consensus()`'s wiring itself, not just that
/// `RemoteNode` has the field.
#[cfg(test)]
mod network_attribution_wiring_tests {
    use super::*;
    use crate::descriptor::{Bandwidth, Endpoint, ExitPolicy, IdentityKey, OnionKeys, Stake};
    use crate::dirauth::vote::RelayListing;
    use crate::dirauth::{ConsensusDocument, RelayNetworkInfo};

    fn relay(fingerprint: &str) -> RelayListing {
        RelayListing {
            fingerprint: fingerprint.to_string(),
            roles: vec!["guard".to_string()],
            identity: vec![IdentityKey {
                alg: "ed25519".to_string(),
                key: "aa".repeat(32),
            }],
            onion_keys: OnionKeys {
                x25519: "bb".repeat(32),
                ml_kem_768: String::new(),
            },
            endpoints: vec![Endpoint {
                transport: "raw".to_string(),
                ip: "1.2.3.4".to_string(),
                port: 9001,
                family: "ipv4".to_string(),
            }],
            capabilities: vec![],
            exit_policy: ExitPolicy {
                allow: vec![],
                deny: vec![],
            },
            bandwidth: Bandwidth {
                advertised_mbps: 100,
                measured_mbps: 100,
            },
            family: vec![],
            contact: String::new(),
            stake: Stake::default(),
            version: "3.0.0".to_string(),
            published: "2026-08-11T00:00:00Z".to_string(),
        }
    }

    fn doc_with(
        relays: Vec<RelayListing>,
        network_attribution: Vec<RelayNetworkInfo>,
    ) -> ConsensusDocument {
        ConsensusDocument {
            doc_type: "zero-consensus".to_string(),
            schema: 3,
            protocol_versions: vec!["3.0".to_string()],
            min_client_version: "3.0.0".to_string(),
            period: 1,
            valid_from: "2026-08-11T00:00:00Z".to_string(),
            valid_until: "2026-08-11T03:00:00Z".to_string(),
            prev_hash: String::new(),
            params: Default::default(),
            relays,
            families: vec![],
            bandwidth_weights: Default::default(),
            shared_random: String::new(),
            revocations: vec![],
            network_attribution,
            merkle_knowledge_root: None,
            signatures: vec![],
        }
    }

    #[test]
    fn quorum_agreed_entry_reaches_remote_node() {
        const FP: &str = "b2:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let doc = doc_with(
            vec![relay(FP)],
            vec![RelayNetworkInfo {
                fingerprint: FP.to_string(),
                as_number: 64512,
                provider: "example-hosting".to_string(),
                country: "DE".to_string(),
            }],
        );

        let nl = nodelist_from_consensus(&doc);
        let node = nl.guards.iter().find(|n| n.fingerprint == FP).unwrap();
        let na = node
            .network_attribution
            .as_ref()
            .expect("a quorum-agreed network_attribution entry must reach RemoteNode");
        assert_eq!(na.as_number, 64512);
        assert_eq!(na.provider, "example-hosting");
        assert_eq!(na.country, "DE");
    }

    #[test]
    fn no_entry_means_none_not_a_default() {
        const FP: &str = "b2:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let doc = doc_with(vec![relay(FP)], vec![]);

        let nl = nodelist_from_consensus(&doc);
        let node = nl.guards.iter().find(|n| n.fingerprint == FP).unwrap();
        assert!(
            node.network_attribution.is_none(),
            "a fingerprint absent from network_attribution must yield None — never a \
             zero-valued/default entry that could accidentally compare equal to another None"
        );
    }
}

/// F-032 Layer A/B — `ml_kem_768` and `fingerprint` round-trip from a
/// hand-constructed `ConsensusDocument` through `RemoteNode` (Layer A,
/// `nodelist_from_consensus()`) to `HopInfo` (Layer B, `make_hop()`).
/// Unlike `network_attribution`, `onion_keys.ml_kem_768` is a direct
/// per-relay `RelayListing` field, not a cross-referenced sibling array
/// — a simpler hand-copy, but still worth a real vector-shaped test
/// rather than trusting the compiler alone.
#[cfg(test)]
mod f032_ml_kem_768_fingerprint_wiring_tests {
    use super::*;
    use crate::descriptor::{Bandwidth, Endpoint, ExitPolicy, IdentityKey, OnionKeys, Stake};
    use crate::dirauth::vote::RelayListing;
    use crate::dirauth::ConsensusDocument;

    fn relay_with_mlkem(fingerprint: &str, ml_kem_768_hex: &str) -> RelayListing {
        RelayListing {
            fingerprint: fingerprint.to_string(),
            roles: vec!["guard".to_string()],
            identity: vec![IdentityKey {
                alg: "ed25519".to_string(),
                key: "aa".repeat(32),
            }],
            onion_keys: OnionKeys {
                x25519: "bb".repeat(32),
                ml_kem_768: ml_kem_768_hex.to_string(),
            },
            endpoints: vec![Endpoint {
                transport: "raw".to_string(),
                ip: "1.2.3.4".to_string(),
                port: 9001,
                family: "ipv4".to_string(),
            }],
            capabilities: vec![],
            exit_policy: ExitPolicy {
                allow: vec![],
                deny: vec![],
            },
            bandwidth: Bandwidth {
                advertised_mbps: 100,
                measured_mbps: 100,
            },
            family: vec![],
            contact: String::new(),
            stake: Stake::default(),
            version: "3.0.0".to_string(),
            published: "2026-08-11T00:00:00Z".to_string(),
        }
    }

    fn doc_with(relays: Vec<RelayListing>) -> ConsensusDocument {
        ConsensusDocument {
            doc_type: "zero-consensus".to_string(),
            schema: 3,
            protocol_versions: vec!["3.0".to_string()],
            min_client_version: "3.0.0".to_string(),
            period: 1,
            valid_from: "2026-08-11T00:00:00Z".to_string(),
            valid_until: "2026-08-11T03:00:00Z".to_string(),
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
        }
    }

    #[test]
    fn ml_kem_768_and_fingerprint_round_trip_consensus_to_hop_info() {
        const FP: &str = "b2:1111111111111111111111111111111111111111111111111111111111111111";
        let ml_kem_768_hex = hex::encode(vec![0x33u8; 1184]);
        let doc = doc_with(vec![relay_with_mlkem(FP, &ml_kem_768_hex)]);

        let nl = nodelist_from_consensus(&doc);
        let node = nl.guards.iter().find(|n| n.fingerprint == FP).unwrap();
        assert_eq!(
            node.ml_kem_768, ml_kem_768_hex,
            "RelayListing.onion_keys.ml_kem_768 must reach RemoteNode.ml_kem_768 (Layer A)"
        );
        assert_eq!(node.fingerprint, FP);

        let hop = make_hop(node);
        assert_eq!(
            hop.ml_kem_768, ml_kem_768_hex,
            "RemoteNode.ml_kem_768 must reach HopInfo.ml_kem_768 via make_hop() (Layer B)"
        );
        assert_eq!(
            hop.fingerprint, FP,
            "RemoteNode.fingerprint must reach HopInfo.fingerprint via make_hop() (Layer B)"
        );
    }

    #[test]
    fn no_ml_kem_768_in_consensus_yields_empty_not_garbage() {
        const FP: &str = "b2:2222222222222222222222222222222222222222222222222222222222222222";
        let doc = doc_with(vec![relay_with_mlkem(FP, "")]);

        let nl = nodelist_from_consensus(&doc);
        let node = nl.guards.iter().find(|n| n.fingerprint == FP).unwrap();
        assert_eq!(
            node.ml_kem_768, "",
            "absent ml_kem_768 must stay empty, not garbage or a decode artifact"
        );

        let hop = make_hop(node);
        assert_eq!(
            hop.ml_kem_768, "",
            "empty ml_kem_768 must stay empty through make_hop()"
        );
    }

    // ── P1-4: same-period refetch served from the verified cache ────────

    /// The cache is process-wide; serialise the tests that write it.
    static CACHE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn cache_doc(doc: &ConsensusDocument) -> (Vec<u8>, (u64, [u8; 32])) {
        let raw = serde_json::to_vec(doc).unwrap();
        let hash = doc.chain_hash_bytes().unwrap();
        *verified_nodelist_cache().lock().unwrap() =
            Some((doc.period, hash, nodelist_from_consensus(doc)));
        (raw, (doc.period, hash))
    }

    #[test]
    fn unchanged_document_is_served_from_the_verified_cache() {
        let _l = CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let doc = doc_with(vec![relay_with_mlkem("b2:unchanged", "")]);
        let (raw, held) = cache_doc(&doc);
        let nl = cached_nodelist_for_unchanged_doc(&raw, Some(held)).expect("cache hit");
        assert_eq!(nl.guards[0].fingerprint, "b2:unchanged");
    }

    #[test]
    fn same_period_different_content_is_never_served_from_cache() {
        let _l = CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let doc = doc_with(vec![relay_with_mlkem("b2:original", "")]);
        let (_, held) = cache_doc(&doc);
        let other = doc_with(vec![relay_with_mlkem("b2:substituted", "")]);
        let raw_other = serde_json::to_vec(&other).unwrap();
        assert!(cached_nodelist_for_unchanged_doc(&raw_other, Some(held)).is_none());
    }

    #[test]
    fn no_held_tip_or_garbage_body_is_never_served_from_cache() {
        let _l = CACHE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let doc = doc_with(vec![relay_with_mlkem("b2:x", "")]);
        let (raw, held) = cache_doc(&doc);
        assert!(cached_nodelist_for_unchanged_doc(&raw, None).is_none());
        assert!(cached_nodelist_for_unchanged_doc(b"not json", Some(held)).is_none());
        let wrong_period = (held.0 + 1, held.1);
        assert!(cached_nodelist_for_unchanged_doc(&raw, Some(wrong_period)).is_none());
    }
}

/// C3-2 — full capability lifecycle, real key material end to end:
/// `node_install::generate_identity()` → `relay_publish::build_self_descriptor`
/// (real dual-signed descriptor) → `dirauth::intake::ingest_relay_descriptor`
/// (verified → `RelayListing`) → a hand-built `ConsensusDocument` (the
/// authoritative distribution channel per
/// `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md` Decision 2) →
/// `nodelist_from_consensus` (Layer A) → `make_hop` (Layer B). Every stage
/// asserts the exact byte value, not merely `is_some()`/non-empty, per this
/// task's Step 8 instruction.
#[cfg(test)]
mod c3_2_relay_publish_to_consensus_tests {
    use super::*;
    use crate::dirauth::intake::ingest_relay_descriptor;
    use crate::dirauth::ConsensusDocument;
    use crate::node_install::{generate_identity, NodeRole};
    use crate::relay_publish::build_self_descriptor;

    fn doc_with(relays: Vec<crate::dirauth::vote::RelayListing>) -> ConsensusDocument {
        ConsensusDocument {
            doc_type: "zero-consensus".to_string(),
            schema: 3,
            protocol_versions: vec!["3.0".to_string()],
            min_client_version: "3.0.0".to_string(),
            period: 1,
            valid_from: "2026-08-17T00:00:00Z".to_string(),
            valid_until: "2026-08-17T03:00:00Z".to_string(),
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
        }
    }

    #[test]
    fn real_relay_ml_kem_768_survives_the_full_publication_to_client_pipeline() {
        // 1. A real relay identity, generated the same way `zero node
        //    install` does — cryptographically random, not a fixture.
        let identity = generate_identity(NodeRole::Guard, "198.51.100.9:9001".to_string());
        let real_ek_hex = identity.ml_kem_768_pk.clone();
        assert_eq!(
            hex::decode(&real_ek_hex).unwrap().len(),
            crate::crypto::MLKEM768_EK_SIZE,
            "sanity: generated key must be real ML-KEM-768 length"
        );

        // 2. Construct + dual-sign the real self-descriptor (production
        //    code path, not a test-only fixture).
        let desc = build_self_descriptor(&identity).expect("build_self_descriptor");
        assert_eq!(desc.onion_keys.ml_kem_768, real_ek_hex);
        assert!(desc.verify(), "descriptor must be validly dual-signed");

        // 3. DirAuth-side ingestion: verify + convert to RelayListing.
        let listing = ingest_relay_descriptor(&desc).expect("ingest_relay_descriptor");
        assert_eq!(listing.onion_keys.ml_kem_768, real_ek_hex);
        assert_eq!(listing.fingerprint, desc.fingerprint);

        // 4. The authoritative distribution channel: a consensus document
        //    carrying that listing (Decision 2 — consensus, not DHT).
        let doc = doc_with(vec![listing]);

        // 5. Client-side fetch/parse — Layer A (RemoteNode).
        let nl = nodelist_from_consensus(&doc);
        let node = nl
            .guards
            .iter()
            .find(|n| n.fingerprint == desc.fingerprint)
            .expect("relay must appear in the parsed guard list");
        assert_eq!(
            node.ml_kem_768, real_ek_hex,
            "the exact real relay ML-KEM-768 public key must reach RemoteNode"
        );
        assert!(node.is_v3_capable());

        // 6. Client-side fetch/parse — Layer B (HopInfo, what circuit
        //    building actually consumes).
        let hop = make_hop(node);
        assert_eq!(
            hop.ml_kem_768, real_ek_hex,
            "the exact real relay ML-KEM-768 public key must reach HopInfo"
        );

        // 7. Independent verification (Step 8): recompute the descriptor's
        //    canonical JCS bytes and confirm the ek appears verbatim in the
        //    exact signed content, not merely in a same-shaped copy.
        let canon = desc.canonical_bytes().expect("canonical_bytes");
        let canon_str = String::from_utf8(canon).expect("JCS content is UTF-8 JSON");
        assert!(
            canon_str.contains(&real_ek_hex),
            "the real ek must be present verbatim inside the exact bytes that were signed"
        );
    }

    #[test]
    fn tampered_listing_would_not_have_verified_at_ingest() {
        // Directory-layer test proving the ingest gate (dirauth::intake) is
        // what stands between a malicious/corrupted listing and a client —
        // a listing built by hand (bypassing signing) must never reach a
        // real client through `ingest_relay_descriptor`. `nodelist_from_consensus`
        // itself has no signature to check (that already happened at
        // consensus-verify time, upstream of this function, per
        // `directory.rs`'s own architecture) — this test documents that
        // boundary explicitly rather than assuming it.
        let identity = generate_identity(NodeRole::Exit, "198.51.100.10:9003".to_string());
        let mut desc = build_self_descriptor(&identity).expect("build");
        let real_ek_hex = desc.onion_keys.ml_kem_768.clone();
        desc.onion_keys.ml_kem_768 = hex::encode(vec![0x99u8; crate::crypto::MLKEM768_EK_SIZE]);
        assert_ne!(desc.onion_keys.ml_kem_768, real_ek_hex);

        assert!(
            ingest_relay_descriptor(&desc).is_err(),
            "a descriptor whose onion_keys.ml_kem_768 was swapped after signing \
             must fail dual-signature verification at ingest, before it can ever \
             become a RelayListing a client would fetch"
        );
    }
}

/// `violates_diversity`'s AS/provider extension (§4.1 rules 4/5, ADR
/// 0010). Written before the extension exists — see the two "currently
/// fails" cases documented on the test functions below, confirmed by
/// running this module against the pre-extension function.
#[cfg(test)]
mod as_provider_diversity_tests {
    use super::*;

    fn node_with_na(fingerprint: &str, addr: &str, na: Option<NetworkAttribution>) -> RemoteNode {
        RemoteNode {
            public_key: String::new(),
            address: addr.to_string(),
            node_type: "relay".to_string(),
            bandwidth: 100,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: fingerprint.to_string(),
            family: Vec::new(),
            stake: crate::descriptor::Stake::default(),
            revoked: false,
            network_attribution: na,
        }
    }

    fn na(as_number: u32, provider: &str, country: &str) -> Option<NetworkAttribution> {
        Some(NetworkAttribution {
            as_number,
            provider: provider.to_string(),
            country: country.to_string(),
        })
    }

    // Every case below uses distinct fingerprints and distinct /16
    // addresses between candidate and chosen, so only the AS/provider
    // axis under test can affect the result — isolated the same way
    // guard.rs's each_trigger_fires_independently isolates one trigger
    // at a time.

    #[test]
    fn same_as_different_provider_violates() {
        let candidate = node_with_na("C1", "10.0.0.1:9001", na(64512, "host-a", "DE"));
        let chosen = node_with_na("G1", "20.0.0.1:9001", na(64512, "host-b", "DE"));
        assert!(
            violates_diversity(&candidate, &[&chosen]),
            "same AS (64512) must violate diversity even with different providers"
        );
    }

    #[test]
    fn same_provider_different_as_violates() {
        let candidate = node_with_na("C2", "10.0.0.2:9001", na(1111, "host-a", "DE"));
        let chosen = node_with_na("G2", "20.0.0.2:9001", na(2222, "host-a", "FR"));
        assert!(
            violates_diversity(&candidate, &[&chosen]),
            "same provider (host-a) must violate diversity even with different AS numbers"
        );
    }

    #[test]
    fn identical_on_both_axes_violates() {
        let candidate = node_with_na("C3", "10.0.0.3:9001", na(3333, "host-c", "DE"));
        let chosen = node_with_na("G3", "20.0.0.3:9001", na(3333, "host-c", "DE"));
        assert!(violates_diversity(&candidate, &[&chosen]));
    }

    #[test]
    fn one_side_unknown_never_violates_on_this_axis() {
        let candidate = node_with_na("C4", "10.0.0.4:9001", None);
        let chosen = node_with_na("G4", "20.0.0.4:9001", na(4444, "host-d", "DE"));
        assert!(
            !violates_diversity(&candidate, &[&chosen]),
            "unknown network_attribution on one side must never be treated as a match"
        );
    }

    #[test]
    fn one_side_unknown_never_violates_even_against_zero_valued_known_data() {
        // Distinct from the case above: a naive "unwrap to a zero-valued
        // default instead of requiring Some/Some" implementation would
        // treat the unknown side as as_number: 0, provider: "" — which
        // would coincidentally match a *known* relay whose real
        // NetworkAttribution happens to carry those same values. The
        // guard must refuse the match on identity (one side is None),
        // not on the values happening to differ.
        let candidate = node_with_na("C6", "10.0.0.6:9001", None);
        let chosen = node_with_na("G6", "20.0.0.6:9001", na(0, "", "DE"));
        assert!(
            !violates_diversity(&candidate, &[&chosen]),
            "unknown network_attribution must never match, even against a \
             zero-valued/empty-string known entry that would collide with \
             a broken unwrap-to-default implementation"
        );
    }

    #[test]
    fn both_sides_unknown_never_violates() {
        // The two-empty-fingerprints analog (ADR 0010 §2): two unknowns
        // must not be treated as matching each other just because both
        // are unknown.
        let candidate = node_with_na("C5", "10.0.0.5:9001", None);
        let chosen = node_with_na("G5", "20.0.0.5:9001", None);
        assert!(!violates_diversity(&candidate, &[&chosen]));
    }
}

/// F-029 tip half — proves `live_consensus_tip()`'s process-wide sharing
/// actually works, not just that it compiles: two independently
/// constructed `DirectoryClient`s must observe the SAME tip after only
/// one of them performs a real, fully verified fetch. Needs
/// `--features dev-fixtures` (constructs a `DirectoryClient`, which
/// calls `load_trusted_authorities()`, fail-closed by design — F-019)
/// and a genuinely valid, k=3-signed `ConsensusDocument` served over a
/// real local HTTP responder, not a canned "rejected" fixture, since the
/// tip is only written on the verified-success path.
///
///   cargo test --bin zero --features dev-fixtures consensus_hash_singleton_tests
#[cfg(all(test, feature = "dev-fixtures"))]
mod consensus_hash_singleton_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Same convention as client.rs's f033_fetch_circuit_path_tests:
    // ZERO_DEV_DIRAUTH is process-global env state, guarded for the
    // duration any test here touches it. Separate from ENV_MUTEX is a
    // lock over the shared LIVE_TIP singleton itself — today this is the
    // only test in the codebase that performs a real successful fetch
    // (and is therefore the only writer of a real tip value), but the
    // lock is added now rather than discovered later, matching this
    // session's established precedent (consensus_params.rs's
    // GLOBAL_TEST_LOCK) for any shared process-wide singleton touched by
    // tests.
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());
    static LIVE_TIP_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A minimal, k=3-signed `ConsensusDocument`, signed for real with
    /// `TrustedAuthoritySet::dev_fixture()`'s own `fixture_seeds()` keys
    /// (not loaded from a pre-signed vector file) — self-contained, does
    /// not depend on any vector file's keys happening to match
    /// `dev_fixture()`. `period` is derived from real wall-clock time so
    /// `valid_from`/`valid_until` (computed via the same
    /// `validity_window()` the DirAuths themselves use) genuinely
    /// bracket "now" when `verify_consensus`'s step 6 runs.
    fn signed_bootstrap_document() -> crate::dirauth::ConsensusDocument {
        use crate::descriptor::{SignatureEntry, ALG_ED25519, ALG_ML_DSA65};
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let period = now / 3600;
        let (valid_from, valid_until) = crate::dirauth::consensus::validity_window(period);
        let mut doc = crate::dirauth::ConsensusDocument {
            doc_type: "zero-consensus".to_string(),
            schema: 3,
            protocol_versions: vec!["3.0".to_string()],
            min_client_version: "3.0.0".to_string(),
            period,
            valid_from,
            valid_until,
            prev_hash: String::new(),
            params: Default::default(),
            relays: vec![],
            families: vec![],
            bandwidth_weights: Default::default(),
            shared_random: String::new(),
            revocations: vec![],
            network_attribution: vec![],
            // Pre-existing gap unrelated to this task's freshness fix: ADR
            // 0023 added this field after this fixture was written; fixed
            // here only because it otherwise blocks this whole dev-fixtures
            // test module (including this task's new tests) from
            // compiling. `None` is the field's own already-established
            // default (`#[serde(default)]`) — no new semantics introduced.
            merkle_knowledge_root: None,
            signatures: vec![],
        };
        let msg = doc.canonical_bytes().expect("canonical_bytes");
        for i in 1u8..=3 {
            let (ml_seed, ed_seed) = crate::dirauth::trust::fixture_seeds(i);
            let dual = crate::crypto::dual_sign(&ml_seed, &ed_seed, &msg).expect("dual_sign");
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
        doc
    }

    #[tokio::test]
    async fn two_separately_constructed_clients_share_the_tip_after_one_fetches() {
        let _env_guard = ENV_MUTEX.lock().unwrap();
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");

        let doc = signed_bootstrap_document();
        let body = serde_json::to_vec(&doc).expect("serialize");
        // Independently computed expected hash — the same BLAKE2b-256
        // formula fetch_nodes() uses internally, applied here to bytes
        // this test controls, not trusted from fetch_nodes()'s own
        // output.
        let expected_hash: [u8; 32] = {
            use blake2::{
                digest::{Update, VariableOutput},
                Blake2bVar,
            };
            let canonical = doc.canonical_bytes().expect("canonical_bytes");
            let mut h = Blake2bVar::new(32).expect("32");
            h.update(&canonical);
            let mut out = [0u8; 32];
            let _ = h.finalize_variable(&mut out);
            out
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut conn, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(resp.as_bytes()).await;
                let _ = conn.write_all(&body).await;
            }
        });

        let client_a = DirectoryClient::new(&format!("http://127.0.0.1:{port}"));
        // client_b never contacts this URL — it only reads the shared
        // tip via consensus_hash(), so an unreachable address is fine
        // and deliberately proves the point: client_b's own network
        // state has nothing to do with what it observes.
        let client_b = DirectoryClient::new("http://127.0.0.1:1");

        assert_eq!(
            client_a.consensus_hash(),
            None,
            "precondition: no fetch has happened yet in this locked section"
        );
        assert_eq!(
            client_b.consensus_hash(),
            None,
            "same precondition for client_b"
        );

        let fetch_result = client_a.fetch_nodes().await;
        assert!(
            fetch_result.is_ok(),
            "fetch must succeed against a genuinely valid k=3-signed document, got {:?}",
            fetch_result.err()
        );

        let hash_from_a = client_a.consensus_hash();
        let hash_from_b = client_b.consensus_hash();
        assert_eq!(
            hash_from_a,
            Some(expected_hash),
            "client_a must observe the real, independently-computed hash after its own fetch"
        );
        assert_eq!(
            hash_from_b,
            Some(expected_hash),
            "client_b — which never fetched anything itself — must observe the SAME hash \
             client_a just wrote, proving the tip is a genuinely shared singleton, not \
             merely that both clients compile against the same type"
        );

        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    /// Same signing pattern as `signed_bootstrap_document()`, generalized to
    /// an explicit `period` so the rollback test (item 7 below) can produce
    /// a second, independently valid k=3-signed document at a period that
    /// is NOT later than the first one — the only way to legitimately
    /// exercise `PeriodRollback` rather than a signature/parse failure.
    /// Duplicates ~15 lines of the existing fixture rather than changing
    /// that fixture's signature, per this task's "do not modify unrelated
    /// tests" instruction.
    fn signed_document_at_period(period: u64) -> crate::dirauth::ConsensusDocument {
        signed_document_at_period_with_revocations(period, vec![])
    }

    /// Same as `signed_document_at_period`, with content that differs from
    /// the plain fixture (extra revocation entries) — a genuinely different
    /// document for the same period, signed by the same k authorities.
    fn signed_document_at_period_with_revocations(
        period: u64,
        revocations: Vec<String>,
    ) -> crate::dirauth::ConsensusDocument {
        use crate::descriptor::{SignatureEntry, ALG_ED25519, ALG_ML_DSA65};
        let (valid_from, valid_until) = crate::dirauth::consensus::validity_window(period);
        let mut doc = crate::dirauth::ConsensusDocument {
            doc_type: "zero-consensus".to_string(),
            schema: 3,
            protocol_versions: vec!["3.0".to_string()],
            min_client_version: "3.0.0".to_string(),
            period,
            valid_from,
            valid_until,
            prev_hash: String::new(),
            params: Default::default(),
            relays: vec![],
            families: vec![],
            bandwidth_weights: Default::default(),
            shared_random: String::new(),
            revocations,
            network_attribution: vec![],
            // Pre-existing gap unrelated to this task's freshness fix: ADR
            // 0023 added this field after this fixture was written; fixed
            // here only because it otherwise blocks this whole dev-fixtures
            // test module (including this task's new tests) from
            // compiling. `None` is the field's own already-established
            // default (`#[serde(default)]`) — no new semantics introduced.
            merkle_knowledge_root: None,
            signatures: vec![],
        };
        let msg = doc.canonical_bytes().expect("canonical_bytes");
        for i in 1u8..=3 {
            let (ml_seed, ed_seed) = crate::dirauth::trust::fixture_seeds(i);
            let dual = crate::crypto::dual_sign(&ml_seed, &ed_seed, &msg).expect("dual_sign");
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
        doc
    }

    /// Serve `body` as a single `200 OK` response on a fresh local port,
    /// once, then the listener drops. Returns the base URL to point a
    /// `DirectoryClient` at.
    async fn spawn_once(body: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut conn, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = conn.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                let _ = conn.write_all(resp.as_bytes()).await;
                let _ = conn.write_all(&body).await;
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    /// Read the live freshness cache directly — same pattern as
    /// `DirectoryClient::consensus_hash()`, but for `(period, hash,
    /// valid_until_unix)` rather than just `(period, hash)`, since
    /// `DirectoryClient` has no accessor for it (nothing in production
    /// code needs one — only `fresh_consensus_hash()` reads it).
    fn live_freshness_snapshot() -> Option<(u64, [u8; 32], u64)> {
        crate::dirauth::live_consensus_freshness()
            .read()
            .ok()
            .and_then(|g| *g)
    }

    /// Reset the shared `LIVE_TIP`/`LIVE_FRESHNESS` singletons to a clean
    /// bootstrap (`None`) state. Every test below that performs a real,
    /// expected-to-succeed `fetch_nodes()` call needs `current_period==0`
    /// (bootstrapping — the jump/rollback cap is skipped, per
    /// `verify_consensus`'s own step 4) so its own real, wall-clock-hour-
    /// locked document is accepted regardless of what an earlier test in
    /// this same process run left behind — periods only ever increase, and
    /// two tests constructed within the same real hour cannot both be
    /// "later" than each other. Called under `LIVE_TIP_TEST_LOCK`, at both
    /// the start (isolate this test from any predecessor) and the end
    /// (isolate the pre-existing `two_separately_constructed_clients_...`
    /// test — and any test that runs after this one — in turn), so this
    /// file's four new fetch-semantics tests can coexist with each other
    /// and with that unmodified pre-existing test in any execution order.
    /// P1-4: the directory re-serving the exact document this process
    /// already verified (same period, same content) is not a rollback — it
    /// is answered from the verified cache and leaves the tip unchanged.
    #[tokio::test]
    async fn identical_same_period_reserve_is_served_from_cache() {
        let _env_guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();

        let doc = signed_bootstrap_document();
        let body = serde_json::to_vec(&doc).expect("serialize");
        let client = DirectoryClient::new(&spawn_once(body.clone()).await);
        assert!(
            client.fetch_nodes().await.is_ok(),
            "first fetch must succeed"
        );
        let tip = client.consensus_hash();

        let client_2 = DirectoryClient::new(&spawn_once(body).await);
        assert!(
            client_2.fetch_nodes().await.is_ok(),
            "an identical same-period document must be served from the cache"
        );
        assert_eq!(client.consensus_hash(), tip, "tip unchanged");
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    fn reset_shared_consensus_state() {
        if let Ok(mut t) = crate::dirauth::live_consensus_tip().write() {
            *t = None;
        }
        if let Ok(mut f) = crate::dirauth::live_consensus_freshness().write() {
            *f = None;
        }
        if let Ok(mut c) = verified_nodelist_cache().lock() {
            *c = None;
        }
        if let Ok(mut d) = verified_document_store().lock() {
            *d = None;
        }
    }

    fn now_unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    // ── ADR 0008 in-network consensus fetch (P2-7) ─────────────────────

    #[tokio::test]
    async fn in_network_round_trip_relay_serves_client_verifies_and_loads() {
        let _env_guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();

        // "Relay": verified the document over HTTP, so it may serve it.
        let doc = signed_bootstrap_document();
        let body = serde_json::to_vec(&doc).expect("serialize");
        let relay = DirectoryClient::new(&spawn_once(body.clone()).await);
        assert!(relay.fetch_nodes().await.is_ok());
        let cache = fresh_serve_cache(now_unix()).expect("fresh verified document is servable");
        assert_eq!(cache.document, body);
        assert_eq!(Some((cache.period, cache.hash)), relay.held_for_request());

        // A client that holds nothing asks: FULL_DOCUMENT, fragmented.
        let cells =
            crate::wire_cell::serve_consensus_req(Some(&cache), 0, &[0u8; 32], 99).expect("answer");
        assert!(cells.len() > 1, "a real consensus spans several cells");
        let mut col = crate::consensus_fetch::RespCollector::default();
        col.begin();
        for c in &cells {
            assert!(col.push(c));
        }
        let resp = col.body().expect("reassembled");
        reset_shared_consensus_state(); // the client is a different process
        let client = DirectoryClient::new("http://127.0.0.1:1");
        let nl = client
            .accept_in_network(Some(&resp), None)
            .expect("verified and loaded");
        assert_eq!(nl.total_nodes, nodelist_from_consensus(&doc).total_nodes);
        let held = client.held_for_request().expect("tip loaded");
        assert_eq!(held, (cache.period, cache.hash));

        // Asking again with that tip: UNCHANGED, one cell, accepted.
        let cells = crate::wire_cell::serve_consensus_req(
            fresh_serve_cache(now_unix()).as_ref(),
            held.0,
            &held.1,
            100,
        )
        .expect("answer");
        assert_eq!(cells.len(), 1);
        let resp = crate::wire_cell::reassemble_consensus_resp(&cells).expect("parsed");
        assert_eq!(resp, crate::wire_cell::ConsensusRespBody::Unchanged);
        assert!(client.accept_in_network(Some(&resp), Some(held)).is_ok());
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    #[tokio::test]
    async fn in_network_unchanged_silence_and_tampering_are_refused() {
        let _env_guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();
        let client = DirectoryClient::new("http://127.0.0.1:1");
        let unchanged = crate::wire_cell::ConsensusRespBody::Unchanged;

        // UNCHANGED while holding nothing: never invents a consensus.
        assert!(client.accept_in_network(Some(&unchanged), None).is_err());
        // Silence is a non-answer, not "unchanged".
        assert!(matches!(
            client.accept_in_network(None, None),
            Err(DirectoryFetchError::InNetwork(
                crate::consensus_fetch::ConsensusFetchAcceptError::Silence
            ))
        ));

        // A tampered document is a verification failure and loads nothing.
        let doc = signed_bootstrap_document();
        let mut tampered = doc.clone();
        tampered.valid_until = "2999-01-01T00:00:00Z".to_string();
        let raw = serde_json::to_vec(&tampered).unwrap();
        let err = client
            .accept_in_network(
                Some(&crate::wire_cell::ConsensusRespBody::FullDocument(raw)),
                None,
            )
            .unwrap_err();
        assert!(err.is_verification_failure(), "got {err:?}");
        assert!(client.held_for_request().is_none());
        assert!(
            fresh_serve_cache(now_unix()).is_none(),
            "nothing becomes servable"
        );

        // Load the real one; then UNCHANGED for a *different* held pair fails.
        let raw = serde_json::to_vec(&doc).unwrap();
        assert!(client
            .accept_in_network(
                Some(&crate::wire_cell::ConsensusRespBody::FullDocument(raw)),
                None
            )
            .is_ok());
        let (p, _) = client.held_for_request().unwrap();
        assert!(client
            .accept_in_network(Some(&unchanged), Some((p, [9u8; 32])))
            .is_err());
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    /// TASK 10 item 5 — failed re-fetch while an old tip is still valid
    /// must retain the old tip AND its freshness entry, not clear either.
    #[tokio::test]
    async fn failed_refetch_retains_old_tip_and_freshness() {
        let _env_guard = ENV_MUTEX.lock().unwrap();
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();

        let doc = signed_bootstrap_document();
        let body = serde_json::to_vec(&doc).expect("serialize");
        let base_url = spawn_once(body).await;
        let client = DirectoryClient::new(&base_url);
        assert!(
            client.fetch_nodes().await.is_ok(),
            "first fetch must succeed"
        );

        let good_hash = client.consensus_hash();
        let good_freshness = live_freshness_snapshot();
        assert!(good_hash.is_some(), "precondition: a real tip is now held");
        assert!(
            good_freshness.is_some(),
            "precondition: a real freshness entry is now held"
        );

        // Second fetch: nothing listening on this port — Unreachable.
        let unreachable = DirectoryClient::new("http://127.0.0.1:1");
        let second = unreachable.fetch_nodes().await;
        assert!(
            matches!(second, Err(DirectoryFetchError::Unreachable(_))),
            "expected Unreachable, got {second:?}"
        );

        assert_eq!(
            client.consensus_hash(),
            good_hash,
            "tip must be unchanged after an unrelated client's failed fetch"
        );
        assert_eq!(
            live_freshness_snapshot(),
            good_freshness,
            "freshness entry must be unchanged after an unrelated client's failed fetch"
        );

        reset_shared_consensus_state();
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    /// TASK 10 item 6 — an invalid replacement (tampered signature) must be
    /// rejected and must NOT overwrite the valid old tip/freshness.
    #[tokio::test]
    async fn invalid_replacement_is_rejected_old_tip_retained() {
        let _env_guard = ENV_MUTEX.lock().unwrap();
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();

        let doc = signed_bootstrap_document();
        let body = serde_json::to_vec(&doc).expect("serialize");
        let base_url = spawn_once(body).await;
        let client = DirectoryClient::new(&base_url);
        assert!(
            client.fetch_nodes().await.is_ok(),
            "first fetch must succeed"
        );
        let good_hash = client.consensus_hash();
        let good_freshness = live_freshness_snapshot();

        // Same client (continuity state intact), a second document with one
        // signature byte flipped — must fail InsufficientThreshold/
        // signature verification, never partially apply.
        let mut tampered = signed_document_at_period(doc.period + 1);
        let sig_hex = &mut tampered.signatures[0].sig;
        let mut raw = hex::decode(&sig_hex).unwrap();
        raw[0] ^= 0x01;
        *sig_hex = hex::encode(raw);
        let tampered_body = serde_json::to_vec(&tampered).expect("serialize");
        let base_url_2 = spawn_once(tampered_body).await;
        let client_2 = DirectoryClient::new(&base_url_2);
        // Route client_2 through the same continuity state as `client` by
        // reading via the shared singleton instead — but fetch_nodes()
        // needs its own trusted/base_url; the shared LIVE_TIP is what we
        // assert on, which is what matters here (same singleton `client`
        // wrote to above).
        let second = client_2.fetch_nodes().await;
        assert!(
            matches!(second, Err(DirectoryFetchError::Rejected(_))),
            "expected Rejected (signature/threshold failure), got {second:?}"
        );

        assert_eq!(
            client.consensus_hash(),
            good_hash,
            "tip must retain the first, valid document after a rejected replacement"
        );
        assert_eq!(
            live_freshness_snapshot(),
            good_freshness,
            "freshness entry must retain the first, valid document's expiry after a \
             rejected replacement"
        );

        reset_shared_consensus_state();
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    /// TASK 10 item 7 — a period-rollback replacement must be rejected and
    /// must NOT overwrite the valid old tip/freshness.
    #[tokio::test]
    async fn rollback_replacement_is_rejected_old_tip_retained() {
        let _env_guard = ENV_MUTEX.lock().unwrap();
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();

        let doc = signed_bootstrap_document();
        let body = serde_json::to_vec(&doc).expect("serialize");
        let base_url = spawn_once(body).await;
        let client = DirectoryClient::new(&base_url);
        assert!(
            client.fetch_nodes().await.is_ok(),
            "first fetch must succeed"
        );
        let good_hash = client.consensus_hash();
        let good_freshness = live_freshness_snapshot();

        // A genuinely, fully valid k=3 signature — but at the SAME period
        // as the one just accepted, which is a rollback (period must be
        // strictly greater than the currently-held one).
        // Different content (P1-4: an identical re-serve is answered from
        // the verified cache, see the test below).
        let rollback_doc = signed_document_at_period_with_revocations(
            doc.period,
            vec!["da-rollback-marker".to_string()],
        );
        let rollback_body = serde_json::to_vec(&rollback_doc).expect("serialize");
        let base_url_2 = spawn_once(rollback_body).await;
        let client_2 = DirectoryClient::new(&base_url_2);
        let second = client_2.fetch_nodes().await;
        assert!(
            matches!(
                second,
                Err(DirectoryFetchError::Rejected(
                    crate::dirauth::ConsensusVerifyError::PeriodRollback { .. }
                ))
            ),
            "expected PeriodRollback, got {second:?}"
        );

        assert_eq!(
            client.consensus_hash(),
            good_hash,
            "tip must retain the first document after a rejected rollback"
        );
        assert_eq!(
            live_freshness_snapshot(),
            good_freshness,
            "freshness entry must retain the first document's expiry after a rejected rollback"
        );

        reset_shared_consensus_state();
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }

    /// TASK 10 item 8 — conflicting documents for the same period
    /// (equivocation) must still be rejected exactly as before this fix;
    /// this task did not touch `dirauth/observation.rs`'s equivocation
    /// logic, only added the freshness write alongside the existing tip
    /// write, so this is a non-regression check, not new behavior.
    #[tokio::test]
    async fn conflicting_documents_still_trigger_equivocation() {
        let _env_guard = ENV_MUTEX.lock().unwrap();
        let _tip_guard = LIVE_TIP_TEST_LOCK.lock().unwrap();
        std::env::set_var(crate::dirauth::DEV_DIRAUTH_ENV, "1");
        reset_shared_consensus_state();

        // Must be a real, current period — an arbitrary/far-future one
        // would be rejected by ValidityWindow before verify ever reaches
        // the equivocation check, which only runs on the success path.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let period = now / 3600;
        let doc = signed_document_at_period(period);
        let body = serde_json::to_vec(&doc).expect("serialize");
        let base_url = spawn_once(body).await;
        let client = DirectoryClient::new(&base_url);

        // Inject a different, peer-advertised hash for the SAME period
        // this fetch is about to accept — the pre-existing ADR 0006
        // equivocation cross-check, unmodified by this task.
        let conflicting_hash = [0xEEu8; 32];
        client
            .observe_keepalive(doc.period, conflicting_hash)
            .expect("first observation for a fresh period must succeed");

        let result = client.fetch_nodes().await;
        assert!(
            matches!(result, Err(DirectoryFetchError::Equivocation(_))),
            "expected Equivocation, got {result:?}"
        );

        // This test's own document's (period, hash) was written to the
        // shared tip/freshness singletons before the equivocation check
        // ran (a pre-existing quirk this task did not change — see the
        // freshness-write comment in fetch_nodes) — reset so a later test
        // (including the pre-existing, unmodified
        // two_separately_constructed_clients_share_the_tip_after_one_fetches)
        // isn't affected by it.
        reset_shared_consensus_state();
        std::env::remove_var(crate::dirauth::DEV_DIRAUTH_ENV);
    }
}

/// F-023 §4.2 stake weighting — vectors/tests written before wiring
/// `stake_factor` into `apply_rep_filter`'s weight product.
#[cfg(test)]
mod stake_weighting_tests {
    use super::*;

    fn node_with_stake(node_type: &str, amount: &str) -> RemoteNode {
        RemoteNode {
            public_key: String::new(),
            address: "1.0.0.1:9001".to_string(),
            node_type: node_type.to_string(),
            bandwidth: 100,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: String::new(),
            family: Vec::new(),
            stake: crate::descriptor::Stake {
                amount: amount.to_string(),
                locked_until: String::new(),
                proof: String::new(),
            },
            revoked: false,
            network_attribution: None,
        }
    }

    #[test]
    fn stake_weight_exactly_at_threshold_is_1_0() {
        assert_eq!(stake_weight(300.0, 300), 1.0);
    }

    #[test]
    fn stake_weight_half_threshold_is_sqrt_half() {
        let w = stake_weight(150.0, 300);
        assert!(
            (w - std::f64::consts::FRAC_1_SQRT_2).abs() < 1e-9,
            "got {w}, expected ~0.70710678 (sqrt(0.5))"
        );
    }

    #[test]
    fn stake_weight_well_above_threshold_clamps_to_1_0() {
        assert_eq!(stake_weight(300_000.0, 300), 1.0);
    }

    #[test]
    fn stake_weight_zero_amount_is_zero() {
        assert_eq!(stake_weight(0.0, 300), 0.0);
    }

    #[test]
    fn stake_factor_guard_uses_min_stake_guard_threshold() {
        // Default min_stake_guard = 300 (F-023) — amount exactly there → 1.0.
        let n = node_with_stake("guard", "300");
        assert_eq!(stake_factor(&n), 1.0);
    }

    #[test]
    fn stake_factor_exit_uses_min_stake_exit_threshold() {
        // Default min_stake_exit = 500 (F-023) — half → sqrt(0.5).
        let n = node_with_stake("exit", "250");
        let w = stake_factor(&n);
        assert!(
            (w - std::f64::consts::FRAC_1_SQRT_2).abs() < 1e-9,
            "got {w}, expected ~0.70710678"
        );
    }

    #[test]
    fn stake_factor_mix_and_relay_share_the_same_threshold() {
        // "relay" is not a §16.3 tier by name — explicitly collapsed to
        // min_stake_mix (default 100), the multi-role decision under test.
        let mix = node_with_stake("mix", "100");
        let relay = node_with_stake("relay", "100");
        assert_eq!(stake_factor(&mix), 1.0);
        assert_eq!(stake_factor(&relay), 1.0);
        assert_eq!(
            stake_factor(&mix),
            stake_factor(&relay),
            "mix and relay must share the same threshold"
        );
    }

    #[test]
    fn stake_factor_malformed_amount_fails_safe_to_zero() {
        let n = node_with_stake("mix", "not-a-number");
        assert_eq!(
            stake_factor(&n),
            0.0,
            "malformed amount must fail safe to 0.0, not error or default-high"
        );
    }

    #[test]
    fn stake_factor_empty_amount_is_neutral_1_0_not_zero() {
        // Distinct from malformed-non-empty: empty means "not populated
        // yet" (true for virtually every real node today, since no live
        // stake system exists — B-2 unresolved). Must be neutral (1.0),
        // NOT a 0.0 fail-safe — 0.0 here would zero the entire
        // multiplicative weight product (bandwidth * reputation * stake),
        // silently flattening selection for the whole network before
        // stake is real. Caught by
        // release6_reputation_tests::select_path_prefers_high_rep_node_given_choice
        // after the first version of this function got this wrong.
        let n = node_with_stake("mix", "");
        assert_eq!(stake_factor(&n), 1.0);
    }

    #[test]
    fn stake_factor_empty_amount_never_changes_the_weight_product() {
        // Same property, checked directly at the product level rather
        // than trusting stake_factor's return value alone: multiplying
        // by an empty-amount node's stake_factor must be a true no-op.
        let n = node_with_stake("mix", "");
        let other_factor = 0.42_f64;
        assert_eq!(other_factor * stake_factor(&n), other_factor);
    }

    #[test]
    fn stake_factor_negative_amount_fails_safe_to_zero() {
        // Parses successfully as a negative f64 — must not be treated as
        // a legitimate (if tiny) stake, and must not feed sqrt() a
        // negative operand (NaN).
        let n = node_with_stake("mix", "-50");
        assert_eq!(stake_factor(&n), 0.0);
    }
}

#[cfg(test)]
mod p0_4_p0_5_consensus_binding_tests {
    use super::*;
    use crate::guard::{GuardSet, GuardSetMember, GuardSetRole};

    fn fp(i: u8) -> String {
        format!("b2:{}", hex::encode([i; 32]))
    }

    /// A node exactly as `nodelist_from_consensus` produces it.
    fn consensus_node(i: u8, role: &str) -> RemoteNode {
        RemoteNode {
            public_key: hex::encode([i; 32]),
            address: format!("{i}.{i}.0.1:9001"),
            node_type: role.to_string(),
            bandwidth: 100,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: hex::encode([i.wrapping_add(100); 32]),
            ml_dsa65_pk: String::new(),
            x25519_pk: hex::encode([i; 32]),
            ml_kem_768: hex::encode(vec![i; crate::crypto::MLKEM768_EK_SIZE]),
            fingerprint: fp(i),
            family: vec![],
            stake: crate::descriptor::Stake::default(),
            revoked: false,
            network_attribution: None,
        }
    }

    /// A node as DHT NodeAds / gossip / seeds produce it: V3 key present,
    /// but no consensus identity.
    fn dht_node(i: u8, role: &str) -> RemoteNode {
        RemoteNode {
            fingerprint: String::new(),
            x25519_pk: String::new(),
            ..consensus_node(i, role)
        }
    }

    fn list(nodes: Vec<RemoteNode>) -> NodeList {
        let mut nl = NodeList {
            guards: vec![],
            relays: vec![],
            mix_nodes: vec![],
            exits: vec![],
            online_nodes: 0,
            total_nodes: 0,
        };
        for n in nodes {
            match n.node_type.as_str() {
                "guard" => nl.guards.push(n),
                "exit" => nl.exits.push(n),
                "mix" => nl.mix_nodes.push(n),
                _ => nl.relays.push(n),
            }
        }
        nl
    }

    fn member(n: &RemoteNode, role: GuardSetRole) -> GuardSetMember {
        GuardSetMember {
            address: "203.0.113.99:1".to_string(), // stale address
            public_key: hex::encode([0xEE; 32]),   // stale key
            node_type: "guard".to_string(),
            fingerprint: n.fingerprint.clone(),
            family: vec![],
            network_attribution: None,
            ml_kem_768: String::new(), // stale: capability unknown
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at: 0,
            last_seen: 0,
            role,
            settle_until: None,
        }
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn consensus_identity_is_required_and_dht_records_never_have_it() {
        assert!(consensus_node(1, "guard").has_consensus_identity());
        assert!(!dht_node(1, "guard").has_consensus_identity());
        assert!(!is_consensus_fingerprint("b2:abcd"));
        assert!(!is_consensus_fingerprint(&hex::encode([1u8; 32])));
    }

    #[test]
    fn dht_seed_or_gossip_nodes_are_never_selected_for_v3() {
        let nl = list(vec![
            dht_node(1, "guard"),
            dht_node(2, "mix"),
            dht_node(3, "mix"),
            dht_node(4, "exit"),
        ]);
        let err = select_path_require_v3_with_guard_set(&nl, 3, None, None, NOW).unwrap_err();
        assert!(
            matches!(err, V3PathError::InsufficientV3Relays { .. }),
            "{err}"
        );
    }

    #[test]
    fn every_selected_hop_carries_its_consensus_keys() {
        let nodes = vec![
            consensus_node(1, "guard"),
            consensus_node(2, "mix"),
            consensus_node(3, "mix"),
            consensus_node(4, "exit"),
        ];
        let nl = list(nodes.clone());
        let path = select_path_require_v3_with_guard_set(&nl, 3, None, None, NOW).unwrap();
        assert_eq!(path.hops.len(), 4);
        for hop in &path.hops {
            let rec = nodes
                .iter()
                .find(|n| n.fingerprint == hop.fingerprint)
                .unwrap();
            assert_eq!(hop.x25519_pk, rec.x25519_pk);
            assert_eq!(hop.public_key, rec.x25519_pk);
            assert_eq!(hop.ml_kem_768, rec.ml_kem_768);
            assert_eq!(hop.address.to_string(), rec.address);
            assert!(crate::handshake_runtime::extract_hop_v3_keys_strict(hop).is_ok());
        }
    }

    #[test]
    fn persisted_guard_is_reused_with_keys_rebound_from_consensus() {
        let g1 = consensus_node(1, "guard");
        let g5 = consensus_node(5, "guard");
        let nl = list(vec![
            g1.clone(),
            g5.clone(),
            consensus_node(2, "mix"),
            consensus_node(3, "mix"),
            consensus_node(4, "exit"),
        ]);
        let persisted = GuardSet {
            members: vec![member(&g5, GuardSetRole::Primary)],
        };
        let set = v3_guard_set_from(Some(persisted), &v3_pool(&nl.guards), NOW).unwrap();
        assert_eq!(set.members[0].ml_kem_768, g5.ml_kem_768, "keys refreshed");
        assert_eq!(set.members[0].address, g5.address, "address refreshed");

        for _ in 0..10 {
            let path =
                select_path_require_v3_with_guard_set(&nl, 3, None, Some(&set), NOW).unwrap();
            assert_eq!(
                path.hops[0].fingerprint, g5.fingerprint,
                "pinned guard reused"
            );
            assert_eq!(path.hops[0].x25519_pk, g5.x25519_pk, "stale key replaced");
            assert_eq!(path.hops[0].address.to_string(), g5.address);
        }
    }

    #[test]
    fn persisted_guards_absent_from_consensus_are_dropped() {
        let gone = consensus_node(9, "guard");
        let persisted = GuardSet {
            members: vec![member(&gone, GuardSetRole::Primary)],
        };
        let pool = vec![consensus_node(1, "guard")];
        assert!(v3_guard_set_from(Some(persisted), &pool, NOW).is_none());
        assert!(v3_guard_set_from(None, &pool, NOW).is_none());
    }

    #[test]
    fn persisted_guard_that_lost_v3_capability_is_dropped() {
        let mut g = consensus_node(1, "guard");
        let persisted = GuardSet {
            members: vec![member(&g, GuardSetRole::Primary)],
        };
        g.ml_kem_768.clear();
        assert!(v3_guard_set_from(Some(persisted), &v3_pool(&[g]), NOW).is_none());
    }

    #[test]
    fn revoked_or_offline_nodes_are_not_v3_candidates() {
        let mut revoked = consensus_node(1, "guard");
        revoked.revoked = true;
        let mut offline = consensus_node(2, "guard");
        offline.online = false;
        assert!(v3_pool(&[revoked, offline]).is_empty());
    }
}
