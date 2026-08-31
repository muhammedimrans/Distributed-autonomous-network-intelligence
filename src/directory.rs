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

#[derive(Debug, serde::Deserialize)]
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
}

impl DirectoryFetchError {
    /// True for a trust-chain rejection (must never fall back to an
    /// unverified path); false for a network-class failure (fallback to
    /// a lower-trust path is legitimate resilience — see type doc).
    pub fn is_verification_failure(&self) -> bool {
        matches!(self, Self::Rejected(_) | Self::Equivocation(_))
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
        }
    }
}

impl std::error::Error for DirectoryFetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreachable(e) | Self::ReadFailure(e) => Some(e),
            Self::ServerError { .. } | Self::Rejected(_) | Self::Equivocation(_) => None,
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

                let doc = crate::dirauth::verify_consensus_raw(
                    &body,
                    &self.trusted,
                    current_period,
                    prev_hash.as_ref(),
                    now_unix,
                )
                .map_err(DirectoryFetchError::Rejected)?;

                // Update chain state after successful verify (step 8 "load").
                match doc.canonical_bytes() {
                    Ok(hash_bytes) => {
                        use blake2::{
                            digest::{Update, VariableOutput},
                            Blake2bVar,
                        };
                        let mut h = Blake2bVar::new(32).expect("32");
                        h.update(&hash_bytes);
                        let mut out = [0u8; 32];
                        let _ = h.finalize_variable(&mut out);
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
                        if let Ok(valid_until_unix) =
                            crate::dirauth::verify::parse_rfc3339_z(&doc.valid_until)
                        {
                            let latest_unix = valid_until_unix
                                .saturating_add(crate::dirauth::MAX_CLOCK_SKEW_SECS);
                            if let Ok(mut fresh) =
                                crate::dirauth::live_consensus_freshness().write()
                            {
                                *fresh = Some((doc.period, out, latest_unix));
                            }
                        }
                        if let Ok(mut obs) = self.observations.lock() {
                            if let Err(e) = obs.observe(
                                doc.period,
                                out,
                                crate::dirauth::ObservationSource::DirectoryHttp,
                            ) {
                                return Err(DirectoryFetchError::Equivocation(e));
                            }
                        }
                    }
                    Err(_) => {}
                }

                crate::consensus_params::apply_verified_params(&doc.params);

                Ok(nodelist_from_consensus(&doc))
            }
            Ok(r) => Err(DirectoryFetchError::ServerError {
                status: r.status().as_u16(),
            }),
            Err(e) => Err(DirectoryFetchError::Unreachable(e)),
        }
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
}

impl std::fmt::Display for V3ExclusionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCapability => write!(f, "missing ml_kem_768 capability"),
            Self::MalformedCapability => {
                write!(f, "malformed/invalid-length ml_kem_768 capability")
            }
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
        if n.is_v3_capable() {
            self.eligible.push(id);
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
        }
    }
}

impl std::error::Error for V3PathError {}

/// `require_v3` path selection (C3-5/C3-6). Identical diversity/weighting
/// engine as `select_path` (`PathSelector::select_path`, ADR 0013,
/// unchanged), but:
///
/// 1. Every candidate pool (guards/relays/mixes/exits) is filtered to only
///    `is_v3_capable()` entries *before* selection — a non-V3 hop can
///    never be chosen, not merely rejected after the fact (Step 4).
/// 2. The persisted guard set (`guard::load_set()`/`GuardSet`) is never
///    consulted — `GuardSetMember` has no `ml_kem_768` field (C3-2 did not
///    add one, and this function does not invent a persisted-schema
///    migration, per this task's Step 7 instruction), so a persisted
///    guard's V3 capability can never be verified. Every `require_v3`
///    call re-selects fresh from the filtered pool instead.
/// 3. Failure is a `Result`, not `Option` — the caller gets a real reason
///    (`V3PathError`), never a silent `None` that invites a
///    `localhost_fallback`-style downgrade.
/// 4. The chosen path is re-verified hop-by-hop after selection
///    (defense in depth against a future change to `PathSelector`).
///
/// `rep` is optional exactly as in `select_path` — reputation weighting
/// still applies on top of the capability filter, it does not replace it.
pub fn select_path_require_v3(
    nodes: &NodeList,
    level: u8,
    rep: Option<&crate::reputation::ReputationStore>,
) -> Result<CircuitPath, V3PathError> {
    let profile = crate::path_selection::PathProfile::from_level(level).ok_or(
        V3PathError::Selection(crate::path_selection::PathSelectionError::EmptyPool {
            role: format!("invalid privacy level {level}"),
        }),
    )?;
    let now_ts = chrono::Utc::now().timestamp();

    let v3_guards: Vec<RemoteNode> = nodes
        .guards
        .iter()
        .filter(|n| n.is_v3_capable())
        .cloned()
        .collect();
    let v3_relays: Vec<RemoteNode> = nodes
        .relays
        .iter()
        .filter(|n| n.is_v3_capable())
        .cloned()
        .collect();
    let v3_mixes: Vec<RemoteNode> = nodes
        .mix_nodes
        .iter()
        .filter(|n| n.is_v3_capable())
        .cloned()
        .collect();
    let v3_exits: Vec<RemoteNode> = nodes
        .exits
        .iter()
        .filter(|n| n.is_v3_capable())
        .cloned()
        .collect();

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
        profile, &v3_guards, &v3_relays, &v3_mixes, &v3_exits,
        None, // never trust a persisted GuardSet for require_v3 — see doc comment
        rep, None, now_ts,
    )
    .map_err(V3PathError::Selection)?;

    for hop in &hops {
        if !hop.is_v3_capable() {
            let id = if !hop.fingerprint.is_empty() {
                hop.fingerprint.clone()
            } else {
                hop.address.to_string()
            };
            return Err(V3PathError::NonV3HopSelected {
                fingerprint_or_address: id,
            });
        }
    }

    Ok(CircuitPath { hops })
}

pub(crate) fn apply_rep_filter(
    nodes: &[RemoteNode],
    rep: Option<&crate::reputation::ReputationStore>,
) -> Vec<RemoteNode> {
    nodes
        .iter()
        .filter(|n| n.online)
        .filter(|n| {
            if let Some(r) = rep {
                // Use Ed25519 pubkey if available (Release 9), fall back to address.
                let rep_key = if !n.ed25519_pk.is_empty() {
                    n.ed25519_pk.clone()
                } else {
                    n.address.clone()
                };
                !r.is_blacklisted(&rep_key)
            } else {
                true
            }
        })
        .map(|n| {
            let mut owned = n.clone();
            let rep_factor: f64 = if let Some(r) = rep {
                let rep_key = if !n.ed25519_pk.is_empty() {
                    n.ed25519_pk.clone()
                } else {
                    n.address.clone()
                };
                crate::reputation::rep_weight(r.score(&rep_key)) as f64
            } else {
                // No rep store given — leave the reputation term at the
                // node's constructed baseline (100) rather than dropping it;
                // bandwidth weighting still applies below regardless.
                owned.weight as f64
            };
            // §4.2: multiply, not replace (F-034/Phase 3 Part 1) —
            // bandwidth/stake weighting must layer on top of reputation,
            // not overwrite it. .max(1.0) so a node is never fully zeroed
            // out of pick_weighted's draw.
            owned.weight = (rep_factor * bandwidth_factor(n.bandwidth) * stake_factor(n))
                .round()
                .max(1.0) as u32;
            owned
        })
        .collect()
}

/// Ceiling for the §4.2 bandwidth weighting factor. Not consensus-sourced —
/// no `PARAM_DEFAULTS` entry exists for this (would need its own vote if it
/// ever should be). 1000 Mbps: a relay at or above this measured throughput
/// gets the full 1.0 factor; below it, the factor scales linearly. Caps a
/// single very-high-bandwidth relay from dominating the weighted draw, the
/// same reason Tor's bandwidth-authority scanners cap per-relay contribution.
const BANDWIDTH_CEILING_MBPS: u32 = 1000;

/// §4.2 weighting, bandwidth term only. Capped ratio against
/// `BANDWIDTH_CEILING_MBPS`, not raw Mbps — an uncapped raw value would let
/// one very-high-bandwidth relay dominate selection on its own. Floors at
/// 0.05 rather than 0: F-021 found no live bandwidth-probing exists yet, so
/// `measured_mbps` may currently sit at a default for every relay — an
/// unmeasured relay should be deprioritized, not excluded outright.
pub(crate) fn bandwidth_factor(measured_mbps: u32) -> f64 {
    (measured_mbps as f64 / BANDWIDTH_CEILING_MBPS as f64).clamp(0.05, 1.0)
}

/// §4.2 weighting, stake term. `s_min` is the role-appropriate minimum
/// (§16.3: role-relative tiers, F-023) — sublinear by design: doubling
/// stake buys `sqrt(2)`x weight, not 2x, so buying 50% of path-selection
/// share costs 4x the stake of buying 25% (architecture §4.2's own
/// stated reasoning). `.min(1.0)`, not `.clamp()`, since amount/s_min
/// is never negative (both operands are non-negative by construction —
/// `amount` is clamped to ≥0.0 at the call site below before this is
/// ever invoked).
pub(crate) fn stake_weight(amount: f64, s_min: u64) -> f64 {
    (amount / s_min as f64).sqrt().min(1.0)
}

/// Which `PARAM_DEFAULTS` `min_stake_*` entry applies to a given
/// `RemoteNode.node_type`. §16.3's stake tiers table has Mix/Guard/
/// Exit/Bridge; `node_type`'s actual value set (see its own doc comment)
/// is guard/relay/mix/exit — no "bridge", since `RemoteNode` has no
/// bridge role at all, so no `min_stake_bridge` param exists (no
/// consumer to wire it into, same discipline as F-026). "relay" is not
/// a §16.3 tier by name — treated here as equivalent to "mix": both are
/// non-edge middle hops with the same trust/exposure profile (the L2
/// guard→relay→exit topology already treats "relay" as L3's "mix"
/// position). An explicit choice, not a silent default.
fn min_stake_for_role(node_type: &str) -> u64 {
    match node_type {
        "guard" => crate::consensus_params::min_stake_guard(),
        "exit" => crate::consensus_params::min_stake_exit(),
        _ => crate::consensus_params::min_stake_mix(),
    }
}

/// §4.2 weighting, stake term, applied to a `RemoteNode`. Parses
/// `stake.amount` at point of use, not at construction/deserialization
/// time — matching this project's existing convention for descriptor
/// fields (hex-string keys are decoded where consumed, not where
/// loaded).
///
/// Two distinct failure shapes, deliberately handled differently —
/// caught by a real, pre-existing test
/// (`release6_reputation_tests::select_path_prefers_high_rep_node_given_choice`)
/// after an initial "0.0 for any parse failure" version silently
/// flattened bandwidth/reputation weighting network-wide, since nearly
/// every real node today has no stake data at all (no live stake system
/// exists yet — B-2 is an open business decision, F-055's `proof` is
/// never verified) and this factor is MULTIPLIED into the same product
/// as bandwidth/reputation — a 0.0 here zeroes the whole weight, not
/// just this term, defeating selection entirely until stake is real:
/// - **Empty `amount`** ("not populated yet", true for virtually every
///   node today) → neutral `1.0`. Does not touch the product, so
///   bandwidth/reputation remain the only live differentiators until a
///   real stake mechanism exists — matching `apply_rep_filter`'s own
///   "no rep store given → leave the baseline term, don't drop it"
///   precedent just above.
/// - **Non-empty but unparseable `amount`** (corrupted/adversarial
///   data, a genuinely different and much rarer case) → `stake_weight`
///   0.0, the strong fail-safe. `apply_rep_filter`'s `.max(1.0)` on the
///   final combined weight still keeps the node in `pick_weighted`'s
///   draw — deprioritized, never structurally excluded.
pub(crate) fn stake_factor(n: &RemoteNode) -> f64 {
    if n.stake.amount.is_empty() {
        return 1.0;
    }
    let amount: f64 = n.stake.amount.parse::<f64>().unwrap_or(0.0).max(0.0);
    let s_min = min_stake_for_role(&n.node_type);
    stake_weight(amount, s_min)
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
fn same_subnet(a: &str, b: &str) -> bool {
    let ip_a = a.parse::<SocketAddr>().ok().map(|s| s.ip());
    let ip_b = b.parse::<SocketAddr>().ok().map(|s| s.ip());
    match (ip_a, ip_b) {
        (Some(std::net::IpAddr::V4(a4)), Some(std::net::IpAddr::V4(b4))) => {
            a4.octets()[0..2] == b4.octets()[0..2]
        }
        (Some(std::net::IpAddr::V6(a6)), Some(std::net::IpAddr::V6(b6))) => {
            a6.segments()[0..2] == b6.segments()[0..2]
        }
        _ => false,
    }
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

/// §4.1's guard/exit country rule (the first clause of the trailing
/// sentence: "guard and exit MUST NOT be in the same country"). Unlike
/// rules 1-5, this is positional — it applies only between the guard and
/// exit roles, not to any two arbitrary hops — so it cannot live inside
/// `violates_diversity`'s role-blind pairwise shape (F-045). Narrows an
/// exit candidate pool against the already-chosen guard only. Same
/// "known(both) required" semantics as the AS/provider checks: unknown
/// never matches, on either side, including unknown-vs-unknown.
pub(crate) fn narrow_exit_by_guard_country<'a, E: DiversityIdentity, G: DiversityIdentity>(
    exit_pool: &[&'a E],
    guard: &G,
) -> Vec<&'a E> {
    exit_pool
        .iter()
        .copied()
        .filter(
            |e| match (guard.network_attribution(), e.network_attribution()) {
                (Some(a), Some(b)) => a.country != b.country,
                _ => true,
            },
        )
        .collect()
}

/// Like pick_weighted but skips addresses already in `used`.
/// Falls back to pick_weighted (allowing reuse) if no distinct node exists,
/// logging a warning so the operator knows the pool is too small.
fn pick_excluding<'a>(
    nodes: &[&'a RemoteNode],
    used: &std::collections::HashSet<String>,
) -> Option<&'a RemoteNode> {
    let candidates: Vec<&RemoteNode> = nodes
        .iter()
        .copied()
        .filter(|n| !used.contains(&n.address))
        .collect();
    if candidates.is_empty() {
        // Pool too small — reuse a node and warn
        if !nodes.is_empty() {
            eprintln!(
                "[path] WARNING: node pool too small for distinct hops                  ({} candidates, {} already used) — reusing a node.                  Add more nodes for full anonymity.",
                nodes.len(), used.len()
            );
        }
        return pick_weighted(nodes);
    }
    pick_weighted(&candidates)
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
    fn reset_shared_consensus_state() {
        if let Ok(mut t) = crate::dirauth::live_consensus_tip().write() {
            *t = None;
        }
        if let Ok(mut f) = crate::dirauth::live_consensus_freshness().write() {
            *f = None;
        }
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
        let rollback_doc = signed_document_at_period(doc.period);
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
