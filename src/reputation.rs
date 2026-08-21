//! Reputation system — tracks per-node trust scores.
#![allow(dead_code)]
#![allow(clippy::unwrap_or_default)]
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

pub const SCORE_INITIAL: f32 = 25.0;
pub const SCORE_MAX: f32 = 100.0;
pub const SCORE_MIN: f32 = 0.0;
pub const SCORE_BLACKLIST: f32 = 10.0;
pub const DELTA_HANDSHAKE_OK: f32 = 2.0;
pub const DELTA_CIRCUIT_OK: f32 = 1.0;
pub const DELTA_CIRCUIT_FAIL: f32 = -10.0;
pub const DELTA_REPLY_OK: f32 = 1.0;
pub const DELTA_TIMEOUT: f32 = -5.0;
pub const DELTA_LOW_LATENCY: f32 = 1.0;
pub const DELTA_HIGH_LATENCY: f32 = -2.0;
pub const LATENCY_LOW_MS: f32 = 50.0;
pub const LATENCY_HIGH_MS: f32 = 300.0;
pub const DECAY_TARGET: f32 = 50.0;
pub const DECAY_RATE: f32 = 0.02;

const REP_FILE: &str = "reputation.db";
const REP_LEGACY_FILE: &str = ".zero/reputation.json";

// ---------------------------------------------------------------------------
// CircuitOutcome
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitOutcome {
    Success,
    Failure,
    Timeout,
}

// ---------------------------------------------------------------------------
// HandshakeFailureClass
// ---------------------------------------------------------------------------

/// Classification of a V3 handshake failure, per
/// `docs/migration/V3_HANDSHAKE_FAILURE_REPUTATION_POLICY_DECISION.md`.
///
/// Transport/IO failures and timeouts can be externally induced (packet
/// loss, path congestion, an on-path adversary) without any relay
/// compromise, so they MUST NOT be scored as proof of malicious behavior.
/// Cryptographic verification failures cannot occur from ordinary network
/// loss — relay static keys are read from the verified consensus, never the
/// wire — so they are scored as a hard failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeFailureClass {
    /// Socket I/O error, timeout, or a malformed/unparseable wire response
    /// (bad `WireCell`, unexpected packet type, undecodable handshake
    /// payload). Scored identically to `record_timeout`.
    Transient,
    /// `client_complete` cryptographic verification failure (auth tag
    /// mismatch, ML-KEM decapsulation failure, low-order DH point, echo
    /// mismatch, capability violation). Scored identically to
    /// `record_circuit_failure`.
    Verified,
}

// ---------------------------------------------------------------------------
// NodeMetrics — per-node circuit counters embedded in ReputationEntry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeMetrics {
    pub role: String,
    pub circuit_builds: u32,
    pub circuit_successes: u32,
    pub circuit_failures: u32,
    pub circuit_timeouts: u32,
    pub last_outcome_ts: i64,
}

// ---------------------------------------------------------------------------
// ReputationMetrics — global counters
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct ReputationMetrics {
    pub circuits_evaluated: AtomicU64,
    pub nodes_promoted: AtomicU64,
    pub nodes_demoted: AtomicU64,
    pub nodes_blacklisted: AtomicU64,
    pub nodes_recovered: AtomicU64,
    pub path_selections: AtomicU64,
    pub decay_sweeps: AtomicU64,
}

impl ReputationMetrics {
    pub fn new() -> Self {
        Self::default()
    }
}

// ---------------------------------------------------------------------------
// ReputationEntry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationEntry {
    pub score: f32,
    pub successes: u32,
    pub failures: u32,
    pub timeouts: u32,
    pub avg_latency: f32,
    pub last_seen: i64,
    pub blacklisted: bool,
    #[serde(default)]
    pub metrics: NodeMetrics,
}

impl Default for ReputationEntry {
    fn default() -> Self {
        Self {
            score: SCORE_INITIAL,
            successes: 0,
            failures: 0,
            timeouts: 0,
            avg_latency: 0.0,
            last_seen: 0,
            blacklisted: false,
            metrics: NodeMetrics::default(),
        }
    }
}

// ---------------------------------------------------------------------------
// Weight mapping: reputation score → selection weight
// ---------------------------------------------------------------------------

/// Map a reputation score to a selection weight for `pick_weighted()`.
/// Score < SCORE_BLACKLIST → 0 (excluded).
/// Linear otherwise: weight = round(score).
pub fn rep_weight(score: f32) -> u32 {
    if score < SCORE_BLACKLIST {
        return 0;
    }
    score.round() as u32
}

// ---------------------------------------------------------------------------
// Key helpers
// ---------------------------------------------------------------------------

/// Convert a 32-byte Ed25519 pubkey to the reputation store key format.
///
/// Using the hex-encoded pubkey as the key means the reputation store is
/// Sybil-resistant: a node cannot change its identity without losing its
/// reputation history.
pub fn pubkey_to_rep_key(pk: &[u8; 32]) -> String {
    hex::encode(pk)
}

/// Detect whether a reputation key looks like an old-style `ip:port` key
/// (not a 64-character hex string).
fn is_legacy_ip_port_key(key: &str) -> bool {
    // Already-migrated keys start with "legacy_" — never re-prefix them.
    if key.starts_with("legacy_") {
        return false;
    }
    // Hex pubkeys are exactly 64 lowercase hex chars.
    // IP:port keys contain a '.' or ':' in the first few characters.
    key.len() != 64 || key.chars().any(|c| !c.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// ReputationStore
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct ReputationStore {
    pub entries: HashMap<String, ReputationEntry>,
    path: std::path::PathBuf,
}

impl ReputationStore {
    /// Create an empty in-memory store not backed by disk — for tests and CLI validation.
    pub fn new_in_memory() -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            path: std::path::PathBuf::from("/dev/null"),
        }
    }

    pub fn load() -> Self {
        Self::load_from_path(Self::db_path())
    }

    /// Load from an explicit path.  Used by `load()` and by tests.
    pub fn load_from_path(path: std::path::PathBuf) -> Self {
        // Try the given path first, then the legacy dot-file path (one-time migration).
        let raw_entries: HashMap<String, ReputationEntry> = if path.exists() {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            // Try legacy path
            let legacy = std::env::var("HOME")
                .ok()
                .map(std::path::PathBuf::from)
                .unwrap_or_default()
                .join(REP_LEGACY_FILE);
            if legacy.exists() {
                std::fs::read_to_string(&legacy)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_default()
            } else {
                HashMap::new()
            }
        };

        // Migrate legacy IP:port keys to `legacy_<ip_port>` format so they
        // don't collide with hex pubkey entries (Release 9 key convention).
        let entries: HashMap<String, ReputationEntry> = raw_entries
            .into_iter()
            .map(|(k, v)| {
                if is_legacy_ip_port_key(&k) {
                    // Prefix legacy keys so they're recognisable but don't
                    // overlap with the 64-char hex pubkey namespace.
                    let migrated = format!("legacy_{}", k);
                    eprintln!("[reputation] migrated legacy key '{}' -> '{}'", k, migrated);
                    (migrated, v)
                } else {
                    (k, v)
                }
            })
            .collect();

        eprintln!(
            "[reputation] Loaded {} entries from {}",
            entries.len(),
            path.display()
        );
        Self { entries, path }
    }

    fn db_path() -> std::path::PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join(".zero_protocol")
            .join(REP_FILE)
    }

    pub fn save(&self) {
        if let Some(p) = self.path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Ok(s) = serde_json::to_string_pretty(&self.entries) {
            let _ = std::fs::write(&self.path, s);
        }
    }

    // ------------------------------------------------------------------
    // Read accessors
    // ------------------------------------------------------------------

    pub fn score(&self, node_id: &str) -> f32 {
        self.entries
            .get(node_id)
            .map(|e| e.score)
            .unwrap_or(SCORE_INITIAL)
    }

    pub fn is_blacklisted(&self, node_id: &str) -> bool {
        self.entries
            .get(node_id)
            .map(|e| e.blacklisted)
            .unwrap_or(false)
    }

    pub fn weight(&self, node_id: &str) -> u32 {
        if self.is_blacklisted(node_id) {
            return 0;
        }
        rep_weight(self.score(node_id))
    }

    pub fn entry(&self, node_id: &str) -> Option<&ReputationEntry> {
        self.entries.get(node_id)
    }

    pub fn blacklisted_count(&self) -> usize {
        self.entries.values().filter(|e| e.blacklisted).count()
    }

    /// Top `n` nodes with `role` (or all roles if role is "") sorted by score desc.
    pub fn top_by_role(&self, role: &str, n: usize) -> Vec<(String, f32)> {
        let mut v: Vec<(String, f32)> = self
            .entries
            .iter()
            .filter(|(_, e)| role.is_empty() || e.metrics.role == role)
            .map(|(id, e)| (id.clone(), e.score))
            .collect();
        v.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        v.truncate(n);
        v
    }

    // ------------------------------------------------------------------
    // Event recorders
    // ------------------------------------------------------------------

    pub fn record_handshake_ok(&mut self, node_id: &str) {
        self.adjust(node_id, DELTA_HANDSHAKE_OK);
        self.touch(node_id);
        eprintln!(
            "[reputation] {} handshake_ok score={:.1}",
            node_id,
            self.score(node_id)
        );
    }

    pub fn record_circuit_success(&mut self, node_id: &str) {
        self.adjust(node_id, DELTA_CIRCUIT_OK);
        self.touch(node_id);
        {
            let e = self.get_or_create(node_id);
            e.metrics.circuit_builds += 1;
            e.metrics.circuit_successes += 1;
            e.metrics.last_outcome_ts = chrono::Utc::now().timestamp();
        }
    }

    pub fn record_circuit_failure(&mut self, node_id: &str) {
        let before = self.score(node_id);
        self.adjust(node_id, DELTA_CIRCUIT_FAIL);
        self.get_or_create(node_id).failures += 1;
        {
            let e = self.get_or_create(node_id);
            e.metrics.circuit_builds += 1;
            e.metrics.circuit_failures += 1;
            e.metrics.last_outcome_ts = chrono::Utc::now().timestamp();
        }
        self.check_blacklist(node_id);
        eprintln!(
            "[reputation] {} circuit_fail score={:.1}→{:.1}",
            node_id,
            before,
            self.score(node_id)
        );
    }

    pub fn record_timeout(&mut self, node_id: &str) {
        let before = self.score(node_id);
        self.adjust(node_id, DELTA_TIMEOUT);
        {
            let e = self.get_or_create(node_id);
            e.timeouts += 1;
            e.metrics.circuit_timeouts += 1;
            e.metrics.last_outcome_ts = chrono::Utc::now().timestamp();
        }
        self.check_blacklist(node_id);
        eprintln!(
            "[reputation] {} timeout score={:.1}→{:.1}",
            node_id,
            before,
            self.score(node_id)
        );
    }

    pub fn record_reply_ok(&mut self, node_id: &str, latency_ms: f32) {
        self.adjust(node_id, DELTA_REPLY_OK);
        self.update_latency(node_id, latency_ms);
        self.touch(node_id);
        let delta = if latency_ms < LATENCY_LOW_MS {
            DELTA_LOW_LATENCY
        } else if latency_ms > LATENCY_HIGH_MS {
            DELTA_HIGH_LATENCY
        } else {
            0.0
        };
        if delta != 0.0 {
            self.adjust(node_id, delta);
        }
    }

    /// Record a V3 handshake failure, classified per
    /// `HandshakeFailureClass` (policy:
    /// `docs/migration/V3_HANDSHAKE_FAILURE_REPUTATION_POLICY_DECISION.md`).
    ///
    /// Deliberately delegates to the two existing sibling events rather than
    /// introducing a new delta constant or counter: `Transient` failures
    /// (transport/IO/timeout/malformed-wire) are scored exactly like
    /// `record_timeout`, since they can be externally induced and must not
    /// be treated as proof of malicious relay behavior. `Verified` failures
    /// (cryptographic verification) are scored exactly like
    /// `record_circuit_failure`, the existing hard-failure severity, since
    /// they cannot occur from ordinary network loss.
    pub fn record_handshake_err(&mut self, node_id: &str, class: HandshakeFailureClass) {
        match class {
            HandshakeFailureClass::Transient => self.record_timeout(node_id),
            HandshakeFailureClass::Verified => self.record_circuit_failure(node_id),
        }
    }

    pub fn record_circuit_outcome(&mut self, node_id: &str, outcome: CircuitOutcome, role: &str) {
        // Set role if not yet known
        {
            let e = self.get_or_create(node_id);
            if e.metrics.role.is_empty() && !role.is_empty() {
                e.metrics.role = role.to_string();
            }
        }
        match outcome {
            CircuitOutcome::Success => self.record_circuit_success(node_id),
            CircuitOutcome::Failure => self.record_circuit_failure(node_id),
            CircuitOutcome::Timeout => self.record_timeout(node_id),
        }
    }

    /// Decay all scores toward DECAY_TARGET. Call periodically (e.g. on save).
    pub fn decay_all(&mut self) {
        for e in self.entries.values_mut() {
            let diff = DECAY_TARGET - e.score;
            e.score = (e.score + diff * DECAY_RATE).clamp(SCORE_MIN, SCORE_MAX);
            if e.blacklisted && e.score > SCORE_BLACKLIST + 5.0 {
                e.blacklisted = false;
            }
        }
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn get_or_create(&mut self, node_id: &str) -> &mut ReputationEntry {
        self.entries
            .entry(node_id.to_string())
            .or_insert_with(ReputationEntry::default)
    }

    fn adjust(&mut self, node_id: &str, delta: f32) {
        let e = self.get_or_create(node_id);
        e.score = (e.score + delta).clamp(SCORE_MIN, SCORE_MAX);
        if delta > 0.0 {
            e.successes += 1;
        }
    }

    fn update_latency(&mut self, node_id: &str, latency_ms: f32) {
        let e = self.get_or_create(node_id);
        e.avg_latency = if e.avg_latency == 0.0 {
            latency_ms
        } else {
            0.8 * e.avg_latency + 0.2 * latency_ms
        };
    }

    fn touch(&mut self, node_id: &str) {
        let e = self.get_or_create(node_id);
        e.last_seen = chrono::Utc::now().timestamp();
    }

    fn check_blacklist(&mut self, node_id: &str) {
        let e = self.get_or_create(node_id);
        if e.score < SCORE_BLACKLIST && !e.blacklisted {
            e.blacklisted = true;
            eprintln!("[reputation] {} BLACKLISTED score={:.1}", node_id, e.score);
        }
    }

    // ------------------------------------------------------------------
    // Ed25519-pubkey-keyed accessors (Release 9)
    // ------------------------------------------------------------------

    /// Look up reputation score by a 32-byte Ed25519 pubkey.
    pub fn score_by_pk(&self, pk: &[u8; 32]) -> f32 {
        self.score(&pubkey_to_rep_key(pk))
    }

    /// Check blacklist status by a 32-byte Ed25519 pubkey.
    pub fn is_blacklisted_by_pk(&self, pk: &[u8; 32]) -> bool {
        self.is_blacklisted(&pubkey_to_rep_key(pk))
    }

    /// Record a successful circuit build using an Ed25519 pubkey as the node ID.
    pub fn record_circuit_success_by_pk(&mut self, pk: &[u8; 32]) {
        self.record_circuit_success(&pubkey_to_rep_key(pk))
    }

    /// Record a failed circuit build using an Ed25519 pubkey as the node ID.
    pub fn record_circuit_failure_by_pk(&mut self, pk: &[u8; 32]) {
        self.record_circuit_failure(&pubkey_to_rep_key(pk))
    }

    /// Record a timeout using an Ed25519 pubkey as the node ID.
    pub fn record_timeout_by_pk(&mut self, pk: &[u8; 32]) {
        self.record_timeout(&pubkey_to_rep_key(pk))
    }

    /// Return selection weight for an Ed25519 pubkey.
    pub fn weight_by_pk(&self, pk: &[u8; 32]) -> u32 {
        self.weight(&pubkey_to_rep_key(pk))
    }
}
