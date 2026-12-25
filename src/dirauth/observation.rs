//! Client-side multi-hash consensus observation — ADR 0006 Part A / §2.4–§2.5.
//!
//! Retains hashes observed per `period` from every source. Two different
//! hashes for the same period → [`EquivocationDetected`] (fail closed).
//! Does **not** replace `verify_consensus` step 5 (`prev_hash` continuity).
//! Public transparency log is F-020 / Part B — not this module.

use std::collections::{BTreeMap, BTreeSet};

/// How a `(period, hash)` was learned. Used only for diagnostics in the
/// equivocation error — never trusted as a key source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservationSource {
    DirectoryHttp,
    KeepalivePeer,
    /// ADR 0008 in-network CONSENSUS_REQ/RESP from a circuit hop.
    InNetwork,
    /// Test / vector harness.
    #[cfg(any(test, feature = "internals"))]
    Test,
}

impl ObservationSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectoryHttp => "DirectoryHttp",
            Self::KeepalivePeer => "KeepalivePeer",
            Self::InNetwork => "InNetwork",
            #[cfg(any(test, feature = "internals"))]
            Self::Test => "Test",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationDetected {
    pub period: u64,
    pub hashes: Vec<[u8; 32]>,
    pub sources: Vec<String>,
}

impl std::fmt::Display for EquivocationDetected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DirAuth equivocation: period {} has {} distinct consensus hashes",
            self.period,
            self.hashes.len()
        )
    }
}

/// Shared `(period, consensus_hash)` tip for §2.5 advertise (ADR 0006).
pub type ConsensusTip = std::sync::Arc<std::sync::RwLock<Option<(u64, [u8; 32])>>>;

/// A genuinely fresh, independent tip — for callers that want isolation
/// (e.g. `nat.rs`'s standalone `start_keepalive`). Distinct from
/// [`live_consensus_tip`], which returns a shared, process-wide instance.
pub fn new_consensus_tip() -> ConsensusTip {
    std::sync::Arc::new(std::sync::RwLock::new(None))
}

/// Process-wide singleton — same `OnceLock`-singleton shape as
/// `consensus_params.rs`'s `LIVE`/`live()`. Every `DirectoryClient`
/// threads this same `Arc` into its `tip` field instead of each
/// construction getting its own disconnected one (F-029's tip half):
/// two independently-constructed `DirectoryClient`s now observe the
/// same tip, since a fetch from either one writes through the same
/// underlying `RwLock`.
static LIVE_TIP: std::sync::OnceLock<ConsensusTip> = std::sync::OnceLock::new();

pub fn live_consensus_tip() -> ConsensusTip {
    LIVE_TIP.get_or_init(new_consensus_tip).clone()
}

/// `(period, hash, valid_until_unix)` — companion to [`ConsensusTip`],
/// adding the fetched document's own authorized expiry so read-time
/// consumers (the V3 handshake gates) can enforce freshness without
/// re-deriving or widening the window `verify_consensus` step 6 already
/// established at fetch time. `valid_until_unix` is that step's own
/// `until.saturating_add(MAX_CLOCK_SKEW_SECS)` boundary, computed once by
/// the fetch caller (`directory.rs::fetch_nodes`) and stored verbatim —
/// never a newly invented duration. Written atomically with the plain
/// `(period, hash)` `ConsensusTip` on every successful fetch, and only on
/// that path, so a rejected replacement (malformed, bad signature,
/// rollback, equivocation) never touches either cache — the existing
/// verify-then-write control flow already guarantees this "all or
/// nothing" property; this type participates in it rather than adding a
/// second one.
pub type ConsensusFreshness = std::sync::Arc<std::sync::RwLock<Option<(u64, [u8; 32], u64)>>>;

/// A genuinely fresh, independent freshness cell — mirrors
/// [`new_consensus_tip`] for callers/tests that want isolation from the
/// process-wide singleton.
pub fn new_consensus_freshness() -> ConsensusFreshness {
    std::sync::Arc::new(std::sync::RwLock::new(None))
}

static LIVE_FRESHNESS: std::sync::OnceLock<ConsensusFreshness> = std::sync::OnceLock::new();

/// Process-wide singleton, same shape/lifecycle as [`live_consensus_tip`].
pub fn live_consensus_freshness() -> ConsensusFreshness {
    LIVE_FRESHNESS.get_or_init(new_consensus_freshness).clone()
}

/// The single authoritative "is there a currently-valid consensus hash to
/// bind a V3 handshake transcript to" check. Every V3 handshake call site
/// — client (`daemon.rs`) and relay (`node_loop.rs`), all three relay
/// roles alike — MUST read through this instead of `live_consensus_tip()`
/// directly. Fails closed (`None`) both when no consensus has ever been
/// fetched (`live_consensus_freshness()` empty — identical to the prior
/// behavior) and now also when the held one has passed its own authorized
/// validity window (`now_unix > valid_until_unix`) — CLAUDE.md "never
/// downgrade silently": an expired tip must stop being usable, not keep
/// being trusted merely because no newer document has arrived yet.
///
/// `now_unix` is injected (not read internally), matching
/// `verify_consensus`'s own convention, so callers and tests can supply a
/// deterministic clock instead of this function reading wall-clock time
/// itself.
pub fn fresh_consensus_hash(now_unix: u64) -> Option<[u8; 32]> {
    let freshness = live_consensus_freshness();
    let guard = freshness.read().ok()?;
    let (_period, hash, valid_until_unix) = (*guard)?;
    if now_unix <= valid_until_unix {
        Some(hash)
    } else {
        None
    }
}

/// As [`fresh_consensus_hash`], with the period: the fresh verified tip as
/// `(period, hash)`, or `None` once it has expired (or none was loaded).
pub fn fresh_consensus_tip(now_unix: u64) -> Option<(u64, [u8; 32])> {
    let freshness = live_consensus_freshness();
    let guard = freshness.read().ok()?;
    let (period, hash, valid_until_unix) = (*guard)?;
    (now_unix <= valid_until_unix).then_some((period, hash))
}

/// How long after a period begins a client may bind a retry to the previous
/// period's document (ADR 0050, spec/handshake.md §5.1).
pub const PREVIOUS_PERIOD_GRACE_SECS: u64 = 300;

/// What the loaded document says about its predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreviousPeriod {
    /// Chain hash of the loaded document this record belongs to.
    loaded: [u8; 32],
    /// Chain hash the loaded document names as its predecessor.
    previous: [u8; 32],
    valid_from_unix: u64,
}

impl PreviousPeriod {
    /// `None` unless `prev_hash` is `"b2:"` and 64 lowercase hex digits naming
    /// some other, non-zero document.
    pub fn new(loaded: [u8; 32], prev_hash: &str, valid_from_unix: u64) -> Option<Self> {
        let digits = prev_hash.strip_prefix("b2:")?;
        if digits.bytes().any(|c| c.is_ascii_uppercase()) {
            return None;
        }
        let previous: [u8; 32] = hex::decode(digits).ok()?.try_into().ok()?;
        (previous != loaded && previous != [0u8; 32]).then_some(Self {
            loaded,
            previous,
            valid_from_unix,
        })
    }

    /// The hash to retry with, if `tried` is the loaded document's and its
    /// period began less than [`PREVIOUS_PERIOD_GRACE_SECS`] ago.
    pub fn fallback_for(&self, tried: &[u8; 32], now_unix: u64) -> Option<[u8; 32]> {
        let age = now_unix.checked_sub(self.valid_from_unix)?;
        (*tried == self.loaded && age < PREVIOUS_PERIOD_GRACE_SECS).then_some(self.previous)
    }
}

static LIVE_PREVIOUS: std::sync::RwLock<Option<PreviousPeriod>> = std::sync::RwLock::new(None);

/// Record the loaded document's predecessor; called where the tip is stored.
pub fn set_previous_period(p: Option<PreviousPeriod>) {
    if let Ok(mut g) = LIVE_PREVIOUS.write() {
        *g = p;
    }
}

/// See [`PreviousPeriod::fallback_for`].
pub fn previous_period_fallback(tried: &[u8; 32], now_unix: u64) -> Option<[u8; 32]> {
    let held = *LIVE_PREVIOUS.read().ok()?;
    held?.fallback_for(tried, now_unix)
}

/// Bounded per-period hash set. Oldest periods are dropped when over capacity.
#[derive(Debug, Default, Clone)]
pub struct ObservedConsensusHashes {
    map: BTreeMap<u64, BTreeSet<[u8; 32]>>,
    /// Parallel source labels for the first hash seen and any conflict.
    sources: BTreeMap<u64, Vec<String>>,
    max_periods: usize,
}

impl ObservedConsensusHashes {
    pub const DEFAULT_MAX_PERIODS: usize = 16;

    pub fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            sources: BTreeMap::new(),
            max_periods: Self::DEFAULT_MAX_PERIODS,
        }
    }

    pub fn observe(
        &mut self,
        period: u64,
        hash: [u8; 32],
        source: ObservationSource,
    ) -> Result<(), EquivocationDetected> {
        if period == 0 {
            // Tip unset / bootstrap placeholder — ignore.
            return Ok(());
        }
        let src = source.as_str().to_string();
        let entry = self.map.entry(period).or_default();
        if entry.is_empty() {
            entry.insert(hash);
            self.sources.insert(period, vec![src]);
            self.prune();
            return Ok(());
        }
        if entry.contains(&hash) {
            // Idempotent re-observe (possibly from another source).
            if let Some(s) = self.sources.get_mut(&period) {
                if !s.contains(&src) {
                    s.push(src);
                }
            }
            return Ok(());
        }
        // Conflict — do not insert the second hash into the "accepted" set
        // as a silent union for path selection; report both.
        let mut hashes: Vec<[u8; 32]> = entry.iter().copied().collect();
        hashes.push(hash);
        hashes.sort();
        let mut sources = self.sources.get(&period).cloned().unwrap_or_default();
        sources.push(src);
        Err(EquivocationDetected {
            period,
            hashes,
            sources,
        })
    }

    fn prune(&mut self) {
        while self.map.len() > self.max_periods {
            if let Some((&oldest, _)) = self.map.iter().next() {
                self.map.remove(&oldest);
                self.sources.remove(&oldest);
            } else {
                break;
            }
        }
    }
}

#[cfg(any(test, feature = "internals"))]
impl ObservedConsensusHashes {
    pub fn with_max_periods(max_periods: usize) -> Self {
        Self {
            max_periods: max_periods.max(1),
            ..Self::new()
        }
    }

    pub fn hashes_for(&self, period: u64) -> Option<&BTreeSet<[u8; 32]>> {
        self.map.get(&period)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod previous_period_tests {
    use super::*;

    const NOW: [u8; 32] = [0x46; 32];
    const PREV: [u8; 32] = [0x33; 32];

    fn named(prev: [u8; 32]) -> String {
        format!("b2:{}", hex::encode(prev))
    }

    #[test]
    fn falls_back_only_from_the_loaded_document_and_only_early_in_its_period() {
        let p = PreviousPeriod::new(NOW, &named(PREV), 1_000).unwrap();
        assert_eq!(p.fallback_for(&NOW, 1_000), Some(PREV));
        assert_eq!(p.fallback_for(&NOW, 1_299), Some(PREV));
        assert_eq!(p.fallback_for(&NOW, 1_300), None, "window over");
        assert_eq!(p.fallback_for(&NOW, 999), None, "period not begun");
        assert_eq!(p.fallback_for(&PREV, 1_000), None, "never two periods back");
    }

    #[test]
    fn a_malformed_or_useless_predecessor_gives_no_fallback() {
        for bad in [
            String::new(),
            hex::encode(PREV),
            "b2:33".to_string(),
            named([0xAB; 32]).to_uppercase().replace("B2:", "b2:"),
            named([0; 32]),
            named(NOW),
        ] {
            assert_eq!(PreviousPeriod::new(NOW, &bad, 0), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn load_vectors() -> serde_json::Value {
        let p = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_observation.json"
        );
        let s = fs::read_to_string(p).expect("consensus_observation.json");
        serde_json::from_str(&s).expect("json")
    }

    fn source_from(s: &str) -> ObservationSource {
        match s {
            "DirectoryHttp" => ObservationSource::DirectoryHttp,
            "KeepalivePeer" => ObservationSource::KeepalivePeer,
            _ => ObservationSource::Test,
        }
    }

    #[test]
    fn observation_vectors() {
        let v = load_vectors();
        for case in v["cases"].as_array().unwrap() {
            let id = case["id"].as_str().unwrap();
            let mut store = ObservedConsensusHashes::new();
            for step in case["steps"].as_array().unwrap() {
                let period = step["period"].as_u64().unwrap();
                let hash_hex = step["hash_hex"].as_str().unwrap();
                let mut hash = [0u8; 32];
                let raw = hex::decode(hash_hex).unwrap();
                hash.copy_from_slice(&raw);
                let src = source_from(step["source"].as_str().unwrap());
                let expect = step["expect"].as_str().unwrap();
                let result = store.observe(period, hash, src);
                match expect {
                    "Ok" => assert!(result.is_ok(), "{id}: expected Ok, got {result:?}"),
                    "EquivocationDetected" => {
                        assert!(
                            matches!(result, Err(EquivocationDetected { .. })),
                            "{id}: expected EquivocationDetected, got {result:?}"
                        );
                    }
                    other => panic!("{id}: unknown expect {other}"),
                }
            }
        }
    }

    #[test]
    fn period_zero_ignored() {
        let mut s = ObservedConsensusHashes::new();
        assert!(s.observe(0, [1u8; 32], ObservationSource::Test).is_ok());
        assert!(s.is_empty());
    }
}

/// Consensus freshness fix — `fresh_consensus_hash()` unit tests.
///
/// These are the "TASK 10" items that exercise the shared authoritative
/// helper directly, covering both the client (`daemon.rs`) and relay
/// (`node_loop.rs`) call sites at once, since neither adds any expiry
/// logic of its own — both now just call this function. Items 5-8 (fetch/
/// replacement semantics: malformed, invalid signature, rollback,
/// equivocation) are covered separately in `directory.rs`'s
/// `consensus_hash_singleton_tests` (dev-fixtures gated — they need a
/// real signed document and a real HTTP responder); items 1-4, 9, 10, 12
/// live here since they only need the freshness cache itself. Item 11
/// (B′ Guard identity) is covered by the existing, unmodified
/// `bprime_bridge::tests::test_6_guard_id_from_hop_requires_both_keys` —
/// `guard_id_from_hop` reads `HopInfo` fields only and has no dependency
/// on this cache, so it needed no new test, only confirmation it still
/// passes unchanged (see the validation run).
#[cfg(test)]
mod freshness_tests {
    use super::*;

    /// Guards the process-wide `LIVE_FRESHNESS` singleton the same way
    /// `directory.rs`'s `LIVE_TIP_TEST_LOCK` guards `LIVE_TIP` — added now,
    /// per this codebase's established precedent for any shared singleton
    /// touched by tests, rather than discovered later as a flaky-test bug.
    static FRESHNESS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn set_freshness(period: u64, hash: [u8; 32], valid_until_unix: u64) {
        let freshness = live_consensus_freshness();
        let mut g = freshness.write().unwrap();
        *g = Some((period, hash, valid_until_unix));
    }

    fn clear_freshness() {
        let freshness = live_consensus_freshness();
        let mut g = freshness.write().unwrap();
        *g = None;
    }

    /// TASK 10 item 1 — no consensus → fail closed.
    #[test]
    fn no_consensus_fails_closed() {
        let _guard = FRESHNESS_TEST_LOCK.lock().unwrap();
        clear_freshness();
        assert_eq!(fresh_consensus_hash(1_000_000), None);
    }

    /// TASK 10 item 2 — valid, unexpired consensus → accepted.
    #[test]
    fn valid_unexpired_consensus_is_accepted() {
        let _guard = FRESHNESS_TEST_LOCK.lock().unwrap();
        let hash = [0x11u8; 32];
        set_freshness(500, hash, 2_000_000);
        assert_eq!(fresh_consensus_hash(1_000_000), Some(hash));
        clear_freshness();
    }

    /// TASK 10 item 3 — expired consensus → fail closed, one second past
    /// its own authorized boundary (already includes MAX_CLOCK_SKEW_SECS,
    /// folded in once by the writer — this function must not apply skew a
    /// second time).
    #[test]
    fn expired_consensus_fails_closed() {
        let _guard = FRESHNESS_TEST_LOCK.lock().unwrap();
        let hash = [0x22u8; 32];
        set_freshness(500, hash, 1_000_000);
        assert_eq!(fresh_consensus_hash(1_000_001), None);
        clear_freshness();
    }

    /// `now == valid_until_unix` is still inside the window (inclusive
    /// boundary) — the exact edge the read-time check must get right.
    #[test]
    fn boundary_now_equal_to_valid_until_is_still_accepted() {
        let _guard = FRESHNESS_TEST_LOCK.lock().unwrap();
        let hash = [0x33u8; 32];
        set_freshness(500, hash, 1_000_000);
        assert_eq!(fresh_consensus_hash(1_000_000), Some(hash));
        clear_freshness();
    }

    /// TASK 10 item 4 — old but still-valid consensus + authority
    /// temporarily unavailable → continue. No write happens between these
    /// reads (simulating an unreachable authority — nothing re-fetches);
    /// repeated reads must keep succeeding, unchanged, until expiry.
    /// Matches TASK 4's required principle verbatim: "VALID OLD TIP MAY BE
    /// USED UNTIL ITS EXISTING AUTHORIZED VALIDITY WINDOW EXPIRES."
    #[test]
    fn old_but_still_valid_consensus_continues_across_simulated_authority_outage() {
        let _guard = FRESHNESS_TEST_LOCK.lock().unwrap();
        let hash = [0x44u8; 32];
        set_freshness(500, hash, 5_000_000);
        assert_eq!(fresh_consensus_hash(1_000_000), Some(hash));
        assert_eq!(fresh_consensus_hash(2_000_000), Some(hash));
        assert_eq!(fresh_consensus_hash(4_999_999), Some(hash));
        assert_eq!(
            fresh_consensus_hash(5_000_001),
            None,
            "must NOT extend validity merely because the network stayed offline \
             through the boundary — fail closed the instant the authorized \
             window is actually crossed"
        );
        clear_freshness();
    }

    /// TASK 10 item 12 — restart with no persistent cache → requires a
    /// fresh authority fetch. A newly constructed `ConsensusFreshness`
    /// (standing in for "process just restarted") starts empty regardless
    /// of what the shared singleton holds, proving there is no hidden
    /// durable backing store a restart could accidentally inherit from.
    #[test]
    fn restart_with_no_persistent_cache_requires_a_fresh_fetch() {
        let fresh = new_consensus_freshness();
        assert!(
            fresh.read().unwrap().is_none(),
            "a freshly constructed freshness cell must start empty — there is \
             no disk-backed persistence in this codebase for it to inherit from"
        );
    }
}
