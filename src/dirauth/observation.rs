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
    /// Test / vector harness.
    Test,
}

impl ObservationSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectoryHttp => "DirectoryHttp",
            Self::KeepalivePeer => "KeepalivePeer",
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

    pub fn with_max_periods(max_periods: usize) -> Self {
        Self {
            max_periods: max_periods.max(1),
            ..Self::new()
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

    pub fn hashes_for(&self, period: u64) -> Option<&BTreeSet<[u8; 32]>> {
        self.map.get(&period)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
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
        assert!(s
            .observe(0, [1u8; 32], ObservationSource::Test)
            .is_ok());
        assert!(s.is_empty());
    }
}
