//! Release 5 — Decentralized bootstrap: cache + directory.zero + hardcoded fallback.
//!
//! Priority order:
//!   1. ~/.zero_protocol/bootstrap.cache  (if < 24 hours old)
//!   2. directory.zero DHT lookup         (if DHT got peers from step 1)
#![allow(dead_code)]
//!   3. Hardcoded seeds from config       (last resort)

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

// ── Constants ─────────────────────────────────────────────────────────────────

/// Bootstrap cache TTL: 24 hours.
const CACHE_TTL_SECS: u64 = 86_400;
/// Maximum peers kept in cache (LRU rotation).
const CACHE_MAX_PEERS: usize = 100;

// ── DirectoryMetrics ──────────────────────────────────────────────────────────

/// Atomically-updated counters for directory operations.
/// Exposed via `zero directory status`.
pub struct DirectoryMetrics {
    pub bootstrap_success: AtomicU64,
    pub bootstrap_failure: AtomicU64,
    pub guard_discovered: AtomicU64,
    pub mix_discovered: AtomicU64,
    pub exit_discovered: AtomicU64,
    pub cache_hit: AtomicU64,
    pub cache_miss: AtomicU64,
}

impl DirectoryMetrics {
    pub fn new() -> Self {
        Self {
            bootstrap_success: AtomicU64::new(0),
            bootstrap_failure: AtomicU64::new(0),
            guard_discovered: AtomicU64::new(0),
            mix_discovered: AtomicU64::new(0),
            exit_discovered: AtomicU64::new(0),
            cache_hit: AtomicU64::new(0),
            cache_miss: AtomicU64::new(0),
        }
    }

    pub fn print(&self) {
        println!(
            "Bootstrap success:  {}",
            self.bootstrap_success.load(Ordering::Relaxed)
        );
        println!(
            "Bootstrap failure:  {}",
            self.bootstrap_failure.load(Ordering::Relaxed)
        );
        println!(
            "Guards discovered:  {}",
            self.guard_discovered.load(Ordering::Relaxed)
        );
        println!(
            "Mixes discovered:   {}",
            self.mix_discovered.load(Ordering::Relaxed)
        );
        println!(
            "Exits discovered:   {}",
            self.exit_discovered.load(Ordering::Relaxed)
        );
        println!(
            "Cache hits:         {}",
            self.cache_hit.load(Ordering::Relaxed)
        );
        println!(
            "Cache misses:       {}",
            self.cache_miss.load(Ordering::Relaxed)
        );
    }
}

impl Default for DirectoryMetrics {
    fn default() -> Self {
        Self::new()
    }
}

// ── BootstrapSource ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapSource {
    /// Loaded from ~/.zero_protocol/bootstrap.cache (< 24h old).
    Cache,
    /// Resolved directory.zero via DHT.
    DirectoryZero,
    /// Bootstrap registry (~/.zero_protocol/bootstrap.toml). R16A: runtime-wired.
    Registry,
    /// Last resort: config.rs hardcoded constants.
    Hardcoded,
}

impl std::fmt::Display for BootstrapSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootstrapSource::Cache => write!(f, "cache"),
            BootstrapSource::DirectoryZero => write!(f, "directory.zero"),
            BootstrapSource::Registry => write!(f, "registry"),
            BootstrapSource::Hardcoded => write!(f, "hardcoded"),
        }
    }
}

// ── BootstrapResult ───────────────────────────────────────────────────────────

pub struct BootstrapResult {
    /// IP:port strings that were actually used for bootstrapping.
    pub seeds_used: Vec<String>,
    /// Which source provided the seeds.
    pub source: BootstrapSource,
    /// Number of DHT peers in routing table after bootstrap.
    pub peer_count: usize,
}

// ── CachedPeer / BootstrapCache ───────────────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct CachedPeer {
    pub address: String,
    pub last_seen: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default)]
pub struct BootstrapCache {
    pub entries: Vec<CachedPeer>,
}

impl BootstrapCache {
    /// Load from ~/.zero_protocol/bootstrap.cache.
    pub fn load() -> Self {
        let data = match std::fs::read_to_string(cache_path()) {
            Ok(d) => d,
            Err(_) => return Self::default(),
        };
        serde_json::from_str(&data).unwrap_or_default()
    }

    /// Save to ~/.zero_protocol/bootstrap.cache.
    pub fn save(&self) {
        let path = cache_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }

    /// True if the cache has no fresh entries (all older than 24h or empty).
    pub fn is_stale(&self) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let now = unix_now();
        self.entries
            .iter()
            .all(|e| now.saturating_sub(e.last_seen) >= CACHE_TTL_SECS)
    }

    /// Return addresses of fresh (< 24h old) cached peers.
    pub fn peer_addresses(&self) -> Vec<String> {
        let now = unix_now();
        self.entries
            .iter()
            .filter(|e| now.saturating_sub(e.last_seen) < CACHE_TTL_SECS)
            .map(|e| e.address.clone())
            .collect()
    }

    /// Merge new peer list into cache; drop LRU over CACHE_MAX_PEERS.
    pub fn update(&mut self, peers: &[String]) {
        let now = unix_now();
        for addr in peers {
            if let Some(existing) = self.entries.iter_mut().find(|e| &e.address == addr) {
                existing.last_seen = now;
            } else {
                self.entries.push(CachedPeer {
                    address: addr.clone(),
                    last_seen: now,
                });
            }
        }
        self.entries.sort_by_key(|b| std::cmp::Reverse(b.last_seen));
        self.entries.truncate(CACHE_MAX_PEERS);
    }
}

fn cache_path() -> std::path::PathBuf {
    let mut p = dirs_next::home_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    p.push(".zero_protocol");
    p.push("bootstrap.cache");
    p
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ── bootstrap_network ─────────────────────────────────────────────────────────

/// Bootstrap the DHT using the priority cascade:
///   1. ~/.zero_protocol/bootstrap.cache     (if fresh)
///   2. ~/.zero_protocol/bootstrap.toml      (BootstrapRegistry — R16A: runtime-wired)
///   3. directory.zero DHT lookup            (after tier 1 or 2 gets MIN_NODES)
///   4. Hardcoded seeds from config          (last resort)
///
/// Updates bootstrap cache, registry health, and PeerHealthTracker after each attempt.
pub async fn bootstrap_network(
    dht: &Arc<crate::dht::DhtNode>,
    config: &crate::config::ZeroConfig,
    metrics: &DirectoryMetrics,
) -> BootstrapResult {
    let mut cache = BootstrapCache::load();
    let cache_peers = cache.peer_addresses();

    // G1: load operator-configured registry; G2: load tracker for health persistence
    let mut registry = crate::bootstrap_registry::BootstrapRegistry::load();
    let mut tracker = PeerHealthTracker::load();

    // ── Tier 0: BETA-4 DHT-first — healthy tracked peers (subsequent startups) ─
    // On first startup the tracker is empty; this tier is a no-op and we fall through
    // to the cache/registry/seed tiers. On restart, healthy peers from the previous
    // session are tried first — they are DHT-discovered, not static seeds.
    if !tracker.is_first_startup() {
        let tracked = tracker.prioritized_addresses();
        if !tracked.is_empty() {
            eprintln!(
                "[bootstrap] DHT-first: {} tracked peers (healthy-first)",
                tracked.len()
            );
            let found = dht.bootstrap(&tracked).await;
            eprintln!("[bootstrap] DHT-first bootstrap: {} peers", found);
            mark_batch_health(&mut tracker, &tracked, found >= crate::dht::MIN_NODES);
            if found >= crate::dht::MIN_NODES {
                let all_peers = collect_peer_addresses(dht).await;
                let peer_count = all_peers.len();
                cache.update(&all_peers);
                cache.save();
                tracker.save();
                metrics.bootstrap_success.fetch_add(1, Ordering::Relaxed);
                metrics.cache_hit.fetch_add(1, Ordering::Relaxed);
                return BootstrapResult {
                    seeds_used: tracked,
                    source: BootstrapSource::Cache,
                    peer_count,
                };
            }
            eprintln!(
                "[bootstrap] DHT-first yielded {} peers — trying cache",
                found
            );
        }
    }

    // ── Tier 1: fresh bootstrap cache ────────────────────────────────────────
    if !cache_peers.is_empty() {
        metrics.cache_hit.fetch_add(1, Ordering::Relaxed);
        eprintln!("[bootstrap] cache HIT: {} peers", cache_peers.len());

        let found = dht.bootstrap(&cache_peers).await;
        eprintln!("[bootstrap] cache bootstrap: {} DHT peers", found);

        // G2: record outcome in PeerHealthTracker
        mark_batch_health(&mut tracker, &cache_peers, found >= crate::dht::MIN_NODES);

        if found >= crate::dht::MIN_NODES {
            // G1+G2: mark registry nodes healthy when cache succeeds
            for addr in &cache_peers {
                registry.mark_healthy(addr);
            }

            let dir_peers = resolve_directory_zero(dht).await;
            if !dir_peers.is_empty() {
                let extra = dht.bootstrap(&dir_peers).await;
                eprintln!("[bootstrap] directory.zero supplement: {} peers", extra);
            }

            let all_peers = collect_peer_addresses(dht).await;
            let peer_count = all_peers.len();
            cache.update(&all_peers);
            cache.save();
            let _ = registry.save();
            tracker.save();

            metrics.bootstrap_success.fetch_add(1, Ordering::Relaxed);
            return BootstrapResult {
                seeds_used: cache_peers,
                source: BootstrapSource::Cache,
                peer_count,
            };
        }
        eprintln!(
            "[bootstrap] cache yielded only {} peers (need {}) — trying bootstrap registry",
            found,
            crate::dht::MIN_NODES
        );
    } else {
        metrics.cache_miss.fetch_add(1, Ordering::Relaxed);
        eprintln!("[bootstrap] cache MISS — trying bootstrap registry");
    }

    // ── Tier 2: BootstrapRegistry (G1 — bootstrap.toml) ──────────────────────
    {
        let registry_addrs = registry.all_addresses();
        if !registry_addrs.is_empty() {
            eprintln!(
                "[bootstrap] registry: {} addresses (healthy primaries first)",
                registry_addrs.len()
            );
            let found = dht.bootstrap(&registry_addrs).await;
            eprintln!("[bootstrap] registry bootstrap: {} DHT peers", found);

            // G2: update health tracker from registry bootstrap outcome
            mark_batch_health(
                &mut tracker,
                &registry_addrs,
                found >= crate::dht::MIN_NODES,
            );
            if found >= crate::dht::MIN_NODES {
                for addr in &registry_addrs {
                    registry.mark_healthy(addr);
                }
            } else {
                for addr in &registry_addrs {
                    registry.mark_failed(addr);
                }
            }

            if found >= crate::dht::MIN_NODES {
                let dir_peers = resolve_directory_zero(dht).await;
                if !dir_peers.is_empty() {
                    let extra = dht.bootstrap(&dir_peers).await;
                    eprintln!("[bootstrap] directory.zero supplement: {} peers", extra);
                }

                let all_peers = collect_peer_addresses(dht).await;
                let peer_count = all_peers.len();
                cache.update(&all_peers);
                cache.save();
                let _ = registry.save();
                tracker.save();

                metrics.bootstrap_success.fetch_add(1, Ordering::Relaxed);
                return BootstrapResult {
                    seeds_used: registry_addrs,
                    source: BootstrapSource::Registry,
                    peer_count,
                };
            }
            eprintln!(
                "[bootstrap] registry yielded only {} peers (need {}) — hardcoded fallback",
                found,
                crate::dht::MIN_NODES
            );
        }
    }

    // ── Tier 3: hardcoded seeds (last resort) ─────────────────────────────────
    let hardcoded = config.seed_addresses();
    eprintln!("[bootstrap] hardcoded fallback: {} seeds", hardcoded.len());
    let found = dht.bootstrap(&hardcoded).await;
    eprintln!("[bootstrap] hardcoded bootstrap: {} DHT peers", found);

    // G2: update health from hardcoded bootstrap
    mark_batch_health(&mut tracker, &hardcoded, found > 0);
    if found > 0 {
        for addr in &hardcoded {
            registry.mark_healthy(addr);
        }
    } else {
        for addr in &hardcoded {
            registry.mark_failed(addr);
        }
    }

    if found >= crate::dht::MIN_NODES {
        let dir_peers = resolve_directory_zero(dht).await;
        if !dir_peers.is_empty() {
            let extra = dht.bootstrap(&dir_peers).await;
            eprintln!("[bootstrap] directory.zero supplement: {} peers", extra);
        }
    }

    let all_peers = collect_peer_addresses(dht).await;
    let peer_count = all_peers.len();
    cache.update(&all_peers);
    cache.save();
    let _ = registry.save();
    tracker.save();

    if peer_count >= crate::dht::MIN_NODES {
        metrics.bootstrap_success.fetch_add(1, Ordering::Relaxed);
    } else {
        metrics.bootstrap_failure.fetch_add(1, Ordering::Relaxed);
    }

    BootstrapResult {
        seeds_used: hardcoded,
        source: BootstrapSource::Hardcoded,
        peer_count,
    }
}

/// Resolve `directory.zero` from the DHT and return peer addresses.
async fn resolve_directory_zero(dht: &Arc<crate::dht::DhtNode>) -> Vec<String> {
    use crate::zero_dns::{dht_key_for_domain, ZeroDnsType};
    let key = dht_key_for_domain("directory.zero");
    let records = dht.iterative_find_value(key).await;
    records
        .iter()
        .filter(|r| r.record_type == ZeroDnsType::NodeAd)
        .filter_map(crate::node_ads::NodeAd::from_dns_record)
        .filter(|ad| ad.verify() && !ad.is_expired())
        .map(|ad| ad.address.clone())
        .collect()
}

async fn collect_peer_addresses(dht: &Arc<crate::dht::DhtNode>) -> Vec<String> {
    dht.known_peers()
        .await
        .into_iter()
        .map(|d| d.address)
        .collect()
}

// ── PeerDiscoveryConfig / PeerHealthTracker ───────────────────────────────────

/// Configuration for background peer discovery and health tracking.
#[derive(Debug, Clone)]
pub struct PeerDiscoveryConfig {
    /// How often (seconds) to refresh the peer list from the bootstrap registry.
    pub refresh_interval_secs: u64,
    /// How often (seconds) to evict peers not seen for this long.
    pub eviction_timeout_secs: u64,
    /// Max peers to track.
    pub max_peers: usize,
}

impl Default for PeerDiscoveryConfig {
    fn default() -> Self {
        Self {
            refresh_interval_secs: 300,
            eviction_timeout_secs: 86_400,
            max_peers: CACHE_MAX_PEERS,
        }
    }
}

/// Tracks liveness state of known peers.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PeerHealth {
    pub address: String,
    pub last_seen: u64,
    pub consecutive_failures: u32,
    pub healthy: bool,
}

/// Manages the health state of known bootstrap peers.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PeerHealthTracker {
    pub peers: Vec<PeerHealth>,
}

impl PeerHealthTracker {
    /// Record a successful contact with a peer.
    pub fn mark_healthy(&mut self, addr: &str) {
        let now = unix_now();
        if let Some(p) = self.peers.iter_mut().find(|p| p.address == addr) {
            p.last_seen = now;
            p.consecutive_failures = 0;
            p.healthy = true;
        } else {
            self.peers.push(PeerHealth {
                address: addr.to_string(),
                last_seen: now,
                consecutive_failures: 0,
                healthy: true,
            });
        }
    }

    /// Record a failure contacting a peer; after 3 failures mark unhealthy.
    pub fn mark_failed(&mut self, addr: &str) {
        let now = unix_now();
        if let Some(p) = self.peers.iter_mut().find(|p| p.address == addr) {
            p.consecutive_failures += 1;
            p.last_seen = now;
            if p.consecutive_failures >= 3 {
                p.healthy = false;
            }
        } else {
            self.peers.push(PeerHealth {
                address: addr.to_string(),
                last_seen: now,
                consecutive_failures: 1,
                healthy: true,
            });
        }
    }

    /// Remove peers not seen for longer than `eviction_timeout_secs`.
    pub fn evict_stale(&mut self, eviction_timeout_secs: u64) {
        let now = unix_now();
        self.peers
            .retain(|p| now.saturating_sub(p.last_seen) < eviction_timeout_secs);
    }

    /// Return addresses of all healthy peers.
    pub fn healthy_peers(&self) -> Vec<String> {
        self.peers
            .iter()
            .filter(|p| p.healthy)
            .map(|p| p.address.clone())
            .collect()
    }

    /// Return all peer addresses in priority order for bootstrap:
    /// healthy peers (sorted by most-recently-seen first), then unhealthy peers.
    ///
    /// BETA-4: DHT-first bootstrap — healthy known peers are tried before seeds.
    pub fn prioritized_addresses(&self) -> Vec<String> {
        let mut healthy: Vec<&PeerHealth> = self.peers.iter().filter(|p| p.healthy).collect();
        let mut unhealthy: Vec<&PeerHealth> = self.peers.iter().filter(|p| !p.healthy).collect();
        healthy.sort_by_key(|b| std::cmp::Reverse(b.last_seen));
        unhealthy.sort_by_key(|b| std::cmp::Reverse(b.last_seen));
        healthy
            .into_iter()
            .chain(unhealthy)
            .map(|p| p.address.clone())
            .collect()
    }

    /// True if no peers have been tracked yet (first startup).
    pub fn is_first_startup(&self) -> bool {
        self.peers.is_empty()
    }

    /// Load from `~/.zero_protocol/peer_health.json`. Returns empty tracker on error.
    pub fn load() -> Self {
        let path = peer_health_path();
        if let Ok(data) = std::fs::read_to_string(&path) {
            if let Ok(tracker) = serde_json::from_str::<PeerHealthTracker>(&data) {
                return tracker;
            }
        }
        Self::default()
    }

    /// Persist to `~/.zero_protocol/peer_health.json`.
    pub fn save(&self) {
        let path = peer_health_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

/// Mark all addresses in a batch as healthy or failed.
///
/// Called after each `dht.bootstrap()` call to persist the aggregate outcome.
pub fn mark_batch_health(tracker: &mut PeerHealthTracker, addrs: &[String], healthy: bool) {
    for addr in addrs {
        if healthy {
            tracker.mark_healthy(addr);
        } else {
            tracker.mark_failed(addr);
        }
    }
}

fn peer_health_path() -> std::path::PathBuf {
    dirs_next::home_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join(".zero_protocol")
        .join("peer_health.json")
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cache_with_entries(n: usize, age_secs: u64) -> BootstrapCache {
        let now = unix_now();
        let entries = (0..n)
            .map(|i| CachedPeer {
                address: format!("10.0.0.{}:9001", i + 1),
                last_seen: now.saturating_sub(age_secs),
            })
            .collect();
        BootstrapCache { entries }
    }

    #[test]
    fn fresh_cache_not_stale() {
        let cache = make_cache_with_entries(3, 100);
        assert!(!cache.is_stale());
    }

    #[test]
    fn old_cache_is_stale() {
        let cache = make_cache_with_entries(3, CACHE_TTL_SECS + 1);
        assert!(cache.is_stale());
    }

    #[test]
    fn empty_cache_is_stale() {
        let cache = BootstrapCache::default();
        assert!(cache.is_stale());
    }

    #[test]
    fn peer_addresses_filters_stale() {
        let now = unix_now();
        let cache = BootstrapCache {
            entries: vec![
                CachedPeer {
                    address: "1.2.3.4:9001".into(),
                    last_seen: now - 100,
                }, // fresh
                CachedPeer {
                    address: "5.6.7.8:9002".into(),
                    last_seen: now - CACHE_TTL_SECS - 1,
                }, // stale
            ],
        };
        let addrs = cache.peer_addresses();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0], "1.2.3.4:9001");
    }

    #[test]
    fn update_adds_new_peers() {
        let mut cache = BootstrapCache::default();
        cache.update(&["1.2.3.4:9001".to_string(), "5.6.7.8:9002".to_string()]);
        assert_eq!(cache.entries.len(), 2);
    }

    #[test]
    fn update_refreshes_existing_peer() {
        let now = unix_now();
        let mut cache = BootstrapCache {
            entries: vec![CachedPeer {
                address: "1.2.3.4:9001".into(),
                last_seen: now - 1000,
            }],
        };
        cache.update(&["1.2.3.4:9001".to_string()]);
        assert_eq!(cache.entries.len(), 1);
        // last_seen should be refreshed to approximately now
        assert!(cache.entries[0].last_seen > now - 5);
    }

    #[test]
    fn update_caps_at_max_peers() {
        let mut cache = BootstrapCache::default();
        let peers: Vec<String> = (0..=CACHE_MAX_PEERS)
            .map(|i| format!("10.0.{}.{}:9001", i / 256, i % 256))
            .collect();
        cache.update(&peers);
        assert_eq!(cache.entries.len(), CACHE_MAX_PEERS);
    }

    #[test]
    fn bootstrap_source_display() {
        assert_eq!(BootstrapSource::Cache.to_string(), "cache");
        assert_eq!(BootstrapSource::DirectoryZero.to_string(), "directory.zero");
        assert_eq!(BootstrapSource::Hardcoded.to_string(), "hardcoded");
    }

    #[test]
    fn cache_round_trip_json() {
        let mut cache = BootstrapCache::default();
        cache.update(&["1.2.3.4:9001".to_string(), "5.6.7.8:9002".to_string()]);
        let json = serde_json::to_string_pretty(&cache).unwrap();
        let loaded: BootstrapCache = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.entries.len(), 2);
        assert_eq!(loaded.entries[0].address, cache.entries[0].address);
    }

    #[test]
    fn metrics_counters_increment() {
        let m = DirectoryMetrics::new();
        m.bootstrap_success.fetch_add(1, Ordering::Relaxed);
        m.cache_hit.fetch_add(1, Ordering::Relaxed);
        assert_eq!(m.bootstrap_success.load(Ordering::Relaxed), 1);
        assert_eq!(m.cache_hit.load(Ordering::Relaxed), 1);
        assert_eq!(m.bootstrap_failure.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn metrics_default_all_zero() {
        let m = DirectoryMetrics::default();
        assert_eq!(m.bootstrap_success.load(Ordering::Relaxed), 0);
        assert_eq!(m.guard_discovered.load(Ordering::Relaxed), 0);
        assert_eq!(m.exit_discovered.load(Ordering::Relaxed), 0);
    }
}
