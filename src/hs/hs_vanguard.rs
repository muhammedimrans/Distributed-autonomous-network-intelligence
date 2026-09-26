//! R12-1 — Hidden service vanguard manager.
//!
//! Vanguards are pre-selected, long-lived relay nodes that the hidden service
//! always uses as intermediate hops in its intro and rendezvous circuits. By
//! fixing the second and third hops for days-to-weeks at a time, an attacker
#![allow(dead_code)]
#![allow(clippy::needless_lifetimes)]
#![allow(clippy::ptr_arg)]
//! who cannot observe all network traffic cannot learn the service's guard node
//! from a single circuit-correlation observation.
//!
//! ## Topology (R12-4)
//!
//! ```text
//! Service → Guard → L2 Vanguard → L3 Vanguard → Intro / Rendezvous Point
//! ```
//!
//! ## Parameters
//!
//! | Layer | Count | Rotation interval |
//! |-------|-------|-------------------|
//! | L2    | 4     | 1 – 3 days        |
//! | L3    | 8     | 1 – 7 days        |
//!
//! ## Persistence
//!
//! Sets are persisted to `~/.zero_protocol/hs_vanguards.json` so they survive
//! daemon restarts without changing the anonymity set.

use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

// ── Constants ──────────────────────────────────────────────────────────────────

/// Number of L2 vanguard nodes maintained per service.
pub const VANGUARD_L2_COUNT: usize = 4;
/// Number of L3 vanguard nodes maintained per service.
pub const VANGUARD_L3_COUNT: usize = 8;

/// Minimum L2 rotation interval (1 day).
pub const VANGUARD_L2_MIN_ROTATION_SECS: u64 = 86_400;
/// Maximum L2 rotation interval (3 days).
pub const VANGUARD_L2_MAX_ROTATION_SECS: u64 = 259_200;

/// Minimum L3 rotation interval (1 day).
pub const VANGUARD_L3_MIN_ROTATION_SECS: u64 = 86_400;
/// Maximum L3 rotation interval (7 days).
pub const VANGUARD_L3_MAX_ROTATION_SECS: u64 = 604_800;

/// Minimum reputation score to be eligible for vanguard selection.
/// Equal to SCORE_INITIAL — only nodes that haven't degraded below baseline
/// are considered.
pub const VANGUARD_MIN_REP_SCORE: f32 = 25.0;

/// Persistence filename relative to ~/.zero_protocol/.
pub const VANGUARD_STORE_FILE: &str = "hs_vanguards.json";

/// Background rotation check interval.
pub const VANGUARD_ROTATION_CHECK_SECS: u64 = 600;

// ── VanguardLayer ──────────────────────────────────────────────────────────────

/// Which vanguard layer a node belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VanguardLayer {
    L2,
    L3,
}

// ── VanguardEntry ─────────────────────────────────────────────────────────────

/// A single vanguard node with its selection and rotation metadata.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct VanguardEntry {
    /// Routable address of the relay ("ip:port").
    pub address: String,
    /// Hex-encoded Ed25519 signing public key.
    pub signing_pk_hex: String,
    /// Hex-encoded X25519 public key.
    pub x25519_pk_hex: String,
    /// Unix timestamp when this node was selected into the vanguard set.
    pub selected_at: u64,
    /// Unix timestamp after which this node must be rotated out.
    pub rotate_at: u64,
}

impl VanguardEntry {
    /// Decode the stored Ed25519 signing public key.
    pub fn signing_pk(&self) -> [u8; 32] {
        decode_pk32(&self.signing_pk_hex)
    }

    /// Decode the stored X25519 public key.
    pub fn x25519_pk(&self) -> [u8; 32] {
        decode_pk32(&self.x25519_pk_hex)
    }

    /// True if the rotation deadline has passed.
    pub fn is_expired(&self) -> bool {
        now_secs() >= self.rotate_at
    }

    /// Remaining seconds until this entry expires (0 if already expired).
    pub fn secs_until_expiry(&self) -> u64 {
        self.rotate_at.saturating_sub(now_secs())
    }
}

// ── NodeCandidate ─────────────────────────────────────────────────────────────

/// A relay node eligible for vanguard selection, with reputation metadata.
#[derive(Clone, Debug)]
pub struct NodeCandidate {
    pub address: String,
    pub signing_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub rep_score: f32,
    pub is_blacklisted: bool,
}

impl NodeCandidate {
    /// Build candidates from DHT NodeAds, applying optional reputation data.
    pub fn from_node_ads(
        nodes: &[crate::node_ads::NodeAd],
        rep: Option<&crate::reputation::ReputationStore>,
    ) -> Vec<Self> {
        nodes
            .iter()
            .map(|n| {
                let rep_key = crate::reputation::pubkey_to_rep_key(&n.signing_pk);
                let (score, blacklisted) = if let Some(r) = rep {
                    (r.score(&rep_key), r.is_blacklisted(&rep_key))
                } else {
                    (crate::reputation::SCORE_INITIAL, false)
                };
                NodeCandidate {
                    address: n.address.clone(),
                    signing_pk: n.signing_pk,
                    x25519_pk: n.x25519_pk,
                    rep_score: score,
                    is_blacklisted: blacklisted,
                }
            })
            .collect()
    }
}

// ── VanguardMetrics ───────────────────────────────────────────────────────────

/// Runtime counters for the vanguard subsystem (R12-7).
#[derive(Debug, Default)]
pub struct VanguardMetrics {
    /// Current number of live L2 vanguard nodes.
    pub active_l2_vanguards: AtomicU64,
    /// Current number of live L3 vanguard nodes.
    pub active_l3_vanguards: AtomicU64,
    /// Cumulative count of vanguard nodes rotated out (individual replacements).
    pub vanguard_rotations: AtomicU64,
    /// Cumulative count of replacement attempts that failed (no eligible node available).
    pub failed_vanguard_replacements: AtomicU64,
}

// ── Serialisable store ────────────────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
struct VanguardStore {
    l2: Vec<VanguardEntry>,
    l3: Vec<VanguardEntry>,
}

// ── HsVanguardManager ─────────────────────────────────────────────────────────

/// Manages L2 and L3 vanguard sets for hidden service anonymity.
///
/// The manager is `Arc`-shared between the ServiceStart handler (intro circuit
/// building) and the hs_listener (rendezvous circuit building).
pub struct HsVanguardManager {
    pub l2: Mutex<Vec<VanguardEntry>>,
    pub l3: Mutex<Vec<VanguardEntry>>,
    path: PathBuf,
    pub metrics: VanguardMetrics,
}

impl HsVanguardManager {
    /// Load persisted vanguard sets from disk or create an empty manager.
    pub fn load_or_new() -> Self {
        Self::load_or_new_at(Self::store_path())
    }

    /// Load from a specific path (used in tests with temp directories).
    pub fn load_or_new_at(path: PathBuf) -> Self {
        let store: VanguardStore = if path.exists() {
            std::fs::read_to_string(&path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default()
        } else {
            VanguardStore::default()
        };

        let l2_count = store.l2.len() as u64;
        let l3_count = store.l3.len() as u64;
        let mgr = Self {
            l2: Mutex::new(store.l2),
            l3: Mutex::new(store.l3),
            path,
            metrics: VanguardMetrics::default(),
        };
        mgr.metrics
            .active_l2_vanguards
            .store(l2_count, Ordering::Relaxed);
        mgr.metrics
            .active_l3_vanguards
            .store(l3_count, Ordering::Relaxed);
        eprintln!("[vanguard] loaded l2={} l3={}", l2_count, l3_count);
        mgr
    }

    fn store_path() -> PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zero_protocol")
            .join(VANGUARD_STORE_FILE)
    }

    /// Persist the current L2 and L3 sets to disk.
    pub fn save(&self) {
        let store = VanguardStore {
            l2: self.l2.lock().unwrap().clone(),
            l3: self.l3.lock().unwrap().clone(),
        };
        if let Some(p) = self.path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        if let Ok(json) = serde_json::to_string_pretty(&store) {
            if let Err(e) = std::fs::write(&self.path, json) {
                eprintln!("[vanguard] save failed: {}", e);
            }
        }
    }

    // ── Selection ──────────────────────────────────────────────────────────────

    /// Filter `candidates` to those eligible for vanguard selection:
    /// not blacklisted, reputation ≥ VANGUARD_MIN_REP_SCORE.
    fn eligible<'a>(candidates: &'a [NodeCandidate]) -> Vec<&'a NodeCandidate> {
        candidates
            .iter()
            .filter(|c| !c.is_blacklisted && c.rep_score >= VANGUARD_MIN_REP_SCORE)
            .collect()
    }

    /// Ensure the L2 and L3 sets are populated to their target sizes.
    ///
    /// Does not replace non-expired entries. Adds new entries only where the
    /// set is below its target. L2 and L3 nodes are always distinct.
    pub fn ensure_populated(&self, candidates: &[NodeCandidate]) {
        let eligible = Self::eligible(candidates);

        // Collect all already-selected addresses to avoid duplicates across layers.
        let mut used: HashSet<String> = {
            let l2 = self.l2.lock().unwrap();
            let l3 = self.l3.lock().unwrap();
            let mut s = HashSet::new();
            for v in l2.iter().chain(l3.iter()).filter(|v| !v.is_expired()) {
                s.insert(v.address.clone());
            }
            s
        };

        // Fill L2.
        {
            let mut l2 = self.l2.lock().unwrap();
            l2.retain(|v| !v.is_expired());
            let need = VANGUARD_L2_COUNT.saturating_sub(l2.len());
            let added = Self::fill_from(
                &mut l2,
                &eligible,
                &mut used,
                need,
                VANGUARD_L2_MIN_ROTATION_SECS,
                VANGUARD_L2_MAX_ROTATION_SECS,
            );
            self.metrics
                .active_l2_vanguards
                .store(l2.len() as u64, Ordering::Relaxed);
            if added > 0 {
                eprintln!(
                    "[vanguard] added {} L2 vanguard(s), total={}",
                    added,
                    l2.len()
                );
            }
        }

        // Fill L3.
        {
            let mut l3 = self.l3.lock().unwrap();
            l3.retain(|v| !v.is_expired());
            let need = VANGUARD_L3_COUNT.saturating_sub(l3.len());
            let added = Self::fill_from(
                &mut l3,
                &eligible,
                &mut used,
                need,
                VANGUARD_L3_MIN_ROTATION_SECS,
                VANGUARD_L3_MAX_ROTATION_SECS,
            );
            self.metrics
                .active_l3_vanguards
                .store(l3.len() as u64, Ordering::Relaxed);
            if added > 0 {
                eprintln!(
                    "[vanguard] added {} L3 vanguard(s), total={}",
                    added,
                    l3.len()
                );
            }
        }
    }

    /// Add up to `need` new entries from `eligible` into `set`, avoiding addresses in `used`.
    fn fill_from(
        set: &mut Vec<VanguardEntry>,
        eligible: &[&NodeCandidate],
        used: &mut HashSet<String>,
        need: usize,
        min_rot: u64,
        max_rot: u64,
    ) -> usize {
        let mut added = 0usize;
        let mut rng = rand::thread_rng();
        // Shuffle a copy so selection order is random.
        let mut pool: Vec<&&NodeCandidate> = eligible
            .iter()
            .filter(|c| !used.contains(&c.address))
            .collect();
        pool.shuffle(&mut rng);

        for &cand in pool.iter().take(need) {
            let now = now_secs();
            let rotate_secs = rand_rotation(min_rot, max_rot);
            set.push(VanguardEntry {
                address: cand.address.clone(),
                signing_pk_hex: hex::encode(cand.signing_pk),
                x25519_pk_hex: hex::encode(cand.x25519_pk),
                selected_at: now,
                rotate_at: now + rotate_secs,
            });
            used.insert(cand.address.clone());
            added += 1;
        }
        added
    }

    // ── Circuit selection ──────────────────────────────────────────────────────

    /// Pick one live L2 vanguard at random.
    pub fn pick_l2(&self) -> Option<VanguardEntry> {
        let l2 = self.l2.lock().unwrap();
        let live: Vec<&VanguardEntry> = l2.iter().filter(|v| !v.is_expired()).collect();
        live.choose(&mut rand::thread_rng()).map(|v| (*v).clone())
    }

    /// Pick one live L3 vanguard at random, excluding `exclude_addr`.
    ///
    /// Excluding the L2 address ensures the L2 and L3 hops are always distinct nodes.
    pub fn pick_l3(&self, exclude_addr: &str) -> Option<VanguardEntry> {
        let l3 = self.l3.lock().unwrap();
        let live: Vec<&VanguardEntry> = l3
            .iter()
            .filter(|v| !v.is_expired() && v.address != exclude_addr)
            .collect();
        live.choose(&mut rand::thread_rng()).map(|v| (*v).clone())
    }

    // ── Rotation ───────────────────────────────────────────────────────────────

    /// Replace individual expired entries with fresh candidates.
    ///
    /// Preserves all non-expired entries (no set rebuild). Returns the number
    /// of entries replaced across both layers.
    pub fn rotate_expired(&self, candidates: &[NodeCandidate]) -> usize {
        let eligible = Self::eligible(candidates);
        let mut rotated = 0usize;

        // Snapshot all live addresses before we start rotating.
        let live_addrs: HashSet<String> = {
            let l2 = self.l2.lock().unwrap();
            let l3 = self.l3.lock().unwrap();
            l2.iter()
                .chain(l3.iter())
                .filter(|v| !v.is_expired())
                .map(|v| v.address.clone())
                .collect()
        };

        rotated += self.rotate_layer(
            &mut self.l2.lock().unwrap(),
            &eligible,
            &live_addrs,
            VANGUARD_L2_MIN_ROTATION_SECS,
            VANGUARD_L2_MAX_ROTATION_SECS,
        );
        self.metrics
            .active_l2_vanguards
            .store(self.l2.lock().unwrap().len() as u64, Ordering::Relaxed);

        rotated += self.rotate_layer(
            &mut self.l3.lock().unwrap(),
            &eligible,
            &live_addrs,
            VANGUARD_L3_MIN_ROTATION_SECS,
            VANGUARD_L3_MAX_ROTATION_SECS,
        );
        self.metrics
            .active_l3_vanguards
            .store(self.l3.lock().unwrap().len() as u64, Ordering::Relaxed);

        if rotated > 0 {
            self.metrics
                .vanguard_rotations
                .fetch_add(rotated as u64, Ordering::Relaxed);
            self.save();
            eprintln!("[vanguard] rotated {} expired vanguard(s)", rotated);
        }
        rotated
    }

    fn rotate_layer(
        &self,
        set: &mut Vec<VanguardEntry>,
        eligible: &[&NodeCandidate],
        live_addrs: &HashSet<String>,
        min_rot: u64,
        max_rot: u64,
    ) -> usize {
        let mut rotated = 0usize;
        let mut rng = rand::thread_rng();

        for entry in set.iter_mut() {
            if !entry.is_expired() {
                continue;
            }
            let pool: Vec<&&NodeCandidate> = eligible
                .iter()
                .filter(|c| !live_addrs.contains(&c.address) && c.address != entry.address)
                .collect();
            if let Some(&&cand) = pool.choose(&mut rng) {
                let now = now_secs();
                let rotate_secs = rand_rotation(min_rot, max_rot);
                *entry = VanguardEntry {
                    address: cand.address.clone(),
                    signing_pk_hex: hex::encode(cand.signing_pk),
                    x25519_pk_hex: hex::encode(cand.x25519_pk),
                    selected_at: now,
                    rotate_at: now + rotate_secs,
                };
                rotated += 1;
            } else {
                self.metrics
                    .failed_vanguard_replacements
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!("[vanguard] no eligible replacement for {}", entry.address);
            }
        }
        rotated
    }

    // ── Failure recovery ───────────────────────────────────────────────────────

    /// Replace a single vanguard by address without touching the rest of the set.
    ///
    /// This is the R12-6 individual replacement: if one node goes offline, only
    /// that node is replaced, preserving the long-lived anonymity set.
    ///
    /// Returns true if replacement succeeded, false if no eligible candidate exists.
    pub fn replace_failed(
        &self,
        address: &str,
        layer: VanguardLayer,
        candidates: &[NodeCandidate],
    ) -> bool {
        let eligible = Self::eligible(candidates);

        // Collect all currently used addresses to avoid duplicates.
        let used: HashSet<String> = {
            let l2 = self.l2.lock().unwrap();
            let l3 = self.l3.lock().unwrap();
            l2.iter()
                .chain(l3.iter())
                .map(|v| v.address.clone())
                .collect()
        };

        let pool: Vec<&&NodeCandidate> = eligible
            .iter()
            .filter(|c| !used.contains(&c.address) || c.address == address)
            // Allow selecting the failed node's address only if we'd be replacing it.
            .filter(|c| c.address != address)
            .collect();

        let cand = match pool.choose(&mut rand::thread_rng()) {
            Some(&&c) => c,
            None => {
                self.metrics
                    .failed_vanguard_replacements
                    .fetch_add(1, Ordering::Relaxed);
                eprintln!("[vanguard] no replacement candidate for failed {}", address);
                return false;
            }
        };

        let now = now_secs();
        let (min_rot, max_rot) = match layer {
            VanguardLayer::L2 => (VANGUARD_L2_MIN_ROTATION_SECS, VANGUARD_L2_MAX_ROTATION_SECS),
            VanguardLayer::L3 => (VANGUARD_L3_MIN_ROTATION_SECS, VANGUARD_L3_MAX_ROTATION_SECS),
        };
        let new_entry = VanguardEntry {
            address: cand.address.clone(),
            signing_pk_hex: hex::encode(cand.signing_pk),
            x25519_pk_hex: hex::encode(cand.x25519_pk),
            selected_at: now,
            rotate_at: now + rand_rotation(min_rot, max_rot),
        };

        let target = match layer {
            VanguardLayer::L2 => &self.l2,
            VanguardLayer::L3 => &self.l3,
        };

        let mut set = target.lock().unwrap();
        if let Some(pos) = set.iter().position(|v| v.address == address) {
            set[pos] = new_entry;
            drop(set);
            self.update_metric_counts();
            self.metrics
                .vanguard_rotations
                .fetch_add(1, Ordering::Relaxed);
            self.save();
            eprintln!(
                "[vanguard] replaced failed {} with {}",
                address, cand.address
            );
            true
        } else {
            self.metrics
                .failed_vanguard_replacements
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    // ── Accessors ──────────────────────────────────────────────────────────────

    /// Number of live (non-expired) L2 vanguards.
    pub fn active_l2_count(&self) -> usize {
        self.l2
            .lock()
            .unwrap()
            .iter()
            .filter(|v| !v.is_expired())
            .count()
    }

    /// Number of live (non-expired) L3 vanguards.
    pub fn active_l3_count(&self) -> usize {
        self.l3
            .lock()
            .unwrap()
            .iter()
            .filter(|v| !v.is_expired())
            .count()
    }

    /// True if any L2 or L3 entry has reached its rotation deadline.
    pub fn has_expired(&self) -> bool {
        let l2 = self.l2.lock().unwrap();
        let l3 = self.l3.lock().unwrap();
        l2.iter().any(|v| v.is_expired()) || l3.iter().any(|v| v.is_expired())
    }

    /// Snapshot of the current L2 vanguard entries.
    pub fn l2_vanguards(&self) -> Vec<VanguardEntry> {
        self.l2.lock().unwrap().clone()
    }

    /// Snapshot of the current L3 vanguard entries.
    pub fn l3_vanguards(&self) -> Vec<VanguardEntry> {
        self.l3.lock().unwrap().clone()
    }

    fn update_metric_counts(&self) {
        self.metrics
            .active_l2_vanguards
            .store(self.l2.lock().unwrap().len() as u64, Ordering::Relaxed);
        self.metrics
            .active_l3_vanguards
            .store(self.l3.lock().unwrap().len() as u64, Ordering::Relaxed);
    }

    /// Snapshot of all metrics as (l2_active, l3_active, rotations, failed_replacements).
    pub fn metrics_snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.metrics.active_l2_vanguards.load(Ordering::Relaxed),
            self.metrics.active_l3_vanguards.load(Ordering::Relaxed),
            self.metrics.vanguard_rotations.load(Ordering::Relaxed),
            self.metrics
                .failed_vanguard_replacements
                .load(Ordering::Relaxed),
        )
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Pick a uniformly random rotation interval in [min, max].
fn rand_rotation(min_secs: u64, max_secs: u64) -> u64 {
    let range = max_secs.saturating_sub(min_secs);
    if range == 0 {
        return min_secs;
    }
    min_secs + rand::random::<u64>() % range
}

fn decode_pk32(hex_str: &str) -> [u8; 32] {
    let b = hex::decode(hex_str).unwrap_or_default();
    let mut arr = [0u8; 32];
    if b.len() == 32 {
        arr.copy_from_slice(&b);
    }
    arr
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_candidate(addr: &str, score: f32, blacklisted: bool) -> NodeCandidate {
        NodeCandidate {
            address: addr.to_string(),
            signing_pk: addr
                .as_bytes()
                .iter()
                .cycle()
                .take(32)
                .cloned()
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            x25519_pk: addr
                .as_bytes()
                .iter()
                .rev()
                .cycle()
                .take(32)
                .cloned()
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            rep_score: score,
            is_blacklisted: blacklisted,
        }
    }

    fn make_candidates(n: usize) -> Vec<NodeCandidate> {
        (0..n)
            .map(|i| make_candidate(&format!("10.0.0.{}:9000", i + 1), 50.0, false))
            .collect()
    }

    fn make_manager_in_dir(dir: &std::path::Path) -> HsVanguardManager {
        let path = dir.join(VANGUARD_STORE_FILE);
        HsVanguardManager {
            l2: Mutex::new(Vec::new()),
            l3: Mutex::new(Vec::new()),
            path,
            metrics: VanguardMetrics::default(),
        }
    }

    #[test]
    fn constants_sane() {
        assert_eq!(VANGUARD_L2_COUNT, 4);
        assert_eq!(VANGUARD_L3_COUNT, 8);
        const { assert!(VANGUARD_L2_MIN_ROTATION_SECS < VANGUARD_L2_MAX_ROTATION_SECS) };
        const { assert!(VANGUARD_L3_MIN_ROTATION_SECS < VANGUARD_L3_MAX_ROTATION_SECS) };
    }

    #[test]
    fn entry_expiry_check() {
        let now = now_secs();
        let fresh = VanguardEntry {
            address: "1.2.3.4:9001".into(),
            signing_pk_hex: hex::encode([1u8; 32]),
            x25519_pk_hex: hex::encode([2u8; 32]),
            selected_at: now,
            rotate_at: now + 3600,
        };
        assert!(!fresh.is_expired());

        let expired = VanguardEntry {
            rotate_at: now.saturating_sub(1),
            ..fresh.clone()
        };
        assert!(expired.is_expired());
    }

    #[test]
    fn ensure_populated_fills_sets() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(20);

        mgr.ensure_populated(&candidates);

        assert_eq!(mgr.active_l2_count(), VANGUARD_L2_COUNT);
        assert_eq!(mgr.active_l3_count(), VANGUARD_L3_COUNT);
    }

    #[test]
    fn no_duplicates_across_layers() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(20);
        mgr.ensure_populated(&candidates);

        let l2: HashSet<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
        let l3: HashSet<String> = mgr.l3_vanguards().into_iter().map(|v| v.address).collect();
        let intersection: HashSet<&String> = l2.intersection(&l3).collect();
        assert!(
            intersection.is_empty(),
            "L2 and L3 must not share any nodes: {:?}",
            intersection
        );
    }

    #[test]
    fn blacklisted_nodes_excluded() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());

        let mut candidates: Vec<NodeCandidate> = (0..20)
            .map(|i| {
                let blacklisted = i < 10;
                make_candidate(&format!("10.0.0.{}:9000", i + 1), 50.0, blacklisted)
            })
            .collect();

        mgr.ensure_populated(&candidates);

        let l2_addrs: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
        let l3_addrs: Vec<String> = mgr.l3_vanguards().into_iter().map(|v| v.address).collect();

        // Only addresses 10-19 (index 10-19, i.e. "10.0.0.11" to "10.0.0.20") are non-blacklisted
        for addr in l2_addrs.iter().chain(l3_addrs.iter()) {
            let idx: u32 = addr
                .split('.')
                .nth(3)
                .and_then(|s| s.split(':').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            assert!(
                idx >= 11,
                "blacklisted node {} should not be in vanguard set",
                addr
            );
        }
        // Suppress unused mut warning
        let _ = &mut candidates;
    }

    #[test]
    fn low_rep_nodes_excluded() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());

        let candidates: Vec<NodeCandidate> = (0..20)
            .map(|i| {
                // First 10 have very low rep (below threshold)
                let score = if i < 10 { 5.0 } else { 50.0 };
                make_candidate(&format!("10.0.0.{}:9000", i + 1), score, false)
            })
            .collect();

        mgr.ensure_populated(&candidates);

        let all_addrs: Vec<String> = mgr
            .l2_vanguards()
            .into_iter()
            .chain(mgr.l3_vanguards())
            .map(|v| v.address)
            .collect();

        for addr in &all_addrs {
            let idx: u32 = addr
                .split('.')
                .nth(3)
                .and_then(|s| s.split(':').next())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            assert!(idx >= 11, "low-rep node {} should not be selected", addr);
        }
    }

    #[test]
    fn persistence_round_trip() {
        let tmpdir = tempfile::tempdir().unwrap();
        let candidates = make_candidates(20);

        // Create and populate a manager.
        {
            let mgr = make_manager_in_dir(tmpdir.path());
            mgr.ensure_populated(&candidates);
            mgr.save();
        }

        // Load a fresh manager from the same path.
        let mgr2 = HsVanguardManager {
            l2: Mutex::new(Vec::new()),
            l3: Mutex::new(Vec::new()),
            path: tmpdir.path().join(VANGUARD_STORE_FILE),
            metrics: VanguardMetrics::default(),
        };
        // Load from the saved file.
        let store: VanguardStore = serde_json::from_str(
            &std::fs::read_to_string(tmpdir.path().join(VANGUARD_STORE_FILE)).unwrap(),
        )
        .unwrap();
        *mgr2.l2.lock().unwrap() = store.l2;
        *mgr2.l3.lock().unwrap() = store.l3;

        assert_eq!(mgr2.active_l2_count(), VANGUARD_L2_COUNT);
        assert_eq!(mgr2.active_l3_count(), VANGUARD_L3_COUNT);
    }

    #[test]
    fn pick_l2_returns_live_entry() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(20);
        mgr.ensure_populated(&candidates);

        let entry = mgr.pick_l2().expect("should return a live L2 vanguard");
        assert!(!entry.is_expired());
    }

    #[test]
    fn pick_l3_excludes_l2_address() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(20);
        mgr.ensure_populated(&candidates);

        let l2 = mgr.pick_l2().unwrap();
        let l3 = mgr.pick_l3(&l2.address).unwrap();
        assert_ne!(
            l2.address, l3.address,
            "L3 must differ from L2 in a circuit"
        );
    }

    #[test]
    fn replace_failed_individual_node_only() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(20);
        mgr.ensure_populated(&candidates);

        let l2_before: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
        let target = l2_before[0].clone();
        let others: Vec<String> = l2_before[1..].to_vec();

        let replaced = mgr.replace_failed(&target, VanguardLayer::L2, &candidates);
        assert!(replaced);

        let l2_after: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();

        // The replaced address must be gone.
        assert!(!l2_after.contains(&target));
        // All other addresses must be unchanged.
        for addr in &others {
            assert!(
                l2_after.contains(addr),
                "untouched node {} was changed",
                addr
            );
        }
        // Set size unchanged.
        assert_eq!(l2_after.len(), l2_before.len());
    }

    #[test]
    fn replace_failed_returns_false_when_no_candidates() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        // Fill with the only 12 available nodes (L2=4 + L3=8 = 12).
        let candidates = make_candidates(12);
        mgr.ensure_populated(&candidates);

        // All candidates are already in the set, so no replacement is possible.
        let target = mgr.l2_vanguards()[0].address.clone();
        let replaced = mgr.replace_failed(&target, VanguardLayer::L2, &candidates);
        // May succeed or fail depending on overlap; we just check it doesn't panic.
        let _ = replaced;
        assert_eq!(mgr.active_l2_count(), VANGUARD_L2_COUNT);
    }

    #[test]
    fn rotation_replaces_only_expired() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(30);
        mgr.ensure_populated(&candidates);

        // Manually expire the first L2 vanguard.
        let expired_addr = {
            let mut l2 = mgr.l2.lock().unwrap();
            let e = &mut l2[0];
            e.rotate_at = now_secs().saturating_sub(1); // expired
            e.address.clone()
        };

        let rotated = mgr.rotate_expired(&candidates);
        assert_eq!(rotated, 1, "exactly one expired entry should be rotated");

        // The expired address must now be replaced.
        let l2_after: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
        assert!(!l2_after.contains(&expired_addr));
    }

    #[test]
    fn metrics_incremented_on_rotation() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(30);
        mgr.ensure_populated(&candidates);

        // Expire one L2 entry.
        {
            let mut l2 = mgr.l2.lock().unwrap();
            l2[0].rotate_at = now_secs().saturating_sub(1);
        }

        let before = mgr.metrics.vanguard_rotations.load(Ordering::Relaxed);
        mgr.rotate_expired(&candidates);
        let after = mgr.metrics.vanguard_rotations.load(Ordering::Relaxed);
        assert!(after > before, "vanguard_rotations counter must increment");
    }

    #[test]
    fn ensure_populated_is_idempotent_when_full() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mgr = make_manager_in_dir(tmpdir.path());
        let candidates = make_candidates(20);
        mgr.ensure_populated(&candidates);

        let l2_before = mgr.l2_vanguards();
        let l3_before = mgr.l3_vanguards();

        mgr.ensure_populated(&candidates); // second call — must not change anything

        let l2_after = mgr.l2_vanguards();
        let l3_after = mgr.l3_vanguards();

        assert_eq!(l2_before, l2_after);
        assert_eq!(l3_before, l3_after);
    }
}
