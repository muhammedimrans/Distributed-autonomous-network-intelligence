//! Guard node persistence — pins the first hop across sessions.
//!
//! The guard is saved to ~/.zero/guard.json and reused for 24 hours.
//! If unreachable or expired, a new guard is chosen and saved.

use crate::directory::HopInfo;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const GUARD_PATH_SUFFIX: &str = ".zero/guard.json";
const GUARD_TTL_SECS: i64 = 86_400; // 24 hours

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardRecord {
    pub address: String,
    pub public_key: String,
    pub node_type: String,
    pub chosen_at: i64,
    pub last_seen: i64,
}

impl GuardRecord {
    pub fn to_hop(&self) -> Option<HopInfo> {
        let addr: SocketAddr = self.address.parse().ok()?;
        Some(HopInfo {
            address: addr,
            public_key: self.public_key.clone(),
            node_type: self.node_type.clone(),
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: String::new(),
        })
    }

    pub fn is_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        (now - self.last_seen) > GUARD_TTL_SECS
    }
}

fn guard_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(std::path::PathBuf::from(home).join(GUARD_PATH_SUFFIX))
}

pub fn load() -> Option<GuardRecord> {
    let path = guard_path()?;
    let data = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&data).ok()
}

pub fn save(record: &GuardRecord) {
    let Some(path) = guard_path() else { return };
    // Ensure ~/.zero/ exists
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(record) {
        let _ = std::fs::write(&path, json);
    }
}

// ---------------------------------------------------------------------------
// Guard SET — §4.3 (F-031's real fix).
//
// Persistence, diversity-aware initial construction, rotation-trigger
// evaluation, and warm→primary promotion (with its settle-window fallback
// ordering) are all implemented below — see the design note above
// `check_and_rotate` for the confirmed trigger-priority/promotion-timing
// decisions. Wired into daemon.rs as of Step B (`load_or_construct_set`,
// initial-connect and ROTATE_SECS/ROTATE_BYTES rebuild) and Step C
// (`probe_and_rotate`, its own dedicated 10-minute scheduled task) —
// `load_or_pick()` above is no longer called from daemon.rs. Still
// deliberately incomplete in one way:
//
//   - Only 2 of §4.1's 5 diversity rules are enforced (fingerprint/family,
//     subnet — see `directory::diversity_narrow`'s doc comment). §4.3's
//     "guards in the set MUST satisfy §4.1 mutually" is therefore only
//     partially enforced here; same-AS and same-hosting-provider are a
//     Part 2 dependency (F-034: no AS/geoip data exists).
// ---------------------------------------------------------------------------

pub const GUARD_SET_SIZE: usize = 4;
pub const GUARD_SET_PRIMARY_COUNT: usize = 2;
const GUARD_SET_PATH_SUFFIX: &str = ".zero/guard_set.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardSetRole {
    Primary,
    Warm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardSetMember {
    pub address: String,
    pub public_key: String,
    pub node_type: String,
    pub fingerprint: String,
    /// Carried through from the source `RemoteNode` (§4.1 diversity key,
    /// same field as `RemoteNode::family`) — needed so a refill candidate
    /// can be diversity-checked against members already locked into the
    /// set without re-deriving them from a fresh consensus fetch, which
    /// isn't guaranteed to still contain every current member (e.g. one
    /// mid-rotation for `RemovedFromConsensus`). `#[serde(default)]` for
    /// the same backward-compat reason as `RemoteNode::family` (F-034).
    #[serde(default)]
    pub family: Vec<String>,
    /// Carried through from the source `RemoteNode` at construction time,
    /// same pattern as `family` above — §4.3's "guards in the set MUST
    /// satisfy §4.1 mutually" needs this for guard-set-internal diversity
    /// checks (`construct_set`/`refill_warm_slot`'s own `diversity_narrow`
    /// calls), not just external candidate selection. `None` = unknown on
    /// this axis (ADR 0010 §2) — never treated as matching another `None`.
    #[serde(default)]
    pub network_attribution: Option<crate::directory::NetworkAttribution>,
    /// Carried through from the source `RemoteNode`'s `ml_kem_768` field
    /// (§C3-2/F-032), so a pinned guard's V3 capability can actually be
    /// verified instead of `to_hop()` always synthesizing an empty value.
    /// Without this, `require_v3=false` circuits always downgraded hop 1
    /// to the classical handshake even when later hops (freshly re-selected
    /// from the live directory, not pinned) used real V3 — an inconsistent
    /// mix that fails every V3 handshake (found via the real multi-process
    /// node-environment testnet, `ZERO_REQUIRE_V3=1` was the interim
    /// workaround). `#[serde(default)]` — same backward-compat pattern as
    /// `family`/`network_attribution` above: an old `guard_set.json`
    /// without this field deserializes to `String::new()`, the same
    /// "capability unknown" convention already used everywhere else.
    #[serde(default)]
    pub ml_kem_768: String,
    /// Carried through from the source `RemoteNode`'s `ml_dsa65_pk`/
    /// `ed25519_pk` fields, same pattern and same backward-compat
    /// `#[serde(default)]` as `ml_kem_768` above. Without these, a pinned
    /// guard's `HopInfo` (from `to_hop()`) always had empty identity keys,
    /// so `bprime_bridge::guard_id_from_hop` could never resolve a
    /// `GuardId` for hop 1 of any circuit that used the persisted guard
    /// set (the common case for L2+) — B′ silently never opened a stream
    /// for that Guard. Found via the real daemon/Guard/client B′ live-wire
    /// test (not a synthetic direct call).
    #[serde(default)]
    pub ml_dsa65_pk: String,
    #[serde(default)]
    pub ed25519_pk: String,
    pub chosen_at: i64,
    pub last_seen: i64,
    pub role: GuardSetRole,
    /// Set only on a member just promoted Warm→Primary; the deadline this
    /// member's post-promotion settle window ends. `None` for a member
    /// that has never been promoted (including every member fresh out of
    /// `construct_set()`). Left as a stale past timestamp rather than
    /// actively cleared once it elapses — `is_settling`'s `now < t` check
    /// treats an elapsed deadline exactly like `None`, so there's no
    /// behavioral difference and nothing that needs `&mut self` just to
    /// read connection order. See `WARM_PROMOTION_SETTLE_MIN_SECS` for why
    /// this field exists at all.
    #[serde(default)]
    pub settle_until: Option<i64>,
}

impl GuardSetMember {
    pub fn to_hop(&self) -> Option<HopInfo> {
        let addr: SocketAddr = self.address.parse().ok()?;
        Some(HopInfo {
            address: addr,
            public_key: self.public_key.clone(),
            node_type: self.node_type.clone(),
            ed25519_pk: self.ed25519_pk.clone(),
            ml_dsa65_pk: self.ml_dsa65_pk.clone(),
            x25519_pk: String::new(),
            ml_kem_768: self.ml_kem_768.clone(),
            fingerprint: self.fingerprint.clone(),
        })
    }

    /// Still inside its post-promotion settle window at `now`. Always
    /// `false` for a member that was never promoted.
    fn is_settling(&self, now: i64) -> bool {
        self.settle_until.is_some_and(|t| now < t)
    }
}

impl crate::directory::DiversityIdentity for GuardSetMember {
    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    fn family(&self) -> &[String] {
        &self.family
    }
    fn address(&self) -> &str {
        &self.address
    }
    fn network_attribution(&self) -> Option<&crate::directory::NetworkAttribution> {
        self.network_attribution.as_ref()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuardSet {
    pub members: Vec<GuardSetMember>,
}

impl GuardSet {
    /// First Primary member found — existence-check convenience only.
    /// `connection_order()` below is the real "which one to try" decision
    /// (it accounts for a just-promoted member's settle window); `active()`
    /// predates that and is kept only because existing tests assert against
    /// it as an is-there-a-primary-at-all check.
    #[allow(dead_code)]
    pub fn active(&self) -> Option<&GuardSetMember> {
        self.members
            .iter()
            .find(|m| m.role == GuardSetRole::Primary)
    }

    /// Primary members in the order a connection attempt should try them
    /// at `now`. Not a health check — every returned member is a fully
    /// valid, currently-in-the-set primary guard. The ordering exists
    /// purely to keep a just-promoted member's first real use inside its
    /// post-promotion settle window from being *forced*: prefer any OTHER
    /// primary that's already past its own settle window (typically the
    /// one that *didn't* just get promoted), falling back to a still-
    /// settling member only when it's the only primary left. See
    /// `WARM_PROMOTION_SETTLE_MIN_SECS` for why the window exists at all.
    ///
    /// `sort_by_key` is stable, so among members with the same settling
    /// state this preserves `members`' existing relative order rather than
    /// introducing its own tie-break.
    pub fn connection_order(&self, now: i64) -> Vec<&GuardSetMember> {
        let mut primaries: Vec<&GuardSetMember> = self
            .members
            .iter()
            .filter(|m| m.role == GuardSetRole::Primary)
            .collect();
        primaries.sort_by_key(|m| m.is_settling(now));
        primaries
    }
}

fn guard_set_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(std::path::PathBuf::from(home).join(GUARD_SET_PATH_SUFFIX))
}

/// Re-validates a loaded `GuardSet` against ADR 0013 §4.1's diversity rules,
/// via the exact same pairwise engine (`path_selection::DiversityValidator::
/// check_diversity`) `construct_set`/`get_or_create_guard_set` already run
/// before a member is ever added — ADR 0035's fix for the persistence gap
/// its own "open items" section originally just recorded: `get_or_create_
/// guard_set`'s inline-fallback path persists via `save_set()` with no
/// re-validation on load, so a set built while `ZERO_V3_TEST_ALLOW_SAME_
/// SUBNET=1` was in effect (`testnet-unsafe-diversity` feature builds only)
/// could previously survive on disk and be silently reused later —
/// including by a binary built WITHOUT that feature, where the override
/// doesn't exist to even warn about it. Each member is checked against
/// every member before it, the same incremental "candidate vs.
/// already-chosen" shape `check_diversity` is called with everywhere else.
fn guard_set_passes_diversity(set: &GuardSet) -> bool {
    for i in 0..set.members.len() {
        let candidate = &set.members[i];
        let chosen: Vec<&GuardSetMember> = set.members[..i].iter().collect();
        if crate::path_selection::DiversityValidator::check_diversity(candidate, &chosen).is_err() {
            return false;
        }
    }
    true
}

pub fn load_set() -> Option<GuardSet> {
    let path = guard_set_path()?;
    let data = std::fs::read_to_string(&path).ok()?;
    let set: GuardSet = serde_json::from_str(&data).ok()?;
    if !guard_set_passes_diversity(&set) {
        // No addresses/fingerprints here — CLAUDE.md's logging rules apply
        // to this file's output like any other. The fact of discarding is
        // itself the security-relevant signal (never downgrade silently);
        // every caller already treats `None` as "no set yet, build one"
        // (`directory::select_path`'s `load_set().or_else(get_or_create_
        // guard_set)`, `load_or_construct_set`'s reconstruction fallback),
        // so returning `None` here both discards the stale set AND triggers
        // a fresh, diversity-valid rebuild through existing call paths —
        // no separate rebuild call is needed from inside this function.
        eprintln!(
            "[security] ERROR: persisted guard set failed diversity \
             re-validation on load (ADR 0035) — discarding; caller will \
             construct and persist a fresh diverse set"
        );
        return None;
    }
    Some(set)
}

pub fn save_set(set: &GuardSet) {
    let Some(path) = guard_set_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(set) {
        let _ = std::fs::write(&path, json);
    }
}

// ---------------------------------------------------------------------------
// Permanently-excluded guards — F-031's confirmed guard re-eligibility rule
// (2026-08-11):
//
//   Guards dropped for Revoked or RemovedFromConsensus reasons are
//   PERMANENTLY excluded from this client's future guard selection — no
//   re-eligibility even if the relay later rejoins consensus or gets
//   un-revoked, since there's no stronger signal available than "it
//   happened once" to justify re-trusting it.
//
//   Guards dropped for Unreachable, LowReputation, or UserRequested are
//   NOT specially excluded — they return to the general candidate pool
//   for future guard-set construction/refill. Unreachable/LowReputation
//   are transient, client-local signals that don't imply lasting
//   compromise. UserRequested (confirmed 2026-08-11) is different in kind
//   but same in outcome: a user-initiated removal is not evidence the
//   relay is untrustworthy — it may be a subjective reason the user could
//   reconsider later — so permanently barring it would remove a choice
//   that was never based on untrustworthiness in the first place.
//
// Keyed by fingerprint, not address: address can change (relay moves IP);
// fingerprint is the durable identity this codebase already treats as the
// diversity anchor elsewhere (`directory::DiversityIdentity`). Empty
// fingerprints are never inserted and never match — same "empty
// fingerprint never matches" convention as diversity checking, since an
// empty fingerprint means "not sourced from verified consensus" (F-034),
// not "a real identity that happens to be blank."
// ---------------------------------------------------------------------------

const GUARD_EXCLUDED_PATH_SUFFIX: &str = ".zero/guard_excluded.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExcludedGuards {
    pub fingerprints: std::collections::HashSet<String>,
}

fn guard_excluded_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(std::path::PathBuf::from(home).join(GUARD_EXCLUDED_PATH_SUFFIX))
}

pub fn load_excluded() -> ExcludedGuards {
    let Some(path) = guard_excluded_path() else {
        return ExcludedGuards::default();
    };
    let Ok(data) = std::fs::read_to_string(&path) else {
        return ExcludedGuards::default();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

pub fn save_excluded(excluded: &ExcludedGuards) {
    let Some(path) = guard_excluded_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(excluded) {
        let _ = std::fs::write(&path, json);
    }
}

/// Construct a fresh, diversity-checked guard set from `candidates`.
///
/// Picks `GUARD_SET_SIZE` (4) mutually diverse guards — reusing
/// `directory::diversity_narrow`, the same fingerprint/family + subnet
/// check `select_path()` uses, so this doesn't drift from that logic —
/// the first `GUARD_SET_PRIMARY_COUNT` (2) marked `Primary`, the rest
/// `Warm`. Weighted by each candidate's `.weight` (whatever the caller
/// already computed — this function doesn't apply reputation or bandwidth
/// weighting itself, matching `pick_weighted`'s existing generic contract).
///
/// Fails closed: returns `None` if the candidate pool can't fill all 4
/// slots while staying mutually diverse, rather than returning a smaller
/// or less-diverse set. Matches §4.1: "A path that cannot satisfy these
/// constraints MUST fail rather than relax them" — applied here to the
/// guard set, not just a circuit path.
///
/// `excluded` is F-031's permanently-excluded-fingerprints set (see the
/// module doc above `ExcludedGuards`) — caller-loaded, same
/// explicit-snapshot contract as `check_and_rotate`'s `inputs`/`candidates`.
/// A candidate whose fingerprint is in `excluded` is filtered out before
/// diversity/weighting ever sees it, same as an offline node.
///
/// `rep` applies ADR 0013 §4 step 1's `rep >= 25` requirement at
/// construction time: a candidate below [`GUARD_REPUTATION_FLOOR`], or
/// explicitly blacklisted, is never pinned in the first place. Passing
/// `None` (no reputation data loaded) admits every candidate, which is the
/// pre-scoring state, not a bypass. This is deliberately the *construction*
/// half only — an already-pinned member that later drops below the floor is
/// `check_and_rotate`'s `RotationTrigger::LowReputation`, unchanged here.
pub fn construct_set(
    candidates: &[crate::directory::RemoteNode],
    excluded: &std::collections::HashSet<String>,
    rep: Option<&crate::reputation::ReputationStore>,
) -> Option<GuardSet> {
    let online: Vec<&crate::directory::RemoteNode> = candidates
        .iter()
        .filter(|n| n.online && (n.fingerprint.is_empty() || !excluded.contains(&n.fingerprint)))
        .filter(|n| meets_reputation_floor(rep, &n.address))
        .collect();

    let mut chosen: Vec<&crate::directory::RemoteNode> = Vec::new();
    for _ in 0..GUARD_SET_SIZE {
        let remaining: Vec<&crate::directory::RemoteNode> = online
            .iter()
            .copied()
            .filter(|n| !chosen.iter().any(|c| c.address == n.address))
            .collect();
        let diverse = crate::directory::diversity_narrow(&remaining, &chosen);
        let picked = crate::directory::pick_weighted(&diverse)?;
        chosen.push(picked);
    }

    let now = chrono::Utc::now().timestamp();
    let members = chosen
        .into_iter()
        .enumerate()
        .map(|(i, n)| GuardSetMember {
            address: n.address.clone(),
            public_key: n.public_key.clone(),
            node_type: n.node_type.clone(),
            fingerprint: n.fingerprint.clone(),
            family: n.family.clone(),
            network_attribution: n.network_attribution.clone(),
            ml_kem_768: n.ml_kem_768.clone(),
            ml_dsa65_pk: n.ml_dsa65_pk.clone(),
            ed25519_pk: n.ed25519_pk.clone(),
            chosen_at: now,
            last_seen: now,
            role: if i < GUARD_SET_PRIMARY_COUNT {
                GuardSetRole::Primary
            } else {
                GuardSetRole::Warm
            },
            settle_until: None,
        })
        .collect();

    Some(GuardSet { members })
}

// ---------------------------------------------------------------------------
// Guard-set wiring, Step B (2026-08-11) — reachability probing + the
// persisted-set entry point daemon.rs actually calls.
//
// `online` on a RemoteNode is a consensus-presence flag, not a liveness
// signal — every current source (nodelist_from_consensus(), seed_nodes(),
// gossip, DHT) hardcodes it true. construct_set() itself does no network
// I/O by design (stays a pure, synchronous, easily-testable function — see
// its own doc comment). The actual reachability guarantee `load_or_pick()`
// provides via a live UDP handshake has to come from the caller, applied
// BEFORE candidates ever reach construct_set().
// ---------------------------------------------------------------------------

/// Probe cap for guard-set (re)construction — 3x `GUARD_SET_SIZE`. A
/// starting heuristic, not a tuned constant, same "deliberate but
/// adjustable" documentation this project already gives
/// `WARM_PROMOTION_SETTLE_MAX_SECS` and the RETRY-cookie rotation window.
/// If real-world pool growth later shows this insufficient, that's a
/// tuning finding for whoever's running the network then — not something
/// to over-engineer against a network that doesn't exist yet at scale.
const GUARD_PROBE_POOL_CAP: usize = GUARD_SET_SIZE * 3;

/// Probe up to `GUARD_PROBE_POOL_CAP` candidates in parallel, returning
/// whichever respond within `is_reachable`'s own ~3s internal timeout.
/// Concurrent execution means total wall-clock is bounded by the SLOWEST
/// single probe (~3s), not the sum across the batch. `futures` is not a
/// dependency of this project (checked `Cargo.toml`/`Cargo.lock` before
/// assuming — only `futures-core`/`-task`/etc. show up as transitive deps
/// of something else, not the `futures` crate itself), so this uses
/// `tokio::task::JoinSet` (tokio 1.50 here, already a direct dependency,
/// well past `JoinSet`'s 1.21 introduction) instead of
/// `futures::future::join_all`.
async fn probe_reachable(
    candidates: &[crate::directory::RemoteNode],
) -> Vec<crate::directory::RemoteNode> {
    let mut set = tokio::task::JoinSet::new();
    for c in candidates.iter().take(GUARD_PROBE_POOL_CAP).cloned() {
        set.spawn(async move {
            let ok = is_reachable(&c.address).await;
            (c, ok)
        });
    }
    let mut reachable = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok((c, true)) = res {
            reachable.push(c);
        }
    }
    reachable
}

/// Load the persisted guard set if its current primary is reachable,
/// otherwise (re)construct one from `candidates` and persist it. Returns
/// the chosen primary's `HopInfo`, or `None` on total failure — same
/// `Option<HopInfo>` contract as `load_or_pick` (this is its guard-SET
/// equivalent), so callers can swap between the two without changing
/// their own `Some`/`None` handling.
///
/// Does NOT evaluate §4.3 rotation triggers (`Revoked`/
/// `RemovedFromConsensus`/`LowReputation`/`UserRequested`/`Unreachable`
/// via `check_and_rotate`) — that's `probe_and_rotate` below, run on its
/// own dedicated 10-minute schedule (Step C), deliberately independent of
/// this function's own per-connect cadence. This only asks the same basic
/// question `load_or_pick` always asked: is the pinned guard reachable
/// right now.
///
/// If `construct_set()` returns `None` because the reachability-probed
/// subset didn't have enough mutual diversity, this does NOT retry with a
/// larger probe batch — that's scope creep into Step C's territory. Falls
/// through to `None`, same as every other "couldn't build a good set"
/// case already does.
pub async fn load_or_construct_set(
    candidates: &[crate::directory::RemoteNode],
    excluded: &std::collections::HashSet<String>,
    rep: Option<&crate::reputation::ReputationStore>,
) -> Option<HopInfo> {
    let now = chrono::Utc::now().timestamp();

    if let Some(set) = load_set() {
        for member in set.connection_order(now) {
            if is_reachable(&member.address).await {
                if let Some(hop) = member.to_hop() {
                    return Some(hop);
                }
            }
        }
        // Persisted set exists but nothing in it is currently reachable —
        // fall through to reconstruction below, same as load_or_pick()
        // falling through to a fresh pick when the saved guard fails its
        // own reachability probe.
    }

    let reachable = probe_reachable(candidates).await;
    let new_set = construct_set(&reachable, excluded, rep)?;
    save_set(&new_set);
    new_set
        .connection_order(now)
        .into_iter()
        .find_map(|m| m.to_hop())
}

// ---------------------------------------------------------------------------
// Guard SET rotation — §4.3 trigger evaluation + warm→primary promotion.
//
// Confirmed design (2026-08-10, resolving the "pending confirm" note on the
// core structure above):
//
//   Trigger semantics — any ONE of the five firing is sufficient; multiple
//   firing for the same member in the same check still produce exactly one
//   rotation (all firing triggers are logged together, not one rotation
//   each). Two severity classes:
//     - Revoked, RemovedFromConsensus, UserRequested: UNCONDITIONAL. Fire
//       the instant the condition is observed, no debounce/grace period —
//       and (see `check_and_rotate`) remove the member even if no Warm
//       replacement is available, because keeping a revoked/out-of-consensus
//       key active is the "downgrade silently" failure CLAUDE.md's
//       cryptographic invariants forbid, not a mere quality signal.
//     - Unreachable, LowReputation: evaluated only against LIVE state at
//       the moment `check_and_rotate` is called — nothing is cached or
//       scanned retroactively, so a dip that has since recovered by the
//       time of the next check simply never fires. Gated on replacement
//       availability (see below): these are transient/quality signals, not
//       proof the key itself is untrustworthy, so with no Warm member free
//       a merely-degraded primary is kept in service rather than dropping
//       below GUARD_SET_PRIMARY_COUNT primaries entirely.
//
//   Warm→Primary promotion is NOT immediate service. A newly promoted
//   member gets a random settle window (WARM_PROMOTION_SETTLE_MIN/MAX_SECS)
//   before it's the *preferred* choice for a new connection — see that
//   constant's doc comment for why, and `GuardSet::connection_order` for
//   the resulting fallback behaviour.
//
// Wired in as of Step C (2026-08-12) — `probe_and_rotate` below calls
// `check_and_rotate` on daemon.rs's dedicated 10-minute scheduled task,
// after a parallel reachability refresh of `connection_order()`'s entries.
// Deliberately does not rebuild any live circuit using a rotated-out guard
// — see F-041.
// ---------------------------------------------------------------------------

/// §4.3 "reputation < 25" — deliberately the same numeric literal as
/// `reputation::SCORE_INITIAL`. Strict `<` means a guard that has never
/// been scored (sits exactly at `SCORE_INITIAL`) does NOT trigger; only an
/// actual drop below the initial score does. If `SCORE_INITIAL` ever
/// changes, re-derive this from it rather than assume they stay equal.
const GUARD_REPUTATION_FLOOR: f32 = 25.0;

/// ADR 0013 §4 step 1 ("select primary active guard H1 satisfying rep >= 25")
/// and §5 ("reputation score drops below 25" is an eviction trigger),
/// expressed once so guard-set construction and guard selection cannot drift
/// apart or from `check_and_rotate`'s own `GUARD_REPUTATION_FLOOR` test.
///
/// `None` means no reputation store was supplied — every candidate passes.
/// That is the un-scored state a fresh client is in, not a way to disable
/// the floor: `ReputationStore::score` already reports `SCORE_INITIAL`
/// (== the floor) for a node it has never seen, so a loaded-but-empty store
/// admits everything too.
pub(crate) fn meets_reputation_floor(
    rep: Option<&crate::reputation::ReputationStore>,
    address: &str,
) -> bool {
    match rep {
        None => true,
        Some(r) => !r.is_blacklisted(address) && r.score(address) >= GUARD_REPUTATION_FLOOR,
    }
}

/// §4.3 "unreachable > 3h".
const GUARD_UNREACHABLE_SECS: i64 = 3 * 3600;

/// Lower bound of the Warm→Primary promotion settle window: "seconds", per
/// the confirmed design.
const WARM_PROMOTION_SETTLE_MIN_SECS: i64 = 5;
/// Upper bound: "low minutes, not hours" — 3 minutes. This is explicitly
/// NOT a health/readiness check (the promoted member is already a fully
/// verified, diversity-checked guard the instant it's promoted — nothing
/// about it is actually unfit for use). It exists purely so a network
/// observer correlating "when did this client's guard usage pattern
/// change" can't read a rotation event off a connection timed to the exact
/// second a promotion happened. An hours-long window would be a health
/// check in disguise (and would leave the set effectively down to one
/// usable primary for an unacceptably long time); a fixed delay would
/// itself be a fingerprint. Same instinct as this project's RETRY-cookie
/// rotation and rekey jitter: the randomness is the point, not padding.
const WARM_PROMOTION_SETTLE_MAX_SECS: i64 = 180;

/// One §4.3 rotation trigger. Intentionally carries no address or other
/// per-node identifying data itself — callers that log a `RotationEvent`
/// decide what accompanies it, same as the existing `[vanguard]` eprintln
/// below already logs its own chosen guard's address (this is client-side
/// operational state about the client's own guard choice, not the
/// relay/network-observable telemetry CLAUDE.md's forbidden-logging list
/// targets — it names destination addresses/circuit IDs/session keys etc.,
/// not "which of my own guards is active").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationTrigger {
    Unreachable,
    RemovedFromConsensus,
    Revoked,
    LowReputation,
    UserRequested,
    /// §4.3 guard lifetime cap (consensus parameter `guard_lifetime_days`,
    /// default 60, range 30–120). Gated, not unconditional — see
    /// `unconditional()`'s doc comment. Never warrants permanent
    /// exclusion — see `warrants_permanent_exclusion()`'s doc comment.
    TenureExpired,
}

impl RotationTrigger {
    fn label(self) -> &'static str {
        match self {
            RotationTrigger::Unreachable => "unreachable>3h",
            RotationTrigger::RemovedFromConsensus => "removed_from_consensus",
            RotationTrigger::Revoked => "revoked",
            RotationTrigger::LowReputation => "reputation<25",
            RotationTrigger::UserRequested => "user_request",
            RotationTrigger::TenureExpired => "tenure_expired",
        }
    }

    /// The two triggers that must never be held back by a missing Warm
    /// replacement — see the module-level design note above.
    ///
    /// `TenureExpired` is deliberately NOT here (confirmed 2026-08-12):
    /// unlike Revoked/RemovedFromConsensus (a security signal) or
    /// UserRequested (explicit user intent), a guard hitting its tenure
    /// cap is neither — it's a hygiene/exposure-window policy applied to
    /// an otherwise perfectly good relay. Forcing a primary out with no
    /// Warm replacement available, solely because a clock elapsed, would
    /// drop the set below `GUARD_SET_PRIMARY_COUNT` primaries for a
    /// non-emergency reason. Same bucket as Unreachable/LowReputation: a
    /// merely-aged-out-but-not-untrusted primary stays in service until a
    /// replacement is actually available.
    fn unconditional(self) -> bool {
        matches!(
            self,
            RotationTrigger::Revoked
                | RotationTrigger::RemovedFromConsensus
                | RotationTrigger::UserRequested
        )
    }

    /// F-031's confirmed re-eligibility rule (2026-08-11): true only for
    /// `Revoked`/`RemovedFromConsensus` — the two triggers that mean "this
    /// key is untrustworthy," not merely "unavailable right now" or "the
    /// user didn't want it." `Unreachable`/`LowReputation`/`UserRequested`
    /// all return `false` — those guards return to the general candidate
    /// pool, no special exclusion. Deliberately a strict subset of
    /// `unconditional()`: unconditional is about *when* to rotate without
    /// waiting for a replacement, this is about *whether the identity is
    /// permanently burned* — `UserRequested` is unconditional but not this.
    ///
    /// `TenureExpired` is also NOT here (confirmed 2026-08-12, same
    /// reasoning class): aging out past a tenure cap is not evidence of
    /// misbehavior — the relay remains fully eligible for every other
    /// client, and for this client again after a fresh vetting.
    /// Permanently barring it would misapply the "identity is untrustworthy"
    /// rule to a fact that's actually just "this client's exposure window
    /// closed."
    fn warrants_permanent_exclusion(self) -> bool {
        matches!(
            self,
            RotationTrigger::Revoked | RotationTrigger::RemovedFromConsensus
        )
    }
}

/// Live, externally-observed state for one guard-set member, gathered by
/// the caller immediately before calling `check_and_rotate`. Deliberately
/// NOT stored on `GuardSetMember` itself and NOT fetched internally by
/// this module — consensus membership, revocation, and reputation each
/// belong to a different subsystem, and re-deriving them here would either
/// duplicate that subsystem's logic or make this function `async` and
/// entangle trigger *evaluation* with the I/O that feeds it. Keeping
/// `check_and_rotate` a pure function over an explicit snapshot is also
/// what makes "evaluated only against live state, never retroactively"
/// (see module doc) true by construction: there is nowhere for a stale
/// past value to hide.
#[derive(Debug, Clone, Copy, Default)]
pub struct GuardCheckInput {
    pub in_consensus: bool,
    pub revoked: bool,
    /// `None` = not yet observed (e.g. never appeared in a completed
    /// circuit) — never triggers `LowReputation`. A node with no signal
    /// yet is not the same as a node with a bad one.
    pub reputation_score: Option<f32>,
    pub user_requested: bool,
}

/// Every trigger currently true for `member` given `input`, at `now`.
/// Empty means no rotation is warranted this check.
///
/// `guard_lifetime_secs` is caller-supplied, not read internally, same
/// "explicit snapshot, no hidden I/O" contract as everything else this
/// function reads — see `GuardCheckInput`'s doc comment. Unlike the
/// other thresholds here (`GUARD_UNREACHABLE_SECS`, `GUARD_REPUTATION_FLOOR`,
/// both fixed client-side constants), `guard_lifetime_days` is a live,
/// DirAuth-votable consensus parameter (`consensus_params::guard_lifetime_days()`),
/// so it can't be a `const` — it must come in as a parameter, confirmed
/// 2026-08-12 specifically to avoid this function reading the global
/// live-params store directly.
fn triggers_for(
    member: &GuardSetMember,
    input: &GuardCheckInput,
    now: i64,
    guard_lifetime_secs: i64,
) -> Vec<RotationTrigger> {
    let mut fired = Vec::new();
    if input.revoked {
        fired.push(RotationTrigger::Revoked);
    }
    if !input.in_consensus {
        fired.push(RotationTrigger::RemovedFromConsensus);
    }
    if let Some(score) = input.reputation_score {
        if score < GUARD_REPUTATION_FLOOR {
            fired.push(RotationTrigger::LowReputation);
        }
    }
    if now.saturating_sub(member.last_seen) > GUARD_UNREACHABLE_SECS {
        fired.push(RotationTrigger::Unreachable);
    }
    if input.user_requested {
        fired.push(RotationTrigger::UserRequested);
    }
    if now.saturating_sub(member.chosen_at) > guard_lifetime_secs {
        fired.push(RotationTrigger::TenureExpired);
    }
    fired
}

/// One completed removal: `old_address`/`old_fingerprint`'s primary slot
/// was vacated because of `triggers` (all triggers that fired for
/// `old_address` in this check, per the confirmed "log all, rotate once"
/// rule). `new_address` is the promoted former-Warm member that now fills
/// the slot, or `None` if no Warm member was available (only possible for
/// an unconditional trigger — see `check_and_rotate`'s doc comment).
#[derive(Debug, Clone)]
pub struct RotationEvent {
    pub old_address: String,
    pub old_fingerprint: String,
    pub new_address: Option<String>,
    pub triggers: Vec<RotationTrigger>,
}

impl RotationEvent {
    /// F-031's confirmed re-eligibility rule (2026-08-11): true iff any
    /// trigger that fired for this removal warrants permanently excluding
    /// `old_fingerprint` from future guard selection. Callers use this to
    /// decide whether to add `old_fingerprint` to the persistent
    /// `ExcludedGuards` set and call `save_excluded()` — this function
    /// stays pure, same reasoning as `check_and_rotate` itself not doing
    /// I/O (see that function's doc comment).
    pub fn warrants_permanent_exclusion(&self) -> bool {
        self.triggers
            .iter()
            .copied()
            .any(RotationTrigger::warrants_permanent_exclusion)
    }
}

/// Evaluate every Primary member against `inputs` (keyed by address) and
/// perform at most one rotation per triggered member: remove it, promote
/// the longest-standing Warm member into its role with a fresh settle
/// window, and best-effort refill the vacated Warm slot from `candidates`
/// (diversity-checked against every member still in the set, including the
/// one just promoted).
///
/// Refill is best-effort and never blocks the rotation itself: an
/// unconditional trigger (see `RotationTrigger::unconditional`) removes
/// its member even if no diverse replacement exists in `candidates` and
/// even if no Warm member exists to promote in its place (a revoked or
/// out-of-consensus key is never kept active for headcount's sake — see
/// module doc). A gated trigger (`Unreachable`, `LowReputation`) with no
/// Warm member available to promote is skipped for this check — the
/// degraded-but-not-untrusted primary stays in service rather than
/// dropping the set below `GUARD_SET_PRIMARY_COUNT` primaries; it will be
/// re-evaluated (and, if still bad, rotated) on the next call once a Warm
/// member is available.
/// `excluded` is F-031's permanently-excluded-fingerprints set — passed
/// through to `refill_warm_slot` so a refill can never re-select a guard
/// this same module previously removed for `Revoked`/`RemovedFromConsensus`.
/// Caller-gathered, same explicit-snapshot contract as `inputs`. This
/// function does NOT update `excluded` itself (no I/O, see module doc) —
/// callers check each returned `RotationEvent::warrants_permanent_exclusion()`
/// and persist `old_fingerprint` via `save_excluded()` themselves.
/// `guard_lifetime_secs` — see `triggers_for`'s doc comment: caller-supplied
/// (from `consensus_params::guard_lifetime_days()`), not read internally.
pub fn check_and_rotate(
    set: &mut GuardSet,
    inputs: &std::collections::HashMap<String, GuardCheckInput>,
    candidates: &[crate::directory::RemoteNode],
    excluded: &std::collections::HashSet<String>,
    now: i64,
    guard_lifetime_secs: i64,
) -> Vec<RotationEvent> {
    let triggered: Vec<(String, Vec<RotationTrigger>)> = set
        .members
        .iter()
        .filter(|m| m.role == GuardSetRole::Primary)
        .filter_map(|m| {
            let input = inputs.get(&m.address)?;
            let fired = triggers_for(m, input, now, guard_lifetime_secs);
            (!fired.is_empty()).then(|| (m.address.clone(), fired))
        })
        .collect();

    let mut events = Vec::new();

    // F-042: fingerprints evicted THIS call for a trigger that warrants
    // permanent exclusion, accumulated as the loop below runs. The
    // persisted `ExcludedGuards` file the caller writes AFTER this
    // function returns is what makes an exclusion durable across FUTURE
    // calls — it says nothing about THIS call, where `excluded` is
    // already a stale, pre-cycle snapshot. Without this, a guard evicted
    // for Revoked/RemovedFromConsensus earlier in this same loop could be
    // immediately re-selected by `refill_warm_slot` to fill its own
    // vacated slot, before the exclusion ever took effect anywhere.
    // Starts from the caller's snapshot and only grows during this call —
    // every `refill_warm_slot` call below uses this, not `excluded`
    // directly, so no iteration of this loop can re-admit a fingerprint
    // any earlier iteration (or this one) just excluded.
    let mut in_cycle_excluded = excluded.clone();

    for (old_addr, fired) in triggered {
        // Already handled by an earlier iteration of this same loop, or no
        // longer present for some other reason — nothing to do.
        let Some(old_fingerprint) = set
            .members
            .iter()
            .find(|m| m.address == old_addr)
            .map(|m| m.fingerprint.clone())
        else {
            continue;
        };
        let unconditional = fired.iter().copied().any(RotationTrigger::unconditional);
        let warrants_exclusion = fired
            .iter()
            .copied()
            .any(RotationTrigger::warrants_permanent_exclusion);
        // Same "empty fingerprint never matches" convention as
        // `construct_set`/`refill_warm_slot`'s own exclusion filter —
        // inserting "" here would be a no-op there anyway, but staying
        // consistent avoids relying on that filter's specific behavior.
        if warrants_exclusion && !old_fingerprint.is_empty() {
            in_cycle_excluded.insert(old_fingerprint.clone());
        }

        let warm_addr = set
            .members
            .iter()
            .filter(|m| m.role == GuardSetRole::Warm)
            .min_by_key(|m| m.chosen_at)
            .map(|m| m.address.clone());

        let Some(warm_addr) = warm_addr else {
            if unconditional {
                // Never keep a revoked/out-of-consensus/user-rejected key
                // active just because there's nothing to promote in its
                // place — remove it and accept a temporarily smaller set.
                set.members.retain(|m| m.address != old_addr);
                eprintln!(
                    "[guard-set] removed {} (no warm replacement available) — triggers: {}",
                    old_addr,
                    fired
                        .iter()
                        .map(|t| t.label())
                        .collect::<Vec<_>>()
                        .join(",")
                );
                events.push(RotationEvent {
                    old_address: old_addr,
                    old_fingerprint,
                    new_address: None,
                    triggers: fired,
                });
            }
            continue;
        };

        set.members.retain(|m| m.address != old_addr);

        let settle_range = (WARM_PROMOTION_SETTLE_MAX_SECS - WARM_PROMOTION_SETTLE_MIN_SECS) as u64;
        let settle_offset = (rand::random::<u64>() % settle_range) as i64;
        let settle_secs = WARM_PROMOTION_SETTLE_MIN_SECS + settle_offset;
        if let Some(w) = set.members.iter_mut().find(|m| m.address == warm_addr) {
            w.role = GuardSetRole::Primary;
            w.settle_until = Some(now + settle_secs);
        }

        eprintln!(
            "[guard-set] rotated {} -> {} — triggers: {}",
            old_addr,
            warm_addr,
            fired
                .iter()
                .map(|t| t.label())
                .collect::<Vec<_>>()
                .join(",")
        );
        events.push(RotationEvent {
            old_address: old_addr,
            old_fingerprint,
            new_address: Some(warm_addr),
            triggers: fired,
        });

        refill_warm_slot(set, candidates, &in_cycle_excluded, now);
    }

    events
}

/// Best-effort: if the set has fewer than `GUARD_SET_SIZE` members, try to
/// add one more diverse candidate as a new Warm member. Silently does
/// nothing if the set is already full or no diverse candidate remains —
/// see `check_and_rotate`'s doc comment on why refill never blocks
/// rotation. `excluded` — see `construct_set`'s doc comment; same filter,
/// applied here too so a refill can't re-select a permanently-excluded guard.
fn refill_warm_slot(
    set: &mut GuardSet,
    candidates: &[crate::directory::RemoteNode],
    excluded: &std::collections::HashSet<String>,
    now: i64,
) {
    if set.members.len() >= GUARD_SET_SIZE {
        return;
    }
    let existing: std::collections::HashSet<&str> =
        set.members.iter().map(|m| m.address.as_str()).collect();
    let pool: Vec<&crate::directory::RemoteNode> = candidates
        .iter()
        .filter(|n| {
            n.online
                && !existing.contains(n.address.as_str())
                && (n.fingerprint.is_empty() || !excluded.contains(&n.fingerprint))
        })
        .collect();
    let chosen: Vec<&GuardSetMember> = set.members.iter().collect();
    let diverse = crate::directory::diversity_narrow(&pool, &chosen);
    let Some(picked) = crate::directory::pick_weighted(&diverse) else {
        return;
    };
    set.members.push(GuardSetMember {
        address: picked.address.clone(),
        public_key: picked.public_key.clone(),
        node_type: picked.node_type.clone(),
        fingerprint: picked.fingerprint.clone(),
        family: picked.family.clone(),
        network_attribution: picked.network_attribution.clone(),
        ml_kem_768: picked.ml_kem_768.clone(),
        ml_dsa65_pk: picked.ml_dsa65_pk.clone(),
        ed25519_pk: picked.ed25519_pk.clone(),
        chosen_at: now,
        last_seen: now,
        role: GuardSetRole::Warm,
        settle_until: None,
    });
}

// ---------------------------------------------------------------------------
// Guard-set wiring, Step C (2026-08-12) — scheduled rotation-trigger
// evaluation. The dedicated caller (daemon.rs, 10-minute cadence matching
// ROTATE_SECS) supplies a freshly-fetched candidate list and reputation
// store; this function owns the rest: parallel reachability refresh,
// GuardCheckInput derivation, the check_and_rotate() call, and persisting
// BOTH resulting files. Deliberately does NOT touch any live circuit — see
// F-041, recorded specifically because rebuilding an active circuit from a
// background bookkeeping task is a disruptive, user-visible action that
// needs its own design pass, not something to decide as a byproduct of
// wiring this scheduler.
// ---------------------------------------------------------------------------

/// If no set is persisted yet, there is nothing to evaluate — returns an
/// empty `Vec` without doing any I/O beyond the initial `load_set()` check.
///
/// Reachability refresh reuses `probe_reachable`'s `tokio::task::JoinSet`
/// pattern (F-040 explicitly flagged `load_or_construct_set`'s persisted-
/// primary check as sequential; this is new code and must not repeat that),
/// probing `connection_order()`'s entries — i.e. only current Primary
/// members, the only members `check_and_rotate` evaluates for triggers —
/// and writing `last_seen = now` on every successful probe before
/// `check_and_rotate` ever runs, so `Unreachable` is judged against
/// genuinely fresh state rather than whatever was last persisted.
///
/// `in_consensus`/`revoked` are derived by cross-referencing each member's
/// `fingerprint` against `candidates` (the caller's fresh fetch): found →
/// `in_consensus: true`, `revoked` copied from the matching `RemoteNode`;
/// not found → `in_consensus: false` (fires `RemovedFromConsensus`). A
/// member with an empty fingerprint can't be cross-referenced at all —
/// treated as `in_consensus: true, revoked: false` (no signal, not an
/// accusation), same "empty fingerprint never asserts anything" convention
/// `construct_set`/`refill_warm_slot` already use for the exclusion filter.
/// `reputation_score` follows the Step 0-confirmed derivation:
/// `rep.entry(&member.address).map(|_| rep.score(&member.address))` — only
/// `Some` for a node reputation has actually observed. `user_requested` is
/// always `false`: no caller of this scheduled task has a user-initiated
/// removal to report (that trigger stays reachable only through whatever
/// future IPC command F-031's `UserRequested` design eventually adds).
///
/// Always calls `save_set()` after `check_and_rotate()` mutates the set
/// (even if `events` is empty, matching `check_and_rotate`'s own
/// zero-I/O-internally contract — the caller persists unconditionally
/// rather than trying to detect no-op mutation). For every returned
/// `RotationEvent` where `.warrants_permanent_exclusion()` is true, also
/// adds `old_fingerprint` to the loaded `ExcludedGuards` and calls
/// `save_excluded()` — both writes, not one, so a Revoked/
/// RemovedFromConsensus removal survives a restart with its exclusion
/// intact, not just its set membership.
///
/// Fetches `consensus_params::guard_lifetime_days()` once per cycle,
/// alongside the last_seen refresh and reputation gathering above — same
/// "gather everything live up front, then call into the pure core"
/// pattern this function already follows, confirmed 2026-08-12
/// specifically so `check_and_rotate`/`triggers_for` never read the
/// global live-params store themselves.
pub async fn probe_and_rotate(
    candidates: &[crate::directory::RemoteNode],
    rep: &crate::reputation::ReputationStore,
    now: i64,
) -> Vec<RotationEvent> {
    let Some(mut set) = load_set() else {
        return Vec::new();
    };

    let mut probes = tokio::task::JoinSet::new();
    for member in set.connection_order(now) {
        let addr = member.address.clone();
        probes.spawn(async move {
            let ok = is_reachable(&addr).await;
            (addr, ok)
        });
    }
    let mut reached: std::collections::HashSet<String> = std::collections::HashSet::new();
    while let Some(res) = probes.join_next().await {
        if let Ok((addr, true)) = res {
            reached.insert(addr);
        }
    }
    for member in set.members.iter_mut() {
        if reached.contains(&member.address) {
            member.last_seen = now;
        }
    }

    let fresh_by_fingerprint: std::collections::HashMap<&str, &crate::directory::RemoteNode> =
        candidates
            .iter()
            .filter(|n| !n.fingerprint.is_empty())
            .map(|n| (n.fingerprint.as_str(), n))
            .collect();

    let mut inputs = std::collections::HashMap::new();
    for member in &set.members {
        let (in_consensus, revoked) = if member.fingerprint.is_empty() {
            (true, false)
        } else if let Some(fresh) = fresh_by_fingerprint.get(member.fingerprint.as_str()) {
            (true, fresh.revoked)
        } else {
            (false, false)
        };
        let reputation_score = rep
            .entry(&member.address)
            .map(|_| rep.score(&member.address));
        inputs.insert(
            member.address.clone(),
            GuardCheckInput {
                in_consensus,
                revoked,
                reputation_score,
                user_requested: false,
            },
        );
    }

    let guard_lifetime_secs: i64 =
        (crate::consensus_params::guard_lifetime_days() as i64).saturating_mul(86_400);

    let mut excluded = load_excluded();
    let events = check_and_rotate(
        &mut set,
        &inputs,
        candidates,
        &excluded.fingerprints,
        now,
        guard_lifetime_secs,
    );

    save_set(&set);

    let mut excluded_changed = false;
    for event in &events {
        if event.warrants_permanent_exclusion()
            && excluded.fingerprints.insert(event.old_fingerprint.clone())
        {
            excluded_changed = true;
        }
    }
    if excluded_changed {
        save_excluded(&excluded);
    }

    events
}

// ---------------------------------------------------------------------------
// Vanguard — pinned second hop (1–3 days)
// ---------------------------------------------------------------------------

const VANGUARD_TTL_MIN_SECS: i64 = 86_400; // 1 day
const VANGUARD_TTL_MAX_SECS: i64 = 3 * 86_400; // 3 days

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VanguardRecord {
    pub address: String,
    pub public_key: String,
    pub node_type: String,
    pub chosen_at: i64,
    pub expires_at: i64,
}

impl VanguardRecord {
    pub fn to_hop(&self) -> Option<HopInfo> {
        let addr: SocketAddr = self.address.parse().ok()?;
        Some(HopInfo {
            address: addr,
            public_key: self.public_key.clone(),
            node_type: self.node_type.clone(),
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: String::new(),
        })
    }

    pub fn is_expired(&self) -> bool {
        chrono::Utc::now().timestamp() >= self.expires_at
    }

    pub fn days_remaining(&self) -> i64 {
        let secs = self.expires_at - chrono::Utc::now().timestamp();
        (secs / 86_400).max(0)
    }
}

fn vanguard_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(
        std::path::PathBuf::from(home)
            .join(".zero_protocol")
            .join("vanguards.json"),
    )
}

pub fn load_vanguard() -> Option<VanguardRecord> {
    let path = vanguard_path()?;
    let data = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&data).ok()
}

pub fn save_vanguard(record: &VanguardRecord) {
    let Some(path) = vanguard_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(record) {
        let _ = std::fs::write(&path, json);
    }
}

/// Load the saved vanguard if valid and reachable; otherwise pick a new one
/// from the candidate list (excluding the guard address) and save it.
/// Pins the second hop for 1–3 days.
pub async fn load_or_pick_vanguard(
    candidates: &[crate::directory::RemoteNode],
    guard_addr: &str,
) -> Option<HopInfo> {
    // Try existing vanguard
    if let Some(v) = load_vanguard() {
        if !v.is_expired() && v.address != guard_addr && is_reachable(&v.address).await {
            eprintln!(
                "[vanguard] pinned second hop {} for {} days",
                v.address,
                v.days_remaining()
            );
            return v.to_hop();
        }
    }

    // Pick a new vanguard — exclude the guard and exits
    let online: Vec<&crate::directory::RemoteNode> = candidates
        .iter()
        .filter(|n| n.online && n.address != guard_addr && n.node_type != "exit")
        .collect();
    if online.is_empty() {
        return None;
    }

    let total: u32 = online.iter().map(|n| n.weight.max(1)).sum();
    let mut rng_val = rand::random::<u32>() % total.max(1);
    let mut chosen = online.last().copied().unwrap();
    for node in &online {
        let w = node.weight.max(1);
        if rng_val < w {
            chosen = node;
            break;
        }
        rng_val -= w;
    }

    if !is_reachable(&chosen.address).await {
        return None;
    }

    let now = chrono::Utc::now().timestamp();
    let ttl = VANGUARD_TTL_MIN_SECS
        + (rand::random::<u64>() as i64 % (VANGUARD_TTL_MAX_SECS - VANGUARD_TTL_MIN_SECS));
    let days = (ttl / 86_400).max(1);
    let record = VanguardRecord {
        address: chosen.address.clone(),
        public_key: chosen.public_key.clone(),
        node_type: chosen.node_type.clone(),
        chosen_at: now,
        expires_at: now + ttl,
    };
    save_vanguard(&record);
    eprintln!(
        "[vanguard] pinned second hop {} for {} days",
        chosen.address, days
    );

    record.to_hop()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_guard(offset_secs: i64) -> GuardRecord {
        let now = chrono::Utc::now().timestamp();
        GuardRecord {
            address: "127.0.0.1:9001".to_string(),
            public_key: "aabbcc".to_string(),
            node_type: "guard".to_string(),
            chosen_at: now,
            last_seen: now + offset_secs,
        }
    }

    #[test]
    fn guard_not_expired_when_fresh() {
        let g = fresh_guard(0);
        assert!(!g.is_expired(), "a just-seen guard must not be expired");
    }

    #[test]
    fn guard_expired_after_ttl() {
        let now = chrono::Utc::now().timestamp();
        let g = GuardRecord {
            address: "127.0.0.1:9001".to_string(),
            public_key: "aabbcc".to_string(),
            node_type: "guard".to_string(),
            chosen_at: now - 90_000,
            last_seen: now - 90_000, // 25 hours ago
        };
        assert!(g.is_expired(), "guard last seen >24h ago must be expired");
    }

    #[test]
    fn guard_to_hop_parses_address() {
        let g = fresh_guard(0);
        let hop = g.to_hop().expect("to_hop must succeed for valid address");
        assert_eq!(hop.address.to_string(), "127.0.0.1:9001");
        assert_eq!(hop.public_key, "aabbcc");
    }

    #[test]
    fn guard_to_hop_fails_invalid_address() {
        let mut g = fresh_guard(0);
        g.address = "not-a-valid-address".to_string();
        assert!(g.to_hop().is_none(), "invalid address must return None");
    }

    #[test]
    fn vanguard_not_expired_when_fresh() {
        let now = chrono::Utc::now().timestamp();
        let v = VanguardRecord {
            address: "127.0.0.1:9002".to_string(),
            public_key: "ddeeff".to_string(),
            node_type: "relay".to_string(),
            chosen_at: now,
            expires_at: now + 86_400 * 2, // 2 days from now
        };
        assert!(
            !v.is_expired(),
            "vanguard expiring in the future must not be expired"
        );
        assert!(v.days_remaining() > 0, "days_remaining must be positive");
    }

    #[test]
    fn vanguard_expired_in_past() {
        let now = chrono::Utc::now().timestamp();
        let v = VanguardRecord {
            address: "127.0.0.1:9002".to_string(),
            public_key: "ddeeff".to_string(),
            node_type: "relay".to_string(),
            chosen_at: now - 200_000,
            expires_at: now - 1, // expired 1 second ago
        };
        assert!(
            v.is_expired(),
            "vanguard with past expires_at must be expired"
        );
        assert_eq!(
            v.days_remaining(),
            0,
            "days_remaining must be 0 when expired"
        );
    }

    #[test]
    fn vanguard_to_hop_parses_address() {
        let now = chrono::Utc::now().timestamp();
        let v = VanguardRecord {
            address: "10.0.0.1:443".to_string(),
            public_key: "112233".to_string(),
            node_type: "relay".to_string(),
            chosen_at: now,
            expires_at: now + 86_400,
        };
        let hop = v.to_hop().expect("vanguard to_hop must succeed");
        assert_eq!(hop.address.to_string(), "10.0.0.1:443");
    }

    // ── Guard SET (F-031 core, F-034/Phase 3 Part 1) ────────────────────

    fn set_candidate(idx: u8, fingerprint: &str) -> crate::directory::RemoteNode {
        crate::directory::RemoteNode {
            public_key: format!("pk{idx}"),
            address: format!("{idx}.0.0.{idx}:900{idx}"),
            node_type: "guard".to_string(),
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
            network_attribution: None,
        }
    }

    fn no_exclusions() -> std::collections::HashSet<String> {
        std::collections::HashSet::new()
    }

    /// ADR 0013 §4 step 1: a candidate the client has already scored below
    /// the guard reputation floor must never be pinned. Before this was
    /// enforced, `construct_set` walked candidates in list order applying
    /// only the diversity check, so a blacklisted node sitting first in the
    /// list became Primary — and pinning then kept it there for the life of
    /// the set, which made the reputation blacklist a no-op for guards.
    #[test]
    fn construct_set_never_pins_a_candidate_below_the_reputation_floor() {
        let candidates: Vec<crate::directory::RemoteNode> = (1..=6u8)
            .map(|i| set_candidate(i, &format!("fp{i}")))
            .collect();
        let worst = candidates[0].address.clone();

        let mut rep = crate::reputation::ReputationStore::default();
        for _ in 0..5 {
            rep.record_circuit_failure(&worst);
        }
        assert!(
            rep.score(&worst) < GUARD_REPUTATION_FLOOR,
            "fixture must actually drop the first candidate below the floor"
        );

        let set = construct_set(&candidates, &no_exclusions(), Some(&rep))
            .expect("five healthy candidates still fill a 4-set");
        assert!(
            !set.members.iter().any(|m| m.address == worst),
            "a candidate below the reputation floor must not be pinned at all"
        );
        assert_eq!(set.members.len(), GUARD_SET_SIZE);
    }

    /// The floor must not be applied when there is no reputation data —
    /// that is a fresh client, not a reason to refuse every guard.
    #[test]
    fn construct_set_without_reputation_admits_every_candidate() {
        let candidates: Vec<crate::directory::RemoteNode> = (1..=6u8)
            .map(|i| set_candidate(i, &format!("fp{i}")))
            .collect();
        let with_none = construct_set(&candidates, &no_exclusions(), None).expect("set");
        let empty = crate::reputation::ReputationStore::default();
        let with_empty = construct_set(&candidates, &no_exclusions(), Some(&empty)).expect("set");
        assert_eq!(with_none.members.len(), GUARD_SET_SIZE);
        assert_eq!(
            with_empty.members.len(),
            GUARD_SET_SIZE,
            "an empty store scores every node at SCORE_INITIAL == the floor"
        );
    }

    #[test]
    fn meets_reputation_floor_matches_check_and_rotate() {
        let mut rep = crate::reputation::ReputationStore::default();
        let addr = "9.0.0.9:9009";
        assert!(
            meets_reputation_floor(Some(&rep), addr),
            "an unscored node sits at SCORE_INITIAL and must pass"
        );
        assert!(meets_reputation_floor(None, addr));
        for _ in 0..5 {
            rep.record_circuit_failure(addr);
        }
        assert!(!meets_reputation_floor(Some(&rep), addr));
        assert!(
            rep.score(addr) < GUARD_REPUTATION_FLOOR,
            "the helper and check_and_rotate must agree on the same floor"
        );
    }

    #[test]
    fn construct_set_picks_diverse_members() {
        // 6 candidates, distinct fingerprints, distinct /16s each (see
        // set_candidate's address pattern) — enough to fill a 4-set.
        let candidates: Vec<crate::directory::RemoteNode> = (1..=6u8)
            .map(|i| set_candidate(i, &format!("fp{i}")))
            .collect();
        let set = construct_set(&candidates, &no_exclusions(), None)
            .expect("6 mutually-diverse candidates must fill a 4-set");
        assert_eq!(set.members.len(), GUARD_SET_SIZE);
        let primaries = set
            .members
            .iter()
            .filter(|m| m.role == GuardSetRole::Primary)
            .count();
        assert_eq!(primaries, GUARD_SET_PRIMARY_COUNT);
        assert_eq!(
            set.members.len() - primaries,
            GUARD_SET_SIZE - GUARD_SET_PRIMARY_COUNT
        );
        // No two members share a fingerprint.
        let mut fps: Vec<&str> = set.members.iter().map(|m| m.fingerprint.as_str()).collect();
        fps.sort();
        fps.dedup();
        assert_eq!(
            fps.len(),
            set.members.len(),
            "construct_set must not pick duplicate fingerprints"
        );
    }

    #[test]
    fn construct_set_fails_closed_when_undiverse() {
        // Only 2 distinct candidates (sharing a fingerprint counts as 1
        // usable identity) — can never fill a mutually-diverse 4-set.
        let candidates = vec![set_candidate(1, "SAME"), set_candidate(2, "SAME")];
        assert!(
            construct_set(&candidates, &no_exclusions(), None).is_none(),
            "must fail closed (None), not return a partial or non-diverse set"
        );
    }

    #[test]
    fn active_returns_a_primary_member() {
        let candidates: Vec<crate::directory::RemoteNode> = (1..=6u8)
            .map(|i| set_candidate(i, &format!("fp{i}")))
            .collect();
        let set = construct_set(&candidates, &no_exclusions(), None).unwrap();
        let active = set
            .active()
            .expect("a freshly constructed set must have an active primary");
        assert_eq!(active.role, GuardSetRole::Primary);
    }

    // ── Rotation triggers (F-031 confirmed design, 2026-08-10) ──────────

    fn set_member(
        idx: u8,
        fingerprint: &str,
        role: GuardSetRole,
        last_seen: i64,
    ) -> GuardSetMember {
        GuardSetMember {
            address: format!("{idx}.0.0.{idx}:900{idx}"),
            public_key: format!("pk{idx}"),
            node_type: "guard".to_string(),
            fingerprint: fingerprint.to_string(),
            family: Vec::new(),
            network_attribution: None,
            ml_kem_768: String::new(),
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at: last_seen,
            last_seen,
            role,
            settle_until: None,
        }
    }

    fn clean_input() -> GuardCheckInput {
        GuardCheckInput {
            in_consensus: true,
            revoked: false,
            reputation_score: Some(50.0),
            user_requested: false,
        }
    }

    /// Default guard_lifetime_days (60) in seconds — the "not testing
    /// TenureExpired" value for every pre-existing test in this module,
    /// none of which ever construct a member with a chosen_at gap
    /// remotely close to 60 days.
    const TEST_GUARD_LIFETIME_SECS: i64 = 60 * 86_400;

    #[test]
    fn each_trigger_fires_independently() {
        let now = 1_000_000i64;
        let fresh = set_member(1, "G1", GuardSetRole::Primary, now);

        assert_eq!(
            triggers_for(&fresh, &clean_input(), now, TEST_GUARD_LIFETIME_SECS),
            vec![]
        );

        let revoked = GuardCheckInput {
            revoked: true,
            ..clean_input()
        };
        assert_eq!(
            triggers_for(&fresh, &revoked, now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::Revoked]
        );

        let removed = GuardCheckInput {
            in_consensus: false,
            ..clean_input()
        };
        assert_eq!(
            triggers_for(&fresh, &removed, now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::RemovedFromConsensus]
        );

        let low_rep = GuardCheckInput {
            reputation_score: Some(24.9),
            ..clean_input()
        };
        assert_eq!(
            triggers_for(&fresh, &low_rep, now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::LowReputation]
        );

        let requested = GuardCheckInput {
            user_requested: true,
            ..clean_input()
        };
        assert_eq!(
            triggers_for(&fresh, &requested, now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::UserRequested]
        );

        let stale = set_member(
            1,
            "G1",
            GuardSetRole::Primary,
            now - GUARD_UNREACHABLE_SECS - 1,
        );
        assert_eq!(
            triggers_for(&stale, &clean_input(), now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::Unreachable]
        );
    }

    #[test]
    fn reputation_floor_is_strict_and_matches_score_initial() {
        let now = 1_000_000i64;
        let member = set_member(1, "G1", GuardSetRole::Primary, now);
        // Exactly at SCORE_INITIAL: must NOT trigger (never-scored guard).
        let at_initial = GuardCheckInput {
            reputation_score: Some(crate::reputation::SCORE_INITIAL),
            ..clean_input()
        };
        assert!(triggers_for(&member, &at_initial, now, TEST_GUARD_LIFETIME_SECS).is_empty());
        // One hundredth below: must trigger.
        let just_below = GuardCheckInput {
            reputation_score: Some(crate::reputation::SCORE_INITIAL - 0.01),
            ..clean_input()
        };
        assert_eq!(
            triggers_for(&member, &just_below, now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::LowReputation]
        );
    }

    #[test]
    fn no_reputation_signal_never_triggers() {
        let now = 1_000_000i64;
        let member = set_member(1, "G1", GuardSetRole::Primary, now);
        let never_scored = GuardCheckInput {
            reputation_score: None,
            ..clean_input()
        };
        assert!(
            triggers_for(&member, &never_scored, now, TEST_GUARD_LIFETIME_SECS).is_empty(),
            "a guard with no reputation signal yet must not be treated as a bad one"
        );
    }

    #[test]
    fn unreachable_boundary_is_strictly_greater_than() {
        let now = 1_000_000i64;
        let exactly_3h = set_member(1, "G1", GuardSetRole::Primary, now - GUARD_UNREACHABLE_SECS);
        assert!(
            triggers_for(&exactly_3h, &clean_input(), now, TEST_GUARD_LIFETIME_SECS).is_empty(),
            "exactly 3h must not yet trigger — spec says '> 3h'"
        );
        let over_3h = set_member(
            1,
            "G1",
            GuardSetRole::Primary,
            now - GUARD_UNREACHABLE_SECS - 1,
        );
        assert_eq!(
            triggers_for(&over_3h, &clean_input(), now, TEST_GUARD_LIFETIME_SECS),
            vec![RotationTrigger::Unreachable]
        );
    }

    #[test]
    fn recovered_member_does_not_retroactively_trigger() {
        // A member unreachable at an earlier check, whose last_seen has
        // since been refreshed by a successful probe (that refresh is the
        // caller's job, not this function's — simulated here by simply
        // constructing the member with a recent last_seen) must not fire,
        // even though it "was" over the threshold at some point in the
        // past. triggers_for has no memory between calls — this is true
        // by construction, but worth asserting explicitly as the intended
        // behavior, not an accident.
        let now = 1_000_000i64;
        let recovered = set_member(1, "G1", GuardSetRole::Primary, now - 60);
        assert!(triggers_for(&recovered, &clean_input(), now, TEST_GUARD_LIFETIME_SECS).is_empty());
    }

    #[test]
    fn multiple_simultaneous_triggers_are_all_reported() {
        let now = 1_000_000i64;
        let member = set_member(
            1,
            "G1",
            GuardSetRole::Primary,
            now - GUARD_UNREACHABLE_SECS - 1,
        );
        let input = GuardCheckInput {
            in_consensus: true,
            revoked: true,
            reputation_score: Some(10.0),
            user_requested: false,
        };
        let fired = triggers_for(&member, &input, now, TEST_GUARD_LIFETIME_SECS);
        assert_eq!(
            fired.len(),
            3,
            "revoked + low reputation + unreachable must all be reported"
        );
        assert!(fired.contains(&RotationTrigger::Revoked));
        assert!(fired.contains(&RotationTrigger::LowReputation));
        assert!(fired.contains(&RotationTrigger::Unreachable));
    }

    fn two_primary_two_warm_set(now: i64) -> GuardSet {
        GuardSet {
            members: vec![
                set_member(1, "G1", GuardSetRole::Primary, now),
                set_member(2, "G2", GuardSetRole::Primary, now),
                set_member(3, "G3", GuardSetRole::Warm, now - 100),
                set_member(4, "G4", GuardSetRole::Warm, now - 50),
            ],
        }
    }

    #[test]
    fn check_and_rotate_promotes_oldest_warm_and_logs_all_triggers() {
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                ..clean_input()
            },
        );

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );

        assert_eq!(
            events.len(),
            1,
            "exactly one rotation for one triggered primary"
        );
        let ev = &events[0];
        assert_eq!(ev.old_address, "1.0.0.1:9001");
        // G3 (chosen_at now-100) is older than G4 (now-50) — promote G3.
        assert_eq!(ev.new_address, Some("3.0.0.3:9003".to_string()));
        assert_eq!(ev.triggers, vec![RotationTrigger::Revoked]);

        assert!(
            !set.members.iter().any(|m| m.address == "1.0.0.1:9001"),
            "revoked primary must be removed"
        );
        let promoted = set
            .members
            .iter()
            .find(|m| m.address == "3.0.0.3:9003")
            .unwrap();
        assert_eq!(promoted.role, GuardSetRole::Primary);
        assert!(
            promoted.settle_until.is_some(),
            "promoted member must carry a settle window"
        );
        let deadline = promoted.settle_until.unwrap();
        assert!(
            deadline > now + WARM_PROMOTION_SETTLE_MIN_SECS - 1
                && deadline <= now + WARM_PROMOTION_SETTLE_MAX_SECS,
            "settle deadline {deadline} must land within [now+{}, now+{}]",
            WARM_PROMOTION_SETTLE_MIN_SECS,
            WARM_PROMOTION_SETTLE_MAX_SECS
        );
    }

    #[test]
    fn check_and_rotate_dedupes_to_one_rotation_per_member() {
        // Same member triggered by revoked AND low reputation AND
        // unreachable simultaneously — must still be exactly one event,
        // not three.
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        // Make G1 unreachable too.
        set.members[0].last_seen = now - GUARD_UNREACHABLE_SECS - 1;
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                reputation_score: Some(5.0),
                ..clean_input()
            },
        );

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].triggers.len(), 3);
    }

    /// F-042. `refill_warm_slot` used to be called with the caller's
    /// `excluded` snapshot unmodified — a stale, pre-cycle set that has no
    /// idea a fingerprint is BEING evicted in this very call, since the
    /// caller (`probe_and_rotate`) only persists the exclusion AFTER
    /// `check_and_rotate` returns. Revoked relays stay listed in the fresh
    /// candidate array (revocation is a flag, not delisting — unlike
    /// `RemovedFromConsensus`, which is structurally safe here because a
    /// removed relay is, by definition, absent from the same `candidates`
    /// slice refill draws from), so the revoked guard being rotated out
    /// this cycle was the single most likely candidate to be immediately
    /// re-selected into the very slot it just vacated — defeating F-031's
    /// no-re-eligibility guarantee at the exact moment it was supposed to
    /// apply, before `ExcludedGuards` was ever written to disk. This is
    /// the test that would have caught it: the ONLY refill candidate
    /// offered is G1 itself, so if the fix regresses, G1 reappears.
    #[test]
    fn revoked_guard_cannot_refill_its_own_vacated_slot_same_cycle() {
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                ..clean_input()
            },
        );

        // Same fingerprint AND address as the member about to be evicted —
        // still present in the fresh candidate list because revocation
        // doesn't remove a relay from consensus, it flags it.
        let candidates = vec![set_candidate(1, "G1")];

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &candidates,
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );

        assert_eq!(events.len(), 1);
        assert!(
            events[0].warrants_permanent_exclusion(),
            "revoked must warrant exclusion"
        );
        assert_eq!(events[0].old_fingerprint, "G1");
        assert!(
            !set.members.iter().any(|m| m.fingerprint == "G1"),
            "revoked guard must not be re-selected into its own vacated slot within the same check_and_rotate() call"
        );
        assert_eq!(
            set.members.len(),
            3,
            "refill must find no eligible candidate (G1 was the only one offered) and leave \
             the set at 3, not silently re-admit the guard it just excluded"
        );
    }

    #[test]
    fn unconditional_trigger_removes_even_with_no_warm_available() {
        let now = 1_000_000i64;
        let mut set = GuardSet {
            members: vec![
                set_member(1, "G1", GuardSetRole::Primary, now),
                set_member(2, "G2", GuardSetRole::Primary, now),
            ],
        };
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                ..clean_input()
            },
        );

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );
        assert_eq!(
            events.len(),
            1,
            "removal without a promotion is still a reportable event — F-031 needs it \
             to know the fingerprint warrants permanent exclusion"
        );
        assert_eq!(events[0].old_address, "1.0.0.1:9001");
        assert_eq!(events[0].old_fingerprint, "G1");
        assert_eq!(
            events[0].new_address, None,
            "no promotion — there's nothing to promote into the vacated slot"
        );
        assert!(
            events[0].warrants_permanent_exclusion(),
            "revoked must warrant exclusion"
        );
        assert!(
            !set.members.iter().any(|m| m.address == "1.0.0.1:9001"),
            "revoked member must be removed even with no warm replacement — never kept active for headcount"
        );
        assert_eq!(set.members.len(), 1);
    }

    #[test]
    fn gated_trigger_keeps_member_when_no_warm_available() {
        let now = 1_000_000i64;
        let mut set = GuardSet {
            members: vec![
                set_member(1, "G1", GuardSetRole::Primary, now),
                set_member(2, "G2", GuardSetRole::Primary, now),
            ],
        };
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                reputation_score: Some(5.0),
                ..clean_input()
            },
        );

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );
        assert!(events.is_empty());
        assert!(
            set.members.iter().any(|m| m.address == "1.0.0.1:9001"),
            "a merely-degraded primary must stay in service rather than dropping below \
             GUARD_SET_PRIMARY_COUNT primaries when nothing is available to replace it"
        );
        assert_eq!(
            set.members.len(),
            2,
            "gated trigger must not shrink the set when unfilled"
        );
    }

    #[test]
    fn tenure_expired_fires_and_rotates_when_warm_available() {
        // guard_lifetime_secs deliberately small and test-local (not
        // TEST_GUARD_LIFETIME_SECS's 60-day default) so this test doesn't
        // need unrealistic day-scale offsets. chosen_at old, last_seen
        // fresh — isolates TenureExpired from Unreachable so exactly one
        // trigger fires, matching each_trigger_fires_independently's
        // one-trigger-at-a-time discipline.
        let now = 1_000_000i64;
        let guard_lifetime_secs = 1_000i64;
        let member = |idx: u8, fp: &str, role: GuardSetRole, chosen_at: i64| GuardSetMember {
            address: format!("{idx}.0.0.{idx}:900{idx}"),
            public_key: format!("pk{idx}"),
            node_type: "guard".to_string(),
            fingerprint: fp.to_string(),
            family: Vec::new(),
            network_attribution: None,
            ml_kem_768: String::new(),
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at,
            last_seen: now,
            role,
            settle_until: None,
        };
        let mut set = GuardSet {
            members: vec![
                member(
                    1,
                    "G1",
                    GuardSetRole::Primary,
                    now - guard_lifetime_secs - 1,
                ),
                member(2, "G2", GuardSetRole::Primary, now),
                member(3, "G3", GuardSetRole::Warm, now - 100),
                member(4, "G4", GuardSetRole::Warm, now - 50),
            ],
        };
        let mut inputs = std::collections::HashMap::new();
        inputs.insert("1.0.0.1:9001".to_string(), clean_input());

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            guard_lifetime_secs,
        );

        assert_eq!(
            events.len(),
            1,
            "exactly one rotation for the tenure-expired primary"
        );
        let ev = &events[0];
        assert_eq!(ev.old_address, "1.0.0.1:9001");
        assert_eq!(ev.triggers, vec![RotationTrigger::TenureExpired]);
        assert_eq!(
            ev.new_address,
            Some("3.0.0.3:9003".to_string()),
            "oldest warm (G3, chosen_at now-100) promoted over G4 (now-50)"
        );
        assert!(
            !ev.warrants_permanent_exclusion(),
            "aging out past the tenure cap is not evidence of untrustworthiness — \
             must not warrant permanent exclusion"
        );
        assert!(
            !set.members.iter().any(|m| m.address == "1.0.0.1:9001"),
            "tenure-expired primary must be removed when a warm replacement is available"
        );
    }

    #[test]
    fn tenure_expired_gated_keeps_member_when_no_warm_available() {
        // The test that actually proves TenureExpired is gated, not
        // unconditional (confirmed 2026-08-12, same bucket as Unreachable/
        // LowReputation): with no Warm replacement available, the
        // tenure-expired primary must stay in service rather than being
        // forcibly dropped, same as gated_trigger_keeps_member_when_no_warm_available
        // already proves for LowReputation.
        let now = 1_000_000i64;
        let guard_lifetime_secs = 1_000i64;
        let member = |idx: u8, fp: &str, chosen_at: i64| GuardSetMember {
            address: format!("{idx}.0.0.{idx}:900{idx}"),
            public_key: format!("pk{idx}"),
            node_type: "guard".to_string(),
            fingerprint: fp.to_string(),
            family: Vec::new(),
            network_attribution: None,
            ml_kem_768: String::new(),
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at,
            last_seen: now,
            role: GuardSetRole::Primary,
            settle_until: None,
        };
        let mut set = GuardSet {
            members: vec![
                member(1, "G1", now - guard_lifetime_secs - 1),
                member(2, "G2", now),
            ],
        };
        let mut inputs = std::collections::HashMap::new();
        inputs.insert("1.0.0.1:9001".to_string(), clean_input());

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            guard_lifetime_secs,
        );

        assert!(
            events.is_empty(),
            "gated trigger with no replacement available must not force a rotation"
        );
        assert!(
            set.members.iter().any(|m| m.address == "1.0.0.1:9001"),
            "tenure-expired primary must stay in service when nothing is available to \
             replace it — this is the test that actually proves TenureExpired is gated, \
             not unconditional, not just that it's declared that way"
        );
        assert_eq!(
            set.members.len(),
            2,
            "gated trigger must not shrink the set when unfilled"
        );
    }

    #[test]
    fn refill_diversity_checks_against_newly_promoted_member_too() {
        // After G1 rotates out and G3 (warm) is promoted, the refill
        // candidate pool contains one node that shares a fingerprint with
        // G3 (the just-promoted member, not one of the original two
        // primaries) and one genuinely diverse node. Only the diverse one
        // may be picked — proves refill checks against the *post*-
        // promotion member set, not a stale pre-rotation snapshot.
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                ..clean_input()
            },
        );

        let candidates = vec![
            {
                let mut n = set_candidate(9, "G3"); // same fingerprint as promoted G3
                n.address = "9.0.0.9:9009".to_string();
                n
            },
            set_candidate(7, "FRESH"),
        ];

        check_and_rotate(
            &mut set,
            &inputs,
            &candidates,
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );

        assert_eq!(
            set.members.len(),
            GUARD_SET_SIZE,
            "vacated warm slot must be refilled"
        );
        assert!(
            set.members.iter().any(|m| m.fingerprint == "FRESH"),
            "the genuinely diverse candidate must be the one refilled in"
        );
        assert!(
            !set.members.iter().any(|m| m.address == "9.0.0.9:9009"),
            "the candidate sharing a fingerprint with the just-promoted member must be rejected"
        );
    }

    // ── F-031 guard re-eligibility (confirmed design, 2026-08-11) ───────

    #[test]
    fn warrants_permanent_exclusion_matches_the_confirmed_rule() {
        // Revoked/RemovedFromConsensus: yes. Unreachable/LowReputation/
        // UserRequested: no. Exhaustive per-trigger check, not just the
        // two positive cases — the negative cases are equally load-bearing
        // for this rule (a false positive here would silently and
        // permanently ban a guard for a merely transient signal).
        assert!(RotationTrigger::Revoked.warrants_permanent_exclusion());
        assert!(RotationTrigger::RemovedFromConsensus.warrants_permanent_exclusion());
        assert!(!RotationTrigger::Unreachable.warrants_permanent_exclusion());
        assert!(!RotationTrigger::LowReputation.warrants_permanent_exclusion());
        assert!(!RotationTrigger::UserRequested.warrants_permanent_exclusion());
    }

    #[test]
    fn rotation_event_warrants_exclusion_iff_any_trigger_does() {
        let event_revoked = RotationEvent {
            old_address: "1.0.0.1:9001".into(),
            old_fingerprint: "G1".into(),
            new_address: None,
            triggers: vec![RotationTrigger::Revoked],
        };
        assert!(event_revoked.warrants_permanent_exclusion());

        // Revoked mixed in with gated triggers — still warrants exclusion;
        // one qualifying trigger is enough (matches check_and_rotate's own
        // "log all, but the presence of any unconditional trigger governs"
        // shape).
        let event_mixed = RotationEvent {
            old_address: "1.0.0.1:9001".into(),
            old_fingerprint: "G1".into(),
            new_address: Some("2.0.0.2:9002".into()),
            triggers: vec![
                RotationTrigger::Unreachable,
                RotationTrigger::RemovedFromConsensus,
            ],
        };
        assert!(event_mixed.warrants_permanent_exclusion());

        // Only gated/UserRequested triggers — must NOT warrant exclusion.
        let event_transient = RotationEvent {
            old_address: "1.0.0.1:9001".into(),
            old_fingerprint: "G1".into(),
            new_address: Some("2.0.0.2:9002".into()),
            triggers: vec![RotationTrigger::Unreachable, RotationTrigger::LowReputation],
        };
        assert!(!event_transient.warrants_permanent_exclusion());

        let event_user_requested = RotationEvent {
            old_address: "1.0.0.1:9001".into(),
            old_fingerprint: "G1".into(),
            new_address: None,
            triggers: vec![RotationTrigger::UserRequested],
        };
        assert!(
            !event_user_requested.warrants_permanent_exclusion(),
            "UserRequested is unconditional but NOT permanently excluded per the confirmed rule"
        );
    }

    #[test]
    fn check_and_rotate_reports_exclusion_worthy_removal_with_promotion_too() {
        // Revoked WITH a warm replacement available — the promotion path,
        // not the no-replacement path already covered by
        // unconditional_trigger_removes_even_with_no_warm_available.
        // Confirms old_fingerprint/warrants_permanent_exclusion are
        // populated correctly on this path too, not just the no-warm one.
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                ..clean_input()
            },
        );

        let events = check_and_rotate(
            &mut set,
            &inputs,
            &[],
            &no_exclusions(),
            now,
            TEST_GUARD_LIFETIME_SECS,
        );
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].old_fingerprint, "G1");
        assert_eq!(events[0].new_address, Some("3.0.0.3:9003".to_string()));
        assert!(events[0].warrants_permanent_exclusion());
    }

    #[test]
    fn construct_set_never_selects_a_permanently_excluded_fingerprint() {
        // 7 candidates, one of which (G4) is otherwise perfectly eligible
        // (online, diverse /16, unique fingerprint) but is in `excluded`.
        // A fresh construct_set() call must skip it exactly like an
        // offline node, filling the 4-set from the remaining 6.
        let candidates: Vec<crate::directory::RemoteNode> = (1..=7u8)
            .map(|i| set_candidate(i, &format!("G{i}")))
            .collect();
        let mut excluded = std::collections::HashSet::new();
        excluded.insert("G4".to_string());

        let set = construct_set(&candidates, &excluded, None)
            .expect("6 remaining eligible candidates must still fill a 4-set");
        assert!(
            !set.members.iter().any(|m| m.fingerprint == "G4"),
            "permanently-excluded fingerprint must never be selected, even though otherwise eligible"
        );
    }

    #[test]
    fn refill_never_reselects_a_permanently_excluded_fingerprint() {
        // G1 (revoked) rotates out and G3 (warm) is promoted, vacating a
        // warm slot. The refill candidate pool contains a permanently-
        // excluded fingerprint (G9, otherwise perfectly diverse/eligible)
        // and one genuinely fresh candidate — only the fresh one may be
        // picked, proving refill_warm_slot's exclusion filter is live
        // when reached through check_and_rotate, not just in isolation.
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        let mut inputs = std::collections::HashMap::new();
        inputs.insert(
            "1.0.0.1:9001".to_string(),
            GuardCheckInput {
                revoked: true,
                ..clean_input()
            },
        );

        let candidates = vec![set_candidate(9, "EXCLUDED"), set_candidate(8, "FRESH")];
        let mut excluded = std::collections::HashSet::new();
        excluded.insert("EXCLUDED".to_string());

        check_and_rotate(
            &mut set,
            &inputs,
            &candidates,
            &excluded,
            now,
            TEST_GUARD_LIFETIME_SECS,
        );

        assert_eq!(
            set.members.len(),
            GUARD_SET_SIZE,
            "vacated warm slot must be refilled"
        );
        assert!(
            set.members.iter().any(|m| m.fingerprint == "FRESH"),
            "the non-excluded candidate must be the one refilled in"
        );
        assert!(
            !set.members.iter().any(|m| m.fingerprint == "EXCLUDED"),
            "the permanently-excluded fingerprint must never be re-selected during refill"
        );
    }

    #[test]
    fn empty_fingerprint_is_never_treated_as_excluded() {
        // Same "empty fingerprint never matches" convention as diversity
        // checking (F-034/Phase 3 Part 1) — a candidate sourced outside
        // verified consensus (empty fingerprint) must never be excluded
        // just because the excluded set happens to be non-empty, and an
        // empty string must never accidentally end up acting as a
        // wildcard exclusion against every other empty-fingerprint node.
        //
        // Exactly GUARD_SET_SIZE (4) mutually-diverse candidates, one with
        // an empty fingerprint — deliberately not more than 4, so there is
        // no weighted-random CHOICE for construct_set to make (with more
        // eligible candidates than slots, which 4 get picked is genuinely
        // random and this assertion would be flaky). With exactly 4
        // required and 4 offered, success/failure itself is the proof: if
        // the empty-fingerprint one were wrongly excluded, only 3 would
        // remain and construct_set would fail closed (None); succeeding
        // proves it was available for selection.
        let mut candidates: Vec<crate::directory::RemoteNode> = (1..=4u8)
            .map(|i| set_candidate(i, &format!("G{i}")))
            .collect();
        candidates[0].fingerprint = String::new(); // sourced outside consensus
        let mut excluded = std::collections::HashSet::new();
        excluded.insert(String::new()); // defensive: must never match, even if present

        let set = construct_set(&candidates, &excluded, None).expect(
            "empty-fingerprint candidate must remain eligible — if it were wrongly excluded, \
             only 3 of the 4 required candidates would remain and this would fail closed",
        );
        assert!(
            set.members.iter().any(|m| m.fingerprint.is_empty()),
            "an empty-fingerprint candidate must not be excluded just because \
             an (invalid) empty string sits in the excluded set"
        );
    }

    #[test]
    fn excluded_guards_serde_round_trip() {
        // load_excluded()/save_excluded() go through real file I/O
        // (~/.zero/guard_excluded.json) — this module has no existing
        // convention for testing that path via HOME manipulation (neither
        // GuardRecord's nor GuardSet's own load()/save() are tested that
        // way either), so this tests the actual risk directly: does
        // ExcludedGuards serialize/deserialize correctly. That's the part
        // load_excluded()/save_excluded() add on top of plain file I/O.
        let mut excluded = ExcludedGuards::default();
        excluded.fingerprints.insert("G1".to_string());
        excluded.fingerprints.insert("G2".to_string());

        let json = serde_json::to_string(&excluded).expect("must serialize");
        let round_tripped: ExcludedGuards = serde_json::from_str(&json).expect("must deserialize");
        assert_eq!(round_tripped.fingerprints, excluded.fingerprints);
    }

    // ── Guard-set wiring, Step B (2026-08-11) ────────────────────────────
    //
    // load_or_construct_set() is the first thing in this module to touch
    // real HOME-based persistence in a test — guard_set_path()/
    // guard_excluded_path() hardcode std::env::var("HOME") internally
    // (unlike hs_vanguard.rs's manager, which takes an injectable
    // directory — refactoring guard.rs's persistence layer to match would
    // be its own out-of-scope change, not part of "wire construct_set()").
    // HOME is process-global env state, so every test touching it holds
    // HOME_MUTEX for its duration — same convention as ZERO_DEV_DIRAUTH's
    // ENV_MUTEX in client.rs/vpn.rs's F-033 tests.
    //
    // Reachability needs a REAL responder, not a mock — is_reachable()
    // sends a real V3 liveness probe cell and waits for any real reply.
    // Diversity
    // needs candidates on genuinely distinct /16s (same_subnet compares
    // the first two IPv4 octets), which loopback can give without any
    // real external network traffic: 127.0.0.0/8 is entirely loopback, so
    // 127.0.0.1/127.1.0.1/127.2.0.1/127.3.0.1 are all real, bindable,
    // locally-reachable addresses on four distinct /16s — confirmed
    // bindable in this environment before relying on it here.

    static HOME_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Bind a UDP responder that answers ANY datagram with one byte —
    /// matches is_reachable()'s only requirement (some reply within its
    /// own ~3s internal timeout). Returns the bound address.
    async fn spawn_fake_relay(bind_addr: &str) -> String {
        let sock = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .expect("bind fake relay");
        let addr = sock.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            // Wide enough for a whole 1320-byte probe cell.
            let mut buf = [0u8; 2048];
            loop {
                match sock.recv_from(&mut buf).await {
                    Ok((_, peer)) => {
                        let _ = sock.send_to(&[0u8], peer).await;
                    }
                    Err(_) => return,
                }
            }
        });
        addr
    }

    fn step_b_candidate(address: &str, fingerprint: &str) -> crate::directory::RemoteNode {
        crate::directory::RemoteNode {
            public_key: format!("pk-{fingerprint}"),
            address: address.to_string(),
            node_type: "guard".to_string(),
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
            network_attribution: None,
        }
    }

    #[test]
    fn probe_pool_cap_is_3x_guard_set_size() {
        assert_eq!(GUARD_PROBE_POOL_CAP, GUARD_SET_SIZE * 3);
    }

    #[tokio::test]
    async fn probe_reachable_returns_empty_for_empty_input() {
        assert!(probe_reachable(&[]).await.is_empty());
    }

    #[tokio::test]
    async fn probe_reachable_partitions_reachable_from_unreachable() {
        let live_addr = spawn_fake_relay("127.0.0.1:0").await;
        // Port 1 — nothing listens there, same "definitely unreachable"
        // convention already used by F-033's own tests
        // (network_unreachable_still_falls_back_to_localhost).
        let dead_addr = "127.0.0.1:1".to_string();

        let candidates = vec![
            step_b_candidate(&live_addr, "LIVE"),
            step_b_candidate(&dead_addr, "DEAD"),
        ];

        let reachable = probe_reachable(&candidates).await;
        assert_eq!(reachable.len(), 1);
        assert_eq!(reachable[0].fingerprint, "LIVE");
    }

    #[tokio::test]
    async fn load_or_construct_set_builds_saves_and_reuses_the_persisted_set() {
        let _guard = HOME_MUTEX.lock().await;
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());

        let a1 = spawn_fake_relay("127.0.0.1:0").await;
        let a2 = spawn_fake_relay("127.1.0.1:0").await;
        let a3 = spawn_fake_relay("127.2.0.1:0").await;
        let a4 = spawn_fake_relay("127.3.0.1:0").await;
        let candidates = vec![
            step_b_candidate(&a1, "G1"),
            step_b_candidate(&a2, "G2"),
            step_b_candidate(&a3, "G3"),
            step_b_candidate(&a4, "G4"),
        ];
        let excluded = std::collections::HashSet::new();

        let first = load_or_construct_set(&candidates, &excluded, None).await;
        assert!(
            first.is_some(),
            "4 reachable diverse candidates must build a set"
        );
        let saved_after_first = load_set().expect("must be persisted after first call");
        let first_chosen_at = saved_after_first.members[0].chosen_at;

        // Second call must reuse the persisted set, not rebuild it — proven
        // by the persisted chosen_at timestamp being unchanged (a rebuild
        // would stamp a fresh `now`). This is the exact F-029-shaped
        // mistake (fresh state on every call, defeating the whole point of
        // persistent pinning) Step B exists to avoid.
        let second = load_or_construct_set(&candidates, &excluded, None).await;
        assert!(second.is_some());
        let saved_after_second = load_set().expect("still persisted");
        assert_eq!(
            saved_after_second.members[0].chosen_at, first_chosen_at,
            "second call must reuse the persisted set, not silently rebuild it"
        );

        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }

    #[tokio::test]
    async fn load_or_construct_set_returns_none_when_nothing_reachable_and_nothing_persisted() {
        let _guard = HOME_MUTEX.lock().await;
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());

        let candidates = vec![
            step_b_candidate("127.0.0.1:1", "D1"),
            step_b_candidate("127.1.0.1:1", "D2"),
        ];
        let excluded = std::collections::HashSet::new();

        let result = load_or_construct_set(&candidates, &excluded, None).await;
        assert!(result.is_none());

        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }

    /// Dedicated, by-name cold-start coverage — split out from
    /// `..._builds_saves_and_reuses_the_persisted_set` above (which
    /// exercises this same precondition incidentally on its first call,
    /// but is named and focused on the reuse behavior; this coverage
    /// would silently vanish if that test were ever refactored). The
    /// real-world case: a brand-new node with no guard_set.json yet.
    #[tokio::test]
    async fn load_or_construct_set_cold_start_builds_fresh_set_when_none_persisted() {
        let _guard = HOME_MUTEX.lock().await;
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());

        // Confirm the actual precondition under test, not just assume it
        // from a fresh tempdir.
        assert!(load_set().is_none(), "precondition: no persisted set yet");

        let a1 = spawn_fake_relay("127.0.0.1:0").await;
        let a2 = spawn_fake_relay("127.1.0.1:0").await;
        let a3 = spawn_fake_relay("127.2.0.1:0").await;
        let a4 = spawn_fake_relay("127.3.0.1:0").await;
        let candidates = vec![
            step_b_candidate(&a1, "C1"),
            step_b_candidate(&a2, "C2"),
            step_b_candidate(&a3, "C3"),
            step_b_candidate(&a4, "C4"),
        ];
        let excluded = std::collections::HashSet::new();

        let result = load_or_construct_set(&candidates, &excluded, None).await;
        assert!(
            result.is_some(),
            "cold start with reachable diverse candidates must build a set, not fail"
        );
        assert!(
            load_set().is_some(),
            "must persist the freshly-built set so the NEXT call can pin to it"
        );

        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }

    /// ADR 0035's persistence-gap fix. A `GuardSet` that could only have
    /// reached disk via the (feature-gated, testing-only) Rule-3 override
    /// or by hand-editing the file — two members sharing one IPv4 /16 —
    /// must be discarded on load, not returned stale. Builds and persists
    /// such a set directly via `save_set()`, bypassing
    /// `construct_set()`/`get_or_create_guard_set()` entirely (neither
    /// would ever produce this: both diversity-check every member before
    /// it's added), then confirms `load_set()` rejects it AND that the
    /// real call chain (`load_or_construct_set`, this module's own
    /// load-or-rebuild entry point, same shape as `directory::select_path`'s
    /// `load_set().or_else(get_or_create_guard_set)`) rebuilds a fresh,
    /// diverse set rather than resurrecting the discarded one.
    #[tokio::test]
    async fn load_set_discards_and_rebuilds_a_persisted_same_subnet_set() {
        let _guard = HOME_MUTEX.lock().await;
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());

        let now = chrono::Utc::now().timestamp();
        // 204.168.177.x / 204.168.174.x — same /16 as the real Hetzner V3
        // testnet's Mix1/Mix2 (CLAUDE.md's TEMPORARY V3 TEST OVERRIDE
        // section), the actual scenario this override and this gap exist
        // for.
        let same_subnet_member = |host: u8, fp: &str| GuardSetMember {
            address: format!("204.168.{host}.1:9001"),
            public_key: format!("pk-{fp}"),
            node_type: "guard".to_string(),
            fingerprint: fp.to_string(),
            family: Vec::new(),
            network_attribution: None,
            ml_kem_768: String::new(),
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at: now,
            last_seen: now,
            role: GuardSetRole::Primary,
            settle_until: None,
        };
        let same_subnet_set = GuardSet {
            members: vec![
                same_subnet_member(177, "SAME1"),
                same_subnet_member(174, "SAME2"),
            ],
        };
        // Direct save_set() call — NOT construct_set()/get_or_create_guard_set(),
        // which would refuse to ever build this set in the first place.
        save_set(&same_subnet_set);

        assert!(
            load_set().is_none(),
            "load_set() must discard a persisted set that fails pairwise \
             diversity re-validation, not return it stale"
        );

        let a1 = spawn_fake_relay("127.0.0.1:0").await;
        let a2 = spawn_fake_relay("127.1.0.1:0").await;
        let a3 = spawn_fake_relay("127.2.0.1:0").await;
        let a4 = spawn_fake_relay("127.3.0.1:0").await;
        let candidates = vec![
            step_b_candidate(&a1, "REBUILD1"),
            step_b_candidate(&a2, "REBUILD2"),
            step_b_candidate(&a3, "REBUILD3"),
            step_b_candidate(&a4, "REBUILD4"),
        ];
        let excluded = std::collections::HashSet::new();

        let rebuilt = load_or_construct_set(&candidates, &excluded, None).await;
        assert!(
            rebuilt.is_some(),
            "must rebuild a fresh diverse set, not stay stuck on the discarded one"
        );

        let persisted = load_set().expect("rebuild must persist a fresh, diversity-valid set");
        assert!(
            !persisted
                .members
                .iter()
                .any(|m| m.fingerprint == "SAME1" || m.fingerprint == "SAME2"),
            "the rebuilt set must not be the discarded same-subnet set"
        );

        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }

    /// The real-world case: a node whose pinned guard went offline since
    /// it was last saved. Must fall through to rebuilding from fresh
    /// candidates — must NOT silently return None, and must NOT hang.
    /// Not covered by any of the other tests: none of them ever persist a
    /// STALE set (via save_set() directly) and then supply different,
    /// reachable candidates to prove the fallback actually triggers.
    #[tokio::test]
    async fn load_or_construct_set_rebuilds_when_persisted_primary_is_unreachable() {
        let _guard = HOME_MUTEX.lock().await;
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());

        // A persisted set whose primaries point at addresses nothing
        // listens on — simulates a pinned guard (and its warm backup)
        // having gone offline since this set was last saved. Four
        // distinct /16s (127.0-127.3), same loopback-alias convention as
        // every other test in this section.
        let now = chrono::Utc::now().timestamp();
        let stale_member = |octet: u8, fp: &str, role: GuardSetRole| GuardSetMember {
            address: format!("127.{octet}.0.1:1"), // nothing listens here
            public_key: format!("stale-pk-{fp}"),
            node_type: "guard".to_string(),
            fingerprint: fp.to_string(),
            family: Vec::new(),
            network_attribution: None,
            ml_kem_768: String::new(),
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at: now - 1000,
            last_seen: now - 1000,
            role,
            settle_until: None,
        };
        let stale_set = GuardSet {
            members: vec![
                stale_member(0, "STALE1", GuardSetRole::Primary),
                stale_member(1, "STALE2", GuardSetRole::Primary),
                stale_member(2, "STALE3", GuardSetRole::Warm),
                stale_member(3, "STALE4", GuardSetRole::Warm),
            ],
        };
        save_set(&stale_set);
        assert!(
            load_set().is_some(),
            "precondition: a stale set is persisted"
        );

        // Fresh, reachable, diverse candidates for the rebuild path — a
        // different four /16s (127.4-127.7) so there's no address overlap
        // with the stale set.
        let a1 = spawn_fake_relay("127.4.0.1:0").await;
        let a2 = spawn_fake_relay("127.5.0.1:0").await;
        let a3 = spawn_fake_relay("127.6.0.1:0").await;
        let a4 = spawn_fake_relay("127.7.0.1:0").await;
        let candidates = vec![
            step_b_candidate(&a1, "FRESH1"),
            step_b_candidate(&a2, "FRESH2"),
            step_b_candidate(&a3, "FRESH3"),
            step_b_candidate(&a4, "FRESH4"),
        ];
        let excluded = std::collections::HashSet::new();

        // Must not hang: the persisted primaries are checked sequentially
        // (not parallelized like probe_reachable's own candidate pool —
        // worth noting honestly, not just asserting around it), so 2 dead
        // primaries at ~3s each is a real ~6s cost before the parallel
        // rebuild probe even starts. 15s is generous headroom, not a
        // tight bound — this proves "doesn't hang," not "is fast."
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            load_or_construct_set(&candidates, &excluded, None),
        )
        .await
        .expect("load_or_construct_set must not hang when the persisted primary is unreachable");

        assert!(
            result.is_some(),
            "must fall through to rebuilding from fresh reachable candidates, not return None"
        );
        let rebuilt = load_set().expect("rebuild must persist a new set");
        assert!(
            rebuilt
                .members
                .iter()
                .any(|m| m.fingerprint.starts_with("FRESH")),
            "the rebuilt set must come from the fresh reachable candidates"
        );
        assert!(
            !rebuilt
                .members
                .iter()
                .any(|m| m.fingerprint.starts_with("STALE")),
            "the stale unreachable set must actually be replaced, not merely coexist"
        );

        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }

    /// Step C / F-041 point 3. `check_and_rotate()`'s return value being
    /// correct and the two files on disk actually being written are
    /// different claims — same distinction Step B's cold-start/dead-
    /// primary tests already drew for `load_or_construct_set`. Proves BOTH
    /// `guard_set.json` (G1 removed, G3 promoted) AND `guard_excluded.json`
    /// (G1's fingerprint persisted) are genuinely written to disk via
    /// fresh reads (`load_set`/`load_excluded`), not just that the
    /// in-memory `RotationEvent` looks right.
    #[tokio::test]
    async fn probe_and_rotate_persists_both_guard_set_and_excluded_files_after_exclusion_worthy_rotation(
    ) {
        let _guard = HOME_MUTEX.lock().await;
        let tmpdir = tempfile::tempdir().unwrap();
        let prior_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", tmpdir.path());

        let a1 = spawn_fake_relay("127.0.0.1:0").await;
        let a2 = spawn_fake_relay("127.1.0.1:0").await;
        let a3 = spawn_fake_relay("127.2.0.1:0").await;
        let a4 = spawn_fake_relay("127.3.0.1:0").await;

        let now = chrono::Utc::now().timestamp();
        let member = |addr: &str, fp: &str, role: GuardSetRole, chosen_at: i64| GuardSetMember {
            address: addr.to_string(),
            public_key: format!("pk-{fp}"),
            node_type: "guard".to_string(),
            fingerprint: fp.to_string(),
            family: Vec::new(),
            network_attribution: None,
            ml_kem_768: String::new(),
            ml_dsa65_pk: String::new(),
            ed25519_pk: String::new(),
            chosen_at,
            last_seen: now,
            role,
            settle_until: None,
        };
        let initial_set = GuardSet {
            members: vec![
                member(&a1, "G1", GuardSetRole::Primary, now),
                member(&a2, "G2", GuardSetRole::Primary, now),
                member(&a3, "G3", GuardSetRole::Warm, now - 100),
                member(&a4, "G4", GuardSetRole::Warm, now - 50),
            ],
        };
        save_set(&initial_set);
        assert!(
            load_excluded().fingerprints.is_empty(),
            "precondition: nothing excluded yet"
        );

        // G1's fresh candidate is revoked but still listed — same "flag,
        // not delisting" fact F-042's fix and test rely on.
        let candidates = vec![
            crate::directory::RemoteNode {
                revoked: true,
                ..step_b_candidate(&a1, "G1")
            },
            step_b_candidate(&a2, "G2"),
            step_b_candidate(&a3, "G3"),
            step_b_candidate(&a4, "G4"),
        ];

        let rep = crate::reputation::ReputationStore::new_in_memory();
        let events = probe_and_rotate(&candidates, &rep, now).await;

        assert_eq!(
            events.len(),
            1,
            "exactly one rotation event for the revoked primary"
        );
        assert!(events[0].warrants_permanent_exclusion());
        assert_eq!(events[0].old_fingerprint, "G1");

        // Fresh read from disk — not the in-memory `events` above.
        let persisted_set = load_set().expect("guard_set.json must be written after rotation");
        assert!(
            !persisted_set.members.iter().any(|m| m.fingerprint == "G1"),
            "guard_set.json must reflect G1's removal"
        );
        assert!(
            persisted_set
                .members
                .iter()
                .any(|m| m.fingerprint == "G3" && m.role == GuardSetRole::Primary),
            "guard_set.json must reflect G3's promotion to Primary"
        );

        // A second, distinct file/write — fresh read, not derived from the
        // guard_set.json read above.
        let persisted_excluded = load_excluded();
        assert!(
            persisted_excluded.fingerprints.contains("G1"),
            "guard_excluded.json must be written with G1's fingerprint — the second, \
             distinct write Step C requires alongside save_set()"
        );

        match prior_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
    }

    #[test]
    fn connection_order_deprioritizes_settling_member() {
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        set.members[1].settle_until = Some(now + 60); // G2 still settling

        let order = set.connection_order(now);
        assert_eq!(order.len(), 2);
        assert_eq!(
            order[0].address, "1.0.0.1:9001",
            "non-settling primary must be tried first"
        );
        assert_eq!(order[1].address, "2.0.0.2:9002");
    }

    #[test]
    fn connection_order_uses_settling_member_once_window_elapses() {
        let now = 1_000_000i64;
        let mut set = two_primary_two_warm_set(now);
        set.members[1].settle_until = Some(now - 1); // window already elapsed

        let order = set.connection_order(now);
        // Both eligible — stable sort preserves original relative order.
        assert_eq!(order[0].address, "1.0.0.1:9001");
        assert_eq!(order[1].address, "2.0.0.2:9002");
    }

    #[test]
    fn connection_order_falls_back_to_settling_member_when_its_the_only_primary() {
        let now = 1_000_000i64;
        let set = GuardSet {
            members: vec![{
                let mut m = set_member(1, "G1", GuardSetRole::Primary, now);
                m.settle_until = Some(now + 60);
                m
            }],
        };
        let order = set.connection_order(now);
        assert_eq!(
            order.len(),
            1,
            "the only primary is still returned even mid-settle"
        );
        assert_eq!(order[0].address, "1.0.0.1:9001");
    }
}

/// Probe the guard for liveness with a Zero Protocol V3 `CREATE` cell whose
/// `suite_id` is deliberately one this network does not implement.
///
/// P3-10: the classical `MSG_HANDSHAKE` (0x01) probe this used to send is
/// gone with the rest of the classical plane — a V3-only relay never answers
/// it, so the old probe would report every live guard as unreachable.
///
/// `spec/handshake.md` §7 relay step 1 makes this exact exchange the
/// sanctioned liveness signal (ADR 0040 records the decision and its
/// limits, including why an unlisted bridge must not answer this probe): an unsupported `protocol_version` or
/// `suite_id` MAY be answered with `RETRY`, and "the `RETRY` tells it only
/// that the relay is reachable at this address". Nothing here performs or
/// provokes asymmetric work — the relay rejects on the two version fields
/// before any ML-KEM decapsulation — and the exchange is one 1320-byte cell
/// in each direction.
///
/// This proves reachability, never identity: the reply is unauthenticated
/// (a `RETRY` carries no signature and the probe holds no key for this
/// address), so anything on-path can produce it. Callers use it only to
/// order and filter candidates that the verified consensus already vouches
/// for — never as a trust decision.
///
/// **IPv4 only.** `spec/handshake.md` §8 leaves IPv6 source serialization
/// for the cookie unspecified, so `retry::RetryCookieKeys::issue` refuses
/// an IPv6 source and the relay stays silent. An IPv6-only relay therefore
/// reads as unreachable here. That is the same gap RETRY already has rather
/// than a new one, and it fails closed (a guard is skipped, never wrongly
/// trusted); it lifts when §8 specifies the IPv6 encoding.
pub async fn is_reachable(address: &str) -> bool {
    let addr: SocketAddr = match address.parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return false,
    };
    if sock
        .send_to(&build_liveness_probe_cell(), addr)
        .await
        .is_err()
    {
        return false;
    }
    // Must check the inner `recv_from` Result, not just whether the timeout
    // future resolved: on Windows, a UDP send to a closed port can trigger a
    // fast WSAECONNRESET on the following recv (the OS turning an ICMP Port
    // Unreachable into a socket error) — that resolves well within the 3s
    // timeout, so checking only the outer `Result::is_ok()` (true whenever
    // the future completed, even with an `Err` inside) reports an
    // unreachable address as reachable. Linux doesn't surface this on an
    // unconnected socket, so the bug was latent there.
    let mut buf = [0u8; crate::wire_cell::CELL_TOTAL_LEN];
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(3), sock.recv_from(&mut buf)).await,
        Ok(Ok(_))
    )
}

/// The probe cell `is_reachable` sends: a well-formed V3 `CREATE` whose
/// `suite_id` is `0xFFFF`, a value `handshake_codec::SUITE_ZP3_A` will never
/// take. `retry_cookie` and `next_hop_fingerprint` are zero, as §3 requires
/// of a first-contact `CREATE`, and the key fields are random so the probe
/// leaks nothing reusable about this client.
fn build_liveness_probe_cell() -> Vec<u8> {
    /// A suite identifier no Zero Protocol version defines (`SUITE_ZP3_A`
    /// is `0x0001`); reserved here so a relay's §7 step 1 check always
    /// rejects on the suite field and answers RETRY.
    const UNSUPPORTED_SUITE_ID: u16 = 0xFFFF;

    let mut payload = [0u8; crate::handshake_codec::CELL_PAYLOAD_LEN];
    payload[0] = crate::handshake_codec::MSG_CREATE;
    payload[1..3].copy_from_slice(&crate::handshake_codec::PROTOCOL_VERSION_ZP3.to_be_bytes());
    payload[3..5].copy_from_slice(&UNSUPPORTED_SUITE_ID.to_be_bytes());
    // capability_bitmap, retry_cookie and next_hop_fingerprint stay zero.
    for b in payload[9..1225].iter_mut() {
        *b = rand::random();
    }
    crate::wire_cell::WireCell {
        transport: crate::wire_cell::TransportHeader {
            version: crate::wire_cell::PROTOCOL_VERSION,
            packet_type: crate::wire_cell::WirePacketType::Create,
            flags: 0,
            reserved: 0,
            header_mac: [0u8; 8],
        },
        routing: crate::wire_cell::RoutingHeader {
            cid: rand::random::<u64>().to_be_bytes(),
            sequence: 0,
            epoch: 0,
            reserved: [0u8; 6],
        },
        payload,
    }
    .serialize()
    .to_vec()
}

/// Load the saved guard if valid and reachable, otherwise pick a new one
/// from the provided candidate list and save it.
pub async fn load_or_pick(candidates: &[crate::directory::RemoteNode]) -> Option<HopInfo> {
    // Try loading saved guard
    if let Some(mut record) = load() {
        if !record.is_expired() && is_reachable(&record.address).await {
            // Refresh empty public_key from the current directory — guard.json may have
            // been written in an older session before the key was available, which causes
            // Sphinx build failures (circuit[0] guard key shows as empty while all other
            // hops have valid keys because they come directly from the live directory).
            if record.public_key.is_empty() {
                if let Some(node) = candidates.iter().find(|n| n.address == record.address) {
                    if !node.public_key.is_empty() {
                        record.public_key = node.public_key.clone();
                    }
                }
            }
            // If key is still empty after refresh, treat as invalid and re-pick below.
            if record.public_key.is_empty() {
                eprintln!(
                    "[guard] saved guard {} has no public key and is not in current \
                    directory — re-picking",
                    record.address
                );
            } else {
                // Update last_seen and re-save (with potentially refreshed key)
                record.last_seen = chrono::Utc::now().timestamp();
                save(&record);
                return record.to_hop();
            }
        }
    }

    // Pick a new guard from candidates
    let online: Vec<&crate::directory::RemoteNode> =
        candidates.iter().filter(|n| n.online).collect();
    if online.is_empty() {
        return None;
    }

    // Weighted pick
    let total: u32 = online.iter().map(|n| n.weight.max(1)).sum();
    let mut rng_val = rand::random::<u32>() % total.max(1);
    let mut chosen = online.last().copied().unwrap();
    for node in &online {
        let w = node.weight.max(1);
        if rng_val < w {
            chosen = node;
            break;
        }
        rng_val -= w;
    }

    // Probe reachability
    if !is_reachable(&chosen.address).await {
        return None;
    }

    let now = chrono::Utc::now().timestamp();
    let record = GuardRecord {
        address: chosen.address.clone(),
        public_key: chosen.public_key.clone(),
        node_type: chosen.node_type.clone(),
        chosen_at: now,
        last_seen: now,
    };
    save(&record);

    record.to_hop()
}

#[cfg(test)]
mod v3_liveness_probe_tests {
    use super::*;

    /// P3-10: the probe must be a structurally valid V3 CREATE cell whose
    /// only defect is the suite identifier — that is exactly what makes a
    /// relay answer RETRY under `spec/handshake.md` §7 relay step 1 instead
    /// of silently discarding it.
    #[test]
    fn probe_is_a_create_cell_with_an_unsupported_suite() {
        let bytes = build_liveness_probe_cell();
        assert_eq!(bytes.len(), crate::wire_cell::CELL_TOTAL_LEN);

        let cell = crate::wire_cell::WireCell::parse(&bytes).expect("probe must parse as a cell");
        assert_eq!(cell.transport.version, crate::wire_cell::PROTOCOL_VERSION);
        assert_eq!(
            cell.transport.packet_type,
            crate::wire_cell::WirePacketType::Create
        );

        assert_eq!(cell.payload[0], crate::handshake_codec::MSG_CREATE);
        assert_eq!(
            u16::from_be_bytes([cell.payload[1], cell.payload[2]]),
            crate::handshake_codec::PROTOCOL_VERSION_ZP3,
            "the version field must be the one this network speaks — the \
             suite field alone is what the relay rejects on"
        );
        assert_ne!(
            u16::from_be_bytes([cell.payload[3], cell.payload[4]]),
            crate::handshake_codec::SUITE_ZP3_A,
            "an implemented suite would make the relay do real ML-KEM work"
        );

        // §3: a first-contact CREATE carries no cookie and no next hop.
        assert_eq!(&cell.payload[1225..1241], &[0u8; 16]);
        assert_eq!(&cell.payload[1241..1273], &[0u8; 32]);
    }

    /// The codec must refuse it for the suite reason specifically, so a
    /// relay's parse path cannot mistake the probe for anything else.
    #[test]
    fn probe_is_rejected_by_the_codec_on_the_suite_field() {
        let bytes = build_liveness_probe_cell();
        let cell = crate::wire_cell::WireCell::parse(&bytes).expect("parse");
        match crate::handshake_codec::parse(&cell.payload) {
            Err(crate::handshake_codec::ParseError::UnknownSuiteId(id)) => {
                assert_eq!(id, 0xFFFF)
            }
            other => panic!("expected UnknownSuiteId, got {other:?}"),
        }
    }

    /// Two probes must not be correlatable with each other: fresh circuit
    /// id and fresh key material every time.
    #[test]
    fn probes_do_not_repeat_across_calls() {
        let a = build_liveness_probe_cell();
        let b = build_liveness_probe_cell();
        assert_ne!(a, b);
    }
}
