//! Phase 5: Path Selection, 5-Point Diversity Enforcement, and Guard Management (ADR 0013 / Architecture §4).
//!
//! Enforces:
//! 1. Mandatory 5-Point Diversity (§4.1):
//!    - Fingerprint uniqueness: `fp_i != fp_j`
//!    - Family mutual exclusion: `family_i ∩ family_j = ∅`
//!    - Network prefix isolation: IPv4 `/16` (`ip[0..2]`) and IPv6 `/32` (`ip[0..4]`)
//!    - Autonomous System isolation: `asn_i != asn_j` (sourced from consensus `network_attribution`)
//!    - Hosting Provider isolation: `provider_i != provider_j`
//! 2. Guard-Exit Domain Separation (§4.1 trailing clause):
//!    - Guard and Exit MUST NOT share country: `country_guard != country_exit`
//!    - Guard and Exit MUST NOT share AS with client (when client ASN is known): `asn_guard != asn_client`, `asn_exit != asn_client`
//! 3. Sublinear Stake & Bandwidth Weighting (§4.2):
//!    - `weight(r) = measured_bandwidth * rep_weight(rep) * stake_weight(stake) * role_weight(role)`
//!    - `stake_weight(s) = min(1.0, sqrt(s / s_min))`
//! 4. Multi-hop Profile Path Selection (§0.3 D-06 / §12.1):
//!    - L1: 2-hop (Guard -> Exit)
//!    - L2: 3-hop (Guard -> Mix -> Exit)
//!    - L3: 4-hop (Guard -> Mix 1 -> Mix 2 -> Exit)
//! 5. Strict Fail-Closed Rule:
//!    - Paths that cannot satisfy all constraints MUST fail immediately without degradation.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;

use crate::directory::{HopInfo, NetworkAttribution, RemoteNode};
use crate::guard::{GuardSet, GuardSetMember, GuardSetRole};
use crate::reputation::ReputationStore;

/// Latency and Privacy Profile for circuit construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PathProfile {
    /// L1: 2-hop path (Guard -> Exit) - low latency (VoIP, streaming)
    L1LowLatency,
    /// L2: 3-hop path (Guard -> Mix/Relay -> Exit) - standard web browsing
    L2Standard,
    /// L3: 4-hop path (Guard -> Mix 1 -> Mix 2 -> Exit) - maximum anonymity
    L3HighPrivacy,
}

impl PathProfile {
    pub fn required_hops(&self) -> usize {
        match self {
            Self::L1LowLatency => 2,
            Self::L2Standard => 3,
            Self::L3HighPrivacy => 4,
        }
    }

    pub fn from_level(level: u8) -> Option<Self> {
        match level {
            1 => Some(Self::L1LowLatency),
            2 => Some(Self::L2Standard),
            3 | 4 => Some(Self::L3HighPrivacy),
            _ => None,
        }
    }
}

/// Errors returned during path selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSelectionError {
    EmptyPool {
        role: String,
    },
    DiversityExhaustion {
        reason: String,
    },
    GuardExitCountryCollusion {
        guard_country: String,
        exit_country: String,
    },
    ClientAsnCollusion {
        role: String,
        asn: u32,
    },
    InsufficientHops {
        expected: usize,
        obtained: usize,
    },
    InvalidGuardSet,
}

impl std::fmt::Display for PathSelectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPool { role } => write!(f, "no candidate nodes available for role '{role}'"),
            Self::DiversityExhaustion { reason } => {
                write!(f, "path diversity constraint violation: {reason}")
            }
            Self::GuardExitCountryCollusion {
                guard_country,
                exit_country,
            } => {
                write!(
                    f,
                    "guard ({guard_country}) and exit ({exit_country}) share the same country"
                )
            }
            Self::ClientAsnCollusion { role, asn } => {
                write!(f, "{role} shares client Autonomous System (AS {asn})")
            }
            Self::InsufficientHops { expected, obtained } => {
                write!(
                    f,
                    "path length {obtained} is below required length {expected}"
                )
            }
            Self::InvalidGuardSet => write!(
                f,
                "guard set is empty or contains no eligible primary guard"
            ),
        }
    }
}

impl std::error::Error for PathSelectionError {}

/// Represents a candidate node with normalized diversity attributes.
pub trait DiversityCandidate {
    fn fingerprint(&self) -> &str;
    fn family(&self) -> &[String];
    fn address(&self) -> &str;
    fn network_attribution(&self) -> Option<&NetworkAttribution>;
}

impl DiversityCandidate for RemoteNode {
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

impl DiversityCandidate for GuardSetMember {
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

/// TESTING ONLY — per-rule switches that relax *node-placement* diversity
/// rules on small test networks whose relays share a /16, an AS, a hosting
/// provider or a country (e.g. the current Hetzner testnet, where Mix1, Mix2
/// and Exit are all Hetzner in 204.168.0.0/16).
///
/// Each switch is an environment variable set to `1` (relax) or `0` /
/// unset (enforce). `ZERO_V3_TEST_RELAX_NODE_RULES=1` relaxes all of them at
/// once; an individual variable set to `0` still wins over the master
/// switch, so single rules can be re-enabled while testing.
///
/// Safety properties (ADR 0035):
/// - Compiled in only with the `testnet-unsafe-diversity` Cargo feature. In
///   every other build `enabled()` is `const false` and no variable is read.
/// - Fingerprint uniqueness and operator-family exclusion (Rules 1–2) have
///   no switch and are always enforced, as are V3 capability, consensus
///   identity, revocation, online status and role pools.
/// - Every bypass prints a `[security] ERROR` line (never silent).
/// - Client side only: persisted guard-set construction (`guard::construct_set`)
///   never honours these switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiversityTestOverride {
    /// Rule 3 — same IPv4 /16 or IPv6 /32.
    SameSubnet,
    /// Rule 4 — same autonomous system (ADR 0010 `network_attribution`).
    SameAs,
    /// Rule 5 — same hosting provider (ADR 0010 `network_attribution`).
    SameProvider,
    /// §4.1 — guard and exit in the same country.
    SameCountry,
}

impl DiversityTestOverride {
    /// Master switch relaxing every rule above.
    pub const ALL_ENV: &'static str = "ZERO_V3_TEST_RELAX_NODE_RULES";

    pub const ALL: [Self; 4] = [
        Self::SameSubnet,
        Self::SameAs,
        Self::SameProvider,
        Self::SameCountry,
    ];

    /// The environment variable controlling this rule.
    pub fn env(self) -> &'static str {
        match self {
            Self::SameSubnet => DiversityValidator::V3_TEST_ALLOW_SAME_SUBNET_ENV,
            Self::SameAs => "ZERO_V3_TEST_ALLOW_SAME_AS",
            Self::SameProvider => "ZERO_V3_TEST_ALLOW_SAME_PROVIDER",
            Self::SameCountry => "ZERO_V3_TEST_ALLOW_SAME_COUNTRY",
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Self::SameSubnet => "IPv4 /16 / IPv6 /32 same-subnet rule",
            Self::SameAs => "same-AS rule",
            Self::SameProvider => "same-hosting-provider rule",
            Self::SameCountry => "guard/exit same-country rule",
        }
    }

    /// Whether this rule is relaxed. `false` in any build without the
    /// `testnet-unsafe-diversity` feature.
    #[cfg(feature = "testnet-unsafe-diversity")]
    pub fn enabled(self) -> bool {
        match std::env::var(self.env()).as_deref() {
            Ok("1") => true,
            Ok("0") => false,
            _ => std::env::var(Self::ALL_ENV).as_deref() == Ok("1"),
        }
    }

    #[cfg(not(feature = "testnet-unsafe-diversity"))]
    #[inline]
    pub fn enabled(self) -> bool {
        false
    }

    /// `enabled()`, printing the mandatory security warning when it is.
    fn bypass_logged(self) -> bool {
        if self.enabled() {
            eprintln!(
                "[security] ERROR: {} — bypassing the {} (TESTING ONLY, not for \
                 production; testnet-unsafe-diversity build, ADR 0035)",
                self.env(),
                self.describe()
            );
            true
        } else {
            false
        }
    }
}

/// Core 5-point diversity validator.
pub struct DiversityValidator;

impl DiversityValidator {
    /// TESTING ONLY — temporary exception for the current Hetzner V3
    /// integration test topology. Remove this override after Mix2 and Exit
    /// are moved to distinct IPv4 /16 networks. Do not enable for normal
    /// deployments.
    ///
    /// When set to exactly `"1"` in a binary built with the
    /// `testnet-unsafe-diversity` feature, [`check_diversity`](Self::check_diversity)
    /// skips only Rule 3 (IPv4 `/16` / IPv6 `/32` network-prefix isolation).
    /// Every other diversity rule (fingerprint uniqueness, operator family,
    /// AS number, hosting provider) and every other path-selection
    /// precondition (V3 capability, revocation, online status, protocol
    /// version, trust verification, role pool membership) is untouched by
    /// this constant and remains fully enforced. Absent, or set to any
    /// value other than `"1"`, this has no effect — default behavior is
    /// exactly what it was before this override existed. See ADR 0035
    /// (document/decisions/0035-diversity-policy-and-network-maturity.md).
    ///
    /// The constant name itself is not feature-gated (it's inert metadata
    /// referenced by the warning message and by tests below); only the
    /// function that actually reads it is.
    pub const V3_TEST_ALLOW_SAME_SUBNET_ENV: &str = "ZERO_V3_TEST_ALLOW_SAME_SUBNET";

    /// TESTING ONLY — Rule 3 switch. Kept as a thin wrapper so existing
    /// callers and tests keep working; see [`DiversityTestOverride`].
    fn same_subnet_test_override_enabled() -> bool {
        DiversityTestOverride::SameSubnet.enabled()
    }

    /// Evaluates if `candidate` violates any of the 5 diversity constraints against any member in `chosen`.
    /// Returns `Some(violation_reason)` if invalid, or `None` if completely diverse.
    pub fn check_diversity<C: DiversityCandidate, X: DiversityCandidate>(
        candidate: &C,
        chosen: &[&X],
    ) -> Result<(), String> {
        for (idx, prev) in chosen.iter().enumerate() {
            // Rule 1: Fingerprint uniqueness
            if !candidate.fingerprint().is_empty()
                && !prev.fingerprint().is_empty()
                && candidate.fingerprint() == prev.fingerprint()
            {
                return Err(format!(
                    "fingerprint collision '{}' with hop {idx}",
                    candidate.fingerprint()
                ));
            }

            // Rule 2: Operator Family mutual exclusion.
            //
            // **This is an honesty check, not Sybil resistance.** `family`
            // is self-declared: it arrives verbatim from the relay's own
            // submitted descriptor (`dirauth/intake.rs`), and nothing
            // binds a relay to an operator. An adversary running N relays
            // simply declares no family, and this rule is vacuous against
            // exactly the party it exists to stop — the long-known Tor
            // `MyFamily` weakness.
            //
            // It is kept because it does work against the honest case it
            // was written for: an operator who declares their own relays
            // will not have two of them chosen for one circuit. What it
            // must not be counted as is a defence against a hostile
            // operator.
            //
            // Closing that gap needs a verifiable operator identity, which
            // is ADRs 0029/0031/0033 (D-A6, accepted 2026-10-01). Until
            // those land, the real Sybil pressure comes from Rules 3–5
            // (subnet, AS, provider), and those are only as good as the
            // `network_attribution` the DirAuths publish.
            if !candidate.fingerprint().is_empty()
                && prev.family().iter().any(|f| f == candidate.fingerprint())
            {
                return Err(format!(
                    "candidate fingerprint '{}' is declared in hop {idx}'s family",
                    candidate.fingerprint()
                ));
            }
            if !prev.fingerprint().is_empty()
                && candidate.family().iter().any(|f| f == prev.fingerprint())
            {
                return Err(format!(
                    "hop {idx} fingerprint '{}' is declared in candidate's family",
                    prev.fingerprint()
                ));
            }

            // Rule 3: Network Prefix isolation (IPv4 /16 and IPv6 /32)
            if Self::same_subnet(candidate.address(), prev.address()) {
                if Self::same_subnet_test_override_enabled() {
                    // TESTING ONLY — temporary exception for the current Hetzner
                    // V3 integration test topology. Remove this override after
                    // Mix2 and Exit are moved to distinct IPv4 /16 networks. Do
                    // not enable for normal deployments. See
                    // `V3_TEST_ALLOW_SAME_SUBNET_ENV` doc comment.
                    eprintln!(
                        "[security] ERROR: {}=1 — bypassing IPv4/16 same-subnet \
                         rule for '{}' vs hop {idx} '{}' (TESTING ONLY, not for \
                         production — requires the testnet-unsafe-diversity build \
                         feature, ADR 0035 — see V3_TEST_ALLOW_SAME_SUBNET_ENV doc comment)",
                        Self::V3_TEST_ALLOW_SAME_SUBNET_ENV,
                        candidate.address(),
                        prev.address()
                    );
                } else {
                    return Err(format!(
                        "subnet collision between '{}' and hop {idx} '{}'",
                        candidate.address(),
                        prev.address()
                    ));
                }
            }

            // Rule 4 & 5: AS and Hosting Provider isolation (ADR 0010)
            if let (Some(cand_attr), Some(prev_attr)) =
                (candidate.network_attribution(), prev.network_attribution())
            {
                if cand_attr.as_number != 0
                    && prev_attr.as_number != 0
                    && cand_attr.as_number == prev_attr.as_number
                    && !DiversityTestOverride::SameAs.bypass_logged()
                {
                    return Err(format!(
                        "AS collision (AS {}) with hop {idx}",
                        cand_attr.as_number
                    ));
                }
                if !cand_attr.provider.is_empty()
                    && !prev_attr.provider.is_empty()
                    && cand_attr.provider.eq_ignore_ascii_case(&prev_attr.provider)
                    && !DiversityTestOverride::SameProvider.bypass_logged()
                {
                    return Err(format!(
                        "hosting provider collision ('{}') with hop {idx}",
                        cand_attr.provider
                    ));
                }
            }
        }
        Ok(())
    }

    /// Checks if two IP socket strings belong to the same IPv4 /16 or IPv6 /32.
    /// Delegates to `net_prefix` (ADR 0035) — single implementation shared
    /// with `directory::same_subnet`.
    pub fn same_subnet(a: &str, b: &str) -> bool {
        crate::net_prefix::same_subnet(a, b)
    }

    /// Validates Guard-Exit country and client AS separation.
    pub fn check_guard_exit_isolation<G: DiversityCandidate, E: DiversityCandidate>(
        guard: &G,
        exit: &E,
        client_asn: Option<u32>,
    ) -> Result<(), PathSelectionError> {
        let guard_attr = guard.network_attribution();
        let exit_attr = exit.network_attribution();

        if let (Some(g), Some(e)) = (guard_attr, exit_attr) {
            // Guard & Exit cannot share country
            if !g.country.is_empty()
                && !e.country.is_empty()
                && g.country.eq_ignore_ascii_case(&e.country)
                && !DiversityTestOverride::SameCountry.bypass_logged()
            {
                return Err(PathSelectionError::GuardExitCountryCollusion {
                    guard_country: g.country.clone(),
                    exit_country: e.country.clone(),
                });
            }
        }

        // Client ASN isolation (if known)
        if let Some(c_asn) = client_asn {
            if c_asn != 0 {
                if let Some(g) = guard_attr {
                    if g.as_number == c_asn {
                        return Err(PathSelectionError::ClientAsnCollusion {
                            role: "Guard".to_string(),
                            asn: c_asn,
                        });
                    }
                }
                if let Some(e) = exit_attr {
                    if e.as_number == c_asn {
                        return Err(PathSelectionError::ClientAsnCollusion {
                            role: "Exit".to_string(),
                            asn: c_asn,
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

/// Sublinear weight calculator implementing §4.2.
pub struct SublinearWeightCalculator;

impl SublinearWeightCalculator {
    /// Bandwidth ceiling in Mbps (1000 Mbps).
    pub const BANDWIDTH_CEILING_MBPS: u32 = 1000;

    /// Computes bandwidth factor: (measured / 1000).clamp(0.05, 1.0)
    pub fn bandwidth_factor(measured_mbps: u32) -> f64 {
        (measured_mbps as f64 / Self::BANDWIDTH_CEILING_MBPS as f64).clamp(0.05, 1.0)
    }

    /// Computes sublinear stake factor: min(1.0, sqrt(amount / s_min))
    pub fn stake_factor(amount_str: &str, role: &str) -> f64 {
        if amount_str.is_empty() {
            return 1.0;
        }
        let amount = amount_str.parse::<f64>().unwrap_or(0.0).max(0.0);
        let s_min = match role {
            "guard" => crate::consensus_params::min_stake_guard(),
            "exit" => crate::consensus_params::min_stake_exit(),
            _ => crate::consensus_params::min_stake_mix(),
        };
        if s_min == 0 {
            1.0
        } else {
            (amount / s_min as f64).sqrt().min(1.0)
        }
    }

    /// Computes reputation factor: 0.0 if rep < 10, linearly scaled up to 1.0 for rep >= 75.
    pub fn reputation_factor(score: f32) -> f64 {
        crate::reputation::rep_weight(score) as f64
    }

    /// Calculates composite weight for a RemoteNode.
    pub fn calculate_weight(node: &RemoteNode, rep_store: Option<&ReputationStore>) -> u32 {
        let rep_factor = if let Some(r) = rep_store {
            let key = if !node.ed25519_pk.is_empty() {
                &node.ed25519_pk
            } else {
                &node.address
            };
            Self::reputation_factor(r.score(key))
        } else {
            (node.weight as f64 / 100.0).clamp(0.01, 1.0)
        };

        if rep_factor == 0.0 {
            // Reputation-blacklisted (score < SCORE_BLACKLIST, see
            // `reputation::rep_weight`): hard-excluded from selection.
            // Must never fall through to the nonzero floor below, or
            // blacklisting would be silently defeated whenever a
            // blacklisted node is the sole remaining candidate.
            return 0;
        }

        let bw_factor = Self::bandwidth_factor(node.bandwidth);
        let st_factor = Self::stake_factor(&node.stake.amount, &node.node_type);

        let composite = (100.0 * rep_factor * bw_factor * st_factor).round();
        composite.max(1.0) as u32
    }
}

/// Helper for managing and checking persistent guards in Step 1.
pub struct GuardManager;

impl GuardManager {
    /// Loads or constructs the persistent guard set from disk, ensuring mutual 5-point diversity.
    ///
    /// `rep` enforces ADR 0013 §4 step 1's `rep >= 25` at construction time:
    /// a candidate below the guard reputation floor, or blacklisted, is
    /// never pinned. Without it a node the client has already scored into
    /// the ground was still pinned as Primary purely because it came first
    /// in `candidates`, and pinning then kept it there — the blacklist had
    /// no effect on guards at all. An *already-pinned* member that later
    /// drops below the floor is not touched here; that is
    /// `guard::check_and_rotate`'s `RotationTrigger::LowReputation`.
    pub fn get_or_create_guard_set(
        candidates: &[RemoteNode],
        rep: Option<&ReputationStore>,
        now_ts: i64,
    ) -> GuardSet {
        if let Some(existing) = crate::guard::load_set() {
            if !existing.members.is_empty() {
                return existing;
            }
        }

        // Construct fresh 4-member guard set with mutual 5-point diversity
        let mut members: Vec<GuardSetMember> = Vec::new();
        for node in candidates
            .iter()
            .filter(|n| n.online && !n.revoked)
            .filter(|n| crate::guard::meets_reputation_floor(rep, &n.address))
        {
            if members.len() >= crate::guard::GUARD_SET_SIZE {
                break;
            }
            let chosen_refs: Vec<&GuardSetMember> = members.iter().collect();
            if DiversityValidator::check_diversity(node, &chosen_refs).is_ok() {
                let role = if members.len() < crate::guard::GUARD_SET_PRIMARY_COUNT {
                    GuardSetRole::Primary
                } else {
                    GuardSetRole::Warm
                };
                members.push(GuardSetMember {
                    address: node.address.clone(),
                    public_key: node.public_key.clone(),
                    node_type: node.node_type.clone(),
                    fingerprint: node.fingerprint.clone(),
                    family: node.family.clone(),
                    network_attribution: node.network_attribution.clone(),
                    ml_kem_768: node.ml_kem_768.clone(),
                    ml_dsa65_pk: node.ml_dsa65_pk.clone(),
                    ed25519_pk: node.ed25519_pk.clone(),
                    chosen_at: now_ts,
                    last_seen: now_ts,
                    role,
                    settle_until: None,
                });
            }
        }

        let new_set = GuardSet { members };
        crate::guard::save_set(&new_set);
        new_set
    }
}

/// Path Selection Engine.
pub struct PathSelector;

impl PathSelector {
    /// Selects an end-to-end circuit path conforming to the requested `profile`.
    #[allow(clippy::too_many_arguments)] // each param is a distinct path-selection input; restructuring is out of scope for a lint-only pass
    pub fn select_path(
        profile: PathProfile,
        guards: &[RemoteNode],
        relays: &[RemoteNode],
        mixes: &[RemoteNode],
        exits: &[RemoteNode],
        guard_set: Option<&GuardSet>,
        rep_store: Option<&ReputationStore>,
        client_asn: Option<u32>,
        now_ts: i64,
    ) -> Result<Vec<HopInfo>, PathSelectionError> {
        let mut chosen: Vec<RemoteNode> = Vec::new();
        let mut used_addresses: HashSet<String> = HashSet::new();

        // 1. Guard Selection
        let guard_node = if let Some(gs) = guard_set {
            // ADR 0013 §4 step 1: "select primary active guard H1
            // satisfying rep >= 25". Take the first member in connection
            // order that still meets the floor rather than the first
            // member outright — pinning must not make a guard the client
            // has scored below the floor un-droppable for the life of the
            // set. The member stays pinned (eviction is
            // `check_and_rotate`'s job); it is only skipped for this path.
            //
            // If no member qualifies, fail closed. §3 admits "no fallback,
            // heuristic relaxation, or degraded security mode" when a
            // guard constraint cannot be met, and the pool-based
            // `pick_candidate_from_pool` below already fails closed in the
            // identical all-blacklisted case for exactly the reason that
            // applies here: silently using one anyway would defeat
            // blacklisting whenever it narrows the choice to nothing.
            let order = gs.connection_order(now_ts);
            if order.is_empty() {
                return Err(PathSelectionError::InvalidGuardSet);
            }
            let primary = order
                .into_iter()
                .find(|m| crate::guard::meets_reputation_floor(rep_store, &m.address))
                .ok_or(PathSelectionError::EmptyPool {
                    role: "guard".to_string(),
                })?;
            Self::guard_member_to_remote_node(primary)
        } else {
            Self::pick_candidate(guards, &chosen, &used_addresses, rep_store, "guard")?
        };

        used_addresses.insert(guard_node.address.clone());
        chosen.push(guard_node);

        match profile {
            PathProfile::L1LowLatency => {
                // L1: 2 hops (Guard -> Exit)
                let exit_candidates: Vec<RemoteNode> = exits
                    .iter()
                    .filter(|e| e.online && !e.revoked)
                    .filter(|e| !used_addresses.contains(&e.address))
                    .filter(|e| DiversityValidator::check_diversity(*e, &[&chosen[0]]).is_ok())
                    .filter(|e| {
                        DiversityValidator::check_guard_exit_isolation(&chosen[0], *e, client_asn)
                            .is_ok()
                    })
                    .cloned()
                    .collect();

                let exit_node =
                    Self::pick_candidate_from_pool(&exit_candidates, rep_store, "exit")?;
                chosen.push(exit_node);
            }
            PathProfile::L2Standard => {
                // L2: 3 hops (Guard -> Relay/Mix -> Exit)
                let middle_pool: Vec<RemoteNode> = relays
                    .iter()
                    .chain(mixes.iter())
                    .filter(|m| m.online && !m.revoked)
                    .filter(|m| !used_addresses.contains(&m.address))
                    .filter(|m| DiversityValidator::check_diversity(*m, &[&chosen[0]]).is_ok())
                    .cloned()
                    .collect();

                let middle_node = Self::pick_candidate_from_pool(&middle_pool, rep_store, "relay")?;
                used_addresses.insert(middle_node.address.clone());
                chosen.push(middle_node);

                let chosen_refs: Vec<&RemoteNode> = chosen.iter().collect();
                let exit_candidates: Vec<RemoteNode> = exits
                    .iter()
                    .filter(|e| e.online && !e.revoked)
                    .filter(|e| !used_addresses.contains(&e.address))
                    .filter(|e| DiversityValidator::check_diversity(*e, &chosen_refs).is_ok())
                    .filter(|e| {
                        DiversityValidator::check_guard_exit_isolation(&chosen[0], *e, client_asn)
                            .is_ok()
                    })
                    .cloned()
                    .collect();

                let exit_node =
                    Self::pick_candidate_from_pool(&exit_candidates, rep_store, "exit")?;
                chosen.push(exit_node);
            }
            PathProfile::L3HighPrivacy => {
                // L3: 4 hops (Guard -> Mix 1 -> Mix 2 -> Exit)
                let chosen_guard_ref: Vec<&RemoteNode> = chosen.iter().collect();
                let middle1_pool: Vec<RemoteNode> = relays
                    .iter()
                    .chain(mixes.iter())
                    .filter(|m| m.online && !m.revoked)
                    .filter(|m| !used_addresses.contains(&m.address))
                    .filter(|m| DiversityValidator::check_diversity(*m, &chosen_guard_ref).is_ok())
                    .cloned()
                    .collect();

                let middle1 = Self::pick_candidate_from_pool(&middle1_pool, rep_store, "mix1")?;
                used_addresses.insert(middle1.address.clone());
                chosen.push(middle1);

                let chosen_2_refs: Vec<&RemoteNode> = chosen.iter().collect();
                let middle2_pool: Vec<RemoteNode> = mixes
                    .iter()
                    .chain(relays.iter())
                    .filter(|m| m.online && !m.revoked)
                    .filter(|m| !used_addresses.contains(&m.address))
                    .filter(|m| DiversityValidator::check_diversity(*m, &chosen_2_refs).is_ok())
                    .cloned()
                    .collect();

                let middle2 = Self::pick_candidate_from_pool(&middle2_pool, rep_store, "mix2")?;
                used_addresses.insert(middle2.address.clone());
                chosen.push(middle2);

                let chosen_3_refs: Vec<&RemoteNode> = chosen.iter().collect();
                let exit_candidates: Vec<RemoteNode> = exits
                    .iter()
                    .filter(|e| e.online && !e.revoked)
                    .filter(|e| !used_addresses.contains(&e.address))
                    .filter(|e| DiversityValidator::check_diversity(*e, &chosen_3_refs).is_ok())
                    .filter(|e| {
                        DiversityValidator::check_guard_exit_isolation(&chosen[0], *e, client_asn)
                            .is_ok()
                    })
                    .cloned()
                    .collect();

                let exit_node =
                    Self::pick_candidate_from_pool(&exit_candidates, rep_store, "exit")?;
                chosen.push(exit_node);
            }
        }

        if chosen.len() < profile.required_hops() {
            return Err(PathSelectionError::InsufficientHops {
                expected: profile.required_hops(),
                obtained: chosen.len(),
            });
        }

        // Convert to HopInfo
        let hops = chosen
            .into_iter()
            .filter_map(|n| Self::node_to_hop(&n))
            .collect::<Vec<_>>();
        if hops.len() < profile.required_hops() {
            return Err(PathSelectionError::InsufficientHops {
                expected: profile.required_hops(),
                obtained: hops.len(),
            });
        }

        Ok(hops)
    }

    fn pick_candidate(
        pool: &[RemoteNode],
        chosen: &[RemoteNode],
        used: &HashSet<String>,
        rep_store: Option<&ReputationStore>,
        role: &str,
    ) -> Result<RemoteNode, PathSelectionError> {
        let chosen_refs: Vec<&RemoteNode> = chosen.iter().collect();
        let candidates: Vec<RemoteNode> = pool
            .iter()
            .filter(|n| n.online && !n.revoked)
            .filter(|n| !used.contains(&n.address))
            .filter(|n| DiversityValidator::check_diversity(*n, &chosen_refs).is_ok())
            .cloned()
            .collect();

        Self::pick_candidate_from_pool(&candidates, rep_store, role)
    }

    fn pick_candidate_from_pool(
        pool: &[RemoteNode],
        rep_store: Option<&ReputationStore>,
        role: &str,
    ) -> Result<RemoteNode, PathSelectionError> {
        if pool.is_empty() {
            return Err(PathSelectionError::EmptyPool {
                role: role.to_string(),
            });
        }

        let weights: Vec<u32> = pool
            .iter()
            .map(|n| SublinearWeightCalculator::calculate_weight(n, rep_store))
            .collect();

        let total_weight: u32 = weights.iter().sum();
        if total_weight == 0 {
            // Every remaining candidate is reputation-blacklisted (weight
            // 0 is otherwise unreachable — see `calculate_weight`'s
            // nonzero floor). Fail closed rather than silently picking
            // one anyway, which would defeat blacklisting entirely
            // whenever it narrows a pool to a single candidate.
            return Err(PathSelectionError::EmptyPool {
                role: role.to_string(),
            });
        }

        let mut rnd = rand::random::<u32>() % total_weight;
        for (node, &w) in pool.iter().zip(weights.iter()) {
            if rnd < w {
                return Ok(node.clone());
            }
            rnd -= w;
        }

        Ok(pool.last().unwrap().clone())
    }

    fn guard_member_to_remote_node(m: &GuardSetMember) -> RemoteNode {
        RemoteNode {
            address: m.address.clone(),
            public_key: m.public_key.clone(),
            node_type: m.node_type.clone(),
            bandwidth: 1000,
            uptime: 1.0,
            weight: 100,
            online: true,
            ed25519_pk: m.ed25519_pk.clone(),
            ml_dsa65_pk: m.ml_dsa65_pk.clone(),
            x25519_pk: String::new(),
            ml_kem_768: m.ml_kem_768.clone(),
            fingerprint: m.fingerprint.clone(),
            family: m.family.clone(),
            stake: crate::descriptor::Stake::default(),
            revoked: false,
            network_attribution: m.network_attribution.clone(),
        }
    }

    fn node_to_hop(node: &RemoteNode) -> Option<HopInfo> {
        let addr = node.address.parse::<SocketAddr>().ok()?;
        Some(HopInfo {
            address: addr,
            public_key: node.public_key.clone(),
            node_type: node.node_type.clone(),
            ed25519_pk: node.ed25519_pk.clone(),
            ml_dsa65_pk: node.ml_dsa65_pk.clone(),
            x25519_pk: node.x25519_pk.clone(),
            ml_kem_768: node.ml_kem_768.clone(),
            fingerprint: node.fingerprint.clone(),
        })
    }
}
