//! Consensus document + Aggregate — architecture §2.3, ADR 0005.
//!
//! `aggregate` implements the pure function
//! `consensus_body = Aggregate(Sort(AdmissibleVotes(period)))`.
//! Deadline filtering and dual-verify of votes are the caller's
//! responsibility before invoking Aggregate (ADR: Aggregate takes
//! admissible votes). This module still enforces period match and
//! duplicate `(period, voter)` rejection.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::sr::{aggregate_shared_random, SrCommit, SrReveal};
use super::vote::{ConsensusVote, RelayListing, RelayNetworkInfo};
use crate::descriptor::SignatureEntry;

/// §2.6 defaults (emitted when &lt; k votes propose a key).
///
/// `min_stake_mix/guard/exit` (§16.3: 1x/3x/5x "base") use a placeholder
/// numeric base — F-023 confirmed nothing anywhere (spec/, architecture
/// doc, code) pins down what "base" concretely means numerically; B-2
/// (stake denomination — fiat/token/none) is an explicitly open business
/// decision (§20). The 1x/3x/5x RATIO is real and taken directly from
/// §16.3; the absolute base=100 is an honest starting heuristic, not a
/// derived value — same treatment as this file's other "no real-world
/// anchor yet" constants (e.g. `BANDWIDTH_CEILING_MBPS` in directory.rs).
pub const PARAM_DEFAULTS: &[(&str, u64)] = &[
    ("path_len_l2", 3),
    ("path_len_l3", 4),
    ("link_pad_rate", 200),
    ("loop_rate_l3", 4),
    ("mix_delay_max_ms", 0),
    ("guard_lifetime_days", 60),
    ("circuit_max_lifetime_s", 3600),
    ("rekey_interval_s", 600),
    ("replay_window", 8192),
    ("min_stake_mix", 100),
    ("min_stake_guard", 300),
    ("min_stake_exit", 500),
];

/// §12.2 padding ladder (cells/s) — clamp set for `link_pad_rate`.
pub const LINK_PAD_LADDER: &[u64] = &[50, 200, 800, 3200];

const GENESIS_MIN_CLIENT_VERSION: &str = "3.0.0";

/// Inputs that are not derived from the vote set itself.
#[derive(Debug, Clone)]
pub struct AggregateContext {
    pub period: u64,
    pub k: usize,
    /// Previous consensus `min_client_version` (None = genesis → `"3.0.0"`).
    pub previous_min_client_version: Option<String>,
    pub prev_hash: String,
    /// Previous consensus `shared_random` hex (None → 32 zero bytes for combine).
    pub previous_shared_random: Option<String>,
    /// Authorised non-revoked DirAuth key_ids at Aggregate time (ADR 0007 §2b).
    pub trusted_voters: BTreeSet<String>,
    /// Commits from period `P` votes targeting this Aggregate's period (`P+1`).
    pub prior_period_commits: BTreeMap<String, SrCommit>,
    /// PG-5 dev/provisional revocation carry-forward (see
    /// `document/V3_MASTER.md`'s PG-5 governance-decision-package entry):
    /// the previous period's consensus `revocations`, folded into this
    /// period's union so a revocation does not silently vanish merely
    /// because no admin DA re-voted it. This is the smallest rule that
    /// closes the "silent un-revocation" gap without inventing an
    /// un-revocation mechanism — there is still no way to remove an entry
    /// once carried forward, by design; that remains a separate, open,
    /// governance-gated question. Empty for genesis / no prior document.
    pub previous_revocations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregateError {
    NoAdmissibleVotes,
    EmptyProtocolVersions,
    Other(String),
}

impl std::fmt::Display for AggregateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAdmissibleVotes => write!(f, "no admissible votes after filter"),
            Self::EmptyProtocolVersions => {
                write!(f, "protocol_versions intersection empty — abort period")
            }
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Unsigned-ready consensus document (signatures filled by DirAuths later).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusDocument {
    pub doc_type: String,
    pub schema: u32,
    pub protocol_versions: Vec<String>,
    pub min_client_version: String,
    pub period: u64,
    pub valid_from: String,
    pub valid_until: String,
    pub prev_hash: String,
    pub params: BTreeMap<String, u64>,
    pub relays: Vec<RelayListing>,
    pub families: Vec<Vec<String>>,
    pub bandwidth_weights: BTreeMap<String, u64>,
    pub shared_random: String,
    pub revocations: Vec<String>,
    /// ADR 0010 — DirAuth-computed AS/provider/country, keyed by
    /// fingerprint, for relays a quorum of DirAuths agree on. `#[serde(default)]`
    /// for the same backward-compat reason as `shared_random`-adjacent
    /// fields added after the original consensus schema: existing
    /// consensus document fixtures predate it.
    #[serde(default)]
    pub network_attribution: Vec<RelayNetworkInfo>,
    /// ADR 0023 — 32-byte Blake2b-256 Merkle root of the active ZDIL knowledge state for this epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle_knowledge_root: Option<String>,
    pub signatures: Vec<SignatureEntry>,
}

impl ConsensusDocument {
    pub fn content_without_signatures(&self) -> ConsensusDocument {
        let mut c = self.clone();
        c.signatures.clear();
        c
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let body = self.content_without_signatures();
        // Match vote pattern: sign over content excluding signatures.
        // Serialize via a helper struct without signatures field for JCS.
        //
        // NOT derived from ConsensusDocument — every field added to
        // ConsensusDocument that should be covered by DirAuth signatures
        // MUST be added here too. Nothing enforces that automatically;
        // a field present on ConsensusDocument but absent from this
        // struct silently never enters the signed content, compiles
        // clean, and is easy to miss (this is the same class of gap as
        // ConsensusVote::content() on the vote side — see its own
        // caution comment).
        #[derive(Serialize)]
        struct Body<'a> {
            doc_type: &'a str,
            schema: u32,
            protocol_versions: &'a [String],
            min_client_version: &'a str,
            period: u64,
            valid_from: &'a str,
            valid_until: &'a str,
            prev_hash: &'a str,
            params: &'a BTreeMap<String, u64>,
            relays: &'a [RelayListing],
            families: &'a [Vec<String>],
            bandwidth_weights: &'a BTreeMap<String, u64>,
            shared_random: &'a str,
            revocations: &'a [String],
            network_attribution: &'a [RelayNetworkInfo],
            #[serde(skip_serializing_if = "Option::is_none")]
            merkle_knowledge_root: Option<&'a str>,
        }
        let b = Body {
            doc_type: &body.doc_type,
            schema: body.schema,
            protocol_versions: &body.protocol_versions,
            min_client_version: &body.min_client_version,
            period: body.period,
            valid_from: &body.valid_from,
            valid_until: &body.valid_until,
            prev_hash: &body.prev_hash,
            params: &body.params,
            relays: &body.relays,
            families: &body.families,
            bandwidth_weights: &body.bandwidth_weights,
            shared_random: &body.shared_random,
            revocations: &body.revocations,
            network_attribution: &body.network_attribution,
            merkle_knowledge_root: body.merkle_knowledge_root.as_deref(),
        };
        serde_json_canonicalizer::to_vec(&b).map_err(|e| format!("JCS: {e}"))
    }

    /// Raw 32-byte BLAKE2b hash of this document's `canonical_bytes()` —
    /// the single source of truth for the chain-continuity hash. Both
    /// `directory.rs`'s client-side held-tip computation and any
    /// Authority-side `prev_hash` assignment MUST derive from this same
    /// function; a second, independently-written hash computation is
    /// exactly the kind of drift that would silently break the chain
    /// (see the `prev_hash` root-cause investigation this method closes
    /// out). Returns `None` only if `canonical_bytes()` itself fails.
    pub fn chain_hash_bytes(&self) -> Option<[u8; 32]> {
        use blake2::{
            digest::{Update, VariableOutput},
            Blake2bVar,
        };
        let bytes = self.canonical_bytes().ok()?;
        let mut h = Blake2bVar::new(32).ok()?;
        h.update(&bytes);
        let mut out = [0u8; 32];
        h.finalize_variable(&mut out).ok()?;
        Some(out)
    }

    /// `chain_hash_bytes()`, formatted exactly the way a `prev_hash` field
    /// and `verify::verify_consensus`'s Step 5 comparison expect:
    /// `"b2:<64 lowercase hex chars>"`. This is what an Authority-side
    /// consensus generator should assign to the *next* document's
    /// `prev_hash` field.
    pub fn chain_hash_string(&self) -> Option<String> {
        self.chain_hash_bytes()
            .map(|b| format!("b2:{}", hex::encode(b)))
    }
}

#[cfg(test)]
mod chain_hash_tests {
    use super::*;
    use crate::dirauth::sr::SHARED_RANDOM_PLACEHOLDER;

    fn sample_doc(period: u64, prev_hash: &str) -> ConsensusDocument {
        ConsensusDocument {
            doc_type: "zero-consensus".into(),
            schema: 3,
            protocol_versions: vec!["3.0".into()],
            min_client_version: "3.0.0".into(),
            period,
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: "2026-01-01T03:00:00Z".into(),
            prev_hash: prev_hash.to_string(),
            params: BTreeMap::new(),
            relays: Vec::new(),
            families: Vec::new(),
            bandwidth_weights: BTreeMap::new(),
            shared_random: SHARED_RANDOM_PLACEHOLDER.to_string(),
            revocations: Vec::new(),
            network_attribution: Vec::new(),
            merkle_knowledge_root: None,
            signatures: Vec::new(),
        }
    }

    #[test]
    fn chain_hash_is_deterministic() {
        let doc = sample_doc(497004, "");
        let a = doc.chain_hash_string().expect("hash must succeed");
        let b = doc.chain_hash_string().expect("hash must succeed");
        assert_eq!(a, b, "hashing the same document twice must be identical");
    }

    #[test]
    fn chain_hash_string_matches_bytes_hex_with_prefix() {
        let doc = sample_doc(497004, "");
        let bytes = doc.chain_hash_bytes().expect("hash must succeed");
        let s = doc.chain_hash_string().expect("hash must succeed");
        assert_eq!(s, format!("b2:{}", hex::encode(bytes)));
        assert!(s.starts_with("b2:"));
        assert_eq!(s.len(), 3 + 64, "\"b2:\" + 64 hex chars");
    }

    #[test]
    fn chain_hash_differs_for_different_documents() {
        let a = sample_doc(497004, "");
        let b = sample_doc(497005, "");
        assert_ne!(
            a.chain_hash_string(),
            b.chain_hash_string(),
            "different period must produce a different chain hash"
        );
    }

    #[test]
    fn chain_hash_ignores_signatures() {
        // chain_hash_bytes() is built on canonical_bytes(), which already
        // excludes signatures (content_without_signatures()) — a document
        // that differs only in its signatures must hash identically.
        let mut a = sample_doc(497004, "");
        let mut b = a.clone();
        a.signatures.push(SignatureEntry {
            alg: "ed25519".into(),
            key_id: "trust-anchor-01".into(),
            sig: "aa".repeat(64),
        });
        b.signatures.push(SignatureEntry {
            alg: "ml-dsa-65".into(),
            key_id: "trust-anchor-02".into(),
            sig: "cc".repeat(64),
        });
        assert_eq!(a.chain_hash_string(), b.chain_hash_string());
    }
}

/// `valid_from` / `valid_until` as pure functions of `period` (ADR 0005 §5).
pub fn validity_window(period: u64) -> (String, String) {
    let start = period.saturating_mul(3600);
    let end = start.saturating_add(3 * 3600);
    (format_unix_z(start), format_unix_z(end))
}

fn format_unix_z(secs: u64) -> String {
    // Manual UTC formatting — no chrono dependency on wall-clock "now".
    // Algorithm: civil_from_days (Howard Hinnant) + hms.
    let z = secs as i64;
    let days = z.div_euclid(86400);
    let tod = z.rem_euclid(86400) as u32;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Days since Unix epoch → (year, month, day). Hinnant civil_from_days.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Lower median — ADR 0005 anti-inflation (even → left middle).
pub fn lower_median(mut vals: Vec<u64>) -> u64 {
    assert!(!vals.is_empty());
    vals.sort_unstable();
    let n = vals.len();
    if n % 2 == 1 {
        vals[n / 2]
    } else {
        vals[n / 2 - 1]
    }
}

fn snap_link_pad_rate(v: u64) -> u64 {
    let mut best = LINK_PAD_LADDER[0];
    let mut best_d = v.abs_diff(best);
    for &step in &LINK_PAD_LADDER[1..] {
        let d = v.abs_diff(step);
        if d < best_d || (d == best_d && step < best) {
            best = step;
            best_d = d;
        }
    }
    best
}

fn clamp_param(name: &str, v: u64) -> u64 {
    let ranges: &[(&str, u64, u64)] = &[
        ("path_len_l2", 2, 4),
        ("path_len_l3", 3, 4),
        ("loop_rate_l3", 0, 60),
        ("mix_delay_max_ms", 0, 500),
        ("guard_lifetime_days", 30, 120),
        ("circuit_max_lifetime_s", 600, 7200),
        ("rekey_interval_s", 60, 1800),
        ("replay_window", 1024, 65536),
    ];
    if name == "link_pad_rate" {
        return snap_link_pad_rate(v);
    }
    for &(n, lo, hi) in ranges {
        if n == name {
            return v.clamp(lo, hi);
        }
    }
    v
}

fn locked_relay_jcs(r: &RelayListing) -> Result<Vec<u8>, AggregateError> {
    #[derive(Serialize)]
    struct Locked<'a> {
        identity: &'a [crate::descriptor::IdentityKey],
        onion_keys: &'a crate::descriptor::OnionKeys,
        endpoints: &'a [crate::descriptor::Endpoint],
        exit_policy: &'a crate::descriptor::ExitPolicy,
        contact: &'a str,
        stake: &'a crate::descriptor::Stake,
        version: &'a str,
        published: &'a str,
    }
    let l = Locked {
        identity: &r.identity,
        onion_keys: &r.onion_keys,
        endpoints: &r.endpoints,
        exit_policy: &r.exit_policy,
        contact: &r.contact,
        stake: &r.stake,
        version: &r.version,
        published: &r.published,
    };
    serde_json_canonicalizer::to_vec(&l).map_err(|e| AggregateError::Other(format!("JCS: {e}")))
}

/// Deterministic dump of a `RelayNetworkInfo`'s `(as_number, provider,
/// country)` tuple — the ADR 0010 §4 aggregation key. Fingerprint is
/// deliberately excluded: callers already group entries by fingerprint
/// before calling this.
fn network_attribution_jcs(e: &RelayNetworkInfo) -> Result<Vec<u8>, AggregateError> {
    #[derive(Serialize)]
    struct Tuple<'a> {
        as_number: u32,
        provider: &'a str,
        country: &'a str,
    }
    let t = Tuple {
        as_number: e.as_number,
        provider: &e.provider,
        country: &e.country,
    };
    serde_json_canonicalizer::to_vec(&t).map_err(|e| AggregateError::Other(format!("JCS: {e}")))
}

/// Aggregate admissible votes into an unsigned consensus body (ADR 0005).
pub fn aggregate(
    votes_in: &[ConsensusVote],
    ctx: &AggregateContext,
) -> Result<ConsensusDocument, AggregateError> {
    // Period filter.
    let mut votes: Vec<&ConsensusVote> =
        votes_in.iter().filter(|v| v.period == ctx.period).collect();

    // Duplicate (period, voter) → drop that authority entirely.
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for v in &votes {
        *counts.entry(v.voter.as_str()).or_insert(0) += 1;
    }
    let dup: HashSet<&str> = counts
        .into_iter()
        .filter_map(|(voter, c)| if c > 1 { Some(voter) } else { None })
        .collect();
    votes.retain(|v| !dup.contains(v.voter.as_str()));

    // Sort by voter ascending (UTF-8).
    votes.sort_by(|a, b| a.voter.as_bytes().cmp(b.voter.as_bytes()));

    if votes.is_empty() {
        return Err(AggregateError::NoAdmissibleVotes);
    }

    let k = ctx.k;

    // --- relays ---
    let mut fps: BTreeSet<String> = BTreeSet::new();
    for v in &votes {
        for r in &v.relays {
            fps.insert(r.fingerprint.clone());
        }
    }
    let mut out_relays: Vec<RelayListing> = Vec::new();
    for fp in fps {
        let entries: Vec<&RelayListing> = votes
            .iter()
            .flat_map(|v| v.relays.iter())
            .filter(|r| r.fingerprint == fp)
            .collect();
        if entries.len() < k {
            continue;
        }
        let mut locks: HashSet<Vec<u8>> = HashSet::new();
        for r in &entries {
            locks.insert(locked_relay_jcs(r)?);
        }
        if locks.len() != 1 {
            continue; // omit on identity-locked disagreement
        }
        let mut base = entries[0].clone();
        // roles / capabilities intersection
        let mut roles: BTreeSet<String> = base.roles.iter().cloned().collect();
        let mut caps: BTreeSet<String> = base.capabilities.iter().cloned().collect();
        for r in &entries[1..] {
            let rr: BTreeSet<_> = r.roles.iter().cloned().collect();
            let cc: BTreeSet<_> = r.capabilities.iter().cloned().collect();
            roles = roles.intersection(&rr).cloned().collect();
            caps = caps.intersection(&cc).cloned().collect();
        }
        base.roles = roles.into_iter().collect();
        base.capabilities = caps.into_iter().collect();
        let adv: Vec<u64> = entries
            .iter()
            .map(|r| r.bandwidth.advertised_mbps)
            .collect();
        let meas: Vec<u64> = entries.iter().map(|r| r.bandwidth.measured_mbps).collect();
        base.bandwidth.advertised_mbps = lower_median(adv);
        base.bandwidth.measured_mbps = lower_median(meas);
        let mut fam: BTreeSet<String> = BTreeSet::new();
        for r in &entries {
            for f in &r.family {
                fam.insert(f.clone());
            }
        }
        base.family = fam.into_iter().collect();
        out_relays.push(base);
    }
    out_relays.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));

    // --- network_attribution (ADR 0010 §4, corrected 2026-08-12) ---
    // Per-fingerprint k-SUBSET agreement — the tuple with the highest
    // agreement count wins if that count is >= k, regardless of how many
    // other, disagreeing entries also propose something for the same
    // fingerprint. Deliberately NOT the relays block's unanimous-among-
    // all-entries rule above (`locks.len() != 1 => omit`): AS/provider/
    // country data has real expected cross-DirAuth vintage skew that
    // relay-identity disagreement does not — see ADR 0010 §4's
    // 2026-08-12 correction for the full reasoning. Because k is always
    // a majority threshold (DIRAUTH_THRESHOLD = floor(n/2)+1), at most
    // one tuple can ever reach >= k agreement among any entry set — two
    // disjoint groups each >= k would need > n entries, which cannot
    // happen. Omitting a fingerprint here never removes it from
    // out_relays above — ADR 0010 §5's axis-only-omission property.
    let mut na_fps: BTreeSet<String> = BTreeSet::new();
    for v in &votes {
        for e in &v.network_attribution {
            na_fps.insert(e.fingerprint.clone());
        }
    }
    let mut out_network_attribution: Vec<RelayNetworkInfo> = Vec::new();
    for fp in na_fps {
        let entries: Vec<&RelayNetworkInfo> = votes
            .iter()
            .flat_map(|v| v.network_attribution.iter())
            .filter(|e| e.fingerprint == fp)
            .collect();
        if entries.len() < k {
            continue;
        }
        let mut counts: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut first_by_key: HashMap<Vec<u8>, &RelayNetworkInfo> = HashMap::new();
        for e in &entries {
            let key = network_attribution_jcs(e)?;
            *counts.entry(key.clone()).or_insert(0) += 1;
            first_by_key.entry(key).or_insert(e);
        }
        let winner = counts.iter().max_by_key(|(_, c)| **c);
        if let Some((key, count)) = winner {
            if *count >= k {
                out_network_attribution.push((*first_by_key.get(key).unwrap()).clone());
            }
        }
    }
    out_network_attribution.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));

    // --- params ---
    let mut out_params = BTreeMap::new();
    for &(key, default) in PARAM_DEFAULTS {
        let vals: Vec<u64> = votes
            .iter()
            .filter_map(|v| v.params.get(key).copied())
            .collect();
        let raw = if vals.len() < k {
            default
        } else {
            lower_median(vals)
        };
        out_params.insert(key.to_string(), clamp_param(key, raw));
    }

    // --- bandwidth_weights ---
    let mut weight_keys: BTreeSet<String> = BTreeSet::new();
    for v in &votes {
        for k in v.bandwidth_weights.keys() {
            weight_keys.insert(k.clone());
        }
    }
    let mut out_weights = BTreeMap::new();
    for key in weight_keys {
        let vals: Vec<u64> = votes
            .iter()
            .filter_map(|v| v.bandwidth_weights.get(&key).copied())
            .collect();
        if vals.len() >= k {
            out_weights.insert(key, lower_median(vals));
        }
    }

    // --- families set union ---
    let mut fam_seen: BTreeSet<Vec<String>> = BTreeSet::new();
    for v in &votes {
        for g in &v.families {
            let mut ng = g.clone();
            ng.sort();
            fam_seen.insert(ng);
        }
    }
    let families: Vec<Vec<String>> = fam_seen.into_iter().collect();

    // --- revocations set union, PG-5 dev/provisional carry-forward ---
    // Seed with the previous period's revocations (ctx.previous_revocations)
    // BEFORE folding in this period's votes, so an entry no admin DA
    // re-votes this period is not silently dropped. See
    // AggregateContext::previous_revocations' doc comment.
    let mut rev: BTreeSet<String> = ctx.previous_revocations.iter().cloned().collect();
    for v in &votes {
        for r in &v.revocations {
            rev.insert(r.clone());
        }
    }
    let revocations: Vec<String> = rev.into_iter().collect();

    // --- protocol_versions intersection ---
    let mut pvers: BTreeSet<String> = votes[0].protocol_versions.iter().cloned().collect();
    for v in &votes[1..] {
        let s: BTreeSet<_> = v.protocol_versions.iter().cloned().collect();
        pvers = pvers.intersection(&s).cloned().collect();
    }
    if pvers.is_empty() {
        return Err(AggregateError::EmptyProtocolVersions);
    }
    let protocol_versions: Vec<String> = pvers.into_iter().collect();

    // --- min_client_version ---
    let mut mcv_counts: HashMap<&str, usize> = HashMap::new();
    for v in &votes {
        *mcv_counts.entry(v.min_client_version.as_str()).or_insert(0) += 1;
    }
    let min_client_version = mcv_counts
        .into_iter()
        .find(|(_, c)| *c >= k)
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| {
            ctx.previous_min_client_version
                .clone()
                .unwrap_or_else(|| GENESIS_MIN_CLIENT_VERSION.to_string())
        });

    let (valid_from, valid_until) = validity_window(ctx.period);

    // --- shared_random (ADR 0007) ---
    let mut reveals: BTreeMap<String, SrReveal> = BTreeMap::new();
    for v in &votes {
        if let Some(r) = &v.shared_random_reveal {
            // First reveal per voter wins (vote already deduped by voter).
            reveals.entry(v.voter.clone()).or_insert_with(|| r.clone());
        }
    }
    let shared_random = aggregate_shared_random(
        ctx.period,
        k,
        &ctx.prior_period_commits,
        &reveals,
        &ctx.trusted_voters,
        ctx.previous_shared_random.as_deref(),
    );

    Ok(ConsensusDocument {
        doc_type: "zero-consensus".into(),
        schema: 3,
        protocol_versions,
        min_client_version,
        period: ctx.period,
        valid_from,
        valid_until,
        prev_hash: ctx.prev_hash.clone(),
        params: out_params,
        relays: out_relays,
        families,
        bandwidth_weights: out_weights,
        shared_random,
        revocations,
        network_attribution: out_network_attribution,
        // Not computed/populated by this aggregation function (see
        // docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md §13/§29,
        // Phase 1F) — R0 is a build-restoration pass only, and wiring ZDIL's
        // Merkle knowledge root into consensus construction is explicitly
        // out of scope. Preserves current (never-populated) behavior.
        merkle_knowledge_root: None,
        signatures: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn load_vector() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_aggregate.json"
        );
        let raw = std::fs::read_to_string(path).expect("vector file");
        serde_json::from_str(&raw).expect("vector json")
    }

    fn vote_from_json(v: &Value) -> ConsensusVote {
        serde_json::from_value(v.clone()).expect("vote parse")
    }

    fn assert_case(case: &Value) {
        let id = case["id"].as_str().unwrap();
        let k = case["k"].as_u64().unwrap() as usize;
        let prev_mcv = case["previous_min_client_version"]
            .as_str()
            .map(|s| s.to_string());
        let prev_hash = case["prev_hash"].as_str().unwrap().to_string();
        let period = case["votes"][0]["period"].as_u64().unwrap();
        let votes: Vec<ConsensusVote> = case["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(vote_from_json)
            .collect();
        let ctx = AggregateContext {
            period,
            k,
            previous_min_client_version: prev_mcv,
            prev_hash,
            previous_shared_random: None,
            trusted_voters: BTreeSet::new(),
            prior_period_commits: BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        let got = aggregate(&votes, &ctx).unwrap_or_else(|e| panic!("{id}: aggregate: {e}"));
        let exp = &case["expected"];

        assert_eq!(got.period, exp["period"].as_u64().unwrap(), "{id} period");
        assert_eq!(
            got.valid_from,
            exp["valid_from"].as_str().unwrap(),
            "{id} valid_from"
        );
        assert_eq!(
            got.valid_until,
            exp["valid_until"].as_str().unwrap(),
            "{id} valid_until"
        );
        assert_eq!(
            got.min_client_version,
            exp["min_client_version"].as_str().unwrap(),
            "{id} min_client_version"
        );
        assert_eq!(
            got.shared_random,
            exp["shared_random"].as_str().unwrap(),
            "{id} shared_random"
        );
        assert_eq!(
            got.relays.len(),
            exp["relays"].as_array().unwrap().len(),
            "{id} relay count"
        );
        // Compare relays via JSON for field equality.
        let got_relays = serde_json::to_value(&got.relays).unwrap();
        assert_eq!(got_relays, exp["relays"], "{id} relays");
        let got_params = serde_json::to_value(&got.params).unwrap();
        assert_eq!(got_params, exp["params"], "{id} params");
        let got_rev = serde_json::to_value(&got.revocations).unwrap();
        assert_eq!(got_rev, exp["revocations"], "{id} revocations");
        let got_w = serde_json::to_value(&got.bandwidth_weights).unwrap();
        assert_eq!(got_w, exp["bandwidth_weights"], "{id} weights");
    }

    #[test]
    fn vector_unanimous_5() {
        let v = load_vector();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "unanimous_5")
            .unwrap();
        assert_case(case);
    }

    #[test]
    fn vector_duplicate_voter_dropped() {
        let v = load_vector();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "duplicate_voter_dropped")
            .unwrap();
        assert_case(case);
        // Explicit: FP_B and da-05-only revocation absent.
        let got = {
            let votes: Vec<ConsensusVote> = case["votes"]
                .as_array()
                .unwrap()
                .iter()
                .map(vote_from_json)
                .collect();
            aggregate(
                &votes,
                &AggregateContext {
                    period: 918342,
                    k: 3,
                    previous_min_client_version: Some("3.0.0".into()),
                    prev_hash: case["prev_hash"].as_str().unwrap().into(),
                    previous_shared_random: None,
                    trusted_voters: BTreeSet::new(),
                    prior_period_commits: BTreeMap::new(),
                    previous_revocations: Vec::new(),
                },
            )
            .unwrap()
        };
        assert!(got.relays.iter().all(|r| !r.fingerprint.contains("bbbb")));
        assert!(!got.revocations.iter().any(|r| r == "rev:only-da05"));
    }

    #[test]
    fn vector_lower_median_even_split() {
        let v = load_vector();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "lower_median_even_split")
            .unwrap();
        assert_case(case);
        assert_eq!(lower_median(vec![100, 100, 200, 200]), 100);
        assert_ne!(lower_median(vec![100, 100, 200, 200]), 200);
    }

    #[test]
    fn vector_identity_disagreement_omit() {
        let v = load_vector();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "identity_disagreement_omit")
            .unwrap();
        assert_case(case);
    }

    #[test]
    fn vector_min_client_version_retain_previous() {
        let v = load_vector();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "min_client_version_retain_previous")
            .unwrap();
        assert_case(case);
        assert_eq!(
            case["expected"]["min_client_version"].as_str().unwrap(),
            "2.9.9"
        );
        assert_ne!(
            case["expected"]["min_client_version"].as_str().unwrap(),
            "3.0.0"
        );
    }

    #[test]
    fn validity_window_is_pure_period_function() {
        let (vf, vu) = validity_window(918342);
        assert_eq!(vf, "2074-10-06T06:00:00Z");
        assert_eq!(vu, "2074-10-06T09:00:00Z");
    }

    /// ADR 0005 core property: Aggregate output MUST be independent of
    /// input vote arrival order. Compare full JCS bytes of the consensus
    /// body, not a derived field.
    #[test]
    fn aggregate_jcs_identical_under_vote_permutation() {
        use rand::seq::SliceRandom;
        use rand::SeedableRng;

        let v = load_vector();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "unanimous_5")
            .unwrap();
        let period = case["votes"][0]["period"].as_u64().unwrap();
        let ctx = AggregateContext {
            period,
            k: case["k"].as_u64().unwrap() as usize,
            previous_min_client_version: case["previous_min_client_version"]
                .as_str()
                .map(|s| s.to_string()),
            prev_hash: case["prev_hash"].as_str().unwrap().to_string(),
            previous_shared_random: None,
            trusted_voters: BTreeSet::new(),
            prior_period_commits: BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        let original: Vec<ConsensusVote> = case["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(vote_from_json)
            .collect();
        assert!(
            original.len() >= 3,
            "need enough votes to distinguish permutations from reverse-only"
        );

        let jcs = |votes: &[ConsensusVote]| -> Vec<u8> {
            let doc = aggregate(votes, &ctx).expect("aggregate");
            doc.canonical_bytes().expect("JCS")
        };

        let baseline = jcs(&original);

        // Permutation 1: rotate left by 2 (not a reverse).
        let mut rot = original.clone();
        rot.rotate_left(2);
        assert_ne!(
            rot.iter().map(|v| v.voter.as_str()).collect::<Vec<_>>(),
            original
                .iter()
                .map(|v| v.voter.as_str())
                .collect::<Vec<_>>(),
            "rotate must change vote order"
        );
        assert_ne!(
            rot.iter().map(|v| v.voter.as_str()).collect::<Vec<_>>(),
            original
                .iter()
                .rev()
                .map(|v| v.voter.as_str())
                .collect::<Vec<_>>(),
            "rotate must not be a pure reverse"
        );
        let jcs_rot = jcs(&rot);

        // Permutation 2: fixed-seed Fisher–Yates shuffle.
        let mut shuffled = original.clone();
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xA11C_ED07_u64);
        shuffled.shuffle(&mut rng);
        assert_ne!(
            shuffled
                .iter()
                .map(|v| v.voter.as_str())
                .collect::<Vec<_>>(),
            original
                .iter()
                .map(|v| v.voter.as_str())
                .collect::<Vec<_>>(),
            "shuffle must change vote order"
        );
        let jcs_shuf = jcs(&shuffled);

        assert_eq!(
            baseline,
            jcs_rot,
            "JCS(consensus) must match after rotate_left(2); \
             baseline_len={} rot_len={}",
            baseline.len(),
            jcs_rot.len()
        );
        assert_eq!(
            baseline,
            jcs_shuf,
            "JCS(consensus) must match after seeded shuffle; \
             baseline_len={} shuf_len={}",
            baseline.len(),
            jcs_shuf.len()
        );
    }

    // ── network_attribution aggregation — ADR 0010 §4 (corrected k-subset
    // rule) ────────────────────────────────────────────────────────────

    fn load_na_vector() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/network_attribution_aggregate.json"
        );
        let raw = std::fs::read_to_string(path).expect("vector file");
        serde_json::from_str(&raw).expect("vector json")
    }

    /// `network_attribution_aggregate.json`'s cases don't carry
    /// `prev_hash`/`previous_min_client_version` (out of scope for what
    /// this vector set exercises) — supply harmless fixed values, same
    /// as `consensus_aggregate.json`'s own tests do inline.
    fn assert_na_case(case: &Value) {
        let id = case["id"].as_str().unwrap();
        let k = case["k"].as_u64().unwrap() as usize;
        let period = case["votes"][0]["period"].as_u64().unwrap();
        let votes: Vec<ConsensusVote> = case["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(vote_from_json)
            .collect();
        let ctx = AggregateContext {
            period,
            k,
            previous_min_client_version: Some("3.0.0".into()),
            prev_hash: "b2:".to_string() + &"11".repeat(32),
            previous_shared_random: None,
            trusted_voters: BTreeSet::new(),
            prior_period_commits: BTreeMap::new(),
            previous_revocations: Vec::new(),
        };
        let got = aggregate(&votes, &ctx).unwrap_or_else(|e| panic!("{id}: aggregate: {e}"));

        let got_na = serde_json::to_value(&got.network_attribution).unwrap();
        assert_eq!(
            got_na, case["expected_network_attribution"],
            "{id} network_attribution"
        );

        let got_relay_fps: BTreeSet<String> =
            got.relays.iter().map(|r| r.fingerprint.clone()).collect();
        let expected_relay_fps: BTreeSet<String> = case["expected_relays_admitted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            got_relay_fps, expected_relay_fps,
            "{id} relays admitted — network_attribution outcome must never affect this"
        );
    }

    fn na_case<'a>(v: &'a Value, id: &str) -> &'a Value {
        v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing case {id}"))
    }

    #[test]
    fn na_vector_unanimous_5() {
        assert_na_case(na_case(&load_na_vector(), "unanimous_5"));
    }

    #[test]
    fn na_vector_sub_k_omitted() {
        assert_na_case(na_case(&load_na_vector(), "sub_k_omitted"));
    }

    #[test]
    fn na_vector_disagreement_below_quorum() {
        // The single most important case in the set (per the vector
        // file's own hand_check): proves ADR 0010 §5's axis-only-omission
        // property, not just that the field is sometimes absent.
        assert_na_case(na_case(&load_na_vector(), "disagreement_below_quorum"));
    }

    #[test]
    fn na_vector_partial_agreement_reaches_k() {
        assert_na_case(na_case(&load_na_vector(), "partial_agreement_reaches_k"));
    }

    #[test]
    fn na_vector_mixed_relays_independent() {
        assert_na_case(na_case(&load_na_vector(), "mixed_relays_independent"));
    }
}
