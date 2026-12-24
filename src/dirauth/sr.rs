//! Shared randomness commit-reveal — ADR 0007 / architecture §4.4.
//!
//! Tor srv-spec skeleton with BLAKE2b-256. Combine uses domain label
//! `zero-shared-random`. Genesis / trust-at-Aggregate / no cross-period
//! revival are binding.

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// ADR 0005 / 0007 placeholder — 32 zero bytes, lowercase hex.
pub const SHARED_RANDOM_PLACEHOLDER: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const SR_VERSION: u32 = 1;
pub const SR_DOMAIN: &[u8] = b"zero-shared-random";

fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2bVar::new(32).expect("32");
    h.update(data);
    let mut out = [0u8; 32];
    let _ = h.finalize_variable(&mut out);
    out
}

/// Commit object carried in a vote (ADR 0007 §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrCommit {
    pub version: u32,
    /// `period_start` of the **target** publish period (Unix seconds).
    pub timestamp: u64,
    /// Hex of `BLAKE2b-256(REVEAL)` (32 bytes → 64 hex chars).
    pub commit_hex: String,
}

/// Reveal object carried in a vote (ADR 0007 §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrReveal {
    pub version: u32,
    pub timestamp: u64,
    /// Hex of `R_hash = BLAKE2b-256(RN)` (not the full REVEAL).
    pub reveal_hash_hex: String,
}

impl SrReveal {
    /// Full 40-byte REVEAL = TIMESTAMP_BE ‖ R_hash.
    pub fn reveal_bytes(&self) -> Result<[u8; 40], String> {
        let rh = hex::decode(&self.reveal_hash_hex).map_err(|e| format!("reveal hex: {e}"))?;
        if rh.len() != 32 {
            return Err("reveal_hash must be 32 bytes".into());
        }
        let mut out = [0u8; 40];
        out[..8].copy_from_slice(&self.timestamp.to_be_bytes());
        out[8..].copy_from_slice(&rh);
        Ok(out)
    }
}

pub fn verify_commit_reveal(commit: &SrCommit, reveal: &SrReveal) -> bool {
    if commit.version != SR_VERSION || reveal.version != SR_VERSION {
        return false;
    }
    if commit.timestamp != reveal.timestamp {
        return false;
    }
    let Ok(rev_bytes) = reveal.reveal_bytes() else {
        return false;
    };
    let Ok(cd) = hex::decode(&commit.commit_hex) else {
        return false;
    };
    if cd.len() != 32 {
        return false;
    }
    blake2b_256(&rev_bytes)[..] == cd[..]
}

/// Collect eligible `(voter, REVEAL_bytes)` for Aggregate(`period`).
///
/// - `TIMESTAMP` MUST equal `period_start(period)`
/// - commit must exist for that voter targeting this period
/// - reveal must verify against commit
/// - voter MUST be in `trusted` at Aggregate time
pub fn collect_eligible_reveals(
    period: u64,
    prior_commits: &BTreeMap<String, SrCommit>,
    reveals: &BTreeMap<String, SrReveal>,
    trusted: &BTreeSet<String>,
) -> Vec<(String, [u8; 40])> {
    let want_ts = period.saturating_mul(3600);
    let mut out: Vec<(String, [u8; 40])> = Vec::new();
    for (voter, reveal) in reveals {
        if !trusted.contains(voter) {
            continue;
        }
        if reveal.timestamp != want_ts {
            continue; // no cross-period revival
        }
        let Some(commit) = prior_commits.get(voter) else {
            continue;
        };
        if commit.timestamp != want_ts {
            continue;
        }
        if !verify_commit_reveal(commit, reveal) {
            continue;
        }
        let Ok(bytes) = reveal.reveal_bytes() else {
            continue;
        };
        out.push((voter.clone(), bytes));
    }
    out
}

/// ADR 0007 `SRCALC` combine. Returns lowercase hex of 32-byte SRV, or
/// placeholder if `|S| < k`.
pub fn compute_shared_random(
    eligible: &[(String, [u8; 40])],
    k: usize,
    previous_srv: &[u8; 32],
) -> String {
    if eligible.len() < k {
        return SHARED_RANDOM_PLACEHOLDER.to_string();
    }
    let mut pairs = eligible.to_vec();
    pairs.sort_by_key(|p| p.1); // by REVEAL bytes ascending

    let mut concat = Vec::new();
    for (id, rev) in &pairs {
        concat.extend_from_slice(id.as_bytes());
        concat.extend_from_slice(rev);
    }
    let hashed_reveals = blake2b_256(&concat);
    let n = pairs.len() as u64;
    let mut msg = Vec::new();
    msg.extend_from_slice(SR_DOMAIN);
    msg.extend_from_slice(&n.to_be_bytes());
    msg.extend_from_slice(&SR_VERSION.to_be_bytes());
    msg.extend_from_slice(&hashed_reveals);
    msg.extend_from_slice(previous_srv);
    hex::encode(blake2b_256(&msg))
}

pub fn parse_previous_srv(hex_opt: Option<&str>) -> [u8; 32] {
    let Some(h) = hex_opt else {
        return [0u8; 32];
    };
    if h.is_empty() {
        return [0u8; 32];
    }
    match hex::decode(h) {
        Ok(v) if v.len() == 32 => {
            let mut a = [0u8; 32];
            a.copy_from_slice(&v);
            a
        }
        _ => [0u8; 32],
    }
}

/// High-level: produce `shared_random` hex for Aggregate(`period`).
pub fn aggregate_shared_random(
    period: u64,
    k: usize,
    prior_commits: &BTreeMap<String, SrCommit>,
    reveals: &BTreeMap<String, SrReveal>,
    trusted: &BTreeSet<String>,
    previous_shared_random_hex: Option<&str>,
) -> String {
    let eligible = collect_eligible_reveals(period, prior_commits, reveals, trusted);
    let prev = parse_previous_srv(previous_shared_random_hex);
    compute_shared_random(&eligible, k, &prev)
}

#[cfg(any(test, feature = "internals"))]
/// Build commit+reveal material from RN and target period.
pub fn commit_reveal_from_rn(rn: &[u8; 32], target_period: u64) -> (SrCommit, SrReveal, [u8; 40]) {
    let timestamp = target_period.saturating_mul(3600);
    let r_hash = blake2b_256(rn);
    let mut reveal = [0u8; 40];
    reveal[..8].copy_from_slice(&timestamp.to_be_bytes());
    reveal[8..].copy_from_slice(&r_hash);
    let commit_digest = blake2b_256(&reveal);
    let commit = SrCommit {
        version: SR_VERSION,
        timestamp,
        commit_hex: hex::encode(commit_digest),
    };
    let rev = SrReveal {
        version: SR_VERSION,
        timestamp,
        reveal_hash_hex: hex::encode(r_hash),
    };
    (commit, rev, reveal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn load() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/shared_random.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn commits_from(v: &Value) -> BTreeMap<String, SrCommit> {
        let mut m = BTreeMap::new();
        let Some(obj) = v.as_object() else {
            return m;
        };
        for (k, val) in obj {
            m.insert(
                k.clone(),
                SrCommit {
                    version: SR_VERSION,
                    timestamp: val["timestamp"].as_u64().unwrap(),
                    commit_hex: val["commit_hex"].as_str().unwrap().into(),
                },
            );
        }
        m
    }

    fn reveals_from(v: &Value) -> BTreeMap<String, SrReveal> {
        let mut m = BTreeMap::new();
        let Some(obj) = v.as_object() else {
            return m;
        };
        for (k, val) in obj {
            m.insert(
                k.clone(),
                SrReveal {
                    version: SR_VERSION,
                    timestamp: val["timestamp"].as_u64().unwrap(),
                    reveal_hash_hex: val["reveal_hash_hex"].as_str().unwrap().into(),
                },
            );
        }
        m
    }

    fn trusted_from(v: &Value) -> BTreeSet<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect()
    }

    fn run_case(case: &Value) {
        let id = case["id"].as_str().unwrap_or("step");
        let period = case["aggregate_period"].as_u64().unwrap();
        let k = load()["k"].as_u64().unwrap() as usize;
        let prior = commits_from(&case["prior_commits"]);
        let reveals = reveals_from(&case["reveals_in_votes"]);
        let trusted = trusted_from(&case["trusted"]);
        let prev = case["previous_shared_random_hex"].as_str();
        let got = aggregate_shared_random(period, k, &prior, &reveals, &trusted, prev);
        let exp = case["expect_shared_random_hex"].as_str().unwrap();
        assert_eq!(got, exp, "{id}: SRV mismatch");
    }

    #[test]
    fn genesis_p0_placeholder() {
        let v = load();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "genesis_p0_placeholder")
            .unwrap();
        run_case(case);
    }

    #[test]
    fn simple_k_reveals_combine() {
        let v = load();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "simple_k_reveals_combine")
            .unwrap();
        run_case(case);
    }

    #[test]
    fn revoked_authority_excluded() {
        let v = load();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "revoked_authority_excluded")
            .unwrap();
        run_case(case);
    }

    #[test]
    fn multi_period_late_reveal_leakage() {
        let v = load();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "multi_period_late_reveal_leakage")
            .unwrap();
        for step in case["steps"].as_array().unwrap() {
            run_case(step);
        }
        // Explicit: wrong-if-leaked must differ from expect on step 2.
        let step2 = &case["steps"].as_array().unwrap()[1];
        let wrong = step2["wrong_if_stale_da01_included_hex"].as_str().unwrap();
        let exp = step2["expect_shared_random_hex"].as_str().unwrap();
        assert_ne!(wrong, exp, "leakage detector must be distinguishable");
    }

    #[test]
    fn insufficient_reveals_below_k() {
        let v = load();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "insufficient_reveals_below_k")
            .unwrap();
        run_case(case);
    }
}
