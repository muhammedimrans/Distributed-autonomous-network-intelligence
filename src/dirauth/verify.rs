//! Client-side consensus verification — architecture §2.3 steps 1–6.
//!
//! Steps 7 (gossip cross-check) and 8 (load) are **out of scope** here:
//! gossip is `gossip.rs`; load is the caller's state update after Ok.
//!
//! Public keys come **only** from [`TrustedAuthoritySet`] — never from the
//! document under verification.

use std::collections::{HashMap, HashSet};

use super::consensus::ConsensusDocument;
use super::trust::{
    TrustedAuthoritySet, MAX_CLOCK_SKEW_SECS, MAX_CONSENSUS_BYTES, MAX_PERIOD_JUMP,
};
use crate::crypto::{dual_verify, DualSignature};
use crate::descriptor::{ALG_ED25519, ALG_ML_DSA65};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusVerifyError {
    TooLarge { len: usize },
    Parse(String),
    Canonicalize(String),
    InsufficientThreshold { valid: usize, k: usize },
    PeriodRollback { doc: u64, current: u64 },
    PeriodJump { doc: u64, current: u64 },
    PrevHashMismatch,
    ValidityWindow,
    Other(String),
}

impl std::fmt::Display for ConsensusVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { len } => {
                write!(f, "consensus too large: {len} > {MAX_CONSENSUS_BYTES}")
            }
            Self::Parse(s) => write!(f, "parse: {s}"),
            Self::Canonicalize(s) => write!(f, "canonicalize: {s}"),
            Self::InsufficientThreshold { valid, k } => {
                write!(f, "insufficient dual-valid authorities: {valid} < {k}")
            }
            Self::PeriodRollback { doc, current } => {
                write!(f, "period rollback: doc={doc} current={current}")
            }
            Self::PeriodJump { doc, current } => {
                write!(
                    f,
                    "period jump: doc={doc} current={current} max={MAX_PERIOD_JUMP}"
                )
            }
            Self::PrevHashMismatch => write!(f, "prev_hash mismatch"),
            Self::ValidityWindow => write!(f, "outside validity window (±{MAX_CLOCK_SKEW_SECS}s)"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Step 1 + parse + steps 2–6. Returns the parsed document on success.
pub fn verify_consensus_raw(
    raw: &[u8],
    trusted: &TrustedAuthoritySet,
    current_period: u64,
    prev_hash: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<ConsensusDocument, ConsensusVerifyError> {
    if raw.len() > MAX_CONSENSUS_BYTES {
        return Err(ConsensusVerifyError::TooLarge { len: raw.len() });
    }
    let doc: ConsensusDocument =
        serde_json::from_slice(raw).map_err(|e| ConsensusVerifyError::Parse(e.to_string()))?;
    verify_consensus(&doc, trusted, current_period, prev_hash, now_unix)?;
    Ok(doc)
}

/// §2.3 steps 2–6 on an already-parsed document.
///
/// `now_unix` is injected so validity-window vectors are deterministic
/// (production callers pass wall-clock unix seconds).
pub fn verify_consensus(
    doc: &ConsensusDocument,
    trusted: &TrustedAuthoritySet,
    current_period: u64,
    prev_hash: Option<&[u8; 32]>,
    now_unix: u64,
) -> Result<(), ConsensusVerifyError> {
    // Step 2 — JCS of content excluding signatures[].
    let message = doc
        .canonical_bytes()
        .map_err(ConsensusVerifyError::Canonicalize)?;

    // Step 3 — per-authority dual_verify against trusted keys only; count ≥ k.
    let valid = count_dual_valid_authorities(doc, trusted, &message)?;
    if valid < trusted.k {
        return Err(ConsensusVerifyError::InsufficientThreshold {
            valid,
            k: trusted.k,
        });
    }

    // Step 4 — period > current; jump bound.
    // Bootstrap (no prior consensus): current_period==0 && prev_hash==None
    // skips the jump cap so a client can accept the network's live period.
    if doc.period <= current_period {
        return Err(ConsensusVerifyError::PeriodRollback {
            doc: doc.period,
            current: current_period,
        });
    }
    let bootstrapping = current_period == 0 && prev_hash.is_none();
    if !bootstrapping && doc.period - current_period > MAX_PERIOD_JUMP {
        return Err(ConsensusVerifyError::PeriodJump {
            doc: doc.period,
            current: current_period,
        });
    }

    // Step 5 — prev_hash, if held.
    if let Some(prev) = prev_hash {
        let expected = format!("b2:{}", hex::encode(prev));
        if doc.prev_hash != expected {
            return Err(ConsensusVerifyError::PrevHashMismatch);
        }
    }

    // Step 6 — now within [valid_from, valid_until] ± skew.
    let from = parse_rfc3339_z(&doc.valid_from)
        .map_err(|e| ConsensusVerifyError::Other(format!("valid_from: {e}")))?;
    let until = parse_rfc3339_z(&doc.valid_until)
        .map_err(|e| ConsensusVerifyError::Other(format!("valid_until: {e}")))?;
    let skew = MAX_CLOCK_SKEW_SECS;
    let earliest = from.saturating_sub(skew);
    let latest = until.saturating_add(skew);
    if now_unix < earliest || now_unix > latest {
        return Err(ConsensusVerifyError::ValidityWindow);
    }

    // Steps 7–8 intentionally omitted (gossip / load).
    Ok(())
}

/// `pub(crate)` (not `pub`) so `dev_pg5_process.rs`'s multi-process
/// trust-anchor signature merge can reuse the EXACT SAME distinct-signer
/// threshold count a client already runs — no bespoke re-implementation
/// of dedup/unknown-signer/forged-signature handling for that feature.
pub(crate) fn count_dual_valid_authorities(
    doc: &ConsensusDocument,
    trusted: &TrustedAuthoritySet,
    message: &[u8],
) -> Result<usize, ConsensusVerifyError> {
    // Group signatures by key_id.
    let mut by_id: HashMap<&str, (Option<&str>, Option<&str>)> = HashMap::new();
    for s in &doc.signatures {
        let entry = by_id.entry(s.key_id.as_str()).or_insert((None, None));
        if s.alg == ALG_ML_DSA65 {
            entry.0 = Some(s.sig.as_str());
        } else if s.alg == ALG_ED25519 {
            entry.1 = Some(s.sig.as_str());
        }
    }

    let mut valid: HashSet<String> = HashSet::new();
    for (key_id, (ml_hex, ed_hex)) in by_id {
        let (Some(ml_hex), Some(ed_hex)) = (ml_hex, ed_hex) else {
            continue; // one family missing → counts as zero
        };
        let Some(auth) = trusted.get(key_id) else {
            continue; // unknown / revoked → ignore
        };
        let Ok(ml_pk) = auth.ml_dsa65_pk() else {
            continue;
        };
        let Ok(ed_pk) = auth.ed25519_pk() else {
            continue;
        };
        let Ok(ml_sig) = hex::decode(ml_hex) else {
            continue;
        };
        let Ok(ed_sig_v) = hex::decode(ed_hex) else {
            continue;
        };
        let Ok(ed_sig) = <[u8; 64]>::try_from(ed_sig_v) else {
            continue;
        };
        let dual = DualSignature {
            ml_dsa65: ml_sig,
            ed25519: ed_sig,
        };
        // Keys from trust set ONLY — never from the document.
        if dual_verify(&ml_pk, &ed_pk, message, &dual) {
            valid.insert(key_id.to_string());
        }
    }
    Ok(valid.len())
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` only (ADR 0005 / §2.3 format).
///
/// `pub(crate)` (not private) so `directory.rs` can reuse this exact parser
/// when computing a fetched consensus's authorized expiry for
/// `dirauth::observation::live_consensus_freshness` — the read-time
/// freshness fix must not duplicate or reimplement RFC3339 parsing.
pub(crate) fn parse_rfc3339_z(s: &str) -> Result<u64, String> {
    if !s.ends_with('Z') || s.len() != 20 {
        return Err(format!("expected YYYY-MM-DDTHH:MM:SSZ, got {s}"));
    }
    let bytes = s.as_bytes();
    let year: i32 = std::str::from_utf8(&bytes[0..4])
        .ok()
        .and_then(|x| x.parse().ok())
        .ok_or("year")?;
    let month: u32 = std::str::from_utf8(&bytes[5..7])
        .ok()
        .and_then(|x| x.parse().ok())
        .ok_or("month")?;
    let day: u32 = std::str::from_utf8(&bytes[8..10])
        .ok()
        .and_then(|x| x.parse().ok())
        .ok_or("day")?;
    let hour: u32 = std::str::from_utf8(&bytes[11..13])
        .ok()
        .and_then(|x| x.parse().ok())
        .ok_or("hour")?;
    let min: u32 = std::str::from_utf8(&bytes[14..16])
        .ok()
        .and_then(|x| x.parse().ok())
        .ok_or("min")?;
    let sec: u32 = std::str::from_utf8(&bytes[17..19])
        .ok()
        .and_then(|x| x.parse().ok())
        .ok_or("sec")?;
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("separators".into());
    }
    let days = days_from_civil(year, month, day)?;
    Ok(days * 86400 + hour as u64 * 3600 + min as u64 * 60 + sec as u64)
}

fn days_from_civil(y: i32, m: u32, d: u32) -> Result<u64, String> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err("ymd range".into());
    }
    // Hinnant days_from_civil
    let y = if m <= 2 { y - 1 } else { y } as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let z = era * 146097 + doe as i64 - 719468;
    if z < 0 {
        return Err("before unix epoch".into());
    }
    Ok(z as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn load() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_verify.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn trust_from_vector(v: &Value) -> TrustedAuthoritySet {
        serde_json::from_value(v["trusted_authorities"].clone()).unwrap()
    }

    fn run_case(case: &Value, trusted: &TrustedAuthoritySet) {
        let id = case["id"].as_str().unwrap();
        let expect = case["expect"].as_str().unwrap();

        if id == "oversized" {
            let raw = vec![b'x'; MAX_CONSENSUS_BYTES + 1];
            let err = verify_consensus_raw(&raw, trusted, 0, None, 0).unwrap_err();
            assert!(
                matches!(err, ConsensusVerifyError::TooLarge { .. }),
                "{id}: got {err}"
            );
            return;
        }

        let doc: ConsensusDocument = serde_json::from_value(case["document"].clone()).expect("doc");
        let current = case["current_period"].as_u64().unwrap();
        let now = case["now_unix"].as_u64().unwrap();
        let prev = {
            let h = hex::decode(case["prev_hash_hex"].as_str().unwrap()).unwrap();
            let a: [u8; 32] = h.try_into().unwrap();
            a
        };

        let result = verify_consensus(&doc, trusted, current, Some(&prev), now);
        match expect {
            "ok" => assert!(result.is_ok(), "{id}: expected ok, got {result:?}"),
            "InsufficientThreshold" => assert!(
                matches!(
                    result,
                    Err(ConsensusVerifyError::InsufficientThreshold { .. })
                ),
                "{id}: got {result:?}"
            ),
            "PeriodRollback" => assert!(
                matches!(result, Err(ConsensusVerifyError::PeriodRollback { .. })),
                "{id}: got {result:?}"
            ),
            "PeriodJump" => assert!(
                matches!(result, Err(ConsensusVerifyError::PeriodJump { .. })),
                "{id}: got {result:?}"
            ),
            "PrevHashMismatch" => assert!(
                matches!(result, Err(ConsensusVerifyError::PrevHashMismatch)),
                "{id}: got {result:?}"
            ),
            "ValidityWindow" => assert!(
                matches!(result, Err(ConsensusVerifyError::ValidityWindow)),
                "{id}: got {result:?}"
            ),
            "TooLarge" => panic!("{id}: TooLarge handled above"),
            other => panic!("{id}: unknown expect {other}"),
        }
    }

    #[test]
    fn all_vector_cases() {
        let v = load();
        let trusted = trust_from_vector(&v);
        for case in v["cases"].as_array().unwrap() {
            run_case(case, &trusted);
        }
    }

    /// The single most important negative: forged keys labeled as a trusted
    /// key_id must not satisfy dual_verify against the trust-set public keys.
    ///
    /// Construction (strong case, not "unknown key_id"):
    /// - `signatures[].key_id == "da-01"` which **exists** in TrustedAuthoritySet
    /// - signature bytes produced with attacker seeds ≠ fixture_seeds(1)
    /// - dual_verify(attacker_pk, …) would succeed; dual_verify(trust da-01 pk, …) fails
    /// - therefore da-01 counts as 0 toward k
    #[test]
    fn forged_authority_keys_rejected_even_under_trusted_key_id() {
        use crate::crypto::{dual_sign, dual_verify, DualSignature};
        use crate::descriptor::{ALG_ED25519, ALG_ML_DSA65};

        let v = load();
        let trusted = trust_from_vector(&v);
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "forged_keys_under_trusted_key_id")
            .unwrap();
        run_case(case, &trusted);

        // Prove key_id is in the trust set (not the weak "unknown id skipped" case).
        assert!(
            trusted.get("da-01").is_some(),
            "da-01 must exist in trust set — otherwise this only tests unknown-id skip"
        );

        let doc: ConsensusDocument = serde_json::from_value(case["document"].clone()).unwrap();
        let msg = doc.canonical_bytes().unwrap();

        let ml_hex = doc
            .signatures
            .iter()
            .find(|s| s.alg == ALG_ML_DSA65 && s.key_id == "da-01")
            .unwrap()
            .sig
            .clone();
        let ed_hex = doc
            .signatures
            .iter()
            .find(|s| s.alg == ALG_ED25519 && s.key_id == "da-01")
            .unwrap()
            .sig
            .clone();
        let dual = DualSignature {
            ml_dsa65: hex::decode(&ml_hex).unwrap(),
            ed25519: hex::decode(&ed_hex).unwrap().try_into().unwrap(),
        };

        // Re-derive attacker verifying keys from the same seeds the vector used.
        let mut ml_seed = [0xAAu8; 32];
        let mut ed_seed = [0xBBu8; 32];
        ml_seed[0] = 0x42;
        ed_seed[0] = 0x43;
        let attacker_dual = dual_sign(&ml_seed, &ed_seed, &msg).unwrap();
        assert_eq!(
            attacker_dual.ml_dsa65, dual.ml_dsa65,
            "vector da-01 sig must be the attacker dual_sign output"
        );
        let attacker_ml_pk = {
            use ml_dsa::Keypair;
            crate::crypto::ml_dsa65_signing_key_from_seed(&ml_seed)
                .verifying_key()
                .encode()
                .as_slice()
                .to_vec()
        };
        let attacker_ed_pk = {
            use ed25519_dalek::SigningKey;
            SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes()
        };
        assert!(
            dual_verify(&attacker_ml_pk, &attacker_ed_pk, &msg, &dual),
            "forged sig MUST verify under attacker keys (otherwise vector is inert)"
        );

        let trust_ml = trusted.get("da-01").unwrap().ml_dsa65_pk().unwrap();
        let trust_ed = trusted.get("da-01").unwrap().ed25519_pk().unwrap();
        assert!(
            !dual_verify(&trust_ml, &trust_ed, &msg, &dual),
            "forged sig MUST fail under trust-set da-01 keys"
        );

        let valid = count_dual_valid_authorities(&doc, &trusted, &msg).unwrap();
        assert_eq!(valid, 2, "only da-02 and da-03 from fixture must count");
        assert!(valid < trusted.k);
    }
}
