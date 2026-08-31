//! P6 — conjunctive interior quality gating: independent probe signal +
//! bilateral relay receipt → normalized `w_i`, `Σw_i ≤ 1`. Fails closed on
//! missing/conflicting evidence.
//!
//! Deliberately excludes, by construction (not by filtering after the
//! fact): `crate::reputation`, client identity, ticket identity, session
//! identity, client IP, destination, per-circuit telemetry, and any
//! payment amount as a quality signal. No type in this module has a field
//! capable of carrying any of those.
//!
//! `crate::proof_of_relay.rs`'s existing signing path
//! (`sign_dummy`/`verify_dummy`) is NOT reused — this module defines a
//! fresh, real-signature receipt type using the same dual-sign primitive
//! as the rest of B′ ([`super::identity`]), per
//! `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2 (P6).
//!
//! Combination is conjunctive (multiplicative), not a weighted average —
//! a weighted average was explicitly disqualified during design because it
//! lets high receipt-volume evidence compensate for absent/weak
//! independent-probe evidence, which is exactly the interior-relay-pair
//! collusion case this two-source design exists to close.

use super::identity::{self, DualPublicKey};
use crate::crypto::DualSignature;
use std::collections::BTreeMap;

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct RelayId(pub DualPublicKey);

/// Independent, challenger-issued probe outcome for one relay in one
/// epoch. No client-facing data of any kind.
#[derive(Debug, Clone, Copy)]
pub struct ProbeResult {
    pub reachable: bool,
    pub correct_forwarding: bool,
}

/// Real-signature bilateral receipt between two adjacent interior hops,
/// epoch-bound and link-aggregate only — no per-circuit or per-session
/// disaggregation, matching the forbidden-telemetry constraint by
/// construction rather than by filtering.
#[derive(Debug, Clone)]
pub struct BilateralReceipt {
    pub hop_a: RelayId,
    pub hop_b: RelayId,
    pub epoch_id: u64,
    pub aggregate_forwarded_units: u64,
    pub sig_a: DualSignature,
    pub sig_b: DualSignature,
}

fn receipt_message(hop_a: &RelayId, hop_b: &RelayId, epoch_id: u64, units: u64) -> Vec<u8> {
    let mut m = b"zero-bprime-receipt-v1".to_vec();
    m.extend_from_slice(&hop_a.0.ml_dsa65);
    m.extend_from_slice(&hop_a.0.ed25519);
    m.extend_from_slice(&hop_b.0.ml_dsa65);
    m.extend_from_slice(&hop_b.0.ed25519);
    m.extend_from_slice(&epoch_id.to_be_bytes());
    m.extend_from_slice(&units.to_be_bytes());
    m
}

impl BilateralReceipt {
    pub fn verify(&self) -> bool {
        let msg = receipt_message(
            &self.hop_a,
            &self.hop_b,
            self.epoch_id,
            self.aggregate_forwarded_units,
        );
        identity::verify(&self.hop_a.0, &msg, &self.sig_a)
            && identity::verify(&self.hop_b.0, &msg, &self.sig_b)
    }
}

/// Evidence available for one relay in one epoch. `None` means missing
/// evidence — fails closed, never defaults to "passing" (P6 failure-model
/// requirement).
#[derive(Debug, Clone, Default)]
pub struct RelayEvidence {
    pub probe: Option<ProbeResult>,
    /// Present only if both hops' receipts for this link agree on the
    /// aggregate count for the epoch — see [`reconcile_receipts`].
    pub receipt_agreement: Option<u64>,
}

/// Reconciles two receipts for the same (hop pair, epoch). Returns `None`
/// (fail closed) on any mismatch — never averages, never takes the lower
/// value.
pub fn reconcile_receipts(a: &BilateralReceipt, b: &BilateralReceipt) -> Option<u64> {
    if a.epoch_id != b.epoch_id {
        return None;
    }
    if a.aggregate_forwarded_units != b.aggregate_forwarded_units {
        return None;
    }
    Some(a.aggregate_forwarded_units)
}

/// Conjunctive (multiplicative) combination of probe and receipt evidence
/// into a raw, unnormalized score in `[0, 1]`. A deficiency in either
/// factor suppresses the product. Returns `None` (fail closed) if either
/// input is missing — this is the only place evidence absence is
/// permitted to produce "no score" rather than "zero score", because the
/// caller must be able to distinguish "unknown, don't disburse" from
/// "known and disqualified, zero weight" when building the final vector.
pub fn conjunctive_score(evidence: &RelayEvidence, receipt_norm_scale: f64) -> Option<f64> {
    let probe = evidence.probe?;
    let receipt_units = evidence.receipt_agreement?;
    if !probe.reachable || !probe.correct_forwarding {
        return Some(0.0);
    }
    let receipt_factor = ((receipt_units as f64) / receipt_norm_scale).clamp(0.0, 1.0);
    Some(receipt_factor)
}

/// Would-be weighted-average combination — kept ONLY to demonstrate, in
/// tests, why it is disqualified (compensatory: strong receipt volume can
/// offset a completely absent probe). Never called outside `#[cfg(test)]`.
#[cfg(test)]
pub(crate) fn disqualified_weighted_average(probe_component: f64, receipt_component: f64) -> f64 {
    0.5 * probe_component + 0.5 * receipt_component
}

/// Builds the final normalized weight vector for one epoch's interior
/// pool. Enforces `Σw_i ≤ 1` by construction: normalizes only if the raw
/// sum exceeds 1, otherwise leaves genuinely low aggregate evidence
/// undisbursed rather than inflating it to fill the pool — "allocate
/// only, never scale" (ADR §6).
pub fn normalized_weights(raw_scores: BTreeMap<RelayId, f64>) -> BTreeMap<RelayId, f64> {
    let sum: f64 = raw_scores.values().sum();
    if sum <= 1.0 {
        return raw_scores;
    }
    raw_scores.into_iter().map(|(k, v)| (k, v / sum)).collect()
}

/// The full P6 pipeline in one call: raw per-relay evidence in, final
/// normalized weight vector out. Evidence is supplied entirely by the
/// caller (real independent probes and real bilateral receipts in
/// production, a test double in tests) — this function has no dependency
/// on any actual probing network infrastructure, which is what keeps the
/// P6 interface mockable/testable without building an insecure
/// substitute for the real thing.
///
/// Relays with no score at all (fail-closed: missing probe or missing/
/// conflicting receipt, per `conjunctive_score`) and relays whose
/// conjunctive score is exactly zero (unreachable or incorrect
/// forwarding) are both excluded from the output entirely — absent from
/// the map, not present with a `0.0` entry — so the weight vector only
/// ever names relays that earned a nonzero allocation.
pub fn compute_epoch_weights(
    evidence: &BTreeMap<RelayId, RelayEvidence>,
    receipt_norm_scale: f64,
) -> BTreeMap<RelayId, f64> {
    let raw: BTreeMap<RelayId, f64> = evidence
        .iter()
        .filter_map(|(relay, ev)| {
            conjunctive_score(ev, receipt_norm_scale).map(|s| (relay.clone(), s))
        })
        .filter(|(_, s)| *s > 0.0)
        .collect();
    normalized_weights(raw)
}
