//! Live ZDIL parameters for this process (P5-6, ADRs 0019/0023/0024/0026).
//!
//! ZDIL's pipeline runs relay telemetry → privacy filter → signed knowledge
//! delta → DirAuth aggregation → a Merkle root published in the consensus →
//! **the client extracting bounded parameters from it** → canary rollout.
//! This module is that second-to-last step, and only that step: it holds the
//! parameters the rest of the client reads, and decides when they may be
//! replaced.
//!
//! # Why the consuming end came first
//!
//! Every other stage produces a number that some client eventually applies.
//! Wiring a producer first would put values on the wire that nothing reads;
//! wiring the consumer first means the bound is already enforced when the
//! first real value arrives. It is also the safe order: with no knowledge
//! state published, [`ActiveZdilParameters::default_fallback`] is what the
//! client uses, which is exactly the behaviour it had before ZDIL existed.
//!
//! # What this refuses to do
//!
//! A consensus carries only `merkle_knowledge_root` — a 32-byte commitment,
//! not the knowledge state itself. The state has to be fetched separately
//! and checked against that root (`zdil::sync`). Until that fetch exists,
//! a consensus advertising a root gives this module a commitment it cannot
//! open, and the answer is to **keep the fallback and say so** — never to
//! adopt parameters whose integrity has not been checked. ADR 0026's threat
//! model is explicit that the knowledge path is attacker-influenceable, so
//! "we saw a root, so there must be state" is exactly the inference an
//! attacker wants a client to make.
//!
//! Even once the fetch lands, the bound holds independently:
//! `BoundedPoissonLambda` clamps to [`POISSON_LAMBDA_INV_MIN_MS`,
//! `POISSON_LAMBDA_INV_MAX_MS`] (ADR 0024 §3.1), so a DirAuth majority that
//! publishes an absurd delay moves the client within that window and no
//! further.
//!
//! [`POISSON_LAMBDA_INV_MIN_MS`]: crate::zdil::types::POISSON_LAMBDA_INV_MIN_MS
//! [`POISSON_LAMBDA_INV_MAX_MS`]: crate::zdil::types::POISSON_LAMBDA_INV_MAX_MS

use std::sync::{Arc, OnceLock, RwLock};

use crate::zdil::params::ActiveZdilParameters;
use crate::zdil::types::MerkleKnowledgeState;

type ParamStore = RwLock<Arc<ActiveZdilParameters>>;

fn store() -> &'static ParamStore {
    static STORE: OnceLock<ParamStore> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(Arc::new(ActiveZdilParameters::default_fallback())))
}

/// The parameters in force right now. Never fails and never blocks on a
/// poisoned lock: a caller on the data path must always get a usable
/// answer, and the fallback is always usable.
pub fn active() -> Arc<ActiveZdilParameters> {
    match store().read() {
        Ok(g) => g.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Why the last [`apply_consensus_knowledge_root`] call decided what it did.
/// Returned rather than only logged so a test can assert the decision
/// instead of scraping stderr.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnowledgeUpdate {
    /// The consensus advertised no knowledge root, so the compiled-in safe
    /// defaults stay in force. This is the steady state until the DirAuths
    /// publish one.
    NoRootUsingFallback,
    /// The consensus advertised a root, but no verified knowledge state
    /// backs it here, so the fallback stays in force. The parameters are
    /// deliberately NOT adopted.
    RootWithoutVerifiedState,
    /// A knowledge state was verified against the consensus root and its
    /// parameters (clamped to ADR 0024's bounds) are now in force.
    Adopted { epoch: u64 },
}

/// Called once per verified consensus, with that document's
/// `merkle_knowledge_root`.
///
/// Reaching here means the consensus itself is already
/// signature-verified — this decides only whether ZDIL parameters may be
/// taken from it.
pub fn apply_consensus_knowledge_root(root: Option<&str>) -> KnowledgeUpdate {
    match root {
        None => {
            set(ActiveZdilParameters::default_fallback());
            KnowledgeUpdate::NoRootUsingFallback
        }
        Some(_) => {
            // A commitment with nothing to open it against. Keep the
            // fallback; adopting on the strength of the root alone would
            // trust exactly the party ADR 0026 says not to.
            set(ActiveZdilParameters::default_fallback());
            eprintln!(
                "[zdil] consensus advertises a knowledge root but no verified knowledge state \
                 is available — keeping safe default parameters (ADR 0026: a root is a \
                 commitment, not the state it commits to)"
            );
            KnowledgeUpdate::RootWithoutVerifiedState
        }
    }
}

/// Adopt parameters from a knowledge state that has **already** been
/// verified against the consensus root by the caller.
///
/// Separated from [`apply_consensus_knowledge_root`] so the verification
/// step cannot be skipped by accident: there is no path from a bare root to
/// live parameters, only from a checked state. Poisson bounds are re-applied
/// here regardless of what the caller checked — `from_knowledge_state_safe`
/// clamps rather than trusts.
pub fn adopt_verified_knowledge_state(state: &MerkleKnowledgeState) -> KnowledgeUpdate {
    let params = ActiveZdilParameters::from_knowledge_state_safe(state);
    if params.is_fallback {
        set(params);
        return KnowledgeUpdate::RootWithoutVerifiedState;
    }
    let epoch = params.epoch;
    let clamped_to = params.poisson_mean_delay_ms();
    set(params);
    eprintln!("[zdil] adopted knowledge state: epoch={epoch} poisson_mean_ms={clamped_to}");
    KnowledgeUpdate::Adopted { epoch }
}

fn set(params: ActiveZdilParameters) {
    let next = Arc::new(params);
    match store().write() {
        Ok(mut g) => *g = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

/// Test-only: restore the compiled-in defaults, so one test's adoption
/// cannot leak into another's assertions through this process-wide store.
#[cfg(test)]
fn reset_to_fallback() {
    set(ActiveZdilParameters::default_fallback());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zdil::types::{
        ConsensusPoissonParams, MerkleKnowledgeState, POISSON_LAMBDA_INV_MAX_MS,
        POISSON_LAMBDA_INV_MIN_MS, ZDIL_PROTOCOL_VERSION,
    };

    /// The store is process-wide, so these tests serialise against each
    /// other the same way `directory.rs`'s cache tests do.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn state_with_lambda(epoch: u64, lambda_inv_ms: u64) -> MerkleKnowledgeState {
        MerkleKnowledgeState {
            protocol_version: ZDIL_PROTOCOL_VERSION.to_string(),
            epoch,
            timestamp_bucket: 0,
            poisson_parameters: ConsensusPoissonParams {
                recommended_lambda_inv_ms: lambda_inv_ms,
                ..Default::default()
            },
            transport_rankings: vec![],
            merkle_root: Some("b2:deadbeef".to_string()),
        }
    }

    #[test]
    fn with_no_knowledge_root_the_client_uses_the_compiled_in_defaults() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_to_fallback();

        assert_eq!(
            apply_consensus_knowledge_root(None),
            KnowledgeUpdate::NoRootUsingFallback
        );
        assert!(active().is_fallback);
    }

    #[test]
    fn a_root_alone_never_puts_parameters_into_force() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_to_fallback();

        // ADR 0026: the root is a commitment. Without the state it commits
        // to, there is nothing to verify, so nothing may be adopted.
        assert_eq!(
            apply_consensus_knowledge_root(Some("b2:0011223344556677")),
            KnowledgeUpdate::RootWithoutVerifiedState
        );
        assert!(
            active().is_fallback,
            "advertising a root must not by itself change the parameters in force"
        );
    }

    #[test]
    fn a_verified_state_is_adopted_and_its_epoch_is_reported() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_to_fallback();

        let state = state_with_lambda(42, POISSON_LAMBDA_INV_MIN_MS + 1);
        assert_eq!(
            adopt_verified_knowledge_state(&state),
            KnowledgeUpdate::Adopted { epoch: 42 }
        );
        let p = active();
        assert!(!p.is_fallback);
        assert_eq!(p.epoch, 42);
        assert_eq!(p.poisson_mean_delay_ms(), POISSON_LAMBDA_INV_MIN_MS + 1);

        reset_to_fallback();
    }

    #[test]
    fn an_out_of_range_poisson_delay_is_clamped_not_obeyed() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_to_fallback();

        // ADR 0024 §3.1 bounds, ADR 0026 threat model: a DirAuth majority
        // publishing an absurd delay moves the client only to the edge of
        // the permitted window. 10 minutes of added latency per packet
        // would be a usable denial of service; 75 ms is not.
        adopt_verified_knowledge_state(&state_with_lambda(7, 600_000));
        assert_eq!(active().poisson_mean_delay_ms(), POISSON_LAMBDA_INV_MAX_MS);

        // The same in the other direction: near-zero delay would remove the
        // mixing the parameter exists to provide.
        adopt_verified_knowledge_state(&state_with_lambda(8, 0));
        assert_eq!(active().poisson_mean_delay_ms(), POISSON_LAMBDA_INV_MIN_MS);

        reset_to_fallback();
    }

    #[test]
    fn a_later_consensus_without_a_root_takes_the_client_back_to_defaults() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_to_fallback();

        adopt_verified_knowledge_state(&state_with_lambda(9, POISSON_LAMBDA_INV_MAX_MS - 1));
        assert!(!active().is_fallback);

        // Withdrawal has to work, or a single adopted epoch would pin the
        // client's parameters for the life of the process.
        apply_consensus_knowledge_root(None);
        assert!(active().is_fallback);
    }
}
