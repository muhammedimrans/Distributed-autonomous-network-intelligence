//! P5-6 — ZDIL wired into the running client (ADRs 0019/0023/0024/0026).
//!
//! D-P4 decided ZDIL ships and is wired, so this is not a delete-or-keep
//! question. What these tests pin is the *consuming* end, which is the end
//! that was wired first: the client holds live bounded parameters, refreshes
//! them only from a verified consensus, refuses to adopt on a bare root, and
//! actually spends them on the data path.
//!
//! The producing end — relay telemetry, signed knowledge deltas, DirAuth
//! aggregation — is deliberately still dormant, so in practice the fallback
//! is what runs. That is why every test here asserts the *bound* and the
//! *refusal*, not a particular adapted value: the bound and the refusal are
//! what have to be right before any real value ever arrives.

use std::time::Duration;

use zero_protocol::traffic_shaping::PoissonDelay;
use zero_protocol::zdil::params::ActiveZdilParameters;
use zero_protocol::zdil::types::{POISSON_LAMBDA_INV_MAX_MS, POISSON_LAMBDA_INV_MIN_MS};
use zero_protocol::zdil::{active_zdil_params, apply_consensus_knowledge_root, KnowledgeUpdate};

/// The daemon's ceiling on a single mixing hold. Kept in step with
/// `ZDIL_MIXING_MAX_HOLD` in `daemon.rs`; if that constant moves, this
/// number is the reason to think about whether it should.
const DAEMON_MAX_HOLD: Duration = Duration::from_millis(250);

#[test]
fn poisson_mixing_is_off_by_default_and_is_a_session_switch() {
    // The cost is latency: the bounded mean is 40 ms against the 0–5 ms
    // uniform jitter it would replace, so it stays opt-in until measured.
    let cfg = zero_protocol::config::ZeroConfig::default();
    assert!(!cfg.zdil_poisson_mixing);
}

#[test]
fn the_client_starts_on_the_compiled_in_safe_defaults() {
    let params = active_zdil_params();
    // Before any consensus is seen, and after any consensus that carries no
    // knowledge root, the client runs unadapted.
    assert!(
        params.poisson_mean_delay_ms() >= POISSON_LAMBDA_INV_MIN_MS
            && params.poisson_mean_delay_ms() <= POISSON_LAMBDA_INV_MAX_MS,
        "even the fallback must sit inside ADR 0024 §3.1's window"
    );
}

#[test]
fn a_consensus_advertising_only_a_root_does_not_change_the_parameters_in_force() {
    // ADR 0026: a Merkle root is a commitment, not the state it commits to.
    // Adopting on the strength of the root alone would trust precisely the
    // party the threat model says not to.
    let before = active_zdil_params().poisson_mean_delay_ms();
    let verdict = apply_consensus_knowledge_root(Some("b2:00112233445566778899aabbccddeeff"));
    assert_eq!(verdict, KnowledgeUpdate::RootWithoutVerifiedState);
    assert_eq!(active_zdil_params().poisson_mean_delay_ms(), before);
    assert!(active_zdil_params().is_fallback);
}

#[test]
fn a_consensus_with_no_root_leaves_the_client_on_defaults() {
    assert_eq!(
        apply_consensus_knowledge_root(None),
        KnowledgeUpdate::NoRootUsingFallback
    );
    assert!(active_zdil_params().is_fallback);
}

#[test]
fn the_mixing_hold_is_drawn_from_the_active_parameters_and_never_exceeds_the_ceiling() {
    // This is the call that was dead before P5-6: `sample_with_zdil_params`
    // now runs on the daemon's outbound path.
    let params = ActiveZdilParameters::default_fallback();
    for _ in 0..2_000 {
        let d = PoissonDelay::sample_with_zdil_params(&params, DAEMON_MAX_HOLD);
        assert!(
            d <= DAEMON_MAX_HOLD,
            "an exponential tail must be clamped, or a rare draw looks like a hang: {d:?}"
        );
    }
}

#[test]
fn the_hold_is_memoryless_not_a_constant() {
    // The whole point of the change is the *shape* of the delay: uniform
    // jitter blurs the arrival process, an exponential hold breaks the
    // correlation. A constant would satisfy "there is a delay" and provide
    // none of that, so assert the draws actually vary.
    let params = ActiveZdilParameters::default_fallback();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..500 {
        seen.insert(PoissonDelay::sample_with_zdil_params(&params, DAEMON_MAX_HOLD).as_micros());
    }
    assert!(
        seen.len() > 100,
        "expected a spread of exponential draws, got {} distinct values",
        seen.len()
    );
}

#[test]
fn the_sampled_mean_tracks_the_parameter_rather_than_a_hardcoded_number() {
    // Loose bounds on purpose: this is a statistical property and the test
    // must not be the flaky kind this branch has spent real time on. With
    // n = 20 000 the sample mean sits far inside this band.
    let params = ActiveZdilParameters::default_fallback();
    let target = params.poisson_mean_delay_f64();

    let n = 20_000;
    let total: f64 = (0..n)
        .map(|_| PoissonDelay::sample_with_zdil_params(&params, DAEMON_MAX_HOLD).as_micros() as f64)
        .sum();
    let mean_ms = total / (n as f64) / 1000.0;

    assert!(
        mean_ms > target * 0.5 && mean_ms < target * 1.5,
        "sample mean {mean_ms:.1} ms should track the active parameter {target:.1} ms"
    );
}
