//! P7 — epoch-aligned batch redemption with bounded randomized jitter.
//! Guard-side, post-hoc, no connect-path network call, no client-specific
//! redemption timing — the client is not involved in redemption at all.
//! No production epoch length or jitter window is chosen here.

use super::denomination::Denomination;
use super::guard_binding::GuardId;
use rand::{Rng, SeedableRng};
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct EpochConfig {
    pub epoch_length: Duration,
    pub jitter_max: Duration,
}

impl EpochConfig {
    /// DEVELOPMENT/TEST VALUES ONLY — not P7's security-reviewed (S6)
    /// production values.
    pub const DEV_TEST_ONLY: EpochConfig = EpochConfig {
        epoch_length: Duration::from_secs(3600),
        jitter_max: Duration::from_secs(120),
    };
}

/// One idempotent redemption batch submitted by a Guard for one epoch.
/// Keyed by `(guard, epoch_id)` so a re-submission after a crash/restart
/// is a no-op, never a duplicate credit — ties into
/// `accounting::PayoutIdempotency`.
#[derive(Debug, Clone)]
pub struct RedemptionBatch {
    pub guard: GuardId,
    pub epoch_id: u64,
    pub increment_count: u64,
    pub total_value: Denomination,
}

/// Deterministic jitter as a pure function of a seed, not wall-clock
/// randomness, so the reset/rebuild/redemption timing state machine stays
/// unit-testable without sleeping.
pub fn jittered_delay(cfg: EpochConfig, jitter_seed: u64) -> Duration {
    let mut rng = rand::rngs::StdRng::seed_from_u64(jitter_seed);
    let jitter_ms = rng.gen_range(0..=cfg.jitter_max.as_millis() as u64);
    Duration::from_millis(jitter_ms)
}
