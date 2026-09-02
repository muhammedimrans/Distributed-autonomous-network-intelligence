//! B′ prototype configuration.
//!
//! **`PRODUCTION_SETTLEMENT_ENABLED` is a compile-time `false` constant,
//! not a runtime flag.** There is no external payment-provider client
//! anywhere in this module tree, so no configuration value could make it
//! move real money even if flipped — flipping it requires a code change
//! and re-audit, per `PAYMENTS_FINAL_ADR.md` §17 ("Production payment and
//! reward implementation is NOT AUTHORIZED").
//!
//! `BPrimeConfig::enabled` is the separate, runtime, in-process switch
//! that gates whether the prototype accepts and processes increments at
//! all. It defaults to `false` — **B′ PROTOTYPE DISABLED** is the default
//! build/runtime behavior.

use super::denomination::Denomination;
use super::increment::IncrementThresholds;
use super::redemption::EpochConfig;
use super::treasury::RoleShares;
use super::version::ProtocolVersion;

/// Hard production-safety invariant. Not a runtime toggle.
pub const PRODUCTION_SETTLEMENT_ENABLED: bool = false;

#[derive(Debug, Clone)]
pub struct BPrimeConfig {
    /// Master prototype switch. **Defaults to `false`.**
    pub enabled: bool,
    pub denomination: Denomination,
    pub increment_thresholds: IncrementThresholds,
    /// P4 — DEVELOPMENT/TEST ONLY. Not F-7/S3 approved.
    pub optimistic_window_k: u32,
    /// P10 — DEVELOPMENT/TEST ONLY. Not F-7/S3 approved.
    pub rebuild_cap_r: u32,
    pub role_shares: RoleShares,
    pub redemption_epoch: EpochConfig,
    /// P8/P9 shared grace-window length, in epochs — DEVELOPMENT/TEST
    /// ONLY. Governs both `retention::GuardPendingIncrementStore::sweep`
    /// and `version::VersionPolicy::expire_grace`. No production value is
    /// chosen here.
    pub n_grace_epochs: u64,
    pub initial_version: ProtocolVersion,
}

impl Default for BPrimeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            denomination: Denomination::DEV_TEST_ONLY,
            increment_thresholds: IncrementThresholds::DEV_TEST_ONLY,
            optimistic_window_k: 3,
            rebuild_cap_r: 2,
            role_shares: RoleShares::DEV_TEST_ONLY,
            redemption_epoch: EpochConfig::DEV_TEST_ONLY,
            n_grace_epochs: 2,
            initial_version: ProtocolVersion::DEV_TEST_V1,
        }
    }
}

impl BPrimeConfig {
    /// Explicit constructor name for tests/prototype call sites — makes
    /// "this is not a production configuration" unmissable at every call
    /// site, rather than relying on readers noticing `Default::default()`.
    /// Still `enabled: false` — matches the real default runtime posture.
    pub fn dev_test_only() -> Self {
        Self::default()
    }

    /// Same development/test values, with the prototype switch flipped on
    /// — for use only inside tests that exercise the enabled path. Never
    /// call this outside `#[cfg(test)]` code.
    #[cfg(test)]
    pub fn dev_test_enabled() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// DEV/TEST ONLY — identical values to [`Self::dev_test_only`], with
    /// `enabled` flipped on if (and only if) the `ZERO_BPRIME_DEV_TEST`
    /// environment variable is set to any non-empty value. This is the
    /// live-daemon equivalent of `dev_test_enabled()` (which is
    /// `#[cfg(test)]`-only and therefore unreachable from a real running
    /// `zero` process): it lets a real daemon/relay process exercise the
    /// already-implemented B′ CLOSE/ACK bridge for manual/local dev
    /// testing, without changing the default (env var unset) behavior of
    /// any build. Does not touch [`PRODUCTION_SETTLEMENT_ENABLED`] (a
    /// separate compile-time `false`, not readable from the environment at
    /// all) and never runs unless `--features payments_bprime` is also
    /// compiled in — every call site is already behind that `#[cfg]`.
    pub fn dev_test_from_env() -> Self {
        let mut cfg = Self::dev_test_only();
        cfg.enabled = std::env::var_os("ZERO_BPRIME_DEV_TEST").is_some();
        cfg
    }
}
