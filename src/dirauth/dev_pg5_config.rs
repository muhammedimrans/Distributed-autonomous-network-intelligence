//! PG-5 dev/test authority-population configuration.
//!
//! **Correction to the original PG-5 dev harness shape**: the harness does
//! NOT start at 5 authorities. The intended dev/test program is a gradual
//! growth curve — `n = 1 → 2 → 3 → 4 → 5` — and `5` is this program's
//! **maximum** testnet population, never its default or starting point.
//! Neither end of that range is a production decision: production
//! authority headcount remains governance-gated exactly as recorded in
//! `document/V3_MASTER.md`'s PG-5 governance-decision-package entries.
//! Nothing in this module may be read as "production launches with n
//! authorities" for any n.
//!
//! One [`AuthorityPoolConfig`] type serves BOTH the Administrative-DA pool
//! and the Trust-Anchor pool — the two pools are constructed
//! independently (see [`super::dev_pg5_service::topology::run_pg5_round`]),
//! never assumed to share a population size. This is what makes "mixed
//! populations" (e.g. 3 admin DAs / 5 trust anchors) a real, tested
//! configuration rather than an accident of shared state.

#![cfg(any(feature = "dev-fixtures", feature = "authority-live"))]

/// This dev/test program's ceiling — NOT a production headcount. Every
/// `AuthorityPoolConfig::new(n)` call refuses `n` above this.
pub const DEV_TEST_ONLY_MAX_AUTHORITY_COUNT: usize = 5;

/// `floor(n/2)+1` — ADR 0005 / architecture §2.2's existing threshold
/// formula, reused unchanged. The single source both authority pools
/// derive their threshold from; never reimplemented per-pool.
pub fn derive_threshold(n: usize) -> usize {
    n / 2 + 1
}

/// Why an [`AuthorityPoolConfig`] could not be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityPoolConfigError {
    /// `n` = 0 — no such thing as a zero-member authority pool.
    Zero,
    /// `n` exceeds this dev/test program's ceiling.
    ExceedsDevTestMax { n: usize, max: usize },
}

impl std::fmt::Display for AuthorityPoolConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zero => write!(f, "authority pool population must be at least 1"),
            Self::ExceedsDevTestMax { n, max } => write!(
                f,
                "n={n} exceeds this dev/test program's maximum authority \
                 population ({max}) — not a production limit, just this \
                 harness's tested ceiling"
            ),
        }
    }
}

/// One authority pool's population `n` and derived threshold `k`. Used
/// identically by the Administrative-DA pool and the Trust-Anchor pool —
/// this type itself carries no notion of which pool it belongs to, so
/// the two populations can only ever be conflated by a caller explicitly
/// choosing to pass the same value twice, never by this type's own
/// design (see `test_admin_trust_pool_independence` in
/// `dev_pg5_service.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityPoolConfig {
    pub n: usize,
    pub k: usize,
}

impl AuthorityPoolConfig {
    /// Validates `n` against this program's bounds (`1..=DEV_TEST_ONLY_MAX_AUTHORITY_COUNT`)
    /// and derives `k` via [`derive_threshold`]. The only constructor —
    /// there is no way to build an `AuthorityPoolConfig` with a
    /// hand-picked `k` that disagrees with the formula.
    pub fn new(n: usize) -> Result<Self, AuthorityPoolConfigError> {
        if n == 0 {
            return Err(AuthorityPoolConfigError::Zero);
        }
        if n > DEV_TEST_ONLY_MAX_AUTHORITY_COUNT {
            return Err(AuthorityPoolConfigError::ExceedsDevTestMax {
                n,
                max: DEV_TEST_ONLY_MAX_AUTHORITY_COUNT,
            });
        }
        Ok(Self {
            n,
            k: derive_threshold(n),
        })
    }
}

#[cfg(any(test, feature = "internals"))]
/// This dev/test program's starting population — likewise NOT a
/// production decision. The gradual-growth program begins here and grows
/// toward [`DEV_TEST_ONLY_MAX_AUTHORITY_COUNT`].
pub const DEV_TEST_ONLY_INITIAL_AUTHORITY_COUNT: usize = 1;

#[cfg(any(test, feature = "internals"))]
/// Human-readable warning attached to every `n < 3` configuration — no
/// authority pool below 3 members has any Byzantine fault tolerance (a
/// 1-of-1 or 2-of-2 threshold means a single compromised or offline
/// member either controls or halts the pool). Bootstrap/testing only,
/// never production-safe.
pub const DEV_TEST_ONLY_INSUFFICIENT_BFT_WARNING: &str =
    "DEV_TEST_ONLY / INSUFFICIENT FOR PRODUCTION BYZANTINE FAULT TOLERANCE";

#[cfg(any(test, feature = "internals"))]
impl AuthorityPoolConfig {
    /// `n < 3` — no Byzantine fault tolerance at all (see
    /// [`DEV_TEST_ONLY_INSUFFICIENT_BFT_WARNING`]). Bootstrap/testing
    /// configuration only; callers presenting this pool's status to an
    /// operator MUST surface this, and no production configuration path
    /// may silently accept such a pool.
    pub fn is_below_bft_safe_minimum(&self) -> bool {
        self.n < 3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Item 1-5 (partial) — the derived threshold matches the
    /// task-specified matrix exactly, for every n in this program's
    /// range.
    #[test]
    fn threshold_matrix_matches_spec() {
        let expected = [(1, 1), (2, 2), (3, 2), (4, 3), (5, 3)];
        for (n, k) in expected {
            let cfg = AuthorityPoolConfig::new(n).expect("n in program range");
            assert_eq!(cfg.k, k, "n={n} must derive k={k}");
        }
    }

    #[test]
    fn zero_rejected() {
        assert_eq!(
            AuthorityPoolConfig::new(0),
            Err(AuthorityPoolConfigError::Zero)
        );
    }

    #[test]
    fn above_dev_test_max_rejected() {
        assert_eq!(
            AuthorityPoolConfig::new(6),
            Err(AuthorityPoolConfigError::ExceedsDevTestMax { n: 6, max: 5 })
        );
    }

    #[test]
    fn n_below_3_flagged_insufficient_bft() {
        assert!(AuthorityPoolConfig::new(1)
            .unwrap()
            .is_below_bft_safe_minimum());
        assert!(AuthorityPoolConfig::new(2)
            .unwrap()
            .is_below_bft_safe_minimum());
        assert!(!AuthorityPoolConfig::new(3)
            .unwrap()
            .is_below_bft_safe_minimum());
        assert!(!AuthorityPoolConfig::new(4)
            .unwrap()
            .is_below_bft_safe_minimum());
        assert!(!AuthorityPoolConfig::new(5)
            .unwrap()
            .is_below_bft_safe_minimum());
    }

    #[test]
    fn initial_and_max_constants_match_program_bounds() {
        assert_eq!(DEV_TEST_ONLY_INITIAL_AUTHORITY_COUNT, 1);
        assert_eq!(DEV_TEST_ONLY_MAX_AUTHORITY_COUNT, 5);
        assert!(DEV_TEST_ONLY_INITIAL_AUTHORITY_COUNT <= DEV_TEST_ONLY_MAX_AUTHORITY_COUNT);
    }
}
