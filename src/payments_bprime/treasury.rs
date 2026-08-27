//! P5 — treasury role-share partition. `ρ = {ρ_entry, ρ_interior}` must
//! sum to 1 and only ever PARTITIONS `α·P` — it must never scale it
//! (`PAYMENTS_FINAL_ADR.md` §6, frozen condition 3). No production values
//! are chosen here; `RoleShares::DEV_TEST_ONLY` is a development/test
//! placeholder only.

use super::denomination::Denomination;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RoleShares {
    pub rho_entry: f64,
    pub rho_interior: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidRoleShares;

impl RoleShares {
    /// DEVELOPMENT/TEST VALUES ONLY — not F-4-adjacent production values.
    pub const DEV_TEST_ONLY: RoleShares = RoleShares {
        rho_entry: 0.5,
        rho_interior: 0.5,
    };

    /// Rejects any pair that is negative or does not sum to 1 (within
    /// floating-point epsilon) — the partition-only invariant is enforced
    /// at construction, not left to callers to remember.
    pub fn validated(rho_entry: f64, rho_interior: f64) -> Result<Self, InvalidRoleShares> {
        if rho_entry < 0.0 || rho_interior < 0.0 {
            return Err(InvalidRoleShares);
        }
        if (rho_entry + rho_interior - 1.0).abs() > 1e-9 {
            return Err(InvalidRoleShares);
        }
        Ok(Self {
            rho_entry,
            rho_interior,
        })
    }
}

/// Total payout for exactly one increment being redeemed right now: `α·P`.
/// `α` is enforced per increment at redemption/payout — never an epoch
/// average (ADR Property 12) — which is why this function takes a single
/// `alpha` for a single redemption rather than an aggregate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TotalPayout(pub u64);

/// `alpha` must be in `[0, 1)` — the anti-Sybil invariant requires `α < 1`
/// (`PAYMENTS_FINAL_ADR.md` §6). Returns `None` for any out-of-range value
/// rather than silently clamping it.
pub fn total_payout(alpha: f64, p: Denomination) -> Option<TotalPayout> {
    if !(0.0..1.0).contains(&alpha) {
        return None;
    }
    Some(TotalPayout(((p.0 as f64) * alpha) as u64))
}

/// Partitions (never multiplies) total payout by `ρ`. `entry` is computed
/// by floating-point multiplication and floored; `interior` is the exact
/// integer remainder (`total - entry`), not an independent floored
/// multiplication — computing both shares independently would let two
/// separate roundings-down each lose a fractional unit, so the pair could
/// silently sum to less than `total` (e.g. `α·P = 50`, `ρ = {0.6, 0.4}`
/// can float-round to `29 + 19 = 48`\* rather than `50`). This
/// construction guarantees `entry + interior == total.0` always — full
/// conservation, not merely a bound — while still never exceeding it.
///
/// \* illustrative; the exact rounding direction depends on the specific
/// `f64` values involved.
pub fn partition(total: TotalPayout, shares: RoleShares) -> (u64, u64) {
    let entry = (((total.0 as f64) * shares.rho_entry) as u64).min(total.0);
    let interior = total.0 - entry;
    (entry, interior)
}
