//! Coordinating functions tying the individual B′ components into one
//! accounting flow, without merging their ownership or collapsing the
//! Guard/Treasury boundary:
//!
//! ```text
//! accepted increment
//!   -> GuardPendingIncrementStore   (P8, Guard-local)
//!   -> batch                        (P7)
//!   -> redemption
//!   -> SpentIncrementRegistry check (I-1, treasury-side)
//!   -> GuardBalanceLedger           (ρ_entry)
//!   -> InteriorPoolLedger           (ρ_interior)
//!   -> P6 InteriorEpochAllocation
//!   -> payout idempotency
//! ```
//!
//! Every step here operates on the existing per-component types from
//! [`super::accounting`], [`super::retention`], [`super::quality`], and
//! [`super::treasury`] — this module adds no new state of its own beyond
//! the small result types it returns.

use super::accounting::{
    GuardBalanceLedger, InteriorEpochAllocation, InteriorPoolLedger, PayoutIdempotency, PayoutOutcome,
    SpendOutcome, SpentIncrementRegistry,
};
use super::denomination::Denomination;
use super::guard_binding::GuardId;
use super::quality::{compute_epoch_weights, RelayEvidence, RelayId};
use super::retention::GuardPendingIncrementStore;
use super::treasury::{partition, total_payout, RoleShares};
use super::version::VersionPolicy;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedemptionOutcome {
    pub increments_redeemed: u64,
    pub increments_already_spent: u64,
    /// P9 — increments whose version's redemption window (active, or
    /// grace) has closed. Reverted to `PENDING` (see
    /// `GuardPendingIncrementStore::revert_to_pending`), never marked
    /// spent, never credited. P8's own retention timeline
    /// (accrual-epoch-based, independent of version) continues on its own
    /// schedule for these records — this field does not affect it.
    pub increments_version_rejected: u64,
    pub entry_credited: u64,
    pub interior_accrued: u64,
}

/// Performs both the P7 batch-construction step and redemption in one
/// call: batches every still-`PENDING` increment for `(guard, epoch_id)`
/// in `store` (via `GuardPendingIncrementStore::batch_for_redemption`)
/// and redeems it, exactly once, idempotently, applying α per increment
/// (never as an epoch average — Property 12).
///
/// Callers should NOT call `batch_for_redemption` themselves before this
/// — doing so would move the records to `BATCHED` and leave nothing in
/// `PENDING` for this function's own internal batching step to find.
/// Call `accept` to populate `store`, then call this function directly.
///
/// Three independent layers guarantee no double accounting, no duplicate
/// payout, and no redemption outside a version's authorized window, even
/// across a restart between any of them:
///
/// 1. **Outer, batch-level:** `PayoutIdempotency` — if this
///    `(guard, epoch_id)` batch was already fully recorded, this call is
///    a no-op (`None`) and touches nothing else. This is the fast path
///    for a plain retry of an already-completed redemption.
/// 2. **Per-increment, version:** `VersionPolicy::accepts_redemption` — P9.
///    An increment whose version's active-or-grace redemption window has
///    closed is reverted to `PENDING` (never marked spent, never
///    credited) *before* the spent-registry check below ever sees it, so
///    a version-rejected nullifier can never become permanently
///    unredeemable-yet-marked-spent. Checked first, deliberately: the
///    version question ("may this be redeemed at all, ever, right now")
///    is logically prior to the double-spend question ("was this
///    specific attempt already accounted for").
/// 3. **Per-increment, double-spend:** `SpentIncrementRegistry` — defends
///    against a *partial* prior attempt (e.g. a crash between crediting
///    some increments and recording the batch's idempotency key). Any
///    nullifier already spent is skipped without re-crediting; only
///    genuinely new nullifiers are credited and counted.
///
/// Every increment successfully redeemed is removed from `store`
/// (`GuardPendingIncrementStore::mark_redeemed`) — its raw material never
/// lingers past this call, per P8. A version-rejected increment is
/// *not* removed — P8's own accrual-epoch-based retention timeline
/// (`sweep`) continues for it, completely independently of this version
/// check (see `retention::sweep`'s doc).
#[allow(clippy::too_many_arguments)]
pub fn redeem_batch(
    store: &mut GuardPendingIncrementStore,
    spent: &mut SpentIncrementRegistry,
    balances: &mut GuardBalanceLedger,
    payouts: &mut PayoutIdempotency,
    interior_pool: &mut InteriorPoolLedger,
    policy: &VersionPolicy,
    guard: &GuardId,
    epoch_id: u64,
    alpha: f64,
    p: Denomination,
    shares: RoleShares,
) -> Option<RedemptionOutcome> {
    if payouts.record(guard.clone(), epoch_id) == PayoutOutcome::AlreadyRecorded {
        return None;
    }

    let (batched, _total_value) = store.batch_for_redemption(guard, epoch_id);
    let mut outcome = RedemptionOutcome::default();

    for n in batched {
        let Some(version) = store.version_of(&n) else {
            // Not expected under normal operation — `batch_for_redemption`
            // just returned this nullifier as currently present. Skip
            // rather than guess, matching this prototype's fail-closed,
            // no-panic-in-payment-path posture.
            continue;
        };
        if !policy.accepts_redemption(version) {
            // P9: this version's redemption window has closed. Revert to
            // PENDING — not spent, not credited — and let it age out on
            // P8's own schedule instead.
            let _ = store.revert_to_pending(&n);
            outcome.increments_version_rejected += 1;
            continue;
        }
        match spent.try_spend(n.clone()) {
            SpendOutcome::DoubleSpend => {
                // Already accounted for in a prior, partially-completed
                // attempt — remove the local copy without re-crediting
                // anything, so this Guard's own copy can't be resubmitted
                // again either.
                outcome.increments_already_spent += 1;
                store.mark_redeemed(&n);
            }
            SpendOutcome::Accepted => {
                let Some(total) = total_payout(alpha, p) else {
                    // alpha out of range — refuse to credit anything for
                    // this increment rather than guess; leave it spent in
                    // the registry (it IS consumed) but uncredited. This
                    // is a caller-configuration error, not a runtime one,
                    // and is not expected to occur with a validated alpha.
                    continue;
                };
                let (entry, interior) = partition(total, shares);
                balances.credit(guard.clone(), entry);
                interior_pool.accrue(epoch_id, interior);
                outcome.entry_credited += entry;
                outcome.interior_accrued += interior;
                outcome.increments_redeemed += 1;
                store.mark_redeemed(&n);
            }
        }
    }

    Some(outcome)
}

/// P6 -> `InteriorPoolLedger` -> `InteriorEpochAllocation`, tied
/// together. Computes normalized weights from caller-supplied evidence,
/// then disburses at most the epoch's currently-remaining
/// (funded-minus-already-allocated) amount.
///
/// `SUM(all interior payouts) <= ρ_interior × α × redeemed_value` holds
/// by construction across the whole call chain: `remaining_for_epoch` can
/// never exceed what `redeem_batch` actually accrued, `allocate_epoch`'s
/// per-relay amounts are `remaining × w_i` with `Σw_i <= 1`, and
/// `record_allocation` rejects (not clamps) any total that would exceed
/// `remaining` — so a caller can never accidentally push allocated above
/// funded, even with a buggy weight vector.
pub fn allocate_interior_pool(
    pool: &mut InteriorPoolLedger,
    allocation: &mut InteriorEpochAllocation,
    epoch_id: u64,
    evidence: &BTreeMap<RelayId, RelayEvidence>,
    receipt_norm_scale: f64,
) -> BTreeMap<RelayId, u64> {
    let remaining = pool.remaining_for_epoch(epoch_id);
    if remaining == 0 {
        return BTreeMap::new();
    }
    let weights = compute_epoch_weights(evidence, receipt_norm_scale);
    let disbursed = allocation.allocate_epoch(epoch_id, remaining, &weights);
    let total: u64 = disbursed.values().sum();
    // `allocate_epoch` already bounds `total <= remaining` (weights sum
    // to <= 1 of `remaining`), so this can only fail if `allocate_epoch`
    // and `record_allocation` ever disagree — treated as an internal
    // invariant, not a recoverable runtime condition, matching the rest
    // of this prototype's "trust internal invariants" posture.
    pool.record_allocation(epoch_id, total)
        .expect("allocate_epoch never proposes more than remaining_for_epoch");
    disbursed
}
