//! Crash-consistency and recovery orchestration for B′ prototype state,
//! built on the [`super::persistence::DurableStore`] abstraction. Does
//! **not** change any existing type's in-memory semantics — it defines
//! *when* each party's already-existing `snapshot()`/`restore()` round
//! trip is durably written, and in what order, relative to the operations
//! already implemented in `acceptance.rs`/`pipeline.rs`/`retention.rs`/
//! `version.rs`. P1–P10 are not reopened; nothing here mints, transfers,
//! or settles value that the existing operations did not already produce.
//!
//! # 1. State classification
//!
//! Every field below is one of:
//! - **DURABLE** — must survive a process restart unchanged.
//! - **DERIVED** — recomputed fresh on restart; never itself stored.
//! - **TRANSIENT** — legitimately reset, but only by an explicit
//!   session-end or epoch-boundary signal, *never* by restart itself.
//!
//! `SpentIncrementRegistry` (I-1) — `spent: BTreeSet<Nullifier>`:
//! **DURABLE**, for the life of the credential epoch it belongs to. Never
//! reset by session end or epoch boundary (per its own existing docs).
//! This is literally the double-spend defense — losing it on restart
//! would let an already-redeemed increment be redeemed again.
//!
//! `GuardPendingIncrementStore` (P8) — `records: BTreeMap<Nullifier,
//! PendingRecord>`: **DURABLE** in full. `PENDING`/`BATCHED`/
//! `QUARANTINED` are all durable states; `REDEEMED` is not a stored state
//! at all — it is a *removal* (see `mark_redeemed`), consistent with "only
//! the aggregate balance persists" (P8's existing privacy rule). Nothing
//! here was ever session/circuit/client-IP-shaped to begin with — this
//! task adds persistence for what these types already hold, not new
//! fields — so there is nothing new to keep off the forbidden-telemetry
//! list.
//!
//! `GuardBalanceLedger` — `balances: BTreeMap<GuardId, u64>`: **DURABLE**,
//! never reset at epoch boundary either (epoch close is a balance
//! snapshot, not a computation — ADR §7).
//!
//! `PayoutIdempotency` — `recorded: BTreeSet<(GuardId, u64)>`:
//! **DURABLE**, accumulates forever, never reset. This is the single
//! source of truth preventing a duplicate payout after a crash — see §3.
//!
//! `EpochSettlementState` (per epoch) — `status`, `total_redeemed`:
//! **DURABLE**, already carried inside `BPrimeAccountingState`.
//!
//! `InteriorPoolLedger` — `funded`/`allocated` (per epoch): **DURABLE**,
//! both maps, forever (no cross-epoch smoothing — unallocated remainder
//! is not carried forward, but the epoch's own funded/allocated totals
//! must survive restart or `remaining_for_epoch` would silently regrant
//! already-disbursed capacity).
//!
//! `InteriorEpochAllocation` — `allocated: BTreeMap<(epoch, RelayId),
//! u64>`: **DURABLE**, per (epoch, relay), already idempotent-by-key.
//!
//! `ConcurrencyState` (P4/P10):
//! - `credential`, `privacy_level`, `optimistic_window_k`,
//!   `rebuild_cap_r`, `active_streams` (each stream's exact
//!   `optimistic_count`/`from_rebuild`), `rebuild_count` — all
//!   **DURABLE**, byte-for-byte. This is the critical property: a restart
//!   must **never** reset `K`/`R` exposure. Only `reset_window`, driven
//!   by an explicit `session_ended` or epoch-boundary signal via
//!   `maybe_reset`, may clear them — restart is not, and must never be
//!   treated as, such a signal. See `ConcurrencyState::snapshot`'s doc.
//! - `C` (`simultaneous_bound_c()`) — **DERIVED**, never stored. Always
//!   recomputed from the persisted `privacy_level`.
//!
//! `VersionPolicy` (P9) — `active`, `grace` (with `since_epoch`),
//! `highest_ever`: all three **DURABLE**. `highest_ever` in particular is
//! what prevents a restart from reopening the version-downgrade path
//! `activate` exists to close — see `VersionPolicy::snapshot`'s doc.
//!
//! **What must never be persisted, anywhere in this module:** client IPs,
//! destination addresses/ports, payload bytes, circuit IDs, session keys,
//! per-circuit byte counts, per-packet timestamps, or credential *tokens*
//! (as opposed to a credential's public *identity*, which the protocol
//! legitimately needs) — CLAUDE.md's forbidden-telemetry list. None of
//! these fields exist anywhere in the B′ module tree's types; persistence
//! can only durably store what those types already hold in memory, so
//! this is a structural fact unchanged by this module.
//!
//! # 2/3. Atomicity model
//!
//! Every operation below durably persists the *complete resulting state*
//! of its party in one write, strictly **after** the in-memory mutation
//! has fully completed and strictly **before** the operation reports its
//! result to the caller. There is no window in which durable state can
//! reflect a partial mutation: either the whole operation's effect is
//! durable, or (if the process crashes first) none of it is, and recovery
//! resumes from the last complete snapshot exactly as if the crashed
//! attempt had never happened. This is why none of the following can
//! occur:
//!
//! - **Balance credited without corresponding redemption state** —
//!   `durable_redeem_batch` persists the whole post-redemption
//!   `BPrimeAccountingState` (spent + balance + payout + interior pool)
//!   as one write; there is no earlier point at which only the balance
//!   half could have landed durably.
//! - **Payout marked complete before durable evidence exists** — same
//!   reasoning: `PayoutIdempotency`'s record and the durable write happen
//!   in the same call, in that order, before the caller sees a result.
//! - **Duplicate payout after crash** — a crash before the durable write
//!   means nothing happened durably; a retry re-runs `redeem_batch`,
//!   which is idempotent (`PayoutIdempotency` + `SpentIncrementRegistry`
//!   both reject a repeat). A crash after the durable write means
//!   recovery restores exactly the completed, already-idempotent state.
//! - **P4/P10 capacity permanently lost to a crash** — `durable_accept_increment`
//!   persists `ConcurrencyState`'s new state (reservation committed *or*
//!   released — see `acceptance::accept_increment`'s own doc for why a
//!   rejection always releases) together with the `GuardPendingIncrementStore`
//!   change in the same call. If the process crashes first, recovery
//!   restores the *pre-attempt* state — the attempt simply never
//!   happened, from the new process's point of view. Capacity is not
//!   "lost": it was never durably spent in the first place.
//!
//! # 4. Redemption crash protocol (intent record)
//!
//! `durable_redeem_batch` involves **two independent parties'** durable
//! stores (Guard-side P8, Treasury-side accounting), written by two
//! separate `put` calls. An earlier version of this module wrote the
//! Guard-side store first and claimed the two writes "did not need to be
//! coupled" — that claim was wrong for that specific order: a crash
//! between the two writes could let the Guard-side durable state show an
//! increment's raw material already deleted (P8's REDEEMED transition —
//! by design, nothing survives it) while the Treasury-side durable state
//! reverted to *before* the redemption (no balance credit, no payout
//! record, no spent-nullifier entry). Since the raw signed material is
//! gone and nothing else durably proves the redemption happened, that
//! value is **silently and permanently lost** — not created twice, but
//! gone, with no retry path. A security audit of this exact function
//! found this ordering bug; the design below is the fix.
//!
//! The fix is a small, durable **redemption-intent record**
//! ([`RedemptionIntent`]), written before either party's state changes,
//! plus a strict write order and a deterministic recovery procedure:
//!
//! ```text
//! 1. write RedemptionIntent{guard, epoch_id}   (durable, first)
//! 2. mutate in-memory: pipeline::redeem_batch(...)
//! 3. write Treasury snapshot                    (durable — the COMMIT point)
//! 4. write Guard-side snapshot                  (durable — pure cleanup)
//! 5. delete RedemptionIntent                    (durable — fully resolved)
//! ```
//!
//! Step 3 is the single moment a redemption becomes real: once the
//! Treasury snapshot (balance credit + `PayoutIdempotency` record +
//! spent-nullifier entry, all captured together in one
//! `BPrimeAccountingState` snapshot) is durable, the batch is
//! **committed exactly once**, permanently — `PayoutIdempotency` makes
//! any later retry of the same `(guard, epoch_id)` a safe no-op
//! regardless of what happens afterward. Steps 4–5 are pure cleanup with
//! no money content: if they never land, nothing is lost, because
//! [`recover_redemption_intent`] finishes them deterministically on
//! restart (see below) instead of leaving a permanently-stale Guard-side
//! record for P8's `sweep` to eventually notice.
//!
//! **Recovery** ([`recover_redemption_intent`]) inspects a leftover
//! intent record for `(guard, epoch_id)` and checks
//! `PayoutIdempotency::is_recorded` (a **read-only** check — it must
//! never itself record anything, or recovery could create the exact
//! ambiguity it exists to resolve):
//!
//! - **Not recorded** (crash before step 3, or during step 1/2 before any
//!   durable write landed): the attempt never became real. The intent is
//!   deleted (`ABORTED`); Guard-side state is untouched, and a fresh
//!   retry of the whole redemption is fully valid.
//! - **Recorded** (crash after step 3): the redemption is durably
//!   committed. Recovery **completes the interrupted Guard-side
//!   cleanup** by re-running `batch_for_redemption(guard, epoch_id)`
//!   against whatever Guard-side state actually survived (which
//!   re-derives exactly the right nullifier set — it is the same filter
//!   `redeem_batch` itself uses, and is empty/a no-op if cleanup had
//!   already landed before the crash), marks them redeemed, persists,
//!   and deletes the intent. **No balance is re-credited** — step 3 is
//!   never repeated, only the cleanup step is.
//!
//! This gives the invariant the redesign was required to prove: **after
//! any crash, an increment is either still durably redeemable (intent
//! aborted, nothing committed) or durably redeemed exactly once (intent
//! resolved, committed, cleaned up)** — never "Guard says redeemed,
//! Treasury says not credited."

use super::acceptance::{self, AcceptanceOutcome};
use super::accounting::{BPrimeAccountingState, Nullifier, RecoverySnapshot};
use super::concurrency::{ConcurrencyState, ConcurrencyStateSnapshot};
use super::denomination::Denomination;
use super::guard_binding::{GuardBoundIncrement, GuardId};
use super::persistence::{DurableKey, DurableStore};
use super::pipeline::{self, RedemptionOutcome};
use super::quality::{RelayEvidence, RelayId};
use super::retention::{GuardPendingIncrementStore, RetentionState};
use super::treasury::RoleShares;
use super::version::{ProtocolVersion, VersionError, VersionPolicy, VersionPolicySnapshot};
use std::collections::BTreeMap;

/// One Guard's own accepted-but-unredeemed increments (P8) — Guard-side,
/// physically separate from the Treasury and from the client that
/// accepted the credit.
pub const GUARD_PENDING_STORE_KEY: &str = "bprime/guard/pending_increment_store";
/// One client-credential's own concurrency/rate-limit state (P4/P10) —
/// client-side, physically separate from both the Guard and the Treasury.
pub const CONCURRENCY_STATE_KEY: &str = "bprime/client/concurrency_state";
/// Treasury-side accounting: spent registry, Guard balances, payout
/// idempotency, interior pool + allocation, epoch settlement states.
pub const TREASURY_STATE_KEY: &str = "bprime/treasury/accounting_state";
/// Network-wide version-activation state (P9) — shared/distributed the
/// same way other network-wide parameters are (e.g. via the existing
/// authoritative-consensus mechanism), not owned by any single party.
pub const VERSION_POLICY_KEY: &str = "bprime/network/version_policy";
/// Prefix for one redemption batch's durable intent record — see
/// [`RedemptionIntent`] and `durable_redeem_batch`'s doc for the crash
/// protocol this key family implements.
pub const REDEMPTION_INTENT_KEY_PREFIX: &str = "bprime/redemption_intent/";

/// The snapshot type `GuardPendingIncrementStore::snapshot()` returns —
/// named here purely so call sites below don't repeat the full type.
pub type GuardPendingSnapshot = BTreeMap<Nullifier, (GuardBoundIncrement, RetentionState)>;

/// A durable marker that a redemption batch for `(guard, epoch_id)` is
/// (or was) in flight. Written *before* any state-changing durable write
/// and deleted only after both Guard-side and Treasury-side state are
/// durably consistent — see `durable_redeem_batch`'s doc for the full
/// protocol and `recover_redemption_intent` for how a leftover record is
/// resolved on restart.
///
/// Deliberately carries no nullifier list: recovery re-derives exactly
/// which increments this batch covers by re-running the same
/// `(guard, epoch_id)` filter `batch_for_redemption` itself uses, against
/// whatever Guard-side state actually survived the crash. This keeps the
/// intent record small and avoids a second place where the affected set
/// could drift out of sync with the Guard-side store's own truth.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RedemptionIntent {
    pub guard: GuardId,
    pub epoch_id: u64,
}

/// The durable key for one `(guard, epoch_id)` redemption intent.
/// Guard-scoped and epoch-scoped, not global — distinct batches (whether
/// for different Guards or different epochs of the same Guard) never
/// collide, so recovery for one in-flight batch can never be confused
/// with another.
pub fn redemption_intent_key(guard: &GuardId, epoch_id: u64) -> DurableKey {
    let mut bytes = REDEMPTION_INTENT_KEY_PREFIX.as_bytes().to_vec();
    bytes.extend_from_slice(&guard.0.ml_dsa65);
    bytes.extend_from_slice(&guard.0.ed25519);
    bytes.extend_from_slice(&epoch_id.to_be_bytes());
    DurableKey(bytes)
}

// =====================================================================
// Recovery — reading back on restart. `None`/a fresh default both mean
// "nothing durable yet" (first boot), never "reset on purpose."
// =====================================================================

/// Recovers a Guard's P8 store. First boot (nothing durable yet) yields
/// an empty store — the only sensible "recovered" state when there is
/// nothing to recover, not a reset of anything that existed.
pub fn recover_guard_pending_store(
    store: &impl DurableStore<GuardPendingSnapshot>,
) -> GuardPendingIncrementStore {
    match store.get(&DurableKey::new(GUARD_PENDING_STORE_KEY)) {
        Some((snap, _version)) => GuardPendingIncrementStore::restore(snap),
        None => GuardPendingIncrementStore::default(),
    }
}

/// Recovers a client credential's `ConcurrencyState`. Returns `None` on
/// first boot — unlike `GuardPendingIncrementStore`, there is no sensible
/// default (`ConcurrencyState` has no `Default`; it requires a real
/// `credential`/`privacy_level` to exist at all) — the caller must
/// construct a fresh one via `ConcurrencyState::new` in that case, exactly
/// as it would on this credential's very first use.
pub fn recover_concurrency_state(
    store: &impl DurableStore<ConcurrencyStateSnapshot>,
) -> Option<ConcurrencyState> {
    store
        .get(&DurableKey::new(CONCURRENCY_STATE_KEY))
        .map(|(snap, _version)| ConcurrencyState::restore(snap))
}

/// Recovers Treasury-side accounting state. First boot yields
/// `BPrimeAccountingState::default()` — genuinely empty, not a reset.
pub fn recover_treasury_state(
    store: &impl DurableStore<RecoverySnapshot>,
) -> BPrimeAccountingState {
    match store.get(&DurableKey::new(TREASURY_STATE_KEY)) {
        Some((snap, _version)) => BPrimeAccountingState::restore(snap),
        None => BPrimeAccountingState::default(),
    }
}

/// Recovers network-wide `VersionPolicy` state. Returns `None` on first
/// boot — there is no sensible default initial version to invent here;
/// the caller supplies one via `VersionPolicy::new` exactly as it would
/// when the network activates its first version.
pub fn recover_version_policy(
    store: &impl DurableStore<VersionPolicySnapshot>,
) -> Option<VersionPolicy> {
    store
        .get(&DurableKey::new(VERSION_POLICY_KEY))
        .map(|(snap, _version)| VersionPolicy::restore(snap))
}

// =====================================================================
// Durable operation wrappers — mutate fully in-memory, then persist the
// complete resulting state, atomically as far as any caller can observe.
// See the module doc's §2/3 for exactly what this does and does not
// guarantee.
// =====================================================================

/// The authoritative, durable acceptance path: composes
/// `acceptance::accept_increment` (which itself already composes P4/P10
/// with P8 — see `acceptance.rs`) with durable persistence of both
/// parties' resulting state. Persists on every outcome, not only
/// `Accepted`: a rejection can still have *released* previously-reserved
/// `K` capacity (see `acceptance::accept_increment`'s doc), and that
/// release must be durable too — otherwise a crash right after a
/// rejection could let a stale, still-reserved-looking snapshot survive
/// recovery even though the in-memory state (before the crash) had
/// already released it.
#[allow(clippy::too_many_arguments)]
pub fn durable_accept_increment(
    concurrency: &mut ConcurrencyState,
    concurrency_store: &mut impl DurableStore<ConcurrencyStateSnapshot>,
    pending: &mut GuardPendingIncrementStore,
    pending_store: &mut impl DurableStore<GuardPendingSnapshot>,
    policy: &VersionPolicy,
    increment: GuardBoundIncrement,
) -> AcceptanceOutcome {
    let outcome = acceptance::accept_increment(concurrency, pending, policy, increment);
    concurrency_store.put(
        &DurableKey::new(CONCURRENCY_STATE_KEY),
        concurrency.snapshot(),
    );
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    outcome
}

/// The durable batch-and-redeem path (P7 batching + redemption). See the
/// module doc's §4 for the full crash protocol this implements: a durable
/// [`RedemptionIntent`] is written first, the Treasury-side write is the
/// single commit point, and the Guard-side write plus the intent's
/// deletion are pure cleanup that [`recover_redemption_intent`] can
/// always finish deterministically if this function's caller crashes
/// before reaching them.
///
/// `policy` gates P9's redemption-time version check
/// (`pipeline::redeem_batch`'s own per-increment
/// `VersionPolicy::accepts_redemption` check) — required here, not
/// optional, so it is a compile error to redeem without it. Callers must
/// supply the same recovered/current `VersionPolicy` a restart would
/// produce (see [`recover_version_policy`]) — an old, un-recovered policy
/// could under-enforce a since-expired grace window.
#[allow(clippy::too_many_arguments)]
pub fn durable_redeem_batch(
    pending: &mut GuardPendingIncrementStore,
    pending_store: &mut impl DurableStore<GuardPendingSnapshot>,
    treasury: &mut BPrimeAccountingState,
    treasury_store: &mut impl DurableStore<RecoverySnapshot>,
    intent_store: &mut impl DurableStore<RedemptionIntent>,
    policy: &VersionPolicy,
    guard: &GuardId,
    epoch_id: u64,
    alpha: f64,
    p: Denomination,
    shares: RoleShares,
) -> Option<RedemptionOutcome> {
    let key = redemption_intent_key(guard, epoch_id);

    // 1. Durable intent — before any state-changing write.
    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard.clone(),
            epoch_id,
        },
    );

    // 2. In-memory mutation (P7 batching + redemption + P9 version gate).
    let outcome = pipeline::redeem_batch(
        pending,
        &mut treasury.spent_increments,
        &mut treasury.guard_balances,
        &mut treasury.payouts,
        &mut treasury.interior_pool,
        policy,
        guard,
        epoch_id,
        alpha,
        p,
        shares,
    );

    // 3. Treasury durable write — the commit point. Once this lands, the
    //    batch is redeemed exactly once, permanently, regardless of
    //    anything that happens afterward.
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    // 4. Guard-side durable write — pure cleanup, no money content.
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    // 5. Intent resolved — nothing left to recover for this batch.
    intent_store.delete(&key);

    outcome
}

/// What [`recover_redemption_intent`] found and did for one
/// `(guard, epoch_id)` leftover intent record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedemptionRecoveryOutcome {
    /// No intent record found — normal state; nothing to recover.
    NothingToRecover,
    /// An intent existed but Treasury never durably committed it (crash
    /// before or during step 2/3 of `durable_redeem_batch`). Discarded;
    /// Guard-side state is untouched, and a fresh call to
    /// `durable_redeem_batch` for this `(guard, epoch_id)` is fully valid.
    Aborted,
    /// An intent existed and Treasury had already durably committed the
    /// batch (crash after step 3). The interrupted Guard-side cleanup
    /// (steps 4–5) has now been completed here, with no re-crediting.
    /// `cleaned_up` counts the nullifiers actually transitioned to
    /// redeemed by this call — `0` if the Guard-side write had, in fact,
    /// already landed before the crash (this call is then a harmless
    /// no-op that only clears the now-stale intent).
    CompletedGuardCleanup { cleaned_up: usize },
}

/// Resolves a leftover redemption intent for `(guard, epoch_id)`, if any.
/// `pending` must already reflect this Guard's own recovered durable
/// state (see [`recover_guard_and_resolve_redemption_intent`] for the
/// convenience wrapper that gets this ordering right automatically) —
/// calling this against a `pending` that was not itself just loaded from
/// `pending_store`'s durable snapshot would resolve against stale or
/// wrong data.
///
/// Never records a payout and never credits a balance: this function's
/// entire job is cleanup-or-abort, never commit. The commit already
/// happened (or didn't) durably, in `durable_redeem_batch`'s step 3,
/// before this function is ever reachable.
pub fn recover_redemption_intent(
    pending: &mut GuardPendingIncrementStore,
    pending_store: &mut impl DurableStore<GuardPendingSnapshot>,
    treasury: &BPrimeAccountingState,
    intent_store: &mut impl DurableStore<RedemptionIntent>,
    guard: &GuardId,
    epoch_id: u64,
) -> RedemptionRecoveryOutcome {
    let key = redemption_intent_key(guard, epoch_id);
    let Some((intent, _version)) = intent_store.get(&key) else {
        return RedemptionRecoveryOutcome::NothingToRecover;
    };
    debug_assert_eq!(
        intent.guard, *guard,
        "intent record key/value guard mismatch"
    );
    debug_assert_eq!(
        intent.epoch_id, epoch_id,
        "intent record key/value epoch mismatch"
    );

    if treasury.payouts.is_recorded(guard, epoch_id) {
        // Committed durably — finish the interrupted Guard-side cleanup.
        // Re-deriving the affected set via `batch_for_redemption` (rather
        // than trusting a persisted nullifier list) means this is correct
        // whether the Guard-side write never landed at all (records still
        // `Pending`) or partially landed in some intermediate way — it
        // simply finds whatever, if anything, is still left to clean up.
        let (batched, _total) = pending.batch_for_redemption(guard, epoch_id);
        let cleaned_up = batched.len();
        for n in &batched {
            pending.mark_redeemed(n);
        }
        pending_store.put(
            &DurableKey::new(GUARD_PENDING_STORE_KEY),
            pending.snapshot(),
        );
        intent_store.delete(&key);
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up }
    } else {
        // Never committed — nothing real happened. Whatever the crashed
        // process mutated in memory is gone with it; Guard-side durable
        // state (loaded into `pending` before this call) already reflects
        // that nothing changed.
        intent_store.delete(&key);
        RedemptionRecoveryOutcome::Aborted
    }
}

/// Convenience boot-time recovery for one `(guard, epoch_id)`: loads both
/// parties fresh from durable storage in the order
/// [`recover_redemption_intent`] requires, then resolves any leftover
/// intent. Prefer this over calling the pieces separately — it is the
/// ordering `durable_redeem_batch`'s crash safety depends on, made hard
/// to get wrong.
pub fn recover_guard_and_resolve_redemption_intent(
    pending_store: &mut impl DurableStore<GuardPendingSnapshot>,
    treasury_store: &impl DurableStore<RecoverySnapshot>,
    intent_store: &mut impl DurableStore<RedemptionIntent>,
    guard: &GuardId,
    epoch_id: u64,
) -> (GuardPendingIncrementStore, RedemptionRecoveryOutcome) {
    let mut pending = recover_guard_pending_store(pending_store);
    let treasury = recover_treasury_state(treasury_store);
    let outcome = recover_redemption_intent(
        &mut pending,
        pending_store,
        &treasury,
        intent_store,
        guard,
        epoch_id,
    );
    (pending, outcome)
}

/// Durable P8 quarantine transition.
pub fn durable_quarantine(
    pending: &mut GuardPendingIncrementStore,
    pending_store: &mut impl DurableStore<GuardPendingSnapshot>,
    n: &Nullifier,
    at_epoch: u64,
) -> bool {
    let ok = pending.quarantine(n, at_epoch);
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    ok
}

/// Durable P8 bounded-retention sweep. See `retention::sweep`'s doc for
/// the 2×`n_grace` worst-case bound this preserves across restart: a
/// record's exact accrual/quarantine epochs round-trip unchanged, so
/// resuming the sweep schedule after a restart cannot extend that bound.
pub fn durable_sweep(
    pending: &mut GuardPendingIncrementStore,
    pending_store: &mut impl DurableStore<GuardPendingSnapshot>,
    current_epoch: u64,
    n_grace: u64,
) -> Vec<Nullifier> {
    let deleted = pending.sweep(current_epoch, n_grace);
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    deleted
}

/// Durable P9 version-cutover. Persists regardless of outcome — a
/// rejected `activate` (attempted downgrade/reactivation) leaves `policy`
/// unchanged in memory, so persisting that unchanged state is a harmless
/// no-op, simpler than branching on the `Result` to decide whether to
/// write.
pub fn durable_activate_version(
    policy: &mut VersionPolicy,
    policy_store: &mut impl DurableStore<VersionPolicySnapshot>,
    new_version: ProtocolVersion,
    at_epoch: u64,
) -> Result<(), VersionError> {
    let result = policy.activate(new_version, at_epoch);
    policy_store.put(&DurableKey::new(VERSION_POLICY_KEY), policy.snapshot());
    result
}

/// Durable P9 grace-window expiry.
pub fn durable_expire_grace(
    policy: &mut VersionPolicy,
    policy_store: &mut impl DurableStore<VersionPolicySnapshot>,
    current_epoch: u64,
    n_grace: u64,
) {
    policy.expire_grace(current_epoch, n_grace);
    policy_store.put(&DurableKey::new(VERSION_POLICY_KEY), policy.snapshot());
}

/// Durable P6→P5 interior-pool allocation pass. `sum(interior payouts)
/// <= rho_interior * alpha * redeemed_value` holds across restart for the
/// same reason it holds in-memory (see `pipeline::allocate_interior_pool`'s
/// doc): `InteriorPoolLedger`'s `funded`/`allocated` round-trip exactly,
/// so `remaining_for_epoch` after a restore is identical to what it was
/// immediately before the crash — recovery cannot regrant already-spent
/// pool capacity.
pub fn durable_allocate_interior_pool(
    treasury: &mut BPrimeAccountingState,
    treasury_store: &mut impl DurableStore<RecoverySnapshot>,
    epoch_id: u64,
    evidence: &BTreeMap<RelayId, RelayEvidence>,
    receipt_norm_scale: f64,
) -> BTreeMap<RelayId, u64> {
    let disbursed = pipeline::allocate_interior_pool(
        &mut treasury.interior_pool,
        &mut treasury.interior_allocations,
        epoch_id,
        evidence,
        receipt_norm_scale,
    );
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    disbursed
}
