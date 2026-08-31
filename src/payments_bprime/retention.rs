//! P8 — Guard-side retention lifecycle for accepted-but-unredeemed
//! increments.
//!
//! Deliberately separate from [`super::concurrency::ConcurrencyState`]:
//! that module holds transient, per-reconciliation-window, acceptance-
//! rate-limiting counters (`K`, `R`) that reset at every window boundary
//! by design. This module holds the payment material itself — signed
//! [`GuardBoundIncrement`] records — which must survive session end,
//! reconnect, process restart, and epoch rollover until redeemed. The two
//! are not interchangeable and this store never reads or writes
//! `ConcurrencyState`.
//!
//! No session ID, circuit ID, client IP, destination, payload, or
//! per-packet timing is ever retained here — `GuardBoundIncrement` has no
//! such fields, so there is nothing in this module capable of carrying
//! one.

use super::accounting::Nullifier;
use super::concurrency::AcceptAuthorization;
use super::guard_binding::{GuardBoundIncrement, GuardId};
use super::version::{ProtocolVersion, VersionPolicy};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RetentionState {
    Pending,
    Batched,
    Quarantined { since_epoch: u64 },
}

#[derive(Debug, Clone)]
pub struct PendingRecord {
    pub increment: GuardBoundIncrement,
    pub state: RetentionState,
}

impl PendingRecord {
    /// The epoch this increment accrued in — always `increment.epoch_id`,
    /// never a separately-tracked value, so it can never drift out of
    /// sync with the signed material itself.
    pub fn accrual_epoch(&self) -> u64 {
        self.increment.epoch_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptOutcome {
    Accepted,
    RejectedDuplicateNullifier,
    RejectedVersionNotAccepted,
    RejectedSignatureInvalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryOutcome {
    Reverted,
    NotFound,
    NotInBatchedState,
}

/// Guard-local store for one Guard's own accepted-but-unredeemed
/// increments. `PENDING → BATCHED → REDEEMED / QUARANTINED`, with
/// `BATCHED → PENDING` on a confirmed-failed submission (simple retry).
#[derive(Debug, Default, Clone)]
pub struct GuardPendingIncrementStore {
    records: BTreeMap<Nullifier, PendingRecord>,
}

impl GuardPendingIncrementStore {
    /// Accepts a newly closed, bilaterally-authorized increment into
    /// `PENDING`. Verifies the bilateral signature, checks the version
    /// policy permits **new** acceptance, and rejects a duplicate
    /// nullifier — a local, same-Guard duplicate-detection layer that is
    /// in addition to, not a replacement for, the treasury's own
    /// `SpentIncrementRegistry` (the authoritative check at redemption
    /// time).
    ///
    /// `pub(super)`, not `pub`: this is the raw insertion primitive, with
    /// no concurrency (`P4`/`P10`) authorization requirement of its own.
    /// It stays reachable within `payments_bprime` — by `#[cfg(test)] mod
    /// tests` for P8-focused unit tests that deliberately exercise
    /// retention lifecycle alone, and by [`Self::accept_authorized`] below
    /// — but is a compile error to reach from outside this module tree
    /// (e.g. a future daemon-wiring call site). The one path exposed `pub`
    /// all the way out of `payments_bprime` is
    /// `acceptance::accept_increment`, which is the only way external code
    /// can insert a new increment at all, and it always goes through
    /// `ConcurrencyState` first (see `super::acceptance`).
    pub(super) fn accept(
        &mut self,
        increment: GuardBoundIncrement,
        policy: &VersionPolicy,
    ) -> AcceptOutcome {
        if !policy.accepts_new(increment.version) {
            return AcceptOutcome::RejectedVersionNotAccepted;
        }
        if !increment.verify_bilateral() {
            return AcceptOutcome::RejectedSignatureInvalid;
        }
        let n = increment.nullifier();
        if self.records.contains_key(&n) {
            return AcceptOutcome::RejectedDuplicateNullifier;
        }
        self.records.insert(
            n,
            PendingRecord {
                increment,
                state: RetentionState::Pending,
            },
        );
        AcceptOutcome::Accepted
    }

    /// The authoritative, `pub` insertion entry point for callers outside
    /// `payments_bprime`. Requires an [`AcceptAuthorization`] — obtainable
    /// only from a successful `ConcurrencyState::authorize` call — as
    /// proof that this specific increment has already passed the P4/P10
    /// `K`/`C`/`R` check. The token is taken by reference, not consumed:
    /// ownership stays with the caller (`acceptance::accept_increment`) so
    /// it can decide, based on the `AcceptOutcome` returned here, whether
    /// to commit the reserved capacity (drop the token) or release it
    /// (any rejection — see `ConcurrencyState::release`'s doc for why that
    /// is always correct: none of this method's rejection variants ever
    /// insert anything, so none of them represent real financial
    /// exposure). This function itself performs no release — composing
    /// that decision is `acceptance::accept_increment`'s job, kept in the
    /// one place that can see both sides.
    pub(super) fn accept_authorized(
        &mut self,
        _token: &AcceptAuthorization,
        increment: GuardBoundIncrement,
        policy: &VersionPolicy,
    ) -> AcceptOutcome {
        self.accept(increment, policy)
    }

    pub fn state_of(&self, n: &Nullifier) -> Option<RetentionState> {
        self.records.get(n).map(|r| r.state)
    }

    /// The version a record was signed under, if it exists at all —
    /// exposes only this one field, not the full `GuardBoundIncrement`,
    /// which is the minimum surface `pipeline::redeem_batch` needs to
    /// enforce P9's redemption-time version gate
    /// (`VersionPolicy::accepts_redemption`) without a broader accessor.
    pub fn version_of(&self, n: &Nullifier) -> Option<ProtocolVersion> {
        self.records.get(n).map(|r| r.increment.version)
    }

    pub fn pending_count(&self) -> usize {
        self.records
            .values()
            .filter(|r| r.state == RetentionState::Pending)
            .count()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Batches every `PENDING` record for `(guard, epoch_id)` — the P7
    /// batch-construction step. Returns the batched nullifiers and their
    /// total value. Idempotent in the sense that calling this again finds
    /// nothing left in `PENDING` for that key (already moved to
    /// `BATCHED`), so it never double-batches the same material.
    pub fn batch_for_redemption(
        &mut self,
        guard: &GuardId,
        epoch_id: u64,
    ) -> (Vec<Nullifier>, u64) {
        let mut batched = Vec::new();
        let mut total = 0u64;
        for (n, rec) in self.records.iter_mut() {
            if rec.state == RetentionState::Pending
                && &rec.increment.guard == guard
                && rec.increment.epoch_id == epoch_id
            {
                rec.state = RetentionState::Batched;
                total += rec.increment.value.0;
                batched.push(n.clone());
            }
        }
        (batched, total)
    }

    /// Reverts a `BATCHED` record back to `PENDING` after a
    /// confirmed-failed submission attempt (e.g. the treasury was
    /// unreachable before it ever saw the batch) — the simple-retry path.
    pub fn revert_to_pending(&mut self, n: &Nullifier) -> RetryOutcome {
        match self.records.get_mut(n) {
            None => RetryOutcome::NotFound,
            Some(rec) if rec.state != RetentionState::Batched => RetryOutcome::NotInBatchedState,
            Some(rec) => {
                rec.state = RetentionState::Pending;
                RetryOutcome::Reverted
            }
        }
    }

    /// `REDEEMED` transition: removes and returns the record so the
    /// caller can credit the aggregate `GuardBalanceLedger`. Raw bilateral
    /// authorization material is deleted here — nothing about a redeemed
    /// increment survives in this store afterward (the P8 privacy rule:
    /// only the aggregate balance persists). Idempotent: redeeming an
    /// already-absent nullifier returns `None`, never an error, so a
    /// retried redemption confirmation for material already removed is a
    /// safe no-op rather than a failure.
    pub fn mark_redeemed(&mut self, n: &Nullifier) -> Option<PendingRecord> {
        self.records.remove(n)
    }

    /// `QUARANTINED` transition — a treasury-rejected (e.g. flagged
    /// double-spend) or otherwise disputed record. Retained, not deleted,
    /// until `sweep` expires it.
    pub fn quarantine(&mut self, n: &Nullifier, at_epoch: u64) -> bool {
        let Some(rec) = self.records.get_mut(n) else {
            return false;
        };
        rec.state = RetentionState::Quarantined {
            since_epoch: at_epoch,
        };
        true
    }

    /// Bounded-retention sweep — the single mechanism enforcing "retention
    /// cannot grow unbounded," including under a permanently unreachable
    /// treasury. Driven by one DEV_TEST_ONLY-configurable `n_grace` (no
    /// production value chosen here), with two effects:
    ///
    /// 1. Any `PENDING`/`BATCHED` record whose accrual epoch is `n_grace`
    ///    or more epochs old is force-escalated to `QUARANTINED` — the
    ///    absolute backstop.
    /// 2. Any `QUARANTINED` record whose quarantine start is `n_grace` or
    ///    more epochs old is deleted outright.
    ///
    /// **Worst-case raw retention is `2 × n_grace` epochs, not `n_grace`**:
    /// a record can sit for up to `n_grace` epochs as `PENDING`/`BATCHED`
    /// before this sweep escalates it to `QUARANTINED`, and then up to
    /// another `n_grace` epochs as `QUARANTINED` before this sweep deletes
    /// it — the same `n_grace` constant is reused for both stages, and
    /// they are sequential, not overlapping. Do not read the single
    /// `n_grace` value as the total retention bound when reasoning about
    /// exposure duration (e.g. for F-7/S3 sign-off).
    ///
    /// Returns the nullifiers deleted this sweep, for the caller to audit
    /// however it sees fit — this module itself never logs anything (see
    /// the crate-tree-wide no-telemetry test).
    pub fn sweep(&mut self, current_epoch: u64, n_grace: u64) -> Vec<Nullifier> {
        let mut to_escalate = Vec::new();
        let mut to_delete = Vec::new();
        for (n, rec) in self.records.iter() {
            match rec.state {
                RetentionState::Pending | RetentionState::Batched => {
                    if current_epoch >= rec.accrual_epoch() + n_grace {
                        to_escalate.push(n.clone());
                    }
                }
                RetentionState::Quarantined { since_epoch } => {
                    if current_epoch >= since_epoch + n_grace {
                        to_delete.push(n.clone());
                    }
                }
            }
        }
        for n in &to_escalate {
            self.quarantine(n, current_epoch);
        }
        for n in &to_delete {
            self.records.remove(n);
        }
        to_delete
    }

    // --- restart/recovery, mirroring `accounting.rs`'s snapshot/restore
    // idiom exactly, but kept in its own type rather than folded into
    // `BPrimeAccountingState` — a Guard and the Treasury are different
    // physical parties in the real deployment, so bundling their recovery
    // state into one struct would misrepresent the architecture. ---

    pub fn snapshot(&self) -> BTreeMap<Nullifier, (GuardBoundIncrement, RetentionState)> {
        self.records
            .iter()
            .map(|(n, r)| (n.clone(), (r.increment.clone(), r.state)))
            .collect()
    }

    pub fn restore(snapshot: BTreeMap<Nullifier, (GuardBoundIncrement, RetentionState)>) -> Self {
        Self {
            records: snapshot
                .into_iter()
                .map(|(n, (increment, state))| (n, PendingRecord { increment, state }))
                .collect(),
        }
    }
}
