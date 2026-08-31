//! B′ accounting abstraction — a clean, isolated implementation. This is
//! NOT a modification of `crate::accounting`'s semantics (that module,
//! which implements the pre-B′ self-reported/capacity-based model, is
//! untouched — see `PAYMENTS_FINAL_ADR.md` §15).
//!
//! In-memory, prototype-scoped stores. No persistence backend is chosen
//! here (F-6/I-3/I-4 remain open) — restart/recovery is modeled via an
//! explicit `snapshot`/`restore` round-trip so its semantics are testable
//! without committing to a storage engine.
//!
//! No user-identifying data appears in any of these stores. Guard-facing
//! stores contain Guard operator identity (`GuardId`) and aggregate
//! balance metadata only — never client, session, or ticket identity.

use super::guard_binding::GuardId;
use super::identity::{hex_decode, hex_encode};
use super::quality::RelayId;
use std::collections::{BTreeMap, BTreeSet};

/// Opaque nullifier for one spent increment — a commitment output, not a
/// raw credential, so it carries no client-identifying structure.
///
/// Serializes as a hex string (see the manual `Serialize`/`Deserialize`
/// impls below), for the same map-key-safety reason as
/// `identity::DualPublicKey`: `GuardPendingIncrementStore`'s durable
/// snapshot is `BTreeMap<Nullifier, ...>`, and `serde_json` requires
/// string (or numeric) object keys.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nullifier(pub Vec<u8>);

impl serde::Serialize for Nullifier {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex_encode(&self.0))
    }
}

impl<'de> serde::Deserialize<'de> for Nullifier {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        hex_decode(&s)
            .map(Nullifier)
            .map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------
// 1. SpentIncrementRegistry
//
// Key: Nullifier. Owner: redemption path (Guard-facing check at batch
// submission). Lifecycle: written once, on first successful redemption of
// an increment; never updated; never deleted for the life of the
// credential epoch it belongs to. Persistence: durable append-only set
// (backend not chosen — I-1). Idempotency: `try_spend` on an
// already-present nullifier reports a double-spend, not an error.
// Restart behavior: `snapshot`/`restore`. Epoch behavior: NOT reset by
// P10's rebuild-window reset — spend history is independent of stream
// state. Concurrency: single writer per nullifier by construction
// (CAS semantics, first writer wins).
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct SpentIncrementRegistry {
    spent: BTreeSet<Nullifier>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendOutcome {
    Accepted,
    DoubleSpend,
}

impl SpentIncrementRegistry {
    pub fn try_spend(&mut self, n: Nullifier) -> SpendOutcome {
        if self.spent.contains(&n) {
            return SpendOutcome::DoubleSpend;
        }
        self.spent.insert(n);
        SpendOutcome::Accepted
    }

    pub fn snapshot(&self) -> BTreeSet<Nullifier> {
        self.spent.clone()
    }

    pub fn restore(snapshot: BTreeSet<Nullifier>) -> Self {
        Self { spent: snapshot }
    }
}

// ---------------------------------------------------------------------
// 2. GuardBalanceLedger
//
// Key: GuardId. Owner: Treasury / redemption path. Lifecycle: created on
// first redemption from a Guard; credited on each subsequent redemption;
// debited only by payout. Persistence: durable per-Guard balance (backend
// not chosen). Idempotency: see PayoutIdempotency for the payout side.
// Restart behavior: `snapshot`/`restore`. Epoch behavior: NOT reset at
// epoch boundary — balance carries forward until paid out; epoch close is
// a balance snapshot, not a computation (ADR §7). Concurrency: one entry
// per Guard; concurrent credits for the same Guard serialize through
// `credit`.
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct GuardBalanceLedger {
    balances: BTreeMap<GuardId, u64>,
}

impl GuardBalanceLedger {
    pub fn credit(&mut self, guard: GuardId, amount: u64) {
        *self.balances.entry(guard).or_insert(0) += amount;
    }

    pub fn balance(&self, guard: &GuardId) -> u64 {
        self.balances.get(guard).copied().unwrap_or(0)
    }

    pub fn debit(&mut self, guard: &GuardId, amount: u64) -> bool {
        let Some(bal) = self.balances.get_mut(guard) else {
            return false;
        };
        if *bal < amount {
            return false;
        }
        *bal -= amount;
        true
    }

    pub fn snapshot(&self) -> BTreeMap<GuardId, u64> {
        self.balances.clone()
    }

    pub fn restore(snapshot: BTreeMap<GuardId, u64>) -> Self {
        Self { balances: snapshot }
    }
}

// ---------------------------------------------------------------------
// 3. PayoutIdempotency
//
// Key: (GuardId, epoch_id). Owner: payout execution path. Lifecycle:
// written once per successful payout; a repeat submission for an
// already-recorded key is a no-op, never a duplicate credit. Persistence:
// durable set (backend not chosen — I-3). Idempotency: this store's
// entire purpose. Restart behavior: `snapshot`/`restore`. Epoch behavior:
// entries accumulate across epochs, never reset. Concurrency: `record` is
// idempotent under concurrent retries of the same key.
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct PayoutIdempotency {
    recorded: BTreeSet<(GuardId, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayoutOutcome {
    Recorded,
    AlreadyRecorded,
}

impl PayoutIdempotency {
    pub fn record(&mut self, guard: GuardId, epoch_id: u64) -> PayoutOutcome {
        if !self.recorded.insert((guard, epoch_id)) {
            return PayoutOutcome::AlreadyRecorded;
        }
        PayoutOutcome::Recorded
    }

    /// Read-only check, unlike `record` — does not insert anything. Used
    /// by `recovery::recover_redemption_intent` to determine, without
    /// side effects, whether a Treasury-side commit already durably
    /// landed for `(guard, epoch_id)` before deciding how to resolve an
    /// interrupted redemption attempt.
    pub fn is_recorded(&self, guard: &GuardId, epoch_id: u64) -> bool {
        self.recorded.contains(&(guard.clone(), epoch_id))
    }

    pub fn snapshot(&self) -> BTreeSet<(GuardId, u64)> {
        self.recorded.clone()
    }

    pub fn restore(snapshot: BTreeSet<(GuardId, u64)>) -> Self {
        Self { recorded: snapshot }
    }
}

// ---------------------------------------------------------------------
// 4. EpochSettlementState
//
// Key: epoch_id. Owner: Treasury. Lifecycle: open at epoch start,
// accumulates redemption batches, closes at the P7 epoch boundary — a
// balance snapshot, not a computation (ADR §7). Persistence: durable
// per-epoch record. Idempotency: `close` is idempotent. Restart behavior:
// derived from the containing `BPrimeAccountingState` snapshot. Epoch
// behavior: this IS the epoch-scoped state. Concurrency: one open epoch
// per reconciliation window, sharing P10's epoch anchor.
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum EpochStatus {
    Open,
    Closed,
}

#[derive(Debug, Clone)]
pub struct EpochSettlementState {
    pub epoch_id: u64,
    pub status: EpochStatus,
    pub total_redeemed: u64,
}

impl EpochSettlementState {
    pub fn open(epoch_id: u64) -> Self {
        Self {
            epoch_id,
            status: EpochStatus::Open,
            total_redeemed: 0,
        }
    }

    pub fn record_redemption(&mut self, amount: u64) -> bool {
        if self.status != EpochStatus::Open {
            return false;
        }
        self.total_redeemed += amount;
        true
    }

    /// Idempotent — closing an already-closed epoch is a no-op.
    pub fn close(&mut self) {
        self.status = EpochStatus::Closed;
    }
}

// ---------------------------------------------------------------------
// 5. InteriorPoolLedger
//
// Key: epoch_id. Owner: Treasury / DA administrative function. Lifecycle:
// accumulates ρ_interior·α·P ("funded") as entry-Guard redemptions clear
// throughout the epoch; a separate "allocated" counter tracks how much of
// that funded amount P6 has actually disbursed so far. Persistence:
// durable per-epoch accumulator (two maps). Idempotency:
// `record_allocation` enforces allocated <= funded — the concrete,
// enforced form of "quality may only divide the pool, never scale it" —
// rather than trusting the caller. Restart behavior: `snapshot`/`restore`.
// Epoch behavior: unallocated remainder is NOT carried forward (no
// cross-epoch smoothing, P6 failure model) — it simply stays unallocated.
// Concurrency: single accumulator per epoch.
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolOverAllocation;

#[derive(Debug, Clone, Default)]
pub struct InteriorPoolLedger {
    funded: BTreeMap<u64, u64>,
    allocated: BTreeMap<u64, u64>,
}

impl InteriorPoolLedger {
    /// Funds the epoch's interior pool with `amount` (the ρ_interior
    /// share of one redemption's α·P). Called once per redeemed
    /// increment by the redemption pipeline — never a lump sum guessed
    /// ahead of actual redemptions.
    pub fn accrue(&mut self, epoch_id: u64, amount: u64) {
        *self.funded.entry(epoch_id).or_insert(0) += amount;
    }

    pub fn funded_for_epoch(&self, epoch_id: u64) -> u64 {
        self.funded.get(&epoch_id).copied().unwrap_or(0)
    }

    pub fn allocated_for_epoch(&self, epoch_id: u64) -> u64 {
        self.allocated.get(&epoch_id).copied().unwrap_or(0)
    }

    /// `funded - allocated` for the epoch — the amount still available to
    /// disburse. Never negative (saturating): allocation can never exceed
    /// funding, enforced by `record_allocation`.
    pub fn remaining_for_epoch(&self, epoch_id: u64) -> u64 {
        self.funded_for_epoch(epoch_id)
            .saturating_sub(self.allocated_for_epoch(epoch_id))
    }

    /// Records that `amount` has now been allocated for `epoch_id`.
    /// Rejects (leaving state unchanged) any amount that would push
    /// allocated above funded for that epoch — this is the enforced
    /// invariant `SUM(all interior payouts) <= ρ_interior × α ×
    /// redeemed_value`, not merely a documented one.
    pub fn record_allocation(
        &mut self,
        epoch_id: u64,
        amount: u64,
    ) -> Result<(), PoolOverAllocation> {
        let already = self.allocated_for_epoch(epoch_id);
        if already.saturating_add(amount) > self.funded_for_epoch(epoch_id) {
            return Err(PoolOverAllocation);
        }
        *self.allocated.entry(epoch_id).or_insert(0) += amount;
        Ok(())
    }

    pub fn snapshot(&self) -> (BTreeMap<u64, u64>, BTreeMap<u64, u64>) {
        (self.funded.clone(), self.allocated.clone())
    }

    pub fn restore(snapshot: (BTreeMap<u64, u64>, BTreeMap<u64, u64>)) -> Self {
        Self {
            funded: snapshot.0,
            allocated: snapshot.1,
        }
    }
}

// ---------------------------------------------------------------------
// 6. InteriorEpochAllocation
//
// Key: (epoch_id, RelayId). Owner: Treasury, driven by P6's
// `normalized_weights` output. Lifecycle: written once per relay per
// epoch at epoch close; disbursed amount = pool_total × w_i, never scaled
// up ("allocate only", ADR §6). Persistence: durable per-epoch, per-relay
// record. Idempotency: allocating an already-allocated (epoch, relay) is
// rejected, not overwritten. Restart behavior: `snapshot`/`restore`.
// Epoch behavior: this IS the epoch-scoped disbursement record; Σ
// disbursed ≤ pool_total is enforced by construction because weights
// already satisfy Σw_i ≤ 1 before this is called. Concurrency: one
// allocation pass per epoch, after `InteriorPoolLedger::remaining_for_epoch`.
// ---------------------------------------------------------------------
#[derive(Debug, Clone, Default)]
pub struct InteriorEpochAllocation {
    allocated: BTreeMap<(u64, RelayId), u64>,
}

impl InteriorEpochAllocation {
    /// Allocates `pool_total × w_i` for each relay not yet allocated this
    /// epoch. Returns the amounts actually disbursed this call.
    pub fn allocate_epoch(
        &mut self,
        epoch_id: u64,
        pool_total: u64,
        weights: &BTreeMap<RelayId, f64>,
    ) -> BTreeMap<RelayId, u64> {
        let mut disbursed = BTreeMap::new();
        for (relay, w) in weights {
            let key = (epoch_id, relay.clone());
            if self.allocated.contains_key(&key) {
                continue; // AlreadyAllocated — idempotent no-op
            }
            let amount = ((pool_total as f64) * w) as u64;
            self.allocated.insert(key, amount);
            disbursed.insert(relay.clone(), amount);
        }
        disbursed
    }

    pub fn snapshot(&self) -> BTreeMap<(u64, RelayId), u64> {
        self.allocated.clone()
    }

    pub fn restore(snapshot: BTreeMap<(u64, RelayId), u64>) -> Self {
        Self {
            allocated: snapshot,
        }
    }
}

// ---------------------------------------------------------------------
// 7. Recovery/Restart state
//
// Key: none — singleton, one per running prototype instance. Owner: the
// process hosting the B′ prototype. Lifecycle: captured on a clean or
// crash-adjacent shutdown; restored before any store above accepts new
// writes. Persistence: a bundled snapshot of all stores above (backend
// not chosen — I-4 remains a required, unresolved design item; this
// struct fixes only the SHAPE of that snapshot). Idempotency: restoring
// the same snapshot twice is a no-op (each store's restore is a full
// replace, not a merge). Restart behavior: this struct IS the restart
// mechanism. Epoch behavior: spans epochs — a restart mid-epoch resumes
// from last-durable state, never from zero. Concurrency: restore must
// complete before any writer touches the restored stores (single-threaded
// restore point, by design, for a prototype).
// ---------------------------------------------------------------------
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RecoverySnapshot {
    pub spent_increments: BTreeSet<Nullifier>,
    /// `GuardId` serializes as a string (see `identity::DualPublicKey`'s
    /// manual impl), so this `BTreeMap` is a plain JSON object on the
    /// wire — no adapter needed.
    pub guard_balances: BTreeMap<GuardId, u64>,
    pub payouts_recorded: BTreeSet<(GuardId, u64)>,
    /// (funded, allocated) per epoch — see `InteriorPoolLedger::snapshot`.
    /// `u64` epoch keys serialize as JSON object keys natively (`serde_json`
    /// stringifies integer keys), so this needs no adapter either.
    pub interior_pool: (BTreeMap<u64, u64>, BTreeMap<u64, u64>),
    /// Keyed by a *tuple* `(u64, RelayId)` — unlike a single string- or
    /// integer-keyed map, a tuple has no natural JSON-object-key
    /// representation regardless of its element types, so this field
    /// alone needs the `#[serde(with = ...)]` adapter: on the wire it is
    /// an array of `[key, value]` pairs, not a JSON object. The in-memory
    /// type (`BTreeMap`) is unchanged — only the on-disk encoding differs.
    #[serde(with = "super::persistence::tuple_key_map")]
    pub interior_allocations: BTreeMap<(u64, RelayId), u64>,
    pub epoch_states: BTreeMap<u64, (EpochStatus, u64)>,
}

#[derive(Default)]
pub struct BPrimeAccountingState {
    pub spent_increments: SpentIncrementRegistry,
    pub guard_balances: GuardBalanceLedger,
    pub payouts: PayoutIdempotency,
    pub interior_pool: InteriorPoolLedger,
    pub interior_allocations: InteriorEpochAllocation,
    pub epoch_states: BTreeMap<u64, EpochSettlementState>,
}

impl BPrimeAccountingState {
    pub fn snapshot(&self) -> RecoverySnapshot {
        RecoverySnapshot {
            spent_increments: self.spent_increments.snapshot(),
            guard_balances: self.guard_balances.snapshot(),
            payouts_recorded: self.payouts.snapshot(),
            interior_pool: self.interior_pool.snapshot(),
            interior_allocations: self.interior_allocations.snapshot(),
            epoch_states: self
                .epoch_states
                .iter()
                .map(|(id, s)| (*id, (s.status, s.total_redeemed)))
                .collect(),
        }
    }

    pub fn restore(snapshot: RecoverySnapshot) -> Self {
        Self {
            spent_increments: SpentIncrementRegistry::restore(snapshot.spent_increments),
            guard_balances: GuardBalanceLedger::restore(snapshot.guard_balances),
            payouts: PayoutIdempotency::restore(snapshot.payouts_recorded),
            interior_pool: InteriorPoolLedger::restore(snapshot.interior_pool),
            interior_allocations: InteriorEpochAllocation::restore(snapshot.interior_allocations),
            epoch_states: snapshot
                .epoch_states
                .into_iter()
                .map(|(id, (status, total_redeemed))| {
                    (
                        id,
                        EpochSettlementState {
                            epoch_id: id,
                            status,
                            total_redeemed,
                        },
                    )
                })
                .collect(),
        }
    }
}
