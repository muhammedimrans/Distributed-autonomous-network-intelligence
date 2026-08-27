//! The single authoritative acceptance path composing P4/P10
//! (`ConcurrencyState`) with P8 (`GuardPendingIncrementStore`), closing the
//! composition gap identified in the B′ security review: `retention.rs`
//! and `pipeline.rs` did not call `ConcurrencyState::try_accept_increment`
//! at all, so a caller could insert new increments without ever being
//! bounded by `K`/`C`/`R` — the components enforcing MAX_LOSS in
//! isolation, but not as composed.
//!
//! This module does not merge `ConcurrencyState` and
//! `GuardPendingIncrementStore` into one type — they keep their existing,
//! separate responsibilities (see each module's own docs for why). It
//! adds no new state of its own: [`accept_increment`] is a pure
//! orchestration function over the two existing stores' existing methods.
//!
//! ```text
//! incoming increment
//!     -> ConcurrencyState::authorize      (P4 K / P10 C,R — reserves capacity)
//!     -> GuardPendingIncrementStore::accept_authorized  (P8 — version/signature/duplicate)
//!     -> on any store rejection: ConcurrencyState::release (capacity given back)
//!     -> on success: token committed (implicitly, by being dropped)
//! ```
//!
//! **Why this makes bypass structural, not conventional:** the only `pub`
//! insertion path `GuardPendingIncrementStore` exposes outside
//! `payments_bprime` is `accept_authorized`, which requires an
//! `AcceptAuthorization` token. That token's only public constructor is
//! `ConcurrencyState::authorize`, and its field is private to
//! `concurrency.rs` — there is no way to construct one without actually
//! passing the `K`/`C`/`R` check, so it is a compile error, not a review
//! finding, for future code outside this module tree to skip it.

use super::concurrency::{AcceptDecision, ConcurrencyState};
use super::guard_binding::GuardBoundIncrement;
use super::retention::{AcceptOutcome, GuardPendingIncrementStore};
use super::version::VersionPolicy;

/// The composed result of attempting to accept one increment through the
/// authoritative path. Flattens `ConcurrencyState`'s and
/// `GuardPendingIncrementStore`'s own outcome enums into one type so
/// callers do not need to know which layer produced a given rejection to
/// handle it — each variant name is self-describing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptanceOutcome {
    Accepted,
    /// P4 — this credential/Guard stream's `K` window is exhausted for the
    /// current reconciliation window.
    RejectedOptimisticWindowExhausted,
    /// P10 — no active stream exists for this Guard (never opened, or
    /// already reset/closed).
    RejectedUnknownStream,
    /// P8 — the version policy does not currently accept new increments
    /// under this increment's version.
    RejectedVersionNotAccepted,
    /// P8 — bilateral (client + Guard) signature verification failed.
    RejectedSignatureInvalid,
    /// P8/I-1 — this exact increment (by nullifier) was already accepted.
    RejectedDuplicateNullifier,
}

/// The one authoritative way to insert a newly closed, bilaterally-signed
/// increment into a Guard's pending store. Always reserves `K`/`C`/`R`
/// capacity first; a store-level rejection always releases that capacity
/// back, since none of `GuardPendingIncrementStore`'s rejection reasons
/// ever add real financial exposure (nothing was inserted) — see
/// `ConcurrencyState::release`'s doc for the full justification of always
/// choosing to release rather than leave the reservation consumed.
///
/// Callers should NOT call `ConcurrencyState::authorize` or
/// `GuardPendingIncrementStore::accept_authorized` directly — this
/// function is the composed unit; calling the pieces separately risks
/// reproducing exactly the gap this module exists to close.
pub fn accept_increment(
    concurrency: &mut ConcurrencyState,
    store: &mut GuardPendingIncrementStore,
    policy: &VersionPolicy,
    increment: GuardBoundIncrement,
) -> AcceptanceOutcome {
    let token = match concurrency.authorize(&increment.guard) {
        Ok(t) => t,
        Err(AcceptDecision::RejectOptimisticWindowExhausted) => {
            return AcceptanceOutcome::RejectedOptimisticWindowExhausted;
        }
        Err(AcceptDecision::RejectUnknownStream) => {
            return AcceptanceOutcome::RejectedUnknownStream;
        }
        // `authorize` only ever calls `try_accept_increment` internally,
        // which never returns `Accept`-as-`Err` or the `open_stream`-only
        // variants (`RejectConcurrencyBoundExceeded`,
        // `RejectRebuildCapExceeded`) — those are stream-opening
        // decisions, not per-increment ones. Unreachable in practice; a
        // stream-count rejection is treated the same as unknown-stream
        // rather than panicking, matching this crate's no-panic-in-payment-
        // path posture.
        Err(_) => return AcceptanceOutcome::RejectedUnknownStream,
    };

    match store.accept_authorized(&token, increment, policy) {
        AcceptOutcome::Accepted => {
            // Commit: the reservation stays consumed for the rest of this
            // window. `token` simply drops here — no explicit action
            // needed, and nothing to release.
            AcceptanceOutcome::Accepted
        }
        AcceptOutcome::RejectedVersionNotAccepted => {
            concurrency.release(token);
            AcceptanceOutcome::RejectedVersionNotAccepted
        }
        AcceptOutcome::RejectedSignatureInvalid => {
            concurrency.release(token);
            AcceptanceOutcome::RejectedSignatureInvalid
        }
        AcceptOutcome::RejectedDuplicateNullifier => {
            concurrency.release(token);
            AcceptanceOutcome::RejectedDuplicateNullifier
        }
    }
}
