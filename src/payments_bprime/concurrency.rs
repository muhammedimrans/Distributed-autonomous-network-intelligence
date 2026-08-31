//! P4 + P10 — bounded optimistic acceptance and concurrency semantics.
//! Tracks exactly the state needed to enforce
//! `MAX_LOSS = (C + R) × K × P` per reconciliation window, per
//! `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2b. No production `K` or
//! `R` is chosen here — the values used below are DEVELOPMENT/TEST ONLY.
//!
//! `C` is never independently designed by this module — it is read
//! directly from `crate::privacy::PrivacyLevel::circuit_count()`, the same
//! source-evidenced function that already governs how many circuits the
//! V3 daemon opens (1 for L1/L2, 3 for L3 under `require_v3`).

use super::denomination::Denomination;
use super::guard_binding::{ClientCredentialId, GuardId};
use crate::privacy::PrivacyLevel;

/// One client-credential's concurrent Guard-stream state for one
/// reconciliation window (`min(session end, credential epoch boundary)`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GuardStreamState {
    pub guard: GuardId,
    /// Increments optimistically accepted on this stream, not yet
    /// reconciled against the treasury.
    pub optimistic_count: u32,
    /// True once this stream exists because a health-monitor-triggered
    /// rebuild replaced a prior one, rather than a fresh session stream.
    pub from_rebuild: bool,
}

#[derive(Debug, Clone)]
pub struct ConcurrencyState {
    #[allow(dead_code)]
    credential: ClientCredentialId,
    privacy_level: PrivacyLevel,
    optimistic_window_k: u32,
    rebuild_cap_r: u32,
    active_streams: Vec<GuardStreamState>,
    /// Cumulative unreconciled rebuild streams this window, capped at
    /// `rebuild_cap_r`; cleared by `reset_window`.
    rebuild_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptDecision {
    Accept,
    RejectOptimisticWindowExhausted,
    RejectConcurrencyBoundExceeded,
    RejectRebuildCapExceeded,
    RejectUnknownStream,
}

/// Unforgeable proof that one unit of `K` capacity has been reserved for
/// `guard` by [`ConcurrencyState::authorize`]. `guard` is private — the
/// only way to construct this type is a successful `authorize` call, and
/// the only ways to resolve it are [`ConcurrencyState::release`] (give the
/// capacity back) or a successful `GuardPendingIncrementStore::accept_authorized`
/// (implicitly commit it, by simply letting the token drop). Not
/// `Clone`/`Copy`: a single reservation can be spent — released or
/// committed — exactly once, enforced by Rust's ownership rules rather
/// than by caller discipline.
#[derive(Debug)]
pub struct AcceptAuthorization {
    guard: GuardId,
}

impl ConcurrencyState {
    pub fn new(
        credential: ClientCredentialId,
        privacy_level: PrivacyLevel,
        optimistic_window_k: u32,
        rebuild_cap_r: u32,
    ) -> Self {
        Self {
            credential,
            privacy_level,
            optimistic_window_k,
            rebuild_cap_r,
            active_streams: Vec::new(),
            rebuild_count: 0,
        }
    }

    /// `C` — the source-evidenced simultaneous-stream bound for this
    /// credential's privacy level. Never designed independently here.
    pub fn simultaneous_bound_c(&self) -> usize {
        self.privacy_level.circuit_count()
    }

    pub fn rebuild_count(&self) -> u32 {
        self.rebuild_count
    }

    pub fn active_stream_count(&self) -> usize {
        self.active_streams.len()
    }

    /// Opens a new stream to `guard`. A fresh (non-rebuild) stream is
    /// subject to the `C` bound; a rebuild stream is subject to the `R`
    /// cap instead — the two exposure sources are tracked independently
    /// per the additive `(C+R)×K×P` structure.
    pub fn open_stream(&mut self, guard: GuardId, is_rebuild: bool) -> AcceptDecision {
        if is_rebuild {
            if self.rebuild_count >= self.rebuild_cap_r {
                return AcceptDecision::RejectRebuildCapExceeded;
            }
            self.rebuild_count += 1;
        } else if self.active_streams.len() >= self.simultaneous_bound_c() {
            return AcceptDecision::RejectConcurrencyBoundExceeded;
        }
        self.active_streams.push(GuardStreamState {
            guard,
            optimistic_count: 0,
            from_rebuild: is_rebuild,
        });
        AcceptDecision::Accept
    }

    /// Local, connect-path-free optimistic acceptance: no synchronous
    /// treasury/committee lookup (P4). Bounded per-(credential, Guard) by
    /// `optimistic_window_k`.
    pub fn try_accept_increment(&mut self, guard: &GuardId) -> AcceptDecision {
        let Some(stream) = self.active_streams.iter_mut().find(|s| &s.guard == guard) else {
            return AcceptDecision::RejectUnknownStream;
        };
        if stream.optimistic_count >= self.optimistic_window_k {
            return AcceptDecision::RejectOptimisticWindowExhausted;
        }
        stream.optimistic_count += 1;
        AcceptDecision::Accept
    }

    /// The composed-acceptance entry point (see `super::acceptance`):
    /// reserves one unit of `K` capacity and, only on success, hands back
    /// unforgeable proof of that reservation. `AcceptAuthorization`'s field
    /// is private to this module and constructible only here, so a
    /// `GuardPendingIncrementStore` insertion that requires this token
    /// cannot happen without first passing this exact check — the
    /// structural fix for the P4/P8 composition gap (as opposed to a
    /// convention callers must remember to follow).
    ///
    /// Thin wrapper around `try_accept_increment` — `K`'s counter logic
    /// itself is not duplicated, only re-exposed with a proof object.
    /// Returns `Result`, which is already `#[must_use]` in `std`.
    pub fn authorize(&mut self, guard: &GuardId) -> Result<AcceptAuthorization, AcceptDecision> {
        match self.try_accept_increment(guard) {
            AcceptDecision::Accept => Ok(AcceptAuthorization {
                guard: guard.clone(),
            }),
            other => Err(other),
        }
    }

    /// Releases the `K` capacity reserved by `authorize` when the
    /// authorized attempt did not actually result in a stored increment
    /// (e.g. the store rejected it for an unrelated reason — invalid
    /// signature, replayed nullifier, stale version). Those rejections
    /// never add real financial exposure — nothing entered `PENDING` — so
    /// counting them against a legitimate client's `K` window for the rest
    /// of the reconciliation window would be an unjustified, unrecoverable
    /// penalty. Consumes the token so it cannot be released twice.
    ///
    /// If a token is instead simply dropped without ever reaching
    /// `release` or a successful store insertion, capacity stays
    /// permanently consumed — the deliberate fail-closed default: an
    /// accidental non-release only ever makes `K` *stricter* for the rest
    /// of the window, never looser, so it can never widen the MAX_LOSS
    /// bound even if some future call site forgets this step.
    pub fn release(&mut self, token: AcceptAuthorization) {
        if let Some(stream) = self
            .active_streams
            .iter_mut()
            .find(|s| s.guard == token.guard)
        {
            stream.optimistic_count = stream.optimistic_count.saturating_sub(1);
        }
    }

    /// Resets accumulated rebuild exposure and active-stream state at the
    /// earlier of session end or the credential's epoch boundary
    /// (P10-CUMULATIVE decision). This is the single reset call site both
    /// boundaries must invoke — whichever occurs first.
    pub fn reset_window(&mut self) {
        self.rebuild_count = 0;
        self.active_streams.clear();
    }

    /// `MAX_LOSS = (C + R) × K × P` for this window — the tight (not
    /// merely conservative) worst-case optimistic-acceptance exposure
    /// bound, per `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2b.
    pub fn max_loss(&self, denomination: Denomination) -> u64 {
        let c = self.simultaneous_bound_c() as u64;
        let r = self.rebuild_cap_r as u64;
        let k = self.optimistic_window_k as u64;
        (c + r) * k * denomination.0
    }

    /// Resets the window if it has expired per [`window_expired`] — the
    /// single call site production code should use instead of invoking
    /// `reset_window` against ad hoc conditions scattered elsewhere.
    /// Returns whether a reset actually happened.
    pub fn maybe_reset(
        &mut self,
        session_ended: bool,
        current_epoch: u64,
        credential_epoch_boundary: u64,
    ) -> bool {
        if window_expired(session_ended, current_epoch, credential_epoch_boundary) {
            self.reset_window();
            true
        } else {
            false
        }
    }

    /// Full-fidelity snapshot for durable persistence (see
    /// `super::recovery`). Deliberately does **not** include `C`
    /// (`simultaneous_bound_c()`): `C` is derived from `privacy_level` via
    /// `PrivacyLevel::circuit_count()` and must never be stored as an
    /// independent, potentially-drifting value — a restart recomputes it
    /// fresh from the persisted `privacy_level` every time.
    ///
    /// Every other field round-trips exactly, byte-for-byte in effect:
    /// `active_streams` (with each stream's exact `optimistic_count` and
    /// `from_rebuild`) and `rebuild_count` are **not** reset by a restart
    /// — only `reset_window`/`maybe_reset`, driven by an explicit
    /// session-end or epoch-boundary signal, may clear them. Restart is
    /// not itself such a signal: treating "the process restarted" as
    /// equivalent to "the session ended" would let a crash (accidental or
    /// induced) silently replenish `K`/`R` capacity, exactly the
    /// restart-triggered bypass this snapshot exists to prevent.
    pub fn snapshot(&self) -> ConcurrencyStateSnapshot {
        ConcurrencyStateSnapshot {
            credential: self.credential.clone(),
            privacy_level: self.privacy_level,
            optimistic_window_k: self.optimistic_window_k,
            rebuild_cap_r: self.rebuild_cap_r,
            active_streams: self.active_streams.clone(),
            rebuild_count: self.rebuild_count,
        }
    }

    pub fn restore(snapshot: ConcurrencyStateSnapshot) -> Self {
        Self {
            credential: snapshot.credential,
            privacy_level: snapshot.privacy_level,
            optimistic_window_k: snapshot.optimistic_window_k,
            rebuild_cap_r: snapshot.rebuild_cap_r,
            active_streams: snapshot.active_streams,
            rebuild_count: snapshot.rebuild_count,
        }
    }
}

/// Durable snapshot of one credential's [`ConcurrencyState`]. See
/// [`ConcurrencyState::snapshot`] for exactly what is, and is not,
/// included and why.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ConcurrencyStateSnapshot {
    pub credential: ClientCredentialId,
    pub privacy_level: PrivacyLevel,
    pub optimistic_window_k: u32,
    pub rebuild_cap_r: u32,
    pub active_streams: Vec<GuardStreamState>,
    pub rebuild_count: u32,
}

/// `window_end = min(session_end, credential_epoch_boundary)` — the P10
/// reconciliation-window boundary, made explicit and testable rather than
/// left as an implicit convention callers must remember. `session_ended`
/// is the caller's own signal (e.g. V3 daemon session teardown); the
/// epoch comparison is a plain integer check, so this needs no wall
/// clock and stays deterministic under test.
pub fn window_expired(
    session_ended: bool,
    current_epoch: u64,
    credential_epoch_boundary: u64,
) -> bool {
    session_ended || current_epoch >= credential_epoch_boundary
}
