//! P2 — hybrid time-or-byte increment. Whichever threshold fires first
//! closes exactly one increment, at the same denomination regardless of
//! trigger. Both caps are mandatory
//! (`PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2, P2): a byte-only cap
//! leaves connect-time unbounded (Guard resource exhaustion); a time-only
//! cap leaves volume-per-price unbounded for a high-volume client.
//!
//! The byte counter here is transient, per-increment, per-Guard-stream
//! state. It is never logged and never exported to metrics — CLAUDE.md's
//! forbidden-telemetry list names per-circuit byte counts explicitly, and
//! this type has no `Display`/`Serialize`/logging integration by design so
//! there is no accidental call site that could leak it.

use super::denomination::Denomination;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncrementThresholds {
    pub time_cap: Duration,
    pub byte_cap: u64,
}

impl IncrementThresholds {
    /// DEVELOPMENT/TEST VALUES ONLY — not P2's testnet-measured production
    /// thresholds (`PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2, P2).
    pub const DEV_TEST_ONLY: IncrementThresholds = IncrementThresholds {
        time_cap: Duration::from_secs(60),
        byte_cap: 1_000_000,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseTrigger {
    Time,
    Bytes,
    /// Both thresholds crossed in the same evaluation — closes exactly
    /// once, never double-consumed.
    Simultaneous,
}

#[derive(Debug, Clone, Copy)]
pub struct ClosedIncrement {
    pub value: Denomination,
    pub trigger: CloseTrigger,
}

/// Transient per-(circuit, Guard-stream) tracker. Not `Serialize` on
/// purpose — this state must never be persisted or transmitted, only
/// evaluated locally and reset on closure.
#[derive(Debug)]
pub struct IncrementTracker {
    thresholds: IncrementThresholds,
    bytes_since_open: u64,
    opened_at: Instant,
}

impl IncrementTracker {
    pub fn open(thresholds: IncrementThresholds) -> Self {
        Self {
            thresholds,
            bytes_since_open: 0,
            opened_at: Instant::now(),
        }
    }

    /// Records bytes exchanged with the bound Guard on this stream since
    /// the increment opened. Internal counter only — see module docs.
    pub fn record_bytes(&mut self, n: u64) {
        self.bytes_since_open = self.bytes_since_open.saturating_add(n);
    }

    #[cfg(test)]
    pub(crate) fn force_elapsed_for_test(&mut self, d: Duration) {
        self.opened_at = Instant::now()
            .checked_sub(d)
            .unwrap_or(self.opened_at);
    }

    /// Evaluates both thresholds now. `value` is always the single network
    /// denomination — the caller passes it in, but it is never varied by
    /// which trigger fired (P2 requirement: same value regardless of
    /// trigger). On closure the tracker resets itself so the byte counter
    /// never survives a boundary.
    pub fn try_close(&mut self, value: Denomination) -> Option<ClosedIncrement> {
        let time_fired = self.opened_at.elapsed() >= self.thresholds.time_cap;
        let bytes_fired = self.bytes_since_open >= self.thresholds.byte_cap;
        let trigger = match (time_fired, bytes_fired) {
            (true, true) => CloseTrigger::Simultaneous,
            (true, false) => CloseTrigger::Time,
            (false, true) => CloseTrigger::Bytes,
            (false, false) => return None,
        };
        self.bytes_since_open = 0;
        self.opened_at = Instant::now();
        Some(ClosedIncrement { value, trigger })
    }
}
