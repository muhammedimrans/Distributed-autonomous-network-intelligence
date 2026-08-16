//! Observability primitives conforming to `OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md`.
//!
//! # Why this module exists
//!
//! Observability wants to correlate events across hops. The protocol exists to prevent
//! exactly that correlation. A log line, metric label or trace span carrying an identifier
//! across a hop boundary reconstructs the predecessor->successor association INV-ROUTE-02
//! forbids a relay from *retaining* — except in a persistent, searchable, seizable form.
//!
//! This module provides the only sanctioned way for relay-side code to record that
//! something happened, under one rule:
//!
//! > **Rule O-1 — identifiers never cross a hop boundary.**
//!
//! Every function here is a *category counter*. None accepts a peer address, a circuit
//! identifier, a packet identifier, or any value derived from packet content. That is
//! enforced by the signatures: the functions take no arguments.
//!
//! Wave 0 scope: counters and accessors only. The structured-logging migration
//! (backlog S-B3) replaces the remaining `println!`/`eprintln!` call sites.

use std::sync::atomic::{AtomicU64, Ordering};

/// Node-local event counters. Aggregate only — no labels, no identifiers.
///
/// Exposed through the metrics endpoint, which binds to loopback only
/// (`OBS-C3`, satisfied by `metrics.rs` and `node_monitor.rs`).
#[derive(Debug, Default)]
pub struct ObsCounters {
    /// A reply arrived from a peer other than the recorded upstream and was relayed
    /// backwards. Formerly logged with `cid`, `from`, `stored_downstream` and `upstream`
    /// in one record (finding D-09) — now a bare count.
    pub backward_relay_replies: AtomicU64,
    /// A packet was discarded. Reason classes are counted separately below so that no
    /// single record ties a reason to a peer.
    pub discards_total: AtomicU64,
    /// Discards attributable to replay detection.
    pub discards_replay: AtomicU64,
    /// Discards attributable to epoch validity.
    pub discards_epoch: AtomicU64,
    /// Discards attributable to authentication failure.
    pub discards_auth: AtomicU64,
    /// Discards attributable to malformed input.
    pub discards_malformed: AtomicU64,
}

static COUNTERS: ObsCounters = ObsCounters {
    backward_relay_replies: AtomicU64::new(0),
    discards_total: AtomicU64::new(0),
    discards_replay: AtomicU64::new(0),
    discards_epoch: AtomicU64::new(0),
    discards_auth: AtomicU64::new(0),
    discards_malformed: AtomicU64::new(0),
};

/// Discard reason classes. Deliberately coarse: a finer taxonomy would begin to
/// distinguish traffic, which is what `OBS-C1` prohibits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardReason {
    Replay,
    Epoch,
    Auth,
    Malformed,
}

/// Record a backward relay reply. Takes no arguments — by construction it cannot
/// record who the reply came from or where it went.
#[inline]
pub fn event_backward_relay_reply() {
    COUNTERS
        .backward_relay_replies
        .fetch_add(1, Ordering::Relaxed);
}

/// Record a discard by reason class. The reason is a closed enum, never a free-text
/// string, so a caller cannot smuggle an identifier into it.
#[inline]
pub fn event_discard(reason: DiscardReason) {
    COUNTERS.discards_total.fetch_add(1, Ordering::Relaxed);
    let c = match reason {
        DiscardReason::Replay => &COUNTERS.discards_replay,
        DiscardReason::Epoch => &COUNTERS.discards_epoch,
        DiscardReason::Auth => &COUNTERS.discards_auth,
        DiscardReason::Malformed => &COUNTERS.discards_malformed,
    };
    c.fetch_add(1, Ordering::Relaxed);
}

/// Snapshot of the counters, for the loopback-bound metrics endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ObsSnapshot {
    pub backward_relay_replies: u64,
    pub discards_total: u64,
    pub discards_replay: u64,
    pub discards_epoch: u64,
    pub discards_auth: u64,
    pub discards_malformed: u64,
}

/// Read the current counter values.
pub fn snapshot() -> ObsSnapshot {
    ObsSnapshot {
        backward_relay_replies: COUNTERS.backward_relay_replies.load(Ordering::Relaxed),
        discards_total: COUNTERS.discards_total.load(Ordering::Relaxed),
        discards_replay: COUNTERS.discards_replay.load(Ordering::Relaxed),
        discards_epoch: COUNTERS.discards_epoch.load(Ordering::Relaxed),
        discards_auth: COUNTERS.discards_auth.load(Ordering::Relaxed),
        discards_malformed: COUNTERS.discards_malformed.load(Ordering::Relaxed),
    }
}

/// Render counters in Prometheus exposition format.
///
/// No metric carries a peer, circuit or destination label — see `OBS-T02`.
pub fn render_prometheus() -> String {
    let s = snapshot();
    let mut out = String::new();
    out.push_str("# HELP zp_backward_relay_replies_total Backward relay replies observed.\n");
    out.push_str("# TYPE zp_backward_relay_replies_total counter\n");
    out.push_str(&format!(
        "zp_backward_relay_replies_total {}\n",
        s.backward_relay_replies
    ));
    out.push_str("# HELP zp_discards_total Packets discarded, all reasons.\n");
    out.push_str("# TYPE zp_discards_total counter\n");
    out.push_str(&format!("zp_discards_total {}\n", s.discards_total));
    for (reason, v) in [
        ("replay", s.discards_replay),
        ("epoch", s.discards_epoch),
        ("auth", s.discards_auth),
        ("malformed", s.discards_malformed),
    ] {
        out.push_str(&format!(
            "zp_discards_by_reason{{reason=\"{}\"}} {}\n",
            reason, v
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The counter API must not accept an identifier. This test documents the
    /// constraint; the real enforcement is the argument-free signature.
    #[test]
    fn backward_relay_event_takes_no_identifier() {
        let before = snapshot().backward_relay_replies;
        event_backward_relay_reply();
        assert_eq!(snapshot().backward_relay_replies, before + 1);
    }

    #[test]
    fn discard_reasons_are_counted_separately() {
        let before = snapshot();
        event_discard(DiscardReason::Replay);
        event_discard(DiscardReason::Auth);
        let after = snapshot();
        assert_eq!(after.discards_total, before.discards_total + 2);
        assert_eq!(after.discards_replay, before.discards_replay + 1);
        assert_eq!(after.discards_auth, before.discards_auth + 1);
    }

    /// OBS-T02: no metric may carry a peer, circuit or destination label.
    #[test]
    fn prometheus_output_carries_no_prohibited_label() {
        event_backward_relay_reply();
        let out = render_prometheus();
        for forbidden in ["peer", "circuit", "cid", "destination", "addr", "upstream"] {
            assert!(
                !out.contains(forbidden),
                "prohibited label `{}` present in metrics output",
                forbidden
            );
        }
    }
}
