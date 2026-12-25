//! Relay health counters, safe by construction.
//!
//! A mixnet exists to prevent correlation, so a log line or metric carrying an identifier would undo
//! it. Rule O-1: nothing here accepts a peer, circuit, address, byte count or free-text argument.
//! Every event is a bare increment, by closed enum at most. `node_monitor` serves the totals.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Why a cell was dropped. Deliberately coarse: a finer taxonomy would start to distinguish traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscardReason {
    Replay,
    Auth,
    Malformed,
}

/// What kind of traffic an exit forwarded. Never where to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitTrafficKind {
    Icmp,
    Tcp,
    Udp,
    Other,
}

macro_rules! counters {
    ($($id:ident = $name:literal, $help:literal;)*) => {
        #[derive(Clone, Copy)]
        #[allow(clippy::enum_variant_names)]
        enum C { $($id),* }
        const META: &[(&str, &str)] = &[$(($name, $help)),*];
        static COUNTS: [AtomicU64; META.len()] = [const { AtomicU64::new(0) }; META.len()];
    };
}

counters! {
    BackwardRelays = "backward_relays", "Cells relayed toward clients";
    ForwardRelays = "forward_relays", "Cells relayed toward exits";
    DiscardReplay = "discards_replay", "Cells dropped as replays";
    DiscardAuth = "discards_auth", "Cells dropped for failed authentication";
    DiscardMalformed = "discards_malformed", "Cells dropped as malformed";
    HandshakeOk = "handshakes_ok", "Completed V3 handshakes";
    HandshakeFailed = "handshakes_failed", "Failed V3 handshakes";
    ExitIcmp = "exit_forwards_icmp", "ICMP packets answered at the exit";
    ExitTcp = "exit_forwards_tcp", "TCP packets forwarded by the exit";
    ExitUdp = "exit_forwards_udp", "UDP packets forwarded by the exit";
    ExitOther = "exit_forwards_other", "Packets of other protocols seen at the exit";
    SendFailed = "transport_send_failures", "Failed sends on the transport socket";
}

#[inline]
fn bump(c: C) {
    COUNTS[c as usize].fetch_add(1, Relaxed);
}

#[inline]
pub fn event_backward_relay_reply() {
    bump(C::BackwardRelays);
}
#[inline]
pub fn event_forward_relay() {
    bump(C::ForwardRelays);
}
#[inline]
pub fn event_discard(reason: DiscardReason) {
    bump(match reason {
        DiscardReason::Replay => C::DiscardReplay,
        DiscardReason::Auth => C::DiscardAuth,
        DiscardReason::Malformed => C::DiscardMalformed,
    });
}
#[inline]
pub fn event_handshake_ok() {
    bump(C::HandshakeOk);
}
#[inline]
pub fn event_handshake_failed() {
    bump(C::HandshakeFailed);
}
#[inline]
pub fn event_exit_forward(kind: ExitTrafficKind) {
    bump(match kind {
        ExitTrafficKind::Icmp => C::ExitIcmp,
        ExitTrafficKind::Tcp => C::ExitTcp,
        ExitTrafficKind::Udp => C::ExitUdp,
        ExitTrafficKind::Other => C::ExitOther,
    });
}
#[inline]
pub fn event_transport_send_failed() {
    bump(C::SendFailed);
}

/// All counters in Prometheus text format.
pub fn render_prometheus() -> String {
    META.iter()
        .zip(&COUNTS)
        .map(|((name, help), v)| {
            format!(
                "# HELP zero_{name} {help}\n# TYPE zero_{name} counter\nzero_{name}_total {}\n",
                v.load(Relaxed)
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lower bound, because other tests in this process bump the same counters.
    fn value(name: &str) -> u64 {
        let line = format!("zero_{name}_total ");
        render_prometheus()
            .lines()
            .find_map(|l| l.strip_prefix(&line).map(|v| v.parse().unwrap()))
            .unwrap_or_else(|| panic!("no counter {name}"))
    }

    #[test]
    fn every_event_moves_its_own_counter() {
        use DiscardReason as D;
        use ExitTrafficKind as E;
        let events: [(&str, fn()); 12] = [
            ("backward_relays", event_backward_relay_reply),
            ("forward_relays", event_forward_relay),
            ("discards_replay", || event_discard(D::Replay)),
            ("discards_auth", || event_discard(D::Auth)),
            ("discards_malformed", || event_discard(D::Malformed)),
            ("handshakes_ok", event_handshake_ok),
            ("handshakes_failed", event_handshake_failed),
            ("exit_forwards_icmp", || event_exit_forward(E::Icmp)),
            ("exit_forwards_tcp", || event_exit_forward(E::Tcp)),
            ("exit_forwards_udp", || event_exit_forward(E::Udp)),
            ("exit_forwards_other", || event_exit_forward(E::Other)),
            ("transport_send_failures", event_transport_send_failed),
        ];
        assert_eq!(
            events.len(),
            META.len(),
            "every counter must be covered here"
        );
        for (name, event) in events {
            let before = value(name);
            event();
            assert!(value(name) > before, "{name} did not move");
        }
    }

    /// OBS-T02: no metric may carry a label, so none can carry an identifier.
    #[test]
    fn output_has_no_labels() {
        assert!(!render_prometheus().contains('{'));
    }
}
