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

    // SEC-DOWNGRADE-02 (privacy log leakage remediation): the fields below extend
    // Rule O-1 to the handshake/relay/exit call sites the independent audit found
    // logging peer/circuit/destination identifiers via println!/eprintln!. Every
    // new field here is incremented only from an argument-free or closed-enum
    // event function — see the functions below.
    /// A forward-direction relay/reply was sent. Forward-direction counterpart to
    /// `backward_relay_replies`.
    pub forward_relays: AtomicU64,
    /// Handshakes completed successfully, by protocol generation.
    pub handshake_ok_v3: AtomicU64,
    pub handshake_ok_classical: AtomicU64,
    pub handshake_ok_classical_with_cid: AtomicU64,
    pub handshake_ok_pq: AtomicU64,
    pub handshake_ok_pq_auth: AtomicU64,
    /// Handshakes that failed, by protocol generation.
    pub handshake_failed_v3: AtomicU64,
    pub handshake_failed_classical: AtomicU64,
    pub handshake_failed_classical_with_cid: AtomicU64,
    pub handshake_failed_pq: AtomicU64,
    pub handshake_failed_pq_auth: AtomicU64,
    /// Session/route lookup misses, total and by kind.
    pub session_misses_total: AtomicU64,
    pub session_misses_cell: AtomicU64,
    pub session_misses_relay: AtomicU64,
    pub session_misses_sphinx_reply: AtomicU64,
    /// A forwarding route/circuit-table entry was installed.
    pub routes_installed: AtomicU64,
    /// Exit-hop traffic forwarded, total and by kind. Never the destination itself.
    pub exit_forwards_total: AtomicU64,
    pub exit_forwards_icmp: AtomicU64,
    pub exit_forwards_tcp: AtomicU64,
    pub exit_forwards_udp: AtomicU64,
    pub exit_forwards_other: AtomicU64,
    /// A send on the underlying transport socket failed.
    pub transport_send_failures: AtomicU64,
    /// A packet was received on the client's inbound circuit-polling loop.
    pub inbound_polls_received: AtomicU64,
    /// An IP packet crossed a TUN/circuit hop boundary (either direction), by
    /// protocol only. Formerly logged with source IP, destination IP and byte
    /// count in one record (`ip_pkt::log_ip_packet`) — now a bare count.
    pub ip_hop_packets_total: AtomicU64,
    pub ip_hop_packets_icmp: AtomicU64,
    pub ip_hop_packets_tcp: AtomicU64,
    pub ip_hop_packets_udp: AtomicU64,

    // Hidden-service security hardening: `hs_relay::dispatch_hs_message`'s
    // IntroduceRegister arm formerly logged the circuit ID (and a service-pubkey
    // prefix) in one eprintln! record — a `circuit IDs` violation per CLAUDE.md's
    // forbidden-telemetry list. Replaced with a bare count, same pattern as the
    // SEC-DOWNGRADE-02 fields above.
    /// A hidden-service IntroduceRegister was processed. Takes no arguments —
    /// cannot record the circuit ID or service key that registered.
    pub hs_intro_registrations: AtomicU64,
    /// An unexpected (non-Introduce1) `HsMessage` arrived on an intro
    /// circuit. Formerly Debug-printed the entire message — including a
    /// rendezvous cookie and auth tag for some variants — in one record.
    /// Takes no arguments.
    pub hs_unexpected_intro_messages: AtomicU64,
}

static COUNTERS: ObsCounters = ObsCounters {
    backward_relay_replies: AtomicU64::new(0),
    discards_total: AtomicU64::new(0),
    discards_replay: AtomicU64::new(0),
    discards_epoch: AtomicU64::new(0),
    discards_auth: AtomicU64::new(0),
    discards_malformed: AtomicU64::new(0),
    forward_relays: AtomicU64::new(0),
    handshake_ok_v3: AtomicU64::new(0),
    handshake_ok_classical: AtomicU64::new(0),
    handshake_ok_classical_with_cid: AtomicU64::new(0),
    handshake_ok_pq: AtomicU64::new(0),
    handshake_ok_pq_auth: AtomicU64::new(0),
    handshake_failed_v3: AtomicU64::new(0),
    handshake_failed_classical: AtomicU64::new(0),
    handshake_failed_classical_with_cid: AtomicU64::new(0),
    handshake_failed_pq: AtomicU64::new(0),
    handshake_failed_pq_auth: AtomicU64::new(0),
    session_misses_total: AtomicU64::new(0),
    session_misses_cell: AtomicU64::new(0),
    session_misses_relay: AtomicU64::new(0),
    session_misses_sphinx_reply: AtomicU64::new(0),
    routes_installed: AtomicU64::new(0),
    exit_forwards_total: AtomicU64::new(0),
    exit_forwards_icmp: AtomicU64::new(0),
    exit_forwards_tcp: AtomicU64::new(0),
    exit_forwards_udp: AtomicU64::new(0),
    exit_forwards_other: AtomicU64::new(0),
    transport_send_failures: AtomicU64::new(0),
    inbound_polls_received: AtomicU64::new(0),
    ip_hop_packets_total: AtomicU64::new(0),
    ip_hop_packets_icmp: AtomicU64::new(0),
    ip_hop_packets_tcp: AtomicU64::new(0),
    ip_hop_packets_udp: AtomicU64::new(0),
    hs_intro_registrations: AtomicU64::new(0),
    hs_unexpected_intro_messages: AtomicU64::new(0),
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

/// Handshake message classes. Coarse by design (mirrors `DiscardReason`) — this
/// distinguishes *protocol generation*, not individual peers or circuits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeKind {
    /// V3 WireCell CREATE (spec/handshake.md).
    V3,
    /// Legacy classical (`MSG_HANDSHAKE`, 0x01).
    Classical,
    /// Legacy classical with circuit-id hint (`MSG_HANDSHAKE_WITH_CID`, 0x04).
    ClassicalWithCid,
    /// Legacy PQ hybrid, unauthenticated (`MSG_HANDSHAKE_PQ`, 0x30).
    Pq,
    /// Legacy PQ hybrid, authenticated (`MSG_HANDSHAKE_PQ_AUTH`, 0x31).
    PqAuth,
}

/// Session/route lookup-miss classes. Coarse by design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMissKind {
    /// No session for an inbound `MSG_CELL`.
    Cell,
    /// No session for an inbound `MSG_RELAY`.
    Relay,
    /// No sphinx_route for an inbound `MSG_SPHINX_REPLY`.
    SphinxReply,
}

/// Exit-hop traffic classes. Coarse by design — never the destination itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitTrafficKind {
    Icmp,
    Tcp,
    Udp,
    Other,
}

/// IP-hop traffic classes. Coarse by design — never the source or destination
/// address, and never the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpHopTrafficKind {
    Icmp,
    Tcp,
    Udp,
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

/// Record a forward-direction relay/reply send. Forward-direction counterpart to
/// `event_backward_relay_reply`. Takes no arguments — cannot record source or
/// destination.
#[inline]
pub fn event_forward_relay() {
    COUNTERS.forward_relays.fetch_add(1, Ordering::Relaxed);
}

/// Record a successful handshake, by protocol generation only. Cannot record which
/// peer, on which circuit.
#[inline]
pub fn event_handshake_ok(kind: HandshakeKind) {
    let c = match kind {
        HandshakeKind::V3 => &COUNTERS.handshake_ok_v3,
        HandshakeKind::Classical => &COUNTERS.handshake_ok_classical,
        HandshakeKind::ClassicalWithCid => &COUNTERS.handshake_ok_classical_with_cid,
        HandshakeKind::Pq => &COUNTERS.handshake_ok_pq,
        HandshakeKind::PqAuth => &COUNTERS.handshake_ok_pq_auth,
    };
    c.fetch_add(1, Ordering::Relaxed);
}

/// Record a failed handshake, by protocol generation only.
#[inline]
pub fn event_handshake_failed(kind: HandshakeKind) {
    let c = match kind {
        HandshakeKind::V3 => &COUNTERS.handshake_failed_v3,
        HandshakeKind::Classical => &COUNTERS.handshake_failed_classical,
        HandshakeKind::ClassicalWithCid => &COUNTERS.handshake_failed_classical_with_cid,
        HandshakeKind::Pq => &COUNTERS.handshake_failed_pq,
        HandshakeKind::PqAuth => &COUNTERS.handshake_failed_pq_auth,
    };
    c.fetch_add(1, Ordering::Relaxed);
}

/// Record a session/route lookup miss, by kind only — never the peer or circuit
/// that was missing.
#[inline]
pub fn event_session_miss(kind: SessionMissKind) {
    COUNTERS
        .session_misses_total
        .fetch_add(1, Ordering::Relaxed);
    let c = match kind {
        SessionMissKind::Cell => &COUNTERS.session_misses_cell,
        SessionMissKind::Relay => &COUNTERS.session_misses_relay,
        SessionMissKind::SphinxReply => &COUNTERS.session_misses_sphinx_reply,
    };
    c.fetch_add(1, Ordering::Relaxed);
}

/// Record that a forwarding route/circuit-table entry was installed. Takes no
/// arguments — cannot record the source or destination that were correlated.
#[inline]
pub fn event_route_installed() {
    COUNTERS.routes_installed.fetch_add(1, Ordering::Relaxed);
}

/// Record exit-hop traffic forwarded, by transport-protocol kind only — never the
/// destination address or the payload.
#[inline]
pub fn event_exit_forward(kind: ExitTrafficKind) {
    COUNTERS.exit_forwards_total.fetch_add(1, Ordering::Relaxed);
    let c = match kind {
        ExitTrafficKind::Icmp => &COUNTERS.exit_forwards_icmp,
        ExitTrafficKind::Tcp => &COUNTERS.exit_forwards_tcp,
        ExitTrafficKind::Udp => &COUNTERS.exit_forwards_udp,
        ExitTrafficKind::Other => &COUNTERS.exit_forwards_other,
    };
    c.fetch_add(1, Ordering::Relaxed);
}

/// Record a failed send on the underlying transport socket. Takes no arguments —
/// cannot record the destination that was being sent to.
#[inline]
pub fn event_transport_send_failed() {
    COUNTERS
        .transport_send_failures
        .fetch_add(1, Ordering::Relaxed);
}

/// Record that a packet was received on the client's inbound circuit-polling loop.
/// Takes no arguments — cannot record the peer, the byte count, or any payload byte.
#[inline]
pub fn event_inbound_poll_received() {
    COUNTERS
        .inbound_polls_received
        .fetch_add(1, Ordering::Relaxed);
}

/// Record an IP packet crossing a TUN/circuit hop boundary, by transport
/// protocol only — never the source address, destination address, or byte
/// count of an individual packet.
#[inline]
pub fn event_ip_hop_packet(kind: IpHopTrafficKind) {
    COUNTERS
        .ip_hop_packets_total
        .fetch_add(1, Ordering::Relaxed);
    let c = match kind {
        IpHopTrafficKind::Icmp => &COUNTERS.ip_hop_packets_icmp,
        IpHopTrafficKind::Tcp => &COUNTERS.ip_hop_packets_tcp,
        IpHopTrafficKind::Udp => &COUNTERS.ip_hop_packets_udp,
    };
    c.fetch_add(1, Ordering::Relaxed);
}

/// Record a hidden-service IntroduceRegister. Takes no arguments — by
/// construction it cannot record which circuit or service key registered.
#[inline]
pub fn event_hs_intro_register() {
    COUNTERS
        .hs_intro_registrations
        .fetch_add(1, Ordering::Relaxed);
}

/// Record an unexpected (non-Introduce1) `HsMessage` arriving on an intro
/// circuit. Takes no arguments — cannot record the message's contents.
#[inline]
pub fn event_hs_unexpected_intro_message() {
    COUNTERS
        .hs_unexpected_intro_messages
        .fetch_add(1, Ordering::Relaxed);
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
    pub forward_relays: u64,
    pub handshake_ok_v3: u64,
    pub handshake_ok_classical: u64,
    pub handshake_ok_classical_with_cid: u64,
    pub handshake_ok_pq: u64,
    pub handshake_ok_pq_auth: u64,
    pub handshake_failed_v3: u64,
    pub handshake_failed_classical: u64,
    pub handshake_failed_classical_with_cid: u64,
    pub handshake_failed_pq: u64,
    pub handshake_failed_pq_auth: u64,
    pub session_misses_total: u64,
    pub session_misses_cell: u64,
    pub session_misses_relay: u64,
    pub session_misses_sphinx_reply: u64,
    pub routes_installed: u64,
    pub exit_forwards_total: u64,
    pub exit_forwards_icmp: u64,
    pub exit_forwards_tcp: u64,
    pub exit_forwards_udp: u64,
    pub exit_forwards_other: u64,
    pub transport_send_failures: u64,
    pub inbound_polls_received: u64,
    pub ip_hop_packets_total: u64,
    pub ip_hop_packets_icmp: u64,
    pub ip_hop_packets_tcp: u64,
    pub ip_hop_packets_udp: u64,
    pub hs_intro_registrations: u64,
    pub hs_unexpected_intro_messages: u64,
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
        forward_relays: COUNTERS.forward_relays.load(Ordering::Relaxed),
        handshake_ok_v3: COUNTERS.handshake_ok_v3.load(Ordering::Relaxed),
        handshake_ok_classical: COUNTERS.handshake_ok_classical.load(Ordering::Relaxed),
        handshake_ok_classical_with_cid: COUNTERS
            .handshake_ok_classical_with_cid
            .load(Ordering::Relaxed),
        handshake_ok_pq: COUNTERS.handshake_ok_pq.load(Ordering::Relaxed),
        handshake_ok_pq_auth: COUNTERS.handshake_ok_pq_auth.load(Ordering::Relaxed),
        handshake_failed_v3: COUNTERS.handshake_failed_v3.load(Ordering::Relaxed),
        handshake_failed_classical: COUNTERS.handshake_failed_classical.load(Ordering::Relaxed),
        handshake_failed_classical_with_cid: COUNTERS
            .handshake_failed_classical_with_cid
            .load(Ordering::Relaxed),
        handshake_failed_pq: COUNTERS.handshake_failed_pq.load(Ordering::Relaxed),
        handshake_failed_pq_auth: COUNTERS.handshake_failed_pq_auth.load(Ordering::Relaxed),
        session_misses_total: COUNTERS.session_misses_total.load(Ordering::Relaxed),
        session_misses_cell: COUNTERS.session_misses_cell.load(Ordering::Relaxed),
        session_misses_relay: COUNTERS.session_misses_relay.load(Ordering::Relaxed),
        session_misses_sphinx_reply: COUNTERS.session_misses_sphinx_reply.load(Ordering::Relaxed),
        routes_installed: COUNTERS.routes_installed.load(Ordering::Relaxed),
        exit_forwards_total: COUNTERS.exit_forwards_total.load(Ordering::Relaxed),
        exit_forwards_icmp: COUNTERS.exit_forwards_icmp.load(Ordering::Relaxed),
        exit_forwards_tcp: COUNTERS.exit_forwards_tcp.load(Ordering::Relaxed),
        exit_forwards_udp: COUNTERS.exit_forwards_udp.load(Ordering::Relaxed),
        exit_forwards_other: COUNTERS.exit_forwards_other.load(Ordering::Relaxed),
        transport_send_failures: COUNTERS.transport_send_failures.load(Ordering::Relaxed),
        inbound_polls_received: COUNTERS.inbound_polls_received.load(Ordering::Relaxed),
        ip_hop_packets_total: COUNTERS.ip_hop_packets_total.load(Ordering::Relaxed),
        ip_hop_packets_icmp: COUNTERS.ip_hop_packets_icmp.load(Ordering::Relaxed),
        ip_hop_packets_tcp: COUNTERS.ip_hop_packets_tcp.load(Ordering::Relaxed),
        ip_hop_packets_udp: COUNTERS.ip_hop_packets_udp.load(Ordering::Relaxed),
        hs_intro_registrations: COUNTERS.hs_intro_registrations.load(Ordering::Relaxed),
        hs_unexpected_intro_messages: COUNTERS
            .hs_unexpected_intro_messages
            .load(Ordering::Relaxed),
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
    out.push_str("# HELP zp_forward_relays_total Forward-direction relays/replies sent.\n");
    out.push_str("# TYPE zp_forward_relays_total counter\n");
    out.push_str(&format!("zp_forward_relays_total {}\n", s.forward_relays));
    out.push_str("# HELP zp_handshakes_ok_total Successful handshakes by protocol generation.\n");
    out.push_str("# TYPE zp_handshakes_ok_total counter\n");
    for (kind, v) in [
        ("v3", s.handshake_ok_v3),
        ("classical", s.handshake_ok_classical),
        ("classical_hinted", s.handshake_ok_classical_with_cid),
        ("pq", s.handshake_ok_pq),
        ("pq_auth", s.handshake_ok_pq_auth),
    ] {
        out.push_str(&format!(
            "zp_handshakes_ok_total{{kind=\"{}\"}} {}\n",
            kind, v
        ));
    }
    out.push_str("# HELP zp_handshakes_failed_total Failed handshakes by protocol generation.\n");
    out.push_str("# TYPE zp_handshakes_failed_total counter\n");
    for (kind, v) in [
        ("v3", s.handshake_failed_v3),
        ("classical", s.handshake_failed_classical),
        ("classical_hinted", s.handshake_failed_classical_with_cid),
        ("pq", s.handshake_failed_pq),
        ("pq_auth", s.handshake_failed_pq_auth),
    ] {
        out.push_str(&format!(
            "zp_handshakes_failed_total{{kind=\"{}\"}} {}\n",
            kind, v
        ));
    }
    out.push_str("# HELP zp_session_misses_total Session/route lookup misses, all kinds.\n");
    out.push_str("# TYPE zp_session_misses_total counter\n");
    out.push_str(&format!(
        "zp_session_misses_total {}\n",
        s.session_misses_total
    ));
    for (kind, v) in [
        ("cell", s.session_misses_cell),
        ("relay", s.session_misses_relay),
        ("sphinx_reply", s.session_misses_sphinx_reply),
    ] {
        out.push_str(&format!(
            "zp_session_misses_by_kind{{kind=\"{}\"}} {}\n",
            kind, v
        ));
    }
    out.push_str("# HELP zp_routes_installed_total Forwarding route table entries installed.\n");
    out.push_str("# TYPE zp_routes_installed_total counter\n");
    out.push_str(&format!(
        "zp_routes_installed_total {}\n",
        s.routes_installed
    ));
    out.push_str("# HELP zp_exit_forwards_total Exit-hop traffic forwarded, all kinds.\n");
    out.push_str("# TYPE zp_exit_forwards_total counter\n");
    out.push_str(&format!(
        "zp_exit_forwards_total {}\n",
        s.exit_forwards_total
    ));
    for (kind, v) in [
        ("icmp", s.exit_forwards_icmp),
        ("tcp", s.exit_forwards_tcp),
        ("udp", s.exit_forwards_udp),
        ("other", s.exit_forwards_other),
    ] {
        out.push_str(&format!(
            "zp_exit_forwards_by_kind{{kind=\"{}\"}} {}\n",
            kind, v
        ));
    }
    out.push_str("# HELP zp_transport_send_failures_total Failed sends on the transport socket.\n");
    out.push_str("# TYPE zp_transport_send_failures_total counter\n");
    out.push_str(&format!(
        "zp_transport_send_failures_total {}\n",
        s.transport_send_failures
    ));
    out.push_str("# HELP zp_inbound_polls_received_total Packets received on the client inbound poll loop.\n");
    out.push_str("# TYPE zp_inbound_polls_received_total counter\n");
    out.push_str(&format!(
        "zp_inbound_polls_received_total {}\n",
        s.inbound_polls_received
    ));
    out.push_str(
        "# HELP zp_ip_hop_packets_total IP packets crossing a TUN/relay hop, all kinds.\n",
    );
    out.push_str("# TYPE zp_ip_hop_packets_total counter\n");
    out.push_str(&format!(
        "zp_ip_hop_packets_total {}\n",
        s.ip_hop_packets_total
    ));
    for (kind, v) in [
        ("icmp", s.ip_hop_packets_icmp),
        ("tcp", s.ip_hop_packets_tcp),
        ("udp", s.ip_hop_packets_udp),
    ] {
        out.push_str(&format!(
            "zp_ip_hop_packets_by_kind{{kind=\"{}\"}} {}\n",
            kind, v
        ));
    }
    out.push_str("# HELP zp_hs_intro_registrations_total Hidden-service IntroduceRegister messages processed.\n");
    out.push_str("# TYPE zp_hs_intro_registrations_total counter\n");
    out.push_str(&format!(
        "zp_hs_intro_registrations_total {}\n",
        s.hs_intro_registrations
    ));
    out.push_str("# HELP zp_hs_unexpected_intro_messages_total Unexpected (non-Introduce1) HsMessages received during intro polling.\n");
    out.push_str("# TYPE zp_hs_unexpected_intro_messages_total counter\n");
    out.push_str(&format!(
        "zp_hs_unexpected_intro_messages_total {}\n",
        s.hs_unexpected_intro_messages
    ));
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
        event_forward_relay();
        event_handshake_ok(HandshakeKind::PqAuth);
        event_handshake_failed(HandshakeKind::V3);
        event_session_miss(SessionMissKind::Relay);
        event_route_installed();
        event_exit_forward(ExitTrafficKind::Tcp);
        event_transport_send_failed();
        event_inbound_poll_received();
        event_ip_hop_packet(IpHopTrafficKind::Tcp);
        let out = render_prometheus();
        for forbidden in ["peer", "circuit", "cid", "destination", "addr", "upstream"] {
            assert!(
                !out.contains(forbidden),
                "prohibited label `{}` present in metrics output",
                forbidden
            );
        }
    }

    // ── SEC-DOWNGRADE-02 (privacy log leakage remediation) ──────────────────

    #[test]
    fn forward_relay_event_takes_no_identifier() {
        let before = snapshot().forward_relays;
        event_forward_relay();
        assert_eq!(snapshot().forward_relays, before + 1);
    }

    #[test]
    fn handshake_outcomes_are_counted_separately_by_kind() {
        let before = snapshot();
        event_handshake_ok(HandshakeKind::V3);
        event_handshake_ok(HandshakeKind::PqAuth);
        event_handshake_failed(HandshakeKind::Classical);
        let after = snapshot();
        assert_eq!(after.handshake_ok_v3, before.handshake_ok_v3 + 1);
        assert_eq!(after.handshake_ok_pq_auth, before.handshake_ok_pq_auth + 1);
        assert_eq!(
            after.handshake_failed_classical,
            before.handshake_failed_classical + 1
        );
        // Kinds not touched must not move.
        assert_eq!(after.handshake_ok_classical, before.handshake_ok_classical);
        assert_eq!(after.handshake_failed_v3, before.handshake_failed_v3);
    }

    #[test]
    fn session_miss_events_are_counted_by_kind_and_total() {
        let before = snapshot();
        event_session_miss(SessionMissKind::Cell);
        event_session_miss(SessionMissKind::Relay);
        event_session_miss(SessionMissKind::Relay);
        let after = snapshot();
        assert_eq!(after.session_misses_total, before.session_misses_total + 3);
        assert_eq!(after.session_misses_cell, before.session_misses_cell + 1);
        assert_eq!(after.session_misses_relay, before.session_misses_relay + 2);
    }

    #[test]
    fn route_installed_event_takes_no_identifier() {
        let before = snapshot().routes_installed;
        event_route_installed();
        assert_eq!(snapshot().routes_installed, before + 1);
    }

    #[test]
    fn exit_forward_events_are_counted_by_kind_and_total() {
        let before = snapshot();
        event_exit_forward(ExitTrafficKind::Icmp);
        event_exit_forward(ExitTrafficKind::Tcp);
        let after = snapshot();
        assert_eq!(after.exit_forwards_total, before.exit_forwards_total + 2);
        assert_eq!(after.exit_forwards_icmp, before.exit_forwards_icmp + 1);
        assert_eq!(after.exit_forwards_tcp, before.exit_forwards_tcp + 1);
    }

    #[test]
    fn transport_send_failure_event_takes_no_identifier() {
        let before = snapshot().transport_send_failures;
        event_transport_send_failed();
        assert_eq!(snapshot().transport_send_failures, before + 1);
    }

    #[test]
    fn inbound_poll_received_event_takes_no_identifier() {
        let before = snapshot().inbound_polls_received;
        event_inbound_poll_received();
        assert_eq!(snapshot().inbound_polls_received, before + 1);
    }

    #[test]
    fn ip_hop_packet_events_are_counted_by_kind_and_total() {
        let before = snapshot();
        event_ip_hop_packet(IpHopTrafficKind::Icmp);
        event_ip_hop_packet(IpHopTrafficKind::Tcp);
        event_ip_hop_packet(IpHopTrafficKind::Tcp);
        let after = snapshot();
        assert_eq!(after.ip_hop_packets_total, before.ip_hop_packets_total + 3);
        assert_eq!(after.ip_hop_packets_icmp, before.ip_hop_packets_icmp + 1);
        assert_eq!(after.ip_hop_packets_tcp, before.ip_hop_packets_tcp + 2);
    }
}
