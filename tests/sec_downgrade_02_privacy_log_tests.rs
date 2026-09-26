//! SEC-DOWNGRADE-02 — regression tests for the privacy/operational log leakage
//! remediation.
//!
//! Covers the remediation documented in
//! `docs/migration/CRITICAL_PRIVACY_LOG_REMEDIATION_REPORT.md`: production logging in
//! `src/node_loop.rs`, `src/daemon.rs`, `src/forwarder.rs`, `src/reply.rs`,
//! `src/hs_relay.rs` and `src/ip_pkt.rs` no longer interpolates a peer address, circuit
//! identifier, destination address, sequence number or raw payload byte — those call
//! sites now increment an argument-free counter/closed-enum event in `src/obs.rs`
//! instead (Rule O-1).
//!
//! # Methodology
//!
//! Same split as `tests/sec_downgrade_01_handshake_tests.rs`: `src/node_loop.rs`,
//! `src/daemon.rs`, `src/forwarder.rs`, `src/reply.rs` and `src/hs_relay.rs` are
//! declared only in `src/main.rs` (the `zero` binary crate root), not `src/lib.rs`, so
//! their functions are unreachable from an ordinary `tests/*.rs` integration test,
//! which links only against the `zero_protocol` **library** crate. Those sites are
//! covered here by structural (source-text) assertions, following the same
//! already-established, self-justified methodology `tests/regression_anchors.rs` uses.
//!
//! `src/obs.rs` (Test 9) and the standalone CI script (Test 10) do not have this
//! restriction and are exercised for real: `obs` is `pub mod obs;` in `src/lib.rs`,
//! and the CI script is a real subprocess run against real fixture files.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_src(name: &str) -> String {
    let p = crate_root().join("src").join(name);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("cannot read {}: {}", p.display(), e))
}

/// Mirrors `scripts/check_privacy_log_fields.sh`'s regex
/// (`\b(from|peer|dest|dst|cid|circuit_id|upstream|downstream)=\{`) without depending
/// on the `regex` crate: for each candidate label, require a `=` then `{` immediately
/// after, and a non-identifier byte (or start-of-file) immediately before the label so
/// that "cidx=", "reply_dest=" and "srtt=" don't false-positive.
fn forbidden_field_hits(src: &str) -> Vec<String> {
    const LABELS: &[&str] = &[
        "from",
        "peer",
        "dest",
        "dst",
        "cid",
        "circuit_id",
        "upstream",
        "downstream",
    ];
    let bytes = src.as_bytes();
    let mut hits = Vec::new();
    for label in LABELS {
        let needle = format!("{label}={{");
        let mut start = 0;
        while let Some(rel) = src[start..].find(&needle) {
            let idx = start + rel;
            let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
            if left_ok {
                hits.push(needle.clone());
            }
            start = idx + needle.len();
        }
    }
    hits
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests 1-4: general properties, checked across every touched production file.
// ─────────────────────────────────────────────────────────────────────────────

/// Test 1 — no production log path in any of the touched relay/daemon files emits a
/// peer identifier and a circuit identifier together (or at all, as bare format
/// fields — see `forbidden_field_hits`).
#[test]
fn no_production_log_emits_peer_ip_and_circuit_id() {
    for file in [
        "node_loop.rs",
        "daemon.rs",
        "forwarder.rs",
        "reply.rs",
        "hs_relay.rs",
    ] {
        let src = read_src(file);
        let hits = forbidden_field_hits(&src);
        assert!(
            hits.is_empty(),
            "src/{file} still has forbidden identifier field(s) in log text: {hits:?}"
        );
    }
}

/// Test 2 — no production log path emits source and destination together.
/// `ip_pkt::log_ip_packet` was the shared root cause (six call sites across
/// `daemon.rs` alone): it used to `println!` `src_ip`/`dst_ip` on every TUN/circuit
/// hop. It must no longer format either.
#[test]
fn no_production_log_emits_source_and_destination_together() {
    let src = read_src("ip_pkt.rs");
    let fn_start = src
        .find("pub fn log_ip_packet")
        .expect("log_ip_packet must still exist");
    let body = &src[fn_start..];
    let fn_end = body.find("\n}\n").map(|i| i + 3).unwrap_or(body.len());
    let body = &body[..fn_end];
    assert!(
        !body.contains("println!") && !body.contains("eprintln!"),
        "log_ip_packet must no longer print anything directly — got:\n{body}"
    );
    assert!(
        !body.contains("src_ip(") && !body.contains("src, dst") && !body.contains("dst_ip("),
        "log_ip_packet must no longer read/format the packet's source or destination \
         address — got:\n{body}"
    );
    assert!(
        body.contains("event_ip_hop_packet"),
        "log_ip_packet should route through the argument-free obs counter — got:\n{body}"
    );
}

/// Test 3 — no production log path emits a peer identifier together with a
/// per-circuit/per-packet byte count. The clearest historical instance was
/// `daemon.rs`'s inbound poll loop (`... received {} bytes from {} ...`).
#[test]
fn no_production_log_emits_peer_ip_and_byte_count() {
    let daemon = read_src("daemon.rs");
    assert!(
        !daemon.contains("received {} bytes from {}"),
        "daemon.rs must not log byte count together with the peer address"
    );
    assert!(
        daemon.contains("event_inbound_poll_received"),
        "daemon.rs's inbound poll loop should record the argument-free \
         event_inbound_poll_received counter instead"
    );
}

/// Test 4 — no production log path emits a raw packet payload. Two historical
/// instances converted the full IP packet to a lossy UTF-8 string and printed it with
/// `{:?}`: `node_loop.rs`'s Sphinx EXIT handler and `hs_relay.rs`'s exit handler for
/// non-IPv4 payloads. A third (`reply.rs::forward`) printed the first raw payload byte
/// on every single forwarded packet.
///
/// Note: `node_loop.rs` still calls `String::from_utf8_lossy` in its local key-file
/// loaders (this node's own on-disk signing/kx/ML-KEM keys, never logged or derived
/// from network input) — the assertion below targets the specific removed leak
/// patterns rather than banning `from_utf8_lossy` outright.
#[test]
fn no_production_log_emits_raw_packet_payload() {
    let node_loop = read_src("node_loop.rs");
    assert!(
        !node_loop.contains("bytes: {:?}"),
        "node_loop.rs must not dump an exit packet's payload via {{:?}} debug formatting"
    );
    let hs = read_src("hs_relay.rs");
    assert!(
        !hs.contains("(non-IPv4): {:?}"),
        "hs_relay.rs must not dump a non-IPv4 exit payload via {{:?}} debug formatting"
    );
    let reply = read_src("reply.rs");
    assert!(
        !reply.contains("data.first()") && !reply.contains("TRACE][forward]"),
        "reply.rs::forward must not log the first payload byte of every forwarded packet"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests 5-8: the specific named call sites from the remediation task.
// ─────────────────────────────────────────────────────────────────────────────

/// Test 5 — V3 data-cell replay rejection no longer logs the peer IP (it never logged
/// the peer IP directly, but the discard path is asserted end-to-end: the replay
/// branch must route through the argument-free `DiscardReason::Replay` counter, not a
/// `println!`/`eprintln!` naming the peer).
#[test]
fn v3_replay_rejection_no_longer_logs_peer_ip() {
    let src = read_src("node_loop.rs");
    assert!(
        src.contains("DiscardReason::Replay"),
        "node_loop.rs must still count V3 replay discards"
    );
    // The two MSG_CELL-path replay branches ("Global replay cid=... dropped" and
    // "Replay cid=... — dropped") must no longer exist as format strings.
    assert!(
        !src.contains("Global replay cid=") && !src.contains("\"Replay cid={} — dropped\""),
        "node_loop.rs must not log the circuit id on a replay discard"
    );
}

/// Test 6 — a V3/relay session-table miss no longer logs the peer IP together with
/// the circuit id. The worst historical instance dumped every pending peer address in
/// `pending.keys()` on a single `MSG_RELAY` miss.
#[test]
fn v3_session_miss_no_longer_logs_peer_ip_and_cid() {
    let src = read_src("node_loop.rs");
    assert!(
        !src.contains("pending_keys=") && !src.contains("RELAY_MISS_REPLY"),
        "node_loop.rs must not dump pending/sphinx_routes keys on a session miss"
    );
    assert!(
        src.contains("SessionMissKind::Relay") && src.contains("SessionMissKind::SphinxReply"),
        "node_loop.rs must still count session misses by kind"
    );
}

/// Test 7 — installing a forwarding/reply route no longer logs source and
/// destination together. Three independent call sites did this historically:
/// `node_loop.rs`'s known-cid and new-cid `sphinx_routes.insert` diagnostics, and
/// `hs_relay.rs`'s `handle_relay_payload` hop-forwarding diagnostic.
#[test]
fn route_insertion_no_longer_logs_source_and_destination() {
    for file in ["node_loop.rs", "hs_relay.rs"] {
        let src = read_src(file);
        assert!(
            !src.contains("sphinx_routes.insert (") && !src.contains("[DIAG] sphinx_routes"),
            "src/{file} must not log a dest=/upstream= pair when installing a route"
        );
        assert!(
            src.contains("event_route_installed"),
            "src/{file} should record the argument-free event_route_installed counter"
        );
    }
    let hs = read_src("hs_relay.rs");
    assert!(
        !hs.contains("▶  Forward cid="),
        "hs_relay.rs must not log the circuit id and next hop on every relay forward"
    );
    assert!(hs.contains("event_forward_relay"));
}

/// Test 8 — the daemon's inbound circuit-polling loop no longer logs the peer address
/// together with the byte count it received.
#[test]
fn daemon_inbound_logging_no_longer_logs_peer_address_and_byte_count() {
    let daemon = read_src("daemon.rs");
    assert!(
        !daemon.contains("[DIAG][inbound] circuit[{}] received"),
        "daemon.rs's inbound poll loop must not log the peer address and byte count"
    );
    assert!(
        !daemon.contains("pre-unwrap: len={} is_tls={} first="),
        "daemon.rs must not log the first raw byte of an inbound datagram"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 9: privacy-safe counters remain functional (real execution against the
// library's public obs API — no structural assertion needed here).
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn privacy_safe_counters_remain_functional() {
    use zero_protocol::obs::{
        event_backward_relay_reply, event_discard, event_exit_forward, event_forward_relay,
        event_inbound_poll_received, event_ip_hop_packet, event_route_installed,
        event_session_miss, event_transport_send_failed, render_prometheus, snapshot,
        DiscardReason, ExitTrafficKind, IpHopTrafficKind, SessionMissKind,
    };

    let before = snapshot();
    event_backward_relay_reply();
    event_forward_relay();
    event_discard(DiscardReason::Auth);
    event_session_miss(SessionMissKind::SphinxReply);
    event_route_installed();
    event_exit_forward(ExitTrafficKind::Tcp);
    event_transport_send_failed();
    event_inbound_poll_received();
    event_ip_hop_packet(IpHopTrafficKind::Udp);
    let after = snapshot();

    assert_eq!(
        after.backward_relay_replies,
        before.backward_relay_replies + 1
    );
    assert_eq!(after.forward_relays, before.forward_relays + 1);
    assert_eq!(after.discards_auth, before.discards_auth + 1);
    assert_eq!(
        after.session_misses_sphinx_reply,
        before.session_misses_sphinx_reply + 1
    );
    assert_eq!(after.routes_installed, before.routes_installed + 1);
    assert_eq!(after.exit_forwards_tcp, before.exit_forwards_tcp + 1);
    assert_eq!(
        after.transport_send_failures,
        before.transport_send_failures + 1
    );
    assert_eq!(
        after.inbound_polls_received,
        before.inbound_polls_received + 1
    );
    assert_eq!(after.ip_hop_packets_udp, before.ip_hop_packets_udp + 1);

    // OBS-T02, re-verified from outside the crate: the rendered metrics text must
    // never carry a peer, circuit or destination label.
    let out = render_prometheus();
    for forbidden in ["peer", "circuit", "cid", "destination", "addr", "upstream"] {
        assert!(
            !out.contains(forbidden),
            "prometheus output must not contain the label `{forbidden}`"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test 10: the CI privacy scan itself detects an injected forbidden pattern.
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn ci_privacy_scan_detects_injected_forbidden_pattern_in_fixture() {
    let script = crate_root().join("scripts/check_privacy_log_fields.sh");
    assert!(script.exists(), "CI privacy scan script must exist");

    let bad_dir = tempfile::tempdir().unwrap();
    fs::write(
        bad_dir.path().join("fixture.rs"),
        r#"fn f(peer: std::net::SocketAddr) { eprintln!("cid={} from={}", 1u32, peer); }"#,
    )
    .unwrap();
    let bad_out = Command::new("bash")
        .arg(&script)
        .arg(bad_dir.path())
        .output()
        .expect("failed to run check_privacy_log_fields.sh");
    assert!(
        !bad_out.status.success(),
        "CI privacy scan must fail on a fixture with a forbidden field"
    );
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("cid={") || bad_stderr.contains("from={"),
        "CI privacy scan's failure output should point at the offending field: {bad_stderr}"
    );

    let clean_dir = tempfile::tempdir().unwrap();
    fs::write(
        clean_dir.path().join("fixture.rs"),
        r#"fn f() { crate::obs::event_discard(crate::obs::DiscardReason::Malformed); }"#,
    )
    .unwrap();
    let clean_out = Command::new("bash")
        .arg(&script)
        .arg(clean_dir.path())
        .output()
        .expect("failed to run check_privacy_log_fields.sh");
    assert!(
        clean_out.status.success(),
        "CI privacy scan must pass on a fixture with no forbidden field: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// P0-2: positional destination arguments (the SOCKS5 `CONNECT {}:{}` class)
// ─────────────────────────────────────────────────────────────────────────────

fn run_scan_on(fixture: &str) -> std::process::Output {
    let script = crate_root().join("scripts/check_privacy_log_fields.sh");
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("fixture.rs"), fixture).unwrap();
    Command::new("bash")
        .arg(&script)
        .arg(dir.path())
        .output()
        .expect("failed to run check_privacy_log_fields.sh")
}

#[test]
fn ci_privacy_scan_detects_positional_destination_host_and_port() {
    let out = run_scan_on(
        r#"fn f(host: &str, port: u16) { println!("[socks5] CONNECT {}:{}", host, port); }"#,
    );
    assert!(
        !out.status.success(),
        "a log line interpolating the destination host positionally must fail the scan"
    );
}

#[test]
fn ci_privacy_scan_detects_positional_destination_ip() {
    let out = run_scan_on(r#"fn f(dst_ip: u32) { eprintln!("[icmp] no reply from {}", dst_ip); }"#);
    assert!(!out.status.success());
}

#[test]
fn ci_privacy_scan_honours_privacy_ok_exemption() {
    let out = run_scan_on(
        "fn f(domain: &str) { println!(\"started {}\", domain); // privacy-ok: operator's own service\n}",
    );
    assert!(
        out.status.success(),
        "an explicitly justified line must pass: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn socks5_no_longer_logs_destination_host_or_port() {
    let src = read_src("socks5.rs");
    for needle in [
        "\"[socks5] CONNECT {}:{}\", host, port",
        "\"[socks5] tunnel open {}:{}\", host, port",
        "\"[socks5] tunnel closed {}:{}\", host, port",
        "connected -> {}\", connect_addr",
    ] {
        assert!(
            !src.contains(needle),
            "socks5.rs still logs a destination: {needle}"
        );
    }
}
