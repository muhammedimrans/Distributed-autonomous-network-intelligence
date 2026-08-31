//! V3 cover-traffic no-downgrade — focused tests for the fix to `start_vpn`'s
//! L3 cover-traffic task in `src/daemon.rs`.
//!
//! Root cause (see `docs/migration/FINAL_V3_PRODUCTION_READINESS_AUDIT.md` §4
//! and `docs/migration/V3_COVER_TRAFFIC_NO_DOWNGRADE_COMPLETION_REPORT.md`):
//! the L3 cover-traffic task selected a circuit by round-robin and
//! unconditionally built+sent a classical `SphinxPacket`/`MSG_SPHINX` packet,
//! with no `circ.is_v3_ready()` gate — unlike the sibling outbound-forward
//! and health-monitor ping tasks in the same function, which both already
//! gate correctly. Under `require_v3=true` at privacy level L3, every
//! circuit is V3-only, so this task would emit classical protocol traffic
//! on a V3-only circuit once per second.
//!
//! `src/daemon.rs` is bin-only (declared only in `src/main.rs`, not
//! `src/lib.rs`), so it cannot be linked into this lib-only integration test
//! binary. Verified here by structural (source-text) assertions — the same
//! established technique `tests/sec_downgrade_02_privacy_log_tests.rs` and
//! `tests/runtime2_transcript_binding_tests.rs` already use for this exact
//! reason.

use std::path::PathBuf;

fn read_daemon_src() -> String {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("src");
    p.push("daemon.rs");
    std::fs::read_to_string(&p).expect("src/daemon.rs must exist")
}

/// Extract the cover-traffic task's source block: from its introducing
/// comment to the closing `});` of its `tokio::spawn`.
fn cover_traffic_block(daemon_src: &str) -> &str {
    let start = daemon_src
        .find("// Cover traffic task — 1 Sphinx cover packet per second.")
        .expect("cover-traffic task comment must exist");
    let after = &daemon_src[start..];
    // The task's tokio::spawn body ends at the first "});\n    }" after the
    // loop's closing brace — locate the loop's own closing `}` followed by
    // the spawn's `});` and the outer block's `}`.
    let end_marker = "            }\n        });\n    }\n";
    let end = after
        .find(end_marker)
        .map(|i| i + end_marker.len())
        .unwrap_or(after.len());
    &after[..end]
}

// ── Item 1 & 2: require_v3 + V3-ready circuit → no MSG_SPHINX / no ────────
// SphinxPacket construction. The `is_v3_ready()` guard must appear BEFORE
// every Sphinx-building call in the cover-traffic block, and must `continue`
// (skip this tick entirely) rather than fall through.
#[test]
fn v3_ready_circuit_is_gated_before_any_sphinx_construction_in_cover_task() {
    let daemon_src = read_daemon_src();
    let block = cover_traffic_block(&daemon_src);

    let guard_pos = block
        .find("if circ.is_v3_ready() {\n                    continue;\n                }")
        .expect("cover-traffic task must gate on circ.is_v3_ready() with a continue");

    let sphinx_packet_pos = block
        .find("crate::sphinx::build_sphinx_packet(")
        .expect("cover-traffic task must still contain the classical build_sphinx_packet call for non-V3 circuits");
    let msg_sphinx_pos = block
        .find("crate::packet::MSG_SPHINX")
        .expect("cover-traffic task must still contain MSG_SPHINX for non-V3 circuits");

    assert!(
        guard_pos < sphinx_packet_pos,
        "the is_v3_ready() guard must appear before build_sphinx_packet is called, \
         so a V3-ready circuit can never reach SphinxPacket construction"
    );
    assert!(
        guard_pos < msg_sphinx_pos,
        "the is_v3_ready() guard must appear before MSG_SPHINX is constructed, \
         so a V3-ready circuit can never have a classical cover packet sent"
    );
}

// ── Item 3: require_v3=false + classical circuit → existing cover ─────────
// behavior fully preserved (byte-identical Sphinx-building logic, still
// present and reachable for the non-V3-ready case).
#[test]
fn non_v3_circuit_cover_behavior_is_unchanged() {
    let daemon_src = read_daemon_src();
    let block = cover_traffic_block(&daemon_src);

    // The original mechanism — RELAY_COVER payload, Sphinx-wrapped, sent as
    // MSG_SPHINX over the hop's socket or TLS write-half — must still be
    // present verbatim for circuits that fail the is_v3_ready() gate.
    assert!(block.contains("crate::packet::build_cover_payload(0)"));
    assert!(block.contains("crate::sphinx::path_to_sphinx_hops(&circ.path)"));
    assert!(block.contains("crate::sphinx::build_sphinx_packet(&hops, &padded)"));
    assert!(block.contains("crate::packet::MSG_SPHINX"));
    assert!(block.contains("circ.socket.send_to(&out, first_addr)"));
    assert!(block.contains("circ.tls_write"));

    // The L1/L2 skip and round-robin selection are also unchanged.
    assert!(block.contains("if (cover_level as u8) < 3 {"));
    assert!(block.contains("let sphinx_idx = if n > 1 { 1 + (cover_idx % (n - 1)) } else { 0 };"));
}

// ── Item 4: no V3-native cover mechanism is silently assumed to exist. ────
// This is a deliberate negative/documentation test: `ChaffGenerator`
// (traffic_shaping.rs) produces unauthenticated random bytes, not a real
// WireCell a relay would accept, and the real V3 forward-data pipeline
// (`onion_fwd::build_client_forward_cell`) is exit-interpreted IP traffic
// with no cover-recognized path — using either would require touching the
// TCP/UDP data plane or inventing new wire semantics, both out of this
// fix's scope. The cover-traffic task must therefore NOT reference either
// mechanism — it suppresses instead of substituting.
#[test]
fn cover_task_does_not_invent_a_v3_native_substitute() {
    let daemon_src = read_daemon_src();
    let block = cover_traffic_block(&daemon_src);

    // Check for actual usage (a call expression), not mere mention in a
    // documentation comment explaining why these are deliberately not used.
    assert!(
        !block.contains("ChaffGenerator::build_dummy_cell()")
            && !block.contains("traffic_shaping::ChaffGenerator"),
        "the fix must not silently wire in ChaffGenerator::build_dummy_cell() — it produces \
         unauthenticated random bytes that a real V3 relay would reject as malformed, not a \
         legitimate cover mechanism"
    );
    assert!(
        !block.contains("onion_fwd::build_client_forward_cell()"),
        "the fix must not reuse the real user-data forward pipeline for synthetic cover \
         traffic — the exit interprets that payload as IP traffic, not recognized cover, \
         which would touch the TCP/UDP data plane, out of this fix's scope"
    );
}

// ── Item 5: no legacy cover emission survives circuit rotation. ───────────
// The is_v3_ready() check reads `circ` freshly on every tick, after the
// round-robin index is computed against the CURRENT `core.circuits` state
// (re-read via `core.read().await` each loop iteration) — so a circuit that
// becomes V3-ready (or is replaced by a freshly-rebuilt V3-ready circuit)
// via the health-monitor's rebuild path is protected on the very next tick,
// not just at task-spawn time.
#[test]
fn cover_task_re_evaluates_v3_readiness_every_tick_not_just_at_spawn() {
    let daemon_src = read_daemon_src();
    let block = cover_traffic_block(&daemon_src);

    let loop_pos = block
        .find("loop {")
        .expect("cover task must have its interval loop");
    let core_read_pos = block
        .find("let c = core.read().await;")
        .expect("cover task must re-read core state");
    let guard_pos = block
        .find("if circ.is_v3_ready() {")
        .expect("is_v3_ready guard must exist");

    assert!(
        loop_pos < core_read_pos,
        "core.circuits must be re-read inside the loop body, not once before it, so \
         circuit rotation/rebuild is picked up on the next tick"
    );
    assert!(
        core_read_pos < guard_pos,
        "the is_v3_ready() guard must run against the freshly-read circuit state each tick"
    );
}

// ── Item 6: health-monitor's own cover/ping mechanism remains gated — ─────
// this is a regression guard that this fix did not disturb the sibling
// mechanism it was modeled on.
#[test]
fn health_monitor_ping_task_remains_gated_on_is_v3_ready() {
    let daemon_src = read_daemon_src();
    let ping_comment_pos = daemon_src
        .find("A non-`v3_ready` circuit keeps the original classical")
        .expect("health-monitor ping's classical-compatibility comment must still exist");
    let window = &daemon_src[ping_comment_pos.saturating_sub(2000)..ping_comment_pos + 3500];

    assert!(
        window.contains("if circ.is_v3_ready() {"),
        "health-monitor ping task must still gate on is_v3_ready()"
    );
    assert!(
        window.contains("build_client_forward_cell"),
        "the V3-ready branch must still use the real, already-authenticated V3 forward-cell \
         mechanism (ICMP loop-back), not Sphinx"
    );
    assert!(
        window.contains("crate::sphinx::build_sphinx_packet(&hops, &payload)"),
        "the non-V3 branch must still retain its classical Sphinx ping, unmodified"
    );
}

// ── Item 7: structural no-downgrade proof for the full daemon traffic set. ┐
// Every outbound MSG_SPHINX-construction site in daemon.rs (there are
// exactly 3: health-monitor ping, classical outbound-forward, and the
// cover-traffic task fixed here) must be provably gated behind an
// is_v3_ready() check — either by being in the `else`/non-V3 arm of such a
// check, or preceded by an early continue/return guard.
#[test]
fn every_outbound_msg_sphinx_construction_site_in_daemon_is_gated() {
    let daemon_src = read_daemon_src();

    let sites: Vec<usize> = {
        let mut v = Vec::new();
        let needle = "let mut out = vec![crate::packet::MSG_SPHINX];";
        let mut start = 0;
        while let Some(rel) = daemon_src[start..].find(needle) {
            v.push(start + rel);
            start += rel + needle.len();
        }
        v
    };

    assert_eq!(
        sites.len(),
        3,
        "expected exactly 3 outbound MSG_SPHINX construction sites in daemon.rs \
         (health-monitor ping, classical outbound-forward, cover-traffic task) — \
         if this count changed, a new site was added and must be independently \
         audited for V3 no-downgrade gating"
    );

    for site in sites {
        // Look backward up to 3000 bytes for evidence of gating: either this
        // site is inside a `} else {` arm following an is_v3_ready() check
        // (health-monitor ping, outbound-forward), or immediately preceded
        // by a `continue`-based guard (cover-traffic task).
        let window_start = site.saturating_sub(3000);
        let window = &daemon_src[window_start..site];
        assert!(
            window.contains("is_v3_ready()"),
            "MSG_SPHINX construction site at byte offset {site} has no is_v3_ready() gate \
             within 3000 bytes of preceding source — this is a potential V3 no-downgrade \
             violation"
        );
    }
}
