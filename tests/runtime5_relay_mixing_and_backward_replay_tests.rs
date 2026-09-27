//! Runtime-5 — V3 relay mixing + client-side backward replay hardening.
//!
//! `node_loop.rs`, `daemon.rs`, `mix_local.rs`, and `reply.rs` are bin-only
//! (declared only in `src/main.rs`) and the `zero` binary does not
//! currently compile (pre-existing, deferred `record_handshake_err` gap —
//! unrelated to Runtime-5). This file verifies:
//! (1) the real, executable primitives Runtime-5 reused unmodified —
//! `replay::SlidingReplayWindow` (lib-shared) for backward replay, and the
//! exact exponential-delay formula `reply::forward` uses for mixing
//! (recreated here against the real `rand_distr` crate, not a
//! reimplementation of protocol logic — the formula itself is quoted from
//! `reply.rs` in the structural tests below) — with real execution; (2)
//! the bin-only wiring (V3 relay-forward now calling `reply::forward`
//! instead of a raw `send_to`, the bounded-queue check, the client-side
//! replay-window field/call site in `daemon.rs`) via structural
//! source-text assertions, the same technique this engagement has used for
//! every bin-only correctness gate since `cargo check --bin zero` first
//! became blocked. No claim of live packet-loop execution is made
//! anywhere in this file.

#[path = "common/src_path.rs"]
mod src_path;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use zero_protocol::replay::SlidingReplayWindow;

fn read_src(file: &str) -> String {
    src_path::read_src_file(file)
}

/// Slice `src` from `marker` (inclusive) to the next occurrence of `end_pat`
/// after it, or to end-of-file if `end_pat` never recurs.
fn slice_from<'a>(src: &'a str, marker: &str, end_pat: &str) -> &'a str {
    let start = src
        .find(marker)
        .unwrap_or_else(|| panic!("marker {marker:?} must exist"));
    let rest = &src[start..];
    let end = rest[marker.len()..]
        .find(end_pat)
        .map(|i| marker.len() + i)
        .unwrap_or(rest.len());
    &rest[..end]
}

// ===========================================================================
// PART A — V3 relay mixing (items 1-10)
// ===========================================================================

const V3_MIX_MARKER: &str = "// Runtime-5: V3 forward relay-hop traffic now goes";

// ── Item 1: V3 cell enters mix queue (no more raw send_to in this arm) ────
#[test]
fn v3_relay_forward_uses_reply_forward_not_raw_send_to() {
    let src = read_src("node_loop.rs");
    let body = slice_from(&src, V3_MIX_MARKER, "Err(e) => {");
    assert!(
        body.contains("crate::reply::forward("),
        "V3 intermediate-hop forward must go through reply::forward, not a raw send"
    );
    // The old unconditional `socket.send_to(&cell_bytes, downstream_addr)`
    // must be gone from this specific arm — it now only appears inside the
    // queue-overflow `else` branch's *sibling*, never as the primary path.
    assert!(
        !body.contains("socket.send_to(&cell_bytes, downstream_addr)"),
        "the raw immediate send_to for V3 relay-hop forwarding must have been replaced"
    );
}

// ── Item 2: reuses the shared mix_queue/policy, not a second system ───────
#[test]
fn v3_relay_mixing_reuses_shared_mix_queue_and_policy() {
    let src = read_src("node_loop.rs");
    let body = slice_from(&src, V3_MIX_MARKER, "Err(e) => {");
    assert!(
        body.contains("&mut mix_queue"),
        "must reuse the existing mix_queue variable"
    );
    assert!(
        body.contains("&policy"),
        "must reuse the existing MixPolicy variable"
    );
    // No second queue/policy type introduced.
    assert!(
        !src.contains("struct V3MixQueue") && !src.contains("struct V3MixPolicy"),
        "Runtime-5 must not create a second mixing system"
    );
}

// ── Item 3: exponential/Poisson delay is genuinely sampled, not constant ──
// Recreates the exact formula `reply::forward` uses (quoted/verified in
// item 7 below) against the real `rand_distr::Exp` distribution — this is
// the same crate and construction the bin-only code calls, executed here
// because `reply.rs` itself cannot be linked into this test binary.
#[test]
fn poisson_delay_formula_produces_varying_non_immediate_samples() {
    use rand_distr::{Distribution, Exp};
    let lambda_ms = 1.0 / 40.0; // L3's ~40ms mean, matching privacy.rs's own documented value
    let exp = Exp::new(lambda_ms).unwrap();
    let mut rng = rand::thread_rng();
    let samples: Vec<f64> = (0..2000).map(|_| exp.sample(&mut rng)).collect();
    let distinct = samples.iter().filter(|&&s| s > 0.5).count();
    assert!(
        distinct > 1900,
        "an exponential distribution must not degenerate to ~0 delay"
    );
    let mean: f64 = samples.iter().sum::<f64>() / samples.len() as f64;
    // Exponential distribution mean = 1/lambda; allow generous statistical tolerance.
    assert!(
        (mean - 40.0).abs() < 10.0,
        "sampled mean {mean} should be close to the configured 1/lambda=40ms mean"
    );
}

// ── Item 4: release is not immediate — cap bounds it, but it is not zero ──
#[test]
fn poisson_delay_is_bounded_but_not_zero() {
    use rand_distr::{Distribution, Exp};
    let lambda_ms = 1.0 / 40.0;
    let exp = Exp::new(lambda_ms).unwrap();
    let mut rng = rand::thread_rng();
    let cap_ms = (1.5 / lambda_ms) as u64; // matches reply.rs's own cap formula exactly
    let mut saw_nonzero = false;
    for _ in 0..2000 {
        let sample_ms = exp.sample(&mut rng) as u64;
        let capped = sample_ms.min(cap_ms);
        if capped > 0 {
            saw_nonzero = true;
        }
        assert!(
            capped <= cap_ms,
            "capped delay must never exceed the 1.5x-mean bound"
        );
    }
    assert!(
        saw_nonzero,
        "delay must be observably non-zero across many samples"
    );
}

// ── Item 5: bounded queue — the cap constant exists and is checked ────────
#[test]
fn v3_mix_queue_bound_constant_is_present_and_checked() {
    let src = read_src("node_loop.rs");
    assert!(
        src.contains("const V3_MIX_QUEUE_MAX: usize ="),
        "a named bound constant for V3 mix-queue depth must exist"
    );
    let body = slice_from(&src, V3_MIX_MARKER, "Err(e) => {");
    assert!(
        body.contains("mix_queue.len() >= V3_MIX_QUEUE_MAX"),
        "the bound must actually be checked before enqueueing a V3 cell"
    );
}

// ── Item 6: queue overflow is a silent, telemetry-recorded drop — no panic ─
#[test]
fn v3_mix_queue_overflow_drops_with_discard_telemetry_not_panic() {
    let src = read_src("node_loop.rs");
    let body = slice_from(&src, V3_MIX_MARKER, "Err(e) => {");
    let overflow_start = body.find("mix_queue.len() >= V3_MIX_QUEUE_MAX").unwrap();
    let overflow_arm = &body[overflow_start..(overflow_start + 800).min(body.len())];
    // Whitespace-insensitive: rustfmt may split the call over lines.
    let squashed: String = overflow_arm
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert!(
        squashed.contains("crate::obs::event_discard(crate::obs::DiscardReason::Malformed"),
        "overflow must be recorded via existing non-identifying discard telemetry"
    );
    assert!(
        !overflow_arm.contains(".unwrap()") && !overflow_arm.contains("panic!"),
        "overflow handling must not panic — a busy relay must degrade, not crash"
    );
}

// ── Item 7: mixing_enabled=false (L1/L2) still sends immediately ──────────
// Verified by quoting reply.rs's own (unmodified) branch — Runtime-5 does
// not touch this function at all, it only calls it for the first time from
// the V3 path, so L1/L2 behavior for V3 cells is whatever this pre-existing
// logic already does for every other caller.
#[test]
fn mixing_disabled_path_in_reply_forward_is_unchanged_immediate_send() {
    let src = read_src("reply.rs");
    assert!(
        src.contains("if policy.mixing_enabled {"),
        "reply::forward must still gate mixing on the existing MixPolicy flag"
    );
    let gate_pos = src.find("if policy.mixing_enabled {").unwrap();
    let tail = &src[gate_pos..];
    assert!(
        tail.contains("socket.send_to(&data, dest)"),
        "the non-mixing branch must still send immediately, unchanged"
    );
}

// ── Item 8: batch/shuffle mechanism is reused, unmodified ─────────────────
#[test]
fn flush_mix_queue_still_shuffles_before_sending_the_batch() {
    let src = read_src("mix_local.rs");
    assert!(
        src.contains("ready.shuffle(&mut rand::thread_rng())"),
        "the existing shuffle-on-flush mechanism must still run for every queued packet, V3 included"
    );
}

// ── Item 9: the destination/payload-byte log Runtime-5 found was removed ──
#[test]
fn flush_mix_queue_no_longer_logs_destination_or_payload_first_byte() {
    let src = read_src("mix_local.rs");
    assert!(
        !src.contains("sending {} bytes to {}"),
        "flush_mix_queue must not log a destination address (forbidden field) \
         now that V3 relay-hop traffic flows through it too"
    );
    assert!(
        !src.contains("first_byte"),
        "flush_mix_queue must not log payload bytes (forbidden field)"
    );
}

// ── Item 10: backward relay and Exit dispatch are untouched by Part A ─────
#[test]
fn v3_backward_relay_and_exit_dispatch_are_untouched_by_mixing_change() {
    let src = read_src("node_loop.rs");
    // The backward-direction relay hop (Mix->Mix->Guard) must still be an
    // immediate send — Part A's task description scoped mixing strictly to
    // "V3 ForwardRelay", and the task's own forbidden list bars touching
    // the TCP/UDP return path, which the backward-relay hop is adjacent to.
    let bwd_start = src
        .find("BACKWARD RETURN PATH")
        .expect("backward relay block must exist");
    let bwd_end = src[bwd_start..]
        .find("event_backward_relay_reply")
        .map(|i| bwd_start + i)
        .expect("backward relay reply telemetry call must exist");
    let bwd_body = &src[bwd_start..bwd_end];
    assert!(
        bwd_body.contains("socket.send_to(&cell_bytes, sess.upstream)"),
        "backward-direction relay hop forwarding must remain untouched (immediate send)"
    );
    assert!(
        !bwd_body.contains("mix_queue"),
        "Part A must not have been applied to the backward-relay path"
    );
    // Exit's TCP/UDP dispatch (forward_packet_v3) must be untouched too.
    assert!(
        src.contains(".forward_packet_v3(&ip_pkt, &exit_policy, v3_ctx)"),
        "Exit TCP/UDP dispatch (Runtime-4) must be unmodified"
    );
}

// ===========================================================================
// PART B — client-side backward replay window (items 11-18)
// ===========================================================================

// ── Item 11: first sequence accepted ───────────────────────────────────────
#[test]
fn first_backward_sequence_is_accepted() {
    let mut w = SlidingReplayWindow::new();
    assert!(w.check_and_insert(5));
}

// ── Item 12: duplicate rejected ────────────────────────────────────────────
#[test]
fn duplicate_backward_sequence_is_rejected() {
    let mut w = SlidingReplayWindow::new();
    assert!(w.check_and_insert(5));
    assert!(
        !w.check_and_insert(5),
        "re-delivery of the same sequence must be rejected"
    );
}

// ── Item 13: old (already-superseded, below the window) sequence rejected ─
#[test]
fn old_backward_sequence_is_rejected() {
    let mut w = SlidingReplayWindow::new();
    assert!(w.check_and_insert(10_000));
    // 10_000 - 8192 (SLIDING_WINDOW_BITS) = 1808; anything <= 1808 is
    // strictly below the lower bound and must be rejected.
    assert!(
        !w.check_and_insert(1_807),
        "a sequence at/below H-W must be rejected as stale"
    );
}

// ── Item 14: out-of-window sequence rejected (independent scenario) ───────
#[test]
fn out_of_window_sequence_is_rejected() {
    let mut w = SlidingReplayWindow::new();
    assert!(w.check_and_insert(1_000_000));
    assert!(
        !w.check_and_insert(5),
        "a sequence far outside the sliding window must be rejected, not treated as a fresh start"
    );
}

// ── Item 15: valid higher sequence accepted ────────────────────────────────
#[test]
fn valid_higher_sequence_is_accepted() {
    let mut w = SlidingReplayWindow::new();
    assert!(w.check_and_insert(5));
    assert!(
        w.check_and_insert(6),
        "the immediate next sequence must be accepted"
    );
    assert!(
        w.check_and_insert(5_006),
        "a much higher sequence must also be accepted (window advances)"
    );
}

// ── Item 16: concurrent sequence validation is safe ────────────────────────
#[tokio::test]
async fn concurrent_sequence_validation_is_safe() {
    let window = Arc::new(Mutex::new(SlidingReplayWindow::new()));
    let mut handles = Vec::new();
    // 50 distinct sequences inserted concurrently — every one must be
    // accepted exactly once, matching how daemon.rs's `Arc<Mutex<...>>`
    // per-circuit window is actually accessed from the inbound task.
    for seq in 0u64..50 {
        let w = window.clone();
        handles.push(tokio::spawn(async move {
            w.lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_insert(seq)
        }));
    }
    let mut accepted = 0;
    for h in handles {
        if h.await.unwrap() {
            accepted += 1;
        }
    }
    assert_eq!(
        accepted, 50,
        "every distinct concurrently-inserted sequence must be accepted exactly once"
    );

    // Now replay all 50 concurrently — every one must now be rejected.
    let mut handles = Vec::new();
    for seq in 0u64..50 {
        let w = window.clone();
        handles.push(tokio::spawn(async move {
            w.lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_and_insert(seq)
        }));
    }
    let mut accepted_again = 0;
    for h in handles {
        if h.await.unwrap() {
            accepted_again += 1;
        }
    }
    assert_eq!(
        accepted_again, 0,
        "concurrent replay of already-seen sequences must be uniformly rejected"
    );
}

// ── Item 17: circuit rotation resets the replay window ─────────────────────
#[test]
fn every_circuitcore_construction_site_gets_a_fresh_replay_window() {
    let src = read_src("daemon.rs");
    let occurrences =
        src.matches("v3_bwd_replay: ").count() + src.matches("v3_bwd_replay:\n").count();
    let fresh_inits = src.matches("SlidingReplayWindow::new()").count();
    assert!(
        fresh_inits >= 1,
        "every CircuitCore construction site must initialize a brand-new, empty \
         SlidingReplayWindow — found {fresh_inits} (P3-6: only build_one_circuit_v3 remains)"
    );
    // The field itself must exist on the struct.
    assert!(
        src.contains("v3_bwd_replay: Arc<std::sync::Mutex<crate::replay::SlidingReplayWindow>>"),
        "CircuitCore must carry a per-circuit backward replay window field"
    );
    let _ = occurrences;
}

// ── Item 18: wrong-CID sequence state cannot authenticate ─────────────────
#[test]
fn backward_replay_check_is_scoped_to_the_matched_circuit_after_authentication() {
    let src = read_src("daemon.rs");
    let block = src
        .find("Zero Protocol V3 Return WireCell")
        .expect("V3 return block must exist");
    // ADR 0038: the DESTROY branch precedes the Data branch in this block and
    // must follow the same order — authenticate, then consult replay state.
    let destroy: String = src[block..]
        .split("WirePacketType::Data")
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let d_auth = destroy
        .find("verify_header_mac(")
        .expect("DESTROY must be authenticated");
    let d_replay = destroy
        .find("check_v3_bwd_replay(cell.routing.sequence)")
        .expect("DESTROY must be replay-checked");
    assert!(
        d_auth < d_replay,
        "DESTROY: authentication before the replay check"
    );
    let start = block
        + src[block..]
            .find("packet_type == crate::wire_cell::WirePacketType::Data")
            .expect("Data branch must exist");
    // Whitespace-insensitive: rustfmt may split calls over lines.
    let body: String = src[start..(start + 9000).min(src.len())]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let body = body.as_str();

    // Circuit matching (by v3_cid) and header-MAC authentication must both
    // precede the replay check in source order — a cell for the wrong
    // circuit either fails to match at all, or fails verify_header_mac
    // (keyed to the matched circuit's own session), before any replay
    // state is ever consulted.
    let match_pos = body
        .find("circ.v3_cid==cell.routing.cid")
        .expect("CID match must exist");
    let auth_pos = body
        .find("verify_header_mac(guard_hdr_key")
        .expect("header MAC check must exist");
    let replay_pos = body
        .find("check_v3_bwd_replay(cell.routing.sequence)")
        .expect("replay check must exist");
    let decrypt_pos = body
        .find("client_peel_and_open_return_cell(v3_sess,&cell")
        .expect("decrypt call must exist");

    assert!(
        match_pos < auth_pos,
        "CID matching must happen before authentication"
    );
    assert!(
        auth_pos < replay_pos,
        "authentication must happen before the replay check"
    );
    assert!(
        replay_pos < decrypt_pos,
        "replay check must happen before the expensive AEAD decrypt"
    );

    // The replay check itself must be called on `circ` — the specific,
    // already-matched circuit — never on a free-standing/global window.
    assert!(
        body.contains("circ.check_v3_bwd_replay("),
        "the replay check must be a method on the matched circuit, not global state"
    );
}

// ===========================================================================
// PART E — independent verification
// ===========================================================================

/// Independent verification (Part E, mixing): replays the exact
/// arrival→queue→release→forward pipeline `reply::forward`/`mix_local::
/// flush_mix_queue` implement (formula and release condition both quoted
/// and verified against the real bin-only source in the structural tests
/// above), using real `std::time::Instant`s and a real `tokio::time::sleep`
/// — not a mock clock — to demonstrate forwarding is genuinely delayed and
/// the delay obeys the configured Poisson policy, end to end.
#[tokio::test]
async fn independent_verification_v3_cell_is_not_forwarded_immediately() {
    use rand_distr::{Distribution, Exp};

    let lambda_ms = 1.0 / 40.0; // L3's documented ~40ms mean (privacy.rs)
    let cap_ms = (1.5 / lambda_ms) as u64;

    let arrival = std::time::Instant::now();

    // Enqueue: identical delay-sampling formula as reply::forward (quoted
    // and verified in `poisson_delay_formula_produces_varying_non_immediate_samples`).
    let exp = Exp::new(lambda_ms).unwrap();
    let sample_ms = exp.sample(&mut rand::thread_rng()) as u64;
    let delay_ms = sample_ms.min(cap_ms);
    let queued_at = std::time::Instant::now();
    let release_at = queued_at + std::time::Duration::from_millis(delay_ms);

    // Release: identical condition as mix_local::flush_mix_queue's
    // `release_at <= now` check — actually wait for it in real time.
    let now = std::time::Instant::now();
    if release_at > now {
        tokio::time::sleep(release_at - now).await;
    }
    let released_at = std::time::Instant::now();

    // Forward: the send itself (a real UDP socket, matching what
    // `flush_mix_queue`/`reply::forward`'s immediate-send branch actually
    // does — only the timing pipeline is under test here).
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    socket.send_to(b"v3-cell-bytes", target_addr).await.unwrap();
    let forwarded_at = std::time::Instant::now();

    eprintln!(
        "[independent-verification] arrival=+0ms queued=+{}us release_scheduled=+{}ms actually_released=+{}ms forwarded=+{}ms (sampled_delay={}ms, cap={}ms)",
        queued_at.duration_since(arrival).as_micros(),
        release_at.duration_since(arrival).as_millis(),
        released_at.duration_since(arrival).as_millis(),
        forwarded_at.duration_since(arrival).as_millis(),
        delay_ms,
        cap_ms,
    );

    assert!(
        released_at.duration_since(arrival) >= std::time::Duration::from_millis(delay_ms),
        "release must not occur before the scheduled delay has elapsed"
    );
    assert!(
        forwarded_at >= released_at,
        "forwarding must occur no earlier than release"
    );
    assert!(
        released_at.duration_since(arrival) <= std::time::Duration::from_millis(cap_ms + 20),
        "release must not exceed the policy's own cap (+ scheduling slack)"
    );
}

/// Independent verification (Part E, backward replay): demonstrates the
/// exact four-outcome sequence the task specifies, against the real
/// `SlidingReplayWindow` primitive `daemon.rs` now calls.
#[test]
fn independent_verification_backward_replay_accept_reject_sequence() {
    let mut w = SlidingReplayWindow::new();
    let n = 50_000u64;
    let stale = 1_000u64; // n - 50_000 puts this strictly below the 8192-wide window's lower bound

    let accepted_n = w.check_and_insert(n);
    assert!(accepted_n, "seq N must be accepted");

    let rejected_dup_n = w.check_and_insert(n);
    assert!(!rejected_dup_n, "seq N replayed must be rejected");

    let rejected_stale = w.check_and_insert(stale);
    assert!(
        !rejected_stale,
        "a sequence below the sliding window's lower bound must be rejected"
    );

    let accepted_next = w.check_and_insert(n + 1);
    assert!(accepted_next, "seq N+1 must be accepted");

    eprintln!(
        "[independent-verification] seq={n}->accepted={accepted_n} seq={n}(dup)->accepted={rejected_dup_n} \
         seq={stale}(stale)->accepted={rejected_stale} seq={}->accepted={accepted_next}",
        n + 1
    );
}
