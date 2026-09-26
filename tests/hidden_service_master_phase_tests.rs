//! Hidden-Service Master Security + V3 Migration Phase — focused tests.
//!
//! Part 2: rendezvous-splice replay protection (`RendezvousTable::
//! check_splice_and_replay`, `ReplayWindow::with_capacity`,
//! `splice_content_hash`).
//! Part 3: telemetry sweep fixes (`intro_point.rs`'s registration log,
//! `hs_listener.rs`'s Debug-dump and wrong-service error).
//!
//! All types under test here (`rendezvous`, `obs`, `replay`, `intro_point`)
//! are lib-shared, so every test runs for real against the compiled
//! `zero_protocol` lib — no source-text assertions needed in this file.

#[path = "common/src_path.rs"]
mod src_path;

use std::net::SocketAddr;
use std::sync::Arc;
use zero_protocol::obs;
use zero_protocol::rendezvous::{splice_content_hash, CircuitRef, RendezvousTable, SpliceForward};
use zero_protocol::replay::ReplayWindow;
use zero_protocol::zero_dns::RendezvousCookie;

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

fn cr(port: u16, circuit_id: u32, key_byte: u8) -> CircuitRef {
    CircuitRef {
        addr: addr(&format!("127.0.0.1:{}", port)),
        circuit_id,
        circuit_key: [key_byte; 32],
    }
}

/// Establish + join one splice pair, returning the cookie plus the two
/// legs' circuit IDs, ready for `check_splice_and_replay`.
fn spliced_pair(
    table: &RendezvousTable,
    cookie_byte: u8,
    client_cid: u32,
    service_cid: u32,
) -> RendezvousCookie {
    let cookie = RendezvousCookie([cookie_byte; 32]);
    let client = cr(9001, client_cid, 1);
    let service = cr(9002, service_cid, 2);
    table
        .establish(cookie, client)
        .expect("establish must succeed");
    table.join(&cookie, service).expect("join must succeed");
    cookie
}

// ── Part 2: replay first-message acceptance / duplicate rejection ─────────

#[test]
fn splice_first_message_is_forwarded_to_the_other_circuit() {
    let table = RendezvousTable::new();
    spliced_pair(&table, 1, 10, 20);

    match table.check_splice_and_replay(10, b"hello from client") {
        SpliceForward::Forward(other) => {
            assert_eq!(other.circuit_id, 20, "must forward to the service leg");
        }
        other => panic!("expected Forward, got {:?}", other),
    }
}

#[test]
fn splice_duplicate_payload_is_rejected() {
    let table = RendezvousTable::new();
    spliced_pair(&table, 2, 11, 21);

    let payload = b"exact same bytes";
    assert!(matches!(
        table.check_splice_and_replay(11, payload),
        SpliceForward::Forward(_)
    ));
    assert!(
        matches!(
            table.check_splice_and_replay(11, payload),
            SpliceForward::Replay
        ),
        "an exact byte-for-byte replay must be rejected"
    );
}

#[test]
fn splice_distinct_message_after_a_rejected_replay_still_forwards() {
    // Proves the dedup cache doesn't over-broadly block legitimate traffic
    // after a replay was correctly rejected — the mechanism only recognizes
    // exact duplicates, never partial/prefix matches (no notion of ordering
    // exists, so this is the closest meaningful analogue to a
    // "stale/out-of-window" check that the available wire data permits; see
    // the completion report for why true ordering-based staleness isn't
    // possible here).
    let table = RendezvousTable::new();
    spliced_pair(&table, 3, 12, 22);

    assert!(matches!(
        table.check_splice_and_replay(12, b"message one"),
        SpliceForward::Forward(_)
    ));
    assert!(matches!(
        table.check_splice_and_replay(12, b"message one"),
        SpliceForward::Replay
    ));
    assert!(
        matches!(
            table.check_splice_and_replay(12, b"message two - genuinely different"),
            SpliceForward::Forward(_)
        ),
        "a distinct payload must still be forwarded after a replay was rejected"
    );
}

#[test]
fn splice_replay_check_works_symmetrically_from_either_leg() {
    // The shared window is content-keyed, not direction-keyed (see the
    // completion report for why this is safe: the two legs are encrypted
    // under distinct circuit_keys, so their ciphertexts do not coincide by
    // chance) — but the lookup itself must still succeed from either
    // circuit_id.
    let table = RendezvousTable::new();
    spliced_pair(&table, 4, 13, 23);

    match table.check_splice_and_replay(13, b"client to service") {
        SpliceForward::Forward(other) => assert_eq!(other.circuit_id, 23),
        other => panic!("expected Forward, got {:?}", other),
    }
    match table.check_splice_and_replay(23, b"service to client") {
        SpliceForward::Forward(other) => assert_eq!(other.circuit_id, 13),
        other => panic!("expected Forward, got {:?}", other),
    }
}

#[test]
fn non_spliced_circuit_id_returns_not_spliced() {
    let table = RendezvousTable::new();
    spliced_pair(&table, 5, 14, 24);

    assert!(matches!(
        table.check_splice_and_replay(999, b"unrelated circuit"),
        SpliceForward::NotSpliced
    ));
}

// ── Part 2: cross-circuit isolation ────────────────────────────────────────

#[test]
fn splice_replay_state_is_isolated_across_different_spliced_pairs() {
    let table = RendezvousTable::new();
    spliced_pair(&table, 6, 15, 25);
    spliced_pair(&table, 7, 16, 26);

    let payload = b"identical bytes on two unrelated sessions";
    assert!(
        matches!(
            table.check_splice_and_replay(15, payload),
            SpliceForward::Forward(_)
        ),
        "first pair's first message must be accepted"
    );
    assert!(
        matches!(
            table.check_splice_and_replay(16, payload),
            SpliceForward::Forward(_)
        ),
        "second, unrelated pair must accept the same bytes independently — \
         no cross-circuit interference"
    );
    // Each pair's own window still rejects its own replay correctly.
    assert!(matches!(
        table.check_splice_and_replay(15, payload),
        SpliceForward::Replay
    ));
    assert!(matches!(
        table.check_splice_and_replay(16, payload),
        SpliceForward::Replay
    ));
}

// ── Part 2: teardown cleanup ────────────────────────────────────────────────

#[test]
fn removing_the_entry_drops_its_replay_state_with_it() {
    let table = RendezvousTable::new();
    let cookie = spliced_pair(&table, 8, 17, 27);

    assert!(matches!(
        table.check_splice_and_replay(17, b"before teardown"),
        SpliceForward::Forward(_)
    ));

    table.remove(&cookie);

    // The circuit_id is no longer part of any joined pair — NotSpliced, not
    // a replay decision — proving the whole entry (replay window included)
    // was dropped, not merely reset.
    assert!(matches!(
        table.check_splice_and_replay(17, b"before teardown"),
        SpliceForward::NotSpliced
    ));
}

// ── Part 2: concurrency safety ──────────────────────────────────────────────

#[test]
fn concurrent_identical_submissions_only_one_is_forwarded() {
    let table = Arc::new(RendezvousTable::new());
    spliced_pair(&table, 9, 18, 28);

    let payload: &'static [u8] = b"raced payload";
    let mut handles = Vec::new();
    for _ in 0..16 {
        let table = Arc::clone(&table);
        handles.push(std::thread::spawn(move || {
            table.check_splice_and_replay(18, payload)
        }));
    }
    let mut forwarded = 0;
    let mut replayed = 0;
    for h in handles {
        match h.join().unwrap() {
            SpliceForward::Forward(_) => forwarded += 1,
            SpliceForward::Replay => replayed += 1,
            SpliceForward::NotSpliced => panic!("must be recognized as spliced"),
        }
    }
    assert_eq!(
        forwarded, 1,
        "exactly one of the racing identical submissions must win"
    );
    assert_eq!(
        replayed, 15,
        "every other identical submission must be rejected as a replay"
    );
}

// ── Part 2: ReplayWindow::with_capacity + splice_content_hash ──────────────

#[test]
fn replay_window_with_capacity_behaves_like_new_but_smaller() {
    let mut w = ReplayWindow::with_capacity(4);
    for i in 0u8..4 {
        let mut n = [0u8; 24];
        n[23] = i;
        assert!(w.check_and_insert(&n), "nonce {} must be accepted", i);
    }
    assert_eq!(w.len(), 4);
    // A 5th distinct nonce evicts the oldest (index 0) — capacity is respected.
    let mut n5 = [0u8; 24];
    n5[23] = 4;
    assert!(w.check_and_insert(&n5));
    assert_eq!(w.len(), 4, "capacity must not be exceeded");
    let mut n0 = [0u8; 24];
    n0[23] = 0;
    assert!(
        w.check_and_insert(&n0),
        "the evicted nonce must be accepted again — proves eviction actually happened"
    );
}

#[test]
fn splice_content_hash_is_deterministic_and_distinguishes_distinct_payloads() {
    let a = splice_content_hash(b"payload A");
    let a_again = splice_content_hash(b"payload A");
    let b = splice_content_hash(b"payload B");
    assert_eq!(a, a_again, "hash must be deterministic for identical input");
    assert_ne!(
        a, b,
        "distinct payloads must (in practice) hash differently"
    );
}

// ── Part 2 evidence: RelayCell truly has no field to key SlidingReplayWindow on ─

#[test]
fn relay_cell_still_has_no_sequence_field_after_the_splice_replay_fix() {
    // Re-confirms the Runtime-6 finding is unaffected by this phase's work:
    // the fix operates entirely on content, not on any new wire field.
    use zero_protocol::packet::RelayCell;
    let cell = RelayCell {
        circuit_id: 7,
        blob: vec![1, 2, 3],
    };
    let RelayCell {
        circuit_id: _,
        blob: _,
    } = cell;
}

// ── Part 3: telemetry fixes ─────────────────────────────────────────────────

#[test]
fn hs_unexpected_intro_message_counter_increments_with_no_identifier_argument() {
    let before = obs::snapshot().hs_unexpected_intro_messages;
    obs::event_hs_unexpected_intro_message();
    obs::event_hs_unexpected_intro_message();
    let after = obs::snapshot();
    assert_eq!(after.hs_unexpected_intro_messages, before + 2);
}

#[test]
fn prometheus_output_exposes_new_counter_with_no_prohibited_label() {
    obs::event_hs_unexpected_intro_message();
    let out = obs::render_prometheus();
    assert!(out.contains("zp_hs_unexpected_intro_messages_total"));
    for forbidden in [
        "peer",
        "circuit",
        "cid",
        "destination",
        "addr",
        "cookie",
        "pubkey",
    ] {
        assert!(
            !out.contains(forbidden),
            "prohibited label `{}` present in metrics output",
            forbidden
        );
    }
}

#[test]
fn intro_registry_register_no_longer_logs_a_service_pubkey_prefix() {
    // Source-text check: intro_point.rs is lib-shared and its `register()`
    // has no test-visible logging hook, so this is verified the same way
    // Part A verified hs_relay.rs — by reading the source directly.
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p = src_path::src_file("intro_point.rs");
    let src = std::fs::read_to_string(&p).unwrap();
    let start = src.find("pub fn register(").expect("register() must exist");
    let end = src[start..]
        .find("pub fn get_circuit_info")
        .map(|i| start + i)
        .expect("get_circuit_info must follow register()");
    let body = &src[start..end];
    assert!(
        !body.contains("eprintln!("),
        "register() must not log anything: {}",
        body
    );
    assert!(
        !body.contains("hex::encode"),
        "register() must not format a service-pubkey prefix"
    );
}

#[test]
fn hs_listener_no_longer_debug_dumps_unexpected_hs_message_or_pubkey() {
    let mut p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p = src_path::src_file("hs_listener.rs");
    let src = std::fs::read_to_string(&p).unwrap();

    let start = src
        .find("pub async fn poll_introduce2_via_circuit")
        .expect("poll_introduce2_via_circuit must exist");
    // Bound the search to this function's body by looking for the next
    // `pub async fn` after it.
    let rel_end = src[start + 10..]
        .find("\npub async fn ")
        .map(|i| start + 10 + i)
        .unwrap_or(src.len());
    let body = &src[start..rel_end];

    assert!(
        body.contains("event_hs_unexpected_intro_message()"),
        "the unexpected-message arm must call the new bare counter"
    );
    assert!(
        !body.contains("{:?}\",\n                other"),
        "must not Debug-print the whole unexpected HsMessage"
    );
    assert!(
        !body.contains("wrong service {:?}"),
        "the wrong-service error must not Debug-embed the raw service pubkey"
    );
    assert!(
        body.contains("\"[hs_listener] Introduce2 addressed to wrong service\".to_string()"),
        "the wrong-service error must be a closed, static message"
    );
}
