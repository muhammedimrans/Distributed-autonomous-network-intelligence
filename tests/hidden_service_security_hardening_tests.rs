//! Hidden Service Security Hardening — focused tests.
//!
//! Part A: circuit-ID telemetry leak in `hs_relay.rs::dispatch_hs_message`'s
//! `IntroduceRegister` arm, replaced with an argument-free `obs` counter.
//!
//! Part B: rendezvous-splice replay protection was found to require an
//! architectural decision (see `docs/migration/
//! HIDDEN_SERVICE_SECURITY_HARDENING_COMPLETION_REPORT.md`) — no replay-state
//! code was added. Tests here instead structurally confirm the *evidence*
//! for that finding (no sequence/nonce field anywhere in the wire types the
//! rendezvous-splice path can see) and confirm the pre-existing, unrelated
//! single-use protection on the establish/join handshake step is intact and
//! unaffected by the Part A change.
//!
//! `hs_relay.rs` is bin-only (`mod hs_relay;` in `main.rs`, not `lib.rs`), so
//! its specific edit is verified by source-text assertion — the same
//! technique used throughout this engagement for bin-only wiring. `obs.rs`,
//! `packet.rs` (`RelayCell`), and `rendezvous.rs` (`CircuitRef`,
//! `RendezvousEntry`, `RendezvousTable`) are lib-shared, so those tests run
//! for real against the compiled `zero_protocol` lib.

use std::path::PathBuf;
use zero_protocol::obs;
use zero_protocol::packet::RelayCell;
use zero_protocol::rendezvous::{CircuitRef, RendezvousTable};
use zero_protocol::zero_dns::RendezvousCookie;

fn read_src(rel: &str) -> String {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("failed to read {}: {}", rel, e))
}

// ── Part A: circuit-ID telemetry suppression ────────────────────────────────

#[test]
fn circuit_id_no_longer_logged_in_hs_relay_intro_register_arm() {
    let src = read_src("src/hs_relay.rs");
    let start = src
        .find("HsMessage::IntroduceRegister")
        .expect("IntroduceRegister arm must exist in hs_relay.rs");
    let end = src[start..]
        .find("HsMessage::Introduce1")
        .map(|i| start + i)
        .expect("Introduce1 arm must follow IntroduceRegister");
    let arm = &src[start..end];

    assert!(
        !arm.contains("eprintln!("),
        "IntroduceRegister arm must not contain any eprintln! call: {}",
        arm
    );
    assert!(
        !arm.contains("circuit={}"),
        "IntroduceRegister arm must not format a circuit ID into a log string"
    );
    assert!(
        !arm.contains("hex::encode(&service_pubkey"),
        "IntroduceRegister arm must not log a service-pubkey prefix either \
         (the whole diagnostic line was replaced with a bare counter)"
    );
}

#[test]
fn hs_intro_register_counter_is_wired_into_hs_relay_source() {
    let src = read_src("src/hs_relay.rs");
    let start = src
        .find("HsMessage::IntroduceRegister")
        .expect("IntroduceRegister arm must exist");
    let end = src[start..]
        .find("HsMessage::Introduce1")
        .map(|i| start + i)
        .expect("Introduce1 arm must follow");
    let arm = &src[start..end];

    assert!(
        arm.contains("crate::obs::event_hs_intro_register()"),
        "IntroduceRegister arm must call the new argument-free obs counter: {}",
        arm
    );
    // Still calls the real registration logic — Part A must not change behavior,
    // only telemetry.
    assert!(
        arm.contains("hs.intro_registry.register("),
        "IntroduceRegister arm must still perform the actual registration"
    );
}

#[test]
fn no_other_forbidden_identifier_logged_in_introduce_register_arm() {
    let src = read_src("src/hs_relay.rs");
    let start = src
        .find("HsMessage::IntroduceRegister")
        .expect("IntroduceRegister arm must exist");
    let end = src[start..]
        .find("HsMessage::Introduce1")
        .map(|i| start + i)
        .expect("Introduce1 arm must follow");
    let arm = &src[start..end];

    // No print-family macro at all in this arm now — so by construction none
    // of these forbidden fields (circuit ID, session key, peer address) can
    // reach a log line from here. `from` and `session.circuit_key` do
    // legitimately appear as arguments to the real `register()` call just
    // above — that's fine; what matters is that neither reaches a macro that
    // would turn it into telemetry.
    assert!(
        !arm.contains("eprintln!(") && !arm.contains("println!("),
        "IntroduceRegister arm must not contain any print-family logging macro: {}",
        arm
    );
}

#[test]
fn event_hs_intro_register_counter_increments_with_no_identifier_argument() {
    // The function signature itself takes no arguments — by construction it
    // cannot be passed a circuit ID or any other identifier. This test
    // documents the observable effect, matching the existing pattern for
    // every other obs.rs event function.
    let before = obs::snapshot().hs_intro_registrations;
    obs::event_hs_intro_register();
    obs::event_hs_intro_register();
    let after = obs::snapshot();
    assert_eq!(after.hs_intro_registrations, before + 2);
}

#[test]
fn prometheus_output_after_hs_intro_register_carries_no_prohibited_label() {
    obs::event_hs_intro_register();
    let out = obs::render_prometheus();
    assert!(
        out.contains("zp_hs_intro_registrations_total"),
        "the new counter must be exposed on the metrics endpoint"
    );
    for forbidden in [
        "peer",
        "circuit",
        "cid",
        "destination",
        "addr",
        "upstream",
        "pubkey",
    ] {
        assert!(
            !out.contains(forbidden),
            "prohibited label `{}` present in metrics output",
            forbidden
        );
    }
}

// ── Part B evidence: no replay-detection material on the splice wire path ──

#[test]
fn relay_cell_wire_format_carries_no_sequence_or_nonce_field() {
    // RelayCell is the actual wire struct the rendezvous-splice path forwards
    // (hs_relay.rs's `RelayPayload::Data` arm). Its serialized form is
    // exactly [MSG_RELAY][4-byte circuit_id][blob] — round-trip it and prove
    // there is no room for, or presence of, a sequence/nonce field distinct
    // from the opaque blob.
    let cell = RelayCell {
        circuit_id: 0x1234_5678,
        blob: vec![0xAAu8; 37],
    };
    let wire = cell.serialize();
    // 1 (MSG_RELAY) + 4 (circuit_id) + 37 (blob) — nothing else.
    assert_eq!(wire.len(), 1 + 4 + 37);

    let back = RelayCell::deserialize(&wire).expect("round trip must succeed");
    assert_eq!(back.circuit_id, cell.circuit_id);
    assert_eq!(back.blob, cell.blob);

    // A struct-literal construction with only these two fields is exhaustive —
    // if a sequence/nonce field existed on RelayCell, this would fail to
    // compile without listing it.
    let RelayCell {
        circuit_id: _,
        blob: _,
    } = cell;
}

#[test]
fn circuit_ref_and_rendezvous_entry_carry_no_sequence_field() {
    // CircuitRef is what the rendezvous table stores per leg of a spliced
    // pair; exhaustive struct-literal construction proves its exact field
    // set (addr, circuit_id, circuit_key) — no monotonic counter anywhere
    // for a SlidingReplayWindow-style check to consume.
    let cr = CircuitRef {
        addr: "127.0.0.1:9001".parse().unwrap(),
        circuit_id: 42,
        circuit_key: [7u8; 32],
    };
    let CircuitRef {
        addr: _,
        circuit_id: _,
        circuit_key: _,
    } = cr;
}

#[test]
fn rendezvous_establish_then_join_is_single_use_protected_and_unaffected_by_part_a() {
    // The establish/join handshake step (distinct from the ongoing spliced
    // Data forwarding Part B examined) already has real, working replay
    // protection via its Waiting -> Joined state machine — a second join()
    // for the same cookie is rejected. This proves that pre-existing
    // protection is intact and untouched by the Part A logging fix.
    let table = RendezvousTable::new();
    let cookie = RendezvousCookie([9u8; 32]);
    let client = CircuitRef {
        addr: "127.0.0.1:9001".parse().unwrap(),
        circuit_id: 1,
        circuit_key: [1u8; 32],
    };
    let service_first = CircuitRef {
        addr: "127.0.0.1:9002".parse().unwrap(),
        circuit_id: 2,
        circuit_key: [2u8; 32],
    };
    let service_replay = CircuitRef {
        addr: "127.0.0.1:9003".parse().unwrap(),
        circuit_id: 3,
        circuit_key: [3u8; 32],
    };

    table
        .establish(cookie, client.clone())
        .expect("first establish must succeed");
    let joined_client = table
        .join(&cookie, service_first)
        .expect("first join must succeed");
    assert_eq!(
        joined_client, client,
        "join must return the original client circuit ref"
    );

    let second = table.join(&cookie, service_replay);
    assert!(
        second.is_err(),
        "a second join() for an already-joined cookie must be rejected (replay of the join step)"
    );
}

// ── Scope containment: Part A did not touch splice-forwarding logic ────────

#[test]
fn splice_forward_logic_in_hs_relay_is_present_and_unaffected_by_the_intro_register_fix() {
    // Master Phase, Part 2 replaced the direct `get_other_circuit(cid)` call
    // in this block with the replay-checked `check_splice_and_replay`, so
    // this test (originally written for Part A alone) now asserts the
    // current, post-Part-2 shape instead of the pre-Part-2 one — see
    // tests/hidden_service_master_phase_tests.rs for the new replay-specific
    // coverage this block's behavior actually needs.
    let src = read_src("src/hs_relay.rs");
    let marker = "Spliced rendezvous circuit forwarding";
    let start = src.find(marker).unwrap_or_else(|| {
        panic!(
            "splice-forwarding comment `{}` must still be present",
            marker
        )
    });
    let tail = &src[start..];
    let end = tail
        .find("Exit node")
        .map(|i| start + i)
        .expect("splice arm must be followed by the exit-node handling code");
    let block = &src[start..end];

    assert!(block.contains("check_splice_and_replay(cid, &raw)"));
    assert!(block.contains("crate::crypto::onion_encrypt(&other_cr.circuit_key, &raw, None)"));
    assert!(block.contains("socket.send_to(&out, other_cr.addr)"));
    assert!(block.contains("SpliceForward::Replay"));
}
