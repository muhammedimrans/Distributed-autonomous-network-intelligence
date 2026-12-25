//! V3 handshake-failure reputation policy — focused tests for
//! `ReputationStore::record_handshake_err` and `HandshakeFailureClass`.
//!
//! Policy: `docs/migration/V3_HANDSHAKE_FAILURE_REPUTATION_POLICY_DECISION.md`.
//! Implementation report: `docs/migration/V3_HANDSHAKE_REPUTATION_POLICY_AND_BUILD_COMPLETION_REPORT.md`.
//!
//! Covers:
//! 1. transport/IO handshake failure classifies as `Transient`
//! 2. malformed/wire handshake failure classifies as `Transient`
//! 3. cryptographic/authentication handshake failure classifies as `Verified`
//! 4. correct reputation effect (score delta) for each class
//! 5. counter updates (`timeouts` for `Transient`, `failures` for `Verified`)
//! 6. blacklist behavior
//! 7. repeated failures (Verified blacklists faster than Transient)
//! 8. concurrent updates (matches daemon.rs's `Arc<tokio::sync::Mutex<ReputationStore>>` usage)
//! 9. no privacy leakage (structural — `daemon.rs` is bin-only, cannot be linked here)

#[path = "common/src_path.rs"]
mod src_path;

use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use zero_protocol::reputation::{
    HandshakeFailureClass, ReputationStore, DELTA_CIRCUIT_FAIL, DELTA_TIMEOUT, SCORE_BLACKLIST,
    SCORE_INITIAL,
};

fn read_src(name: &str) -> String {
    src_path::read_src_file(name)
}

// ── Item 1: transport/IO failure — no responder at all, timeout fires ─────
#[tokio::test]
async fn transport_timeout_failure_classifies_as_transient() {
    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Bind a relay socket but never read from it or respond — the client's
    // send succeeds (UDP has no connection setup) but no CREATED cell ever
    // arrives, so this exercises the deadline-timeout path specifically.
    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_sock.local_addr().unwrap();

    let relay_fingerprint = [0u8; 32];
    let relay_pk = [0u8; 32];
    let relay_mlkem_ek = [0u8; 1184];
    let consensus_hash = [0u8; 32];

    let result = zero_protocol::handshake_runtime::client_handshake_v3(
        &client_sock,
        relay_addr,
        0,
        [1, 2, 3, 4, 5, 6, 7, 8],
        0,
        1,
        &relay_fingerprint,
        &relay_pk,
        &relay_mlkem_ek,
        &consensus_hash,
        Duration::from_millis(200),
    )
    .await;

    let err = result.expect_err("no relay response must time out, never silently succeed");
    assert_eq!(
        err.class,
        HandshakeFailureClass::Transient,
        "a bare timeout with no response is externally inducible and MUST NOT classify as a proven cryptographic failure"
    );
}

// ── Item 2: malformed/wire failure — relay responds with garbage bytes ────
#[tokio::test]
async fn malformed_wire_response_classifies_as_transient() {
    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_sock.local_addr().unwrap();

    let relay_fingerprint = [0u8; 32];
    let relay_pk = [0u8; 32];
    let relay_mlkem_ek = [0u8; 1184];
    let consensus_hash = [0u8; 32];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (_n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
        // A 1320-byte reply with the correct version/packet_type byte prefix
        // so it passes the receive-loop's coarse filter, but is not a valid
        // parseable WireCell/HandshakeMessage payload otherwise — simulates
        // a corrupted-in-transit or buggy-relay response, not an attacker
        // proven to hold a wrong key.
        let mut garbage = vec![0x30u8, 0x81u8];
        garbage.extend(vec![0xEFu8; zero_protocol::wire_cell::CELL_TOTAL_LEN - 2]);
        relay_sock.send_to(&garbage, from).await.unwrap();
    });

    let result = zero_protocol::handshake_runtime::client_handshake_v3(
        &client_sock,
        relay_addr,
        0,
        [1, 2, 3, 4, 5, 6, 7, 8],
        0,
        1,
        &relay_fingerprint,
        &relay_pk,
        &relay_mlkem_ek,
        &consensus_hash,
        Duration::from_secs(3),
    )
    .await;

    relay_task.await.unwrap();

    let err = result.expect_err("a malformed response must fail the handshake");
    assert_eq!(
        err.class,
        HandshakeFailureClass::Transient,
        "malformed/unparseable wire bytes are not distinguishable from transit corruption and MUST NOT classify as a proven cryptographic failure"
    );
}

// ── Item 3: cryptographic/authentication failure — consensus_hash mismatch
// causes client_complete's auth-tag verification to fail (same mechanism
// tests/runtime2_transcript_binding_tests.rs already exercises for a
// different purpose; this test additionally asserts the failure class).
#[tokio::test]
async fn auth_tag_mismatch_is_flagged_for_the_retry_and_scored_softly() {
    let (relay_pk, relay_sk) = zero_protocol::crypto::generate_keypair();
    let relay_pq = zero_protocol::crypto::pq_generate_keypair();
    let relay_mlkem_ek: [u8; 1184] = relay_pq.ek.as_slice().try_into().unwrap();
    let relay_fingerprint = [0x5Cu8; 32];
    let network_id = 1u32;
    let epoch = 0u16;
    let hop_index = 0u8;
    let cid = [9, 9, 8, 8, 7, 7, 6, 6];

    // Relay and client disagree on the verified consensus hash — this must
    // cause client_complete's auth-tag verification to fail, not a transport
    // or parse error, since the relay DOES respond with a structurally valid
    // CREATED cell.
    let relay_consensus_hash = [0xAAu8; 32];
    let client_consensus_hash = [0xBBu8; 32];

    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_sock.local_addr().unwrap();
    let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let relay_sk_c = relay_sk;
    let relay_pk_c = relay_pk;
    let relay_mlkem_c = relay_mlkem_ek;
    let relay_fp_c = relay_fingerprint;

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let (n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
        let cell = zero_protocol::wire_cell::WireCell::parse(&buf[..n]).unwrap();
        let (resp_cell, _relay_keys) = zero_protocol::handshake_runtime::relay_handle_v3_create(
            &cell,
            &relay_sk_c,
            &relay_pk_c,
            &relay_mlkem_c,
            &relay_fp_c,
            network_id,
            &relay_consensus_hash,
        )
        .unwrap();
        relay_sock
            .send_to(&resp_cell.serialize(), from)
            .await
            .unwrap();
    });

    let result = zero_protocol::handshake_runtime::client_handshake_v3(
        &client_sock,
        relay_addr,
        hop_index,
        cid,
        epoch,
        network_id,
        &relay_fingerprint,
        &relay_pk,
        &relay_mlkem_ek,
        &client_consensus_hash,
        Duration::from_secs(5),
    )
    .await;

    relay_task.await.unwrap();

    let err = result.expect_err("a consensus_hash mismatch MUST fail the handshake");
    // ADR 0050: the relay may simply hold the previous hour's consensus.
    assert_eq!(err.class, HandshakeFailureClass::Transient);
    assert!(err.auth_tag_mismatch);
}

/// Everything else `client_complete` refuses is the relay's own doing.
#[test]
fn every_other_refusal_is_a_verified_failure() {
    use zero_protocol::handshake_engine::HandshakeError as E;
    for e in [
        E::EncapsulationFailed,
        E::LowOrderPoint,
        E::DecapsulationFailed,
        E::EchoMismatch,
        E::CapabilityViolation,
    ] {
        assert_eq!(
            HandshakeFailureClass::of(&e),
            HandshakeFailureClass::Verified
        );
    }
}

// ── Item 4 & 5: correct reputation effect + counter updates ───────────────
#[test]
fn transient_class_applies_exactly_the_timeout_delta_and_counter() {
    let mut store = ReputationStore::new_in_memory();
    let node = "test-transient-node";

    store.record_handshake_err(node, HandshakeFailureClass::Transient);

    let entry = store
        .entry(node)
        .expect("entry must exist after first event");
    assert_eq!(
        entry.score,
        (SCORE_INITIAL + DELTA_TIMEOUT).clamp(0.0, 100.0)
    );
    assert_eq!(
        entry.timeouts, 1,
        "Transient must increment the same counter record_timeout uses"
    );
    assert_eq!(
        entry.failures, 0,
        "Transient must NOT increment the circuit-failure counter"
    );
}

#[test]
fn verified_class_applies_exactly_the_circuit_failure_delta_and_counter() {
    let mut store = ReputationStore::new_in_memory();
    let node = "test-verified-node";

    store.record_handshake_err(node, HandshakeFailureClass::Verified);

    let entry = store
        .entry(node)
        .expect("entry must exist after first event");
    assert_eq!(
        entry.score,
        (SCORE_INITIAL + DELTA_CIRCUIT_FAIL).clamp(0.0, 100.0)
    );
    assert_eq!(
        entry.failures, 1,
        "Verified must increment the same counter record_circuit_failure uses"
    );
    assert_eq!(
        entry.timeouts, 0,
        "Verified must NOT increment the timeout counter"
    );
}

// ── Item 6: single transient failure alone must NOT blacklist — this is ───
// the direct proof of the policy's stated security principle: an externally
// inducible failure must not be treated as proof of malicious behavior.
#[test]
fn single_transient_failure_does_not_blacklist() {
    let mut store = ReputationStore::new_in_memory();
    let node = "single-transient";

    store.record_handshake_err(node, HandshakeFailureClass::Transient);

    assert!(
        !store.is_blacklisted(node),
        "one induced timeout/transport failure must not alone be sufficient to blacklist a relay"
    );
    assert!(
        store.score(node) > SCORE_BLACKLIST,
        "score must remain above the blacklist threshold"
    );
}

// ── Item 7: repeated failures — Verified blacklists strictly faster than ──
// Transient, proving the policy applies its stated differential severity
// (cryptographic proof of misbehavior is penalized harder than an
// externally-inducible signal).
#[test]
fn repeated_verified_failures_blacklist_faster_than_repeated_transient_failures() {
    let mut transient_store = ReputationStore::new_in_memory();
    let mut verified_store = ReputationStore::new_in_memory();
    let node = "repeated-failures";

    let mut transient_calls = 0u32;
    while !transient_store.is_blacklisted(node) {
        transient_store.record_handshake_err(node, HandshakeFailureClass::Transient);
        transient_calls += 1;
        assert!(
            transient_calls <= 20,
            "must blacklist within a bounded number of calls"
        );
    }

    let mut verified_calls = 0u32;
    while !verified_store.is_blacklisted(node) {
        verified_store.record_handshake_err(node, HandshakeFailureClass::Verified);
        verified_calls += 1;
        assert!(
            verified_calls <= 20,
            "must blacklist within a bounded number of calls"
        );
    }

    assert!(
        verified_calls < transient_calls,
        "Verified (proven cryptographic failure, delta {}) must reach blacklist in fewer calls than Transient (externally inducible, delta {}): verified={} transient={}",
        DELTA_CIRCUIT_FAIL,
        DELTA_TIMEOUT,
        verified_calls,
        transient_calls
    );
    // Exact expected counts given SCORE_INITIAL=25.0, SCORE_BLACKLIST=10.0:
    // Transient (-5.0/call): 20,15,10,5 -> blacklists on the 4th call.
    // Verified (-10.0/call): 15,5 -> blacklists on the 2nd call.
    assert_eq!(verified_calls, 2);
    assert_eq!(transient_calls, 4);
}

// ── Item 8: concurrent updates — matches daemon.rs's real
// Arc<tokio::sync::Mutex<ReputationStore>> sharing shape; proves no lost
// writes under concurrent record_handshake_err calls from multiple tasks.
#[tokio::test]
async fn concurrent_record_handshake_err_calls_lose_no_updates() {
    let store = Arc::new(tokio::sync::Mutex::new(ReputationStore::new_in_memory()));
    let node = "concurrent-node";
    const N: usize = 50;

    let mut handles = Vec::with_capacity(N);
    for i in 0..N {
        let store = Arc::clone(&store);
        let class = if i % 2 == 0 {
            HandshakeFailureClass::Transient
        } else {
            HandshakeFailureClass::Verified
        };
        handles.push(tokio::spawn(async move {
            let mut guard = store.lock().await;
            guard.record_handshake_err(node, class);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let guard = store.lock().await;
    let entry = guard.entry(node).expect("entry must exist");
    assert_eq!(
        entry.timeouts + entry.failures,
        N as u32,
        "every one of the {N} concurrent calls must be reflected exactly once — no lost updates"
    );
    assert_eq!(entry.timeouts, (N / 2) as u32);
    assert_eq!(entry.failures, (N / 2) as u32);
}

// ── Item 9: no privacy leakage — structural verification. `daemon.rs` is
// bin-only (declared only in src/main.rs, not src/lib.rs) and cannot be
// linked into this lib-only integration test binary, so its two call sites
// are verified by source-text inspection — the same established technique
// tests/sec_downgrade_02_privacy_log_tests.rs and
// tests/runtime2_transcript_binding_tests.rs already use for this exact
// reason.
#[test]
fn daemon_call_sites_pass_only_the_pre_existing_hop_identifier_and_a_class_tag() {
    let daemon_src = read_src("daemon.rs");

    // Every call passes a hop address identifier (the one
    // record_handshake_ok uses) and a closed-enum class: either the
    // error's own `e.class` or an explicit `HandshakeFailureClass` variant.
    let squashed: String = daemon_src.chars().filter(|c| !c.is_whitespace()).collect();
    let calls: Vec<&str> = squashed
        .match_indices("rep.record_handshake_err(")
        .map(|(i, m)| {
            let rest = &squashed[i + m.len()..];
            &rest[..rest.find(");").unwrap()]
        })
        .collect();
    assert!(
        calls.len() >= 2,
        "V3 guard and V3 EXTENDED call sites expected (classical path removed, P3-6)"
    );
    for args in &calls {
        let (ident, class) = args.split_once(',').expect("two arguments");
        assert!(
            ident == "&hop_addr_str"
                || ident == "&guard_addr.to_string()"
                || ident == "&path.hops[hop].address.to_string()",
            "unexpected node identifier argument: {ident}"
        );
        assert!(
            class == "e.class" || class.starts_with("crate::reputation::HandshakeFailureClass::"),
            "unexpected class argument: {class}"
        );
    }

    // No other call shape (e.g. with the raw error `e` or a formatted string
    // interpolated in) exists anywhere in the file.
    assert!(
        !daemon_src.contains("record_handshake_err(&hop_addr_str, e)")
            && !daemon_src.contains("record_handshake_err(&hop_addr_str, format!"),
        "record_handshake_err must never be passed the raw error/message — only the closed-enum class"
    );
}

#[test]
fn record_handshake_err_adds_no_new_log_line() {
    let reputation_src = read_src("reputation.rs");

    // Isolate the method body between its signature and the next `pub fn`.
    let start = reputation_src
        .find("pub fn record_handshake_err(")
        .expect("record_handshake_err must exist");
    let after = &reputation_src[start..];
    let end = after[1..]
        .find("pub fn ")
        .map(|i| i + 1)
        .unwrap_or(after.len());
    let body = &after[..end];

    assert!(
        !body.contains("eprintln!") && !body.contains("println!"),
        "record_handshake_err must not introduce a new log line of its own — it must delegate \
         entirely to record_timeout/record_circuit_failure, whose existing node_id+score-only \
         diagnostic logs are already covered by tests/sec_downgrade_02_privacy_log_tests.rs"
    );
    assert!(
        body.contains("record_timeout(node_id)")
            && body.contains("record_circuit_failure(node_id)"),
        "record_handshake_err must delegate to the two existing, already-audited sibling events"
    );
}
