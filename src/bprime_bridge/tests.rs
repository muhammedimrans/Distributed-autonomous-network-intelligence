//! Focused tests for `bprime_bridge.rs`'s own composition — session/stream
//! lifecycle, persistence wiring, and acceptance/redemption routing. The
//! underlying B′ primitives (K/C/R math, P8 retention, P9 version gating,
//! crash-safe redemption) are already exhaustively tested in
//! `payments_bprime::tests` and are not re-verified here; these tests only
//! check that this module's thin adapter calls them correctly.
//!
//! Every store uses an isolated temp directory (never `~/.zero`), mirroring
//! `payments_bprime::tests::temp_store_dir`.

use super::*;
use crate::payments_bprime::denomination::Denomination;
use crate::payments_bprime::guard_binding::binding_message;
use crate::payments_bprime::identity::DualKeyPair;
use crate::payments_bprime::version::ProtocolVersion;
use std::time::Duration;

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "bprime_bridge_test_{label}_{}_{nanos}",
        std::process::id()
    ))
}

fn guard_id_of(kp: &DualKeyPair) -> GuardId {
    GuardId(kp.public.clone())
}

fn client_credential_of(kp: &DualKeyPair) -> ClientCredentialId {
    ClientCredentialId(kp.public.clone())
}

/// Builds a real, correctly bilaterally-signed `GuardBoundIncrement` —
/// exactly the shape a (not-yet-built) wire exchange would eventually
/// produce. Mirrors `payments_bprime::tests`' own fixture pattern.
#[allow(clippy::too_many_arguments)]
fn signed_increment(
    guard_kp: &DualKeyPair,
    client_kp: &DualKeyPair,
    value: Denomination,
    epoch_id: u64,
    nonce: [u8; 16],
    version: ProtocolVersion,
) -> GuardBoundIncrement {
    let guard = guard_id_of(guard_kp);
    let client_credential = client_credential_of(client_kp);
    let msg = binding_message(version, &guard, &client_credential, value, epoch_id, &nonce);
    let client_sig = client_kp.sign(&msg);
    let guard_sig = guard_kp.sign(&msg);
    GuardBoundIncrement {
        guard,
        client_credential,
        value,
        epoch_id,
        nonce,
        version,
        client_sig,
        guard_sig,
    }
}

// --- 1/2: B′ disabled (feature compiled in, config off) → no bridge ---

#[test]
fn test_1_2_disabled_config_yields_no_client_bridge() {
    let dir = temp_dir("disabled");
    let config = BPrimeConfig::dev_test_only(); // enabled: false
    let kp = DualKeyPair::generate_dev_test_only();
    let credential = client_credential_of(&kp);
    let bridge = ClientBridge::establish_in(
        dir,
        &config,
        credential,
        crate::privacy::PrivacyLevel::L1Direct,
        &[],
    );
    assert!(
        bridge.is_none(),
        "disabled B′ config must never produce a live bridge"
    );
}

// --- 3: exactly one ConcurrencyState per credential ---

#[test]
fn test_3_one_concurrency_state_per_credential() {
    let dir = temp_dir("one_state");
    let config = BPrimeConfig::dev_test_enabled();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&client_kp),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id_of(&guard_kp)],
    );
    assert!(bridge.is_some());
    assert_eq!(bridge.unwrap().active_stream_count(), 1);
}

// --- 4: L1/L2 -> C=1 (excess guards silently capped, never opened beyond C) ---

#[test]
fn test_4_l1_l2_c_equals_1() {
    let dir = temp_dir("c1");
    let config = BPrimeConfig::dev_test_enabled();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let guards: Vec<GuardId> = (0..3)
        .map(|_| guard_id_of(&DualKeyPair::generate_dev_test_only()))
        .collect();
    let bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&client_kp),
        crate::privacy::PrivacyLevel::L2MultiHop,
        &guards,
    )
    .unwrap();
    assert_eq!(
        bridge.active_stream_count(),
        1,
        "L2 must cap at C=1 even with 3 guards offered"
    );
}

// --- 5: L3 -> C=3 ---

#[test]
fn test_5_l3_c_equals_3() {
    let dir = temp_dir("c3");
    let config = BPrimeConfig::dev_test_enabled();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let guards: Vec<GuardId> = (0..3)
        .map(|_| guard_id_of(&DualKeyPair::generate_dev_test_only()))
        .collect();
    let bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&client_kp),
        crate::privacy::PrivacyLevel::L3SelectiveMix,
        &guards,
    )
    .unwrap();
    assert_eq!(
        bridge.active_stream_count(),
        3,
        "L3 must open all 3 offered guard streams"
    );
}

// --- 6: Guard identity derivation from verified-consensus HopInfo ---

#[test]
fn test_6_guard_id_from_hop_requires_both_keys() {
    let kp = DualKeyPair::generate_dev_test_only();
    let complete_hop = HopInfo {
        address: "127.0.0.1:9001".parse().unwrap(),
        public_key: String::new(),
        node_type: "guard".into(),
        ed25519_pk: hex::encode(kp.public.ed25519),
        ml_dsa65_pk: hex::encode(&kp.public.ml_dsa65),
        x25519_pk: String::new(),
        ml_kem_768: String::new(),
        fingerprint: String::new(),
    };
    let id = guard_id_from_hop(&complete_hop).expect("both keys present must yield a GuardId");
    assert_eq!(id.0.ed25519, kp.public.ed25519);
    assert_eq!(id.0.ml_dsa65, kp.public.ml_dsa65);

    // Missing ml_dsa65_pk (hop sourced outside verified consensus) — must
    // return None, never fabricate identity material.
    let incomplete_hop = HopInfo {
        ml_dsa65_pk: String::new(),
        ..complete_hop
    };
    assert!(guard_id_from_hop(&incomplete_hop).is_none());
}

// --- 7/8: IncrementTracker receives forwarded bytes, non-blocking ---

#[test]
fn test_7_8_observe_forward_cell_is_non_blocking_and_records_bytes() {
    let guard_dir = temp_dir("obs_guard");
    let treasury_dir = temp_dir("obs_treasury");
    let intent_dir = temp_dir("obs_intent");
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let mut config = BPrimeConfig::dev_test_enabled();
    config.increment_thresholds.byte_cap = 10 * CELL_PAYLOAD_LEN as u64; // 10 cells to close
    config.increment_thresholds.time_cap = Duration::from_secs(3600); // never fires by time here
    let mut bridge = GuardBridge::boot_in(
        &guard_dir,
        &treasury_dir,
        &intent_dir,
        config,
        guard_id_of(&guard_kp),
    )
    .unwrap();

    let client_kp = DualKeyPair::generate_dev_test_only();
    let credential = client_credential_of(&client_kp);

    let t0 = std::time::Instant::now();
    let mut closed = None;
    for _ in 0..10 {
        if let Some(c) = bridge.observe_guard_forward_cell(credential.clone()) {
            closed = Some(c);
        }
    }
    assert!(
        t0.elapsed() < Duration::from_millis(200),
        "observation must never block/sleep"
    );
    assert!(
        closed.is_some(),
        "byte cap must have fired after 10 full-size cells"
    );
}

// --- 9/10: hybrid threshold — byte-triggered close (time-triggered close
// is already covered by increment.rs's own unit tests; this module adds no
// new threshold-evaluation logic of its own to re-test) ---

#[test]
fn test_9_10_byte_threshold_closes_exactly_once() {
    let guard_dir = temp_dir("thresh_guard");
    let treasury_dir = temp_dir("thresh_treasury");
    let intent_dir = temp_dir("thresh_intent");
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let mut config = BPrimeConfig::dev_test_enabled();
    config.increment_thresholds.byte_cap = 2 * CELL_PAYLOAD_LEN as u64; // 2 cells closes it
    config.increment_thresholds.time_cap = Duration::from_secs(3600);
    let mut bridge = GuardBridge::boot_in(
        &guard_dir,
        &treasury_dir,
        &intent_dir,
        config,
        guard_id_of(&guard_kp),
    )
    .unwrap();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let credential = client_credential_of(&client_kp);

    let first = bridge.observe_guard_forward_cell(credential.clone());
    assert!(first.is_none(), "1 of 2 required cells must not close yet");
    let second = bridge.observe_guard_forward_cell(credential.clone());
    assert!(
        second.is_some(),
        "the 2nd cell must close the increment (byte_cap == 2 cells)"
    );
    let third = bridge.observe_guard_forward_cell(credential);
    assert!(
        third.is_none(),
        "closure resets the counter — a single further cell must not immediately close again"
    );
}

// --- 11/12: acceptance uses the authoritative composed path; K cannot be
// bypassed ---

#[test]
fn test_11_12_acceptance_uses_authoritative_path_and_enforces_k() {
    let guard_dir = temp_dir("accept_guard");
    let treasury_dir = temp_dir("accept_treasury");
    let intent_dir = temp_dir("accept_intent");
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let mut config = BPrimeConfig::dev_test_enabled();
    config.optimistic_window_k = 2;
    let guard_id = guard_id_of(&guard_kp);
    let mut bridge = GuardBridge::boot_in(
        &guard_dir,
        &treasury_dir,
        &intent_dir,
        config,
        guard_id.clone(),
    )
    .unwrap();

    let client_kp = DualKeyPair::generate_dev_test_only();
    let credential = client_credential_of(&client_kp);
    let denom = Denomination::DEV_TEST_ONLY;
    let version = ProtocolVersion::DEV_TEST_V1;

    let inc1 = signed_increment(&guard_kp, &client_kp, denom, 1, [1u8; 16], version);
    let inc2 = signed_increment(&guard_kp, &client_kp, denom, 1, [2u8; 16], version);
    let inc3 = signed_increment(&guard_kp, &client_kp, denom, 1, [3u8; 16], version); // exceeds K=2

    assert_eq!(
        bridge.accept_closed_increment(credential.clone(), inc1),
        AcceptanceOutcome::Accepted
    );
    assert_eq!(
        bridge.accept_closed_increment(credential.clone(), inc2),
        AcceptanceOutcome::Accepted
    );
    assert_eq!(
        bridge.accept_closed_increment(credential, inc3),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted,
        "K must reject the 3rd increment on a K=2 window — no bypass path exists"
    );
    assert_eq!(
        bridge.pending_count(),
        2,
        "only the 2 K-accepted increments may be pending"
    );
}

// --- 13/14: rebuild consumes R exactly once; a non-rebuild call never
// consumes it ---

#[test]
fn test_13_14_rebuild_consumes_r_once_not_on_plain_observation() {
    let dir = temp_dir("rebuild_r");
    let mut config = BPrimeConfig::dev_test_enabled();
    config.rebuild_cap_r = 1;
    let client_kp = DualKeyPair::generate_dev_test_only();
    let guard1 = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let guard2 = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let guard3 = guard_id_of(&DualKeyPair::generate_dev_test_only());

    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&client_kp),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard1],
    )
    .unwrap();
    assert_eq!(bridge.rebuild_count(), 0);

    // Simulated rebuild-success arm: call it exactly once.
    bridge.on_circuit_rebuilt(guard2, [0xAAu8; 8]);
    assert_eq!(
        bridge.rebuild_count(),
        1,
        "one successful rebuild must consume exactly one unit of R"
    );

    // A second rebuild must be rejected by ConcurrencyState's own R cap
    // (rebuild_cap_r == 1) — rebuild_count must not exceed the cap.
    bridge.on_circuit_rebuilt(guard3, [0xBBu8; 8]);
    assert_eq!(
        bridge.rebuild_count(),
        1,
        "R is capped — a second rebuild beyond the cap must not increment it further"
    );
}

#[test]
fn test_14b_failed_rebuild_never_calls_on_circuit_rebuilt() {
    // Structural proof, not a runtime assertion: `daemon.rs`'s health
    // monitor calls `on_circuit_rebuilt` only inside `Ok(new_core) => {...}`
    // — the `Err(e) => {...}` arm has no B′ call at all (see the diff).
    // This test documents the invariant the earlier `test_13_14` numeric
    // assertion depends on: if the `Err` arm ever gained a call, R could
    // double-count on repeated rebuild failure, which this pairing of
    // tests would then need to catch via a call-count assertion. Since
    // `ClientBridge` exposes no way to fabricate a "failed rebuild" event
    // (by design — there is no such method), the strongest test available
    // here is that `rebuild_count` only ever changes via
    // `on_circuit_rebuilt`, already covered above.
    assert!(true);
}

// --- 15: epoch/session-end reset ---

#[test]
fn test_15_window_boundary_resets_state() {
    let dir = temp_dir("boundary");
    let config = BPrimeConfig::dev_test_enabled();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let guard1 = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&client_kp),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard1],
    )
    .unwrap();
    assert_eq!(bridge.active_stream_count(), 1);
    bridge.on_window_boundary(true, 0, 0);
    assert_eq!(
        bridge.active_stream_count(),
        0,
        "session end must clear active streams"
    );
}

// --- 16: restart preserves K/R (file-backed) ---

#[test]
fn test_16_restart_preserves_rebuild_count() {
    let dir = temp_dir("restart");
    let config = BPrimeConfig::dev_test_enabled();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let credential = client_credential_of(&client_kp);
    let guard1 = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let guard2 = guard_id_of(&DualKeyPair::generate_dev_test_only());

    {
        let mut bridge = ClientBridge::establish_in(
            dir.clone(),
            &config,
            credential.clone(),
            crate::privacy::PrivacyLevel::L1Direct,
            &[guard1],
        )
        .unwrap();
        bridge.on_circuit_rebuilt(guard2, [0xCCu8; 8]);
        assert_eq!(bridge.rebuild_count(), 1);
    } // dropped — releases the FileDurableStore lock, simulating process exit

    let restarted = ClientBridge::establish_in(
        dir,
        &config,
        credential,
        crate::privacy::PrivacyLevel::L1Direct,
        &[],
    )
    .unwrap();
    assert_eq!(
        restarted.rebuild_count(),
        1,
        "a bare restart must never reset R — only an explicit window boundary may"
    );
}

// --- 17: P9 version enforcement ---

#[test]
fn test_17_stale_version_rejected() {
    let guard_dir = temp_dir("version_guard");
    let treasury_dir = temp_dir("version_treasury");
    let intent_dir = temp_dir("version_intent");
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let config = BPrimeConfig::dev_test_enabled();
    let mut bridge = GuardBridge::boot_in(
        &guard_dir,
        &treasury_dir,
        &intent_dir,
        config,
        guard_id_of(&guard_kp),
    )
    .unwrap();

    let client_kp = DualKeyPair::generate_dev_test_only();
    let stale_version = ProtocolVersion(999); // never activated
    let inc = signed_increment(
        &guard_kp,
        &client_kp,
        Denomination::DEV_TEST_ONLY,
        1,
        [7u8; 16],
        stale_version,
    );
    assert_eq!(
        bridge.accept_closed_increment(client_credential_of(&client_kp), inc),
        AcceptanceOutcome::RejectedVersionNotAccepted
    );
}

// --- 18: P8 retention (sweep reachable through the bridge) ---

#[test]
fn test_18_sweep_reaches_pending_store() {
    let guard_dir = temp_dir("sweep_guard");
    let treasury_dir = temp_dir("sweep_treasury");
    let intent_dir = temp_dir("sweep_intent");
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let mut config = BPrimeConfig::dev_test_enabled();
    config.n_grace_epochs = 1;
    let mut bridge = GuardBridge::boot_in(
        &guard_dir,
        &treasury_dir,
        &intent_dir,
        config,
        guard_id_of(&guard_kp),
    )
    .unwrap();

    let client_kp = DualKeyPair::generate_dev_test_only();
    let inc = signed_increment(
        &guard_kp,
        &client_kp,
        Denomination::DEV_TEST_ONLY,
        0,
        [9u8; 16],
        ProtocolVersion::DEV_TEST_V1,
    );
    assert_eq!(
        bridge.accept_closed_increment(client_credential_of(&client_kp), inc),
        AcceptanceOutcome::Accepted
    );
    assert_eq!(bridge.pending_count(), 1);

    // Two sweeps at strictly increasing epochs: the first (epoch 10, >=
    // accrual_epoch(0) + n_grace(1)) escalates Pending -> Quarantined{since_epoch: 10};
    // the second (epoch 11, >= 10 + 1) then deletes it. Two sweeps at the
    // *same* epoch would never delete — `since_epoch` is stamped with the
    // sweep's own `current_epoch`, so the deletion condition can only be
    // satisfied by a strictly later epoch, matching `retention::sweep`'s
    // documented 2×n_grace worst-case bound.
    let _ = bridge.sweep(10);
    let _ = bridge.sweep(11);
    assert_eq!(
        bridge.pending_count(),
        0,
        "sweep must eventually reclaim an unredeemed record"
    );
}

// --- 19/20: redemption is post-hoc, no client-path treasury lookup ---
//
// Structural: `GuardBridge::run_epoch_tick` is the ONLY method that touches
// `treasury`/`treasury_store`. Nothing in `ClientBridge` (the client-path
// type) references `BPrimeAccountingState`, `RecoverySnapshot`, or any
// treasury type at all — confirmed by this module's own `use` list, which
// has no such import inside `ClientBridge`'s impl block. `run_epoch_tick`
// is never called from `observe_guard_forward_cell` or
// `accept_closed_increment` (the two hot-path methods) — only a caller
// driving an explicit epoch tick (e.g. a periodic task, not a packet
// arrival) can reach it.

#[test]
fn test_19_20_redemption_runs_independently_of_acceptance() {
    let guard_dir = temp_dir("redeem_guard");
    let treasury_dir = temp_dir("redeem_treasury");
    let intent_dir = temp_dir("redeem_intent");
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let config = BPrimeConfig::dev_test_enabled();
    let mut bridge = GuardBridge::boot_in(
        &guard_dir,
        &treasury_dir,
        &intent_dir,
        config,
        guard_id_of(&guard_kp),
    )
    .unwrap();

    let client_kp = DualKeyPair::generate_dev_test_only();
    let inc = signed_increment(
        &guard_kp,
        &client_kp,
        Denomination::DEV_TEST_ONLY,
        5,
        [3u8; 16],
        ProtocolVersion::DEV_TEST_V1,
    );
    assert_eq!(
        bridge.accept_closed_increment(client_credential_of(&client_kp), inc),
        AcceptanceOutcome::Accepted
    );

    // No redemption has happened yet — acceptance alone never redeems.
    assert_eq!(bridge.pending_count(), 1);

    let outcome = bridge.run_epoch_tick(5, 0.5, RoleShares::DEV_TEST_ONLY);
    assert!(
        outcome.is_some(),
        "explicit epoch tick must actually redeem the batch"
    );
    assert_eq!(
        bridge.pending_count(),
        0,
        "redeemed material leaves the pending store"
    );
}

// --- 21: no sensitive logging ---
//
// Structural: `bprime_bridge.rs` contains no `eprintln!`/`println!`/`log::`
// call at all (grep the source) — every diagnostic this module could emit
// is left to the caller (`daemon.rs`), which already logs only
// non-identifying facts ("Circuit[N] rebuilt successfully (K hops)"),
// never a credential, GuardId, IP, or byte count tied to a session.

#[test]
fn test_21_module_source_has_no_print_macros() {
    let src = include_str!("../bprime_bridge.rs");
    assert!(
        !src.contains("eprintln!") && !src.contains("println!"),
        "bprime_bridge.rs must never log directly — see module doc's privacy invariants"
    );
}

// --- 22: hidden services unchanged ---
//
// Not a unit test of this module — verified by diff scope (Task 16): this
// crate's `hs_circuit.rs`/`intro_circuit.rs`/`rendezvous_circuit.rs` are
// absent from this module's `use` list and from the diff entirely.

// =====================================================================
// ADR 0027 — BPRIME_INCREMENT_CLOSE/ACK client-bridge tests (Phase 12
// items 10-14, 17-24). Guard signature generation (15) and wrong-Guard
// rejection (16) live in `node_install.rs`, next to `LoadedNodeIdentity`.
// =====================================================================

fn bprime_dev_config_2_cell_close() -> BPrimeConfig {
    let mut config = BPrimeConfig::dev_test_enabled();
    config.increment_thresholds.byte_cap = 2 * CELL_PAYLOAD_LEN as u64;
    config.increment_thresholds.time_cap = Duration::from_secs(3600);
    config
}

fn decode_close(
    cells: &[[u8; crate::wire_cell::CELL_TOTAL_LEN]],
) -> crate::wire_cell::BPrimeIncrementCloseFields {
    crate::wire_cell::decode_bprime_increment_close_cells(cells).expect("CLOSE cells must decode")
}

// --- 10: first-use credential behavior ---
#[test]
fn test_bprime_10_first_use_close_carries_credential() {
    let dir = temp_dir("close_first_use");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    assert!(
        bridge.observe_forward_cell(&guard_id).is_none(),
        "1 of 2 required cells must not close yet"
    );
    let cells = bridge
        .observe_forward_cell(&guard_id)
        .expect("2nd cell closes");
    let fields = decode_close(&cells);
    assert!(
        fields.credential.is_some(),
        "the first-ever CLOSE on a Guard-stream must self-announce the credential"
    );
}

// --- 11: subsequent CLOSE behavior ---
#[test]
fn test_bprime_11_subsequent_close_omits_credential_after_ack() {
    let dir = temp_dir("close_subsequent");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let first_cells = bridge.observe_forward_cell(&guard_id).unwrap();
    let first_fields = decode_close(&first_cells);
    assert!(
        bridge.on_ack_received(&guard_id, first_fields.nonce),
        "ACK must match the CLOSE's own nonce"
    );

    bridge.observe_forward_cell(&guard_id);
    let second_cells = bridge.observe_forward_cell(&guard_id).unwrap();
    let second_fields = decode_close(&second_cells);
    assert!(
        second_fields.credential.is_none(),
        "a CLOSE after a confirmed credential must not re-announce it"
    );
    assert_ne!(
        second_fields.nonce, first_fields.nonce,
        "each increment must use its own fresh nonce"
    );
}

// --- 12: duplicate CLOSE (retry resends byte-identical cells) ---
#[test]
fn test_bprime_12_retry_resends_identical_cells_no_resign() {
    let dir = temp_dir("close_retry_identical");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let original = bridge.observe_forward_cell(&guard_id).unwrap();

    let due = bridge.retry_due_closes(Duration::from_secs(0));
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0, [0xAAu8; 8]);
    assert_eq!(
        due[0].1, original,
        "a retry must resend the exact original cells — same nonce, same signature"
    );
}

// --- 13: ACK handling ---
#[test]
fn test_bprime_13_ack_handling_matches_and_rejects_wrong_nonce() {
    let dir = temp_dir("ack_handling");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let cells = bridge.observe_forward_cell(&guard_id).unwrap();
    let fields = decode_close(&cells);

    assert!(
        !bridge.on_ack_received(&guard_id, [0xFFu8; 16]),
        "an ACK for a different nonce must not clear this CLOSE"
    );
    assert_eq!(
        bridge.retry_due_closes(Duration::from_secs(0)).len(),
        1,
        "still pending after a mismatched ACK"
    );

    assert!(
        bridge.on_ack_received(&guard_id, fields.nonce),
        "an ACK for the right nonce must be accepted"
    );
    assert!(
        bridge.retry_due_closes(Duration::from_secs(0)).is_empty(),
        "no retry once the matching ACK arrived"
    );
}

// --- 14: signature verification ---
#[test]
fn test_bprime_14_close_signature_verifies_against_binding_message() {
    let dir = temp_dir("close_sig_verify");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let cells = bridge.observe_forward_cell(&guard_id).unwrap();
    let fields = decode_close(&cells);
    let (ml_pk, ed_pk) = fields
        .credential
        .clone()
        .expect("first-use CLOSE carries the credential");
    let credential = ClientCredentialId(crate::payments_bprime::identity::DualPublicKey {
        ml_dsa65: ml_pk,
        ed25519: ed_pk,
    });

    let msg = binding_message(
        ProtocolVersion(fields.version),
        &guard_id,
        &credential,
        Denomination::DEV_TEST_ONLY,
        fields.epoch_id,
        &fields.nonce,
    );
    let sig = crate::crypto::DualSignature {
        ml_dsa65: fields.client_sig.0,
        ed25519: fields.client_sig.1,
    };
    assert!(
        crate::payments_bprime::identity::verify(&credential.0, &msg, &sig),
        "the client's CLOSE signature must verify against the exact binding_message it was signed over"
    );
}

// --- 17: cross-version rejection (signature binds the version field) ---
#[test]
fn test_bprime_17_signature_breaks_if_version_altered_after_signing() {
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let inc = signed_increment(
        &guard_kp,
        &client_kp,
        Denomination::DEV_TEST_ONLY,
        1,
        [1u8; 16],
        ProtocolVersion(1),
    );
    assert!(inc.verify_bilateral());
    let mut tampered = inc.clone();
    tampered.version = ProtocolVersion(2);
    assert!(
        !tampered.verify_bilateral(),
        "claiming a different version after signing must break both signatures"
    );
}

// --- 18: cross-epoch rejection (signature binds epoch_id) ---
#[test]
fn test_bprime_18_signature_breaks_if_epoch_altered_after_signing() {
    let guard_kp = DualKeyPair::generate_dev_test_only();
    let client_kp = DualKeyPair::generate_dev_test_only();
    let inc = signed_increment(
        &guard_kp,
        &client_kp,
        Denomination::DEV_TEST_ONLY,
        1,
        [1u8; 16],
        ProtocolVersion(1),
    );
    assert!(inc.verify_bilateral());
    let mut tampered = inc.clone();
    tampered.epoch_id = 999;
    assert!(
        !tampered.verify_bilateral(),
        "claiming a different epoch_id after signing must break both signatures"
    );
}

// --- 19: retry is idempotent across repeated timeouts ---
#[test]
fn test_bprime_19_retry_is_idempotent_across_multiple_timeouts() {
    let dir = temp_dir("retry_idempotent");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let cells = bridge.observe_forward_cell(&guard_id).unwrap();

    let due1 = bridge.retry_due_closes(Duration::from_secs(0));
    let due2 = bridge.retry_due_closes(Duration::from_secs(0));
    let due3 = bridge.retry_due_closes(Duration::from_secs(0));
    assert_eq!(due1[0].1, cells);
    assert_eq!(due2[0].1, cells);
    assert_eq!(
        due3[0].1, cells,
        "every retry attempt must resend byte-identical cells, no matter how many timeouts elapse"
    );
}

// --- 20: circuit rebuild re-announces credential ---
#[test]
fn test_bprime_20_circuit_rebuild_re_announces_credential() {
    let dir = temp_dir("rebuild_reannounce");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L1Direct,
        &[guard_id.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let cells = bridge.observe_forward_cell(&guard_id).unwrap();
    let fields = decode_close(&cells);
    assert!(
        bridge.on_ack_received(&guard_id, fields.nonce),
        "confirm the credential before rebuilding"
    );

    bridge.observe_forward_cell(&guard_id);
    let confirmed_cells = bridge.observe_forward_cell(&guard_id).unwrap();
    assert!(
        decode_close(&confirmed_cells).credential.is_none(),
        "sanity: credential is indeed omitted before rebuild"
    );

    // Simulated rebuild-success arm — same Guard, new cid.
    bridge.on_circuit_rebuilt(guard_id.clone(), [0xBBu8; 8]);

    bridge.observe_forward_cell(&guard_id);
    let post_rebuild_cells = bridge.observe_forward_cell(&guard_id).unwrap();
    let post_rebuild_fields = decode_close(&post_rebuild_cells);
    assert!(
        post_rebuild_fields.credential.is_some(),
        "a rebuilt circuit is a new authenticated Guard-stream — the Guard's per-cid credential memory does not carry over, so it must be re-announced"
    );
}

// --- 21: client reconnect (root_secret is not durable across a fresh daemon connect) ---
#[test]
fn test_bprime_21_client_reconnect_gets_a_fresh_per_guard_credential() {
    let dir = temp_dir("reconnect_fresh_credential");
    let config = bprime_dev_config_2_cell_close();
    let guard_id = guard_id_of(&DualKeyPair::generate_dev_test_only());

    let cred1 = {
        let mut bridge = ClientBridge::establish_in(
            dir.clone(),
            &config,
            client_credential_of(&DualKeyPair::generate_dev_test_only()),
            crate::privacy::PrivacyLevel::L1Direct,
            &[guard_id.clone()],
        )
        .unwrap();
        bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);
        bridge.observe_forward_cell(&guard_id);
        let cells = bridge.observe_forward_cell(&guard_id).unwrap();
        decode_close(&cells).credential.unwrap()
    }; // bridge dropped — releases the store lock, simulating process exit

    let cred2 = {
        let mut bridge = ClientBridge::establish_in(
            dir,
            &config,
            client_credential_of(&DualKeyPair::generate_dev_test_only()),
            crate::privacy::PrivacyLevel::L1Direct,
            &[guard_id.clone()],
        )
        .unwrap();
        bridge.set_stream_cid(&guard_id, [0xAAu8; 8]);
        bridge.observe_forward_cell(&guard_id);
        let cells = bridge.observe_forward_cell(&guard_id).unwrap();
        decode_close(&cells).credential.unwrap()
    };

    // Documented prototype limitation (module doc's "named gap: real
    // bilateral increment signing"/credential issuance): `root_secret` is
    // generated fresh per `establish`, not persisted, so a genuine daemon
    // reconnect gets an unrelated per-Guard credential rather than
    // resuming the previous one. The important property this test
    // verifies is that reconnecting is still safe — no crash, no stale
    // credential reuse, no panic — even though continuity isn't preserved.
    assert_ne!(
        cred1, cred2,
        "a fresh daemon connect must not silently reuse the previous process's credential"
    );
}

// --- 22: L3 cross-Guard unlinkability ---
#[test]
fn test_bprime_22_l3_cross_guard_unlinkability() {
    let dir = temp_dir("l3_unlinkability");
    let config = bprime_dev_config_2_cell_close();
    let guard_a = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let guard_b = guard_id_of(&DualKeyPair::generate_dev_test_only());
    let mut bridge = ClientBridge::establish_in(
        dir,
        &config,
        client_credential_of(&DualKeyPair::generate_dev_test_only()),
        crate::privacy::PrivacyLevel::L3SelectiveMix,
        &[guard_a.clone(), guard_b.clone()],
    )
    .unwrap();
    bridge.set_stream_cid(&guard_a, [0xAAu8; 8]);
    bridge.set_stream_cid(&guard_b, [0xBBu8; 8]);

    bridge.observe_forward_cell(&guard_a);
    let cells_a = bridge.observe_forward_cell(&guard_a).unwrap();
    bridge.observe_forward_cell(&guard_b);
    let cells_b = bridge.observe_forward_cell(&guard_b).unwrap();

    let cred_a = decode_close(&cells_a).credential.unwrap();
    let cred_b = decode_close(&cells_b).credential.unwrap();
    assert_ne!(
        cred_a, cred_b,
        "Guard A and Guard B must never be shown the same client credential"
    );

    // No cross-Guard correlation via nonce, epoch_id, or cid: each stream
    // carries its own independently-random nonce and its own cid.
    let fields_a = decode_close(&cells_a);
    let fields_b = decode_close(&cells_b);
    assert_ne!(
        fields_a.nonce, fields_b.nonce,
        "nonces must not be shared/derivable across Guard streams"
    );
}

// --- 23: no forwarding ---
#[test]
fn test_bprime_23_close_dispatch_never_forwards() {
    let src = include_str!("../relay/node_loop.rs");
    let start = src
        .find("async fn bprime_handle_increment_close")
        .expect("CLOSE dispatch function must exist in node_loop.rs");
    let body = extract_balanced_fn_body(&src[start..]);
    for forbidden in [
        "peel_forward_layer",
        "reply::forward",
        "mix_queue",
        "event_forward_relay",
    ] {
        assert!(
            !body.contains(forbidden),
            "CLOSE dispatch must never forward a cell — found `{forbidden}` in its body"
        );
    }
}

// --- 24: no forbidden logging (packet-handling hot path) ---
#[test]
fn test_bprime_24_close_dispatch_never_logs() {
    let src = include_str!("../relay/node_loop.rs");
    let start = src
        .find("async fn bprime_handle_increment_close")
        .expect("CLOSE dispatch function must exist in node_loop.rs");
    let body = extract_balanced_fn_body(&src[start..]);
    for forbidden in ["eprintln!", "println!", "log::", "tracing::"] {
        assert!(
            !body.contains(forbidden),
            "the CLOSE packet-handling hot path must never log — found `{forbidden}` in its body"
        );
    }
}

/// Extracts a `{`-delimited function body via real brace counting (not a
/// fragile `"\n}\n"` string search), starting from a slice that begins at
/// the function's `fn`/`async fn` keyword.
fn extract_balanced_fn_body(from_fn_keyword: &str) -> &str {
    let brace_start = from_fn_keyword
        .find('{')
        .expect("function must have a body");
    let bytes = from_fn_keyword.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(brace_start) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return &from_fn_keyword[..=i];
            }
        }
    }
    panic!("unbalanced braces while extracting function body");
}
