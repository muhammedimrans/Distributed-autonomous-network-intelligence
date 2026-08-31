//! Focused tests for the B′ prototype. All numeric values used here are
//! development/test values only (`DEV_TEST_ONLY` constants or explicit
//! literals in this file) — none are F-4/F-7/S-review-approved production
//! values.

use super::acceptance::{accept_increment, AcceptanceOutcome};
use super::accounting::*;
use super::concurrency::*;
use super::config::BPrimeConfig;
use super::denomination::{network_denomination, Denomination};
use super::guard_binding::*;
use super::identity::DualKeyPair;
use super::increment::*;
use super::persistence::{
    CasConflict, CrashSimulatingStore, DurableKey, DurableStore, FileDurableStore,
    InMemoryDurableStore, LoggingStore, WriteBoundary,
};
use super::pipeline::{self, RedemptionOutcome};
use super::quality::*;
use super::recovery::*;
use super::redemption::*;
use super::retention::*;
use super::treasury::*;
use super::version::{ProtocolVersion, VersionError, VersionPolicy, VersionPolicySnapshot};
use crate::privacy::PrivacyLevel;
use std::collections::BTreeMap;
use std::time::Duration;

fn dev_guard() -> (DualKeyPair, GuardId) {
    let kp = DualKeyPair::generate_dev_test_only();
    let id = GuardId(kp.public.clone());
    (kp, id)
}

fn dev_client() -> (DualKeyPair, ClientCredentialId) {
    let kp = DualKeyPair::generate_dev_test_only();
    let id = ClientCredentialId(kp.public.clone());
    (kp, id)
}

fn dev_relay() -> (DualKeyPair, RelayId) {
    let kp = DualKeyPair::generate_dev_test_only();
    let id = RelayId(kp.public.clone());
    (kp, id)
}

/// Builds a real, correctly bilaterally-signed `GuardBoundIncrement` —
/// used throughout instead of hand-reconstructing message bytes in every
/// test.
#[allow(clippy::too_many_arguments)]
fn sign_increment(
    guard_kp: &DualKeyPair,
    guard_id: &GuardId,
    client_kp: &DualKeyPair,
    client_id: &ClientCredentialId,
    value: Denomination,
    epoch_id: u64,
    nonce: [u8; 16],
    version: ProtocolVersion,
) -> GuardBoundIncrement {
    let msg = super::guard_binding::binding_message(
        version, guard_id, client_id, value, epoch_id, &nonce,
    );
    GuardBoundIncrement {
        guard: guard_id.clone(),
        client_credential: client_id.clone(),
        value,
        epoch_id,
        nonce,
        version,
        client_sig: client_kp.sign(&msg),
        guard_sig: guard_kp.sign(&msg),
    }
}

fn nonce(byte: u8) -> [u8; 16] {
    [byte; 16]
}

// =====================================================================
// P1 — fixed denomination
// =====================================================================

#[test]
fn test_fixed_denomination_single_uniform_value() {
    let cfg = BPrimeConfig::dev_test_only();
    let d1 = network_denomination(&cfg);
    let d2 = network_denomination(&cfg);
    assert_eq!(d1, d2, "the network denomination must be one uniform value");
    assert_eq!(d1, Denomination::DEV_TEST_ONLY);
}

// =====================================================================
// P2 — hybrid time-or-byte increment
// =====================================================================

#[test]
fn test_time_triggered_increment_closes() {
    let mut tracker = IncrementTracker::open(IncrementThresholds::DEV_TEST_ONLY);
    tracker.force_elapsed_for_test(Duration::from_secs(61));
    let closed = tracker
        .try_close(Denomination::DEV_TEST_ONLY)
        .expect("time cap should have fired");
    assert_eq!(closed.trigger, CloseTrigger::Time);
}

#[test]
fn test_byte_triggered_increment_closes() {
    let mut tracker = IncrementTracker::open(IncrementThresholds::DEV_TEST_ONLY);
    tracker.record_bytes(IncrementThresholds::DEV_TEST_ONLY.byte_cap);
    let closed = tracker
        .try_close(Denomination::DEV_TEST_ONLY)
        .expect("byte cap should have fired");
    assert_eq!(closed.trigger, CloseTrigger::Bytes);
}

#[test]
fn test_simultaneous_threshold_closes_once() {
    let mut tracker = IncrementTracker::open(IncrementThresholds::DEV_TEST_ONLY);
    tracker.force_elapsed_for_test(Duration::from_secs(61));
    tracker.record_bytes(IncrementThresholds::DEV_TEST_ONLY.byte_cap);
    let closed = tracker
        .try_close(Denomination::DEV_TEST_ONLY)
        .expect("both caps fired");
    assert_eq!(closed.trigger, CloseTrigger::Simultaneous);
    let second = tracker.try_close(Denomination::DEV_TEST_ONLY);
    assert!(second.is_none(), "an increment must close exactly once");
}

#[test]
fn test_same_value_regardless_of_trigger() {
    let p = Denomination(7);
    let mut by_time = IncrementTracker::open(IncrementThresholds::DEV_TEST_ONLY);
    by_time.force_elapsed_for_test(Duration::from_secs(61));
    let closed_time = by_time.try_close(p).unwrap();

    let mut by_bytes = IncrementTracker::open(IncrementThresholds::DEV_TEST_ONLY);
    by_bytes.record_bytes(IncrementThresholds::DEV_TEST_ONLY.byte_cap);
    let closed_bytes = by_bytes.try_close(p).unwrap();

    assert_eq!(closed_time.value, closed_bytes.value);
}

// =====================================================================
// P3 — Guard-specific binding
// =====================================================================

#[test]
fn test_guard_bound_increment_verifies() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(1),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert!(increment.verify_bilateral());
}

#[test]
fn test_cross_guard_redemption_impossible() {
    let (guard_a_kp, guard_a_id) = dev_guard();
    let (_guard_b_kp, guard_b_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let increment = sign_increment(
        &guard_a_kp,
        &guard_a_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(2),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert!(increment.redeemable_by(&guard_a_id));
    assert!(!increment.redeemable_by(&guard_b_id));
}

#[test]
fn test_distinct_nonces_never_collide_on_nullifier() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    // Same guard, client, value, epoch — only the nonce differs. Without
    // the nonce field these would sign identical bytes and collide.
    let a = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        5,
        nonce(10),
        ProtocolVersion::DEV_TEST_V1,
    );
    let b = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        5,
        nonce(11),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert_ne!(a.nullifier(), b.nullifier());
    // A genuine replay (identical content, identical nonce) DOES map to
    // the same nullifier — that's the double-spend detection property.
    let a_replay = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        5,
        nonce(10),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert_eq!(a.nullifier(), a_replay.nullifier());
}

// =====================================================================
// P4 + P10 — bounded optimistic acceptance / concurrency
// =====================================================================

#[test]
fn test_optimistic_window_k_enforced() {
    let (_kp, client_id) = dev_client();
    let (_gkp, guard_id) = dev_guard();
    let mut state = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 2, 1);
    assert_eq!(
        state.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );
    assert_eq!(
        state.try_accept_increment(&guard_id),
        AcceptDecision::Accept
    );
    assert_eq!(
        state.try_accept_increment(&guard_id),
        AcceptDecision::Accept
    );
    assert_eq!(
        state.try_accept_increment(&guard_id),
        AcceptDecision::RejectOptimisticWindowExhausted
    );
}

#[test]
fn test_concurrent_streams_bounded_by_c() {
    let (_kp, client_id) = dev_client();
    let mut state = ConcurrencyState::new(client_id, PrivacyLevel::L3SelectiveMix, 5, 0);
    assert_eq!(state.simultaneous_bound_c(), 3);
    for _ in 0..3 {
        let (_gkp, guard_id) = dev_guard();
        assert_eq!(state.open_stream(guard_id, false), AcceptDecision::Accept);
    }
    let (_gkp, extra_guard) = dev_guard();
    assert_eq!(
        state.open_stream(extra_guard, false),
        AcceptDecision::RejectConcurrencyBoundExceeded
    );
}

#[test]
fn test_l1_l2_bounded_by_c_equals_one() {
    let (_kp, client_id) = dev_client();
    let mut state = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 5, 0);
    assert_eq!(state.simultaneous_bound_c(), 1);
    let (_gkp, guard1) = dev_guard();
    assert_eq!(state.open_stream(guard1, false), AcceptDecision::Accept);
    let (_gkp, guard2) = dev_guard();
    assert_eq!(
        state.open_stream(guard2, false),
        AcceptDecision::RejectConcurrencyBoundExceeded
    );
}

#[test]
fn test_rebuild_counter_bounded_by_r() {
    let (_kp, client_id) = dev_client();
    let mut state = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 5, 2);
    for _ in 0..2 {
        let (_gkp, guard_id) = dev_guard();
        assert_eq!(state.open_stream(guard_id, true), AcceptDecision::Accept);
    }
    let (_gkp, extra_guard) = dev_guard();
    assert_eq!(
        state.open_stream(extra_guard, true),
        AcceptDecision::RejectRebuildCapExceeded
    );
    assert_eq!(state.rebuild_count(), 2);
}

#[test]
fn test_window_reset_clears_state() {
    let (_kp, client_id) = dev_client();
    let mut state = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 5, 1);
    let (_gkp, guard_id) = dev_guard();
    state.open_stream(guard_id.clone(), false);
    state.open_stream(guard_id, true);
    assert_eq!(state.rebuild_count(), 1);
    assert_eq!(state.active_stream_count(), 2);

    state.reset_window();
    assert_eq!(state.rebuild_count(), 0);
    assert_eq!(state.active_stream_count(), 0);

    let (_gkp2, guard_id2) = dev_guard();
    assert_eq!(state.open_stream(guard_id2, true), AcceptDecision::Accept);
}

#[test]
fn test_max_loss_formula() {
    let (_kp, client_id) = dev_client();
    let k = 4u32;
    let r = 3u32;
    let p = Denomination(10);
    let state = ConcurrencyState::new(client_id, PrivacyLevel::L3SelectiveMix, k, r);
    let c = state.simultaneous_bound_c() as u64; // 3, source-evidenced
    let expected = (c + r as u64) * k as u64 * p.0;
    assert_eq!(state.max_loss(p), expected);
    assert_eq!(state.max_loss(p), (3 + 3) * 4 * 10);
}

#[test]
fn test_reconciliation_window_expiry_min_of_session_and_epoch() {
    // Neither boundary reached yet.
    assert!(!window_expired(false, 5, 10));
    // Session ended is sufficient on its own, regardless of epoch.
    assert!(window_expired(true, 5, 10));
    // Epoch boundary reached is sufficient on its own.
    assert!(window_expired(false, 10, 10));
    assert!(window_expired(false, 11, 10));
}

#[test]
fn test_maybe_reset_uses_earlier_boundary() {
    let (_kp, client_id) = dev_client();
    let mut state = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 5, 1);
    let (_gkp, guard_id) = dev_guard();
    state.open_stream(guard_id, true);
    assert_eq!(state.rebuild_count(), 1);

    // Neither boundary reached — no reset.
    assert!(!state.maybe_reset(false, 5, 10));
    assert_eq!(state.rebuild_count(), 1);

    // Epoch boundary reached — resets.
    assert!(state.maybe_reset(false, 10, 10));
    assert_eq!(state.rebuild_count(), 0);
}

// =====================================================================
// P8 — Guard-side retention lifecycle (GuardPendingIncrementStore)
// =====================================================================

#[test]
fn test_p8_1_pending_on_accept() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(20),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    assert_eq!(store.accept(increment, &policy), AcceptOutcome::Accepted);
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));
    assert_eq!(store.pending_count(), 1);
}

#[test]
fn test_p8_2_batched_transition() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(21),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    store.accept(increment, &policy);
    let (batched, total) = store.batch_for_redemption(&guard_id, 1);
    assert_eq!(batched, vec![n.clone()]);
    assert_eq!(total, Denomination::DEV_TEST_ONLY.0);
    assert_eq!(store.state_of(&n), Some(RetentionState::Batched));
    // Batching again finds nothing left PENDING for this key.
    let (batched_again, total_again) = store.batch_for_redemption(&guard_id, 1);
    assert!(batched_again.is_empty());
    assert_eq!(total_again, 0);
}

#[test]
fn test_p8_3_redeemed_removes_raw_material() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(22),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    store.accept(increment, &policy);
    store.batch_for_redemption(&guard_id, 1);
    let removed = store.mark_redeemed(&n);
    assert!(
        removed.is_some(),
        "redemption returns the raw material once, for crediting"
    );
    assert_eq!(
        store.state_of(&n),
        None,
        "raw material must not survive redemption"
    );
    // Idempotent: redeeming again is a safe no-op, not a panic/error.
    assert!(store.mark_redeemed(&n).is_none());
}

#[test]
fn test_p8_4_quarantined_retained_then_removable() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(23),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    store.accept(increment, &policy);
    store.batch_for_redemption(&guard_id, 1);
    assert!(store.quarantine(&n, 1));
    assert_eq!(
        store.state_of(&n),
        Some(RetentionState::Quarantined { since_epoch: 1 })
    );
    // Still retained (not deleted) immediately after quarantine.
    assert!(store.state_of(&n).is_some());
}

#[test]
fn test_p8_5_retry_batched_to_pending() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(24),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    store.accept(increment, &policy);
    store.batch_for_redemption(&guard_id, 1);
    assert_eq!(store.state_of(&n), Some(RetentionState::Batched));
    assert_eq!(store.revert_to_pending(&n), RetryOutcome::Reverted);
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));
    // Cannot revert something already PENDING.
    assert_eq!(store.revert_to_pending(&n), RetryOutcome::NotInBatchedState);
    // Unknown nullifier.
    assert_eq!(
        store.revert_to_pending(&Nullifier(vec![255])),
        RetryOutcome::NotFound
    );
}

#[test]
fn test_p8_6_retention_expiry_via_sweep() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1, // accrued at epoch 1
        nonce(25),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    store.accept(increment, &policy);

    let n_grace = 2u64;
    // Not yet old enough to escalate.
    let deleted = store.sweep(2, n_grace);
    assert!(deleted.is_empty());
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));

    // Old enough now (current_epoch=3 >= accrual(1)+n_grace(2)) —
    // escalates to QUARANTINED, not yet deleted.
    let deleted = store.sweep(3, n_grace);
    assert!(deleted.is_empty());
    assert!(matches!(
        store.state_of(&n),
        Some(RetentionState::Quarantined { .. })
    ));

    // n_grace epochs after quarantine start (epoch 3) — deleted.
    let deleted = store.sweep(5, n_grace);
    assert_eq!(deleted, vec![n.clone()]);
    assert_eq!(
        store.state_of(&n),
        None,
        "retention must eventually delete, never grow unbounded"
    );
}

#[test]
fn test_p8_7_restart_recovery_round_trip() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(26),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    let mut store = GuardPendingIncrementStore::default();
    store.accept(increment, &policy);
    store.batch_for_redemption(&guard_id, 1);

    let snapshot = store.snapshot();
    let restored = GuardPendingIncrementStore::restore(snapshot);
    assert_eq!(restored.state_of(&n), Some(RetentionState::Batched));
    assert_eq!(restored.len(), 1);
}

#[test]
fn test_p8_8_epoch_handling_isolates_batches() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let inc_epoch1 = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(27),
        ProtocolVersion::DEV_TEST_V1,
    );
    let inc_epoch2 = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        2,
        nonce(28),
        ProtocolVersion::DEV_TEST_V1,
    );
    let mut store = GuardPendingIncrementStore::default();
    store.accept(inc_epoch1, &policy);
    store.accept(inc_epoch2, &policy);

    let (batch1, _) = store.batch_for_redemption(&guard_id, 1);
    assert_eq!(
        batch1.len(),
        1,
        "batching epoch 1 must not pull in epoch 2's increment"
    );
    assert_eq!(
        store.pending_count(),
        1,
        "epoch 2's increment is still PENDING"
    );
}

// =====================================================================
// P9 — versioned domain separation
// =====================================================================

#[test]
fn test_p9_9_v1_accepted_under_v1() {
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert!(policy.accepts_new(ProtocolVersion::DEV_TEST_V1));

    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(30),
        ProtocolVersion::DEV_TEST_V1,
    );
    let mut store = GuardPendingIncrementStore::default();
    assert_eq!(store.accept(increment, &policy), AcceptOutcome::Accepted);
}

#[test]
fn test_p9_10_v1_rejected_as_new_under_v2_only() {
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let v2 = ProtocolVersion(2);
    policy.activate(v2, 10).unwrap();
    assert!(!policy.accepts_new(ProtocolVersion::DEV_TEST_V1));
    assert!(policy.accepts_new(v2));

    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let v1_increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        11,
        nonce(31),
        ProtocolVersion::DEV_TEST_V1,
    );
    let mut store = GuardPendingIncrementStore::default();
    assert_eq!(
        store.accept(v1_increment, &policy),
        AcceptOutcome::RejectedVersionNotAccepted,
        "no old version may create new accepted increments after cutover"
    );
}

#[test]
fn test_p9_11_v1_accepted_for_redemption_during_grace() {
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    policy.activate(ProtocolVersion(2), 10).unwrap();
    assert!(
        policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "an already-accepted v1 increment must still be redeemable during grace"
    );
}

#[test]
fn test_p9_12_v1_rejected_after_grace_expires() {
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    policy.activate(ProtocolVersion(2), 10).unwrap();
    let n_grace = 3u64;
    assert!(policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1));
    policy.expire_grace(12, n_grace); // 12 < 10+3, not yet expired
    assert!(policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1));
    policy.expire_grace(13, n_grace); // 13 >= 10+3, expired
    assert!(!policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1));
}

#[test]
fn test_p9_13_signature_invalid_under_mismatched_version_claim() {
    // Sign correctly under v1, then tamper the struct to claim v2 without
    // re-signing — verification must fail, because the version tag is
    // part of the signed bytes (this is what makes cross-version replay
    // impossible: an old-tag signature is meaningless under a different
    // claimed version).
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(33),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert!(increment.verify_bilateral());
    increment.version = ProtocolVersion(2); // tamper, no re-sign
    assert!(
        !increment.verify_bilateral(),
        "a v1 signature must not verify under a claimed v2 tag"
    );
}

#[test]
fn test_p9_14_rollback_v3_does_not_reactivate_v1_tag() {
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    policy.activate(ProtocolVersion(2), 10).unwrap();

    // Downgrade prevention: reactivating v1 (already used) is rejected.
    assert_eq!(
        policy.activate(ProtocolVersion::DEV_TEST_V1, 20),
        Err(VersionError::NotMonotonicallyNewer)
    );
    // Reactivating the currently-active v2 again is also rejected (must
    // be strictly newer than anything ever activated, including current).
    assert_eq!(
        policy.activate(ProtocolVersion(2), 20),
        Err(VersionError::NotMonotonicallyNewer)
    );

    // A genuine rollback is expressed as a NEW, higher version tag (v3),
    // never a reversion to v1's tag.
    assert!(policy.activate(ProtocolVersion(3), 20).is_ok());
    assert_eq!(policy.active_version(), ProtocolVersion(3));
    assert_eq!(policy.grace_version(), Some(ProtocolVersion(2)));
    assert!(
        !policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "v1 must not silently become valid again via rollback"
    );
}

#[test]
fn test_p9_15_only_one_grace_version_at_a_time() {
    // Version confusion / mixed-version-state guard: activating a second
    // new version replaces the grace slot entirely rather than
    // accumulating multiple simultaneously-valid old versions.
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    policy.activate(ProtocolVersion(2), 10).unwrap();
    assert_eq!(policy.grace_version(), Some(ProtocolVersion::DEV_TEST_V1));

    policy.activate(ProtocolVersion(3), 20).unwrap();
    assert_eq!(
        policy.grace_version(),
        Some(ProtocolVersion(2)),
        "grace holds only the immediately-prior version"
    );
    assert!(
        !policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "v1 is no longer valid for anything once v3 has activated, even though its own grace window (relative to v2) never separately expired"
    );
}

// =====================================================================
// Accounting integration (pipeline.rs)
// =====================================================================

fn seed_pending_increment(
    store: &mut GuardPendingIncrementStore,
    guard_kp: &DualKeyPair,
    guard_id: &GuardId,
    client_kp: &DualKeyPair,
    client_id: &ClientCredentialId,
    epoch_id: u64,
    nonce_byte: u8,
    policy: &VersionPolicy,
) {
    let increment = sign_increment(
        guard_kp,
        guard_id,
        client_kp,
        client_id,
        Denomination::DEV_TEST_ONLY,
        epoch_id,
        nonce(nonce_byte),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert_eq!(store.accept(increment, policy), AcceptOutcome::Accepted);
}

#[test]
fn test_accounting_16_no_duplicate_accounting_or_payout() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    // Do NOT pre-batch: `pipeline::redeem_batch` performs the P7 batch
    // step itself, from PENDING — pre-batching here would leave nothing
    // for it to find (see the doc comment on `redeem_batch`).
    seed_pending_increment(
        &mut store, &guard_kp, &guard_id, &client_kp, &client_id, 1, 40, &policy,
    );

    let mut spent = SpentIncrementRegistry::default();
    let mut balances = GuardBalanceLedger::default();
    let mut payouts = PayoutIdempotency::default();
    let mut interior_pool = InteriorPoolLedger::default();
    let shares = RoleShares::DEV_TEST_ONLY;

    let outcome1 = pipeline::redeem_batch(
        &mut store,
        &mut spent,
        &mut balances,
        &mut payouts,
        &mut interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        shares,
    );
    assert!(outcome1.is_some());
    let outcome1 = outcome1.unwrap();
    assert_eq!(outcome1.increments_redeemed, 1);
    let balance_after_first = balances.balance(&guard_id);
    assert!(balance_after_first > 0);

    // A second call for the same (guard, epoch) — the batch was already
    // fully recorded, so this must be a pure no-op.
    let outcome2 = pipeline::redeem_batch(
        &mut store,
        &mut spent,
        &mut balances,
        &mut payouts,
        &mut interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        shares,
    );
    assert!(
        outcome2.is_none(),
        "an already-recorded batch must not be re-processed"
    );
    assert_eq!(
        balances.balance(&guard_id),
        balance_after_first,
        "no duplicate payout from a retried batch"
    );
}

#[test]
fn test_accounting_18_guard_balance_and_interior_conservation() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    seed_pending_increment(
        &mut store, &guard_kp, &guard_id, &client_kp, &client_id, 1, 41, &policy,
    );

    let mut spent = SpentIncrementRegistry::default();
    let mut balances = GuardBalanceLedger::default();
    let mut payouts = PayoutIdempotency::default();
    let mut interior_pool = InteriorPoolLedger::default();
    let alpha = 0.5;
    let p = Denomination(100);
    let shares = RoleShares::validated(0.6, 0.4).unwrap();

    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut spent,
        &mut balances,
        &mut payouts,
        &mut interior_pool,
        &policy,
        &guard_id,
        1,
        alpha,
        p,
        shares,
    )
    .unwrap();

    let expected_total = (p.0 as f64 * alpha) as u64; // 50
    assert_eq!(
        outcome.entry_credited + outcome.interior_accrued,
        expected_total,
        "partition's exact-conservation guarantee must hold through the full redemption pipeline"
    );
    assert_eq!(balances.balance(&guard_id), outcome.entry_credited);
    assert_eq!(interior_pool.funded_for_epoch(1), outcome.interior_accrued);
}

#[test]
fn test_accounting_19_20_interior_pool_allocation_never_exceeds_remaining() {
    let mut pool = InteriorPoolLedger::default();
    pool.accrue(1, 1000);

    let (_r1kp, r1) = dev_relay();
    let (_r2kp, r2) = dev_relay();
    let mut evidence = BTreeMap::new();
    evidence.insert(
        r1.clone(),
        RelayEvidence {
            probe: Some(ProbeResult {
                reachable: true,
                correct_forwarding: true,
            }),
            receipt_agreement: Some(1000),
        },
    );
    evidence.insert(
        r2.clone(),
        RelayEvidence {
            probe: Some(ProbeResult {
                reachable: true,
                correct_forwarding: true,
            }),
            receipt_agreement: Some(1000),
        },
    );

    let mut allocation = InteriorEpochAllocation::default();
    let disbursed =
        pipeline::allocate_interior_pool(&mut pool, &mut allocation, 1, &evidence, 1000.0);
    let total: u64 = disbursed.values().sum();
    assert!(
        total <= 1000,
        "allocation must never exceed the funded pool"
    );
    assert_eq!(pool.allocated_for_epoch(1), total);
    assert_eq!(pool.remaining_for_epoch(1), 1000 - total);

    // Direct invariant test: record_allocation rejects over-allocation.
    let mut pool2 = InteriorPoolLedger::default();
    pool2.accrue(1, 100);
    assert!(pool2.record_allocation(1, 100).is_ok());
    assert_eq!(
        pool2.record_allocation(1, 1),
        Err(PoolOverAllocation),
        "allocated must never be pushed above funded"
    );
}

#[test]
fn test_accounting_21_full_pipeline_restart_recovery() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    seed_pending_increment(
        &mut store, &guard_kp, &guard_id, &client_kp, &client_id, 1, 42, &policy,
    );

    let mut state = BPrimeAccountingState::default();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut state.spent_increments,
        &mut state.guard_balances,
        &mut state.payouts,
        &mut state.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_redeemed, 1);

    let acct_snapshot = state.snapshot();
    let store_snapshot = store.snapshot();
    let restored_state = BPrimeAccountingState::restore(acct_snapshot);
    let restored_store = GuardPendingIncrementStore::restore(store_snapshot);

    assert_eq!(
        restored_state.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
    assert_eq!(
        restored_state.interior_pool.funded_for_epoch(1),
        outcome.interior_accrued
    );
    assert!(
        restored_store.is_empty(),
        "the redeemed increment must not reappear after restart"
    );
}

#[test]
fn test_accounting_22_idempotency_under_partial_prior_attempt() {
    // Simulates a crash between crediting an increment and recording the
    // batch's idempotency key: the nullifier is already in
    // SpentIncrementRegistry, but PayoutIdempotency was never recorded.
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let increment = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(43),
        ProtocolVersion::DEV_TEST_V1,
    );
    let n = increment.nullifier();
    assert_eq!(store.accept(increment, &policy), AcceptOutcome::Accepted);

    let mut spent = SpentIncrementRegistry::default();
    spent.try_spend(n); // pre-spent, simulating the partial prior attempt
    let mut balances = GuardBalanceLedger::default();
    let mut payouts = PayoutIdempotency::default();
    let mut interior_pool = InteriorPoolLedger::default();

    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut spent,
        &mut balances,
        &mut payouts,
        &mut interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_already_spent, 1);
    assert_eq!(outcome.increments_redeemed, 0);
    assert_eq!(
        balances.balance(&guard_id),
        0,
        "an already-spent nullifier must not be credited again"
    );
}

// =====================================================================
// P6 — conjunctive interior quality gating
// =====================================================================

#[test]
fn test_weights_sum_bounded_by_one() {
    let (_r1kp, r1) = dev_relay();
    let (_r2kp, r2) = dev_relay();
    let mut raw = BTreeMap::new();
    raw.insert(r1.clone(), 0.7);
    raw.insert(r2.clone(), 0.7);
    let normalized = normalized_weights(raw);
    let sum: f64 = normalized.values().sum();
    assert!(sum <= 1.0 + 1e-9, "sum was {sum}");

    let mut low = BTreeMap::new();
    low.insert(r1, 0.2);
    low.insert(r2, 0.2);
    let unnormalized = normalized_weights(low);
    let low_sum: f64 = unnormalized.values().sum();
    assert!(
        (low_sum - 0.4).abs() < 1e-9,
        "under-evidenced weight must not be inflated to fill the pool"
    );
}

#[test]
fn test_weighted_average_compensation_disqualified() {
    let evidence_no_probe = RelayEvidence {
        probe: None,
        receipt_agreement: Some(1_000_000),
    };
    assert_eq!(conjunctive_score(&evidence_no_probe, 1_000_000.0), None);
    let would_be_average = disqualified_weighted_average(0.0, 1.0);
    assert!(
        would_be_average > 0.0,
        "demonstrates the compensation the conjunctive design avoids"
    );
}

#[test]
fn test_missing_probe_fails_closed() {
    let evidence = RelayEvidence {
        probe: None,
        receipt_agreement: Some(500),
    };
    assert_eq!(conjunctive_score(&evidence, 1000.0), None);
}

#[test]
fn test_conflicting_receipt_fails_closed() {
    let (a_kp, a_id) = dev_relay();
    let (b_kp, b_id) = dev_relay();
    let epoch_id: u64 = 1;

    let msg_a = {
        let mut m = b"zero-bprime-receipt-v1".to_vec();
        m.extend_from_slice(&a_id.0.ml_dsa65);
        m.extend_from_slice(&a_id.0.ed25519);
        m.extend_from_slice(&b_id.0.ml_dsa65);
        m.extend_from_slice(&b_id.0.ed25519);
        m.extend_from_slice(&epoch_id.to_be_bytes());
        m.extend_from_slice(&100u64.to_be_bytes());
        m
    };
    let receipt_a = BilateralReceipt {
        hop_a: a_id.clone(),
        hop_b: b_id.clone(),
        epoch_id,
        aggregate_forwarded_units: 100,
        sig_a: a_kp.sign(&msg_a),
        sig_b: b_kp.sign(&msg_a),
    };

    let msg_b = {
        let mut m = b"zero-bprime-receipt-v1".to_vec();
        m.extend_from_slice(&a_id.0.ml_dsa65);
        m.extend_from_slice(&a_id.0.ed25519);
        m.extend_from_slice(&b_id.0.ml_dsa65);
        m.extend_from_slice(&b_id.0.ed25519);
        m.extend_from_slice(&epoch_id.to_be_bytes());
        m.extend_from_slice(&999u64.to_be_bytes());
        m
    };
    let receipt_b_conflicting = BilateralReceipt {
        hop_a: a_id,
        hop_b: b_id,
        epoch_id,
        aggregate_forwarded_units: 999,
        sig_a: a_kp.sign(&msg_b),
        sig_b: b_kp.sign(&msg_b),
    };

    assert!(receipt_a.verify());
    assert!(receipt_b_conflicting.verify());
    assert_eq!(
        reconcile_receipts(&receipt_a, &receipt_b_conflicting),
        None,
        "a conflicting receipt must be discarded, not averaged"
    );
}

#[test]
fn test_no_reputation_input_structural_guard() {
    let evidence = RelayEvidence {
        probe: Some(ProbeResult {
            reachable: true,
            correct_forwarding: true,
        }),
        receipt_agreement: Some(100),
    };
    assert!(conjunctive_score(&evidence, 100.0).is_some());
}

#[test]
fn test_compute_epoch_weights_end_to_end() {
    let (_r1kp, r1) = dev_relay();
    let (_r2kp, r2) = dev_relay();
    let mut evidence = BTreeMap::new();
    evidence.insert(
        r1.clone(),
        RelayEvidence {
            probe: Some(ProbeResult {
                reachable: true,
                correct_forwarding: true,
            }),
            receipt_agreement: Some(500),
        },
    );
    evidence.insert(
        r2.clone(),
        RelayEvidence {
            probe: None, // fails closed
            receipt_agreement: Some(500),
        },
    );
    let weights = compute_epoch_weights(&evidence, 1000.0);
    assert!(weights.contains_key(&r1));
    assert!(
        !weights.contains_key(&r2),
        "missing probe must exclude the relay entirely, not assign it zero"
    );
    let sum: f64 = weights.values().sum();
    assert!(sum <= 1.0 + 1e-9);
}

// =====================================================================
// P7 — epoch-aligned redemption + bounded jitter
// =====================================================================

#[test]
fn test_redemption_jitter_deterministic_and_bounded() {
    let cfg = EpochConfig::DEV_TEST_ONLY;
    let d1 = jittered_delay(cfg, 7);
    let d2 = jittered_delay(cfg, 7);
    assert_eq!(
        d1, d2,
        "same seed must produce the same jitter, for testability"
    );
    assert!(d1 <= cfg.jitter_max);
}

// =====================================================================
// P5 — role shares
// =====================================================================

#[test]
fn test_role_shares_partition_not_scale() {
    let shares = RoleShares::validated(0.6, 0.4).unwrap();
    let total = total_payout(0.5, Denomination(100)).unwrap();
    assert_eq!(total.0, 50);
    let (entry, interior) = partition(total, shares);
    assert_eq!(
        entry + interior,
        total.0,
        "partition must exactly conserve the total it partitions, never lose or exceed it"
    );
    // entry ≈ 60% of 50 — floored, so 29 or 30 depending on f64 rounding
    // of 0.6; not pinned to one exact value since that specific rounding
    // is not a decision this test should encode.
    assert!((29..=30).contains(&entry));
}

#[test]
fn test_role_shares_must_sum_to_one() {
    assert!(RoleShares::validated(0.6, 0.5).is_err());
    assert!(RoleShares::validated(-0.1, 1.1).is_err());
    assert!(RoleShares::validated(0.5, 0.5).is_ok());
}

#[test]
fn test_alpha_must_be_less_than_one() {
    assert!(total_payout(1.0, Denomination(100)).is_none());
    assert!(total_payout(0.999, Denomination(100)).is_some());
}

// =====================================================================
// Double-spend / duplicate detection (crosses P8, I-1)
// =====================================================================

#[test]
fn test_double_spend_detected() {
    let mut registry = SpentIncrementRegistry::default();
    let n = Nullifier(vec![1, 2, 3]);
    assert_eq!(registry.try_spend(n.clone()), SpendOutcome::Accepted);
    assert_eq!(registry.try_spend(n), SpendOutcome::DoubleSpend);
}

#[test]
fn test_idempotent_payout_recording() {
    let (_kp, guard_id) = dev_guard();
    let mut idem = PayoutIdempotency::default();
    assert_eq!(idem.record(guard_id.clone(), 5), PayoutOutcome::Recorded);
    assert_eq!(idem.record(guard_id, 5), PayoutOutcome::AlreadyRecorded);
}

// =====================================================================
// Composed P4/P8/P10 acceptance path (`acceptance::accept_increment`) —
// closes the review-identified gap where `retention.rs`/`pipeline.rs`
// never called into `ConcurrencyState`, so MAX_LOSS was enforced by each
// component in isolation but not as composed.
// =====================================================================

/// Small helper mirroring `sign_increment` but defaulting to
/// `ProtocolVersion::DEV_TEST_V1` and a fresh nonce per call, since most
/// of these tests care about the concurrency/retention interaction, not
/// about version or nonce edge cases already covered elsewhere.
fn fresh_increment(
    guard_kp: &DualKeyPair,
    guard_id: &GuardId,
    client_kp: &DualKeyPair,
    client_id: &ClientCredentialId,
    epoch_id: u64,
    nonce_byte: u8,
) -> GuardBoundIncrement {
    sign_increment(
        guard_kp,
        guard_id,
        client_kp,
        client_id,
        Denomination::DEV_TEST_ONLY,
        epoch_id,
        nonce(nonce_byte),
        ProtocolVersion::DEV_TEST_V1,
    )
}

// --- 1/2/3: successful acceptance consumes capacity; Kth succeeds, K+1th fails ---

#[test]
fn test_composed_1_2_3_acceptance_consumes_k_capacity_until_exhausted() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 2, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    // K=2: first two distinct increments accepted.
    let inc1 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc1),
        AcceptanceOutcome::Accepted
    );
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc2),
        AcceptanceOutcome::Accepted
    );
    assert_eq!(
        store.len(),
        2,
        "both accepted increments must have reached PENDING"
    );

    // K+1th (3rd distinct increment) must be rejected by the concurrency layer.
    let inc3 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 3);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc3),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted
    );
    assert_eq!(
        store.len(),
        2,
        "the rejected 3rd increment must never reach the store"
    );
}

// --- 4: failed store insertion does not leak K capacity ---

#[test]
fn test_composed_4_failed_store_insertion_does_not_leak_k_capacity() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let (other_client_kp, other_client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 1, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    // Deliberately invalid: signed with `other_client_kp` but claiming
    // `client_id`'s identity — `verify_bilateral` must fail.
    let bad = sign_increment(
        &guard_kp,
        &guard_id,
        &other_client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(1),
        ProtocolVersion::DEV_TEST_V1,
    );
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, bad),
        AcceptanceOutcome::RejectedSignatureInvalid
    );
    assert!(
        store.is_empty(),
        "an invalid-signature increment must never reach PENDING"
    );

    // With K=1, a genuinely valid increment must still succeed — proving
    // the failed attempt above did not permanently consume the one unit
    // of K capacity.
    let good = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, good),
        AcceptanceOutcome::Accepted,
        "K capacity must be released after a store-level rejection, not leaked"
    );
}

// --- 5: duplicate increment does not consume additional K incorrectly ---

#[test]
fn test_composed_5_duplicate_does_not_consume_additional_k() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 2, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc.clone()),
        AcceptanceOutcome::Accepted
    );
    // Resubmit the exact same increment (same nullifier) — must be
    // rejected as a duplicate, and must not burn a second unit of K=2.
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc),
        AcceptanceOutcome::RejectedDuplicateNullifier
    );

    // A genuinely new, third-nonce increment must still succeed — only
    // one unit of K has actually been spent so far (by the original
    // accept), not two.
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc2),
        AcceptanceOutcome::Accepted
    );
    assert_eq!(store.len(), 2);
}

// --- 6: different Guards have independent Guard-specific binding ---

#[test]
fn test_composed_6_different_guards_have_independent_capacity() {
    let (guard_a_kp, guard_a_id) = dev_guard();
    let (guard_b_kp, guard_b_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency =
        ConcurrencyState::new(client_id.clone(), PrivacyLevel::L3SelectiveMix, 1, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_a_id.clone(), false),
        AcceptDecision::Accept
    );
    assert_eq!(
        concurrency.open_stream(guard_b_id.clone(), false),
        AcceptDecision::Accept
    );

    let inc_a = fresh_increment(&guard_a_kp, &guard_a_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc_a),
        AcceptanceOutcome::Accepted
    );
    // Guard A's K=1 window is now exhausted, but Guard B's is untouched.
    let inc_a2 = fresh_increment(&guard_a_kp, &guard_a_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc_a2),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted
    );
    let inc_b = fresh_increment(&guard_b_kp, &guard_b_id, &client_kp, &client_id, 1, 3);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc_b),
        AcceptanceOutcome::Accepted,
        "Guard B's independent stream must be unaffected by Guard A's exhausted window"
    );
}

// --- 7: concurrent Guards respect C ---

#[test]
fn test_composed_7_concurrent_guards_respect_c() {
    let (client_kp, client_id) = dev_client();
    // L1Direct => C = 1.
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 5, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);

    let (guard_a_kp, guard_a_id) = dev_guard();
    let (_guard_b_kp, guard_b_id) = dev_guard();
    assert_eq!(
        concurrency.open_stream(guard_a_id.clone(), false),
        AcceptDecision::Accept
    );
    assert_eq!(
        concurrency.open_stream(guard_b_id, false),
        AcceptDecision::RejectConcurrencyBoundExceeded,
        "C=1 must reject a second simultaneous stream"
    );

    // The one legitimate stream still composes correctly end-to-end.
    let inc = fresh_increment(&guard_a_kp, &guard_a_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc),
        AcceptanceOutcome::Accepted
    );
}

// --- 8/9: rebuild introduces R; R limit rejects further rebuild streams ---

#[test]
fn test_composed_8_9_rebuild_introduces_and_bounds_r() {
    let (client_kp, client_id) = dev_client();
    // rebuild_cap_r = 1.
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 3, 1);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);

    let (guard1_kp, guard1_id) = dev_guard();
    let (_guard2_kp, guard2_id) = dev_guard();
    assert_eq!(concurrency.rebuild_count(), 0);
    assert_eq!(
        concurrency.open_stream(guard1_id.clone(), true),
        AcceptDecision::Accept
    );
    assert_eq!(
        concurrency.rebuild_count(),
        1,
        "a rebuild-originated stream must increment R"
    );
    assert_eq!(
        concurrency.open_stream(guard2_id, true),
        AcceptDecision::RejectRebuildCapExceeded,
        "R=1 must reject a second rebuild-originated stream this window"
    );

    // A rebuild-originated stream still composes correctly and is still
    // bounded by K, not by R, once opened.
    let inc = fresh_increment(&guard1_kp, &guard1_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc),
        AcceptanceOutcome::Accepted
    );
}

#[test]
fn test_composed_same_guard_rebuilt_twice_consumes_r_twice() {
    // Verifies the (intentional) design point from Task 6: rebuilding the
    // SAME Guard twice in one window still consumes two units of R, not
    // one — each rebuild opens a fresh stream with `optimistic_count`
    // reset to 0, so each is a genuinely new K-sized exposure window
    // regardless of whether the Guard identity repeats.
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 3, 2);
    let (_guard_kp, guard_id) = dev_guard();
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), true),
        AcceptDecision::Accept
    );
    assert_eq!(concurrency.rebuild_count(), 1);
    // Same Guard, rebuilt again (e.g. the health monitor replaced it a
    // second time this window).
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), true),
        AcceptDecision::Accept
    );
    assert_eq!(concurrency.rebuild_count(), 2);
    assert_eq!(
        concurrency.open_stream(guard_id, true),
        AcceptDecision::RejectRebuildCapExceeded,
        "R=2 must now reject a third rebuild of the same Guard"
    );
}

// --- 10/11: session/epoch reset clears the correct state ---

#[test]
fn test_composed_10_session_reset_clears_state_and_restores_capacity() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 1, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    let inc1 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc1),
        AcceptanceOutcome::Accepted
    );
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc2),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted
    );

    // Session end resets the window (P10-CUMULATIVE boundary).
    assert!(concurrency.maybe_reset(true, 0, u64::MAX));
    assert_eq!(
        concurrency.active_stream_count(),
        0,
        "reset must clear active streams"
    );
    assert_eq!(
        concurrency.rebuild_count(),
        0,
        "reset must clear rebuild exposure"
    );

    // The stream must be reopened after a reset (it was cleared) — this
    // is the correct, restored-capacity path, not a stale stream that
    // silently kept its old optimistic_count.
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );
    let inc3 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 2, 3);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc3),
        AcceptanceOutcome::Accepted,
        "capacity must be genuinely restored after a session-end reset"
    );
}

#[test]
fn test_composed_11_epoch_boundary_reset_clears_state() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 1, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );
    let inc1 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc1),
        AcceptanceOutcome::Accepted
    );

    // Not yet at the credential epoch boundary: no reset.
    assert!(!concurrency.maybe_reset(false, 4, 10));
    assert_eq!(concurrency.active_stream_count(), 1);

    // At (or past) the epoch boundary: resets, same as session end.
    assert!(concurrency.maybe_reset(false, 10, 10));
    assert_eq!(concurrency.active_stream_count(), 0);
}

// --- 12/13/14: P8 retention state transitions never touch K/R ---

#[test]
fn test_composed_12_13_14_p8_transitions_never_free_or_grant_capacity() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 1, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc.clone()),
        AcceptanceOutcome::Accepted
    );
    let n = inc.nullifier();

    // 12 — PENDING: pure read-only inspection must not free capacity.
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));
    let _ = store.pending_count();
    let still_exhausted = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, still_exhausted),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted,
        "inspecting PENDING state must not silently reset K"
    );

    // 13 — REDEEMED: redemption is a P8/treasury-side transition, entirely
    // decoupled from ConcurrencyState by construction (no import, no call
    // site) — it must not retroactively free K capacity mid-window either.
    // K bounds the *rate* of acceptance per window, not the currently
    // outstanding unredeemed count.
    assert!(store.mark_redeemed(&n).is_some());
    let still_exhausted2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 3);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, still_exhausted2),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted,
        "redeeming an increment must not grant new K capacity within the same window"
    );

    // 14 — QUARANTINED: accept a second increment on a fresh window, then
    // quarantine it; quarantine must not create new acceptance capacity.
    assert!(concurrency.maybe_reset(true, 0, u64::MAX));
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 5, 4);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc2.clone()),
        AcceptanceOutcome::Accepted
    );
    assert!(store.quarantine(&inc2.nullifier(), 5));
    let still_exhausted3 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 5, 5);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, still_exhausted3),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted,
        "quarantining a record must not create new acceptance capacity"
    );
}

// --- 15: full composed MAX_LOSS is never exceeded ---

#[test]
fn test_composed_15_max_loss_never_exceeded_end_to_end() {
    let (client_kp, client_id) = dev_client();
    let k = 2u32;
    let r = 1u32;
    let denom = Denomination(5);
    // L3SelectiveMix => C = 3 (per `PrivacyLevel::circuit_count`).
    let mut concurrency =
        ConcurrencyState::new(client_id.clone(), PrivacyLevel::L3SelectiveMix, k, r);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let c = concurrency.simultaneous_bound_c() as u32;
    assert_eq!(c, 3);
    let expected_max_loss = ((c + r) as u64) * (k as u64) * denom.0;
    assert_eq!(concurrency.max_loss(denom), expected_max_loss);

    // Open C fresh streams + R rebuild streams (all distinct Guards).
    let mut guards = Vec::new();
    for _ in 0..c {
        let (kp, id) = dev_guard();
        assert_eq!(
            concurrency.open_stream(id.clone(), false),
            AcceptDecision::Accept
        );
        guards.push((kp, id));
    }
    for _ in 0..r {
        let (kp, id) = dev_guard();
        assert_eq!(
            concurrency.open_stream(id.clone(), true),
            AcceptDecision::Accept
        );
        guards.push((kp, id));
    }

    // Hammer every stream with far more attempts than K each — the
    // adversarial/high-volume case this bound must survive.
    let mut accepted = 0u64;
    let mut nonce_byte = 1u8;
    for (guard_kp, guard_id) in &guards {
        for _ in 0..(k as usize * 5) {
            let inc = fresh_increment(guard_kp, guard_id, &client_kp, &client_id, 1, nonce_byte);
            nonce_byte = nonce_byte.wrapping_add(1).max(1);
            if accept_increment(&mut concurrency, &mut store, &policy, inc)
                == AcceptanceOutcome::Accepted
            {
                accepted += 1;
            }
        }
    }

    assert_eq!(
        accepted,
        (c as u64 + r as u64) * k as u64,
        "exactly (C+R)*K increments must be accepted, no more, no fewer"
    );
    assert_eq!(store.len() as u64, accepted);
    let realized_loss = accepted * denom.0;
    assert!(
        realized_loss <= expected_max_loss,
        "realized loss {realized_loss} exceeded MAX_LOSS {expected_max_loss}"
    );
    assert_eq!(
        realized_loss, expected_max_loss,
        "the bound must be tight, not merely conservative"
    );
}

// --- 16: adversarial — direct low-level store calls cannot reach a real
//     bypass through anything actually exposed as this module's public API ---

#[test]
fn test_composed_16_adversarial_raw_accept_is_not_the_public_api() {
    // `GuardPendingIncrementStore::accept` is `pub(super)`: reachable only
    // from within `payments_bprime` (this test file included, since
    // `payments_bprime::tests` is a descendant module) — never from
    // outside this module tree. This test deliberately calls it directly
    // to demonstrate WHY that visibility restriction matters: taken in
    // isolation, the raw primitive has no idea `ConcurrencyState` exists
    // and will happily accept past an already-exhausted K window.
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 1, 0);
    let mut store = GuardPendingIncrementStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    let inc1 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc1),
        AcceptanceOutcome::Accepted
    );
    // K=1 is now exhausted through the real, composed path.
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(&mut concurrency, &mut store, &policy, inc2.clone()),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted
    );

    // The raw primitive, called directly (module-tree-private — this is
    // the ONLY place in the crate other than `retention.rs`/`acceptance.rs`
    // itself allowed to name it), does NOT know K is exhausted and accepts
    // it anyway — proving the raw path is genuinely unsafe on its own and
    // must never be reachable from outside `payments_bprime`.
    assert_eq!(store.accept(inc2, &policy), AcceptOutcome::Accepted);

    // The unforgeable-token path is the only way anything outside this
    // module tree could attempt the same insertion, and it has no public
    // constructor other than a real `ConcurrencyState::authorize` call —
    // there is no expression a caller outside `payments_bprime` could
    // write to obtain an `AcceptAuthorization` without passing the K/C/R
    // check for real, which is what makes `acceptance::accept_increment`
    // the only externally-reachable insertion path.
}

// =====================================================================
// P8 retention — worst-case 2×n_grace bound (Task 8 clarification)
// =====================================================================

#[test]
fn test_p8_2x_n_grace_worst_case_retention() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let n_grace = 3u64;

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 0, 1);
    let n = inc.nullifier();
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);

    // Before n_grace epochs have passed: still PENDING, untouched.
    let deleted = store.sweep(n_grace - 1, n_grace);
    assert!(deleted.is_empty());
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));

    // At exactly n_grace: escalated to QUARANTINED, not yet deleted.
    let deleted = store.sweep(n_grace, n_grace);
    assert!(deleted.is_empty());
    assert!(matches!(
        store.state_of(&n),
        Some(RetentionState::Quarantined { .. })
    ));

    // Between n_grace and 2*n_grace: still QUARANTINED, not yet deleted —
    // this is the window that makes the total bound 2×n_grace, not n_grace.
    let deleted = store.sweep(2 * n_grace - 1, n_grace);
    assert!(deleted.is_empty());
    assert!(
        store.state_of(&n).is_some(),
        "must still be present just before 2*n_grace"
    );

    // At exactly 2*n_grace since original accrual (n_grace since
    // quarantine began): finally deleted.
    let deleted = store.sweep(2 * n_grace, n_grace);
    assert_eq!(deleted, vec![n.clone()]);
    assert_eq!(store.state_of(&n), None);
}

// =====================================================================
// Durable persistence / crash recovery (`persistence.rs`, `recovery.rs`)
// =====================================================================

// --- 1: persistence round trip ---

#[test]
fn test_durable_1_persistence_round_trip() {
    let mut store: InMemoryDurableStore<u64> = InMemoryDurableStore::default();
    let key = DurableKey::new("test-scope");
    assert!(store.get(&key).is_none());
    assert_eq!(store.put(&key, 42), 1);
    assert_eq!(store.get(&key), Some((42, 1)));
    assert_eq!(store.put(&key, 43), 2);
    assert_eq!(store.get(&key), Some((43, 2)));
}

#[test]
fn test_durable_1b_compare_and_swap() {
    let mut store: InMemoryDurableStore<u64> = InMemoryDurableStore::default();
    let key = DurableKey::new("cas-scope");
    assert_eq!(store.compare_and_swap(&key, None, 1), Ok(1));
    assert_eq!(
        store.compare_and_swap(&key, None, 2),
        Err(CasConflict),
        "wrong expected version must be rejected, not silently overwritten"
    );
    assert_eq!(store.get(&key), Some((1, 1)));
    assert_eq!(store.compare_and_swap(&key, Some(1), 2), Ok(2));
    assert_eq!(store.get(&key), Some((2, 2)));
}

// --- 2: restart recovery ---

#[test]
fn test_durable_2_restart_recovery_guard_store() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );

    // Simulate restart: a fresh in-memory store, reconstructed from
    // durable storage alone.
    let recovered = recover_guard_pending_store(&pending_store);
    assert_eq!(recovered.state_of(&n), Some(RetentionState::Pending));
    assert_eq!(recovered.len(), 1);
}

// --- 3: duplicate recovery ---

#[test]
fn test_durable_3_duplicate_recovery_is_idempotent() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );

    let recovered1 = recover_guard_pending_store(&pending_store);
    let recovered2 = recover_guard_pending_store(&pending_store);
    assert_eq!(recovered1.len(), 1);
    assert_eq!(
        recovered1.len(),
        recovered2.len(),
        "recovering the same durable state twice must not create or duplicate anything"
    );
}

// --- 4: pending recovery, through the full durable acceptance path ---

#[test]
fn test_durable_4_pending_recovery_via_durable_accept() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 2, 0);
    let mut concurrency_store: InMemoryDurableStore<ConcurrencyStateSnapshot> =
        InMemoryDurableStore::default();
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );
    concurrency_store.put(
        &DurableKey::new(CONCURRENCY_STATE_KEY),
        concurrency.snapshot(),
    );

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(
        durable_accept_increment(
            &mut concurrency,
            &mut concurrency_store,
            &mut pending,
            &mut pending_store,
            &policy,
            inc
        ),
        AcceptanceOutcome::Accepted
    );

    let recovered_pending = recover_guard_pending_store(&pending_store);
    assert_eq!(
        recovered_pending.state_of(&n),
        Some(RetentionState::Pending)
    );
}

// --- 5: batched recovery ---

#[test]
fn test_durable_5_batched_recovery() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 7, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    let _ = pending.batch_for_redemption(&guard_id, 7);
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );

    let recovered = recover_guard_pending_store(&pending_store);
    assert_eq!(recovered.state_of(&n), Some(RetentionState::Batched));
}

// --- 6: quarantine recovery ---

#[test]
fn test_durable_6_quarantine_recovery() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    assert!(durable_quarantine(&mut pending, &mut pending_store, &n, 3));

    let recovered = recover_guard_pending_store(&pending_store);
    assert!(matches!(
        recovered.state_of(&n),
        Some(RetentionState::Quarantined { since_epoch: 3 })
    ));
}

// --- 7/8: redeemed cleanup + Guard balance recovery ---

#[test]
fn test_durable_7_8_redeemed_cleanup_and_balance_recovery() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let mut treasury = BPrimeAccountingState::default();
    let mut treasury_store: InMemoryDurableStore<RecoverySnapshot> =
        InMemoryDurableStore::default();
    let mut intent_store: InMemoryDurableStore<RedemptionIntent> = InMemoryDurableStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);

    let outcome = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(10),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_redeemed, 1);
    assert_eq!(
        intent_store.get(&redemption_intent_key(&guard_id, 1)),
        None,
        "a fully committed batch must leave no leftover intent record"
    );

    let recovered_pending = recover_guard_pending_store(&pending_store);
    assert_eq!(
        recovered_pending.state_of(&n),
        None,
        "a REDEEMED increment must durably disappear from the Guard's pending store"
    );
    let recovered_treasury = recover_treasury_state(&treasury_store);
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
}

// --- 9/17/18: payout idempotency recovery, no double credit, no duplicate payout ---

#[test]
fn test_durable_9_17_18_payout_idempotency_survives_restart_no_double_credit() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let mut treasury = BPrimeAccountingState::default();
    let mut treasury_store: InMemoryDurableStore<RecoverySnapshot> =
        InMemoryDurableStore::default();
    let mut intent_store: InMemoryDurableStore<RedemptionIntent> = InMemoryDurableStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);

    let outcome = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(10),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    let paid = outcome.entry_credited;
    assert!(paid > 0);

    // "Restart": reconstruct both parties purely from durable storage.
    let mut recovered_pending = recover_guard_pending_store(&pending_store);
    let mut recovered_treasury = recover_treasury_state(&treasury_store);
    assert_eq!(recovered_treasury.guard_balances.balance(&guard_id), paid);

    // A retried redemption for the same (guard, epoch) after restart must
    // be rejected by the recovered `PayoutIdempotency` state.
    let retry = durable_redeem_batch(
        &mut recovered_pending,
        &mut pending_store,
        &mut recovered_treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(10),
        RoleShares::DEV_TEST_ONLY,
    );
    assert!(
        retry.is_none(),
        "PayoutIdempotency must reject the retried batch after restart"
    );
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        paid,
        "balance must not double after a post-restart retry"
    );
}

// --- 10: spent registry recovery ---

#[test]
fn test_durable_10_spent_registry_recovery() {
    let mut treasury = BPrimeAccountingState::default();
    let mut store: InMemoryDurableStore<RecoverySnapshot> = InMemoryDurableStore::default();
    let n = Nullifier(vec![9, 9, 9]);
    assert_eq!(
        treasury.spent_increments.try_spend(n.clone()),
        SpendOutcome::Accepted
    );
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());

    let mut recovered = recover_treasury_state(&store);
    assert_eq!(
        recovered.spent_increments.try_spend(n),
        SpendOutcome::DoubleSpend,
        "a previously-spent nullifier must still be rejected after restart"
    );
}

// --- 11: epoch transition recovery ---

#[test]
fn test_durable_11_epoch_transition_recovery() {
    let mut treasury = BPrimeAccountingState::default();
    let mut store: InMemoryDurableStore<RecoverySnapshot> = InMemoryDurableStore::default();
    let mut epoch = EpochSettlementState::open(4);
    epoch.record_redemption(25);
    epoch.close();
    treasury.epoch_states.insert(4, epoch);
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());

    let recovered = recover_treasury_state(&store);
    let recovered_epoch = recovered.epoch_states.get(&4).unwrap();
    assert_eq!(recovered_epoch.status, EpochStatus::Closed);
    assert_eq!(recovered_epoch.total_redeemed, 25);
}

// --- 12: P9 version-policy recovery ---

#[test]
fn test_durable_12_p9_version_policy_recovery() {
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store: InMemoryDurableStore<VersionPolicySnapshot> = InMemoryDurableStore::default();
    let v2 = ProtocolVersion(2);
    assert!(durable_activate_version(&mut policy, &mut store, v2, 5).is_ok());

    let mut recovered = recover_version_policy(&store).expect("must recover");
    assert_eq!(recovered.active_version(), v2);
    assert_eq!(
        recovered.grace_version(),
        Some(ProtocolVersion::DEV_TEST_V1)
    );

    // The critical downgrade-prevention property: after restart, `activate`
    // must still refuse to reactivate v1 or re-activate v2 — `highest_ever`
    // must have survived the round trip.
    assert_eq!(
        recovered.activate(ProtocolVersion::DEV_TEST_V1, 6),
        Err(VersionError::NotMonotonicallyNewer)
    );
    assert_eq!(
        recovered.activate(v2, 6),
        Err(VersionError::NotMonotonicallyNewer)
    );
}

// --- 13: P4 K recovery ---

#[test]
fn test_durable_13_p4_k_recovery() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, 1, 0);
    let mut concurrency_store: InMemoryDurableStore<ConcurrencyStateSnapshot> =
        InMemoryDurableStore::default();
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        durable_accept_increment(
            &mut concurrency,
            &mut concurrency_store,
            &mut pending,
            &mut pending_store,
            &policy,
            inc
        ),
        AcceptanceOutcome::Accepted
    );

    // Simulate restart: reconstruct purely from durable storage.
    let mut recovered_concurrency =
        recover_concurrency_state(&concurrency_store).expect("must recover");
    let mut recovered_pending = recover_guard_pending_store(&pending_store);
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(
            &mut recovered_concurrency,
            &mut recovered_pending,
            &policy,
            inc2
        ),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted,
        "K=1 must still be exhausted after restart+recovery"
    );
}

// --- 14: P10 R recovery ---

#[test]
fn test_durable_14_p10_r_recovery() {
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id, PrivacyLevel::L1Direct, 3, 1);
    let mut concurrency_store: InMemoryDurableStore<ConcurrencyStateSnapshot> =
        InMemoryDurableStore::default();
    let (_guard_kp, guard_id) = dev_guard();
    assert_eq!(
        concurrency.open_stream(guard_id, true),
        AcceptDecision::Accept
    );
    assert_eq!(concurrency.rebuild_count(), 1);
    concurrency_store.put(
        &DurableKey::new(CONCURRENCY_STATE_KEY),
        concurrency.snapshot(),
    );
    let _ = client_kp;

    let mut recovered = recover_concurrency_state(&concurrency_store).expect("must recover");
    assert_eq!(
        recovered.rebuild_count(),
        1,
        "R must survive restart, not reset to 0"
    );
    let (_guard2_kp, guard2_id) = dev_guard();
    assert_eq!(
        recovered.open_stream(guard2_id, true),
        AcceptDecision::RejectRebuildCapExceeded,
        "R=1 must still be exhausted after restart — a restart must not grant a fresh rebuild allowance"
    );
}

// --- 15: no reset-based bypass ---

#[test]
fn test_durable_15_no_reset_based_bypass() {
    let (client_kp, client_id) = dev_client();
    let mut concurrency = ConcurrencyState::new(client_id, PrivacyLevel::L3SelectiveMix, 5, 2);
    let mut store: InMemoryDurableStore<ConcurrencyStateSnapshot> = InMemoryDurableStore::default();
    let (_g1_kp, g1) = dev_guard();
    let (_g2_kp, g2) = dev_guard();
    assert_eq!(concurrency.open_stream(g1, false), AcceptDecision::Accept);
    assert_eq!(concurrency.open_stream(g2, true), AcceptDecision::Accept);
    assert_eq!(concurrency.active_stream_count(), 2);
    assert_eq!(concurrency.rebuild_count(), 1);
    store.put(
        &DurableKey::new(CONCURRENCY_STATE_KEY),
        concurrency.snapshot(),
    );
    let _ = client_kp;

    // "Restart": recover from durable storage alone, with no session-end
    // or epoch-boundary signal ever supplied.
    let recovered = recover_concurrency_state(&store).expect("must recover");
    assert_eq!(
        recovered.active_stream_count(),
        2,
        "restart alone must not clear active streams"
    );
    assert_eq!(
        recovered.rebuild_count(),
        1,
        "restart alone must not clear rebuild exposure"
    );
}

// --- 16: interior pool recovery ---

#[test]
fn test_durable_16_interior_pool_recovery() {
    let mut treasury = BPrimeAccountingState::default();
    let mut store: InMemoryDurableStore<RecoverySnapshot> = InMemoryDurableStore::default();
    treasury.interior_pool.accrue(9, 100);
    treasury.interior_pool.record_allocation(9, 40).unwrap();
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());

    let recovered = recover_treasury_state(&store);
    assert_eq!(recovered.interior_pool.funded_for_epoch(9), 100);
    assert_eq!(recovered.interior_pool.allocated_for_epoch(9), 40);
    assert_eq!(recovered.interior_pool.remaining_for_epoch(9), 60);
}

// --- 19: no over-allocation after restart ---

#[test]
fn test_durable_19_no_over_allocation_after_restart() {
    let mut treasury = BPrimeAccountingState::default();
    let mut store: InMemoryDurableStore<RecoverySnapshot> = InMemoryDurableStore::default();
    treasury.interior_pool.accrue(1, 50);
    treasury.interior_pool.record_allocation(1, 50).unwrap();
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());

    let mut recovered = recover_treasury_state(&store);
    assert_eq!(recovered.interior_pool.remaining_for_epoch(1), 0);
    assert_eq!(
        recovered.interior_pool.record_allocation(1, 1),
        Err(PoolOverAllocation),
        "an already-fully-allocated epoch must still reject further allocation after restart"
    );
}

// --- 20: full MAX_LOSS preservation after restart ---

#[test]
fn test_durable_20_max_loss_preserved_across_restart() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let k = 2u32;
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, k, 0);
    let mut concurrency_store: InMemoryDurableStore<ConcurrencyStateSnapshot> =
        InMemoryDurableStore::default();
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    // Consume 1 of K=2 before the "restart".
    let inc1 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        durable_accept_increment(
            &mut concurrency,
            &mut concurrency_store,
            &mut pending,
            &mut pending_store,
            &policy,
            inc1
        ),
        AcceptanceOutcome::Accepted
    );

    // Restart: reconstruct both parties purely from durable storage.
    let mut recovered_concurrency = recover_concurrency_state(&concurrency_store).unwrap();
    let mut recovered_pending = recover_guard_pending_store(&pending_store);

    // The remaining 1 unit of K is still available post-restart...
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(
            &mut recovered_concurrency,
            &mut recovered_pending,
            &policy,
            inc2
        ),
        AcceptanceOutcome::Accepted
    );
    // ...but K is now fully exhausted, restart or not.
    let inc3 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 3);
    assert_eq!(
        accept_increment(
            &mut recovered_concurrency,
            &mut recovered_pending,
            &policy,
            inc3
        ),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted
    );
    assert_eq!(
        recovered_pending.len() as u64,
        k as u64,
        "exactly K increments total, spanning the restart boundary — MAX_LOSS is preserved"
    );
}

// =====================================================================
// Crash-consistency scenarios (Task 4): crash relative to a durable
// checkpoint, exercised via `CrashSimulatingStore`.
// =====================================================================

#[test]
fn test_durable_crash_before_persistence_leaves_no_trace() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut store: CrashSimulatingStore<GuardPendingSnapshot> = CrashSimulatingStore::new();
    // Durable baseline: empty, checkpointed.
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    store.checkpoint();

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    // Write staged but never checkpointed — the process crashes first.
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    store.crash();

    let recovered = recover_guard_pending_store(&store.recovered_view());
    assert_eq!(
        recovered.state_of(&n),
        None,
        "an accept whose durable write never landed must leave no trace after recovery"
    );
}

#[test]
fn test_durable_crash_after_persistence_preserves_state() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut store: CrashSimulatingStore<GuardPendingSnapshot> = CrashSimulatingStore::new();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    store.checkpoint();
    // A later, unrelated crash (nothing new pending) must not undo what
    // was already durably checkpointed.
    store.crash();

    let recovered = recover_guard_pending_store(&store.recovered_view());
    assert_eq!(recovered.state_of(&n), Some(RetentionState::Pending));
}

// =====================================================================
// Redemption crash protocol — `durable_redeem_batch` +
// `recover_redemption_intent` (see `recovery.rs`'s module doc §4).
//
// These tests execute the SAME steps `durable_redeem_batch` itself
// performs, in the SAME order, against the SAME keys — inserting a
// `checkpoint()`/`crash()` boundary at each of the function's actual
// write points rather than choosing checkpoint/crash independently after
// the fact (which is what the prior, inadequate version of this test
// suite did, and which the security audit correctly flagged as not
// exercising the real write ordering).
// =====================================================================

/// Common fixture: one Guard, one client, one accepted PENDING increment
/// worth redeeming, and three independent `CrashSimulatingStore`s (one
/// per durable object `durable_redeem_batch` touches).
#[allow(clippy::type_complexity)]
fn redemption_crash_fixture() -> (
    GuardId,
    Nullifier,
    GuardPendingIncrementStore,
    CrashSimulatingStore<GuardPendingSnapshot>,
    BPrimeAccountingState,
    CrashSimulatingStore<RecoverySnapshot>,
    CrashSimulatingStore<RedemptionIntent>,
    VersionPolicy,
) {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut pending_store: CrashSimulatingStore<GuardPendingSnapshot> = CrashSimulatingStore::new();
    let treasury = BPrimeAccountingState::default();
    let treasury_store: CrashSimulatingStore<RecoverySnapshot> = CrashSimulatingStore::new();
    let intent_store: CrashSimulatingStore<RedemptionIntent> = CrashSimulatingStore::new();

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    pending_store.checkpoint();

    (
        guard_id,
        n,
        pending,
        pending_store,
        treasury,
        treasury_store,
        intent_store,
        policy,
    )
}

const REDEEM_ALPHA: f64 = 0.5;
const REDEEM_P: Denomination = Denomination(10);
const REDEEM_EPOCH: u64 = 1;

// --- 1: crash before the first durable write (intent never lands) ---

#[test]
fn test_redeem_crash_1_before_any_durable_write() {
    let (
        guard_id,
        _n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();

    let _ = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    // Nothing checkpointed at all — the process died before any of
    // `durable_redeem_batch`'s writes reached disk.
    intent_store.crash();
    treasury_store.crash();
    pending_store.crash();

    let (recovered_pending, outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(outcome, RedemptionRecoveryOutcome::NothingToRecover);
    assert_eq!(
        recovered_pending.len(),
        1,
        "the increment must remain durably redeemable"
    );
    let recovered_treasury = recover_treasury_state(&treasury_store.recovered_view());
    assert_eq!(recovered_treasury.guard_balances.balance(&guard_id), 0);
}

// --- 2: crash after the intent lands, before Treasury commits (ABORTED) ---

#[test]
fn test_redeem_crash_2_after_intent_before_treasury() {
    let (
        guard_id,
        n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();

    // Step 1, landed durably.
    let key = redemption_intent_key(&guard_id, REDEEM_EPOCH);
    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard_id.clone(),
            epoch_id: REDEEM_EPOCH,
        },
    );
    intent_store.checkpoint();

    // Step 2, in-memory only — then the process dies before step 3.
    let _ = pipeline::redeem_batch(
        &mut pending,
        &mut treasury.spent_increments,
        &mut treasury.guard_balances,
        &mut treasury.payouts,
        &mut treasury.interior_pool,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    treasury_store.crash();
    pending_store.crash();

    let (mut recovered_pending, outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(outcome, RedemptionRecoveryOutcome::Aborted);
    assert_eq!(
        recovered_pending.state_of(&n),
        Some(RetentionState::Pending),
        "increment must still be durably redeemable — nothing was ever committed"
    );
    assert_eq!(
        intent_store.get(&key),
        None,
        "the aborted intent must be cleared, not left dangling"
    );

    // A fresh retry must succeed cleanly, exactly once.
    let mut recovered_treasury = recover_treasury_state(&treasury_store.recovered_view());
    let mut fresh_intent_store: InMemoryDurableStore<RedemptionIntent> =
        InMemoryDurableStore::default();
    let mut fresh_pending_store: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let outcome2 = durable_redeem_batch(
        &mut recovered_pending,
        &mut fresh_pending_store,
        &mut recovered_treasury,
        &mut InMemoryDurableStore::default(),
        &mut fresh_intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome2.increments_redeemed, 1);
}

// --- 3/6/7: crash after Treasury commits, before Guard cleanup ---
// Covers "crash after Treasury write", "crash after payout idempotency",
// "crash after spent-nullifier record" (all three land atomically as one
// Treasury snapshot — see recovery.rs's module doc), and "crash before
// Guard raw-material deletion" together, since they are the same instant.

#[test]
fn test_redeem_crash_3_6_7_after_treasury_before_guard_cleanup() {
    let (
        guard_id,
        n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();
    let key = redemption_intent_key(&guard_id, REDEEM_EPOCH);

    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard_id.clone(),
            epoch_id: REDEEM_EPOCH,
        },
    );
    intent_store.checkpoint();

    let outcome = pipeline::redeem_batch(
        &mut pending,
        &mut treasury.spent_increments,
        &mut treasury.guard_balances,
        &mut treasury.payouts,
        &mut treasury.interior_pool,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();

    // Step 3 lands durably...
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    treasury_store.checkpoint();
    // ...but steps 4 (guard cleanup) and 5 (intent delete) do not — the
    // process dies right here, with the raw material still un-deleted.
    pending_store.crash();
    intent_store.crash();

    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up: 1 }
    );
    assert_eq!(
        recovered_pending.state_of(&n),
        None,
        "recovery must complete the guard-side cleanup deterministically"
    );
    assert_eq!(
        intent_store.get(&key),
        None,
        "intent must be cleared once cleanup is completed"
    );

    let mut recovered_treasury = recover_treasury_state(&treasury_store.recovered_view());
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
    assert_eq!(
        recovered_treasury.spent_increments.try_spend(n.clone()),
        SpendOutcome::DoubleSpend,
        "the spent-nullifier record survived the crash as part of the Treasury snapshot"
    );
    assert!(
        recovered_treasury
            .payouts
            .is_recorded(&guard_id, REDEEM_EPOCH),
        "the payout-idempotency record survived the crash as part of the Treasury snapshot"
    );
    // Interior-pool funding (item 11): funded exactly once, matching the
    // original in-memory outcome, not lost and not doubled.
    assert_eq!(
        recovered_treasury
            .interior_pool
            .funded_for_epoch(REDEEM_EPOCH),
        outcome.interior_accrued
    );
    let _ = n;
}

// --- 4: crash after Guard cleanup lands, before intent delete ---

#[test]
fn test_redeem_crash_4_after_guard_before_intent_delete() {
    let (
        guard_id,
        n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();
    let key = redemption_intent_key(&guard_id, REDEEM_EPOCH);

    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard_id.clone(),
            epoch_id: REDEEM_EPOCH,
        },
    );
    intent_store.checkpoint();

    let _ = pipeline::redeem_batch(
        &mut pending,
        &mut treasury.spent_increments,
        &mut treasury.guard_balances,
        &mut treasury.payouts,
        &mut treasury.interior_pool,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    treasury_store.checkpoint();
    pending_store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    pending_store.checkpoint();
    // Only the intent's deletion (step 5) fails to land.
    intent_store.crash();

    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up: 0 },
        "guard-side cleanup already landed before the crash — recovery must be a harmless no-op"
    );
    assert_eq!(recovered_pending.state_of(&n), None);
    assert_eq!(intent_store.get(&key), None);
}

// --- 8: crash during retry ---

#[test]
fn test_redeem_crash_8_crash_during_retry() {
    let (
        guard_id,
        _n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();

    // First attempt: aborts (nothing checkpointed at all).
    let _ = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    intent_store.crash();
    treasury_store.crash();
    pending_store.crash();
    let (mut pending, outcome1) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(outcome1, RedemptionRecoveryOutcome::NothingToRecover);
    let mut treasury = recover_treasury_state(&treasury_store.recovered_view());

    // Second attempt: also crashes before anything lands.
    let _ = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    intent_store.crash();
    treasury_store.crash();
    pending_store.crash();
    let (mut pending, outcome2) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(outcome2, RedemptionRecoveryOutcome::NothingToRecover);
    let mut treasury = recover_treasury_state(&treasury_store.recovered_view());

    // Third attempt: succeeds cleanly, exactly once.
    let outcome3 = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    treasury_store.checkpoint();
    pending_store.checkpoint();
    intent_store.checkpoint();
    assert_eq!(outcome3.increments_redeemed, 1);
    let recovered_treasury = recover_treasury_state(&treasury_store.recovered_view());
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome3.entry_credited
    );
}

// --- 9: duplicate retry after successful recovery ---

#[test]
fn test_redeem_crash_9_duplicate_retry_after_recovery() {
    let (
        guard_id,
        _n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();
    let key = redemption_intent_key(&guard_id, REDEEM_EPOCH);
    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard_id.clone(),
            epoch_id: REDEEM_EPOCH,
        },
    );
    intent_store.checkpoint();
    let outcome = pipeline::redeem_batch(
        &mut pending,
        &mut treasury.spent_increments,
        &mut treasury.guard_balances,
        &mut treasury.payouts,
        &mut treasury.interior_pool,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    treasury_store.checkpoint();
    pending_store.crash();
    intent_store.crash();

    let (mut recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up: 1 }
    );
    let mut recovered_treasury = recover_treasury_state(&treasury_store.recovered_view());

    // A duplicate submission after a fully successful recovery must be a
    // safe no-op.
    let retry = durable_redeem_batch(
        &mut recovered_pending,
        &mut pending_store,
        &mut recovered_treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    assert!(retry.is_none());
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
}

// --- 10: concurrent/duplicate batch submission, no crash involved ---

#[test]
fn test_redeem_crash_10_duplicate_batch_submission_without_crash() {
    let (
        guard_id,
        _n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();

    let outcome1 = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    let outcome2 = durable_redeem_batch(
        &mut pending,
        &mut pending_store,
        &mut treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    assert!(
        outcome2.is_none(),
        "an immediate duplicate submission must be rejected"
    );
    assert_eq!(
        treasury.guard_balances.balance(&guard_id),
        outcome1.entry_credited
    );
}

// --- Adversarial: stale/orphaned intent with no backing durable state ---

#[test]
fn test_redeem_crash_adversarial_stale_orphaned_intent() {
    let (
        guard_id,
        n,
        pending,
        mut pending_store,
        treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();
    let key = redemption_intent_key(&guard_id, REDEEM_EPOCH);
    // A stale intent record with no corresponding Treasury commit at
    // all — e.g. a durably-written intent whose owning process crashed
    // before ever calling `pipeline::redeem_batch`.
    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard_id.clone(),
            epoch_id: REDEEM_EPOCH,
        },
    );
    intent_store.checkpoint();
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    treasury_store.checkpoint();

    let (recovered_pending, outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(outcome, RedemptionRecoveryOutcome::Aborted);
    assert_eq!(intent_store.get(&key), None);
    assert_eq!(
        recovered_pending.state_of(&n),
        Some(RetentionState::Pending)
    );
    let _ = pending;
}

// --- Adversarial: reordered/repeated recovery calls are idempotent ---

#[test]
fn test_redeem_crash_adversarial_reordered_recovery_calls() {
    let (
        guard_id,
        n,
        mut pending,
        mut pending_store,
        mut treasury,
        mut treasury_store,
        mut intent_store,
        policy,
    ) = redemption_crash_fixture();
    let key = redemption_intent_key(&guard_id, REDEEM_EPOCH);
    intent_store.put(
        &key,
        RedemptionIntent {
            guard: guard_id.clone(),
            epoch_id: REDEEM_EPOCH,
        },
    );
    intent_store.checkpoint();
    let outcome = pipeline::redeem_batch(
        &mut pending,
        &mut treasury.spent_increments,
        &mut treasury.guard_balances,
        &mut treasury.payouts,
        &mut treasury.interior_pool,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    treasury_store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    treasury_store.checkpoint();
    pending_store.crash();
    intent_store.crash();

    // First recovery call completes the cleanup.
    let (_recovered_pending, outcome1) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        outcome1,
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up: 1 }
    );

    // A second, redundant recovery call for the same (guard, epoch) — as
    // if a supervisor re-ran boot recovery, or two recovery paths raced —
    // must find nothing left to do and must not touch the balance again.
    let (recovered_pending2, outcome2) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store.recovered_view(),
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(outcome2, RedemptionRecoveryOutcome::NothingToRecover);
    assert_eq!(recovered_pending2.state_of(&n), None);
    let recovered_treasury = recover_treasury_state(&treasury_store.recovered_view());
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
}

#[test]
fn test_durable_crash_during_duplicate_detection() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut store: CrashSimulatingStore<GuardPendingSnapshot> = CrashSimulatingStore::new();

    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(
        pending.accept(inc.clone(), &policy),
        AcceptOutcome::Accepted
    );
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    store.checkpoint();

    // A duplicate submission of the exact same increment is correctly
    // rejected in-memory, then the process crashes before this (no-op)
    // snapshot would have been written.
    assert_eq!(
        pending.accept(inc, &policy),
        AcceptOutcome::RejectedDuplicateNullifier
    );
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    store.crash();

    let recovered = recover_guard_pending_store(&store.recovered_view());
    assert_eq!(
        recovered.len(),
        1,
        "recovery must show exactly one record, never two"
    );
    assert_eq!(recovered.state_of(&n), Some(RetentionState::Pending));
}

#[test]
fn test_durable_crash_during_epoch_transition() {
    let mut treasury = BPrimeAccountingState::default();
    let mut store: CrashSimulatingStore<RecoverySnapshot> = CrashSimulatingStore::new();
    treasury
        .epoch_states
        .insert(5, EpochSettlementState::open(5));
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    store.checkpoint();

    // In-memory: record a redemption and close the epoch, but the process
    // crashes before this new state reaches disk.
    treasury
        .epoch_states
        .get_mut(&5)
        .unwrap()
        .record_redemption(30);
    treasury.epoch_states.get_mut(&5).unwrap().close();
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    store.crash();

    let recovered = recover_treasury_state(&store.recovered_view());
    let epoch = recovered.epoch_states.get(&5).unwrap();
    assert_eq!(
        epoch.status,
        EpochStatus::Open,
        "recovery must show the pre-crash Open state, not the un-persisted Closed one"
    );
    assert_eq!(epoch.total_redeemed, 0);
}

#[test]
fn test_durable_crash_during_quarantine_sweep() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let mut store: CrashSimulatingStore<GuardPendingSnapshot> = CrashSimulatingStore::new();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 0, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    store.checkpoint();

    // Sweep escalates it to QUARANTINED in memory, but the durable write
    // crashes before landing.
    let _ = durable_sweep(&mut pending, &mut store, 10, 2);
    store.crash();

    let recovered = recover_guard_pending_store(&store.recovered_view());
    assert_eq!(
        recovered.state_of(&n),
        Some(RetentionState::Pending),
        "recovery must show the pre-sweep PENDING state, not the un-persisted QUARANTINED one"
    );
}

// =====================================================================
// Write-order regression + crash matrix, coupled to the ACTUAL
// `durable_redeem_batch` implementation via `LoggingStore`/`WriteBoundary`
// (see persistence.rs's doc for why this closes a real gap: every crash
// test above proves the *protocol* is sound, but none of them would
// catch `durable_redeem_batch` itself regressing back to the original
// Guard-before-Treasury bug, since they reproduce the intended sequence
// manually rather than observing the real one).
// =====================================================================

#[allow(clippy::type_complexity)]
fn redemption_write_order_fixture() -> (
    GuardId,
    Nullifier,
    GuardPendingIncrementStore,
    BPrimeAccountingState,
    VersionPolicy,
) {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let inc = fresh_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        REDEEM_EPOCH,
        1,
    );
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    let treasury = BPrimeAccountingState::default();
    (guard_id, n, pending, treasury, policy)
}

/// Runs the REAL `durable_redeem_batch` with every one of its three
/// durable stores wrapped in a `LoggingStore` sharing one `WriteBoundary`,
/// and returns the boundary (for the observed write sequence) plus the
/// three underlying stores (for running real recovery against whatever
/// actually landed).
#[allow(clippy::type_complexity)]
fn run_durable_redeem_batch_observed(
    boundary: WriteBoundary,
) -> (
    WriteBoundary,
    InMemoryDurableStore<GuardPendingSnapshot>,
    InMemoryDurableStore<RecoverySnapshot>,
    InMemoryDurableStore<RedemptionIntent>,
    GuardId,
    Nullifier,
    Option<RedemptionOutcome>,
) {
    let (guard_id, n, mut pending, mut treasury, policy) = redemption_write_order_fixture();
    let mut underlying_pending: InMemoryDurableStore<GuardPendingSnapshot> =
        InMemoryDurableStore::default();
    let mut underlying_treasury: InMemoryDurableStore<RecoverySnapshot> =
        InMemoryDurableStore::default();
    let mut underlying_intent: InMemoryDurableStore<RedemptionIntent> =
        InMemoryDurableStore::default();

    // Durable baseline established *before* this redemption attempt (a
    // prior, already-completed `durable_accept_increment` call) — written
    // directly, outside the `LoggingStore` wrapping below, since it is
    // not part of `durable_redeem_batch`'s own write sequence.
    underlying_pending.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );

    let mut logging_pending = LoggingStore::new(
        &mut underlying_pending,
        boundary.clone(),
        "guard_put",
        "guard_delete_unused",
    );
    let mut logging_treasury = LoggingStore::new(
        &mut underlying_treasury,
        boundary.clone(),
        "treasury_put",
        "treasury_delete_unused",
    );
    let mut logging_intent = LoggingStore::new(
        &mut underlying_intent,
        boundary.clone(),
        "intent_put",
        "intent_delete",
    );

    let outcome = durable_redeem_batch(
        &mut pending,
        &mut logging_pending,
        &mut treasury,
        &mut logging_treasury,
        &mut logging_intent,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );

    (
        boundary,
        underlying_pending,
        underlying_treasury,
        underlying_intent,
        guard_id,
        n,
        outcome,
    )
}

/// Task 5 — the write-order regression guard. Calls the real
/// `durable_redeem_batch` with no crash injected and asserts its
/// observed write sequence is exactly `intent, Treasury, Guard, intent
/// delete`. This test FAILS the instant someone reorders the writes
/// inside `durable_redeem_batch` back toward Guard-before-Treasury (the
/// original bug) or any other order — it observes the real function's
/// behavior, it does not assume it.
#[test]
fn test_redeem_write_order_regression_guard() {
    let (boundary, _pending, _treasury, _intent, _guard_id, _n, outcome) =
        run_durable_redeem_batch_observed(WriteBoundary::new());
    assert!(outcome.unwrap().increments_redeemed == 1);
    assert_eq!(
        boundary.sequence(),
        vec!["intent_put", "treasury_put", "guard_put", "intent_delete"],
        "durable_redeem_batch's ACTUAL write order regressed. It must always be: \
         intent, then Treasury (the commit point), then Guard cleanup, then intent \
         deletion. Any other order reopens the silent-value-loss bug this protocol \
         exists to close."
    );
}

// --- Task 6: crash matrix at every durable boundary, using the real function ---

#[test]
fn test_redeem_boundary_0_before_intent() {
    let (
        _boundary,
        underlying_pending,
        underlying_treasury,
        underlying_intent,
        guard_id,
        n,
        _outcome,
    ) = run_durable_redeem_batch_observed(WriteBoundary::crash_after(0));

    let (mut pending_store, mut intent_store) = (underlying_pending, underlying_intent);
    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &underlying_treasury,
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::NothingToRecover
    );
    assert_eq!(
        recovered_pending.state_of(&n),
        Some(RetentionState::Pending)
    );
    let recovered_treasury = recover_treasury_state(&underlying_treasury);
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        0,
        "no value must appear from nothing"
    );
}

#[test]
fn test_redeem_boundary_1_after_intent_before_treasury() {
    let (
        _boundary,
        underlying_pending,
        underlying_treasury,
        underlying_intent,
        guard_id,
        n,
        _outcome,
    ) = run_durable_redeem_batch_observed(WriteBoundary::crash_after(1));

    let (mut pending_store, mut intent_store) = (underlying_pending, underlying_intent);
    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &underlying_treasury,
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(recovery_outcome, RedemptionRecoveryOutcome::Aborted);
    assert_eq!(
        recovered_pending.state_of(&n),
        Some(RetentionState::Pending)
    );
    let recovered_treasury = recover_treasury_state(&underlying_treasury);
    assert_eq!(recovered_treasury.guard_balances.balance(&guard_id), 0);
}

#[test]
fn test_redeem_boundary_2_after_treasury_before_guard() {
    let (
        _boundary,
        underlying_pending,
        underlying_treasury,
        underlying_intent,
        guard_id,
        n,
        outcome,
    ) = run_durable_redeem_batch_observed(WriteBoundary::crash_after(2));
    let outcome = outcome.unwrap();

    let (mut pending_store, mut intent_store) = (underlying_pending, underlying_intent);
    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &underlying_treasury,
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up: 1 }
    );
    assert_eq!(
        recovered_pending.state_of(&n),
        None,
        "recovery must complete the interrupted guard cleanup"
    );
    let recovered_treasury = recover_treasury_state(&underlying_treasury);
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
}

#[test]
fn test_redeem_boundary_3_after_guard_before_intent_delete() {
    let (
        _boundary,
        underlying_pending,
        underlying_treasury,
        underlying_intent,
        guard_id,
        n,
        outcome,
    ) = run_durable_redeem_batch_observed(WriteBoundary::crash_after(3));
    let outcome = outcome.unwrap();

    let (mut pending_store, mut intent_store) = (underlying_pending, underlying_intent);
    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &underlying_treasury,
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::CompletedGuardCleanup { cleaned_up: 0 },
        "guard cleanup already landed before the crash — must be a harmless no-op"
    );
    assert_eq!(recovered_pending.state_of(&n), None);
    let recovered_treasury = recover_treasury_state(&underlying_treasury);
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
}

#[test]
fn test_redeem_boundary_4_full_completion() {
    let (
        boundary,
        underlying_pending,
        underlying_treasury,
        underlying_intent,
        guard_id,
        n,
        outcome,
    ) = run_durable_redeem_batch_observed(WriteBoundary::new());
    let outcome = outcome.unwrap();

    assert_eq!(
        boundary.sequence().len(),
        4,
        "the fully-completed run must have issued exactly 4 writes"
    );
    let (mut pending_store, mut intent_store) = (underlying_pending, underlying_intent);
    let (recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &underlying_treasury,
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::NothingToRecover,
        "a fully completed redemption must leave nothing for recovery to do"
    );
    assert_eq!(recovered_pending.state_of(&n), None);
    let recovered_treasury = recover_treasury_state(&underlying_treasury);
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
}

// =====================================================================
// P9 redemption enforcement — `VersionPolicy::accepts_redemption` wired
// into `pipeline::redeem_batch` (see pipeline.rs's doc for the fix and
// why the check runs before the spent-registry check, not after).
// =====================================================================

/// Local four-store fixture, reused by most tests below — everything
/// `pipeline::redeem_batch` needs except `policy`/`store`, which each
/// test builds and mutates itself.
struct RedeemStores {
    spent: SpentIncrementRegistry,
    balances: GuardBalanceLedger,
    payouts: PayoutIdempotency,
    interior_pool: InteriorPoolLedger,
}
impl RedeemStores {
    fn new() -> Self {
        Self {
            spent: SpentIncrementRegistry::default(),
            balances: GuardBalanceLedger::default(),
            payouts: PayoutIdempotency::default(),
            interior_pool: InteriorPoolLedger::default(),
        }
    }
}

// --- 1: active version accepts and redeems ---

#[test]
fn test_p9_redeem_1_active_version_accepts_and_redeems() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 60);
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);

    let mut s = RedeemStores::new();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_redeemed, 1);
    assert_eq!(outcome.increments_version_rejected, 0);
    assert!(s.balances.balance(&guard_id) > 0);
}

// --- 2: grace version rejects new acceptance but redeems ---

#[test]
fn test_p9_redeem_2_grace_version_rejects_new_but_redeems() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 61);
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);

    let v2 = ProtocolVersion(2);
    policy.activate(v2, 5).unwrap();
    assert!(
        policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "V1 must still be redeemable during grace"
    );

    let late = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 62);
    assert_eq!(
        store.accept(late, &policy),
        AcceptOutcome::RejectedVersionNotAccepted,
        "V1 must no longer accept NEW increments once V2 is active"
    );

    let mut s = RedeemStores::new();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(
        outcome.increments_redeemed, 1,
        "the pre-existing V1 increment must still redeem during grace"
    );
    assert_eq!(outcome.increments_version_rejected, 0);
}

// --- 3/5/6: grace expiration rejects redemption (PENDING and, via the
//     same code path, BATCHED — see pipeline::redeem_batch's doc: the
//     version gate runs immediately after `batch_for_redemption`, so
//     every increment it evaluates is already in BATCHED state) ---

#[test]
fn test_p9_redeem_3_5_6_grace_expiration_rejects_redemption() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 63);
    let n = inc.nullifier();
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));

    policy.activate(ProtocolVersion(2), 5).unwrap();
    policy.expire_grace(10, 3); // since_epoch=5, n_grace=3 -> expired at epoch 8+
    assert!(
        !policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "grace must have expired"
    );

    let mut s = RedeemStores::new();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_redeemed, 0);
    assert_eq!(outcome.increments_version_rejected, 1);
    assert_eq!(s.balances.balance(&guard_id), 0);
    // Reverted to PENDING (was BATCHED internally, mid-call), not deleted
    // — P8's retention timeline continues for it, unaffected.
    assert_eq!(
        store.state_of(&n),
        Some(RetentionState::Pending),
        "an expired-version increment must be reverted to PENDING, not deleted or stuck BATCHED"
    );
}

// --- 4: future/non-active version rejected for redemption ---

#[test]
fn test_p9_redeem_4_future_version_rejected_for_redemption() {
    // A future version can never legitimately reach PENDING (acceptance
    // already blocks it) — demonstrate the redemption gate independently
    // rejects it too, by accepting under a permissive V2-active policy
    // and then redeeming under a stricter V1-active policy that has never
    // heard of V2 at all (neither active nor grace).
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let v2 = ProtocolVersion(2);
    let accept_policy = VersionPolicy::new(v2);
    let mut store = GuardPendingIncrementStore::default();
    let inc = sign_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        Denomination::DEV_TEST_ONLY,
        1,
        nonce(64),
        v2,
    );
    assert_eq!(store.accept(inc, &accept_policy), AcceptOutcome::Accepted);

    let redeem_policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    assert!(
        !redeem_policy.accepts_redemption(v2),
        "V2 is neither active nor grace under this policy"
    );

    let mut s = RedeemStores::new();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &redeem_policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_redeemed, 0);
    assert_eq!(outcome.increments_version_rejected, 1);
    assert_eq!(s.balances.balance(&guard_id), 0);
}

// --- 7: expiry does not create Guard/Treasury value ---

#[test]
fn test_p9_redeem_7_expiry_creates_no_value() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 65);
    let n = inc.nullifier();
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);
    policy.activate(ProtocolVersion(2), 5).unwrap();
    policy.expire_grace(10, 3);

    let mut s = RedeemStores::new();
    let _ = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(s.balances.balance(&guard_id), 0, "no Guard balance");
    assert_eq!(
        s.interior_pool.funded_for_epoch(1),
        0,
        "no interior-pool funding"
    );
    assert_eq!(
        s.spent.try_spend(n),
        SpendOutcome::Accepted,
        "the nullifier must not have been marked spent — nothing was actually redeemed"
    );
    // `PayoutIdempotency` IS recorded — that check is batch-level (P7,
    // "was this (guard, epoch) attempted"), independent of whether
    // anything inside the batch was actually redeemed (P9's separate
    // per-increment question). Recording it here is correct and is what
    // makes a retry a safe no-op rather than a re-evaluation — see
    // `test_p9_redeem_10_11`.
    assert!(s.payouts.is_recorded(&guard_id, 1));
}

// --- 8/9: restart preserves version policy; restart cannot resurrect
//     expired redemption rights ---

#[test]
fn test_p9_redeem_8_9_restart_preserves_policy_and_cannot_resurrect_rights() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 66);
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);
    policy.activate(ProtocolVersion(2), 5).unwrap();
    policy.expire_grace(10, 3);
    assert!(!policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1));

    // Persist and "restart": reconstruct purely from the durable snapshot.
    let mut policy_store: InMemoryDurableStore<VersionPolicySnapshot> =
        InMemoryDurableStore::default();
    policy_store.put(&DurableKey::new(VERSION_POLICY_KEY), policy.snapshot());
    let recovered_policy = recover_version_policy(&policy_store).expect("must recover");
    assert!(
        !recovered_policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "restart must not resurrect an already-expired redemption right"
    );

    let mut s = RedeemStores::new();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &recovered_policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_redeemed, 0);
    assert_eq!(outcome.increments_version_rejected, 1);
}

// --- 10/11: retry / duplicate redemption cannot bypass version policy ---

#[test]
fn test_p9_redeem_10_11_retry_and_duplicate_cannot_bypass_version_policy() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 67);
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);
    policy.activate(ProtocolVersion(2), 5).unwrap();
    policy.expire_grace(10, 3);

    let mut s = RedeemStores::new();
    let outcome1 = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome1.increments_version_rejected, 1);
    assert_eq!(s.balances.balance(&guard_id), 0);

    // Retry — `PayoutIdempotency` already recorded this (guard, epoch) on
    // the first attempt (batch-level idempotency runs regardless of
    // whether anything inside was actually redeemed), so a retry is a
    // pure no-op: it cannot bypass the version rejection by trying again.
    let outcome2 = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        1,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    );
    assert!(
        outcome2.is_none(),
        "a retried batch must be rejected by PayoutIdempotency, not re-evaluated"
    );
    assert_eq!(
        s.balances.balance(&guard_id),
        0,
        "no value must appear from a retry"
    );
}

// --- 12: P8 retention continues independently of the version rejection ---

#[test]
fn test_p9_redeem_12_p8_retention_continues_independently() {
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut store = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 0, 68);
    let n = inc.nullifier();
    assert_eq!(store.accept(inc, &policy), AcceptOutcome::Accepted);
    policy.activate(ProtocolVersion(2), 1).unwrap();
    policy.expire_grace(5, 1);

    let mut s = RedeemStores::new();
    let outcome = pipeline::redeem_batch(
        &mut store,
        &mut s.spent,
        &mut s.balances,
        &mut s.payouts,
        &mut s.interior_pool,
        &policy,
        &guard_id,
        0,
        0.5,
        Denomination(100),
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(outcome.increments_version_rejected, 1);
    assert_eq!(store.state_of(&n), Some(RetentionState::Pending));

    // P8's own accrual-epoch-based sweep, entirely independent of the
    // version rejection above, still governs this record's lifetime —
    // n_grace=3 epochs from accrual_epoch=0.
    assert!(store.sweep(2, 3).is_empty(), "not yet at n_grace");
    assert!(matches!(store.state_of(&n), Some(RetentionState::Pending)));
    let deleted = store.sweep(3, 3);
    assert!(
        deleted.is_empty(),
        "escalates to QUARANTINED, not deleted, at n_grace"
    );
    assert!(matches!(
        store.state_of(&n),
        Some(RetentionState::Quarantined { .. })
    ));
    let deleted = store.sweep(6, 3);
    assert_eq!(
        deleted,
        vec![n],
        "deleted at 2*n_grace, on P8's own schedule, unrelated to version state"
    );
}

// =====================================================================
// FileDurableStore — file-backed persistence (see persistence.rs's own
// doc for the exact atomicity/concurrency/corruption-handling contract
// this implements).
// =====================================================================

/// A fresh, unique-per-call directory under the OS temp dir — tests run
/// in parallel by default, so each test needs its own store directory to
/// avoid colliding on the exclusive lock file.
fn temp_store_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "bprime_test_{label}_{}_{nanos}",
        std::process::id()
    ))
}

// --- 1: put/get round trip ---

#[test]
fn test_file_store_1_put_get_round_trip() {
    let dir = temp_store_dir("put_get");
    let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let key = DurableKey::new("k1");
    assert_eq!(store.get(&key), None);
    assert_eq!(store.put(&key, 42), 1);
    assert_eq!(store.get(&key), Some((42, 1)));
    assert_eq!(store.put(&key, 43), 2);
    assert_eq!(store.get(&key), Some((43, 2)));
}

// --- 2: delete ---

#[test]
fn test_file_store_2_delete() {
    let dir = temp_store_dir("delete");
    let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let key = DurableKey::new("k1");
    store.put(&key, 1);
    assert!(store.get(&key).is_some());
    store.delete(&key);
    assert_eq!(store.get(&key), None);
    // Idempotent — deleting an already-absent key must not panic.
    store.delete(&key);
}

// --- 3/4: compare_and_swap success / conflict ---

#[test]
fn test_file_store_3_4_compare_and_swap() {
    let dir = temp_store_dir("cas");
    let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let key = DurableKey::new("k1");
    assert_eq!(store.compare_and_swap(&key, None, 1), Ok(1));
    assert_eq!(
        store.compare_and_swap(&key, None, 2),
        Err(CasConflict),
        "wrong expected version must be rejected"
    );
    assert_eq!(store.get(&key), Some((1, 1)));
    assert_eq!(store.compare_and_swap(&key, Some(1), 2), Ok(2));
    assert_eq!(store.get(&key), Some((2, 2)));
}

// --- 5: missing key ---

#[test]
fn test_file_store_5_missing_key() {
    let dir = temp_store_dir("missing");
    let store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    assert_eq!(store.get(&DurableKey::new("never-written")), None);
}

// --- 6: restart simulation ---

#[test]
fn test_file_store_6_restart_simulation() {
    let dir = temp_store_dir("restart");
    {
        let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
        store.put(&DurableKey::new("k1"), 99);
    } // dropped — releases the lock file, simulating process exit
    let store2: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    assert_eq!(
        store2.get(&DurableKey::new("k1")),
        Some((99, 1)),
        "state must survive a full store restart"
    );
}

// --- 7: multiple keys ---

#[test]
fn test_file_store_7_multiple_keys() {
    let dir = temp_store_dir("multi");
    let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    for i in 0..10u64 {
        store.put(&DurableKey::new(&format!("key-{i}")), i * 10);
    }
    for i in 0..10u64 {
        assert_eq!(
            store.get(&DurableKey::new(&format!("key-{i}"))),
            Some((i * 10, 1))
        );
    }
}

/// Mirrors `persistence::hex_key` (private to that module) so tests that
/// need to poke a specific on-disk file can compute the same filename the
/// store itself would use — SHA-256 of the raw key bytes, not a literal
/// hex encoding of them (some real keys, e.g. `redemption_intent_key`,
/// embed a full `GuardId` and would otherwise produce a filename far
/// longer than filesystems allow).
fn file_store_test_key_filename(key: &DurableKey) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(&key.0)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// --- 8: malformed file ---

#[test]
#[should_panic(expected = "failed to parse")]
fn test_file_store_8_malformed_file_panics() {
    let dir = temp_store_dir("malformed");
    std::fs::create_dir_all(&dir).unwrap();
    let key = DurableKey::new("k1");
    let path = dir.join(format!("{}.json", file_store_test_key_filename(&key)));
    std::fs::write(&path, b"{not valid json at all").unwrap();
    let store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let _ = store.get(&key); // must panic, never silently return None or a bogus value
}

// --- 9: truncated file ---

#[test]
#[should_panic(expected = "empty")]
fn test_file_store_9_truncated_empty_file_panics() {
    let dir = temp_store_dir("truncated");
    std::fs::create_dir_all(&dir).unwrap();
    let key = DurableKey::new("k1");
    let path = dir.join(format!("{}.json", file_store_test_key_filename(&key)));
    std::fs::write(&path, b"").unwrap(); // zero-length — the "crash mid-write, before any bytes landed" case
    let store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let _ = store.get(&key);
}

// --- 10: permission-denied path, where practical ---

#[test]
fn test_file_store_10_permission_denied_where_practical() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_store_dir("perm");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap(); // read+execute, no write
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
            store.put(&DurableKey::new("k1"), 1);
        }));
        // Restore permissions unconditionally so the temp dir can be cleaned up.
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        if effective_uid_is_zero_or_unknown() {
            // Running as root (common in a container): permission bits are
            // bypassed by the kernel, so the write may have succeeded —
            // that is a property of the environment, not this store, and
            // is not something to assert against either way.
            return;
        }
        assert!(
            result.is_err(),
            "a write that cannot reach disk due to permissions must fail loudly, not silently"
        );
    }
}

/// Best-effort, dependency-free root check via `/proc/self/status` (Linux)
/// — used only to make the permission-denied test above tolerant of
/// running as root in a container, never for any security decision.
#[cfg(unix)]
fn effective_uid_is_zero_or_unknown() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return true; // can't determine -> don't rely on this test's assertion
    };
    let Some(uid_line) = status.lines().find(|l| l.starts_with("Uid:")) else {
        return true;
    };
    // "Uid:\t<real>\t<effective>\t<saved>\t<fs>" — the effective UID is
    // what governs permission checks.
    uid_line.split_whitespace().nth(2) == Some("0")
}

// --- 11: atomic replacement (no lingering temp file) ---

#[test]
fn test_file_store_11_atomic_replacement_no_lingering_temp_file() {
    let dir = temp_store_dir("atomic");
    let mut store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let key = DurableKey::new("k1");
    store.put(&key, 1);
    store.put(&key, 2);
    assert_eq!(store.get(&key), Some((2, 2)));
    let leftover_tmp = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"));
    assert!(
        !leftover_tmp,
        "no .tmp-* file must remain after a successful atomic replacement"
    );
}

// --- 12: stale temp file handling ---

#[test]
fn test_file_store_12_stale_temp_file_swept_on_open() {
    let dir = temp_store_dir("stale_tmp");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(".tmp-leftover-12345-999"),
        b"garbage from a crashed prior process",
    )
    .unwrap();
    let _store: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let still_present = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"));
    assert!(
        !still_present,
        "open() must sweep away stale temp files left by a crashed prior process"
    );
}

// --- lock file: two stores cannot open the same directory concurrently ---

#[test]
fn test_file_store_lock_prevents_concurrent_open() {
    let dir = temp_store_dir("lock");
    let _store1: FileDurableStore<u64> = FileDurableStore::open(&dir).unwrap();
    let store2_result: Result<FileDurableStore<u64>, _> = FileDurableStore::open(&dir);
    assert!(
        store2_result.is_err(),
        "a second store must not be able to open the same directory while the first is live"
    );
    assert_eq!(
        store2_result.err().unwrap().held_by_pid(),
        Some(std::process::id())
    );
}

// =====================================================================
// B′ domain logic re-run against FileDurableStore — the same properties
// already proven against InMemoryDurableStore/CrashSimulatingStore
// above, now proven against the real file backend. `recovery.rs`'s
// functions are generic over `impl DurableStore<T>`, so these are the
// same call sequences with only the store *type* changed — which is
// exactly the point: nothing about B′'s domain logic needed to change to
// gain a real durable backend.
// =====================================================================

#[test]
fn test_file_backed_p8_lifecycle() {
    let dir = temp_store_dir("p8_lifecycle");
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let inc = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    let n = inc.nullifier();
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);

    let mut store: FileDurableStore<GuardPendingSnapshot> = FileDurableStore::open(&dir).unwrap();
    store.put(
        &DurableKey::new(GUARD_PENDING_STORE_KEY),
        pending.snapshot(),
    );
    drop(store); // simulate restart

    let store: FileDurableStore<GuardPendingSnapshot> = FileDurableStore::open(&dir).unwrap();
    let mut recovered = recover_guard_pending_store(&store);
    assert_eq!(recovered.state_of(&n), Some(RetentionState::Pending));

    let (_batched, _total) = recovered.batch_for_redemption(&guard_id, 1);
    assert_eq!(recovered.state_of(&n), Some(RetentionState::Batched));
    assert!(recovered.quarantine(&n, 3));
    assert!(matches!(
        recovered.state_of(&n),
        Some(RetentionState::Quarantined { since_epoch: 3 })
    ));
    let deleted = recovered.sweep(6, 3);
    assert_eq!(
        deleted,
        vec![n],
        "P8 lifecycle end-to-end through a real file-backed store"
    );
}

#[test]
fn test_file_backed_p9_version_recovery() {
    let dir = temp_store_dir("p9_recovery");
    let mut policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let v2 = ProtocolVersion(2);
    policy.activate(v2, 5).unwrap();
    policy.expire_grace(10, 3);
    assert!(!policy.accepts_redemption(ProtocolVersion::DEV_TEST_V1));

    let mut store: FileDurableStore<VersionPolicySnapshot> = FileDurableStore::open(&dir).unwrap();
    store.put(&DurableKey::new(VERSION_POLICY_KEY), policy.snapshot());
    drop(store);

    let store: FileDurableStore<VersionPolicySnapshot> = FileDurableStore::open(&dir).unwrap();
    let recovered = recover_version_policy(&store).expect("must recover");
    assert_eq!(recovered.active_version(), v2);
    assert!(
        !recovered.accepts_redemption(ProtocolVersion::DEV_TEST_V1),
        "an expired redemption right must not be resurrected by a real file-backed restart"
    );
    let mut recovered = recovered;
    assert_eq!(
        recovered.activate(ProtocolVersion::DEV_TEST_V1, 6),
        Err(VersionError::NotMonotonicallyNewer),
        "highest_ever must survive the file round trip and still block downgrade"
    );
}

#[test]
fn test_file_backed_p4_k_p10_r_max_loss() {
    let dir_c = temp_store_dir("p4p10_concurrency");
    let dir_p = temp_store_dir("p4p10_pending");
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let k = 2u32;
    let mut concurrency = ConcurrencyState::new(client_id.clone(), PrivacyLevel::L1Direct, k, 0);
    let mut pending = GuardPendingIncrementStore::default();
    assert_eq!(
        concurrency.open_stream(guard_id.clone(), false),
        AcceptDecision::Accept
    );

    let mut concurrency_store: FileDurableStore<ConcurrencyStateSnapshot> =
        FileDurableStore::open(&dir_c).unwrap();
    let mut pending_store: FileDurableStore<GuardPendingSnapshot> =
        FileDurableStore::open(&dir_p).unwrap();

    let inc1 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 1);
    assert_eq!(
        durable_accept_increment(
            &mut concurrency,
            &mut concurrency_store,
            &mut pending,
            &mut pending_store,
            &policy,
            inc1
        ),
        AcceptanceOutcome::Accepted
    );
    drop(concurrency_store);
    drop(pending_store);

    // Restart: reconstruct both parties purely from the real files on disk.
    let concurrency_store: FileDurableStore<ConcurrencyStateSnapshot> =
        FileDurableStore::open(&dir_c).unwrap();
    let pending_store: FileDurableStore<GuardPendingSnapshot> =
        FileDurableStore::open(&dir_p).unwrap();
    let mut recovered_concurrency =
        recover_concurrency_state(&concurrency_store).expect("must recover");
    let mut recovered_pending = recover_guard_pending_store(&pending_store);

    // K=2: one more must succeed, then the window is exhausted — MAX_LOSS
    // (= C*K*P here, C=1 for L1Direct) is preserved across the restart.
    let inc2 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 2);
    assert_eq!(
        accept_increment(
            &mut recovered_concurrency,
            &mut recovered_pending,
            &policy,
            inc2
        ),
        AcceptanceOutcome::Accepted
    );
    let inc3 = fresh_increment(&guard_kp, &guard_id, &client_kp, &client_id, 1, 3);
    assert_eq!(
        accept_increment(
            &mut recovered_concurrency,
            &mut recovered_pending,
            &policy,
            inc3
        ),
        AcceptanceOutcome::RejectedOptimisticWindowExhausted
    );
    assert_eq!(
        recovered_pending.len() as u64,
        k as u64,
        "exactly K, no more, across a real file-backed restart"
    );

    // P10 R: a rebuild-originated stream's cap must also survive.
    assert_eq!(recovered_concurrency.rebuild_count(), 0);
}

#[test]
fn test_file_backed_redemption_intent_crash_duplicate_and_payout_idempotency() {
    let dir_p = temp_store_dir("redeem_pending");
    let dir_t = temp_store_dir("redeem_treasury");
    let dir_i = temp_store_dir("redeem_intent");
    let (guard_kp, guard_id) = dev_guard();
    let (client_kp, client_id) = dev_client();
    let policy = VersionPolicy::new(ProtocolVersion::DEV_TEST_V1);
    let mut pending = GuardPendingIncrementStore::default();
    let inc = fresh_increment(
        &guard_kp,
        &guard_id,
        &client_kp,
        &client_id,
        REDEEM_EPOCH,
        1,
    );
    assert_eq!(pending.accept(inc, &policy), AcceptOutcome::Accepted);
    let mut treasury = BPrimeAccountingState::default();

    let mut underlying_pending: FileDurableStore<GuardPendingSnapshot> =
        FileDurableStore::open(&dir_p).unwrap();
    let mut underlying_treasury: FileDurableStore<RecoverySnapshot> =
        FileDurableStore::open(&dir_t).unwrap();
    let mut underlying_intent: FileDurableStore<RedemptionIntent> =
        FileDurableStore::open(&dir_i).unwrap();

    // Real write-order proof against the real file backend, using the
    // same generic LoggingStore/WriteBoundary harness used against
    // InMemoryDurableStore above — `durable_redeem_batch` does not know
    // or care which concrete `DurableStore` it is writing through.
    let boundary = WriteBoundary::new();
    let mut logging_pending = LoggingStore::new(
        &mut underlying_pending,
        boundary.clone(),
        "guard_put",
        "guard_delete_unused",
    );
    let mut logging_treasury = LoggingStore::new(
        &mut underlying_treasury,
        boundary.clone(),
        "treasury_put",
        "treasury_delete_unused",
    );
    let mut logging_intent = LoggingStore::new(
        &mut underlying_intent,
        boundary.clone(),
        "intent_put",
        "intent_delete",
    );

    let outcome = durable_redeem_batch(
        &mut pending,
        &mut logging_pending,
        &mut treasury,
        &mut logging_treasury,
        &mut logging_intent,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    )
    .unwrap();
    assert_eq!(
        boundary.sequence(),
        vec!["intent_put", "treasury_put", "guard_put", "intent_delete"],
        "write order must hold against the real file backend too, not just the in-memory one"
    );
    drop(logging_pending);
    drop(logging_treasury);
    drop(logging_intent);
    drop(underlying_pending);
    drop(underlying_treasury);
    drop(underlying_intent);

    // Restart: recover purely from the files on disk.
    let mut pending_store: FileDurableStore<GuardPendingSnapshot> =
        FileDurableStore::open(&dir_p).unwrap();
    let mut treasury_store: FileDurableStore<RecoverySnapshot> =
        FileDurableStore::open(&dir_t).unwrap();
    let mut intent_store: FileDurableStore<RedemptionIntent> =
        FileDurableStore::open(&dir_i).unwrap();
    let (mut recovered_pending, recovery_outcome) = recover_guard_and_resolve_redemption_intent(
        &mut pending_store,
        &treasury_store,
        &mut intent_store,
        &guard_id,
        REDEEM_EPOCH,
    );
    assert_eq!(
        recovery_outcome,
        RedemptionRecoveryOutcome::NothingToRecover,
        "a fully completed redemption must leave nothing for file-backed recovery to do"
    );
    let mut recovered_treasury = recover_treasury_state(&treasury_store);
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited
    );
    assert!(
        recovered_treasury
            .payouts
            .is_recorded(&guard_id, REDEEM_EPOCH),
        "payout idempotency must survive the file round trip"
    );

    // Duplicate redemption after restart must be a safe no-op — no
    // double credit, proven against the real file-backed stores.
    let retry = durable_redeem_batch(
        &mut recovered_pending,
        &mut pending_store,
        &mut recovered_treasury,
        &mut treasury_store,
        &mut intent_store,
        &policy,
        &guard_id,
        REDEEM_EPOCH,
        REDEEM_ALPHA,
        REDEEM_P,
        RoleShares::DEV_TEST_ONLY,
    );
    assert!(
        retry.is_none(),
        "PayoutIdempotency must reject a duplicate redemption against the real file backend"
    );
    assert_eq!(
        recovered_treasury.guard_balances.balance(&guard_id),
        outcome.entry_credited,
        "no double credit"
    );
}

#[test]
fn test_file_backed_interior_pool_conservation() {
    let dir = temp_store_dir("interior_pool");
    let mut treasury = BPrimeAccountingState::default();
    treasury.interior_pool.accrue(1, 100);
    treasury.interior_pool.record_allocation(1, 40).unwrap();

    let mut store: FileDurableStore<RecoverySnapshot> = FileDurableStore::open(&dir).unwrap();
    store.put(&DurableKey::new(TREASURY_STATE_KEY), treasury.snapshot());
    drop(store);

    let store: FileDurableStore<RecoverySnapshot> = FileDurableStore::open(&dir).unwrap();
    let mut recovered = recover_treasury_state(&store);
    assert_eq!(recovered.interior_pool.funded_for_epoch(1), 100);
    assert_eq!(recovered.interior_pool.allocated_for_epoch(1), 40);
    assert_eq!(recovered.interior_pool.remaining_for_epoch(1), 60);
    assert_eq!(
        recovered.interior_pool.record_allocation(1, 61),
        Err(PoolOverAllocation),
        "the allocation cap must survive a real file-backed restart, not just an in-memory one"
    );
    assert!(recovered.interior_pool.record_allocation(1, 60).is_ok());
    assert_eq!(recovered.interior_pool.remaining_for_epoch(1), 0);
}

// =====================================================================
// Security / privacy — static scan of the entire module tree
// =====================================================================

#[test]
fn test_no_logging_macros_in_module_tree() {
    let sources: &[&str] = &[
        include_str!("mod.rs"),
        include_str!("acceptance.rs"),
        include_str!("config.rs"),
        include_str!("persistence.rs"),
        include_str!("recovery.rs"),
        include_str!("denomination.rs"),
        include_str!("increment.rs"),
        include_str!("guard_binding.rs"),
        include_str!("identity.rs"),
        include_str!("concurrency.rs"),
        include_str!("treasury.rs"),
        include_str!("quality.rs"),
        include_str!("redemption.rs"),
        include_str!("accounting.rs"),
        include_str!("retention.rs"),
        include_str!("version.rs"),
        include_str!("pipeline.rs"),
    ];
    let forbidden = ["println!", "eprintln!", "log::", "tracing::", "dbg!"];
    for src in sources {
        for pat in forbidden {
            assert!(
                !src.contains(pat),
                "forbidden logging/telemetry call site `{pat}` found in B′ module tree"
            );
        }
    }
}

// =====================================================================
// ADR 0027 §4 — B′ per-Guard credential derivation (Phase 12 items 7-9).
// `DualKeyPair::derive_guard_scoped` is the real, non-dev constructor
// (`identity.rs`); these are its known-answer tests against
// `spec/vectors/bprime_credential_derivation.json`.
// =====================================================================

fn load_bprime_credential_vectors() -> serde_json::Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/spec/vectors/bprime_credential_derivation.json"
    ))
    .unwrap();
    serde_json::from_str(&raw).unwrap()
}

fn bprime_credential_case<'a>(v: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("missing case {id}"))
}

// --- 7: credential derivation (known-answer test) ---
#[test]
fn test_bprime_7_credential_derivation_matches_vector() {
    let v = load_bprime_credential_vectors();
    for id in ["root_a_guard_x", "root_a_guard_x_repeat", "root_a_guard_y"] {
        let case = bprime_credential_case(&v, id);
        let root: [u8; 32] = hex::decode(case["root_secret_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let fp = hex::decode(case["guard_fingerprint_hex"].as_str().unwrap()).unwrap();
        let kp = DualKeyPair::derive_guard_scoped(&root, &fp);
        assert_eq!(
            hex::encode(&kp.public.ml_dsa65),
            case["expect_ml_dsa65_pk_hex"].as_str().unwrap(),
            "{id}"
        );
        assert_eq!(
            hex::encode(kp.public.ed25519),
            case["expect_ed25519_pk_hex"].as_str().unwrap(),
            "{id}"
        );
    }
}

// --- 9: deterministic same-root/same-Guard derivation ---
#[test]
fn test_bprime_9_same_root_same_guard_is_deterministic() {
    let v = load_bprime_credential_vectors();
    let a = bprime_credential_case(&v, "root_a_guard_x");
    let b = bprime_credential_case(&v, "root_a_guard_x_repeat");
    let root_a: [u8; 32] = hex::decode(a["root_secret_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let fp_a = hex::decode(a["guard_fingerprint_hex"].as_str().unwrap()).unwrap();
    let root_b: [u8; 32] = hex::decode(b["root_secret_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let fp_b = hex::decode(b["guard_fingerprint_hex"].as_str().unwrap()).unwrap();
    assert_eq!(
        root_a, root_b,
        "fixture sanity: repeat case must share the same root_secret"
    );
    assert_eq!(
        fp_a, fp_b,
        "fixture sanity: repeat case must share the same guard_fingerprint"
    );

    let kp1 = DualKeyPair::derive_guard_scoped(&root_a, &fp_a);
    let kp2 = DualKeyPair::derive_guard_scoped(&root_b, &fp_b);
    assert_eq!(
        kp1.public, kp2.public,
        "same (root, Guard) must always derive the identical credential"
    );
}

// --- 8: per-Guard credential separation (L3 unlinkability building block) ---
#[test]
fn test_bprime_8_same_root_different_guard_yields_different_credential() {
    let v = load_bprime_credential_vectors();
    let x = bprime_credential_case(&v, "root_a_guard_x");
    let y = bprime_credential_case(&v, "root_a_guard_y");
    let root: [u8; 32] = hex::decode(x["root_secret_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        root.as_slice(),
        hex::decode(y["root_secret_hex"].as_str().unwrap())
            .unwrap()
            .as_slice(),
        "fixture sanity: both cases must share the same root_secret"
    );
    let fp_x = hex::decode(x["guard_fingerprint_hex"].as_str().unwrap()).unwrap();
    let fp_y = hex::decode(y["guard_fingerprint_hex"].as_str().unwrap()).unwrap();
    assert_ne!(fp_x, fp_y, "fixture sanity: the two Guards must differ");

    let kp_x = DualKeyPair::derive_guard_scoped(&root, &fp_x);
    let kp_y = DualKeyPair::derive_guard_scoped(&root, &fp_y);
    assert_ne!(
        kp_x.public, kp_y.public,
        "different Guards must never derive the same credential from the same root"
    );
}
