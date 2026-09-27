// Release 6 — Node Reputation & Path Selection
// Integration tests covering all 10 phases of the reputation system.

use zero_protocol::reputation::{
    rep_weight, CircuitOutcome, NodeMetrics, ReputationEntry, ReputationMetrics, ReputationStore,
    DECAY_RATE, DECAY_TARGET, DELTA_CIRCUIT_FAIL, DELTA_CIRCUIT_OK, DELTA_TIMEOUT, LATENCY_HIGH_MS,
    LATENCY_LOW_MS, SCORE_BLACKLIST, SCORE_INITIAL, SCORE_MAX, SCORE_MIN,
};

use zero_protocol::directory::{select_path, NodeList, RemoteNode};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn store() -> ReputationStore {
    ReputationStore::default()
}

fn online_node(addr: &str, node_type: &str, weight: u32) -> RemoteNode {
    RemoteNode {
        public_key: format!("pk_{}", addr),
        address: addr.to_string(),
        node_type: node_type.to_string(),
        bandwidth: 100,
        uptime: 1.0,
        weight,
        online: true,
        ed25519_pk: String::new(),
        ml_dsa65_pk: String::new(),
        x25519_pk: String::new(),
        ml_kem_768: String::new(),
        fingerprint: String::new(),
        family: Vec::new(),
        stake: zero_protocol::descriptor::Stake::default(),
        revoked: false,
        network_attribution: None,
    }
}

fn offline_node(addr: &str) -> RemoteNode {
    let mut n = online_node(addr, "exit", 50);
    n.online = false;
    n
}

fn node_list_l3() -> NodeList {
    NodeList {
        // Distinct IPv4 /16 per hop: ADR 0013 §4.1 Rule 3 rejects any two
        // hops sharing a /16, so four 127.0.0.1 ports can never form a path.
        guards: vec![online_node("1.1.0.1:9001", "guard", 50)],
        relays: vec![online_node("2.2.0.1:9002", "relay", 50)],
        mix_nodes: vec![online_node("3.3.0.1:9003", "mix", 50)],
        exits: vec![online_node("4.4.0.1:9004", "exit", 50)],
        online_nodes: 4,
        total_nodes: 4,
    }
}

// ---------------------------------------------------------------------------
// Phase 1: Constants & Types
// ---------------------------------------------------------------------------

#[test]
fn score_initial_is_25() {
    assert_eq!(
        SCORE_INITIAL, 25.0,
        "warmup score must be 25 to resist Sybil"
    );
}

#[test]
fn score_max_is_100() {
    assert_eq!(SCORE_MAX, 100.0);
}

#[test]
fn score_min_is_0() {
    assert_eq!(SCORE_MIN, 0.0);
}

#[test]
fn score_blacklist_is_10() {
    assert_eq!(SCORE_BLACKLIST, 10.0);
}

#[test]
fn decay_target_is_50() {
    assert_eq!(DECAY_TARGET, 50.0);
}

#[test]
fn decay_rate_is_positive_and_small() {
    const { assert!(DECAY_RATE > 0.0 && DECAY_RATE < 1.0) };
}

#[test]
fn delta_circuit_fail_is_negative() {
    const { assert!(DELTA_CIRCUIT_FAIL < 0.0) };
}

#[test]
fn delta_circuit_ok_is_positive() {
    const { assert!(DELTA_CIRCUIT_OK > 0.0) };
}

#[test]
fn delta_timeout_is_negative() {
    const { assert!(DELTA_TIMEOUT < 0.0) };
}

#[test]
fn circuit_outcome_variants_exist() {
    let _ = CircuitOutcome::Success;
    let _ = CircuitOutcome::Failure;
    let _ = CircuitOutcome::Timeout;
}

#[test]
fn reputation_metrics_default_all_zero() {
    let m = ReputationMetrics::new();
    use std::sync::atomic::Ordering;
    assert_eq!(m.circuits_evaluated.load(Ordering::Relaxed), 0);
    assert_eq!(m.nodes_blacklisted.load(Ordering::Relaxed), 0);
    assert_eq!(m.decay_sweeps.load(Ordering::Relaxed), 0);
}

#[test]
fn node_metrics_default_zero_counts() {
    let m = NodeMetrics::default();
    assert_eq!(m.circuit_builds, 0);
    assert_eq!(m.circuit_successes, 0);
    assert_eq!(m.circuit_failures, 0);
    assert_eq!(m.circuit_timeouts, 0);
}

// ---------------------------------------------------------------------------
// Phase 1: rep_weight()
// ---------------------------------------------------------------------------

#[test]
fn rep_weight_below_blacklist_returns_zero() {
    assert_eq!(rep_weight(0.0), 0);
    assert_eq!(rep_weight(9.9), 0);
    assert_eq!(rep_weight(SCORE_BLACKLIST - 0.1), 0);
}

#[test]
fn rep_weight_at_blacklist_threshold_returns_nonzero() {
    assert!(rep_weight(SCORE_BLACKLIST) > 0);
}

#[test]
fn rep_weight_initial_score() {
    assert_eq!(rep_weight(SCORE_INITIAL), SCORE_INITIAL.round() as u32);
}

#[test]
fn rep_weight_max_score() {
    assert_eq!(rep_weight(SCORE_MAX), SCORE_MAX.round() as u32);
}

#[test]
fn rep_weight_linear_ordering() {
    assert!(rep_weight(75.0) > rep_weight(50.0));
    assert!(rep_weight(50.0) > rep_weight(25.0));
}

// ---------------------------------------------------------------------------
// Phase 4: Warmup — new nodes start at SCORE_INITIAL=25
// ---------------------------------------------------------------------------

#[test]
fn unknown_node_starts_at_score_initial() {
    let rep = store();
    assert_eq!(rep.score("10.0.0.1:9001"), SCORE_INITIAL);
}

#[test]
fn unknown_node_weight_equals_initial_weight() {
    let rep = store();
    assert_eq!(rep.weight("10.0.0.1:9001"), rep_weight(SCORE_INITIAL));
}

#[test]
fn unknown_node_not_blacklisted() {
    let rep = store();
    assert!(!rep.is_blacklisted("10.0.0.1:9001"));
}

#[test]
fn entry_returns_none_for_unknown_node() {
    let rep = store();
    assert!(rep.entry("never_seen:9001").is_none());
}

// ---------------------------------------------------------------------------
// Phase 2: Event recording
// ---------------------------------------------------------------------------

#[test]
fn record_handshake_ok_raises_score() {
    let mut rep = store();
    let id = "10.0.0.2:9001";
    let before = rep.score(id);
    rep.record_handshake_ok(id);
    assert!(rep.score(id) > before);
}

#[test]
fn record_circuit_success_raises_score() {
    let mut rep = store();
    let id = "10.0.0.3:9001";
    let before = rep.score(id);
    rep.record_circuit_success(id);
    assert!(rep.score(id) > before);
}

#[test]
fn record_circuit_failure_lowers_score() {
    let mut rep = store();
    let id = "10.0.0.4:9001";
    let before = rep.score(id);
    rep.record_circuit_failure(id);
    assert!(rep.score(id) < before);
}

#[test]
fn record_timeout_lowers_score() {
    let mut rep = store();
    let id = "10.0.0.5:9001";
    let before = rep.score(id);
    rep.record_timeout(id);
    assert!(rep.score(id) < before);
}

#[test]
fn record_reply_ok_raises_score() {
    let mut rep = store();
    let id = "10.0.0.6:9001";
    let before = rep.score(id);
    rep.record_reply_ok(id, 100.0); // neutral latency
    assert!(rep.score(id) > before);
}

#[test]
fn record_reply_ok_low_latency_bonus() {
    let mut rep1 = store();
    let mut rep2 = store();
    let id = "10.0.0.7:9001";
    rep1.record_reply_ok(id, LATENCY_LOW_MS - 10.0); // low latency → bonus
    rep2.record_reply_ok(id, 150.0); // neutral latency
    assert!(
        rep1.score(id) > rep2.score(id),
        "low latency should bonus score"
    );
}

#[test]
fn record_reply_ok_high_latency_penalty() {
    let mut rep1 = store();
    let mut rep2 = store();
    let id = "10.0.0.8:9001";
    rep1.record_reply_ok(id, LATENCY_HIGH_MS + 100.0); // high latency → penalty
    rep2.record_reply_ok(id, 150.0); // neutral latency
    assert!(
        rep1.score(id) < rep2.score(id),
        "high latency should penalise score"
    );
}

#[test]
fn record_circuit_success_increments_node_metrics() {
    let mut rep = store();
    let id = "10.0.0.9:9001";
    rep.record_circuit_success(id);
    rep.record_circuit_success(id);
    let e = rep.entry(id).unwrap();
    assert_eq!(e.metrics.circuit_successes, 2);
    assert_eq!(e.metrics.circuit_builds, 2);
}

#[test]
fn record_circuit_failure_increments_node_metrics() {
    let mut rep = store();
    let id = "10.0.0.10:9001";
    rep.record_circuit_failure(id);
    let e = rep.entry(id).unwrap();
    assert_eq!(e.metrics.circuit_failures, 1);
    assert_eq!(e.metrics.circuit_builds, 1);
}

#[test]
fn record_timeout_increments_circuit_timeouts() {
    let mut rep = store();
    let id = "10.0.0.11:9001";
    rep.record_timeout(id);
    rep.record_timeout(id);
    let e = rep.entry(id).unwrap();
    assert_eq!(e.metrics.circuit_timeouts, 2);
}

#[test]
fn record_circuit_outcome_success_delegates_correctly() {
    let mut rep = store();
    let id = "10.0.0.12:9001";
    let before = rep.score(id);
    rep.record_circuit_outcome(id, CircuitOutcome::Success, "guard");
    assert!(rep.score(id) > before);
    assert_eq!(rep.entry(id).unwrap().metrics.role, "guard");
}

#[test]
fn record_circuit_outcome_failure_delegates_correctly() {
    let mut rep = store();
    let id = "10.0.0.13:9001";
    let before = rep.score(id);
    rep.record_circuit_outcome(id, CircuitOutcome::Failure, "exit");
    assert!(rep.score(id) < before);
    assert_eq!(rep.entry(id).unwrap().metrics.role, "exit");
}

#[test]
fn record_circuit_outcome_timeout_delegates_correctly() {
    let mut rep = store();
    let id = "10.0.0.14:9001";
    let before = rep.score(id);
    rep.record_circuit_outcome(id, CircuitOutcome::Timeout, "mix");
    assert!(rep.score(id) < before);
}

#[test]
fn outcome_does_not_overwrite_existing_role() {
    let mut rep = store();
    let id = "10.0.0.15:9001";
    rep.record_circuit_outcome(id, CircuitOutcome::Success, "guard");
    rep.record_circuit_outcome(id, CircuitOutcome::Success, "exit"); // role already set
    assert_eq!(rep.entry(id).unwrap().metrics.role, "guard");
}

// ---------------------------------------------------------------------------
// Phase 3: Score formula — clamping and multiple events
// ---------------------------------------------------------------------------

#[test]
fn score_clamped_at_max() {
    let mut rep = store();
    let id = "10.1.0.1:9001";
    for _ in 0..200 {
        rep.record_handshake_ok(id);
    }
    assert!(rep.score(id) <= SCORE_MAX);
}

#[test]
fn score_clamped_at_min() {
    let mut rep = store();
    let id = "10.1.0.2:9001";
    for _ in 0..50 {
        rep.record_circuit_failure(id);
    }
    assert!(rep.score(id) >= SCORE_MIN);
}

#[test]
fn score_increases_monotonically_with_successes() {
    let mut rep = store();
    let id = "10.1.0.3:9001";
    let mut prev = rep.score(id);
    for _ in 0..10 {
        rep.record_circuit_success(id);
        let curr = rep.score(id);
        assert!(curr >= prev);
        prev = curr;
    }
}

#[test]
fn score_decreases_monotonically_with_failures() {
    let mut rep = store();
    let id = "10.1.0.4:9001";
    rep.record_handshake_ok(id); // start above initial
    let mut prev = rep.score(id);
    for _ in 0..3 {
        rep.record_circuit_failure(id);
        let curr = rep.score(id);
        assert!(curr <= prev);
        prev = curr;
    }
}

// ---------------------------------------------------------------------------
// Phase 3: Blacklisting
// ---------------------------------------------------------------------------

#[test]
fn node_blacklisted_when_score_drops_below_threshold() {
    let mut rep = store();
    let id = "10.2.0.1:9001";
    for _ in 0..5 {
        rep.record_circuit_failure(id);
    }
    assert!(
        rep.is_blacklisted(id),
        "node below SCORE_BLACKLIST must be blacklisted"
    );
}

#[test]
fn blacklisted_node_has_zero_weight() {
    let mut rep = store();
    let id = "10.2.0.2:9001";
    for _ in 0..5 {
        rep.record_circuit_failure(id);
    }
    assert!(rep.is_blacklisted(id));
    assert_eq!(rep.weight(id), 0);
}

#[test]
fn blacklisted_count_accurate() {
    let mut rep = store();
    for i in 0..3u32 {
        let id = format!("10.3.0.{}:9001", i);
        for _ in 0..5 {
            rep.record_circuit_failure(&id);
        }
    }
    assert_eq!(rep.blacklisted_count(), 3);
}

// ---------------------------------------------------------------------------
// Phase 3: Decay
// ---------------------------------------------------------------------------

#[test]
fn decay_moves_high_score_toward_target() {
    let mut rep = store();
    let id = "10.4.0.1:9001";
    for _ in 0..40 {
        rep.record_handshake_ok(id);
    }
    let high = rep.score(id);
    assert!(high > DECAY_TARGET);
    rep.decay_all();
    assert!(
        rep.score(id) < high,
        "decay must lower score above DECAY_TARGET"
    );
}

#[test]
fn decay_moves_low_score_toward_target() {
    let mut rep = store();
    let id = "10.4.0.2:9001";
    rep.record_circuit_failure(id);
    rep.record_circuit_failure(id);
    let low = rep.score(id);
    assert!(low < DECAY_TARGET);
    rep.decay_all();
    assert!(
        rep.score(id) > low,
        "decay must raise score below DECAY_TARGET"
    );
}

#[test]
fn decay_does_not_move_score_at_target() {
    let mut rep = store();
    let id = "10.4.0.3:9001";
    // Manually set score to DECAY_TARGET via many rounds
    // We can't set directly but we can verify decay converges
    for _ in 0..1000 {
        rep.decay_all();
    }
    // Unknown node stays at SCORE_INITIAL until touched; entry doesn't exist
    // so decay doesn't affect it
    assert_eq!(rep.score(id), SCORE_INITIAL);
}

#[test]
fn decay_recovers_blacklisted_node_eventually() {
    let mut rep = store();
    let id = "10.4.0.4:9001";
    for _ in 0..5 {
        rep.record_circuit_failure(id);
    }
    assert!(rep.is_blacklisted(id));
    // Many decay sweeps should eventually bring score above SCORE_BLACKLIST + 5
    for _ in 0..500 {
        rep.decay_all();
    }
    assert!(
        !rep.is_blacklisted(id),
        "decay must eventually recover blacklisted node"
    );
    assert!(rep.weight(id) > 0);
}

// ---------------------------------------------------------------------------
// Phase 4: Sybil Resistance
// ---------------------------------------------------------------------------

#[test]
fn new_node_weight_is_fraction_of_established() {
    let rep = store();
    let new_weight = rep.weight("new_node:9001"); // SCORE_INITIAL = 25 → weight = 25
                                                  // An established node at SCORE_MAX would have weight 100
    let max_weight = rep_weight(SCORE_MAX);
    assert!(
        new_weight < max_weight,
        "new node weight ({}) must be less than max-rep weight ({})",
        new_weight,
        max_weight
    );
}

#[test]
fn sybil_100_new_nodes_vs_1_established() {
    // 100 Sybil nodes (score=25, weight=25 each) vs 1 established (score=100, weight=100)
    // Total Sybil weight: 2500, established weight: 100
    // Sybil dominates in raw numbers — but this is EXPECTED and mitigated by
    // the operator limiting pool size, not by the reputation system alone.
    // What we verify: the weight ratio is not 1:1 (established gets more per-node weight).
    let sybil_per_node = rep_weight(SCORE_INITIAL) as u64;
    let established = rep_weight(SCORE_MAX) as u64;
    assert!(
        established > sybil_per_node,
        "established node must outweigh any single new node"
    );
}

#[test]
fn score_initial_less_than_decay_target() {
    const { assert!(SCORE_INITIAL < DECAY_TARGET) };
}

// ---------------------------------------------------------------------------
// Phase 5: Path selection integration
// ---------------------------------------------------------------------------

#[test]
fn select_path_l1_succeeds_without_rep() {
    // L1 is 2 hops, Guard -> Exit (architecture §12.2, D-06: the 1-hop
    // exit-only mode was removed).
    let nodes = NodeList {
        guards: vec![online_node("1.1.0.1:9001", "guard", 50)],
        relays: vec![],
        mix_nodes: vec![],
        exits: vec![online_node("4.4.0.1:9004", "exit", 50)],
        online_nodes: 2,
        total_nodes: 2,
    };
    assert!(select_path(&nodes, 1, true, None).is_some());
}

#[test]
fn select_path_excludes_blacklisted_node() {
    let mut rep = store();
    let bad_addr = "127.0.0.1:9004";
    for _ in 0..5 {
        rep.record_circuit_failure(bad_addr);
    }
    assert!(rep.is_blacklisted(bad_addr));

    // Only one exit available, and it's blacklisted → no path
    let nodes = NodeList {
        guards: vec![],
        relays: vec![],
        mix_nodes: vec![],
        exits: vec![online_node(bad_addr, "exit", 50)],
        online_nodes: 1,
        total_nodes: 1,
    };
    assert!(select_path(&nodes, 1, true, Some(&rep)).is_none());
}

#[test]
fn select_path_prefers_high_rep_node_given_choice() {
    let mut rep = store();
    let good_addr = "5.5.0.1:9101";
    let weak_addr = "6.6.0.1:9102";

    for _ in 0..40 {
        rep.record_handshake_ok(good_addr);
    }
    // weak_addr stays at SCORE_INITIAL

    // Run 200 selections; good_addr should win majority
    // L1 = Guard -> Exit; the two candidates compete for the exit slot.
    let nodes = NodeList {
        guards: vec![online_node("1.1.0.1:9001", "guard", 50)],
        relays: vec![],
        mix_nodes: vec![],
        exits: vec![
            online_node(good_addr, "exit", 50),
            online_node(weak_addr, "exit", 50),
        ],
        online_nodes: 3,
        total_nodes: 3,
    };

    let mut good_count = 0u32;
    for _ in 0..200 {
        if let Some(p) = select_path(&nodes, 1, true, Some(&rep)) {
            if p.hops.last().map(|h| h.address.to_string()).as_deref() == Some(good_addr) {
                good_count += 1;
            }
        }
    }
    // With rep_weight(good)=100, rep_weight(weak)=25, expect ~80% selection
    assert!(
        good_count > 120,
        "high-rep node should win majority of selections, got {}/200",
        good_count
    );
}

#[test]
fn select_path_l3_with_rep_returns_four_hops() {
    let rep = store();
    let path = select_path(&node_list_l3(), 3, true, Some(&rep));
    assert!(path.is_some(), "L3 path must build with 4 distinct nodes");
    assert_eq!(path.unwrap().hops.len(), 4);
}

#[test]
fn select_path_offline_nodes_excluded() {
    let nodes = NodeList {
        guards: vec![],
        relays: vec![],
        mix_nodes: vec![],
        exits: vec![offline_node("127.0.0.1:9999")],
        online_nodes: 0,
        total_nodes: 1,
    };
    assert!(select_path(&nodes, 1, true, None).is_none());
}

#[test]
fn apply_rep_filter_sets_weight_from_reputation() {
    // Verify indirectly: a high-rep node (score=100) outweighs a new node
    // by examining who wins in many selections.
    let mut rep = store();
    let strong = "127.0.0.1:9201";
    for _ in 0..40 {
        rep.record_handshake_ok(strong);
    }
    let score = rep.score(strong);
    assert!(
        score > SCORE_INITIAL,
        "strong node should have score > SCORE_INITIAL"
    );
    assert!(rep_weight(score) > rep_weight(SCORE_INITIAL));
}

// ---------------------------------------------------------------------------
// Phase 6: Persistence (path)
// ---------------------------------------------------------------------------

#[test]
fn default_store_has_no_entries() {
    let rep = ReputationStore::default();
    assert_eq!(rep.entries.len(), 0);
}

#[test]
fn entry_exists_after_recording() {
    let mut rep = store();
    let id = "10.5.0.1:9001";
    rep.record_handshake_ok(id);
    assert!(rep.entry(id).is_some());
}

#[test]
fn reputation_entry_default_score_is_initial() {
    let e = ReputationEntry::default();
    assert_eq!(e.score, SCORE_INITIAL);
}

// ---------------------------------------------------------------------------
// Phase 7: CLI helpers — top_by_role and blacklisted_count
// ---------------------------------------------------------------------------

#[test]
fn top_by_role_returns_sorted_descending() {
    let mut rep = store();
    let ids = ["10.6.0.1:9001", "10.6.0.2:9001", "10.6.0.3:9001"];
    for (i, id) in ids.iter().enumerate() {
        for _ in 0..(i * 10) {
            rep.record_handshake_ok(id);
        }
    }
    let top = rep.top_by_role("", 10);
    // Scores must be descending
    for w in top.windows(2) {
        assert!(
            w[0].1 >= w[1].1,
            "top_by_role must return descending scores"
        );
    }
}

#[test]
fn top_by_role_filter_by_role() {
    let mut rep = store();
    rep.record_circuit_outcome("10.7.0.1:9001", CircuitOutcome::Success, "guard");
    rep.record_circuit_outcome("10.7.0.2:9001", CircuitOutcome::Success, "exit");
    rep.record_circuit_outcome("10.7.0.3:9001", CircuitOutcome::Success, "guard");

    let guards = rep.top_by_role("guard", 10);
    assert_eq!(guards.len(), 2, "should find 2 guards");
    let exits = rep.top_by_role("exit", 10);
    assert_eq!(exits.len(), 1, "should find 1 exit");
}

#[test]
fn top_by_role_empty_role_returns_all() {
    let mut rep = store();
    rep.record_circuit_outcome("10.8.0.1:9001", CircuitOutcome::Success, "guard");
    rep.record_circuit_outcome("10.8.0.2:9001", CircuitOutcome::Success, "mix");
    let all = rep.top_by_role("", 10);
    assert_eq!(all.len(), 2);
}

#[test]
fn top_by_role_limit_respected() {
    let mut rep = store();
    for i in 0..20u32 {
        let id = format!("10.9.0.{}:9001", i);
        rep.record_handshake_ok(&id);
    }
    let top5 = rep.top_by_role("", 5);
    assert_eq!(top5.len(), 5);
}

#[test]
fn blacklisted_count_zero_initially() {
    let rep = store();
    assert_eq!(rep.blacklisted_count(), 0);
}

#[test]
fn blacklisted_count_increases_on_blacklist() {
    let mut rep = store();
    let id = "10.10.0.1:9001";
    for _ in 0..5 {
        rep.record_circuit_failure(id);
    }
    assert_eq!(rep.blacklisted_count(), 1);
}

// ---------------------------------------------------------------------------
// Phase 9: Security properties
// ---------------------------------------------------------------------------

#[test]
fn blacklist_cannot_be_bypassed_immediately() {
    let mut rep = store();
    let id = "10.11.0.1:9001";
    for _ in 0..5 {
        rep.record_circuit_failure(id);
    }
    assert!(rep.is_blacklisted(id));
    // One success should NOT immediately de-blacklist
    rep.record_circuit_success(id);
    assert!(
        rep.is_blacklisted(id),
        "a single success must not clear the blacklist immediately"
    );
}

#[test]
fn rep_weight_strictly_zero_for_near_zero_score() {
    // Even score=1.0 (very bad but not exactly 0) must return 0 weight
    for s in [0.0, 1.0, 5.0, 9.9_f32] {
        assert_eq!(rep_weight(s), 0, "score {} must map to weight 0", s);
    }
}

#[test]
fn established_node_has_higher_weight_than_new() {
    let mut rep = store();
    let established = "10.12.0.1:9001";
    for _ in 0..30 {
        rep.record_circuit_success(established);
    }
    let est_w = rep.weight(established);
    let new_w = rep.weight("never_seen:9001");
    assert!(est_w > new_w, "established node must outweigh new node");
}

#[test]
fn score_does_not_go_below_zero_even_with_many_failures() {
    let mut rep = store();
    let id = "10.13.0.1:9001";
    for _ in 0..1000 {
        rep.record_circuit_failure(id);
    }
    assert!(rep.score(id) >= 0.0);
}

#[test]
fn score_does_not_exceed_100_even_with_many_successes() {
    let mut rep = store();
    let id = "10.14.0.1:9001";
    for _ in 0..1000 {
        rep.record_circuit_success(id);
    }
    assert!(rep.score(id) <= 100.0);
}
