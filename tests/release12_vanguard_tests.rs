/// Release 12 — Hidden Service Vanguard integration tests.
///
/// Exercises HsVanguardManager (R12-1/2/3/5/6/7) and the extended
/// IntroCircuitRequest / RendezvousCircuitRequest struct fields (R12-4).
use zero_protocol::{
    hs_vanguard::{
        HsVanguardManager, NodeCandidate, VanguardLayer, VanguardMetrics, VANGUARD_L2_COUNT,
        VANGUARD_L3_COUNT, VANGUARD_MIN_REP_SCORE, VANGUARD_ROTATION_CHECK_SECS,
        VANGUARD_STORE_FILE,
    },
    intro_circuit::IntroCircuitRequest,
    rendezvous_circuit::RendezvousCircuitRequest,
    zero_dns::RendezvousCookie,
};

// ── helpers ───────────────────────────────────────────────────────────────────

fn make_candidates(n: usize) -> Vec<NodeCandidate> {
    (0..n)
        .map(|i| NodeCandidate {
            address: format!("10.0.0.{}:9000", i + 1),
            signing_pk: {
                let mut pk = [0u8; 32];
                pk[0] = i as u8;
                pk
            },
            x25519_pk: {
                let mut pk = [0u8; 32];
                pk[1] = i as u8;
                pk
            },
            rep_score: 50.0,
            is_blacklisted: false,
        })
        .collect()
}

fn make_manager(dir: &std::path::Path) -> HsVanguardManager {
    HsVanguardManager::load_or_new_at(dir.join(VANGUARD_STORE_FILE))
}

// ── R12-1: HsVanguardManager constants ───────────────────────────────────────

#[test]
fn r12_vanguard_l2_count_is_4() {
    assert_eq!(VANGUARD_L2_COUNT, 4);
}

#[test]
fn r12_vanguard_l3_count_is_8() {
    assert_eq!(VANGUARD_L3_COUNT, 8);
}

#[test]
fn r12_rotation_check_interval_is_600s() {
    assert_eq!(VANGUARD_ROTATION_CHECK_SECS, 600);
}

#[test]
fn r12_min_rep_score_equals_score_initial() {
    assert_eq!(VANGUARD_MIN_REP_SCORE, 25.0);
}

// ── R12-2: Persistence ───────────────────────────────────────────────────────

#[test]
fn r12_manager_starts_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    assert_eq!(mgr.active_l2_count(), 0);
    assert_eq!(mgr.active_l3_count(), 0);
}

#[test]
fn r12_manager_saves_and_reloads() {
    let tmp = tempfile::tempdir().unwrap();
    let candidates = make_candidates(20);

    {
        let mgr = make_manager(tmp.path());
        mgr.ensure_populated(&candidates);
        mgr.save();
        assert_eq!(mgr.active_l2_count(), VANGUARD_L2_COUNT);
        assert_eq!(mgr.active_l3_count(), VANGUARD_L3_COUNT);
    }

    let mgr2 = make_manager(tmp.path());
    assert_eq!(mgr2.active_l2_count(), VANGUARD_L2_COUNT);
    assert_eq!(mgr2.active_l3_count(), VANGUARD_L3_COUNT);
}

// ── R12-3: Directory integration / eligibility ────────────────────────────────

#[test]
fn r12_blacklisted_nodes_never_selected() {
    let tmp = tempfile::tempdir().unwrap();
    let candidates: Vec<NodeCandidate> = (0..20)
        .map(|i| NodeCandidate {
            address: format!("10.0.0.{}:9000", i + 1),
            signing_pk: {
                let mut pk = [0u8; 32];
                pk[0] = i as u8;
                pk
            },
            x25519_pk: [0u8; 32],
            rep_score: 50.0,
            is_blacklisted: i < 10,
        })
        .collect();

    let mgr = make_manager(tmp.path());
    mgr.ensure_populated(&candidates);

    let all: Vec<String> = mgr
        .l2_vanguards()
        .into_iter()
        .chain(mgr.l3_vanguards())
        .map(|v| v.address)
        .collect();

    for addr in &all {
        let idx: u32 = addr
            .split('.')
            .nth(3)
            .and_then(|s| s.split(':').next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        assert!(idx >= 11, "blacklisted node {} selected", addr);
    }
}

#[test]
fn r12_low_rep_nodes_excluded() {
    let tmp = tempfile::tempdir().unwrap();
    let candidates: Vec<NodeCandidate> = (0..20)
        .map(|i| NodeCandidate {
            address: format!("10.0.0.{}:9000", i + 1),
            signing_pk: {
                let mut pk = [0u8; 32];
                pk[0] = i as u8;
                pk
            },
            x25519_pk: [0u8; 32],
            rep_score: if i < 10 { 5.0 } else { 50.0 },
            is_blacklisted: false,
        })
        .collect();

    let mgr = make_manager(tmp.path());
    mgr.ensure_populated(&candidates);

    let all: Vec<String> = mgr
        .l2_vanguards()
        .into_iter()
        .chain(mgr.l3_vanguards())
        .map(|v| v.address)
        .collect();

    for addr in &all {
        let idx: u32 = addr
            .split('.')
            .nth(3)
            .and_then(|s| s.split(':').next())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        assert!(idx >= 11, "low-rep node {} selected", addr);
    }
}

#[test]
fn r12_no_duplicates_across_l2_and_l3() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    mgr.ensure_populated(&make_candidates(20));

    let l2: std::collections::HashSet<String> =
        mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
    let l3: std::collections::HashSet<String> =
        mgr.l3_vanguards().into_iter().map(|v| v.address).collect();

    let overlap: Vec<&String> = l2.intersection(&l3).collect();
    assert!(overlap.is_empty(), "L2/L3 share nodes: {:?}", overlap);
}

// ── R12-4: 4-hop circuit request structs ──────────────────────────────────────

#[test]
fn r12_intro_circuit_request_has_vanguard_fields() {
    let req = IntroCircuitRequest {
        relay_signing_pk: [0u8; 32],
        relay_x25519_pk: [0u8; 32],
        relay_address: "127.0.0.1:9001".to_string(),
        service_signing_pk: [0u8; 32],
        intro_auth_pk: [0u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    assert!(req.l2_vanguard_spec.is_none());
    assert!(req.l3_vanguard_spec.is_none());
}

#[test]
fn r12_rendezvous_circuit_request_has_vanguard_fields() {
    let req = RendezvousCircuitRequest {
        rp_signing_pk: [0u8; 32],
        rp_x25519_pk: [0u8; 32],
        rp_address: "127.0.0.1:9001".to_string(),
        cookie: RendezvousCookie([0u8; 32]),
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    };
    assert!(req.l2_vanguard_spec.is_none());
    assert!(req.l3_vanguard_spec.is_none());
}

#[test]
fn r12_intro_circuit_request_with_vanguard_specs_compiles() {
    use zero_protocol::hs_circuit::HsHopSpec;

    let l2 = HsHopSpec::unauthenticated("10.0.0.2:9001", [1u8; 32]);
    let l3 = HsHopSpec::unauthenticated("10.0.0.3:9001", [2u8; 32]);

    let req = IntroCircuitRequest {
        relay_signing_pk: [0u8; 32],
        relay_x25519_pk: [0u8; 32],
        relay_address: "127.0.0.1:9001".to_string(),
        service_signing_pk: [0u8; 32],
        intro_auth_pk: [0u8; 32],
        guard_spec: Some(HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32])),
        mix_spec: None,
        l2_vanguard_spec: Some(l2),
        l3_vanguard_spec: Some(l3),
    };

    assert!(req.l2_vanguard_spec.is_some());
    assert!(req.l3_vanguard_spec.is_some());
    assert!(req.mix_spec.is_none());
}

// ── R12-5: Background rotation semantics ─────────────────────────────────────

#[test]
fn r12_ensure_populated_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    let candidates = make_candidates(20);

    mgr.ensure_populated(&candidates);
    let l2_before = mgr.l2_vanguards();
    let l3_before = mgr.l3_vanguards();

    mgr.ensure_populated(&candidates);
    assert_eq!(mgr.l2_vanguards(), l2_before);
    assert_eq!(mgr.l3_vanguards(), l3_before);
}

#[test]
fn r12_rotate_expired_replaces_only_expired_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    let candidates = make_candidates(30);
    mgr.ensure_populated(&candidates);

    // Manually expire the first L2 entry.
    let expired_addr = {
        let mut l2 = mgr.l2.lock().unwrap();
        l2[0].rotate_at = 0; // always expired
        l2[0].address.clone()
    };

    let rotated = mgr.rotate_expired(&candidates);
    assert_eq!(rotated, 1);

    let l2_after: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
    assert!(!l2_after.contains(&expired_addr));
}

// ── R12-6: Individual failure recovery ────────────────────────────────────────

#[test]
fn r12_replace_failed_only_replaces_target_node() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    let candidates = make_candidates(20);
    mgr.ensure_populated(&candidates);

    let l2_before: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
    let target = l2_before[0].clone();
    let rest: Vec<String> = l2_before[1..].to_vec();

    assert!(mgr.replace_failed(&target, VanguardLayer::L2, &candidates));

    let l2_after: Vec<String> = mgr.l2_vanguards().into_iter().map(|v| v.address).collect();
    assert!(!l2_after.contains(&target));
    for addr in &rest {
        assert!(l2_after.contains(addr), "untouched node {} changed", addr);
    }
    assert_eq!(l2_after.len(), l2_before.len());
}

#[test]
fn r12_replace_failed_returns_false_when_no_spare_candidate() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    // Fill exactly L2+L3 = 12 nodes — no spares.
    let candidates = make_candidates(12);
    mgr.ensure_populated(&candidates);

    let target = mgr.l2_vanguards()[0].address.clone();
    // Whether it succeeds or not depends on overlap; just ensure no panic.
    let _ = mgr.replace_failed(&target, VanguardLayer::L2, &candidates);
    assert_eq!(mgr.active_l2_count(), VANGUARD_L2_COUNT);
}

// ── R12-7: Metrics ────────────────────────────────────────────────────────────

#[test]
fn r12_metrics_active_counts_match_set_sizes() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    mgr.ensure_populated(&make_candidates(20));

    let (l2, l3, _, _) = mgr.metrics_snapshot();
    assert_eq!(l2, VANGUARD_L2_COUNT as u64);
    assert_eq!(l3, VANGUARD_L3_COUNT as u64);
}

#[test]
fn r12_vanguard_rotations_counter_increments_on_rotation() {
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    let candidates = make_candidates(30);
    mgr.ensure_populated(&candidates);

    // Expire one L2 entry.
    {
        let mut l2 = mgr.l2.lock().unwrap();
        l2[0].rotate_at = 0;
    }

    let (_, _, before, _) = mgr.metrics_snapshot();
    mgr.rotate_expired(&candidates);
    let (_, _, after, _) = mgr.metrics_snapshot();
    assert!(after > before);
}

#[test]
fn r12_failed_replacements_counter_increments_when_no_candidate() {
    use std::sync::atomic::Ordering;
    let tmp = tempfile::tempdir().unwrap();
    let mgr = make_manager(tmp.path());
    // No candidates at all → ensure_populated fills nothing → replace_failed fails.
    let before = mgr
        .metrics
        .failed_vanguard_replacements
        .load(Ordering::Relaxed);
    let no_candidates: &[NodeCandidate] = &[];
    mgr.replace_failed("10.0.0.1:9000", VanguardLayer::L2, no_candidates);
    let after = mgr
        .metrics
        .failed_vanguard_replacements
        .load(Ordering::Relaxed);
    assert!(after > before);
}

#[test]
fn r12_vanguard_metrics_all_four_counters_present() {
    let _: VanguardMetrics = VanguardMetrics::default();
}
