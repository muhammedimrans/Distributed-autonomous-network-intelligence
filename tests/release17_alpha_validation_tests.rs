//! Release 17 — Live Network Validation tests.
//!
//! Covers R17-1 through R17-10: deployment inventory structure, subsystem
//! report shape, and a full smoke test that verifies run_alpha_validation()
//! produces well-formed output even when seed nodes are unreachable.

use zero_protocol::alpha_validation::{
    collect_deployment_inventory, print_alpha_assessment, run_alpha_validation, ReadinessStatus,
    SEED_NODES,
};

// ── R17-1: Deployment inventory structure ─────────────────────────────────────

#[test]
fn r17_seed_nodes_constant_has_four_entries() {
    assert_eq!(SEED_NODES.len(), 4, "must have exactly 4 seed nodes");
}

#[test]
fn r17_seed_node_addresses_are_valid_ip_port() {
    for &(addr, _, _) in SEED_NODES {
        let parts: Vec<&str> = addr.rsplitn(2, ':').collect();
        assert_eq!(parts.len(), 2, "address must be ip:port: {}", addr);
        let port: u16 = parts[0].parse().expect("port must be numeric");
        assert!(port > 0, "port must be non-zero: {}", addr);
        assert!(!parts[1].is_empty(), "host must be non-empty: {}", addr);
    }
}

#[test]
fn r17_seed_node_roles_are_guard_mix1_mix2_exit() {
    let roles: Vec<&str> = SEED_NODES.iter().map(|&(_, role, _)| role).collect();
    assert_eq!(roles, vec!["guard", "mix1", "mix2", "exit"]);
}

#[test]
fn r17_seed_node_pubkeys_are_64_hex_chars() {
    for &(_, _, pk) in SEED_NODES {
        assert_eq!(
            pk.len(),
            64,
            "pubkey must be 64 hex chars: got {} chars",
            pk.len()
        );
        assert!(
            pk.chars().all(|c| c.is_ascii_hexdigit()),
            "pubkey must be hex: {}",
            pk
        );
    }
}

// ── ReadinessStatus ───────────────────────────────────────────────────────────

#[test]
fn r17_readiness_status_as_str() {
    assert_eq!(ReadinessStatus::Pass.as_str(), "PASS");
    assert_eq!(ReadinessStatus::Partial.as_str(), "PARTIAL");
    assert_eq!(ReadinessStatus::Fail.as_str(), "FAIL");
}

#[test]
fn r17_readiness_status_variants_are_distinct() {
    assert_ne!(ReadinessStatus::Pass, ReadinessStatus::Fail);
    assert_ne!(ReadinessStatus::Pass, ReadinessStatus::Partial);
    assert_ne!(ReadinessStatus::Partial, ReadinessStatus::Fail);
}

// ── R17-1: collect_deployment_inventory ──────────────────────────────────────

#[tokio::test]
async fn r17_deployment_inventory_has_four_nodes() {
    let inv = collect_deployment_inventory().await;
    assert_eq!(inv.seed_nodes.len(), 4, "must probe all 4 seed nodes");
    assert_eq!(inv.total_count, 4);
}

#[tokio::test]
async fn r17_deployment_inventory_reachable_count_matches_probes() {
    let inv = collect_deployment_inventory().await;
    let counted = inv.seed_nodes.iter().filter(|n| n.reachable).count();
    assert_eq!(
        counted, inv.reachable_count,
        "reachable_count must match actual probe results"
    );
}

#[tokio::test]
async fn r17_deployment_inventory_nodes_have_correct_roles() {
    let inv = collect_deployment_inventory().await;
    let roles: Vec<&str> = inv.seed_nodes.iter().map(|n| n.role.as_str()).collect();
    assert_eq!(roles, vec!["guard", "mix1", "mix2", "exit"]);
}

// ── Full validation smoke test ────────────────────────────────────────────────

#[tokio::test]
async fn r17_full_validation_has_nine_subsystems() {
    let assessment = run_alpha_validation().await;
    assert_eq!(
        assessment.subsystems.len(),
        9,
        "must have exactly 9 subsystems (R17-2 through R17-10)"
    );
}

#[tokio::test]
async fn r17_subsystem_names_match_spec() {
    let assessment = run_alpha_validation().await;
    let names: Vec<&str> = assessment
        .subsystems
        .iter()
        .map(|s| s.name.as_str())
        .collect();

    for expected in &[
        "E2E Circuit Validation",
        "DNS Validation",
        "Hidden Service Validation",
        "DHT Replication",
        "Reputation Validation",
        "Accounting Validation",
        "Failure Recovery",
        "Performance Baseline",
        "Public Alpha Assessment",
    ] {
        assert!(
            names.contains(expected),
            "missing subsystem '{}'; got: {:?}",
            expected,
            names
        );
    }
}

#[tokio::test]
async fn r17_each_subsystem_has_nonempty_verdict_and_evidence() {
    let assessment = run_alpha_validation().await;
    for sub in &assessment.subsystems {
        assert!(
            !sub.verdict.is_empty(),
            "subsystem '{}' has empty verdict",
            sub.name
        );
        assert!(
            !sub.evidence.is_empty(),
            "subsystem '{}' has no evidence",
            sub.name
        );
    }
}

#[tokio::test]
async fn r17_performance_baseline_is_always_partial() {
    let assessment = run_alpha_validation().await;
    let perf = assessment
        .subsystems
        .iter()
        .find(|s| s.name == "Performance Baseline")
        .expect("Performance Baseline must be present");
    assert_eq!(
        perf.status,
        ReadinessStatus::Partial,
        "Performance must be Partial (theoretical estimates — no live benchmarks)"
    );
}

#[tokio::test]
async fn r17_overall_verdict_is_not_empty() {
    let assessment = run_alpha_validation().await;
    assert!(
        !assessment.overall_verdict.is_empty(),
        "overall_verdict must not be empty"
    );
}

#[tokio::test]
async fn r17_no_subsystem_is_fail_on_clean_install() {
    // On a clean dev machine with correct config the architecture is complete
    // and no subsystem should FAIL (PARTIAL is acceptable for subsystems that
    // require live nodes to be fully verified).
    let assessment = run_alpha_validation().await;
    for sub in &assessment.subsystems {
        assert_ne!(
            sub.status,
            ReadinessStatus::Fail,
            "subsystem '{}' reported FAIL on clean install: {}",
            sub.name,
            sub.verdict
        );
    }
}

#[tokio::test]
async fn r17_print_does_not_panic() {
    let assessment = run_alpha_validation().await;
    print_alpha_assessment(&assessment);
}
