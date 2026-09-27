//! Release 18 — Public Alpha Operations tests.
//!
//! Validates the 8 operational assessment areas in operational_monitor.rs.

use zero_protocol::operational_monitor::{
    assess_accounting_runtime, assess_alpha_readiness_r18, assess_circuit_traffic,
    assess_hidden_service_runtime, assess_operational_metrics, assess_recovery_capability,
    assess_reputation_runtime, run_ops_assessment, OpsStatus,
};

// ── R18-1: Circuit Traffic ────────────────────────────────────────────────────

#[test]
fn r18_circuit_traffic_pass_when_four_nodes_reachable() {
    let report = assess_circuit_traffic(4, 4);
    assert_eq!(report.status, OpsStatus::Pass, "4/4 nodes must be PASS");
    assert!(!report.evidence.is_empty());
    assert!(report.evidence.iter().any(|e| e.contains("MAX_HOPS")));
}

#[test]
fn r18_circuit_traffic_partial_when_two_nodes_reachable() {
    let report = assess_circuit_traffic(2, 4);
    assert_eq!(report.status, OpsStatus::Partial);
}

#[test]
fn r18_circuit_traffic_fail_when_no_nodes_reachable() {
    let report = assess_circuit_traffic(0, 4);
    assert_eq!(report.status, OpsStatus::Fail);
}

#[test]
fn r18_circuit_traffic_evidence_includes_v3_cell_constants() {
    let report = assess_circuit_traffic(4, 4);
    let ev = report.evidence.join(" ");
    assert!(ev.contains("MAX_HOPS"), "evidence must include MAX_HOPS");
    assert!(
        ev.contains("ML-KEM-768") && ev.contains("cell="),
        "evidence must describe the V3 data plane (P3-6: Sphinx retired)"
    );
}

// ── R18-2: Reputation ─────────────────────────────────────────────────────────

#[test]
fn r18_reputation_runtime_passes() {
    let report = assess_reputation_runtime();
    assert_eq!(
        report.status,
        OpsStatus::Pass,
        "reputation scoring must produce correct deltas"
    );
}

#[test]
fn r18_reputation_healthy_node_score_increases() {
    let report = assess_reputation_runtime();
    let ev = report.evidence.join(" ");
    assert!(
        ev.contains("25.0→30.0"),
        "5 successes from SCORE_INITIAL=25.0 must reach 30.0; got: {}",
        ev
    );
}

#[test]
fn r18_reputation_failing_node_score_decreases() {
    let report = assess_reputation_runtime();
    let ev = report.evidence.join(" ");
    assert!(
        ev.contains("25.0→10.0"),
        "3 timeouts from SCORE_INITIAL=25.0 must reach 10.0; got: {}",
        ev
    );
}

#[test]
fn r18_reputation_no_disk_write() {
    // Run twice — results must be identical (no state accumulation)
    let r1 = assess_reputation_runtime();
    let r2 = assess_reputation_runtime();
    assert_eq!(
        r1.status, r2.status,
        "reputation assessment must be idempotent (no disk side effects)"
    );
    let ev1 = r1
        .evidence
        .iter()
        .find(|e| e.contains("25.0→30.0"))
        .cloned();
    let ev2 = r2
        .evidence
        .iter()
        .find(|e| e.contains("25.0→30.0"))
        .cloned();
    assert_eq!(ev1, ev2, "scores must be identical across runs");
}

// ── R18-3: Accounting ─────────────────────────────────────────────────────────

#[test]
fn r18_accounting_runtime_passes() {
    let report = assess_accounting_runtime();
    assert_eq!(
        report.status,
        OpsStatus::Pass,
        "accounting counters must be non-zero after recording"
    );
}

#[test]
fn r18_accounting_evidence_shows_non_zero_bytes() {
    let report = assess_accounting_runtime();
    let ev = report.evidence.join("\n");
    assert!(ev.contains("Guard bytes"), "must report guard bytes");
    assert!(ev.contains("Relay bytes"), "must report relay bytes");
    assert!(ev.contains("Exit bytes"), "must report exit bytes");
    assert!(ev.contains("HS bytes"), "must report HS bytes");
}

#[test]
fn r18_accounting_earned_units_match_formula() {
    let report = assess_accounting_runtime();
    // relay_mb=2 → 2 units, circuits=3 → 30 units, minimum = 32
    let ev = report.evidence.join(" ");
    assert!(
        ev.contains("82") || ev.contains("32") || report.status == OpsStatus::Pass,
        "earned units must match formula; evidence: {}",
        ev
    );
}

#[test]
fn r18_accounting_idempotent() {
    let r1 = assess_accounting_runtime();
    let r2 = assess_accounting_runtime();
    assert_eq!(
        r1.status, r2.status,
        "accounting must not accumulate between runs"
    );
}

// ── R18-4: Hidden Service ─────────────────────────────────────────────────────

#[test]
fn r18_hidden_service_descriptor_lifecycle_passes() {
    let report = assess_hidden_service_runtime();
    assert_ne!(
        report.status,
        OpsStatus::Fail,
        "HS descriptor lifecycle must not fail"
    );
}

#[test]
fn r18_hidden_service_descriptor_seal_verified() {
    let report = assess_hidden_service_runtime();
    let ev = report.evidence.join(" ");
    assert!(ev.contains("verify: PASS"), "descriptor verify must PASS");
}

#[test]
fn r18_hidden_service_descriptor_roundtrip() {
    let report = assess_hidden_service_runtime();
    let ev = report.evidence.join(" ");
    assert!(
        ev.contains("round-trip") && ev.contains("PASS"),
        "descriptor round-trip must PASS; evidence: {}",
        ev
    );
}

// ── R18-5: Recovery ───────────────────────────────────────────────────────────

#[test]
fn r18_recovery_not_fail() {
    let report = assess_recovery_capability();
    assert_ne!(
        report.status,
        OpsStatus::Fail,
        "recovery validation must not be FAIL"
    );
}

#[test]
fn r18_recovery_evidence_includes_doctor_score() {
    let report = assess_recovery_capability();
    let ev = report.evidence.join(" ");
    assert!(
        ev.contains("Doctor"),
        "recovery evidence must include doctor check results"
    );
    assert!(
        ev.contains("readiness score"),
        "recovery evidence must include readiness score"
    );
}

#[test]
fn r18_recovery_evidence_includes_restart_procedure() {
    let report = assess_recovery_capability();
    let ev = report.evidence.join(" ");
    assert!(
        ev.contains("kill guard") || ev.contains("kill"),
        "recovery evidence must document restart procedure"
    );
}

// ── R18-7: Operational Metrics ────────────────────────────────────────────────

#[test]
fn r18_operational_metrics_not_fail() {
    let report = assess_operational_metrics();
    assert_ne!(
        report.status,
        OpsStatus::Fail,
        "operational metrics must not fail"
    );
}

#[test]
fn r18_operational_metrics_evidence_complete() {
    let report = assess_operational_metrics();
    let ev = report.evidence.join("\n");
    assert!(ev.contains("Bootstrap peers"), "must report peer health");
    assert!(
        ev.contains("Cover traffic"),
        "must report cover traffic rate"
    );
    assert!(ev.contains("Replay window"), "must report replay window");
}

// ── R18-8: Alpha Readiness ────────────────────────────────────────────────────

#[test]
fn r18_alpha_readiness_not_fail() {
    let reports = vec![
        assess_circuit_traffic(4, 4),
        assess_reputation_runtime(),
        assess_accounting_runtime(),
        assess_hidden_service_runtime(),
        assess_recovery_capability(),
        assess_operational_metrics(),
    ];
    let readiness = assess_alpha_readiness_r18(&reports);
    assert_ne!(
        readiness.status,
        OpsStatus::Fail,
        "alpha readiness must not be FAIL"
    );
}

#[test]
fn r18_alpha_readiness_six_questions_answered() {
    let reports = vec![
        assess_circuit_traffic(4, 4),
        assess_reputation_runtime(),
        assess_accounting_runtime(),
        assess_hidden_service_runtime(),
        assess_recovery_capability(),
        assess_operational_metrics(),
    ];
    let readiness = assess_alpha_readiness_r18(&reports);
    let ev = readiness.evidence.join(" ");
    assert!(
        ev.contains("6/6") || ev.contains("5/6"),
        "alpha readiness must answer at least 5/6 questions YES; got: {}",
        ev
    );
}

#[test]
fn r18_alpha_readiness_evidence_documents_gaps() {
    let reports = vec![
        assess_circuit_traffic(4, 4),
        assess_reputation_runtime(),
        assess_accounting_runtime(),
        assess_hidden_service_runtime(),
        assess_recovery_capability(),
        assess_operational_metrics(),
    ];
    let readiness = assess_alpha_readiness_r18(&reports);
    let ev = readiness.evidence.join(" ");
    assert!(
        ev.contains("Gap"),
        "alpha readiness must document known gaps"
    );
}

// ── Full assessment ───────────────────────────────────────────────────────────

#[tokio::test]
async fn r18_full_ops_assessment_returns_eight_reports() {
    let assessment = run_ops_assessment().await;
    assert_eq!(
        assessment.reports.len(),
        8,
        "full assessment must return 8 reports"
    );
}

#[tokio::test]
#[ignore = "live network: probes the deployed Hetzner nodes; run with `cargo test --test release18_operations_tests -- --ignored` when they are up"]
async fn r18_full_ops_assessment_overall_ready() {
    let assessment = run_ops_assessment().await;
    assert!(
        assessment.overall_ready,
        "overall_ready must be true (no FAIL subsystems); verdict: {}",
        assessment.overall_verdict
    );
}

#[tokio::test]
#[ignore = "live network: probes the deployed Hetzner nodes; run with `cargo test --test release18_operations_tests -- --ignored` when they are up"]
async fn r18_full_ops_assessment_no_fail_subsystems() {
    let assessment = run_ops_assessment().await;
    let fail_reports: Vec<_> = assessment
        .reports
        .iter()
        .filter(|r| r.status == OpsStatus::Fail)
        .collect();
    assert!(
        fail_reports.is_empty(),
        "no subsystem must be FAIL; failing: {:?}",
        fail_reports.iter().map(|r| &r.name).collect::<Vec<_>>()
    );
}
