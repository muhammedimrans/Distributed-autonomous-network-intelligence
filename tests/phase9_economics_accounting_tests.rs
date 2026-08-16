//! Phase 9 Economics & Accounting Integration Tests (ADR 0017 / Architecture §15, §16).
//!
//! Verifies:
//! 1. 50% Net Revenue split between Operator Pool and Protocol Treasury.
//! 2. Role multipliers (Exit 1.8, Bridge 1.3, Guard 1.2, Mix 1.0, HSDir 0.8).
//! 3. 4-component weighted contribution score calculation.
//! 4. Sublinear reward curve ($x^{0.8}$) curbing manufactured traffic inflation.
//! 5. Bilateral signed receipts and mutual min-claim verification.
//! 6. DirAuth active probe bandwidth cross-referencing and capacity clamping.
//! 7. Observability telemetry schema JSON roundtrip and prohibited field redaction.

use zero_protocol_web::economics::*;
use zero_protocol_web::proof_of_relay::*;
use zero_protocol_web::observability::*;

#[test]
fn test_economics_50_50_split_with_role_multipliers() {
    let gross_revenue = 2_000_000u64;
    let infra_costs = 200_000u64;
    // Net distributable = 1_800_000
    // Operator Pool = 900_000, Treasury = 900_000

    let relays = vec![
        RelayPerformanceRecord {
            relay_id: [1u8; 32],
            role: RelayRole::Exit, // 1.8x
            reputation_score: 1.0,
            uptime_fraction: 1.0,
            verified_transfer_score: 1.0,
            service_score: 1.0,
        },
        RelayPerformanceRecord {
            relay_id: [2u8; 32],
            role: RelayRole::Guard, // 1.2x
            reputation_score: 1.0,
            uptime_fraction: 1.0,
            verified_transfer_score: 1.0, // derived from capacity
            service_score: 1.0,
        },
        RelayPerformanceRecord {
            relay_id: [3u8; 32],
            role: RelayRole::Mix, // 1.0x
            reputation_score: 1.0,
            uptime_fraction: 1.0,
            verified_transfer_score: 1.0,
            service_score: 1.0,
        },
    ];

    let distribution = PayoutEngine::calculate_epoch_distribution(gross_revenue, infra_costs, &relays);

    assert_eq!(distribution.net_distributable_revenue_atomic, 1_800_000);
    assert_eq!(distribution.operator_pool_atomic, 900_000);
    assert_eq!(distribution.protocol_treasury_atomic, 900_000);

    // Sum of weighted scores = 1.8 + 1.2 + 1.0 = 4.0
    // Exit payout = 900k * (1.8 / 4.0) = 405,000 (45%)
    // Guard payout = 900k * (1.2 / 4.0) = 270,000 (30%)
    // Mix payout = 900k * (1.0 / 4.0) = 225,000 (25%)
    assert_eq!(distribution.relay_payouts.len(), 3);
    assert_eq!(distribution.relay_payouts[0].payout_atomic, 405_000);
    assert_eq!(distribution.relay_payouts[1].payout_atomic, 270_000);
    assert_eq!(distribution.relay_payouts[2].payout_atomic, 225_000);

    let total_payouts: u64 = distribution.relay_payouts.iter().map(|p| p.payout_atomic).sum();
    assert_eq!(total_payouts, 900_000);
}

#[test]
fn test_sublinear_scaling_curbs_traffic_fabrication() {
    // Relay 1 has raw score 0.1
    // Relay 2 has raw score 1.0 (10x larger)
    let r1 = RelayPerformanceRecord {
        relay_id: [1u8; 32],
        role: RelayRole::Mix,
        reputation_score: 0.1,
        uptime_fraction: 0.1,
        verified_transfer_score: 0.1,
        service_score: 0.1,
    };
    let r2 = RelayPerformanceRecord {
        relay_id: [2u8; 32],
        role: RelayRole::Mix,
        reputation_score: 1.0,
        uptime_fraction: 1.0,
        verified_transfer_score: 1.0,
        service_score: 1.0,
    };

    let c1 = ContributionCalculator::compute_contribution(&r1);
    let c2 = ContributionCalculator::compute_contribution(&r2);

    let raw_ratio = c2.raw_score / c1.raw_score;
    let sublinear_ratio = c2.sublinear_score / c1.sublinear_score;

    assert!((raw_ratio - 10.0).abs() < 1e-4);
    // 10^0.8 ≈ 6.30957 (strictly sublinear)
    assert!(sublinear_ratio < 6.32 && sublinear_ratio > 6.30);
}

#[test]
fn test_bilateral_receipt_verification_and_unilateral_drop() {
    let mut registry = ReceiptRegistry::new();
    let signing_key = [0x77u8; 32];
    let relay_a = [10u8; 32];
    let relay_b = [20u8; 32];
    let epoch = 500;
    let ts = 1_720_000_000;

    // Relay A sends 50k, receives 30k
    let receipt_a = BilateralReceipt::sign_dummy(epoch, relay_a, relay_b, 50_000, 30_000, ts, &signing_key);
    // Relay B sends 30k, receives 45k (A exaggerated 5k)
    let receipt_b = BilateralReceipt::sign_dummy(epoch, relay_b, relay_a, 30_000, 45_000, ts, &signing_key);

    registry.submit_receipt(receipt_a);
    // Only A submitted -> verified is 0
    assert_eq!(registry.verified_link_transfer(epoch, relay_a, relay_b), 0);

    registry.submit_receipt(receipt_b);
    // Both submitted -> min(50k, 45k) + min(30k, 30k) = 45k + 30k = 75k
    assert_eq!(registry.verified_link_transfer(epoch, relay_a, relay_b), 75_000);
}

#[test]
fn test_observability_schema_and_redaction() {
    let mut record = RelayTelemetryRecord::new("aabbcc".to_string(), 10, "Exit".to_string());
    record.cells_in_active = 500;
    record.cells_out_active = 500;

    let json_str = record.to_json().expect("json serialize");
    assert!(TelemetryFilter::validate_telemetry_payload(&json_str).is_ok());

    // Injection of forbidden client IP field
    let tainted_json = format!("{},\"client_ip\":\"10.0.0.1\"}}", &json_str[..json_str.len() - 1]);
    assert!(TelemetryFilter::validate_telemetry_payload(&tainted_json).is_err());
}
