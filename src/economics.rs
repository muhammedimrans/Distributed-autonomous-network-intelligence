//! Phase 9: Economic Core, Contribution Scoring & 50% Revenue Payout Engine (§16 / ADR 0017).
//!
//! Provides:
//! 1. `RelayRole`: Enum representing operator roles with exact multipliers (Exit: 1.8, Bridge: 1.3, Guard: 1.2, Mix: 1.0, HSDir: 0.8).
//! 2. `ContributionCalculator`: 4-component weighted formula (0.35 Reputation, 0.30 Uptime, 0.25 Transfer, 0.10 Service).
//! 3. `PayoutEngine`: 50/50 net revenue split calculation with sublinear contribution scaling ($x^{0.8}$).
//! 4. Guard privacy invariant: Guard transfer scoring derived strictly from DirAuth-measured capacity, never client usage.

use serde::{Deserialize, Serialize};

/// Relay operating role with economic incentive multiplier (§16.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelayRole {
    /// High legal/ISP risk exit operator (1.8x).
    Exit,
    /// High-churn censorship evasion bridge (1.3x).
    Bridge,
    /// Availability/capacity-paid guard node (1.2x).
    Guard,
    /// Core routing mix node (1.0x).
    Mix,
    /// Hidden service directory indexing node (0.8x).
    HSDir,
}

impl RelayRole {
    /// Exact role multiplier per §16.5.
    pub fn multiplier(&self) -> f64 {
        match self {
            RelayRole::Exit => 1.8,
            RelayRole::Bridge => 1.3,
            RelayRole::Guard => 1.2,
            RelayRole::Mix => 1.0,
            RelayRole::HSDir => 0.8,
        }
    }
}

/// Raw relay performance inputs for an accounting epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayPerformanceRecord {
    pub relay_id: [u8; 32],
    pub role: RelayRole,
    /// DirAuth-assigned reputation score (0.0 to 1.0).
    pub reputation_score: f64,
    /// Verified uptime fraction in current epoch (0.0 to 1.0).
    pub uptime_fraction: f64,
    /// Normalized verified transfer score (0.0 to 1.0).
    /// For Guard nodes: Derived strictly from DirAuth-measured capacity.
    /// For Mix/Exit/Bridge nodes: Derived from bilateral countersigned receipts.
    pub verified_transfer_score: f64,
    /// Service diversity & compliance factor (0.0 to 1.0).
    pub service_score: f64,
}

/// Normalized contribution score (§16.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayContribution {
    pub relay_id: [u8; 32],
    pub role: RelayRole,
    pub raw_score: f64,
    pub sublinear_score: f64, // score^0.8
    pub weighted_score: f64,   // role_multiplier * (score^0.8)
}

/// Contribution score calculation engine (§16.5).
pub struct ContributionCalculator;

impl ContributionCalculator {
    /// Weight constants per §16.5:
    /// - 0.35 Reputation
    /// - 0.30 Uptime
    /// - 0.25 Verified Transfer / Capacity
    /// - 0.10 Service Diversity
    pub const WEIGHT_REPUTATION: f64 = 0.35;
    pub const WEIGHT_UPTIME: f64 = 0.30;
    pub const WEIGHT_TRANSFER: f64 = 0.25;
    pub const WEIGHT_SERVICE: f64 = 0.10;

    /// Exponent for sublinear reward scaling: contribution^0.8 (§16.4 / §16.5).
    pub const SUBLINEAR_EXPONENT: f64 = 0.8;

    /// Calculate normalized contribution score for a single relay.
    pub fn compute_contribution(record: &RelayPerformanceRecord) -> RelayContribution {
        let rep = record.reputation_score.clamp(0.0, 1.0);
        let up = record.uptime_fraction.clamp(0.0, 1.0);
        let tr = record.verified_transfer_score.clamp(0.0, 1.0);
        let srv = record.service_score.clamp(0.0, 1.0);

        let raw_score = (Self::WEIGHT_REPUTATION * rep)
            + (Self::WEIGHT_UPTIME * up)
            + (Self::WEIGHT_TRANSFER * tr)
            + (Self::WEIGHT_SERVICE * srv);

        let sublinear_score = raw_score.powf(Self::SUBLINEAR_EXPONENT);
        let weighted_score = record.role.multiplier() * sublinear_score;

        RelayContribution {
            relay_id: record.relay_id,
            role: record.role,
            raw_score,
            sublinear_score,
            weighted_score,
        }
    }
}

/// Revenue allocation breakdown per accounting period (§16.2 / §16.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpochRevenueDistribution {
    pub gross_revenue_atomic: u64,
    pub infrastructure_costs_atomic: u64,
    pub net_distributable_revenue_atomic: u64,
    pub operator_pool_atomic: u64,
    pub protocol_treasury_atomic: u64,
    pub relay_payouts: Vec<RelayPayoutRecord>,
}

/// Individual relay payout entitlement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayPayoutRecord {
    pub relay_id: [u8; 32],
    pub role: RelayRole,
    pub weighted_score: f64,
    pub payout_atomic: u64,
    pub payout_percentage: f64,
}

/// Revenue settlement engine (§16.2).
pub struct PayoutEngine;

impl PayoutEngine {
    /// Split net revenue 50% to Operator Pool and 50% to Protocol Treasury.
    /// Distributes Operator Pool proportionally based on role_mult * contribution^0.8.
    pub fn calculate_epoch_distribution(
        gross_revenue_atomic: u64,
        infrastructure_costs_atomic: u64,
        records: &[RelayPerformanceRecord],
    ) -> EpochRevenueDistribution {
        let net_distributable = gross_revenue_atomic.saturating_sub(infrastructure_costs_atomic);

        // 50% to operators, 50% to treasury
        let operator_pool = net_distributable / 2;
        let protocol_treasury = net_distributable - operator_pool;

        if records.is_empty() || operator_pool == 0 {
            return EpochRevenueDistribution {
                gross_revenue_atomic,
                infrastructure_costs_atomic,
                net_distributable_revenue_atomic: net_distributable,
                operator_pool_atomic: operator_pool,
                protocol_treasury_atomic: protocol_treasury,
                relay_payouts: Vec::new(),
            };
        }

        // Calculate all contributions
        let contributions: Vec<RelayContribution> = records
            .iter()
            .map(ContributionCalculator::compute_contribution)
            .collect();

        let total_weighted_score: f64 = contributions.iter().map(|c| c.weighted_score).sum();

        let mut relay_payouts = Vec::with_capacity(contributions.len());

        if total_weighted_score > 0.0 {
            for c in contributions {
                let share = c.weighted_score / total_weighted_score;
                let payout_atomic = (operator_pool as f64 * share).round() as u64;
                relay_payouts.push(RelayPayoutRecord {
                    relay_id: c.relay_id,
                    role: c.role,
                    weighted_score: c.weighted_score,
                    payout_atomic,
                    payout_percentage: share * 100.0,
                });
            }
        }

        EpochRevenueDistribution {
            gross_revenue_atomic,
            infrastructure_costs_atomic,
            net_distributable_revenue_atomic: net_distributable,
            operator_pool_atomic: operator_pool,
            protocol_treasury_atomic: protocol_treasury,
            relay_payouts,
        }
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_role_multipliers() {
        assert_eq!(RelayRole::Exit.multiplier(), 1.8);
        assert_eq!(RelayRole::Bridge.multiplier(), 1.3);
        assert_eq!(RelayRole::Guard.multiplier(), 1.2);
        assert_eq!(RelayRole::Mix.multiplier(), 1.0);
        assert_eq!(RelayRole::HSDir.multiplier(), 0.8);
    }

    #[test]
    fn test_contribution_weights_and_sublinear_scaling() {
        let record = RelayPerformanceRecord {
            relay_id: [1u8; 32],
            role: RelayRole::Exit,
            reputation_score: 1.0,
            uptime_fraction: 1.0,
            verified_transfer_score: 1.0,
            service_score: 1.0,
        };

        let contrib = ContributionCalculator::compute_contribution(&record);
        // raw_score = 0.35 + 0.30 + 0.25 + 0.10 = 1.0
        assert!((contrib.raw_score - 1.0).abs() < 1e-6);
        // sublinear = 1.0^0.8 = 1.0
        assert!((contrib.sublinear_score - 1.0).abs() < 1e-6);
        // weighted = 1.8 * 1.0 = 1.8
        assert!((contrib.weighted_score - 1.8).abs() < 1e-6);
    }

    #[test]
    fn test_50_50_payout_distribution() {
        let gross = 1_000_000;
        let infra = 100_000;
        // net = 900_000 -> operator_pool = 450_000, treasury = 450_000

        let exit_node = RelayPerformanceRecord {
            relay_id: [1u8; 32],
            role: RelayRole::Exit,
            reputation_score: 1.0,
            uptime_fraction: 1.0,
            verified_transfer_score: 1.0,
            service_score: 1.0,
        };

        let mix_node = RelayPerformanceRecord {
            relay_id: [2u8; 32],
            role: RelayRole::Mix,
            reputation_score: 1.0,
            uptime_fraction: 1.0,
            verified_transfer_score: 1.0,
            service_score: 1.0,
        };

        let dist = PayoutEngine::calculate_epoch_distribution(gross, infra, &[exit_node, mix_node]);

        assert_eq!(dist.net_distributable_revenue_atomic, 900_000);
        assert_eq!(dist.operator_pool_atomic, 450_000);
        assert_eq!(dist.protocol_treasury_atomic, 450_000);

        // Exit weighted score = 1.8, Mix weighted score = 1.0 -> total = 2.8
        // Exit share = 1.8 / 2.8 ≈ 64.2857%
        // Mix share = 1.0 / 2.8 ≈ 35.7143%
        assert_eq!(dist.relay_payouts.len(), 2);
        assert_eq!(dist.relay_payouts[0].payout_atomic + dist.relay_payouts[1].payout_atomic, 450_000);
        assert!(dist.relay_payouts[0].payout_atomic > dist.relay_payouts[1].payout_atomic);
    }
}
