//! P1 — fixed increment denomination. Single, uniform, network-wide.
//!
//! `PAYMENTS_IMPLEMENTATION_DECISION_MATRIX.md` §2: single denomination is
//! DECIDED structurally; the numeric value is FINANCE-gated (F-4-adjacent)
//! and NOT decided here. The constant below is a development/test
//! placeholder only and MUST NOT be treated as, or promoted to, a
//! production default.

/// An opaque unit count. This module makes no claim about what one unit is
/// worth in any currency — that mapping is Finance's (F-4), not Protocol's.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct Denomination(pub u64);

impl Denomination {
    /// DEVELOPMENT/TEST VALUE ONLY. Not F-4 approved. No production
    /// settlement path exists anywhere in this module tree to read it as
    /// a real monetary amount.
    pub const DEV_TEST_ONLY: Denomination = Denomination(1);
}

/// The single network-wide denomination in force for this prototype
/// instance. Deliberately has no per-client, per-tier, or per-Guard
/// variant — such a variant would recreate the tier-linkability defect
/// (C-1) that P1 exists to avoid.
pub fn network_denomination(cfg: &super::config::BPrimeConfig) -> Denomination {
    cfg.denomination
}
