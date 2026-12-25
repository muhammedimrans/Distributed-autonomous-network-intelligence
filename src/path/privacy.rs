//! Multi-Level Privacy Modes — the core policy layer for Zero Protocol.
//!
//! Every decision that differs between L1–L3 lives here:
//!   - How many hops to build
//!   - Whether mixing/batching is active
//!   - How much random delay to inject
//!   - Which node role handles each hop position
//!
//! ┌───────┬──────────────────────┬──────────────────────────────────────────┬──────────┬─────────┐
//! │ Level │ Mode                 │ Route                                    │ Latency  │ Privacy │
//! ├───────┼──────────────────────┼──────────────────────────────────────────┼──────────┼─────────┤
//! │  L1   │ Direct encrypted     │ Client → Exit                            │ Very low │ Basic   │
//! │  L2   │ Onion Routing        │ Client → Guard → Relay → Exit            │ Low      │ Medium  │
//! │  L3   │ Selective Mixnet     │ Client → Guard → Mix → Mix → Exit        │ Medium   │ High    │
//! └───────┴──────────────────────┴──────────────────────────────────────────┴──────────┴─────────┘
use std::fmt;
use std::time::Duration;

// ---------------------------------------------------------------------------
// PrivacyLevel
// ---------------------------------------------------------------------------

/// `Serialize`/`Deserialize` are derived only for the B′ payments
/// prototype's durable-persistence use (`payments_bprime::persistence`,
/// feature-gated) — purely additive.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum PrivacyLevel {
    /// L1 — Fast / Direct encrypted tunnel (2 hops: Guard -> Exit). No mixing.
    L1Direct = 1,
    /// L2 — Standard Onion Routing (3 hops: Guard -> Mix -> Exit, Default).
    L2MultiHop = 2,
    /// L3 — Selective Mixnet (4 hops: Guard -> Mix 1 -> Mix 2 -> Exit).
    L3SelectiveMix = 3,
}

impl PrivacyLevel {
    /// Parse from a CLI string ("1"/"l1"/"fast"/"direct" etc.)
    pub fn parse_level(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "1" | "l1" | "fast" | "direct" => Some(Self::L1Direct),
            "2" | "l2" | "standard" | "multihop" => Some(Self::L2MultiHop),
            "3" | "l3" | "selective" | "maximum" | "max" => Some(Self::L3SelectiveMix),
            _ => None,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::L1Direct),
            2 => Some(Self::L2MultiHop),
            3 => Some(Self::L3SelectiveMix),
            _ => None,
        }
    }

    // -----------------------------------------------------------------------
    // Policy accessors — everything that changes per level
    // -----------------------------------------------------------------------

    /// Whether packet mixing/batching is active.
    pub fn mixing_enabled(self) -> bool {
        matches!(self, Self::L3SelectiveMix)
    }

    /// Maximum random delay a mix node may hold a packet.
    pub fn max_mix_delay(self) -> Duration {
        match self {
            Self::L1Direct => Duration::ZERO,
            Self::L2MultiHop => Duration::ZERO,
            Self::L3SelectiveMix => Duration::from_millis(50),
        }
    }

    /// Lambda parameter for Poisson/exponential delay distribution.
    ///
    /// Exponential delay = -ln(U) / lambda  where U ~ Uniform(0,1)
    /// Mean delay = 1/lambda milliseconds.
    ///
    /// L3: mean ~40ms  (lambda = 1/40)
    ///
    /// Using exponential distribution instead of uniform gives the
    /// memoryless property — past hold time reveals nothing about
    /// future hold time — which is proven to resist timing correlation.
    pub fn lambda_ms(self) -> f64 {
        match self {
            Self::L1Direct => 0.0,              // no mixing
            Self::L2MultiHop => 0.0,            // no mixing
            Self::L3SelectiveMix => 1.0 / 20.0, // mean 20ms
        }
    }

    /// Mean delay in ms (1/lambda). Used by tests and node logging via MixPolicy.
    #[cfg(test)]
    pub fn mean_mix_delay_ms(self) -> f64 {
        let l = self.lambda_ms();
        if l == 0.0 {
            0.0
        } else {
            1.0 / l
        }
    }

    /// Number of parallel circuits to build for multipath routing.
    ///
    /// L1/L2: 1 circuit — single path, performance focused
    /// L3:    3 circuits — different exit nodes, traffic split across paths
    ///
    /// Each new flow is assigned to the next circuit in round-robin order.
    /// Individual packets within a flow stay on the same circuit to avoid
    /// TCP reordering issues.
    pub fn circuit_count(self) -> usize {
        match self {
            Self::L1Direct => 1,
            Self::L2MultiHop => 1,
            Self::L3SelectiveMix => 3,
        }
    }

    /// Minimum batch size before a mix node flushes.
    pub fn mix_batch_min(self) -> usize {
        match self {
            Self::L1Direct => 1,
            Self::L2MultiHop => 1,
            Self::L3SelectiveMix => 1,
        }
    }

    fn mode_name(self) -> &'static str {
        match self {
            Self::L1Direct => "Direct Encrypted Tunnel",
            Self::L2MultiHop => "Onion Routing (3-hop)",
            Self::L3SelectiveMix => "Selective Mixnet",
        }
    }
}

impl fmt::Display for PrivacyLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "L{} ({})", *self as u8, self.mode_name())
    }
}

// ---------------------------------------------------------------------------
// HopRole — what each node in the path does
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// LevelDescription — a snapshot of all policy values for one level
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// MixPolicy — runtime parameters passed to node loop
// ---------------------------------------------------------------------------

/// Extracted from PrivacyLevel and handed to a node at startup so the node
/// loop doesn't need to import PrivacyLevel itself.
#[derive(Debug, Clone)]
pub struct MixPolicy {
    pub mixing_enabled: bool,
    pub max_delay: Duration,
    pub batch_min: usize,
    /// Lambda for exponential delay distribution (0.0 = no mixing)
    pub lambda_ms: f64,
}

impl MixPolicy {
    /// Mixing belongs to the role, not to a start-up option: a mix always
    /// mixes, and no other relay does. A relay cannot tell which level a
    /// circuit was built for, and must not be able to.
    pub fn for_role(node_type: &str) -> Self {
        Self::for_level(match node_type {
            "mix" => PrivacyLevel::L3SelectiveMix,
            _ => PrivacyLevel::L2MultiHop,
        })
    }

    fn for_level(level: PrivacyLevel) -> Self {
        Self {
            mixing_enabled: level.mixing_enabled(),
            max_delay: level.max_mix_delay(),
            batch_min: level.mix_batch_min(),
            lambda_ms: level.lambda_ms(),
        }
    }

    /// Mean delay in ms for logging (0.0 if mixing disabled).
    pub fn mean_mix_delay_ms(&self) -> f64 {
        if self.lambda_ms == 0.0 {
            0.0
        } else {
            1.0 / self.lambda_ms
        }
    }
}

// ---------------------------------------------------------------------------
// ClientPolicy — runtime parameters for the client send loop
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mix_always_mixes_and_nothing_else_does() {
        assert!(MixPolicy::for_role("mix").mixing_enabled);
        assert!(MixPolicy::for_role("mix").lambda_ms > 0.0);
        for role in ["guard", "exit"] {
            assert!(!MixPolicy::for_role(role).mixing_enabled);
        }
    }

    #[test]
    fn mixing_flags_correct() {
        assert!(!PrivacyLevel::L1Direct.mixing_enabled());
        assert!(!PrivacyLevel::L2MultiHop.mixing_enabled());
        assert!(PrivacyLevel::L3SelectiveMix.mixing_enabled());
    }

    #[test]
    fn from_str_aliases() {
        assert_eq!(
            PrivacyLevel::parse_level("l1"),
            Some(PrivacyLevel::L1Direct)
        );
        assert_eq!(
            PrivacyLevel::parse_level("direct"),
            Some(PrivacyLevel::L1Direct)
        );
        assert_eq!(PrivacyLevel::parse_level("garbage"), None);
    }

    /// C3-1: L4 (ADR 0014 "Dead Code & Migration" — `L4FullMix` removed) must no
    /// longer be selectable through any of its old string or numeric spellings.
    /// `from_str`/`from_u8` returning `None` is the existing, already-shipped,
    /// safe-failure contract (see `main.rs::parse_level`,
    /// `client.rs`/`vpn.rs`'s `.unwrap_or(PrivacyLevel::L2MultiHop)`,
    /// `daemon.rs`'s `.unwrap_or(PrivacyLevel::L3SelectiveMix)` /
    /// `.ok_or_else(...)?` — none of which were changed by this removal).
    #[test]
    fn l4_cannot_be_selected() {
        assert_eq!(PrivacyLevel::parse_level("4"), None);
        assert_eq!(PrivacyLevel::parse_level("l4"), None);
        assert_eq!(PrivacyLevel::parse_level("full"), None);
        assert_eq!(PrivacyLevel::from_u8(4), None);
    }

    #[test]
    fn mixing_enabled_only_l3() {
        assert!(!PrivacyLevel::L1Direct.mixing_enabled(), "L1 must NOT mix");
        assert!(
            !PrivacyLevel::L2MultiHop.mixing_enabled(),
            "L2 must NOT mix"
        );
        assert!(PrivacyLevel::L3SelectiveMix.mixing_enabled(), "L3 MUST mix");
    }

    #[test]
    fn circuit_counts() {
        assert_eq!(PrivacyLevel::L1Direct.circuit_count(), 1);
        assert_eq!(PrivacyLevel::L2MultiHop.circuit_count(), 1);
        assert_eq!(PrivacyLevel::L3SelectiveMix.circuit_count(), 3);
    }

    #[test]
    fn mix_delay_zero_for_l1_l2_positive_for_l3() {
        let d1 = PrivacyLevel::L1Direct.max_mix_delay();
        let d2 = PrivacyLevel::L2MultiHop.max_mix_delay();
        let d3 = PrivacyLevel::L3SelectiveMix.max_mix_delay();
        assert_eq!(d1, Duration::ZERO, "L1 delay must be zero");
        assert_eq!(d2, Duration::ZERO, "L2 delay must be zero");
        assert!(d3 > Duration::ZERO, "L3 delay must be positive");
    }

    #[test]
    fn lambda_zero_when_no_mixing() {
        assert_eq!(PrivacyLevel::L1Direct.lambda_ms(), 0.0);
        assert_eq!(PrivacyLevel::L2MultiHop.lambda_ms(), 0.0);
        assert!(PrivacyLevel::L3SelectiveMix.lambda_ms() > 0.0);
    }

    #[test]
    fn mean_delay_matches_lambda() {
        let level = PrivacyLevel::L3SelectiveMix;
        let lambda = level.lambda_ms();
        let mean = level.mean_mix_delay_ms();
        let expected = 1.0 / lambda;
        assert!(
            (mean - expected).abs() < 0.0001,
            "{}: mean_mix_delay_ms {:.4} != 1/lambda {:.4}",
            level,
            mean,
            expected
        );
    }

    #[test]
    fn display_contains_level_number() {
        let s = format!("{}", PrivacyLevel::L3SelectiveMix);
        assert!(s.contains("L3"), "Display must contain level number");
    }
}
