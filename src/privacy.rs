//! Multi-Level Privacy Modes — the core policy layer for Zero Protocol.
//!
//! Every decision that differs between L1–L4 lives here:
//!   - How many hops to build
//!   - Whether mixing/batching is active
//!   - How much random delay to inject
//!   - Whether cover (dummy) traffic is sent
//!   - Which node role handles each hop position
//!
//! ┌───────┬──────────────────────┬──────────────────────────────────────────┬──────────┬─────────┐
//! │ Level │ Mode                 │ Route                                    │ Latency  │ Privacy │
//! ├───────┼──────────────────────┼──────────────────────────────────────────┼──────────┼─────────┤
//! │  L1   │ Direct encrypted     │ Client → Exit                            │ Very low │ Basic   │
//! │  L2   │ Onion Routing        │ Client → Guard → Relay → Exit            │ Low      │ Medium  │
//! │  L3   │ Selective Mixnet     │ Client → Guard → Mix → Mix → Exit        │ Medium   │ High    │
//! │  L4   │ Full Mixnet          │ Client → Mix → Mix → Mix → Exit          │ High     │ Maximum │
//! └───────┴──────────────────────┴──────────────────────────────────────────┴──────────┴─────────┘
use std::fmt;
use std::time::Duration;

use crate::path_selection::PathProfile;
use crate::traffic_shaping::RateLadderStep;

// ---------------------------------------------------------------------------
// PrivacyLevel
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrivacyLevel {
    /// L1 — Fast / Direct encrypted tunnel (2 hops: Guard -> Exit). No mixing.
    L1Direct = 1,
    /// L2 — Standard Onion Routing (3 hops: Guard -> Mix -> Exit, Default).
    L2MultiHop = 2,
    /// L3 — Selective Mixnet (4 hops: Guard -> Mix 1 -> Mix 2 -> Exit).
    L3SelectiveMix = 3,
    /// L4 — Full Mixnet / Maximum Anonymity (4 hops, Loop traffic, Sphinx).
    L4FullMix = 4,
}

impl PrivacyLevel {
    /// Canonical name aliases for L1 (Fast), L2 (Standard), L3 (Maximum).
    pub const L1_FAST: Self = Self::L1Direct;
    pub const L2_STANDARD: Self = Self::L2MultiHop;
    pub const L3_MAXIMUM: Self = Self::L3SelectiveMix;

    /// Parse from a CLI string ("1"/"l1"/"fast"/"direct" etc.)
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "1" | "l1" | "fast" | "direct" => Some(Self::L1Direct),
            "2" | "l2" | "standard" | "multihop" => Some(Self::L2MultiHop),
            "3" | "l3" | "selective" | "maximum" | "max" => Some(Self::L3SelectiveMix),
            "4" | "l4" | "full" => Some(Self::L4FullMix),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::L1Direct),
            2 => Some(Self::L2MultiHop),
            3 => Some(Self::L3SelectiveMix),
            4 => Some(Self::L4FullMix),
            _ => None,
        }
    }

    /// Map privacy level to Phase 5 PathProfile for circuit construction (§12 / ADR 0013).
    pub fn to_path_profile(self) -> PathProfile {
        match self {
            Self::L1Direct => PathProfile::L1LowLatency,
            Self::L2MultiHop => PathProfile::L2Standard,
            Self::L3SelectiveMix | Self::L4FullMix => PathProfile::L3HighPrivacy,
        }
    }

    /// Link-level constant-rate shaping ladder step (§12.3).
    /// All 3 profiles default to Step 1 (200 cells/s) for wire indistinguishability.
    pub fn rate_ladder_step(self) -> RateLadderStep {
        RateLadderStep::Step1_200
    }

    /// Loop traffic emission rate (packets per minute) (§12.4).
    pub fn loop_rate_per_min(self) -> u32 {
        match self {
            Self::L4FullMix | Self::L3SelectiveMix => 4,
            _ => 0,
        }
    }

    // -----------------------------------------------------------------------
    // Policy accessors — everything that changes per level
    // -----------------------------------------------------------------------

    /// Ordered list of node roles from client outward.
    /// The last role is always Exit; previous roles are intermediate hops.
    pub fn hop_roles(self) -> &'static [HopRole] {
        match self {
            Self::L1Direct => &[HopRole::Exit],
            Self::L2MultiHop => &[HopRole::Entry, HopRole::Relay, HopRole::Exit],
            Self::L3SelectiveMix => &[HopRole::Entry, HopRole::Relay, HopRole::Mix, HopRole::Exit],
            Self::L4FullMix => &[HopRole::Mix, HopRole::Mix, HopRole::Mix, HopRole::Exit],
        }
    }
    /// Total onion layers (one per hop).
    #[cfg(test)]
    pub fn onion_layers(self) -> usize {
        self.hop_roles().len()
    }

    /// Whether packet mixing/batching is active.
    pub fn mixing_enabled(self) -> bool {
        matches!(self, Self::L3SelectiveMix | Self::L4FullMix)
    }

    /// Maximum random delay a mix node may hold a packet.
    pub fn max_mix_delay(self) -> Duration {
        match self {
            Self::L1Direct => Duration::ZERO,
            Self::L2MultiHop => Duration::ZERO,
            Self::L3SelectiveMix => Duration::from_millis(50),
            Self::L4FullMix => Duration::from_millis(400),
        }
    }

    /// Lambda parameter for Poisson/exponential delay distribution.
    ///
    /// Exponential delay = -ln(U) / lambda  where U ~ Uniform(0,1)
    /// Mean delay = 1/lambda milliseconds.
    ///
    /// L3: mean ~40ms  (lambda = 1/40)
    /// L4: mean ~200ms (lambda = 1/200)
    ///
    /// Using exponential distribution instead of uniform gives the
    /// memoryless property — past hold time reveals nothing about
    /// future hold time — which is proven to resist timing correlation.
    pub fn lambda_ms(self) -> f64 {
        match self {
            Self::L1Direct => 0.0,              // no mixing
            Self::L2MultiHop => 0.0,            // no mixing
            Self::L3SelectiveMix => 1.0 / 20.0, // mean 20ms
            Self::L4FullMix => 1.0 / 200.0,     // mean 200ms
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
    /// L1/L2: 1 circuit  — single path, performance focused
    /// L3/L4: 3 circuits — different exit nodes, traffic split across paths
    ///
    /// Each new flow is assigned to the next circuit in round-robin order.
    /// Individual packets within a flow stay on the same circuit to avoid
    /// TCP reordering issues.
    pub fn circuit_count(self) -> usize {
        match self {
            Self::L1Direct => 1,
            Self::L2MultiHop => 1,
            Self::L3SelectiveMix => 3,
            Self::L4FullMix => 3,
        }
    }

    /// Transport obfuscation type for this privacy level.
    ///
    /// L1: Raw        — no obfuscation, maximum performance
    /// L2: Obfs4-Lite — random-noise XOR scrambling, hides protocol identity
    /// L3: TLS-Cover  — full TLS 1.3 mimic (RFC 8446); classified as HTTPS
    ///                  by all commodity DPI — the default level must have
    ///                  the strongest transport disguise
    /// L4: TLS-Cover  — same TLS 1.3 mimic as L3, combined with 200 ms
    ///                  Poisson delays and loop traffic for maximum anonymity
    pub fn transport_type(self) -> crate::transport::TransportType {
        match self {
            Self::L1Direct => crate::transport::TransportType::Raw,
            Self::L2MultiHop => crate::transport::TransportType::Obfs4Lite,
            Self::L3SelectiveMix => crate::transport::TransportType::TlsCover,
            Self::L4FullMix => crate::transport::TransportType::TlsCover,
        }
    }

    /// Whether this level generates loop traffic.
    ///
    /// Loop packets are full onion-routed packets that traverse the
    /// mixnet like real user flows and are dropped at the final hop.
    /// They create fake flows indistinguishable from real ones,
    /// defeating global passive adversary flow correlation attacks.
    ///
    /// Only enabled at L4 — the computational and bandwidth cost
    /// is significant and L3 users may not need this protection level.
    pub fn loop_traffic_enabled(self) -> bool {
        matches!(self, Self::L4FullMix)
    }

    /// Interval between loop packet emissions in milliseconds.
    /// L4: 200ms = 5 loop packets per second per node.
    pub fn loop_interval_ms(self) -> u64 {
        match self {
            Self::L4FullMix => 200,
            _ => 0,
        }
    }

    /// Whether this level should inject constant-rate cover traffic.
    /// Cover packets fill idle gaps so traffic volume stays constant.
    pub fn constant_cover_enabled(self) -> bool {
        matches!(self, Self::L3SelectiveMix | Self::L4FullMix)
    }

    /// Interval between cover packet injections in milliseconds.
    /// Set to mean mix delay so cover rate matches expected real rate.
    ///   L3: 40ms  (25 packets/sec)
    ///   L4: 200ms (5 packets/sec)
    pub fn cover_interval_ms(self) -> u64 {
        match self {
            Self::L3SelectiveMix => 40,
            Self::L4FullMix => 200,
            _ => 0,
        }
    }

    /// Minimum batch size before a mix node flushes.
    pub fn mix_batch_min(self) -> usize {
        match self {
            Self::L1Direct => 1,
            Self::L2MultiHop => 1,
            Self::L3SelectiveMix => 1,
            Self::L4FullMix => 1,
        }
    }

    /// Whether the client should send cover (dummy) traffic alongside real packets.
    pub fn cover_traffic(self) -> bool {
        matches!(self, Self::L4FullMix)
    }

    /// Number of cover packets to inject per real packet (0 = disabled).
    pub fn cover_ratio(self) -> usize {
        match self {
            Self::L4FullMix => 3,
            _ => 0,
        }
    }

    /// Whether probabilistic per-hop delays are applied at the *client* side
    /// (in addition to any mixing done by intermediate nodes).
    pub fn client_side_delay(self) -> bool {
        matches!(self, Self::L3SelectiveMix | Self::L4FullMix)
    }

    /// Maximum client-side random delay before sending (adds unpredictability
    /// against a local traffic observer even before the packet hits the network).
    pub fn max_client_delay(self) -> Duration {
        match self {
            Self::L3SelectiveMix => Duration::from_millis(20),
            Self::L4FullMix => Duration::from_millis(60),
            _ => Duration::ZERO,
        }
    }

    /// Human-readable summary of all policies for this level.
    pub fn describe(self) -> LevelDescription {
        LevelDescription {
            level: self,
            mode_name: self.mode_name(),
            route: self.route_str(),
            hops: self.hop_roles(),
            mixing: self.mixing_enabled(),
            max_mix_delay: self.max_mix_delay(),
            mix_batch_min: self.mix_batch_min(),
            cover_traffic: self.cover_traffic(),
            cover_ratio: self.cover_ratio(),
            client_delay: self.client_side_delay(),
            max_client_delay: self.max_client_delay(),
        }
    }

    fn mode_name(self) -> &'static str {
        match self {
            Self::L1Direct => "Direct Encrypted Tunnel",
            Self::L2MultiHop => "Onion Routing (3-hop)",
            Self::L3SelectiveMix => "Selective Mixnet",
            Self::L4FullMix => "Full Mixnet",
        }
    }

    fn route_str(self) -> &'static str {
        match self {
            Self::L1Direct => "Client → Exit",
            Self::L2MultiHop => "Client → Guard → Relay → Exit",
            Self::L3SelectiveMix => "Client → Entry → Relay → Mix → Exit",
            Self::L4FullMix => "Client → Mix → Mix → Mix → Exit",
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

/// The role a node plays at a specific position in the circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopRole {
    /// Knows the real client IP; strips it before forwarding.
    Entry,
    /// Knows only prev and next hop; blind to both client and destination.
    Relay,
    /// Batches, delays, and shuffles packets before forwarding.
    Mix,
    /// Knows the destination; delivers the decrypted payload.
    Exit,
}

impl fmt::Display for HopRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HopRole::Entry => write!(f, "Entry"),
            HopRole::Relay => write!(f, "Relay"),
            HopRole::Mix => write!(f, "Mix"),
            HopRole::Exit => write!(f, "Exit"),
        }
    }
}

// ---------------------------------------------------------------------------
// LevelDescription — a snapshot of all policy values for one level
// ---------------------------------------------------------------------------

pub struct LevelDescription {
    pub level: PrivacyLevel,
    pub mode_name: &'static str,
    pub route: &'static str,
    pub hops: &'static [HopRole],
    pub mixing: bool,
    pub max_mix_delay: Duration,
    pub mix_batch_min: usize,
    pub cover_traffic: bool,
    pub cover_ratio: usize,
    pub client_delay: bool,
    pub max_client_delay: Duration,
}

impl fmt::Display for LevelDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hops_str: Vec<String> = self.hops.iter().map(|h| h.to_string()).collect();

        writeln!(
            f,
            "┌─ Privacy Level {} ─────────────────────────────",
            self.level
        )?;
        writeln!(f, "│  Mode          : {}", self.mode_name)?;
        writeln!(f, "│  Route         : {}", self.route)?;
        writeln!(f, "│  Hop roles     : Client → {}", hops_str.join(" → "))?;
        writeln!(f, "│  Onion layers  : {}", self.hops.len())?;
        writeln!(
            f,
            "│  Mixing        : {}",
            if self.mixing { "ON" } else { "OFF" }
        )?;
        if self.mixing {
            writeln!(f, "│    Max delay   : {:?}", self.max_mix_delay)?;
            writeln!(f, "│    Batch min   : {} pkts", self.mix_batch_min)?;
        }
        let cover_on = self.cover_traffic || self.level.constant_cover_enabled();
        writeln!(
            f,
            "│  Cover traffic : {}",
            if cover_on { "ON" } else { "OFF" }
        )?;
        if self.cover_traffic {
            writeln!(f, "│    Ratio       : {} dummy per real", self.cover_ratio)?;
        }
        if self.level.constant_cover_enabled() {
            writeln!(
                f,
                "│    Node cover  : {}ms interval (constant rate)",
                self.level.cover_interval_ms()
            )?;
        }
        writeln!(
            f,
            "│  Transport     : {}",
            self.level.transport_type().name()
        )?;
        writeln!(
            f,
            "│  Loop traffic  : {}",
            if self.level.loop_traffic_enabled() {
                format!(
                    "ON ({}ms interval, L4 anti-correlation)",
                    self.level.loop_interval_ms()
                )
            } else {
                "OFF".to_string()
            }
        )?;
        writeln!(
            f,
            "│  Circuits      : {} (multipath)",
            self.level.circuit_count()
        )?;
        writeln!(
            f,
            "│  Client delay  : {}",
            if self.client_delay { "ON" } else { "OFF" }
        )?;
        if self.client_delay {
            writeln!(f, "│    Max delay   : {:?}", self.max_client_delay)?;
        }
        write!(f, "└────────────────────────────────────────────────")
    }
}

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
    /// Whether to inject constant-rate cover packets
    pub constant_cover: bool,
    /// Interval between cover injections (ms)
    pub cover_interval_ms: u64,
    /// Whether to generate loop traffic (L4 only)
    pub loop_traffic: bool,
    /// Interval between loop packet emissions (ms)
    pub loop_interval_ms: u64,
}

impl MixPolicy {
    pub fn for_level(level: PrivacyLevel) -> Self {
        Self {
            mixing_enabled: level.mixing_enabled(),
            max_delay: level.max_mix_delay(),
            batch_min: level.mix_batch_min(),
            lambda_ms: level.lambda_ms(),
            constant_cover: level.constant_cover_enabled(),
            cover_interval_ms: level.cover_interval_ms(),
            loop_traffic: level.loop_traffic_enabled(),
            loop_interval_ms: level.loop_interval_ms(),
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

#[derive(Debug, Clone)]
pub struct ClientPolicy {
    pub cover_traffic: bool,
    pub cover_ratio: usize,
    pub client_delay: bool,
    pub max_client_delay: Duration,
    pub rate_ladder_step: RateLadderStep,
    pub loop_rate_per_min: u32,
}

impl ClientPolicy {
    pub fn for_level(level: PrivacyLevel) -> Self {
        Self {
            cover_traffic: level.cover_traffic(),
            cover_ratio: level.cover_ratio(),
            client_delay: level.client_side_delay(),
            max_client_delay: level.max_client_delay(),
            rate_ladder_step: level.rate_ladder_step(),
            loop_rate_per_min: level.loop_rate_per_min(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_counts_match_spec() {
        assert_eq!(PrivacyLevel::L1Direct.hop_roles().len(), 1);
        assert_eq!(PrivacyLevel::L2MultiHop.hop_roles().len(), 3);
        assert_eq!(PrivacyLevel::L3SelectiveMix.hop_roles().len(), 4);
        assert_eq!(PrivacyLevel::L4FullMix.hop_roles().len(), 4);
    }

    #[test]
    fn mixing_flags_correct() {
        assert!(!PrivacyLevel::L1Direct.mixing_enabled());
        assert!(!PrivacyLevel::L2MultiHop.mixing_enabled());
        assert!(PrivacyLevel::L3SelectiveMix.mixing_enabled());
        assert!(PrivacyLevel::L4FullMix.mixing_enabled());
    }

    #[test]
    fn cover_traffic_only_l4() {
        assert!(!PrivacyLevel::L1Direct.cover_traffic());
        assert!(!PrivacyLevel::L2MultiHop.cover_traffic());
        assert!(!PrivacyLevel::L3SelectiveMix.cover_traffic());
        assert!(PrivacyLevel::L4FullMix.cover_traffic());
    }

    #[test]
    fn roundtrip_u8() {
        for v in 1u8..=4 {
            let level = PrivacyLevel::from_u8(v).unwrap();
            assert_eq!(level.as_u8(), v);
        }
    }

    #[test]
    fn from_str_aliases() {
        assert_eq!(PrivacyLevel::from_str("l1"), Some(PrivacyLevel::L1Direct));
        assert_eq!(
            PrivacyLevel::from_str("direct"),
            Some(PrivacyLevel::L1Direct)
        );
        assert_eq!(PrivacyLevel::from_str("4"), Some(PrivacyLevel::L4FullMix));
        assert_eq!(
            PrivacyLevel::from_str("full"),
            Some(PrivacyLevel::L4FullMix)
        );
        assert_eq!(PrivacyLevel::from_str("garbage"), None);
    }

    #[test]
    fn hop_roles_ordering() {
        // L1: single Exit
        let l1 = PrivacyLevel::L1Direct.hop_roles();
        assert_eq!(l1, &[HopRole::Exit]);

        // L2: Guard (Entry) → Relay → Exit  — proper 3-hop onion routing
        let l2 = PrivacyLevel::L2MultiHop.hop_roles();
        assert_eq!(l2.len(), 3, "L2 must have exactly 3 hops");
        assert_eq!(l2[0], HopRole::Entry, "L2 hop[0] must be Guard/Entry");
        assert_eq!(l2[1], HopRole::Relay, "L2 hop[1] must be Relay");
        assert_eq!(l2[2], HopRole::Exit, "L2 hop[2] must be Exit");
        assert!(!l2.contains(&HopRole::Mix), "L2 must not contain a Mix hop");

        // L3: Entry → Relay → Mix → Exit
        let l3 = PrivacyLevel::L3SelectiveMix.hop_roles();
        assert_eq!(l3[0], HopRole::Entry);
        assert_eq!(l3[1], HopRole::Relay);
        assert_eq!(l3[2], HopRole::Mix);
        assert_eq!(l3[3], HopRole::Exit);

        // L4: Mix × 3 → Exit
        let l4 = PrivacyLevel::L4FullMix.hop_roles();
        assert_eq!(l4[0], HopRole::Mix);
        assert_eq!(l4[1], HopRole::Mix);
        assert_eq!(l4[2], HopRole::Mix);
        assert_eq!(l4[3], HopRole::Exit);
    }

    #[test]
    fn last_hop_always_exit() {
        for level in [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
            PrivacyLevel::L4FullMix,
        ] {
            let roles = level.hop_roles();
            assert_eq!(
                *roles.last().unwrap(),
                HopRole::Exit,
                "{} last hop must be Exit",
                level
            );
        }
    }

    #[test]
    fn onion_layers_match_hop_count() {
        for level in [
            PrivacyLevel::L1Direct,
            PrivacyLevel::L2MultiHop,
            PrivacyLevel::L3SelectiveMix,
            PrivacyLevel::L4FullMix,
        ] {
            assert_eq!(
                level.onion_layers(),
                level.hop_roles().len(),
                "onion_layers() must equal hop_roles().len() for {}",
                level
            );
        }
    }

    #[test]
    fn mixing_enabled_only_l3_l4() {
        assert!(!PrivacyLevel::L1Direct.mixing_enabled(), "L1 must NOT mix");
        assert!(
            !PrivacyLevel::L2MultiHop.mixing_enabled(),
            "L2 must NOT mix"
        );
        assert!(PrivacyLevel::L3SelectiveMix.mixing_enabled(), "L3 MUST mix");
        assert!(PrivacyLevel::L4FullMix.mixing_enabled(), "L4 MUST mix");
    }

    #[test]
    fn cover_traffic_only_l4_client_side() {
        // cover_traffic() is the client cover flag (L4 only)
        assert!(!PrivacyLevel::L1Direct.cover_traffic());
        assert!(!PrivacyLevel::L2MultiHop.cover_traffic());
        assert!(!PrivacyLevel::L3SelectiveMix.cover_traffic());
        assert!(PrivacyLevel::L4FullMix.cover_traffic());
    }

    #[test]
    fn constant_cover_l3_and_l4() {
        // Node-level constant cover is on for L3 and L4
        assert!(!PrivacyLevel::L1Direct.constant_cover_enabled());
        assert!(!PrivacyLevel::L2MultiHop.constant_cover_enabled());
        assert!(PrivacyLevel::L3SelectiveMix.constant_cover_enabled());
        assert!(PrivacyLevel::L4FullMix.constant_cover_enabled());
    }

    #[test]
    fn loop_traffic_only_l4() {
        assert!(!PrivacyLevel::L1Direct.loop_traffic_enabled());
        assert!(!PrivacyLevel::L2MultiHop.loop_traffic_enabled());
        assert!(!PrivacyLevel::L3SelectiveMix.loop_traffic_enabled());
        assert!(PrivacyLevel::L4FullMix.loop_traffic_enabled());
    }

    #[test]
    fn circuit_counts() {
        assert_eq!(PrivacyLevel::L1Direct.circuit_count(), 1);
        assert_eq!(PrivacyLevel::L2MultiHop.circuit_count(), 1);
        assert_eq!(PrivacyLevel::L3SelectiveMix.circuit_count(), 3);
        assert_eq!(PrivacyLevel::L4FullMix.circuit_count(), 3);
    }

    #[test]
    fn cover_ratio_only_l4() {
        assert_eq!(PrivacyLevel::L1Direct.cover_ratio(), 0);
        assert_eq!(PrivacyLevel::L2MultiHop.cover_ratio(), 0);
        assert_eq!(PrivacyLevel::L3SelectiveMix.cover_ratio(), 0);
        assert!(
            PrivacyLevel::L4FullMix.cover_ratio() > 0,
            "L4 must have a non-zero cover ratio"
        );
    }

    #[test]
    fn mix_delay_increases_with_level() {
        let d1 = PrivacyLevel::L1Direct.max_mix_delay();
        let d2 = PrivacyLevel::L2MultiHop.max_mix_delay();
        let d3 = PrivacyLevel::L3SelectiveMix.max_mix_delay();
        let d4 = PrivacyLevel::L4FullMix.max_mix_delay();
        assert_eq!(d1, Duration::ZERO, "L1 delay must be zero");
        assert_eq!(d2, Duration::ZERO, "L2 delay must be zero");
        assert!(d3 > Duration::ZERO, "L3 delay must be positive");
        assert!(d4 > d3, "L4 delay must exceed L3");
    }

    #[test]
    fn lambda_zero_when_no_mixing() {
        assert_eq!(PrivacyLevel::L1Direct.lambda_ms(), 0.0);
        assert_eq!(PrivacyLevel::L2MultiHop.lambda_ms(), 0.0);
        assert!(PrivacyLevel::L3SelectiveMix.lambda_ms() > 0.0);
        assert!(PrivacyLevel::L4FullMix.lambda_ms() > 0.0);
    }

    #[test]
    fn mean_delay_matches_lambda() {
        for level in [PrivacyLevel::L3SelectiveMix, PrivacyLevel::L4FullMix] {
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
    }

    #[test]
    fn client_side_delay_l3_l4_only() {
        assert!(!PrivacyLevel::L1Direct.client_side_delay());
        assert!(!PrivacyLevel::L2MultiHop.client_side_delay());
        assert!(PrivacyLevel::L3SelectiveMix.client_side_delay());
        assert!(PrivacyLevel::L4FullMix.client_side_delay());
    }

    #[test]
    fn transport_types_per_level() {
        use crate::transport::TransportType;
        assert_eq!(PrivacyLevel::L1Direct.transport_type(), TransportType::Raw);
        assert_eq!(
            PrivacyLevel::L2MultiHop.transport_type(),
            TransportType::Obfs4Lite
        );
        assert_eq!(
            PrivacyLevel::L3SelectiveMix.transport_type(),
            TransportType::TlsCover
        );
        assert_eq!(
            PrivacyLevel::L4FullMix.transport_type(),
            TransportType::TlsCover
        );
    }

    #[test]
    fn mix_policy_reflects_level() {
        let p1 = MixPolicy::for_level(PrivacyLevel::L1Direct);
        assert!(!p1.mixing_enabled);
        assert_eq!(PrivacyLevel::L1Direct.circuit_count(), 1);
        assert!(!p1.loop_traffic);

        let p4 = MixPolicy::for_level(PrivacyLevel::L4FullMix);
        assert!(p4.mixing_enabled);
        assert_eq!(PrivacyLevel::L4FullMix.circuit_count(), 3);
        assert!(p4.loop_traffic);
        assert!(p4.lambda_ms > 0.0);
        assert!(p4.constant_cover);
    }

    #[test]
    fn client_policy_reflects_level() {
        let c1 = ClientPolicy::for_level(PrivacyLevel::L1Direct);
        assert!(!c1.cover_traffic);
        assert!(!c1.client_delay);

        let c4 = ClientPolicy::for_level(PrivacyLevel::L4FullMix);
        assert!(c4.cover_traffic);
        assert!(c4.cover_ratio > 0);
        assert!(c4.client_delay);
        assert!(c4.max_client_delay > Duration::ZERO);
    }

    #[test]
    fn display_contains_level_number() {
        let s = format!("{}", PrivacyLevel::L3SelectiveMix);
        assert!(s.contains("L3"), "Display must contain level number");
    }
}
