/// Comprehensive unit tests for Zero Protocol security levels.
///
/// Covers per-level policy (hop counts, delays, cover traffic, STUN gating)
/// and verifies that L1/L2 do not execute the slow code paths intended only
/// for L3 (STUN, DHT bootstrap, Poisson mixing, cover traffic).
///
/// C3-1: `L4FullMix` was retired per ADR 0014 ("Dead Code & Migration" —
/// v3.0 architecture mandates exactly L1/L2/L3, `document/decisions/
/// 0014-phase-6-privacy-profiles-and-traffic-shaping.md:96`) and
/// `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md`'s finding that no
/// downstream code depends on it. Tests that existed solely to validate
/// removed L4 behavior were removed rather than adapted.
#[cfg(test)]
mod tests {
    use crate::privacy::PrivacyLevel;
    use std::time::Duration;

    // ── Hop counts ─────────────────────────────────────────────────────────────

    /// L1 is Guard → Exit: two hops, two onion layers. It was one hop on the
    /// classical plane, whose direct-to-exit path is deleted (P3-4/P3-5);
    /// V3's `PathProfile::L1LowLatency` builds two.
    #[test]
    fn l1_has_two_hops() {
        assert_eq!(PrivacyLevel::L1Direct.onion_layers(), 2);
    }

    #[test]
    fn l2_has_three_hops() {
        assert_eq!(PrivacyLevel::L2MultiHop.onion_layers(), 3);
    }

    #[test]
    fn l3_has_four_hops() {
        assert_eq!(PrivacyLevel::L3SelectiveMix.onion_layers(), 4);
    }

    // ── Circuit counts ──────────────────────────────────────────────────────────

    #[test]
    fn l1_single_circuit() {
        assert_eq!(PrivacyLevel::L1Direct.circuit_count(), 1);
    }

    #[test]
    fn l2_single_circuit() {
        assert_eq!(PrivacyLevel::L2MultiHop.circuit_count(), 1);
    }

    #[test]
    fn l3_three_circuits() {
        assert_eq!(PrivacyLevel::L3SelectiveMix.circuit_count(), 3);
    }

    // ── Mixing disabled for L1/L2 ───────────────────────────────────────────────

    #[test]
    fn l1_no_mixing() {
        assert!(!PrivacyLevel::L1Direct.mixing_enabled());
    }

    #[test]
    fn l2_no_mixing() {
        assert!(!PrivacyLevel::L2MultiHop.mixing_enabled());
    }

    #[test]
    fn l3_mixing_enabled() {
        assert!(PrivacyLevel::L3SelectiveMix.mixing_enabled());
    }

    // ── Zero delays for L1/L2 ──────────────────────────────────────────────────

    #[test]
    fn l1_zero_mix_delay() {
        assert_eq!(PrivacyLevel::L1Direct.max_mix_delay(), Duration::ZERO);
    }

    #[test]
    fn l2_zero_mix_delay() {
        assert_eq!(PrivacyLevel::L2MultiHop.max_mix_delay(), Duration::ZERO);
    }

    #[test]
    fn l1_zero_lambda() {
        assert_eq!(PrivacyLevel::L1Direct.lambda_ms(), 0.0);
    }

    #[test]
    fn l2_zero_lambda() {
        assert_eq!(PrivacyLevel::L2MultiHop.lambda_ms(), 0.0);
    }

    #[test]
    fn l3_nonzero_lambda() {
        assert!(PrivacyLevel::L3SelectiveMix.lambda_ms() > 0.0);
    }

    #[test]
    fn l1_no_client_delay() {
        assert!(!PrivacyLevel::L1Direct.client_side_delay());
        assert_eq!(PrivacyLevel::L1Direct.max_client_delay(), Duration::ZERO);
    }

    #[test]
    fn l2_no_client_delay() {
        assert!(!PrivacyLevel::L2MultiHop.client_side_delay());
        assert_eq!(PrivacyLevel::L2MultiHop.max_client_delay(), Duration::ZERO);
    }

    #[test]
    fn l3_has_client_delay() {
        assert!(PrivacyLevel::L3SelectiveMix.client_side_delay());
        assert!(PrivacyLevel::L3SelectiveMix.max_client_delay() > Duration::ZERO);
    }

    // ── Cover traffic disabled for L1/L2 ───────────────────────────────────────

    #[test]
    fn l1_no_cover_traffic() {
        assert!(!PrivacyLevel::L1Direct.constant_cover_enabled());
        assert_eq!(PrivacyLevel::L1Direct.cover_interval_ms(), 0);
    }

    #[test]
    fn l2_no_cover_traffic() {
        assert!(!PrivacyLevel::L2MultiHop.constant_cover_enabled());
        assert_eq!(PrivacyLevel::L2MultiHop.cover_interval_ms(), 0);
    }

    #[test]
    fn l3_cover_traffic_enabled() {
        assert!(PrivacyLevel::L3SelectiveMix.constant_cover_enabled());
        assert!(PrivacyLevel::L3SelectiveMix.cover_interval_ms() > 0);
    }

    // ── STUN gating: only L3 needs STUN ───────────────────────────────────────
    //
    // The gating itself is unchanged and still live; only its reason has
    // moved on. It used to be that L3's Sphinx payloads embedded the
    // client's public return address. Sphinx and that return address are
    // both gone (P3-7, P3-10) — a V3 exit never replies to the client
    // directly, every backward cell comes up the circuit. What L3 still
    // needs the STUN/NAT-punch pass for is the NAT mapping it opens toward
    // the Guard (`build_one_circuit_v3_over`'s `needs_stun` arm), which is
    // what this test's gating guards.

    #[test]
    fn l1_does_not_need_stun() {
        let level_u8 = PrivacyLevel::L1Direct.as_u8();
        let needs_stun = level_u8 >= 3;
        assert!(
            !needs_stun,
            "L1 must not run STUN — would add up to 3.5s latency"
        );
    }

    #[test]
    fn l2_does_not_need_stun() {
        let level_u8 = PrivacyLevel::L2MultiHop.as_u8();
        let needs_stun = level_u8 >= 3;
        assert!(
            !needs_stun,
            "L2 must not run STUN — would add up to 3.5s latency"
        );
    }

    #[test]
    fn l3_needs_stun() {
        let level_u8 = PrivacyLevel::L3SelectiveMix.as_u8();
        let needs_stun = level_u8 >= 3;
        assert!(
            needs_stun,
            "L3 opens a NAT mapping toward the Guard — needs the STUN punch"
        );
    }

    // ── DHT bootstrap gating: only L3 uses DHT ────────────────────────────────
    //
    // L1/L2 connect directly to seed nodes. DHT bootstrap adds 200ms initial
    // sleep + up to 900ms of retry delays. This test verifies the gating
    // logic used in start_vpn.

    #[test]
    fn l1_skips_dht_bootstrap() {
        let level_u8 = PrivacyLevel::L1Direct.as_u8();
        let runs_dht = level_u8 >= 3;
        assert!(
            !runs_dht,
            "L1 must skip DHT bootstrap — adds ~1.1s overhead"
        );
    }

    #[test]
    fn l2_skips_dht_bootstrap() {
        let level_u8 = PrivacyLevel::L2MultiHop.as_u8();
        let runs_dht = level_u8 >= 3;
        assert!(
            !runs_dht,
            "L2 must skip DHT bootstrap — adds ~1.1s overhead"
        );
    }

    #[test]
    fn l3_runs_dht_bootstrap() {
        let level_u8 = PrivacyLevel::L3SelectiveMix.as_u8();
        let runs_dht = level_u8 >= 3;
        assert!(runs_dht, "L3 uses DHT for mix node discovery");
    }

    // ── Connect time budget: upper-bound on serialised per-hop work ────────────
    //
    // These tests verify that no per-hop fixed delays are configured for
    // L1/L2 that would blow the connect-time budget:
    //   L1: <2000ms total, 1 hop
    //   L2: <3000ms total, 3 hops
    //
    // The only sources of fixed delay in build_one_circuit are:
    //   - STUN retries (gated on needs_stun — already tested above)
    //   - 50ms post-STUN sleep (also gated on needs_stun)
    // So for L1/L2 the per-hop overhead is just the 5s handshake deadline
    // (not a fixed delay — it only fires on failure).

    #[test]
    fn l1_connect_budget_not_blown_by_policy_delays() {
        let level = PrivacyLevel::L1Direct;
        // All fixed policy delays that would apply at connect time
        let mixing_delay_ms = if level.client_side_delay() {
            level.max_client_delay().as_millis()
        } else {
            0
        };
        let cover_interval = level.cover_interval_ms();
        let hops = level.onion_layers() as u128;

        // Budget: 2000ms for L1
        let worst_case_ms = hops * mixing_delay_ms + cover_interval as u128;
        assert!(
            worst_case_ms < 2000,
            "L1 policy delays {} ms exceed 2000ms budget",
            worst_case_ms
        );
    }

    #[test]
    fn l2_connect_budget_not_blown_by_policy_delays() {
        let level = PrivacyLevel::L2MultiHop;
        let mixing_delay_ms = if level.client_side_delay() {
            level.max_client_delay().as_millis()
        } else {
            0
        };
        let cover_interval = level.cover_interval_ms();
        let hops = level.onion_layers() as u128;

        // Budget: 3000ms for L2
        let worst_case_ms = hops * mixing_delay_ms + cover_interval as u128;
        assert!(
            worst_case_ms < 3000,
            "L2 policy delays {} ms exceed 3000ms budget",
            worst_case_ms
        );
    }

    // ── Transport type per level ───────────────────────────────────────────────

    #[test]
    fn l1_uses_raw_transport() {
        assert_eq!(
            PrivacyLevel::L1Direct.transport_type(),
            crate::transport::TransportType::Raw
        );
    }

    #[test]
    fn l2_uses_obfs4_lite() {
        assert_eq!(
            PrivacyLevel::L2MultiHop.transport_type(),
            crate::transport::TransportType::Obfs4Lite
        );
    }

    #[test]
    fn l3_uses_tls_cover() {
        assert_eq!(
            PrivacyLevel::L3SelectiveMix.transport_type(),
            crate::transport::TransportType::TlsCover
        );
    }

    // ── Ordering sanity: higher levels are strictly stronger ───────────────────

    #[test]
    fn level_ordering_correct() {
        assert!(PrivacyLevel::L1Direct < PrivacyLevel::L2MultiHop);
        assert!(PrivacyLevel::L2MultiHop < PrivacyLevel::L3SelectiveMix);
    }

    // ── from_u8 / from_str round-trips ────────────────────────────────────────

    #[test]
    fn from_u8_roundtrip() {
        for &(n, level) in &[
            (1u8, PrivacyLevel::L1Direct),
            (2, PrivacyLevel::L2MultiHop),
            (3, PrivacyLevel::L3SelectiveMix),
        ] {
            assert_eq!(PrivacyLevel::from_u8(n), Some(level));
            assert_eq!(level.as_u8(), n);
        }
        assert_eq!(PrivacyLevel::from_u8(0), None);
        assert_eq!(PrivacyLevel::from_u8(5), None);
    }

    /// C3-1: level 4 (formerly `L4FullMix`) is no longer a selectable value —
    /// `from_u8(4)` must fail exactly like any other unrecognized level, not
    /// be special-cased.
    #[test]
    fn from_u8_four_no_longer_selectable() {
        assert_eq!(PrivacyLevel::from_u8(4), None);
    }

    #[test]
    fn from_str_parses_all_aliases() {
        assert_eq!(PrivacyLevel::parse_level("1"), Some(PrivacyLevel::L1Direct));
        assert_eq!(
            PrivacyLevel::parse_level("l1"),
            Some(PrivacyLevel::L1Direct)
        );
        assert_eq!(
            PrivacyLevel::parse_level("direct"),
            Some(PrivacyLevel::L1Direct)
        );
        assert_eq!(
            PrivacyLevel::parse_level("2"),
            Some(PrivacyLevel::L2MultiHop)
        );
        assert_eq!(
            PrivacyLevel::parse_level("l2"),
            Some(PrivacyLevel::L2MultiHop)
        );
        assert_eq!(
            PrivacyLevel::parse_level("3"),
            Some(PrivacyLevel::L3SelectiveMix)
        );
        assert_eq!(
            PrivacyLevel::parse_level("l3"),
            Some(PrivacyLevel::L3SelectiveMix)
        );
        assert_eq!(PrivacyLevel::parse_level("bad"), None);
    }

    /// C3-1: none of L4's old string spellings resolve anymore.
    #[test]
    fn from_str_four_no_longer_selectable() {
        assert_eq!(PrivacyLevel::parse_level("4"), None);
        assert_eq!(PrivacyLevel::parse_level("l4"), None);
        assert_eq!(PrivacyLevel::parse_level("full"), None);
    }

    // ── L3 Poisson parameters match spec ──────────────────────────────────────

    #[test]
    fn l3_mean_mix_delay_is_20ms() {
        // Spec: λ = 1/20ms → mean = 20ms
        let mean = PrivacyLevel::L3SelectiveMix.mean_mix_delay_ms();
        assert!(
            (mean - 20.0).abs() < 0.001,
            "L3 mean mix delay should be 20ms, got {}",
            mean
        );
    }
}
