//! Phase 6: Privacy Profiles, Traffic Shaping, and Link-Level Padding Test Suite (ADR 0014 / Architecture §12).

use std::time::{Duration, Instant};
use zero_protocol::path_selection::PathProfile;
use zero_protocol::privacy::PrivacyLevel;
use zero_protocol::traffic_shaping::{
    ChaffGenerator, LinkShaper, LoopScheduler, PoissonDelay, RateLadderStep, ShapedSlot,
    MIN_RATE_STEP_HOLD_SECS,
};
use zero_protocol::wire_cell::CELL_TOTAL_LEN;

#[test]
fn test_rate_ladder_specification() {
    // Step 0: 50 cells/s -> 20ms slot interval
    let s0 = RateLadderStep::Step0_50;
    assert_eq!(s0.cells_per_sec(), 50);
    assert_eq!(s0.slot_interval(), Duration::from_millis(20));
    assert!((s0.nominal_mbps() - 0.528).abs() < 0.001);

    // Step 1: 200 cells/s -> 5ms slot interval (Default)
    let s1 = RateLadderStep::Step1_200;
    assert_eq!(s1.cells_per_sec(), 200);
    assert_eq!(s1.slot_interval(), Duration::from_millis(5));
    assert!((s1.nominal_mbps() - 2.112).abs() < 0.001);

    // Step 2: 800 cells/s -> 1.25ms slot interval
    let s2 = RateLadderStep::Step2_800;
    assert_eq!(s2.cells_per_sec(), 800);
    assert_eq!(s2.slot_interval(), Duration::from_micros(1250));
    assert!((s2.nominal_mbps() - 8.448).abs() < 0.001);

    // Step 3: 3200 cells/s -> 312.5µs slot interval
    let s3 = RateLadderStep::Step3_3200;
    assert_eq!(s3.cells_per_sec(), 3200);
    assert_eq!(s3.slot_interval(), Duration::from_nanos(312500));
    assert!((s3.nominal_mbps() - 33.792).abs() < 0.001);
}

#[test]
fn test_min_hold_time_rate_ladder_transitions() {
    let t0 = Instant::now();
    let mut shaper = LinkShaper::new(RateLadderStep::Step1_200, t0);

    // Transition after 10s -> FAIL
    assert!(shaper
        .try_step_transition(RateLadderStep::Step2_800, t0 + Duration::from_secs(10))
        .is_err());
    assert_eq!(shaper.current_step(), RateLadderStep::Step1_200);

    // Transition after 59s -> FAIL
    assert!(shaper
        .try_step_transition(RateLadderStep::Step2_800, t0 + Duration::from_secs(59))
        .is_err());

    // Transition at exactly 60s -> SUCCESS
    assert!(shaper
        .try_step_transition(
            RateLadderStep::Step2_800,
            t0 + Duration::from_secs(MIN_RATE_STEP_HOLD_SECS)
        )
        .is_ok());
    assert_eq!(shaper.current_step(), RateLadderStep::Step2_800);

    // Immediate subsequent transition at t0 + 65s (only 5s after previous transition) -> FAIL
    assert!(shaper
        .try_step_transition(RateLadderStep::Step3_3200, t0 + Duration::from_secs(65))
        .is_err());

    // Transition at t0 + 125s (65s after previous transition) -> SUCCESS
    assert!(shaper
        .try_step_transition(RateLadderStep::Step3_3200, t0 + Duration::from_secs(125))
        .is_ok());
    assert_eq!(shaper.current_step(), RateLadderStep::Step3_3200);
}

#[test]
fn test_poisson_inverse_transform_sampling() {
    // Mean = 20.0ms, max_clamp = 50ms
    // U = 0.5 -> -ln(0.5) * 20 = 13.8629 ms
    let d1 = PoissonDelay::sample_delay(20.0, Duration::from_millis(50), 0.5);
    let ms1 = d1.as_secs_f64() * 1000.0;
    assert!((ms1 - 13.8629).abs() < 0.01);

    // U = 0.1 -> -ln(0.1) * 20 = 46.0517 ms
    let d2 = PoissonDelay::sample_delay(20.0, Duration::from_millis(50), 0.1);
    let ms2 = d2.as_secs_f64() * 1000.0;
    assert!((ms2 - 46.0517).abs() < 0.01);

    // U = 0.001 -> -ln(0.001) * 20 = 138.15 ms -> clamped to 50ms
    let d3 = PoissonDelay::sample_delay(20.0, Duration::from_millis(50), 0.001);
    assert_eq!(d3, Duration::from_millis(50));
}

#[test]
fn test_loop_scheduler_timing_and_bounds() {
    let t0 = Instant::now();
    let mut scheduler = LoopScheduler::new(4, t0); // 4 loops per minute -> mean 15s

    assert_eq!(scheduler.rate_per_minute, 4);
    assert!(scheduler.time_until_due(t0) >= Duration::ZERO);

    // Deterministically trigger a loop event
    scheduler.schedule_next_deterministic(t0, 0.5); // -ln(0.5) * 15000ms = ~10.397s
    let expected_offset = Duration::from_secs_f64(10.397);

    assert!(!scheduler.check_and_trigger(t0 + Duration::from_secs(5)));
    assert!(scheduler.check_and_trigger(t0 + expected_offset + Duration::from_millis(100)));
}

#[test]
fn test_chaff_generator_wire_geometry() {
    let dummy = ChaffGenerator::build_dummy_cell();
    assert_eq!(dummy.len(), CELL_TOTAL_LEN);
    assert_eq!(dummy[40], zero_protocol::packet::RELAY_COVER);

    let return_tag = [42u8; 16];
    let loop_cell = ChaffGenerator::build_loop_cell(&return_tag);
    assert_eq!(loop_cell.len(), CELL_TOTAL_LEN);
    assert_eq!(loop_cell[40], zero_protocol::packet::RELAY_LOOP);
    assert_eq!(&loop_cell[41..57], &return_tag);
}

#[test]
fn test_link_shaper_slot_pacing_and_metrics() {
    let t0 = Instant::now();
    let mut shaper = LinkShaper::new(RateLadderStep::Step1_200, t0);

    // Slot 1: Real user packet queued
    let data = vec![0xAA; 100];
    let s1 = shaper.schedule_slot(Some(data.clone()), false, None);
    assert_eq!(s1, ShapedSlot::RealData(data));

    // Slot 2: No user packet, loop cell due
    let tag = [0x55; 16];
    let s2 = shaper.schedule_slot(None, true, Some(tag));
    match s2 {
        ShapedSlot::LoopChaff(cell) => {
            assert_eq!(cell.len(), CELL_TOTAL_LEN);
            assert_eq!(cell[40], zero_protocol::packet::RELAY_LOOP);
            assert_eq!(&cell[41..57], &tag);
        }
        _ => panic!("Expected LoopChaff"),
    }

    // Slot 3: Idle slot -> Dummy padding
    let s3 = shaper.schedule_slot(None, false, None);
    match s3 {
        ShapedSlot::DummyPadding(cell) => {
            assert_eq!(cell.len(), CELL_TOTAL_LEN);
            assert_eq!(cell[40], zero_protocol::packet::RELAY_COVER);
        }
        _ => panic!("Expected DummyPadding"),
    }

    let (real, loops, dummy) = shaper.metrics();
    assert_eq!(real, 1);
    assert_eq!(loops, 1);
    assert_eq!(dummy, 1);
}

#[test]
fn test_privacy_profile_3profile_alignment() {
    // L1: Fast / Low Latency (2 hops)
    let l1 = PrivacyLevel::L1Direct;
    assert_eq!(l1.to_path_profile(), PathProfile::L1LowLatency);
    assert_eq!(l1.to_path_profile().required_hops(), 2);
    assert_eq!(l1.rate_ladder_step(), RateLadderStep::Step1_200);

    // L2: Standard Onion Routing (3 hops)
    let l2 = PrivacyLevel::L2MultiHop;
    assert_eq!(l2.to_path_profile(), PathProfile::L2Standard);
    assert_eq!(l2.to_path_profile().required_hops(), 3);
    assert_eq!(l2.rate_ladder_step(), RateLadderStep::Step1_200);

    // L3: Maximum Anonymity (4 hops)
    let l3 = PrivacyLevel::L3SelectiveMix;
    assert_eq!(l3.to_path_profile(), PathProfile::L3HighPrivacy);
    assert_eq!(l3.to_path_profile().required_hops(), 4);
    assert_eq!(l3.rate_ladder_step(), RateLadderStep::Step1_200);
    assert_eq!(l3.loop_rate_per_min(), 4);
}

#[test]
fn test_json_vectors_load_and_validate_phase6() {
    let json_bytes = include_bytes!("phase6_traffic_shaping_vectors.json");
    let parsed: serde_json::Value = serde_json::from_slice(json_bytes)
        .expect("Failed to parse phase6_traffic_shaping_vectors.json");

    assert_eq!(
        parsed["title"],
        "Phase 6 Traffic Shaping & Rate Ladder Test Vectors"
    );
    assert_eq!(parsed["version"], "3.0.0");
    let test_cases = parsed["test_cases"].as_array().expect("test_cases array");
    assert!(!test_cases.is_empty());
}
