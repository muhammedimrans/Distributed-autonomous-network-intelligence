//! Phase 6: Privacy Profiles, Traffic Shaping, and Link-Level Padding Test Suite (ADR 0014 / Architecture §12).

use std::time::{Duration, Instant};
use zero_protocol::path_selection::PathProfile;
use zero_protocol::privacy::PrivacyLevel;
use zero_protocol::traffic_shaping::{LinkShaper, LoopScheduler, PoissonDelay, RateLadderStep};
use zero_protocol::wire_cell::CELL_TOTAL_LEN;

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
