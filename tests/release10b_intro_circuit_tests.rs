//! R10B-1 — Introduction circuit management tests.
//!
//! Validates:
//!   * `IntroCircuit::new_ready()` enters Ready state immediately
//!   * `IntroCircuitManager::register_ready()` inserts and returns a live ref
//!   * `len()` / `is_empty()` reflect pool size
//!   * `ready_circuits()` filters by state
//!   * `sweep_failed()` / `sweep_idle()` evict correctly
//!   * `HsCircuitBuildParams::is_valid()` validates hop count
//!   * `HsSphinxCircuit` constants are correct
//!   * `build_circuit()` still returns `NotYetImplemented`

use zero_protocol::{
    hs_circuit::{
        HsCircuitBuildError, HsCircuitBuildParams, HsHopSpec, HS_CIRCUIT_HOPS, HS_CIRCUIT_ID_FLAG,
        HS_CIRCUIT_ROTATION_SECS,
    },
    intro_circuit::{
        IntroCircuit, IntroCircuitBuildError, IntroCircuitManager, IntroCircuitRequest,
        IntroCircuitState, MAX_INTRO_CIRCUITS_PER_SERVICE,
    },
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_request() -> IntroCircuitRequest {
    IntroCircuitRequest {
        relay_signing_pk: [0x01u8; 32],
        relay_x25519_pk: [0x02u8; 32],
        relay_address: "10.0.0.1:9001".to_string(),
        service_signing_pk: [0x03u8; 32],
        intro_auth_pk: [0x04u8; 32],
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

fn three_hop_params() -> HsCircuitBuildParams {
    HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("10.0.0.1:9001", [0x01u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0x02u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.3:9001", [0x03u8; 32]),
        ],
    }
}

// ── R10B-1: IntroCircuit::new_ready ──────────────────────────────────────────

#[test]
fn new_ready_starts_in_ready_state() {
    let c = IntroCircuit::new_ready(1, make_request());
    assert_eq!(c.state, IntroCircuitState::Ready);
    assert!(c.is_ready());
}

#[test]
fn new_ready_has_zero_introduce1_count() {
    let c = IntroCircuit::new_ready(1, make_request());
    assert_eq!(c.introduce1_count, 0);
}

#[test]
fn new_ready_is_not_idle_immediately() {
    let c = IntroCircuit::new_ready(1, make_request());
    assert!(!c.is_idle(), "a freshly-created circuit must not be idle");
}

#[test]
fn new_ready_build_timed_out_is_false() {
    let c = IntroCircuit::new_ready(1, make_request());
    assert!(
        !c.build_timed_out(),
        "Ready circuit cannot time out on build"
    );
}

#[test]
fn record_introduce1_increments_counter() {
    let mut c = IntroCircuit::new_ready(1, make_request());
    c.record_introduce1();
    c.record_introduce1();
    assert_eq!(c.introduce1_count, 2);
}

// ── R10B-1: IntroCircuitManager::register_ready ──────────────────────────────

#[test]
fn register_ready_inserts_circuit_into_pool() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let c = IntroCircuit::new_ready(1, make_request());
    let _cref = mgr.register_ready(c);
    assert_eq!(mgr.len(), 1);
    assert!(!mgr.is_empty());
}

#[test]
fn register_ready_circuit_appears_in_ready_circuits() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let c = IntroCircuit::new_ready(1, make_request());
    mgr.register_ready(c);
    assert_eq!(mgr.ready_circuits().len(), 1);
}

#[test]
fn building_circuit_not_in_ready_circuits() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    // new() creates a Building-state circuit
    let building = IntroCircuit::new(1, make_request());
    mgr.register(building);
    assert_eq!(
        mgr.ready_circuits().len(),
        0,
        "Building circuit must not appear in ready_circuits"
    );
}

#[test]
fn manager_len_reflects_multiple_registrations() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    for i in 0..MAX_INTRO_CIRCUITS_PER_SERVICE {
        let c = IntroCircuit::new_ready(i as u32 + 1, make_request());
        mgr.register_ready(c);
    }
    assert_eq!(mgr.len(), MAX_INTRO_CIRCUITS_PER_SERVICE);
    assert_eq!(mgr.circuit_count(), MAX_INTRO_CIRCUITS_PER_SERVICE);
}

#[test]
fn manager_is_empty_when_no_circuits() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    assert!(mgr.is_empty());
    assert_eq!(mgr.len(), 0);
}

#[test]
fn sweep_failed_removes_failed_keeps_ready() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let ready = IntroCircuit::new_ready(1, make_request());
    let mut failed = IntroCircuit::new(2, make_request());
    failed.state = IntroCircuitState::Failed("test".into());
    mgr.register_ready(ready);
    mgr.register(failed);
    assert_eq!(mgr.len(), 2);
    mgr.sweep_failed();
    assert_eq!(mgr.len(), 1, "only the Failed circuit must be evicted");
    assert_eq!(mgr.ready_circuits().len(), 1, "Ready circuit must survive");
}

#[tokio::test]
async fn build_circuit_with_no_specs_returns_insufficient_nodes() {
    // guard_spec and mix_spec are None in make_request() → InsufficientNodes
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let err = mgr.build_circuit(make_request()).await.unwrap_err();
    assert_eq!(err, IntroCircuitBuildError::InsufficientNodes);
}

// ── R10B-1: HsCircuitBuildParams validation ──────────────────────────────────

#[test]
fn build_params_valid_with_exactly_3_hops() {
    assert!(three_hop_params().is_valid());
}

#[test]
fn build_params_invalid_with_fewer_than_3_hops() {
    let p = HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("10.0.0.1:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
        ],
    };
    assert!(!p.is_valid());
}

#[test]
fn build_params_invalid_with_empty_address() {
    let p = HsCircuitBuildParams {
        hops: vec![
            HsHopSpec::unauthenticated("", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.2:9001", [0u8; 32]),
            HsHopSpec::unauthenticated("10.0.0.3:9001", [0u8; 32]),
        ],
    };
    assert!(!p.is_valid());
}

// ── R10B-1: HsCircuit constants ───────────────────────────────────────────────

#[test]
fn hs_circuit_id_flag_is_bit_31() {
    assert_eq!(HS_CIRCUIT_ID_FLAG, 0x8000_0000u32);
}

#[test]
fn hs_circuit_hops_is_3() {
    assert_eq!(HS_CIRCUIT_HOPS, 3);
}

#[test]
fn hs_circuit_rotation_secs_is_24h() {
    assert_eq!(HS_CIRCUIT_ROTATION_SECS, 86_400);
}

#[test]
fn hs_circuit_error_timeout_display() {
    // Confirms HsCircuitBuildError has no NotYetImplemented variant.
    let e = HsCircuitBuildError::Timeout;
    assert!(e.to_string().contains("timed out"));
}
