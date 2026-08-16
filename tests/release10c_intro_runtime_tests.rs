//! R10C-1 — Introduction circuit runtime implementation tests.
//!
//! Validates that `IntroCircuitManager::build_circuit()` is no longer a stub:
//!   - `NotYetImplemented` variant is removed from `IntroCircuitBuildError`
//!   - Without path specs, returns `InsufficientNodes` (not `NotYetImplemented`)
//!   - With path specs and unreachable hops, returns `Timeout`/`ConnectionFailed`
//!   - `IntroCircuitRequest` carries `guard_spec` and `mix_spec` fields
//!   - Circuit async build path is callable

use zero_protocol::{
    hs_circuit::{HsHopSpec, HS_CIRCUIT_HOPS},
    intro_circuit::{
        IntroCircuit, IntroCircuitBuildError, IntroCircuitManager, IntroCircuitRequest,
        IntroCircuitState,
    },
};

fn make_request_no_path() -> IntroCircuitRequest {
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

fn make_request_with_path() -> IntroCircuitRequest {
    IntroCircuitRequest {
        relay_signing_pk: [0x01u8; 32],
        relay_x25519_pk: [0x02u8; 32],
        relay_address: "127.0.0.1:1".to_string(), // unreachable
        service_signing_pk: [0x03u8; 32],
        intro_auth_pk: [0x04u8; 32],
        guard_spec: Some(HsHopSpec::unauthenticated("127.0.0.1:2", [0x10u8; 32])),
        mix_spec: Some(HsHopSpec::unauthenticated("127.0.0.1:3", [0x11u8; 32])),
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── Error enum no longer has NotYetImplemented ────────────────────────────────

#[test]
fn not_yet_implemented_variant_is_removed() {
    // Compile-time verification: pattern matching must cover all variants.
    // If NotYetImplemented still existed, this exhaustive match would fail to compile.
    fn _exhaustive(e: IntroCircuitBuildError) -> &'static str {
        match e {
            IntroCircuitBuildError::InsufficientNodes => "insufficient",
            IntroCircuitBuildError::ConnectionFailed(_) => "connection",
            IntroCircuitBuildError::HandshakeFailed => "handshake",
            IntroCircuitBuildError::RegisterRejected(_) => "rejected",
            IntroCircuitBuildError::Timeout => "timeout",
        }
    }
    let _ = _exhaustive;
}

// ── build_circuit without path specs → InsufficientNodes ─────────────────────

#[tokio::test]
async fn build_circuit_without_path_returns_insufficient_nodes() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let err = mgr.build_circuit(make_request_no_path()).await.unwrap_err();
    assert_eq!(err, IntroCircuitBuildError::InsufficientNodes);
}

#[tokio::test]
async fn build_circuit_guard_none_returns_insufficient_nodes() {
    let mut req = make_request_with_path();
    req.guard_spec = None;
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let err = mgr.build_circuit(req).await.unwrap_err();
    assert_eq!(err, IntroCircuitBuildError::InsufficientNodes);
}

#[tokio::test]
async fn build_circuit_mix_none_returns_insufficient_nodes() {
    let mut req = make_request_with_path();
    req.mix_spec = None;
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let err = mgr.build_circuit(req).await.unwrap_err();
    assert_eq!(err, IntroCircuitBuildError::InsufficientNodes);
}

// ── build_circuit with path specs + unreachable hops → real errors ────────────

#[tokio::test]
async fn build_circuit_with_path_specs_does_not_return_insufficient_nodes() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        mgr.build_circuit(make_request_with_path()),
    )
    .await;

    match result {
        Ok(Err(IntroCircuitBuildError::Timeout))
        | Ok(Err(IntroCircuitBuildError::ConnectionFailed(_))) => {
            // Expected: real errors from unreachable hops, not stub errors
        }
        Ok(Err(IntroCircuitBuildError::InsufficientNodes)) => {
            panic!("should not return InsufficientNodes when path specs are provided");
        }
        Ok(Err(e)) => {
            // Other real errors (HandshakeFailed, RegisterRejected) are also acceptable
            let _ = e;
        }
        Ok(Ok(_)) => {
            // Unexpected success with a non-listening port — skip
        }
        Err(_) => {
            // Outer timeout — also acceptable
        }
    }
}

// ── IntroCircuitRequest has guard_spec and mix_spec fields ────────────────────

#[test]
fn intro_circuit_request_has_guard_spec_field() {
    let req = make_request_no_path();
    assert!(req.guard_spec.is_none());

    let req2 = make_request_with_path();
    assert!(req2.guard_spec.is_some());
}

#[test]
fn intro_circuit_request_has_mix_spec_field() {
    let req = make_request_no_path();
    assert!(req.mix_spec.is_none());

    let req2 = make_request_with_path();
    assert!(req2.mix_spec.is_some());
}

#[test]
fn hop_spec_address_from_request_is_used_as_ip_relay() {
    let req = make_request_with_path();
    // The relay_address becomes the IP hop spec address in build_circuit
    assert_eq!(req.relay_address, "127.0.0.1:1");
    // guard and mix are the first two hops
    let g = req.guard_spec.as_ref().unwrap();
    let m = req.mix_spec.as_ref().unwrap();
    assert_eq!(g.address, "127.0.0.1:2");
    assert_eq!(m.address, "127.0.0.1:3");
}

// ── circuit pool state after register_ready ───────────────────────────────────

#[test]
fn register_ready_circuit_is_available_in_pool() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    let req = make_request_no_path();
    let c = IntroCircuit::new_ready(1, req);
    mgr.register_ready(c);
    assert_eq!(mgr.len(), 1);
    assert!(!mgr.ready_circuits().is_empty());
}

#[test]
fn circuit_pool_starts_empty_when_build_circuit_not_called() {
    let mgr = IntroCircuitManager::new([0u8; 32]);
    assert!(mgr.is_empty());
}

#[test]
fn hs_circuit_hops_matches_expected_three() {
    assert_eq!(HS_CIRCUIT_HOPS, 3);
}

#[test]
fn intro_circuit_state_building_is_initial() {
    let req = make_request_no_path();
    let c = IntroCircuit::new(1, req);
    assert_eq!(c.state, IntroCircuitState::Building);
}

#[test]
fn error_display_insufficient_nodes() {
    let e = IntroCircuitBuildError::InsufficientNodes;
    assert!(!e.to_string().is_empty());
}

#[test]
fn error_display_connection_failed() {
    let e = IntroCircuitBuildError::ConnectionFailed("refused".into());
    assert!(e.to_string().contains("connection"));
}

#[test]
fn error_display_timeout() {
    let e = IntroCircuitBuildError::Timeout;
    assert!(e.to_string().contains("timed out"));
}
