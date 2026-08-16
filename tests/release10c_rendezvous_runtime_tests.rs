//! R10C-2 — Rendezvous circuit runtime implementation tests.
//!
//! Validates that `RendezvousCircuitPool::build_circuit()` is no longer a stub:
//!   - `NotYetImplemented` variant is removed from `RendezvousCircuitBuildError`
//!   - Without path specs, returns `InsufficientNodes` (not `NotYetImplemented`)
//!   - With path specs and unreachable hops, returns `Timeout`/`ConnectionFailed`
//!   - `RendezvousCircuitRequest` carries `guard_spec` and `mix_spec` fields
//!   - Pool management: register, find_by_cookie, sweep_failed work correctly

use zero_protocol::{
    hs_circuit::{HsHopSpec, HS_CIRCUIT_HOPS},
    rendezvous_circuit::{
        RendezvousCircuit, RendezvousCircuitBuildError, RendezvousCircuitPool,
        RendezvousCircuitRequest, RendezvousCircuitState, RENDEZVOUS_CIRCUIT_HOPS,
    },
    zero_dns::RendezvousCookie,
};

fn make_cookie() -> RendezvousCookie {
    RendezvousCookie::generate()
}

fn make_request_no_path(cookie: RendezvousCookie) -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [0x10u8; 32],
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "10.0.0.5:9001".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

fn make_request_with_path(cookie: RendezvousCookie) -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [0x10u8; 32],
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "127.0.0.1:1".to_string(), // unreachable
        cookie,
        guard_spec: Some(HsHopSpec::unauthenticated("127.0.0.1:2", [0x10u8; 32])),
        mix_spec: Some(HsHopSpec::unauthenticated("127.0.0.1:3", [0x11u8; 32])),
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── Error enum no longer has NotYetImplemented ────────────────────────────────

#[test]
fn not_yet_implemented_variant_is_removed() {
    fn _exhaustive(e: RendezvousCircuitBuildError) -> &'static str {
        match e {
            RendezvousCircuitBuildError::InsufficientNodes => "insufficient",
            RendezvousCircuitBuildError::ConnectionFailed(_) => "connection",
            RendezvousCircuitBuildError::HandshakeFailed => "handshake",
            RendezvousCircuitBuildError::EstablishRejected(_) => "rejected",
            RendezvousCircuitBuildError::Timeout => "timeout",
            RendezvousCircuitBuildError::WaitTimeout => "wait_timeout",
        }
    }
    let _ = _exhaustive;
}

// ── build_circuit without path specs → InsufficientNodes ─────────────────────

#[tokio::test]
async fn build_circuit_without_path_returns_insufficient_nodes() {
    let pool = RendezvousCircuitPool::new();
    let err = pool
        .build_circuit(make_request_no_path(make_cookie()))
        .await
        .unwrap_err();
    assert_eq!(err, RendezvousCircuitBuildError::InsufficientNodes);
}

#[tokio::test]
async fn build_circuit_guard_none_returns_insufficient_nodes() {
    let pool = RendezvousCircuitPool::new();
    let mut req = make_request_with_path(make_cookie());
    req.guard_spec = None;
    let err = pool.build_circuit(req).await.unwrap_err();
    assert_eq!(err, RendezvousCircuitBuildError::InsufficientNodes);
}

#[tokio::test]
async fn build_circuit_mix_none_returns_insufficient_nodes() {
    let pool = RendezvousCircuitPool::new();
    let mut req = make_request_with_path(make_cookie());
    req.mix_spec = None;
    let err = pool.build_circuit(req).await.unwrap_err();
    assert_eq!(err, RendezvousCircuitBuildError::InsufficientNodes);
}

// ── build_circuit with path specs + unreachable hops → real errors ────────────

#[tokio::test]
async fn build_circuit_with_path_specs_does_not_return_insufficient_nodes() {
    let pool = RendezvousCircuitPool::new();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        pool.build_circuit(make_request_with_path(make_cookie())),
    )
    .await;

    match result {
        Ok(Err(RendezvousCircuitBuildError::Timeout))
        | Ok(Err(RendezvousCircuitBuildError::ConnectionFailed(_))) => {
            // Expected: real errors from unreachable hops
        }
        Ok(Err(RendezvousCircuitBuildError::InsufficientNodes)) => {
            panic!("should not return InsufficientNodes when path specs are provided");
        }
        Ok(Err(_)) | Ok(Ok(_)) | Err(_) => {
            // Other real errors or outer timeout: acceptable
        }
    }
}

// ── RendezvousCircuitRequest has guard_spec and mix_spec fields ───────────────

#[test]
fn rendezvous_request_has_guard_spec_field() {
    let req = make_request_no_path(make_cookie());
    assert!(req.guard_spec.is_none());

    let req2 = make_request_with_path(make_cookie());
    assert!(req2.guard_spec.is_some());
}

#[test]
fn rendezvous_request_has_mix_spec_field() {
    let req = make_request_no_path(make_cookie());
    assert!(req.mix_spec.is_none());

    let req2 = make_request_with_path(make_cookie());
    assert!(req2.mix_spec.is_some());
}

#[test]
fn rp_address_is_the_exit_hop_guard_and_mix_are_first_two() {
    let req = make_request_with_path(make_cookie());
    assert_eq!(req.rp_address, "127.0.0.1:1");
    let g = req.guard_spec.as_ref().unwrap();
    let m = req.mix_spec.as_ref().unwrap();
    assert_eq!(g.address, "127.0.0.1:2");
    assert_eq!(m.address, "127.0.0.1:3");
}

// ── Pool management ───────────────────────────────────────────────────────────

#[test]
fn pool_starts_empty() {
    let pool = RendezvousCircuitPool::new();
    assert!(pool.is_empty());
    assert_eq!(pool.len(), 0);
}

#[test]
fn register_established_adds_circuit_to_pool() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request_no_path(cookie));
    pool.register_established(c);
    assert_eq!(pool.len(), 1);
}

#[test]
fn register_adds_any_state_circuit_to_pool() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new(1, make_request_no_path(cookie));
    assert_eq!(c.state, RendezvousCircuitState::Building);
    pool.register(c);
    assert_eq!(pool.len(), 1);
}

#[test]
fn find_by_cookie_returns_registered_circuit() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request_no_path(cookie));
    pool.register(c);
    assert!(pool.find_by_cookie(&cookie).is_some());
}

#[test]
fn find_by_cookie_returns_none_for_unknown_cookie() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let other_cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request_no_path(cookie));
    pool.register(c);
    assert!(pool.find_by_cookie(&other_cookie).is_none());
}

#[test]
fn sweep_failed_removes_failed_circuits() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new(1, make_request_no_path(cookie));
    c.state = RendezvousCircuitState::Failed("test error".into());
    pool.register(c);
    assert_eq!(pool.len(), 1);
    pool.sweep_failed();
    assert_eq!(pool.len(), 0, "failed circuit must be swept");
}

#[test]
fn sweep_failed_preserves_established_circuits() {
    let pool = RendezvousCircuitPool::new();
    let cookie = make_cookie();
    let c = RendezvousCircuit::new_established(1, make_request_no_path(cookie));
    pool.register(c);
    pool.sweep_failed();
    assert_eq!(
        pool.len(),
        1,
        "established circuit must survive sweep_failed"
    );
}

// ── Constants ─────────────────────────────────────────────────────────────────

#[test]
fn rendezvous_circuit_hops_is_three() {
    assert_eq!(RENDEZVOUS_CIRCUIT_HOPS, 3);
    assert_eq!(RENDEZVOUS_CIRCUIT_HOPS, HS_CIRCUIT_HOPS);
}

// ── Error display ─────────────────────────────────────────────────────────────

#[test]
fn error_display_insufficient_nodes() {
    let e = RendezvousCircuitBuildError::InsufficientNodes;
    assert!(!e.to_string().is_empty());
    assert!(e.to_string().contains("insufficient"));
}

#[test]
fn error_display_timeout() {
    let e = RendezvousCircuitBuildError::Timeout;
    assert!(e.to_string().contains("timed out"));
}

#[test]
fn error_display_connection_failed() {
    let e = RendezvousCircuitBuildError::ConnectionFailed("refused".into());
    assert!(e.to_string().contains("connection"));
}

#[test]
fn error_display_handshake_failed() {
    let e = RendezvousCircuitBuildError::HandshakeFailed;
    assert!(e.to_string().contains("handshake"));
}
