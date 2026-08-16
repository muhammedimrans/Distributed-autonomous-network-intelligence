/// Release 4B-A1: INTRODUCE2 nonce replay window — integration-level smoke tests.
///
/// Full FIFO eviction behavior is tested by the #[cfg(test)] unit tests inside
/// src/hidden_service.rs (where test_insert_nonce can access private fields).
/// This integration test verifies the public constant value.
use zero_protocol::hidden_service::INTRODUCE2_NONCE_WINDOW;

/// The nonce window must equal 65536 (matches Sphinx replay window) for
/// consistent security properties against the same cover-traffic rate.
#[test]
fn a1_window_constant_is_65536() {
    assert_eq!(INTRODUCE2_NONCE_WINDOW, 65_536);
}
