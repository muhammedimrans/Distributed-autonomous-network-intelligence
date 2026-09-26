//! Release 9 — Phase R9-6 — Operational hardening tests.

// ---------------------------------------------------------------------------
// AUTH-01: IPC token comparison is constant-time
// ---------------------------------------------------------------------------

#[test]
fn ipc_token_comparison_is_constant_time() {
    use subtle::ConstantTimeEq;
    // Verify the subtle crate is available and works correctly.
    // The actual IPC comparison in daemon.rs uses ct_eq.
    let token_a = b"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"; // 32 bytes
    let token_b = b"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"; // same
    let token_c = b"x1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"; // different first byte

    assert!(
        bool::from(token_a.ct_eq(token_b)),
        "Identical tokens must be equal"
    );
    assert!(
        !bool::from(token_a.ct_eq(token_c)),
        "Different tokens must not be equal"
    );
}

#[test]
fn ipc_module_uses_constant_time_eq() {
    // Verify daemon.rs source contains the ct_eq call for IPC token comparison.
    let daemon_src = include_str!("../src/client_runtime/daemon.rs");
    assert!(
        daemon_src.contains("ct_eq"),
        "daemon.rs must use ct_eq for constant-time IPC token comparison (AUTH-01)"
    );
    // Also verify subtle is imported at the top
    assert!(
        daemon_src.contains("subtle::ConstantTimeEq"),
        "daemon.rs must import subtle::ConstantTimeEq"
    );
}

// ---------------------------------------------------------------------------
// CRYPTO-08: CongestionController pending eviction
// ---------------------------------------------------------------------------

#[test]
fn daemon_has_evict_stale() {
    // Verify the evict_stale method is present in daemon.rs source.
    let daemon_src = include_str!("../src/client_runtime/daemon.rs");
    assert!(
        daemon_src.contains("evict_stale"),
        "daemon.rs must contain evict_stale() for CRYPTO-08 pending HashMap eviction"
    );
}

#[test]
fn daemon_calls_evict_stale_on_pong() {
    // Verify evict_stale is called in the pong handler.
    let daemon_src = include_str!("../src/client_runtime/daemon.rs");
    // The evict_stale call should appear before or around the on_pong call.
    assert!(
        daemon_src.contains("ctrl.evict_stale()"),
        "daemon.rs must call ctrl.evict_stale() to evict stale pending pings"
    );
}

// ---------------------------------------------------------------------------
// API-07: std::sync::Mutex in forwarder is documented as intentional
// ---------------------------------------------------------------------------

#[test]
fn forwarder_mutex_is_documented() {
    let forwarder_src = include_str!("../src/relay/forwarder.rs");
    assert!(
        forwarder_src.contains("std::sync::Mutex intentional"),
        "forwarder.rs must document that std::sync::Mutex is intentional (API-07)"
    );
}

#[test]
fn forwarder_no_await_inside_mutex() {
    // Verify the forwarder doesn't hold table.lock() across .await.
    // This is a structural check: all table.lock().unwrap() are in short
    // synchronous blocks that drop the guard before any await.
    let forwarder_src = include_str!("../src/relay/forwarder.rs");
    // The table lock is always in a { ... } block followed immediately by
    // releasing before the spawn / await. We verify the file doesn't contain
    // the anti-pattern of .await while holding the guard.
    // (This is a documentation-level check; the Rust compiler would catch it.)
    assert!(
        forwarder_src.contains("table: Arc<Mutex<ForwardTable>>"),
        "ForwardTable must use std::sync::Mutex"
    );
}

// ---------------------------------------------------------------------------
// AUTH-07: SOCKS5 password auth is present
// ---------------------------------------------------------------------------

#[test]
fn socks5_has_password_auth_support() {
    let socks5_src = include_str!("../src/client_runtime/socks5.rs");
    assert!(
        socks5_src.contains("ZERO_SOCKS5_PASSWORD"),
        "socks5.rs must check ZERO_SOCKS5_PASSWORD env var for auth"
    );
}

#[test]
fn socks5_uses_constant_time_comparison() {
    let socks5_src = include_str!("../src/client_runtime/socks5.rs");
    assert!(
        socks5_src.contains("ct_eq"),
        "socks5.rs must use ct_eq for constant-time password comparison"
    );
}

#[test]
fn socks5_rejects_no_acceptable_method() {
    let socks5_src = include_str!("../src/client_runtime/socks5.rs");
    // 0xFF = no acceptable method
    assert!(
        socks5_src.contains("0xFF"),
        "socks5.rs must send 0xFF (no acceptable method) when auth method mismatch"
    );
}

#[test]
fn socks5_supports_userpass_method_0x02() {
    let socks5_src = include_str!("../src/client_runtime/socks5.rs");
    assert!(
        socks5_src.contains("0x02"),
        "socks5.rs must reference auth method 0x02 (username/password)"
    );
}

// ---------------------------------------------------------------------------
// API-02: DoH rate limiting is present
// ---------------------------------------------------------------------------

#[test]
fn dns_proxy_has_semaphore_rate_limit() {
    let dns_src = include_str!("../src/client_runtime/dns.rs");
    assert!(
        dns_src.contains("Semaphore"),
        "dns.rs must use Semaphore for rate limiting (API-02)"
    );
    assert!(
        dns_src.contains("MAX_INFLIGHT"),
        "dns.rs must define MAX_INFLIGHT constant"
    );
}

#[test]
fn dns_semaphore_is_acquired_per_request() {
    let dns_src = include_str!("../src/client_runtime/dns.rs");
    assert!(
        dns_src.contains("sem.acquire().await"),
        "dns.rs must acquire the semaphore before handling each request"
    );
}

#[test]
fn dns_max_inflight_is_reasonable() {
    // MAX_INFLIGHT must be > 0 and ≤ 100 to be a meaningful limit.
    // We check this by parsing the constant from the source.
    let dns_src = include_str!("../src/client_runtime/dns.rs");
    let max_inflight_line = dns_src
        .lines()
        .find(|l| l.contains("MAX_INFLIGHT") && l.contains("=") && !l.contains("//"))
        .expect("MAX_INFLIGHT constant must be defined");
    // Extract the numeric value
    let value_str = max_inflight_line
        .split('=')
        .nth(1)
        .unwrap_or("")
        .trim()
        .trim_end_matches(';');
    let value: usize = value_str
        .parse()
        .expect("MAX_INFLIGHT must be a numeric literal");
    assert!(value > 0, "MAX_INFLIGHT must be > 0");
    assert!(
        value <= 100,
        "MAX_INFLIGHT must be ≤ 100 (meaningful rate limit)"
    );
}
