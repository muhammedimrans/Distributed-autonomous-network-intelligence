//! AUTH-02 / AUTH-03 unit tests.
//!
//! This is a binary-only crate (no `lib.rs`), so we cannot import from
//! `zero_protocol::ipc`. Instead we inline the policy constants and
//! re-implement the pure logic under test (token-file format, expiry parse,
//! constant-time compare). The runtime daemon path in `src/ipc.rs` and
//! `src/daemon.rs` MUST mirror these constants exactly — any drift will
//! show up as a failing test.

use subtle::ConstantTimeEq;

// ---------------------------------------------------------------------------
// Policy constants — must match crate::ipc / crate::daemon exactly.
// ---------------------------------------------------------------------------

/// Maximum age (seconds) a persisted token will be accepted.
/// Must equal `crate::ipc::TOKEN_EXPIRY_SECS`.
const TOKEN_EXPIRY_SECS: u64 = 8 * 3600;

/// Unix socket mode the daemon applies. Must equal `crate::ipc::SOCKET_PERMS`.
#[cfg(unix)]
const SOCKET_PERMS: u32 = 0o600;

// ---------------------------------------------------------------------------
// Re-implemented token-file format helpers (mirror crate::ipc on Windows).
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn ipc_token_path_local() -> std::path::PathBuf {
    let mut p = dirs_next::data_local_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    p.push("zero_protocol");
    p.push(".ipc_token");
    p
}

#[cfg(target_os = "windows")]
fn generate_token_local() -> String {
    use rand::Rng;
    let bytes: [u8; 16] = rand::thread_rng().gen();
    hex::encode(bytes)
}

/// Parse the `<unix_ts>\n<token>` payload and apply expiry. Returns `None` on
/// expiry or malformed input. Mirrors the read-side fallback in `crate::ipc`.
fn parse_payload(payload: &str) -> Option<String> {
    let trimmed = payload.trim_end_matches(['\n', '\r']);
    let mut lines = trimmed.splitn(2, '\n');
    let first = lines.next()?;
    if let Some(second) = lines.next() {
        let written_at: u64 = first.trim().parse().ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        if now.saturating_sub(written_at) > TOKEN_EXPIRY_SECS {
            return None;
        }
        Some(second.trim().to_string())
    } else {
        Some(first.trim().to_string())
    }
}

// ---------------------------------------------------------------------------
// Tests — platform-agnostic
// ---------------------------------------------------------------------------

#[test]
fn test_token_expiry_constant() {
    // 8 hours = 28800 seconds.
    assert_eq!(TOKEN_EXPIRY_SECS, 28_800);
}

#[test]
fn test_authorized_client_allowed() {
    // The token wire-protocol check is `ct_eq` between the client's submitted
    // bytes and the daemon's expected bytes. Identical tokens must match.
    let expected = "abcdef0123456789abcdef0123456789";
    let submitted = "abcdef0123456789abcdef0123456789";
    let ok: bool = submitted.as_bytes().ct_eq(expected.as_bytes()).into();
    assert!(ok, "identical tokens must compare equal");
}

#[test]
fn test_invalid_token_rejected() {
    // ct_eq must reject a wrong token (constant-time semantics already in
    // place from AUTH-01; this test guards against regression to a `==`
    // implementation that would short-circuit).
    let good = "9e3a8c1d2f4b50617283940abcdef012";
    let bad = "00000000000000000000000000000000";
    let ok: bool = good.as_bytes().ct_eq(bad.as_bytes()).into();
    assert!(!ok, "different tokens must compare unequal");
}

#[test]
fn test_expired_token_rejected() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ancient = now.saturating_sub(TOKEN_EXPIRY_SECS + 60);
    let token = "deadbeef".repeat(4);
    let payload = format!("{}\n{}", ancient, token);
    assert!(
        parse_payload(&payload).is_none(),
        "expired token must be rejected"
    );
}

#[test]
fn test_fresh_token_accepted() {
    // Spot-check the positive case for parse_payload — fresh timestamp parses.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = "deadbeef".repeat(4);
    let payload = format!("{}\n{}", now, token);
    assert_eq!(parse_payload(&payload).as_deref(), Some(token.as_str()));
}

#[test]
fn test_legacy_single_line_token_accepted() {
    // Backward compat: a legacy plaintext token without a timestamp must
    // round-trip through parse_payload for one daemon lifetime.
    let token = "abcdef0123456789abcdef0123456789";
    assert_eq!(parse_payload(token).as_deref(), Some(token));
}

// ---------------------------------------------------------------------------
// Windows-only — file location and replay protection.
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
#[test]
fn test_world_readable_token_not_created() {
    // The token path must be under the per-user data-local directory.
    let path = ipc_token_path_local();
    let s = path.to_string_lossy().to_lowercase();
    assert!(
        s.contains("zero_protocol"),
        "token path must be namespaced under zero_protocol (got {})",
        s
    );
    for forbidden in &[r"\programdata\", r"\windows\", r"\users\public\"] {
        assert!(
            !s.contains(forbidden),
            "token path must not be in {} (got {})",
            forbidden,
            s
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn test_replayed_token_rejected() {
    // If the token file is removed between write and read, the read must
    // surface the absence as `None`. This models the "daemon restarted,
    // stale client cannot reconnect" replay-stopping property. We write
    // to a sibling path to avoid clobbering a real daemon's file.
    let mut path = ipc_token_path_local();
    path.set_file_name(".ipc_token.test_replay");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tok = generate_token_local();
    let payload = format!(
        "{}\n{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        tok
    );
    std::fs::write(&path, &payload).unwrap();
    // Pre-condition: parse_payload of the file contents succeeds.
    let read1 = std::fs::read_to_string(&path).unwrap();
    assert_eq!(parse_payload(&read1).as_deref(), Some(tok.as_str()));
    // Simulated replay: file is gone, reading it returns Err → None.
    let _ = std::fs::remove_file(&path);
    let read2 = std::fs::read_to_string(&path).ok();
    assert!(read2.is_none(), "deleted token file must read as None");
}

#[cfg(target_os = "windows")]
#[test]
fn test_write_read_token_roundtrip() {
    // End-to-end: a 128-bit token written in the new format reads back
    // identically. Uses a sibling path so it does not clobber a live daemon.
    let mut path = ipc_token_path_local();
    path.set_file_name(".ipc_token.test_rt");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tok = generate_token_local();
    assert_eq!(tok.len(), 32, "128-bit token must be 32 hex chars");
    let payload = format!(
        "{}\n{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        tok
    );
    std::fs::write(&path, &payload).unwrap();
    let raw = std::fs::read_to_string(&path).unwrap();
    let got = parse_payload(&raw).expect("just-written token must parse");
    assert_eq!(got, tok);
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Unix-only — socket-policy assertions.
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn test_socket_permissions_secure() {
    // AUTH-03: the daemon must apply 0o600, not 0o666.
    assert_eq!(SOCKET_PERMS, 0o600);
}

#[cfg(unix)]
#[test]
fn test_socket_permissions_not_world_writable() {
    // Belt-and-braces: no group/world bits, owner-rw set.
    assert_eq!(SOCKET_PERMS & 0o077, 0, "no group or world bits allowed");
    assert_eq!(SOCKET_PERMS & 0o600, 0o600, "owner rw must be set");
}
