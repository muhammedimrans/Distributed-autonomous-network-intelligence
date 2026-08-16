//! IPC protocol between zero-daemon and UI clients (menu bar app, CLI).
//!
//! Transport: Unix domain socket at /var/run/zero/daemon.sock
//! Format:    newline-delimited JSON  (one JSON object per line)
//!
#![allow(dead_code)]
//! Client → Daemon commands:
//!   {"cmd":"connect","level":2}
//!   {"cmd":"disconnect"}
//!   {"cmd":"status"}
//!   {"cmd":"set_level","level":3}
//!
//! Daemon → Client responses:
//!   {"ok":true,"status":{...}}
//!   {"ok":false,"error":"Not connected"}

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Windows IPC auth token  (AUTH-02 hardened)
// ---------------------------------------------------------------------------
//
// On Windows the IPC transport is TCP (127.0.0.1:7891) rather than a Unix
// domain socket, so any local process can connect.  We generate a random
// 128-bit token at daemon startup, DPAPI-seal it under the current user's
// logon key, persist it to a user-local file, and require every client to
// echo it as the first line before sending commands.
//
// File format (new): DPAPI-ciphertext( "<unix_timestamp_secs>\n<hex token>" )
// File format (legacy, accepted on read for one daemon lifetime): "<hex token>"
//
// Read-side fallback order:
//   1. DPAPI-unprotect → parse "<ts>\n<token>" and enforce TOKEN_EXPIRY_SECS.
//   2. Raw bytes as UTF-8 → parse "<ts>\n<token>" (degraded write-mode).
//   3. Raw bytes as UTF-8 → single-line legacy token.

/// Maximum age (seconds) a persisted token will be accepted.
/// Mirrors a normal workday and bounds the replay window for leaked tokens.
pub const TOKEN_EXPIRY_SECS: u64 = 8 * 3600;

/// AUTH-03: socket mode applied to the Unix domain socket in `src/daemon.rs`.
/// Exposed as a constant so tests can assert the policy without touching the
/// runtime daemon.
#[cfg(unix)]
pub const SOCKET_PERMS: u32 = 0o600;

// ---- DPAPI wrappers (Windows only) ----------------------------------------

#[cfg(target_os = "windows")]
mod dpapi {
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    /// DPAPI-seal `plaintext` with the current user's logon key.
    /// Returns `None` if DPAPI is unavailable (caller falls back to plaintext write).
    pub fn protect(plaintext: &[u8]) -> Option<Vec<u8>> {
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &mut input as *mut _,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output as *mut _,
            )
        };
        if ok == 0 {
            return None;
        }
        let result =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        unsafe {
            LocalFree(output.pbData as HLOCAL);
        }
        Some(result)
    }

    /// DPAPI-unseal `ciphertext` previously produced by `protect`.
    /// Returns `None` if the input was not produced by DPAPI for this user.
    pub fn unprotect(ciphertext: &[u8]) -> Option<Vec<u8>> {
        let mut input = CRYPT_INTEGER_BLOB {
            cbData: ciphertext.len() as u32,
            pbData: ciphertext.as_ptr() as *mut u8,
        };
        let mut output = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &mut input as *mut _,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output as *mut _,
            )
        };
        if ok == 0 {
            return None;
        }
        let result =
            unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
        unsafe {
            LocalFree(output.pbData as HLOCAL);
        }
        Some(result)
    }
}

#[cfg(target_os = "windows")]
pub fn ipc_token_path() -> std::path::PathBuf {
    let mut p = dirs_next::data_local_dir().unwrap_or_else(|| std::path::PathBuf::from("."));
    p.push("zero_protocol");
    p.push(".ipc_token");
    p
}

/// Persist a freshly-generated token. Format: DPAPI-encrypted
/// "<unix_timestamp_secs>\n<hex token>". Falls back to plaintext (with the
/// timestamp still present) if DPAPI is unavailable.
#[cfg(target_os = "windows")]
pub fn write_ipc_token(token: &str) {
    let path = ipc_token_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let payload = format!("{}\n{}", now, token);
    let to_write = match dpapi::protect(payload.as_bytes()) {
        Some(encrypted) => encrypted,
        None => {
            eprintln!(
                "[ipc] WARNING: DPAPI unavailable — writing token in degraded (plaintext) mode"
            );
            payload.into_bytes()
        }
    };
    let _ = std::fs::write(&path, to_write);
}

/// Read the token. Tries DPAPI first, then plaintext-with-timestamp, then
/// legacy single-line plaintext (for one daemon lifetime after upgrade).
/// Returns `None` if the file is missing, undecodable, or expired.
#[cfg(target_os = "windows")]
pub fn read_ipc_token() -> Option<String> {
    let raw = std::fs::read(ipc_token_path()).ok()?;
    // 1. Try DPAPI unprotect; on failure treat the raw bytes as plaintext.
    let plain_bytes = dpapi::unprotect(&raw).unwrap_or_else(|| raw.clone());
    let payload = String::from_utf8(plain_bytes).ok()?;
    let trimmed = payload.trim_end_matches(['\n', '\r']);
    let mut lines = trimmed.splitn(2, '\n');
    let first = lines.next()?;
    if let Some(second) = lines.next() {
        // Timestamped format — enforce expiry.
        let written_at: u64 = first.trim().parse().ok()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.saturating_sub(written_at) > TOKEN_EXPIRY_SECS {
            eprintln!("[ipc] IPC token expired — daemon may need restart");
            return None;
        }
        Some(second.trim().to_string())
    } else {
        // Legacy plain token without a timestamp. Accept once; the next daemon
        // restart will rewrite it in the new format.
        Some(first.trim().to_string())
    }
}

#[cfg(target_os = "windows")]
pub fn generate_ipc_token() -> String {
    use rand::Rng;
    let bytes: [u8; 16] = rand::thread_rng().gen();
    hex::encode(bytes)
}

/// Path to the Unix socket the daemon listens on.
#[cfg(not(target_os = "windows"))]
pub const SOCKET_PATH: &str = "/var/run/zero/daemon.sock";
#[cfg(target_os = "windows")]
pub const SOCKET_PATH: &str = "127.0.0.1:7891";

/// Path to status file (written by daemon, read by anyone).
pub const STATUS_PATH: &str = "/var/run/zero/status.json";

/// Directory that must exist and be writable.
#[cfg(unix)]
pub const RUN_DIR: &str = "/var/run/zero";

/// PID file — written by daemon on start, removed on clean exit.
pub const PID_PATH: &str = "/var/run/zero/daemon.pid";

// ---------------------------------------------------------------------------
// Commands (client → daemon)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonCommand {
    /// Start VPN at the given privacy level (1-4).
    Connect { level: u8 },
    /// Stop VPN and tear down TUN interface.
    Disconnect,
    /// Query current status — returns DaemonResponse with status field.
    Status,
    /// Change privacy level while connected (reconnects the circuit).
    SetLevel { level: u8 },
    /// Publish a signed DNS record. The record is already signed by the CLI —
    /// the daemon only verifies and stores. Private key never crosses IPC.
    DnsPublish { signed_record: Vec<u8> },
    /// Remove a DNS record (publish a tombstone signed by the owner).
    DnsRemove { signed_tombstone: Vec<u8> },
    /// Look up .zero DNS records from the DHT.
    DnsLookup {
        domain: String,
        record_type: Option<String>,
    },
    /// Start a hidden service. Associates `domain` with `local_port` on this node.
    /// Returns the service's onion address in the response.
    ServiceStart { domain: String, local_port: u16 },
    /// Stop a running hidden service.
    ServiceStop { domain: String },
    /// List all running hidden services on this daemon.
    ServiceList,
    /// Re-publish this node's NodeAd to the DHT immediately (relay nodes only).
    DirectoryPublish,
}

// ---------------------------------------------------------------------------
// Responses (daemon → client)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroDnsRecordInfo {
    pub domain: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
    pub owner: String,
    pub version: u64,
    pub timestamp: u64,
    pub expires_in: i64,
}

/// Status snapshot of a single running hidden service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HiddenServiceInfo {
    /// Human-readable domain, e.g. "blog.zero".
    pub domain: String,
    /// Onion address derived from the service's Ed25519 verifying key.
    pub onion_address: String,
    /// Local port the actual service is listening on.
    pub local_port: u16,
    /// "starting" | "active" | "stopping"
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<DaemonStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<ZeroDnsRecordInfo>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<HiddenServiceInfo>>,
}

impl DaemonResponse {
    pub fn ok(status: DaemonStatus) -> Self {
        Self {
            ok: true,
            error: None,
            status: Some(status),
            records: None,
            services: None,
        }
    }
    pub fn err(msg: &str) -> Self {
        Self {
            ok: false,
            error: Some(msg.to_string()),
            status: None,
            records: None,
            services: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Status (written to STATUS_PATH, included in Status response)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// "connected" | "connecting" | "disconnected" | "error"
    pub state: String,
    /// Privacy level 1-4 if connected.
    pub level: Option<u8>,
    /// Human-readable level name.
    pub level_name: Option<String>,
    /// Circuit path e.g. "127.0.0.1:9001 → 127.0.0.1:9002"
    pub circuit: Option<String>,
    /// TUN interface name e.g. "utun4" or "zp0"
    pub interface: Option<String>,
    /// Bytes sent through the circuit since connect.
    pub bytes_sent: u64,
    /// Bytes received through the circuit since connect.
    pub bytes_recv: u64,
    /// Unix timestamp when connected (seconds since epoch).
    pub connected_at: Option<i64>,
    /// Daemon version string.
    pub version: String,
}

impl DaemonStatus {
    pub fn disconnected() -> Self {
        Self {
            state: "disconnected".into(),
            level: None,
            level_name: None,
            circuit: None,
            interface: None,
            bytes_sent: 0,
            bytes_recv: 0,
            connected_at: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}
