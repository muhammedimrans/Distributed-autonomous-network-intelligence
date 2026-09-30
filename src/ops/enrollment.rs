//! Node enrollment (ADR 0041): `zero node enroll init | activate | status`.
//!
//! The Rust binary is the authoritative implementation; any npm/npx wrapper only
//! selects and executes this binary. Nothing here defines a new protocol feature:
//!
//! - identity and the signed descriptor are `node_install` / `relay_publish` (unchanged);
//! - the admission credential is ADR 0034's `Authorization: Bearer` token, extended
//!   with optional expiry / single-use / binding fields on the Authority side;
//! - "ACTIVE" is decided only by a dual-signature-verified consensus fetched through
//!   `DirectoryClient`, never by a local file or by descriptor acceptance.
//!
//! This module is compiled into the operator's normal release binary. It contains
//! no Admin DA / Trust Anchor server code (that stays behind `authority-live`).
//!
//! Secrets: nothing in this module reads a private key. The request artifact holds
//! the public, signed descriptor only. Access codes are accepted from stdin, a
//! 0600 file or a no-echo terminal prompt — never from a command-line argument.
#![allow(dead_code)]

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::descriptor::RelayDescriptor;
use crate::dirauth::TrustedAuthoritySet;
use crate::node_install::{self, NodeRole};

pub const ENROLLMENT_SCHEMA: u32 = 1;
pub const ACCESS_CODE_PREFIX: &str = "zpa1";
pub const MAX_REQUEST_FILE_BYTES: u64 = 512 * 1024;
pub const MAX_PROFILE_FILE_BYTES: u64 = 256 * 1024;
pub const MIN_CODE_TTL_SECS: u64 = 60;
pub const MAX_CODE_TTL_SECS: u64 = 86_400;
const MAX_ACCESS_CODE_BYTES: usize = 512;

pub const PROFILE_FILENAME: &str = "network_profile.toml";
pub const ROOTS_FILENAME: &str = "dirauth_roots.toml";
pub const STATE_FILENAME: &str = "enrollment_state.json";
pub const REQUEST_FILENAME: &str = "enrollment-request.json";

/// Flags that would put a secret on the command line. Refused outright.
const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--access-code",
    "--code",
    "--token",
    "--passphrase",
    "--password",
    "--key-passphrase",
];

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn blake2b256_hex(data: &[u8]) -> String {
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    hex::encode(out)
}

/// Write `bytes` to `path` atomically (temp file in the same directory + rename).
/// On Unix the file is created with `mode` before any data is written.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// Exclusive advisory lock on `lock_path`, held until dropped. Serialises
/// read-modify-write cycles on shared files across processes: atomic replacement
/// (`write_atomic`) prevents torn files but not lost updates, because two
/// overlapping cycles start from the same snapshot and the last rename wins.
///
/// Unix: `flock(2)` on a sibling lock file (released automatically when the file is
/// closed, including on crash). Other platforms: an exclusive-create lock file with a
/// bounded wait and stale-lock takeover.
pub struct FileLock {
    _file: std::fs::File,
    #[cfg(not(unix))]
    path: PathBuf,
}

pub fn lock_exclusive(lock_path: &Path) -> std::io::Result<FileLock> {
    if let Some(dir) = lock_path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;
        loop {
            // SAFETY: `file` owns a valid open descriptor for the whole call.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                return Ok(FileLock { _file: file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(lock_path)
            {
                Ok(f) => {
                    return Ok(FileLock {
                        _file: f,
                        path: lock_path.to_path_buf(),
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let stale = std::fs::metadata(lock_path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map(|age| age > std::time::Duration::from_secs(60))
                        .unwrap_or(false);
                    if stale {
                        let _ = std::fs::remove_file(lock_path);
                    } else if std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timed out waiting for the lock",
                        ));
                    } else {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(not(unix))]
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Network profile + trust-root bootstrap
// ---------------------------------------------------------------------------

/// A shipped, public description of one network: where to fetch the consensus,
/// where the Admin DA accepts descriptors, and the DirAuth trust roots. Contains
/// no secrets. The roots are only installed after the operator confirms their
/// fingerprint against a value obtained out of band.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub name: String,
    /// HTTPS consensus base URL (`{dir_url}/api/v1/consensus`).
    pub dir_url: String,
    /// Admin DA submission endpoint. Must be `https://host[:port][/submit]` (the Admin DA
    /// sits behind a TLS-terminating reverse proxy, ADR 0034); plain `http://` is
    /// accepted for loopback only.
    pub admin_da_submit_url: String,
    pub roots: TrustedAuthoritySet,
}

impl NetworkProfile {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 64
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err("profile name must be 1-64 chars of [A-Za-z0-9_-]".into());
        }
        node_install::validate_unit_dir_url(&self.dir_url)
            .map_err(|e| format!("profile dir_url: {e}"))?;
        crate::relay_publish::normalize_submit_url(&self.admin_da_submit_url)?;
        validate_roots(&self.roots)
    }

    /// The normalised submission URL (HTTPS, or loopback HTTP only).
    pub fn submit_url(&self) -> Result<String, String> {
        crate::relay_publish::normalize_submit_url(&self.admin_da_submit_url)
    }

    pub fn from_toml_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot read network profile {}: {e}", path.display()))?;
        if meta.len() > MAX_PROFILE_FILE_BYTES {
            return Err(format!(
                "network profile {} is too large ({} bytes)",
                path.display(),
                meta.len()
            ));
        }
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read network profile {}: {e}", path.display()))?;
        let profile: NetworkProfile =
            toml::from_str(&raw).map_err(|e| format!("network profile is not valid TOML: {e}"))?;
        profile.validate()?;
        Ok(profile)
    }
}

fn validate_roots(set: &TrustedAuthoritySet) -> Result<(), String> {
    if set.authorities.is_empty() {
        return Err("trust roots: no authorities".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for a in &set.authorities {
        if !ids.insert(a.key_id.as_str()) {
            return Err(format!("trust roots: duplicate key_id '{}'", a.key_id));
        }
        if a.ml_dsa65_pk().map(|k| k.len()).unwrap_or(0) != 1952 {
            return Err(format!(
                "trust roots: '{}' ML-DSA-65 key is malformed",
                a.key_id
            ));
        }
        if a.ed25519_pk().is_err() {
            return Err(format!(
                "trust roots: '{}' Ed25519 key is malformed",
                a.key_id
            ));
        }
    }
    if set.k == 0 || set.k > set.n() {
        return Err(format!(
            "trust roots: threshold k={} must be between 1 and the {} active authorities",
            set.k,
            set.n()
        ));
    }
    Ok(())
}

/// Deterministic fingerprint of a trust-root set (BLAKE2b-256, hex). Published by
/// the network operator over a channel independent of the package; the operator
/// passes it to `enroll init --roots-fingerprint`.
pub fn roots_fingerprint(set: &TrustedAuthoritySet) -> String {
    let mut auths: Vec<_> = set.authorities.iter().collect();
    auths.sort_by(|a, b| a.key_id.cmp(&b.key_id));
    let mut s = format!("zero-dirauth-roots-v1\nk={}\n", set.k);
    for a in auths {
        s.push_str(&format!(
            "{}|{}|{}|{}\n",
            a.key_id,
            a.ml_dsa65_pk_hex.to_ascii_lowercase(),
            a.ed25519_pk_hex.to_ascii_lowercase(),
            a.revoked
        ));
    }
    blake2b256_hex(s.as_bytes())
}

/// Install `profile` into `dir` (`~/.zero_protocol`): write `dirauth_roots.toml` and
/// `network_profile.toml`, but only if `expected_fingerprint` matches the roots.
/// An existing, different `dirauth_roots.toml` is never overwritten (fail closed).
pub fn install_network_profile(
    profile: &NetworkProfile,
    expected_fingerprint: &str,
    dir: &Path,
) -> Result<(), String> {
    profile.validate()?;
    let computed = roots_fingerprint(&profile.roots);
    if !computed.eq_ignore_ascii_case(expected_fingerprint.trim()) {
        return Err(format!(
            "trust-root fingerprint mismatch: the profile's roots hash to {computed}, which does \
             not match --roots-fingerprint. Obtain the fingerprint from the network operator over \
             an independent channel; do not copy it from this message."
        ));
    }
    let roots_path = dir.join(ROOTS_FILENAME);
    if roots_path.exists() {
        let existing = std::fs::read_to_string(&roots_path)
            .ok()
            .and_then(|s| toml::from_str::<TrustedAuthoritySet>(&s).ok());
        match existing {
            Some(e) if e == profile.roots => {}
            _ => {
                return Err(format!(
                    "{} already exists and differs from this profile's roots; refusing to replace \
                     trust roots automatically",
                    roots_path.display()
                ))
            }
        }
    } else {
        let toml_str = toml::to_string_pretty(&profile.roots)
            .map_err(|e| format!("serialize trust roots: {e}"))?;
        write_atomic(&roots_path, toml_str.as_bytes(), 0o644)
            .map_err(|e| format!("write {}: {e}", roots_path.display()))?;
    }
    let profile_toml =
        toml::to_string_pretty(profile).map_err(|e| format!("serialize profile: {e}"))?;
    write_atomic(&dir.join(PROFILE_FILENAME), profile_toml.as_bytes(), 0o644)
        .map_err(|e| format!("write network profile: {e}"))
}

pub fn load_installed_profile(dir: &Path) -> Result<NetworkProfile, String> {
    NetworkProfile::from_toml_file(&dir.join(PROFILE_FILENAME))
}

// ---------------------------------------------------------------------------
// Enrollment request artifact (file hand-off; public data only)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub contact: String,
    pub provider: String,
    pub region: String,
    pub notes: String,
}

/// The file an operator hands to the Developer. It carries the dual-signed
/// `RelayDescriptor` (public keys + signatures — proof of possession) and
/// informational metadata. It never contains private keys, `node.toml`, a
/// passphrase or an access code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub schema: u32,
    /// BLAKE2b-256 (hex) of this struct serialized with `request_id` empty.
    pub request_id: String,
    pub created_at: u64,
    pub role: String,
    /// Local listen address (informational).
    pub bind_addr: String,
    /// Externally reachable `ip:port`; must equal the descriptor's single endpoint.
    pub announce_endpoint: String,
    pub contact: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub notes: String,
    pub descriptor: RelayDescriptor,
}

fn has_bad_control(s: &str, allow_newline: bool) -> bool {
    s.chars()
        .any(|c| c.is_control() && !(allow_newline && (c == '\n' || c == '\r')))
}

/// Normalised `ip:port` for a descriptor endpoint (IPv6 bracketed).
pub fn endpoint_string(ip: &str, port: u16) -> Option<String> {
    ip.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port).to_string())
}

impl EnrollmentRequest {
    pub fn compute_id(&self) -> String {
        let mut c = self.clone();
        c.request_id = String::new();
        blake2b256_hex(&serde_json::to_vec(&c).unwrap_or_default())
    }

    pub fn fingerprint(&self) -> &str {
        &self.descriptor.fingerprint
    }

    pub fn build(
        role: &NodeRole,
        bind_addr: &str,
        announce_endpoint: &str,
        meta: RequestMeta,
        descriptor: RelayDescriptor,
        now: u64,
    ) -> Result<Self, String> {
        let mut req = EnrollmentRequest {
            schema: ENROLLMENT_SCHEMA,
            request_id: String::new(),
            created_at: now,
            role: role.as_str().to_string(),
            bind_addr: bind_addr.to_string(),
            announce_endpoint: announce_endpoint.to_string(),
            contact: meta.contact,
            provider: meta.provider,
            region: meta.region,
            notes: meta.notes,
            descriptor,
        };
        req.request_id = req.compute_id();
        req.validate()?;
        Ok(req)
    }

    /// Structural and cryptographic validation. Everything the reviewer relies on
    /// comes from the signed descriptor; metadata is informational only.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != ENROLLMENT_SCHEMA {
            return Err(format!("unsupported request schema {}", self.schema));
        }
        if NodeRole::from_str(&self.role).is_none() {
            return Err(format!("unknown role '{}'", self.role));
        }
        if self.contact.trim().is_empty() || self.contact.len() > 256 {
            return Err("contact is required (1-256 chars)".into());
        }
        if self.provider.len() > 128 || self.region.len() > 128 || self.notes.len() > 1024 {
            return Err("provider/region/notes exceed their length limits".into());
        }
        if has_bad_control(&self.contact, false)
            || has_bad_control(&self.provider, false)
            || has_bad_control(&self.region, false)
            || has_bad_control(&self.notes, true)
        {
            return Err("request text fields must not contain control characters".into());
        }
        if self.request_id != self.compute_id() {
            return Err("request_id does not match the request contents".into());
        }
        node_install::validate_listen_addr(&self.bind_addr)
            .map_err(|e| format!("bind_addr: {e}"))?;
        node_install::validate_bind_addr(&self.announce_endpoint)
            .map_err(|e| format!("announce_endpoint: {e}"))?;
        let d = &self.descriptor;
        if !d.verify() {
            return Err("descriptor signature does not verify".into());
        }
        let ml_pk = d
            .identity
            .iter()
            .find(|k| k.alg == crate::descriptor::ALG_ML_DSA65)
            .and_then(|k| hex::decode(&k.key).ok())
            .ok_or("descriptor has no ML-DSA-65 identity key")?;
        if d.fingerprint != crate::descriptor::fingerprint_from_ml_dsa65_pk(&ml_pk) {
            return Err("descriptor fingerprint does not match its identity key".into());
        }
        if d.roles.len() != 1 || d.roles[0] != self.role {
            return Err("descriptor roles do not match the requested role".into());
        }
        if d.endpoints.len() != 1 {
            return Err("descriptor must advertise exactly one endpoint".into());
        }
        let ep = &d.endpoints[0];
        let ep_str = endpoint_string(&ep.ip, ep.port).ok_or("descriptor endpoint is not an IP")?;
        let announce: SocketAddr = self
            .announce_endpoint
            .parse()
            .map_err(|_| "announce_endpoint is not ip:port")?;
        if ep_str != announce.to_string() {
            return Err("descriptor endpoint does not match announce_endpoint".into());
        }
        Ok(())
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot read request {}: {e}", path.display()))?;
        if meta.len() > MAX_REQUEST_FILE_BYTES {
            return Err(format!("request file is too large ({} bytes)", meta.len()));
        }
        let raw = std::fs::read(path)
            .map_err(|e| format!("cannot read request {}: {e}", path.display()))?;
        let req: EnrollmentRequest =
            serde_json::from_slice(&raw).map_err(|e| format!("request is not valid JSON: {e}"))?;
        req.validate()?;
        Ok(req)
    }

    pub fn to_json_pretty(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("serialize request: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Operator-local state (no secrets)
// ---------------------------------------------------------------------------

/// Stages the operator's machine can know locally. Approval, rejection and code
/// issuance happen on the Authority side and reach the operator out of band; the
/// only network-derived stages are `AuthorityAccepted` (HTTP 200) and `Active`
/// (verified consensus membership).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    RequestCreated,
    AuthorityAccepted,
    Active,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalState {
    pub schema: u32,
    pub role: String,
    pub fingerprint: String,
    pub request_id: String,
    pub request_path: String,
    pub announce_endpoint: String,
    pub stage: Stage,
    pub updated_at: u64,
    #[serde(default)]
    pub last_error: String,
}

pub fn state_path(dir: &Path) -> PathBuf {
    dir.join(STATE_FILENAME)
}

pub fn save_state(dir: &Path, st: &LocalState) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(st).map_err(|e| format!("serialize state: {e}"))?;
    write_atomic(&state_path(dir), &json, 0o600).map_err(|e| format!("write state: {e}"))
}

pub fn load_state(dir: &Path) -> Result<Option<LocalState>, String> {
    match std::fs::read(state_path(dir)) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("enrollment state is corrupt: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read enrollment state: {e}")),
    }
}

// ---------------------------------------------------------------------------
// Access code envelope (client-side pre-check only; the Admin DA is authoritative)
// ---------------------------------------------------------------------------

/// `zpa1.<request_id>.<expires_at>.<token>`. The token is the ADR 0034 bearer
/// token; the envelope only lets the operator's binary reject a code for a
/// different request or an expired code before any network call.
pub struct AccessCode {
    pub request_id: String,
    pub expires_at: u64,
    token: Zeroizing<String>,
}

impl std::fmt::Debug for AccessCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessCode")
            .field("request_id", &self.request_id)
            .field("expires_at", &self.expires_at)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl AccessCode {
    /// The bearer token to present to the Admin DA.
    pub fn token(&self) -> &str {
        &self.token
    }
}

pub fn encode_access_code(request_id: &str, expires_at: u64, token: &str) -> String {
    format!("{ACCESS_CODE_PREFIX}.{request_id}.{expires_at}.{token}")
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_access_code(raw: &str) -> Result<AccessCode, String> {
    let parts: Vec<&str> = raw.trim().split('.').collect();
    if parts.len() != 4 || parts[0] != ACCESS_CODE_PREFIX {
        return Err("malformed access code".into());
    }
    if !is_hex64(parts[1]) || !is_hex64(parts[3]) {
        return Err("malformed access code".into());
    }
    let expires_at: u64 = parts[2]
        .parse()
        .map_err(|_| "malformed access code".to_string())?;
    Ok(AccessCode {
        request_id: parts[1].to_ascii_lowercase(),
        expires_at,
        token: Zeroizing::new(parts[3].to_ascii_lowercase()),
    })
}

/// `30m`, `2h`, `90s`, `1d` -> seconds, bounded to [`MIN_CODE_TTL_SECS`, `MAX_CODE_TTL_SECS`].
pub fn parse_ttl(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.len() < 2 {
        return Err("ttl must look like 30m, 2h, 90s or 1d".into());
    }
    let (num, unit) = s.split_at(s.len() - 1);
    let n: u64 = num
        .parse()
        .map_err(|_| "ttl must look like 30m, 2h, 90s or 1d".to_string())?;
    let secs = match unit {
        "s" => n,
        "m" => n.saturating_mul(60),
        "h" => n.saturating_mul(3600),
        "d" => n.saturating_mul(86_400),
        _ => return Err("ttl must look like 30m, 2h, 90s or 1d".into()),
    };
    if !(MIN_CODE_TTL_SECS..=MAX_CODE_TTL_SECS).contains(&secs) {
        return Err(format!(
            "ttl must be between {MIN_CODE_TTL_SECS}s and {MAX_CODE_TTL_SECS}s"
        ));
    }
    Ok(secs)
}

// ---------------------------------------------------------------------------
// Secure secret input (never argv)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeSource {
    Stdin,
    File(PathBuf),
    Prompt,
}

/// Refuse any flag that would place a secret on the command line.
pub fn reject_secret_args(args: &[String]) -> Result<(), String> {
    for a in args {
        let flag = a.split('=').next().unwrap_or(a);
        if FORBIDDEN_SECRET_FLAGS.contains(&flag) {
            return Err(format!(
                "refusing {flag}: secrets must not be passed as command-line arguments \
                 (use --access-code-stdin, --access-code-file, or the interactive prompt; \
                 the key passphrase is read from ZERO_KEY_PASSPHRASE in the environment)"
            ));
        }
    }
    Ok(())
}

fn read_line_limited(r: &mut dyn Read) -> Result<Zeroizing<String>, String> {
    let mut buf = Zeroizing::new(Vec::<u8>::new());
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= MAX_ACCESS_CODE_BYTES {
                    return Err("access code input is too long".into());
                }
                buf.push(byte[0]);
            }
            Err(e) => return Err(format!("read access code: {e}")),
        }
    }
    let s = String::from_utf8(buf.to_vec())
        .map_err(|_| "access code is not valid UTF-8".to_string())?;
    Ok(Zeroizing::new(s.trim().to_string()))
}

#[cfg(unix)]
fn read_hidden_line() -> Result<Zeroizing<String>, String> {
    struct Restore(libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: restoring the terminal attributes previously read for fd 0.
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0);
            }
        }
    }
    // SAFETY: plain libc termios calls on fd 0; `termios` is a C struct for which an
    // all-zero value is valid storage that tcgetattr fully initialises.
    unsafe {
        if libc::isatty(libc::STDIN_FILENO) == 0 {
            return Err(
                "no terminal available: use --access-code-stdin or --access-code-file".into(),
            );
        }
        let mut old: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut old) != 0 {
            return Err("cannot read terminal attributes".into());
        }
        let mut noecho = old;
        noecho.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &noecho) != 0 {
            return Err("cannot disable terminal echo".into());
        }
        let _restore = Restore(old);
        eprint!("Access code (input hidden): ");
        let line = read_line_limited(&mut std::io::stdin());
        eprintln!();
        line
    }
}

#[cfg(not(unix))]
fn read_hidden_line() -> Result<Zeroizing<String>, String> {
    Err("interactive hidden input is not supported on this platform: use --access-code-stdin or --access-code-file".into())
}

pub fn read_access_code_text(src: &CodeSource) -> Result<Zeroizing<String>, String> {
    match src {
        CodeSource::Stdin => read_line_limited(&mut std::io::stdin()),
        CodeSource::File(path) => {
            let meta = std::fs::metadata(path)
                .map_err(|e| format!("cannot read access-code file {}: {e}", path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(format!(
                        "access-code file {} is readable by other users; chmod 600 it first",
                        path.display()
                    ));
                }
            }
            if meta.len() as usize > MAX_ACCESS_CODE_BYTES {
                return Err("access-code file is too large".into());
            }
            let s = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read access-code file {}: {e}", path.display()))?;
            Ok(Zeroizing::new(s.trim().to_string()))
        }
        CodeSource::Prompt => read_hidden_line(),
    }
}

// ---------------------------------------------------------------------------
// Consensus membership (ACTIVE) — verified path only
// ---------------------------------------------------------------------------

/// Why a verified consensus could not be obtained. Each kind means something
/// different to an operator, so they are never collapsed into one vague failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusUnavailable {
    /// Local configuration: trust roots or the directory URL are missing/invalid.
    NotConfigured(String),
    /// No connection to the directory (refused, timeout, DNS, TLS).
    DirectoryUnreachable(String),
    /// The directory answered but has no consensus to serve yet (HTTP 404/503).
    NotPublishedYet(u16),
    /// The directory answered with some other error status.
    DirectoryError(u16),
    /// A document was served but FAILED verification (tampered, signed by other
    /// authorities, expired, rolled back). It must not be trusted.
    FailedVerification(String),
}

impl std::fmt::Display for ConsensusUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConfigured(m) => write!(f, "not configured: {m}"),
            Self::DirectoryUnreachable(m) => write!(f, "directory unreachable: {m}"),
            Self::NotPublishedYet(s) => {
                write!(
                    f,
                    "the directory has not published a consensus yet (HTTP {s})"
                )
            }
            Self::DirectoryError(s) => write!(f, "directory error: HTTP {s}"),
            Self::FailedVerification(m) => write!(f, "consensus FAILED verification: {m}"),
        }
    }
}

impl From<crate::directory::DirectoryFetchError> for ConsensusUnavailable {
    fn from(e: crate::directory::DirectoryFetchError) -> Self {
        use crate::directory::DirectoryFetchError as E;
        match e {
            E::Unreachable(_) | E::ReadFailure(_) => Self::DirectoryUnreachable(e.to_string()),
            E::ServerError { status } if status == 404 || status == 503 => {
                Self::NotPublishedYet(status)
            }
            E::ServerError { status } => Self::DirectoryError(status),
            other => Self::FailedVerification(other.to_string()),
        }
    }
}

/// Construct the existing `DirectoryClient` for `dir_url`, returning an error instead
/// of panicking when the URL is insecure or the DirAuth trust roots are missing
/// (`DirectoryClient::new` panics on both). The client loads the trust roots from
/// `~/.zero_protocol/dirauth_roots.toml` at construction.
pub fn directory_client_for(dir_url: &str) -> Result<crate::directory::DirectoryClient, String> {
    crate::url_validation::validate_directory_url(dir_url)?;
    TrustedAuthoritySet::load().map_err(|e| format!("trust roots unavailable: {e}"))?;
    Ok(crate::directory::DirectoryClient::new(dir_url))
}

/// Fetch and verify the consensus (dual ML-DSA-65 + Ed25519, >= k trusted
/// authorities, period/prev_hash/validity checks) via the existing
/// `DirectoryClient`, returning its node list.
pub async fn fetch_verified_nodes(
    dir_url: &str,
) -> Result<crate::directory::NodeList, ConsensusUnavailable> {
    directory_client_for(dir_url)
        .map_err(ConsensusUnavailable::NotConfigured)?
        .fetch_nodes()
        .await
        .map_err(ConsensusUnavailable::from)
}

pub fn all_nodes(
    nl: &crate::directory::NodeList,
) -> impl Iterator<Item = &crate::directory::RemoteNode> {
    nl.guards
        .iter()
        .chain(nl.relays.iter())
        .chain(nl.mix_nodes.iter())
        .chain(nl.exits.iter())
}

/// True only if `fingerprint` is present in the (already verified) node list and
/// not marked revoked.
pub fn is_listed(nl: &crate::directory::NodeList, fingerprint: &str) -> bool {
    all_nodes(nl).any(|n| n.fingerprint == fingerprint && !n.revoked)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusView {
    NotEnrolled,
    RequestCreated,
    WaitingForConsensus,
    Active,
    RemovedFromConsensus,
    /// Consensus could not be verified; state is unchanged and ACTIVE is not claimed.
    Unverifiable(ConsensusUnavailable),
}

impl StatusView {
    pub fn label(&self) -> &'static str {
        match self {
            StatusView::NotEnrolled => "NOT_ENROLLED",
            StatusView::RequestCreated => "REQUEST_CREATED",
            StatusView::WaitingForConsensus => "WAITING_FOR_CONSENSUS",
            StatusView::Active => "ACTIVE",
            StatusView::RemovedFromConsensus => "REMOVED_FROM_CONSENSUS",
            StatusView::Unverifiable(_) => "UNVERIFIABLE",
        }
    }
}

/// Pure status decision. `ACTIVE` requires `consensus` to be a verified node list
/// that lists the fingerprint; descriptor acceptance alone never yields ACTIVE.
pub fn classify_status(
    stage: Stage,
    fingerprint: &str,
    consensus: &Result<crate::directory::NodeList, ConsensusUnavailable>,
) -> StatusView {
    match stage {
        Stage::RequestCreated => StatusView::RequestCreated,
        Stage::AuthorityAccepted | Stage::Active => match consensus {
            // Accepted by the Authority and the directory simply has nothing published
            // yet (cold start): that is "waiting", not a failure.
            Err(ConsensusUnavailable::NotPublishedYet(_)) if stage == Stage::AuthorityAccepted => {
                StatusView::WaitingForConsensus
            }
            Err(e) => StatusView::Unverifiable(e.clone()),
            Ok(nl) if is_listed(nl, fingerprint) => StatusView::Active,
            Ok(_) if stage == Stage::Active => StatusView::RemovedFromConsensus,
            Ok(_) => StatusView::WaitingForConsensus,
        },
    }
}

// ---------------------------------------------------------------------------
// CLI drivers
// ---------------------------------------------------------------------------

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn default_bind(role: &NodeRole) -> String {
    let port = match role {
        NodeRole::Guard => 9001,
        NodeRole::Mix => 9002,
        NodeRole::Exit => 9004,
    };
    format!("0.0.0.0:{port}")
}

fn print_enroll_usage() {
    eprintln!("\nUsage:");
    eprintln!("  zero node enroll init --role <guard|mix|exit> --announce <public-ip:port> \\");
    eprintln!("       --network <profile.toml> --roots-fingerprint <hex> --contact <text> \\");
    eprintln!("       [--bind <addr>] [--provider <t>] [--region <t>] [--notes <t>] \\");
    eprintln!("       [--out <request.json>] [--no-service] [--start-service]");
    eprintln!("  zero node enroll activate [--access-code-stdin | --access-code-file <path>]");
    eprintln!("  zero node enroll status");
    eprintln!("  zero node enroll fingerprint --network <profile.toml>   (network operator: print the roots fingerprint)");
    eprintln!();
    eprintln!("Access codes and the key passphrase are never accepted as arguments.");
    eprintln!("The passphrase is read from ZERO_KEY_PASSPHRASE in the environment.\n");
}

/// Entry point for `zero node enroll ...`. `args` is the full argv. Returns the
/// process exit code.
pub async fn run_enroll(args: &[String]) -> i32 {
    if let Err(e) = reject_secret_args(args) {
        eprintln!("error: {e}");
        return 2;
    }
    let res = match args.get(3).map(String::as_str) {
        Some("init") => cmd_init(args),
        Some("activate") => cmd_activate(args).await,
        Some("status") => cmd_status().await,
        Some("fingerprint") => cmd_fingerprint(args),
        _ => {
            print_enroll_usage();
            return 2;
        }
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// `zero node enroll fingerprint --network <profile.toml>`: print the trust-root
/// fingerprint for the network operator to publish over an independent channel.
/// Operators must NOT take the value they pass to `init --roots-fingerprint` from
/// the same package the profile came from, or the check proves nothing.
fn cmd_fingerprint(args: &[String]) -> Result<i32, String> {
    let network = arg_value(args, "--network").ok_or("--network <profile.toml> is required")?;
    let profile = NetworkProfile::from_toml_file(Path::new(&network))?;
    println!("network      : {}", profile.name);
    println!(
        "authorities  : {} (threshold k={})",
        profile.roots.n(),
        profile.roots.k
    );
    println!("roots-fingerprint: {}", roots_fingerprint(&profile.roots));
    eprintln!("Publish this value over a channel independent of the profile's distribution.");
    Ok(0)
}

fn cmd_init(args: &[String]) -> Result<i32, String> {
    let role_str = arg_value(args, "--role").ok_or("--role <guard|mix|exit> is required")?;
    let role = NodeRole::from_str(&role_str)
        .ok_or_else(|| format!("unknown role '{role_str}': use guard, mix or exit"))?;
    let announce = arg_value(args, "--announce")
        .ok_or("--announce <public-ip:port> is required (the address operators will reach)")?;
    let network = arg_value(args, "--network").ok_or("--network <profile.toml> is required")?;
    let fingerprint = arg_value(args, "--roots-fingerprint")
        .ok_or("--roots-fingerprint <hex> is required (obtain it from the network operator)")?;
    let contact = arg_value(args, "--contact").ok_or("--contact <text> is required")?;
    let explicit_bind = arg_value(args, "--bind");
    let meta = RequestMeta {
        contact,
        provider: arg_value(args, "--provider").unwrap_or_default(),
        region: arg_value(args, "--region").unwrap_or_default(),
        notes: arg_value(args, "--notes").unwrap_or_default(),
    };
    let no_service = has_flag(args, "--no-service");
    let dir = node_install::config_dir();

    // 1. Network profile + trust roots (fingerprint-checked before anything is written).
    let profile = NetworkProfile::from_toml_file(Path::new(&network))?;
    install_network_profile(&profile, &fingerprint, &dir)?;
    println!(
        "[enroll] network profile '{}' installed; trust roots verified",
        profile.name
    );

    // 2. Identity: reuse an existing one (never re-key silently) or create it.
    let identity = match node_install::load_node_config() {
        Some(mut cfg) => {
            if cfg.identity.role != role {
                return Err(format!(
                    "an existing node identity has role '{}', not '{}'; refusing to re-key",
                    cfg.identity.role.as_str(),
                    role.as_str()
                ));
            }
            let bind = explicit_bind
                .clone()
                .unwrap_or_else(|| cfg.identity.bind_addr.clone());
            if bind != cfg.identity.bind_addr {
                return Err(format!(
                    "existing identity listens on {}; --bind {bind} differs (reinstall to change it)",
                    cfg.identity.bind_addr
                ));
            }
            node_install::resolve_announce_addr(&bind, Some(&announce))?;
            cfg.announce_addr = announce.clone();
            cfg.dir_url = profile.dir_url.clone();
            node_install::write_node_config(&cfg)
                .map_err(|e| format!("update node config: {e}"))?;
            if !no_service {
                let unit =
                    node_install::generate_systemd_unit_with(&role, &bind, Some(&profile.dir_url));
                let _ = node_install::write_systemd_unit(&role, &unit);
                let _ = node_install::enable_systemd_unit(&role);
            }
            println!("[enroll] reusing the existing node identity");
            cfg.identity
        }
        None => {
            let bind = explicit_bind.clone().unwrap_or_else(|| default_bind(&role));
            let opts = node_install::InstallOptions {
                bind_addr: bind,
                announce_addr: Some(announce.clone()),
                dir_url: Some(profile.dir_url.clone()),
                write_service: !no_service,
            };
            node_install::install_node_with(role.clone(), &opts)?.0
        }
    };

    // 3. Strict descriptor build (the install step above is best-effort).
    let desc =
        crate::relay_publish::build_self_descriptor_for(&identity, &announce).map_err(|e| {
            format!(
                "could not build the signed descriptor: {e} (if the key files are protected, \
                 set ZERO_KEY_PASSPHRASE in the environment — never as an argument)"
            )
        })?;
    crate::relay_publish::write_self_descriptor(&desc)
        .map_err(|e| format!("could not write descriptor.json: {e}"))?;

    // 4. Request artifact (public data only) + local state.
    let req = EnrollmentRequest::build(
        &role,
        &identity.bind_addr,
        &announce,
        meta,
        desc,
        now_unix(),
    )?;
    let out = arg_value(args, "--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| dir.join("enrollment").join(REQUEST_FILENAME));
    let json = req.to_json_pretty()?;
    write_atomic(&out, json.as_bytes(), 0o644)
        .map_err(|e| format!("write request {}: {e}", out.display()))?;
    save_state(
        &dir,
        &LocalState {
            schema: ENROLLMENT_SCHEMA,
            role: role.as_str().to_string(),
            fingerprint: req.fingerprint().to_string(),
            request_id: req.request_id.clone(),
            request_path: out.display().to_string(),
            announce_endpoint: announce.clone(),
            stage: Stage::RequestCreated,
            updated_at: now_unix(),
            last_error: String::new(),
        },
    )?;

    if has_flag(args, "--start-service") {
        start_service(&role);
    }

    println!();
    println!("Enrollment request created");
    println!("  Role         : {}", role.as_str());
    println!("  Fingerprint  : {}", req.fingerprint());
    println!("  Bind         : {}", identity.bind_addr);
    println!("  Announce     : {announce}");
    println!("  Request ID   : {}", req.request_id);
    println!("  Request file : {}", out.display());
    println!();
    println!("Next:");
    println!(
        "  1. Make sure the node is running and UDP {announce} is reachable from the internet"
    );
    println!("     (systemctl start zero-{}.service).", role.as_str());
    println!("  2. Send the request file above to the Developer. It contains no secrets.");
    println!("  3. When the Admin gives you an access code: zero node enroll activate --access-code-stdin");
    Ok(0)
}

fn start_service(role: &NodeRole) {
    #[cfg(target_os = "linux")]
    {
        let unit = format!("zero-{}.service", role.as_str());
        match std::process::Command::new("systemctl")
            .args(["start", &unit])
            .output()
        {
            Ok(o) if o.status.success() => println!("[enroll] started {unit}"),
            Ok(o) => eprintln!(
                "[enroll] could not start {unit}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => eprintln!("[enroll] could not run systemctl: {e}"),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = role;
        eprintln!("[enroll] --start-service is only supported on Linux (systemd)");
    }
}

fn code_source_from_args(args: &[String]) -> CodeSource {
    if has_flag(args, "--access-code-stdin") {
        CodeSource::Stdin
    } else if let Some(p) = arg_value(args, "--access-code-file") {
        CodeSource::File(PathBuf::from(p))
    } else {
        CodeSource::Prompt
    }
}

async fn cmd_activate(args: &[String]) -> Result<i32, String> {
    let dir = node_install::config_dir();
    let mut st =
        load_state(&dir)?.ok_or("no enrollment in progress: run `zero node enroll init` first")?;
    match st.stage {
        Stage::AuthorityAccepted | Stage::Active => {
            println!(
                "This node's descriptor was already accepted by the Authority. Run \
                 `zero node enroll status` to follow consensus publication."
            );
            return Ok(0);
        }
        Stage::RequestCreated => {}
    }

    // Local consistency: request file, descriptor on disk and identity must agree.
    let req = EnrollmentRequest::from_file(Path::new(&st.request_path))?;
    if req.request_id != st.request_id || req.fingerprint() != st.fingerprint {
        return Err(
            "the request file no longer matches the recorded enrollment; re-run init".into(),
        );
    }
    let desc = crate::relay_publish::read_self_descriptor()
        .ok_or("descriptor.json is missing; re-run `zero node enroll init`")?;
    if desc != req.descriptor {
        return Err(
            "descriptor.json differs from the descriptor in the request; re-run init".into(),
        );
    }
    if let Some(cfg) = node_install::load_node_config() {
        if cfg.identity.role.as_str() != req.role {
            return Err("the node's configured role does not match the request".into());
        }
    } else {
        return Err("node.toml is missing; re-run `zero node enroll init`".into());
    }

    // Access code: secure input only, then local binding/expiry pre-checks.
    let raw = read_access_code_text(&code_source_from_args(args))?;
    let code = parse_access_code(&raw)?;
    drop(raw);
    if code.request_id != req.request_id {
        return Err("this access code was issued for a different enrollment request".into());
    }
    if code.expires_at <= now_unix() {
        return Err("this access code has expired; ask the Admin to issue a new one".into());
    }

    // Submit over the existing wire (POST /submit + bearer). The Admin DA is the
    // authority on token validity, single use and request/fingerprint/role/endpoint binding.
    let profile = load_installed_profile(&dir)
        .map_err(|e| format!("network profile unavailable ({e}); re-run init"))?;
    // HTTPS (or loopback HTTP) only: the access code is never sent in cleartext to a
    // remote host. See `relay_publish::normalize_submit_url`.
    let status = crate::relay_publish::submit_descriptor(
        &profile.admin_da_submit_url,
        &desc,
        Some(code.token()),
    )
    .await?;
    match status {
        200 => {
            st.stage = Stage::AuthorityAccepted;
            st.updated_at = now_unix();
            st.last_error.clear();
            save_state(&dir, &st)?;
            println!("Descriptor accepted by the Authority (fingerprint {}).", st.fingerprint);
            println!("The node is NOT active yet: it appears in the network only after the next");
            println!("consensus publication. Run `zero node enroll status` to follow it.");
            Ok(0)
        }
        403 => {
            st.last_error = "authority rejected the access code".into();
            st.updated_at = now_unix();
            let _ = save_state(&dir, &st);
            Err("the Authority rejected the submission (invalid, expired, already-used or \
                 mismatched access code)"
                .into())
        }
        429 => Err("the Authority rate-limited or refused this descriptor; wait and retry with the same code".into()),
        other => Err(format!("unexpected Admin DA response: HTTP {other}")),
    }
}

async fn cmd_status() -> Result<i32, String> {
    let dir = node_install::config_dir();
    let Some(mut st) = load_state(&dir)? else {
        println!("Status: {}", StatusView::NotEnrolled.label());
        println!(
            "No enrollment found in {}. Run `zero node enroll init`.",
            dir.display()
        );
        return Ok(1);
    };
    let profile = load_installed_profile(&dir).ok();
    let consensus = match (&profile, st.stage) {
        (_, Stage::RequestCreated) => Err(ConsensusUnavailable::NotConfigured(
            "not queried before activation".to_string(),
        )),
        (Some(p), _) => fetch_verified_nodes(&p.dir_url).await,
        (None, _) => Err(ConsensusUnavailable::NotConfigured(
            "network profile missing; re-run `zero node enroll init`".to_string(),
        )),
    };
    let view = classify_status(st.stage, &st.fingerprint, &consensus);

    println!("Enrollment status");
    println!("  Role         : {}", st.role);
    println!("  Fingerprint  : {}", st.fingerprint);
    println!("  Request ID   : {}", st.request_id);
    println!("  Status       : {}", view.label());
    match &view {
        StatusView::RequestCreated => {
            println!("  Waiting for an Authority-issued access code, then run:");
            println!("  zero node enroll activate --access-code-stdin");
        }
        StatusView::WaitingForConsensus => {
            println!("  Accepted by the Authority; waiting for the next consensus publication");
            println!("  (up to about an hour in production). Not active yet.");
            if let Err(ConsensusUnavailable::NotPublishedYet(_)) = &consensus {
                println!("  The directory has not published a consensus yet.");
            } else {
                println!("  A verified consensus was fetched and does not list this node yet.");
            }
        }
        StatusView::Active => {
            println!("  Present in the signature-verified consensus.");
            if st.stage != Stage::Active {
                st.stage = Stage::Active;
                st.updated_at = now_unix();
                let _ = save_state(&dir, &st);
            }
        }
        StatusView::RemovedFromConsensus => {
            println!(
                "  Was active but is no longer in the verified consensus (revoked or dropped)."
            );
        }
        StatusView::Unverifiable(why) => {
            println!("  Could not obtain a verified consensus: {why}");
            println!("  ACTIVE is not claimed.");
            match why {
                ConsensusUnavailable::FailedVerification(_) => {
                    println!("  Do NOT trust what the directory served; check the network profile and roots.");
                }
                ConsensusUnavailable::NotConfigured(_) => {
                    println!("  Re-run `zero node enroll init` with the network profile.");
                }
                _ => println!("  Retry later; local enrollment state is unchanged."),
            }
        }
        StatusView::NotEnrolled => {}
    }
    #[cfg(target_os = "linux")]
    if let Some(role) = NodeRole::from_str(&st.role) {
        if let Ok(o) = std::process::Command::new("systemctl")
            .args(["is-active", &format!("zero-{}.service", role.as_str())])
            .output()
        {
            println!(
                "  Local service: {}",
                String::from_utf8_lossy(&o.stdout).trim()
            );
        }
    }
    Ok(match view {
        StatusView::Active | StatusView::WaitingForConsensus | StatusView::RequestCreated => 0,
        StatusView::Unverifiable(_) => 3,
        _ => 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::directory::{NodeList, RemoteNode};

    fn fixture_profile(name: &str) -> NetworkProfile {
        NetworkProfile {
            name: name.to_string(),
            dir_url: "https://dir.example.net".to_string(),
            admin_da_submit_url: "https://admin.example.net/submit".to_string(),
            roots: TrustedAuthoritySet::dev_fixture(),
        }
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "zero_enroll_{tag}_{}_{}",
            std::process::id(),
            now_unix()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn signed_request(
        role: NodeRole,
        addr: &str,
    ) -> (EnrollmentRequest, node_install::NodeIdentity) {
        let id = node_install::generate_identity(role.clone(), "0.0.0.0:9001".to_string());
        let desc = crate::relay_publish::build_self_descriptor_for(&id, addr).unwrap();
        let req = EnrollmentRequest::build(
            &role,
            "0.0.0.0:9001",
            addr,
            RequestMeta {
                contact: "ops@example.net".into(),
                ..Default::default()
            },
            desc,
            1_700_000_000,
        )
        .unwrap();
        (req, id)
    }

    fn node(fp: &str, revoked: bool) -> RemoteNode {
        RemoteNode {
            public_key: String::new(),
            address: "203.0.113.5:9001".into(),
            node_type: "guard".into(),
            bandwidth: 0,
            uptime: 1.0,
            weight: 1,
            online: true,
            ed25519_pk: String::new(),
            ml_dsa65_pk: String::new(),
            x25519_pk: String::new(),
            ml_kem_768: String::new(),
            fingerprint: fp.into(),
            family: vec![],
            stake: Default::default(),
            revoked,
            network_attribution: None,
        }
    }

    fn nodelist(nodes: Vec<RemoteNode>) -> NodeList {
        NodeList {
            total_nodes: nodes.len() as u32,
            online_nodes: nodes.len() as u32,
            guards: nodes,
            relays: vec![],
            mix_nodes: vec![],
            exits: vec![],
        }
    }

    // ---- identity + request creation -------------------------------------

    #[test]
    fn request_supports_all_three_roles_and_fingerprint_exists() {
        for (role, addr) in [
            (NodeRole::Guard, "203.0.113.10:9001"),
            (NodeRole::Mix, "203.0.113.11:9002"),
            (NodeRole::Exit, "203.0.113.12:9004"),
        ] {
            let (req, _) = signed_request(role.clone(), addr);
            assert!(req.fingerprint().starts_with("b2:"));
            assert_eq!(req.role, role.as_str());
            assert_eq!(req.descriptor.roles, vec![role.as_str().to_string()]);
            req.validate().unwrap();
        }
    }

    #[test]
    fn bind_and_announce_are_captured_separately() {
        let (req, id) = signed_request(NodeRole::Guard, "203.0.113.10:9001");
        assert_eq!(req.bind_addr, "0.0.0.0:9001");
        assert_eq!(req.announce_endpoint, "203.0.113.10:9001");
        assert_eq!(id.bind_addr, "0.0.0.0:9001");
        assert_eq!(req.descriptor.endpoints[0].ip, "203.0.113.10");
    }

    #[test]
    fn request_artifact_contains_no_private_key_material() {
        let (req, id) = signed_request(NodeRole::Guard, "203.0.113.10:9001");
        let json = req.to_json_pretty().unwrap();
        for secret in [
            &id.signing_sk,
            &id.ml_dsa65_sk,
            &id.x25519_sk,
            &id.ml_kem_768_sk,
        ] {
            assert!(secret.len() >= 32);
            assert!(
                !json.contains(secret.as_str()),
                "request leaked key material"
            );
        }
        assert!(!json.contains("passphrase"));
        assert!(!json.contains("_sk"));
    }

    #[test]
    fn tampered_request_is_rejected() {
        let (mut req, _) = signed_request(NodeRole::Guard, "203.0.113.10:9001");
        req.contact = "attacker@example.net".into();
        assert!(req.validate().unwrap_err().contains("request_id"));

        let (mut req, _) = signed_request(NodeRole::Guard, "203.0.113.10:9001");
        req.descriptor.endpoints[0].port = 9999;
        req.request_id = req.compute_id();
        assert!(
            req.validate().is_err(),
            "signature/endpoint mismatch must fail"
        );
    }

    #[test]
    fn announce_must_be_routable_and_match_descriptor() {
        let id = node_install::generate_identity(NodeRole::Guard, "0.0.0.0:9001".into());
        let desc =
            crate::relay_publish::build_self_descriptor_for(&id, "203.0.113.10:9001").unwrap();
        let err = EnrollmentRequest::build(
            &NodeRole::Guard,
            "0.0.0.0:9001",
            "10.0.0.5:9001",
            RequestMeta {
                contact: "x".into(),
                ..Default::default()
            },
            desc,
            1,
        )
        .unwrap_err();
        assert!(err.contains("announce_endpoint"));
    }

    // ---- bind/announce split ---------------------------------------------

    #[test]
    fn wildcard_bind_needs_an_announce_address() {
        let e = node_install::resolve_announce_addr("0.0.0.0:9001", None).unwrap_err();
        assert!(e.contains("--announce"));
        assert_eq!(
            node_install::resolve_announce_addr("0.0.0.0:9001", Some("203.0.113.10:9001")).unwrap(),
            "203.0.113.10:9001"
        );
        assert!(node_install::resolve_announce_addr("0.0.0.0:9001", Some("0.0.0.0:9001")).is_err());
        assert!(
            node_install::resolve_announce_addr("0.0.0.0:0", Some("203.0.113.10:9001")).is_err()
        );
        // legacy behaviour preserved: a routable bind with no announce is fine
        assert!(node_install::resolve_announce_addr("203.0.113.10:9001", None).is_ok());
    }

    #[test]
    fn service_unit_carries_dir_only_when_given() {
        let with = node_install::generate_systemd_unit_with(
            &NodeRole::Guard,
            "0.0.0.0:9001",
            Some("https://dir.example.net"),
        );
        assert!(with.contains("--type guard --dir https://dir.example.net\n"));
        let without = node_install::generate_systemd_unit(&NodeRole::Guard, "0.0.0.0:9001");
        assert!(!without.contains("--dir"));
        assert!(node_install::validate_unit_dir_url("https://x.example\nExecStop=evil").is_err());
        assert!(node_install::validate_unit_dir_url("http://dir.example.net").is_err());
    }

    // ---- trust roots -----------------------------------------------------

    #[test]
    fn roots_fingerprint_is_deterministic_and_order_independent() {
        let a = TrustedAuthoritySet::dev_fixture();
        let mut b = a.clone();
        b.authorities.reverse();
        assert_eq!(roots_fingerprint(&a), roots_fingerprint(&b));
        let mut c = a.clone();
        c.k = 4;
        assert_ne!(roots_fingerprint(&a), roots_fingerprint(&c));
        let mut d = a.clone();
        d.authorities[0].ed25519_pk_hex = "00".repeat(32);
        assert_ne!(roots_fingerprint(&a), roots_fingerprint(&d));
    }

    #[test]
    fn roots_install_only_with_matching_fingerprint() {
        let dir = tmp_dir("roots");
        let p = fixture_profile("testnet");
        let fp = roots_fingerprint(&p.roots);
        let bad = install_network_profile(&p, &"0".repeat(64), &dir).unwrap_err();
        assert!(bad.contains("mismatch"));
        assert!(
            !dir.join(ROOTS_FILENAME).exists(),
            "nothing may be written on mismatch"
        );
        install_network_profile(&p, &fp.to_uppercase(), &dir).unwrap();
        assert!(dir.join(ROOTS_FILENAME).exists());
        let loaded: TrustedAuthoritySet =
            toml::from_str(&std::fs::read_to_string(dir.join(ROOTS_FILENAME)).unwrap()).unwrap();
        assert_eq!(loaded, p.roots);
        install_network_profile(&p, &fp, &dir).unwrap(); // idempotent
        assert_eq!(load_installed_profile(&dir).unwrap(), p);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_roots_are_never_silently_replaced() {
        let dir = tmp_dir("roots_replace");
        let p1 = fixture_profile("a");
        install_network_profile(&p1, &roots_fingerprint(&p1.roots), &dir).unwrap();
        let mut p2 = fixture_profile("b");
        p2.roots.k = 4;
        let e = install_network_profile(&p2, &roots_fingerprint(&p2.roots), &dir).unwrap_err();
        assert!(e.contains("refusing to replace"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_validation_rejects_bad_inputs() {
        let mut p = fixture_profile("ok");
        p.dir_url = "http://dir.example.net".into();
        assert!(p.validate().is_err(), "plain http to a remote directory");
        let mut p = fixture_profile("ok");
        p.name = "bad name".into();
        assert!(p.validate().is_err());
        let mut p = fixture_profile("ok");
        p.roots.k = 0;
        assert!(p.validate().is_err());
        let mut p = fixture_profile("ok");
        p.admin_da_submit_url = "not a url".into();
        assert!(p.validate().is_err());
        // the access code must never be sent over cleartext HTTP to a remote host
        for bad in [
            "http://203.0.113.9:8091/submit",
            "http://admin.example.net/submit",
            "https://user:pw@admin.example.net/submit",
            "https://admin.example.net/other",
            "https://admin.example.net/submit?x=1",
        ] {
            let mut p = fixture_profile("ok");
            p.admin_da_submit_url = bad.into();
            assert!(p.validate().is_err(), "{bad} must be refused");
        }
        for ok in [
            "https://admin.example.net/submit",
            "https://admin.example.net:8443",
            "http://127.0.0.1:8091/submit",
            "http://localhost:8091",
        ] {
            let mut p = fixture_profile("ok");
            p.admin_da_submit_url = ok.into();
            assert!(p.validate().is_ok(), "{ok} must be accepted");
        }
    }

    // ---- access code + secret handling -----------------------------------

    #[test]
    fn access_code_round_trip_and_redaction() {
        let rid = "ab".repeat(32);
        let tok = "cd".repeat(32);
        let code = encode_access_code(&rid, 1234, &tok);
        let parsed = parse_access_code(&code).unwrap();
        assert_eq!(parsed.request_id, rid);
        assert_eq!(parsed.expires_at, 1234);
        assert_eq!(parsed.token(), tok);
        assert!(!format!("{parsed:?}").contains(&tok));
        let notnum = format!("zpa1.{rid}.notnum.{tok}");
        let short = format!("zpa1.{rid}.1.short");
        for bad in ["", "zpa1", "zpa2.x.y.z", notnum.as_str(), short.as_str()] {
            assert!(parse_access_code(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ttl_parsing_is_bounded() {
        assert_eq!(parse_ttl("30m").unwrap(), 1800);
        assert_eq!(parse_ttl("90s").unwrap(), 90);
        assert_eq!(parse_ttl("2h").unwrap(), 7200);
        assert_eq!(parse_ttl("1d").unwrap(), 86_400);
        for bad in ["10s", "2d", "abc", "m", "30", "-5m", ""] {
            assert!(parse_ttl(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn secrets_are_refused_on_the_command_line() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for flag in [
            "--access-code",
            "--token",
            "--passphrase",
            "--code",
            "--password",
        ] {
            assert!(
                reject_secret_args(&a(&["zero", "node", "enroll", "activate", flag, "x"])).is_err()
            );
            assert!(reject_secret_args(&a(&["zero", flag])).is_err());
        }
        assert!(reject_secret_args(&a(&[
            "zero",
            "node",
            "enroll",
            "activate",
            "--access-code-stdin"
        ]))
        .is_ok());
        assert!(reject_secret_args(&a(&[
            "zero",
            "node",
            "enroll",
            "activate",
            "--access-code=abc"
        ]))
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn access_code_file_must_not_be_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("codefile");
        let p = dir.join("code");
        std::fs::write(&p, "zpa1.x.y.z\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_access_code_text(&CodeSource::File(p.clone()))
            .unwrap_err()
            .contains("chmod 600"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_access_code_text(&CodeSource::File(p))
                .unwrap()
                .as_str(),
            "zpa1.x.y.z"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- local state + ACTIVE ---------------------------------------------

    #[cfg(unix)]
    #[test]
    fn state_file_is_private_and_round_trips_without_secrets() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir("state");
        let st = LocalState {
            schema: 1,
            role: "guard".into(),
            fingerprint: "b2:aa".into(),
            request_id: "r".into(),
            request_path: "/x".into(),
            announce_endpoint: "203.0.113.10:9001".into(),
            stage: Stage::RequestCreated,
            updated_at: 5,
            last_error: String::new(),
        };
        save_state(&dir, &st).unwrap();
        assert_eq!(load_state(&dir).unwrap().unwrap(), st);
        let mode = std::fs::metadata(state_path(&dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(load_state(&tmp_dir("nostate")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_requires_verified_consensus_membership() {
        let fp = "b2:target";
        let listed: Result<NodeList, ConsensusUnavailable> = Ok(nodelist(vec![node(fp, false)]));
        let absent: Result<NodeList, ConsensusUnavailable> =
            Ok(nodelist(vec![node("b2:other", false)]));
        let revoked: Result<NodeList, ConsensusUnavailable> = Ok(nodelist(vec![node(fp, true)]));
        let broken: Result<NodeList, ConsensusUnavailable> = Err(
            ConsensusUnavailable::FailedVerification("signature check failed".into()),
        );
        let unpublished: Result<NodeList, ConsensusUnavailable> =
            Err(ConsensusUnavailable::NotPublishedYet(404));

        // descriptor accepted, but not in consensus yet: NEVER active
        assert_eq!(
            classify_status(Stage::AuthorityAccepted, fp, &absent),
            StatusView::WaitingForConsensus
        );
        // listed in the verified consensus: active
        assert_eq!(
            classify_status(Stage::AuthorityAccepted, fp, &listed),
            StatusView::Active
        );
        // revoked entries do not count
        assert_eq!(
            classify_status(Stage::AuthorityAccepted, fp, &revoked),
            StatusView::WaitingForConsensus
        );
        // unverifiable consensus never yields ACTIVE
        assert!(matches!(
            classify_status(Stage::AuthorityAccepted, fp, &broken),
            StatusView::Unverifiable(_)
        ));
        assert!(matches!(
            classify_status(Stage::Active, fp, &broken),
            StatusView::Unverifiable(_)
        ));
        // previously active but gone
        assert_eq!(
            classify_status(Stage::Active, fp, &absent),
            StatusView::RemovedFromConsensus
        );
        // cold start: accepted, directory has published nothing yet -> WAITING, never ACTIVE
        assert_eq!(
            classify_status(Stage::AuthorityAccepted, fp, &unpublished),
            StatusView::WaitingForConsensus
        );
        // ...but a node that WAS active cannot be declared gone from an empty directory
        assert!(matches!(
            classify_status(Stage::Active, fp, &unpublished),
            StatusView::Unverifiable(ConsensusUnavailable::NotPublishedYet(404))
        ));
        // before activation nothing is claimed
        assert_eq!(
            classify_status(Stage::RequestCreated, fp, &listed),
            StatusView::RequestCreated
        );
    }

    #[test]
    fn write_atomic_replaces_without_leaving_temp_files() {
        let dir = tmp_dir("atomic");
        let p = dir.join("f.txt");
        write_atomic(&p, b"one", 0o600).unwrap();
        write_atomic(&p, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "two");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
