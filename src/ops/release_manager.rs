//! Release 15 — Channel-based release manager with enforced signature verification.
//!
//! Provides:
//!   - Release channel management (stable/beta/dev)
//!   - Signed channel manifests (Ed25519 over canonical bytes)
#![allow(clippy::should_implement_trait)]
//!   - Binary SHA-256 verification
//!   - Integrated upgrade flow: check → download → verify → rollback point → install

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const RELEASE_CONFIG_FILE: &str = "release.toml";
/// Placeholder all-zeros key — `trusted_verifying_key()` returns None for this.
pub const ZERO_RELEASE_PUBKEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

// ── ReleaseChannel ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseChannel {
    Stable,
    Beta,
    Dev,
}

impl ReleaseChannel {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReleaseChannel::Stable => "stable",
            ReleaseChannel::Beta => "beta",
            ReleaseChannel::Dev => "dev",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "stable" => Some(ReleaseChannel::Stable),
            "beta" => Some(ReleaseChannel::Beta),
            "dev" => Some(ReleaseChannel::Dev),
            _ => None,
        }
    }
}

impl std::fmt::Display for ReleaseChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── ChannelConfig ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
pub struct ChannelConfig {
    pub channel: String,
    /// Persistent release server URL — overridden by ZERO_RELEASE_URL env var.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_url: Option<String>,
    /// Persistent trusted signing pubkey hex — overridden by ZERO_RELEASE_PUBKEY env var.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_pubkey_hex: Option<String>,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            channel: "stable".to_string(),
            release_url: None,
            release_pubkey_hex: None,
        }
    }
}

// ── ChannelManifest ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChannelManifest {
    /// Semantic version string (e.g. "0.1.1-alpha.1").
    pub version: String,
    /// Channel name: "stable", "beta", or "dev".
    pub channel: String,
    /// Hex-encoded SHA-256 of the release binary.
    pub sha256: String,
    /// Hex-encoded Ed25519 signature over `canonical_bytes()`.
    pub signature: String,
    /// Download URL for the binary.
    pub url: String,
}

impl ChannelManifest {
    /// Canonical bytes for signing:
    ///   b"zero-channel-v1\x00" || channel || 0 || version || 0 || sha256 || 0 || url
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"zero-channel-v1\x00");
        out.extend_from_slice(self.channel.as_bytes());
        out.push(0x00);
        out.extend_from_slice(self.version.as_bytes());
        out.push(0x00);
        out.extend_from_slice(self.sha256.as_bytes());
        out.push(0x00);
        out.extend_from_slice(self.url.as_bytes());
        out
    }

    /// Verify the manifest signature against the given verifying key.
    pub fn verify_signature(&self, vk: &VerifyingKey) -> bool {
        use ed25519_dalek::{Signature, Verifier};
        let sig_bytes = match hex::decode(&self.signature) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let sig_arr: [u8; 64] = match sig_bytes.try_into() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(&self.canonical_bytes(), &sig).is_ok()
    }
}

// ── Config path helpers ───────────────────────────────────────────────────────

/// Path to release.toml in the node config directory.
pub fn config_path() -> PathBuf {
    crate::node_ops::config_dir().join(RELEASE_CONFIG_FILE)
}

/// Path to the persistent release signing key (Ed25519 seed, 32 bytes).
pub fn signing_key_path() -> PathBuf {
    crate::node_ops::config_dir().join("release_signing.key")
}

// ── Channel get/set ───────────────────────────────────────────────────────────

/// Load the full ChannelConfig from release.toml. Returns default on missing/parse error.
pub fn load_channel_config() -> ChannelConfig {
    let path = config_path();
    if !path.exists() {
        return ChannelConfig::default();
    }
    match std::fs::read_to_string(&path) {
        Ok(s) => toml::from_str::<ChannelConfig>(&s).unwrap_or_default(),
        Err(_) => ChannelConfig::default(),
    }
}

/// Load the current release channel from release.toml. Defaults to Stable.
pub fn get_channel() -> ReleaseChannel {
    ReleaseChannel::from_str(&load_channel_config().channel).unwrap_or(ReleaseChannel::Stable)
}

/// Persist the release channel to release.toml, preserving existing fields.
pub fn set_channel(channel: &ReleaseChannel) -> Result<(), String> {
    let mut cfg = load_channel_config();
    cfg.channel = channel.as_str().to_string();
    write_channel_config(&cfg)
}

/// Persist release_url and/or release_pubkey_hex to release.toml.
///
/// Pass `None` for fields that should remain unchanged.
pub fn save_release_configuration(
    release_url: Option<&str>,
    release_pubkey_hex: Option<&str>,
) -> Result<(), String> {
    let mut cfg = load_channel_config();
    if let Some(url) = release_url {
        cfg.release_url = Some(url.to_string());
    }
    if let Some(pk) = release_pubkey_hex {
        cfg.release_pubkey_hex = Some(pk.to_string());
    }
    write_channel_config(&cfg)
}

fn write_channel_config(cfg: &ChannelConfig) -> Result<(), String> {
    let toml_str = toml::to_string_pretty(cfg)
        .map_err(|e| format!("cannot serialise channel config: {}", e))?;
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create config dir: {}", e))?;
    }
    std::fs::write(&path, toml_str).map_err(|e| format!("cannot write release.toml: {}", e))?;
    Ok(())
}

/// Return the configured release URL.
///
/// Priority: ZERO_RELEASE_URL env var → release.toml release_url field.
pub fn get_configured_release_url() -> Option<String> {
    if let Ok(u) = std::env::var("ZERO_RELEASE_URL") {
        if !u.is_empty() {
            return Some(u);
        }
    }
    load_channel_config().release_url
}

/// Generate a fresh Ed25519 signing key, persist it to ~/.zero_protocol/release_signing.key,
/// and return the (signing_key_bytes, pubkey_hex) pair.
pub fn generate_and_save_signing_key() -> Result<(Vec<u8>, String), String> {
    use rand::rngs::OsRng;
    let sk = ed25519_dalek::SigningKey::generate(&mut OsRng);
    let seed = sk.to_bytes();
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    let path = signing_key_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create config dir: {}", e))?;
    }
    std::fs::write(&path, seed).map_err(|e| format!("cannot write signing key: {}", e))?;
    Ok((seed.to_vec(), pubkey_hex))
}

/// Load the persistent release signing key if it exists.
pub fn load_persistent_signing_key() -> Option<ed25519_dalek::SigningKey> {
    let path = signing_key_path();
    let bytes = std::fs::read(&path).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(ed25519_dalek::SigningKey::from_bytes(&arr))
}

// ── SHA-256 binary verification ───────────────────────────────────────────────

/// Verify a binary slice against an expected hex SHA-256 string.
pub fn verify_binary_sha256(binary: &[u8], expected_hex: &str) -> bool {
    use sha2::{Digest, Sha256};
    let actual = hex::encode(Sha256::digest(binary));
    actual.eq_ignore_ascii_case(expected_hex)
}

// ── Trusted key ───────────────────────────────────────────────────────────────

/// Return the trusted release-signing verifying key.
///
/// Sources (in priority order):
/// 1. `ZERO_RELEASE_PUBKEY` env var (hex)
/// 2. `release.toml` `release_pubkey_hex` field
/// 3. `ZERO_RELEASE_PUBKEY_HEX` constant (all-zeros placeholder)
///
/// Returns `None` if the resolved key is the all-zeros placeholder.
pub fn trusted_verifying_key() -> Option<VerifyingKey> {
    let hex_key = std::env::var("ZERO_RELEASE_PUBKEY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| load_channel_config().release_pubkey_hex)
        .unwrap_or_else(|| ZERO_RELEASE_PUBKEY_HEX.to_string());

    // All-zeros → no trusted key configured.
    if hex_key == ZERO_RELEASE_PUBKEY_HEX {
        return None;
    }

    let bytes = hex::decode(&hex_key).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

// ── Release status ────────────────────────────────────────────────────────────

#[derive(Debug)]
pub struct ReleaseStatus {
    pub channel: ReleaseChannel,
    pub release_toml_exists: bool,
    pub trusted_key_configured: bool,
    pub release_url_configured: bool,
}

pub fn current_release_status() -> ReleaseStatus {
    ReleaseStatus {
        channel: get_channel(),
        release_toml_exists: config_path().exists(),
        trusted_key_configured: trusted_verifying_key().is_some(),
        release_url_configured: get_configured_release_url().is_some(),
    }
}

// ── ReleaseServerConfig ───────────────────────────────────────────────────────

/// Validated release server configuration — URL + trusted signing key + channel.
///
/// Construct via `ReleaseServerConfig::load()`. Both URL and signing key must
/// be present; missing either returns an `Err` describing what to configure.
#[derive(Debug, Clone)]
pub struct ReleaseServerConfig {
    pub base_url: String,
    pub verifying_key: VerifyingKey,
    pub channel: ReleaseChannel,
}

impl ReleaseServerConfig {
    /// Load and validate release server configuration from env vars / release.toml.
    ///
    /// Returns `Err` if:
    /// - `ZERO_RELEASE_URL` / `release.toml:release_url` is not set, OR
    /// - `ZERO_RELEASE_PUBKEY` / `release.toml:release_pubkey_hex` is not set or is the placeholder.
    pub fn load() -> Result<Self, String> {
        let base_url = get_configured_release_url().ok_or_else(|| {
            "release URL not configured — set ZERO_RELEASE_URL or run: zero release configure --url <URL>".to_string()
        })?;

        // BETA-3: trusted key is required — placeholder is rejected.
        let verifying_key = trusted_verifying_key().ok_or_else(|| {
            "release signing key not configured — set ZERO_RELEASE_PUBKEY or run: zero release configure --pubkey <HEX>".to_string()
        })?;

        let channel = get_channel();
        Ok(Self {
            base_url,
            verifying_key,
            channel,
        })
    }
}

// ── ReleaseDeploymentConfig ───────────────────────────────────────────────────

/// Full release deployment validation config — extends ReleaseServerConfig with:
/// - HTTPS URL enforcement for non-localhost endpoints
/// - Channel/manifest cross-validation
/// - Key rotation support (secondary verifying key for key rotation windows)
///
/// BETA-5: deployment readiness gate before any upgrade check begins.
#[derive(Debug, Clone)]
pub struct ReleaseDeploymentConfig {
    pub server: ReleaseServerConfig,
    /// Optional rotation key — accepted alongside the primary key during key rotation.
    pub rotation_key: Option<VerifyingKey>,
}

impl ReleaseDeploymentConfig {
    /// Build and validate deployment configuration.
    ///
    /// Validates:
    /// - URL is present and uses HTTPS (or localhost for testing)
    /// - Signing key is configured and non-placeholder
    /// - Channel is a known value
    pub fn load() -> Result<Self, String> {
        let server = ReleaseServerConfig::load()?;
        validate_release_url_for_deployment(&server.base_url)?;
        let rotation_key = load_rotation_key();
        Ok(Self {
            server,
            rotation_key,
        })
    }

    /// Verify a manifest signature against the primary key or rotation key.
    pub fn verify_manifest(&self, manifest: &ChannelManifest) -> bool {
        if manifest.verify_signature(&self.server.verifying_key) {
            return true;
        }
        if let Some(rk) = &self.rotation_key {
            return manifest.verify_signature(rk);
        }
        false
    }

    /// Validate that the manifest channel matches the configured channel.
    pub fn validate_manifest_channel(&self, manifest: &ChannelManifest) -> Result<(), String> {
        if manifest.channel != self.server.channel.as_str() {
            return Err(format!(
                "manifest channel '{}' does not match configured channel '{}'",
                manifest.channel,
                self.server.channel.as_str()
            ));
        }
        Ok(())
    }
}

/// Validate that a release URL is suitable for production deployment:
/// - Must use HTTPS for any non-loopback host
/// - Must not be empty
pub fn validate_release_url_for_deployment(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("release URL is empty".to_string());
    }
    // Allow HTTP only for localhost/loopback (test deployments)
    if url.starts_with("http://") {
        let lower = url.to_lowercase();
        let is_loopback = lower.contains("://127.0.0.1")
            || lower.contains("://localhost")
            || lower.contains("://[::1]");
        if !is_loopback {
            return Err(format!(
                "release URL must use HTTPS for non-loopback hosts: {}",
                url
            ));
        }
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(format!("release URL has unsupported scheme: {}", url));
    }
    Ok(())
}

/// Load an optional key-rotation verifying key from ZERO_RELEASE_ROTATION_PUBKEY env var.
fn load_rotation_key() -> Option<VerifyingKey> {
    let hex_key = std::env::var("ZERO_RELEASE_ROTATION_PUBKEY").ok()?;
    if hex_key.is_empty() || hex_key == ZERO_RELEASE_PUBKEY_HEX {
        return None;
    }
    let bytes = hex::decode(&hex_key).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&arr).ok()
}

// ── Network operations (async) ────────────────────────────────────────────────

/// Check for an available update on the given channel.
///
/// Downloads `{ZERO_RELEASE_URL}/{channel}/manifest.json`, verifies its
/// Ed25519 signature (mandatory — aborts if no trusted key is configured),
/// and returns the manifest if the version differs from the current binary.
///
/// Returns `Ok(None)` if the manifest version equals the current binary version.
/// Returns `Err` if:
/// - release URL is not configured,
/// - signing key is not configured (BETA-3: signature enforcement is mandatory),
/// - the download fails,
/// - the signature is invalid, or
/// - the SHA-256 in the manifest cannot be parsed.
pub async fn check_for_update(channel: &ReleaseChannel) -> Result<Option<ChannelManifest>, String> {
    // BETA-FINAL-1: full deployment gate — enforces HTTPS URL, channel validation,
    // rotation key support.  ReleaseDeploymentConfig::load() calls ReleaseServerConfig::load()
    // internally and then enforces the HTTPS requirement via validate_release_url_for_deployment.
    let deployment_cfg = ReleaseDeploymentConfig::load()?;

    let manifest_url = format!(
        "{}/{}/manifest.json",
        deployment_cfg.server.base_url.trim_end_matches('/'),
        channel.as_str()
    );

    let response = reqwest::get(&manifest_url)
        .await
        .map_err(|e| format!("manifest download failed: {}", e))?;

    if !response.status().is_success() {
        return Err(format!(
            "manifest server returned HTTP {}",
            response.status()
        ));
    }

    let manifest: ChannelManifest = response
        .json()
        .await
        .map_err(|e| format!("invalid manifest JSON: {}", e))?;

    // Validate channel matches configuration before trusting the manifest.
    deployment_cfg.validate_manifest_channel(&manifest)?;

    // Signature verification: accepts primary key or rotation key.
    if !deployment_cfg.verify_manifest(&manifest) {
        return Err("manifest signature verification FAILED — aborting upgrade".to_string());
    }

    let current = env!("CARGO_PKG_VERSION");
    if manifest.version == current {
        return Ok(None); // already on latest
    }

    Ok(Some(manifest))
}

/// Download a binary from a URL.
pub async fn download_binary(url: &str) -> Result<Vec<u8>, String> {
    let response = reqwest::get(url)
        .await
        .map_err(|e| format!("binary download failed: {}", e))?;

    if !response.status().is_success() {
        return Err(format!("binary server returned HTTP {}", response.status()));
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| format!("reading binary response failed: {}", e))?;

    Ok(bytes.to_vec())
}

/// Full upgrade flow: check → download → verify SHA-256 → rollback point → install.
///
/// Returns the new version string on success. Aborts on any mismatch.
pub async fn download_and_install(channel: &ReleaseChannel) -> Result<String, String> {
    // 1. Check for update
    let manifest = match check_for_update(channel).await? {
        Some(m) => m,
        None => return Err("already on latest version or no release URL configured".to_string()),
    };

    // 2. Download binary
    let binary = download_binary(&manifest.url).await?;

    // 3. Verify SHA-256
    if !verify_binary_sha256(&binary, &manifest.sha256) {
        return Err(format!(
            "SHA-256 mismatch — expected {} but download does not match; aborting",
            manifest.sha256
        ));
    }

    // 4. Create rollback point before any destructive operation
    crate::node_ops::create_rollback_point()
        .map_err(|e| format!("cannot create rollback point: {}", e))?;

    // 5. Atomically replace binary
    if let Err(e) = crate::node_ops::atomic_binary_replace(&binary) {
        // Attempt rollback on failure
        let _ = crate::node_ops::restore_rollback();
        return Err(format!("binary replace failed (rolled back): {}", e));
    }

    Ok(manifest.version)
}

// ── Release status report ─────────────────────────────────────────────────────

/// Print the release status table to stdout.
pub fn build_release_status_report() -> ReleaseStatus {
    current_release_status()
}

pub fn print_release_status(s: &ReleaseStatus) {
    println!();
    println!("+--------------------------------------------------------------+");
    println!("|      Zero Protocol — Release Status (zero release status)    |");
    println!("+--------------------------------------------------------------+");
    println!("  Channel:               {}", s.channel.as_str());
    println!(
        "  release.toml:          {}",
        if s.release_toml_exists {
            "present"
        } else {
            "absent (defaults to stable)"
        }
    );
    println!(
        "  Trusted signing key:   {}",
        if s.trusted_key_configured {
            "CONFIGURED — signatures ENFORCED (BETA-3)"
        } else {
            "NOT SET — upgrades BLOCKED until configured (zero release configure --pubkey)"
        }
    );
    println!(
        "  Release URL:           {}",
        if s.release_url_configured {
            "CONFIGURED — upgrade check enabled (BETA-2)"
        } else {
            "NOT SET — upgrades BLOCKED until configured (zero release configure --url)"
        }
    );
    println!(
        "  Upgrade enforcement:   {}",
        if s.trusted_key_configured && s.release_url_configured {
            "FULL — signature + hash mandatory"
        } else {
            "BLOCKED — configure URL and signing key first"
        }
    );
    println!("+--------------------------------------------------------------+");
    println!("+--------------------------------------------------------------+");
    println!();
}

#[cfg(any(test, feature = "internals"))]
impl ChannelManifest {
    /// Sign the manifest with the given signing key; returns hex signature.
    pub fn sign(&self, sk: &ed25519_dalek::SigningKey) -> String {
        use ed25519_dalek::Signer;
        hex::encode(sk.sign(&self.canonical_bytes()).to_bytes())
    }
}

#[cfg(any(test, feature = "internals"))]
impl ReleaseServerConfig {
    /// Manifest URL for this configuration.
    pub fn manifest_url(&self) -> String {
        format!(
            "{}/{}/manifest.json",
            self.base_url.trim_end_matches('/'),
            self.channel.as_str()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_enum_roundtrip() {
        for (s, expected) in &[
            ("stable", ReleaseChannel::Stable),
            ("beta", ReleaseChannel::Beta),
            ("dev", ReleaseChannel::Dev),
        ] {
            let ch = ReleaseChannel::from_str(s).expect("valid channel");
            assert_eq!(&ch, expected);
            assert_eq!(ch.as_str(), *s);
        }
        assert!(ReleaseChannel::from_str("unknown").is_none());
    }

    #[test]
    fn channel_manifest_canonical_bytes_deterministic() {
        let m = ChannelManifest {
            version: "1.0.0".to_string(),
            channel: "stable".to_string(),
            sha256: "abc".to_string(),
            signature: "sig".to_string(),
            url: "https://example.com/zero".to_string(),
        };
        assert_eq!(m.canonical_bytes(), m.canonical_bytes());
    }

    #[test]
    fn verify_binary_sha256_correct() {
        use sha2::{Digest, Sha256};
        let data = b"hello";
        let expected = hex::encode(Sha256::digest(data));
        assert!(verify_binary_sha256(data, &expected));
    }

    #[test]
    fn verify_binary_sha256_wrong_hash() {
        assert!(!verify_binary_sha256(b"hello", "deadbeef"));
    }

    #[test]
    fn verify_binary_sha256_empty() {
        use sha2::{Digest, Sha256};
        let expected = hex::encode(Sha256::digest(b""));
        assert!(verify_binary_sha256(b"", &expected));
    }
}
