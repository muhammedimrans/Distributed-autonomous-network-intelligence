//! Release 9 — Lightweight node admission control.
//!
//! Phase 1: token-based allowlist stored in ~/.zero_protocol/admission.toml
//! Future: replace with stake-based or certificate-based admission.
//!
//! When admission is disabled (default), all nodes pass.
//! When enabled, only nodes presenting a valid token are admitted.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

const ADMISSION_FILE: &str = "admission.toml";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct AdmissionConfig {
    /// Set of allowed registration tokens (plaintext; stored locally).
    pub allowed_tokens: HashSet<String>,
    /// If true, nodes without a valid token are rejected.
    /// If false (default), all nodes pass — admission is not enforced.
    pub enabled: bool,
}

impl AdmissionConfig {
    /// Load from ~/.zero_protocol/admission.toml.
    /// Returns a default (disabled) config if the file does not exist or is corrupt.
    pub fn load() -> Self {
        let path = Self::config_path();
        if !path.exists() {
            return Self::default();
        }
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| toml::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Save to ~/.zero_protocol/admission.toml.
    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let s = toml::to_string_pretty(self).map_err(|e| std::io::Error::other(e.to_string()))?;
        std::fs::write(&path, s)
    }

    fn config_path() -> PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zero_protocol")
            .join(ADMISSION_FILE)
    }

    /// Check if a token is admitted.
    ///
    /// Returns `true` if admission is disabled (all nodes pass),
    /// or if the token is in the allowlist.
    pub fn is_admitted(&self, token: &str) -> bool {
        if !self.enabled {
            return true; // admission disabled — all pass
        }
        self.allowed_tokens.contains(token)
    }

    /// Add a token to the allowlist.
    pub fn add_token(&mut self, token: String) {
        self.allowed_tokens.insert(token);
    }

    /// Remove a token from the allowlist.
    /// Returns true if the token was present and removed.
    pub fn remove_token(&mut self, token: &str) -> bool {
        self.allowed_tokens.remove(token)
    }

    /// Generate a cryptographically random admission token (32 hex chars = 128 bits).
    pub fn generate_token() -> String {
        use rand::Rng;
        let bytes: [u8; 16] = rand::thread_rng().gen();
        hex::encode(bytes)
    }
}

/// Validate a NodeAd's registration token against the local admission config.
/// Returns `Ok(())` if admitted, `Err(reason)` if not.
pub fn validate_admission(token: Option<&str>) -> Result<(), String> {
    let config = AdmissionConfig::load();
    if !config.enabled {
        return Ok(());
    }
    let t = token.ok_or_else(|| "admission required but no token provided".to_string())?;
    if config.is_admitted(t) {
        Ok(())
    } else {
        Err(format!("token '{}' not in admission allowlist", t))
    }
}
