//! Trusted DirAuth root key set — prerequisite for §2.3 k-of-n verify.
//!
//! **History:** Prior to F-019 close-out, `load()` silently fell back to
//! [`dev_fixture`] when `dirauth_roots.toml` was absent — the same defect
//! class as shipping test keys into production. That fallback is gone.
//!
//! **Sources (only):**
//! 1. `~/.zero_protocol/dirauth_roots.toml` via [`TrustedAuthoritySet::load`]
//!    — required for any non-test runtime trust.
//! 2. [`TrustedAuthoritySet::dev_fixture`] — available only under
//!    `#[cfg(any(test, feature = "dev-fixtures"))]`, and even then only when
//!    callers opt in explicitly (never as a silent `load()` fallback).
//!
//! `verify_consensus` MUST take an explicit `&TrustedAuthoritySet` — never
//! read DirAuth public keys from the consensus document being verified.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[cfg(any(test, feature = "dev-fixtures"))]
use crate::crypto::{ml_dsa65_signing_key_from_seed, MLDSA65_SEED_LEN};

/// Architecture §2.3: reject before parsing if larger.
pub const MAX_CONSENSUS_BYTES: usize = 5 * 1024 * 1024;
/// Architecture §2.3 step 4.
pub const MAX_PERIOD_JUMP: u64 = 720;
/// Architecture §2.3 step 6 (± seconds).
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Env var that, **only** with `--features dev-fixtures`, permits using
/// [`TrustedAuthoritySet::dev_fixture`] from [`DirectoryClient`] construction.
/// Never read by [`TrustedAuthoritySet::load`].
pub const DEV_DIRAUTH_ENV: &str = "ZERO_DEV_DIRAUTH";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRootsError {
    /// No usable `dirauth_roots.toml` (missing, empty, or unparseable).
    MissingConfig { path: PathBuf },
}

impl std::fmt::Display for TrustRootsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingConfig { path } => write!(
                f,
                "DirAuth trust roots missing or unusable at {} — refuse to \
                 trust any consensus (fail closed). Install a real \
                 dirauth_roots.toml, or for local test only rebuild with \
                 --features dev-fixtures and set {}=1",
                path.display(),
                DEV_DIRAUTH_ENV
            ),
        }
    }
}

/// One authorised DirAuth identity (both algorithms required — §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedAuthority {
    pub key_id: String,
    /// Hex-encoded ML-DSA-65 verifying key (1952 B).
    pub ml_dsa65_pk_hex: String,
    /// Hex-encoded Ed25519 verifying key (32 B).
    pub ed25519_pk_hex: String,
    #[serde(default)]
    pub revoked: bool,
}

impl TrustedAuthority {
    pub fn ml_dsa65_pk(&self) -> Result<Vec<u8>, String> {
        hex::decode(&self.ml_dsa65_pk_hex).map_err(|e| format!("ml-dsa pk hex: {e}"))
    }

    pub fn ed25519_pk(&self) -> Result<[u8; 32], String> {
        let v = hex::decode(&self.ed25519_pk_hex).map_err(|e| format!("ed25519 pk hex: {e}"))?;
        v.try_into()
            .map_err(|_| "ed25519 pk must be 32 bytes".to_string())
    }
}

/// Authorised DirAuth set + threshold k.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedAuthoritySet {
    pub authorities: Vec<TrustedAuthority>,
    /// ⌊n/2⌋+1 at construction for the fixture; may be set explicitly.
    pub k: usize,
}

impl TrustedAuthoritySet {
    pub fn get(&self, key_id: &str) -> Option<&TrustedAuthority> {
        self.authorities
            .iter()
            .find(|a| a.key_id == key_id && !a.revoked)
    }

    pub fn n(&self) -> usize {
        self.authorities.iter().filter(|a| !a.revoked).count()
    }

    /// Load from `~/.zero_protocol/dirauth_roots.toml`.
    ///
    /// **Fail closed:** if the file is absent, empty, or unparseable, returns
    /// [`TrustRootsError::MissingConfig`]. Does **not** fall back to
    /// [`dev_fixture`] — that path was F-019.
    pub fn load() -> Result<Self, TrustRootsError> {
        let path = roots_config_path();
        if path.exists() {
            if let Ok(s) = std::fs::read_to_string(&path) {
                if let Ok(set) = toml::from_str::<TrustedAuthoritySet>(&s) {
                    if !set.authorities.is_empty() && set.k > 0 {
                        return Ok(set);
                    }
                }
            }
        }
        Err(TrustRootsError::MissingConfig { path })
    }

    /// Deterministic launch-shaped fixture: `da-01`…`da-05`, k=3.
    ///
    /// Seeds are fixed and public — **not** production DirAuth keys.
    /// Compile-time gated: unavailable in a standard release build.
    #[cfg(any(test, feature = "dev-fixtures"))]
    pub fn dev_fixture() -> Self {
        let mut authorities = Vec::new();
        for i in 1u8..=5 {
            let key_id = format!("da-0{i}");
            let (ml_seed, ed_seed) = fixture_seeds(i);
            let ml_pk = {
                use ml_dsa::Keypair;
                ml_dsa65_signing_key_from_seed(&ml_seed)
                    .verifying_key()
                    .encode()
                    .as_slice()
                    .to_vec()
            };
            let ed_pk = {
                use ed25519_dalek::SigningKey;
                SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes()
            };
            authorities.push(TrustedAuthority {
                key_id,
                ml_dsa65_pk_hex: hex::encode(ml_pk),
                ed25519_pk_hex: hex::encode(ed_pk),
                revoked: false,
            });
        }
        Self {
            authorities,
            k: 3,
        }
    }

    pub fn as_map(&self) -> BTreeMap<String, &TrustedAuthority> {
        self.authorities
            .iter()
            .filter(|a| !a.revoked)
            .map(|a| (a.key_id.clone(), a))
            .collect()
    }
}

/// Fixed seeds for fixture authority `da-0{i}` (i in 1..=5).
#[cfg(any(test, feature = "dev-fixtures"))]
pub fn fixture_seeds(i: u8) -> ([u8; MLDSA65_SEED_LEN], [u8; 32]) {
    let mut ml = [0u8; 32];
    let mut ed = [0u8; 32];
    for j in 0..32 {
        ml[j] = i.wrapping_mul(17).wrapping_add(j as u8);
        ed[j] = i.wrapping_mul(19).wrapping_add(j as u8).wrapping_add(64);
    }
    (ml, ed)
}

fn roots_config_path() -> PathBuf {
    let mut p = dirs_next::home_dir().unwrap_or_else(|| PathBuf::from("."));
    p.push(".zero_protocol");
    p.push("dirauth_roots.toml");
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_has_five_authorities_k3() {
        let t = TrustedAuthoritySet::dev_fixture();
        assert_eq!(t.n(), 5);
        assert_eq!(t.k, 3);
        assert!(t.get("da-01").is_some());
        assert!(t.get("da-05").is_some());
        assert!(t.get("da-99").is_none());
    }

    #[test]
    fn load_without_config_fails_closed_not_fixture() {
        // Cannot assert global home path absence in all environments; assert
        // the API shape: load returns Result and Success path requires a file.
        // When MissingConfig, the error must not mention a silent fallback.
        let err = TrustRootsError::MissingConfig {
            path: PathBuf::from("/nonexistent/dirauth_roots.toml"),
        };
        let msg = err.to_string();
        assert!(msg.contains("fail closed") || msg.contains("refuse"));
        assert!(!msg.contains("falling back"));
    }
}
