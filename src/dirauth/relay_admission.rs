//! Relay admission — fail-closed allowlist gating which relay fingerprints
//! may submit a descriptor to an Admin DA's `POST /submit` endpoint. See
//! ADR 0034 (`document/decisions/0034-authenticated-relay-descriptor-publication.md`).
//!
//! **The gap this closes:** `RelayDescriptor::verify()` (reused unchanged,
//! `intake::ingest_relay_descriptor`) only proves a submission was signed
//! by its OWN self-generated identity keys — proof-of-possession, never
//! authorization. Nothing previously stopped an attacker from generating
//! an unbounded number of `NodeIdentity`s and self-signing a descriptor
//! for each one. This module adds the missing authorization layer in
//! front of that unchanged intake pipeline.
//!
//! **Fail-closed roster, modeled on [`super::trust::TrustedAuthoritySet`]:**
//! [`RelayAdmissionRoster::load`] returns `Err` on a missing, empty, or
//! unparseable file — no silent fallback, no fixture, no fail-open
//! default. This is deliberately a *different* type from
//! `crate::admission::AdmissionConfig` (fail-open by default, plaintext
//! tokens) — that type's semantics are correct for its own NodeAd/DHT
//! registration use case but wrong for gating entry into the authoritative
//! consensus (see ADR 0034 "Rejected alternatives").
//!
//! **Tokens are stored hashed, never plaintext**, and compared in
//! constant time (CLAUDE.md: "Constant-time comparison for keys, MACs,
//! tags, cookies, and credentials — use `subtle`").

use std::path::{Path, PathBuf};

use blake2::{
    digest::{Update, VariableOutput},
    Blake2bVar,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// One admitted relay: its fingerprint, and the hash of the bearer token
/// that authorizes submissions claiming that fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAdmissionEntry {
    /// Same `"b2:" + hex` format as `RelayDescriptor::fingerprint`.
    pub fingerprint: String,
    /// Hex-encoded BLAKE2b-256 of the raw bearer token bytes.
    pub token_hash_hex: String,
    /// Operator-assigned note (e.g. "guard-01, onboarded 2026-09-13").
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub revoked: bool,
}

/// The full relay-admission roster, as loaded from/saved to
/// `relay_admission.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAdmissionRoster {
    pub entries: Vec<RelayAdmissionEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionError {
    /// No usable `relay_admission.toml` (missing, empty, or unparseable).
    /// Fails closed: treated as "nothing is admitted", never "admission
    /// disabled".
    RosterUnavailable { path: PathBuf },
    /// `fingerprint` has no roster entry at all.
    UnknownFingerprint,
    /// The matching roster entry is `revoked: true`.
    Revoked,
    /// No `Authorization: Bearer <token>` was presented.
    NoToken,
    /// A token was presented but its hash does not match the roster
    /// entry's stored hash for this fingerprint.
    TokenMismatch,
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RosterUnavailable { path } => write!(
                f,
                "relay admission roster missing or unusable at {} — refuse to admit any relay (fail closed)",
                path.display()
            ),
            Self::UnknownFingerprint => write!(f, "fingerprint is not in the relay admission roster"),
            Self::Revoked => write!(f, "relay admission entry is revoked"),
            Self::NoToken => write!(f, "no admission token presented"),
            Self::TokenMismatch => write!(f, "admission token does not match this fingerprint's entry"),
        }
    }
}

impl std::error::Error for AdmissionError {}

/// Hex BLAKE2b-256 of `token`'s raw bytes.
pub fn hash_token(token: &str) -> String {
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(token.as_bytes());
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    hex::encode(out)
}

/// Generate a fresh, cryptographically random 256-bit bearer token,
/// hex-encoded. Mirrors `crate::admission::AdmissionConfig::generate_token`'s
/// shape but at double the entropy, since this token gates consensus
/// admission rather than local DHT registration.
pub fn generate_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time comparison of two hex-encoded hash strings — decodes
/// both to raw bytes first (a length mismatch alone must not short-circuit
/// on the *hash*, though hex-of-fixed-length-hash strings from `hash_token`
/// are always equal length in practice) and compares with
/// [`subtle::ConstantTimeEq`].
fn hashes_match(a_hex: &str, b_hex: &str) -> bool {
    let (Ok(a), Ok(b)) = (hex::decode(a_hex), hex::decode(b_hex)) else {
        return false;
    };
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(&b).into()
}

impl RelayAdmissionRoster {
    pub fn default_path() -> PathBuf {
        dirs_next::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".zero_protocol")
            .join("relay_admission.toml")
    }

    /// Fail-closed load: missing, empty, or unparseable file is
    /// [`AdmissionError::RosterUnavailable`] — never "admission disabled".
    pub fn load(path: &Path) -> Result<Self, AdmissionError> {
        let raw = std::fs::read_to_string(path).map_err(|_| AdmissionError::RosterUnavailable {
            path: path.to_path_buf(),
        })?;
        toml::from_str(&raw).map_err(|_| AdmissionError::RosterUnavailable {
            path: path.to_path_buf(),
        })
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let s = toml::to_string_pretty(self).map_err(|e| std::io::Error::other(e.to_string()))?;
        std::fs::write(path, s)
    }

    /// Verify `fingerprint` is admitted, not revoked, and that `token`
    /// (if any) matches its stored hash. Every failure mode is
    /// indistinguishable in the error TYPE granularity an attacker can
    /// observe over the wire (the HTTP layer maps all of them to a plain
    /// `403`) — the distinct variants exist for operator-facing logs, not
    /// as a wire-visible oracle.
    pub fn check(&self, fingerprint: &str, token: Option<&str>) -> Result<(), AdmissionError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.fingerprint == fingerprint)
            .ok_or(AdmissionError::UnknownFingerprint)?;
        if entry.revoked {
            return Err(AdmissionError::Revoked);
        }
        let token = token.ok_or(AdmissionError::NoToken)?;
        if !hashes_match(&hash_token(token), &entry.token_hash_hex) {
            return Err(AdmissionError::TokenMismatch);
        }
        Ok(())
    }

    /// Whether `fingerprint` currently has a non-revoked entry — the
    /// token-independent counterpart to [`Self::check`].
    ///
    /// ADR 0034 addendum (post-launch reconciliation gap): `check` alone
    /// only ever ran at submission time, so a fingerprint revoked AFTER a
    /// successful submission stayed in an Admin DA's durable `accepted`
    /// state forever and kept flowing into every subsequent vote and
    /// published consensus — proven live by a since-revoked placeholder
    /// relay that never disappeared. `is_active` is what closes that gap:
    /// called fresh (never cached — same reasoning as `check`'s own doc
    /// comment) at vote/measurement construction time, over the entries
    /// already loaded for this round, to exclude anything no longer
    /// admitted from the ACTIVE set — without touching, deleting, or
    /// requiring a bearer token for, the durable accepted-descriptor
    /// history itself. Unknown fingerprint and revoked fingerprint are
    /// both `false`; the caller doesn't need to (and, by design, can't)
    /// distinguish them here — reconciliation only ever asks "is this
    /// still allowed to publish," never "why not."
    pub fn is_active(&self, fingerprint: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.fingerprint == fingerprint && !e.revoked)
    }

    /// Admit `fingerprint`: generates a fresh token, stores only its hash
    /// (replacing any prior entry for the same fingerprint — a re-admit
    /// rotates the token), and returns the plaintext token exactly once —
    /// the caller (CLI) must hand it to the relay operator out of band;
    /// it is never recoverable from the roster file afterward.
    pub fn admit(&mut self, fingerprint: String, label: String) -> String {
        let token = generate_token();
        self.entries.retain(|e| e.fingerprint != fingerprint);
        self.entries.push(RelayAdmissionEntry {
            fingerprint,
            token_hash_hex: hash_token(&token),
            label,
            revoked: false,
        });
        token
    }

    /// Mark every entry for `fingerprint` revoked. Entries are never
    /// deleted (matches `TrustedAuthority.revoked`'s filter-not-remove
    /// convention) — returns `true` if at least one entry existed.
    pub fn revoke(&mut self, fingerprint: &str) -> bool {
        let mut found = false;
        for e in self
            .entries
            .iter_mut()
            .filter(|e| e.fingerprint == fingerprint)
        {
            e.revoked = true;
            found = true;
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "zero_relay_admission_test_{name}_{}_{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn load_missing_file_fails_closed() {
        let path = tmp_path("missing");
        let err = RelayAdmissionRoster::load(&path).unwrap_err();
        assert!(matches!(err, AdmissionError::RosterUnavailable { .. }));
    }

    #[test]
    fn load_empty_file_fails_closed() {
        let path = tmp_path("empty");
        std::fs::write(&path, "").unwrap();
        let err = RelayAdmissionRoster::load(&path).unwrap_err();
        assert!(matches!(err, AdmissionError::RosterUnavailable { .. }));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn load_corrupt_file_fails_closed() {
        let path = tmp_path("corrupt");
        std::fs::write(&path, "not valid toml {{{").unwrap();
        let err = RelayAdmissionRoster::load(&path).unwrap_err();
        assert!(matches!(err, AdmissionError::RosterUnavailable { .. }));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn save_load_roundtrip() {
        let path = tmp_path("roundtrip");
        let mut roster = RelayAdmissionRoster::default();
        let token = roster.admit("b2:aaaa".to_string(), "guard-01".to_string());
        roster.save(&path).unwrap();
        let loaded = RelayAdmissionRoster::load(&path).unwrap();
        assert_eq!(loaded, roster);
        assert!(loaded.check("b2:aaaa", Some(&token)).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn admit_returns_usable_token() {
        let mut roster = RelayAdmissionRoster::default();
        let token = roster.admit("b2:1234".to_string(), "test".to_string());
        assert!(roster.check("b2:1234", Some(&token)).is_ok());
    }

    #[test]
    fn unknown_fingerprint_rejected() {
        let roster = RelayAdmissionRoster::default();
        assert_eq!(
            roster.check("b2:nope", Some("whatever")),
            Err(AdmissionError::UnknownFingerprint)
        );
    }

    #[test]
    fn missing_token_rejected() {
        let mut roster = RelayAdmissionRoster::default();
        roster.admit("b2:1234".to_string(), "test".to_string());
        assert_eq!(roster.check("b2:1234", None), Err(AdmissionError::NoToken));
    }

    #[test]
    fn wrong_token_rejected() {
        let mut roster = RelayAdmissionRoster::default();
        roster.admit("b2:1234".to_string(), "test".to_string());
        assert_eq!(
            roster.check("b2:1234", Some("totally-wrong-token")),
            Err(AdmissionError::TokenMismatch)
        );
    }

    #[test]
    fn revoked_entry_rejected_even_with_correct_token() {
        let mut roster = RelayAdmissionRoster::default();
        let token = roster.admit("b2:1234".to_string(), "test".to_string());
        assert!(roster.revoke("b2:1234"));
        assert_eq!(
            roster.check("b2:1234", Some(&token)),
            Err(AdmissionError::Revoked)
        );
    }

    #[test]
    fn revoke_unknown_fingerprint_returns_false() {
        let mut roster = RelayAdmissionRoster::default();
        assert!(!roster.revoke("b2:nope"));
    }

    #[test]
    fn token_is_bound_to_its_own_fingerprint() {
        // A valid token for fingerprint A must not admit a submission
        // claiming fingerprint B — the classic "stolen token replayed
        // against a different identity" attack.
        let mut roster = RelayAdmissionRoster::default();
        let token_a = roster.admit("b2:aaaa".to_string(), "relay-a".to_string());
        roster.admit("b2:bbbb".to_string(), "relay-b".to_string());
        assert!(roster.check("b2:aaaa", Some(&token_a)).is_ok());
        assert_eq!(
            roster.check("b2:bbbb", Some(&token_a)),
            Err(AdmissionError::TokenMismatch)
        );
    }

    #[test]
    fn re_admitting_same_fingerprint_rotates_token_invalidating_the_old_one() {
        let mut roster = RelayAdmissionRoster::default();
        let old_token = roster.admit("b2:1234".to_string(), "test".to_string());
        let new_token = roster.admit("b2:1234".to_string(), "test-relabeled".to_string());
        assert_ne!(old_token, new_token);
        assert_eq!(roster.entries.len(), 1, "re-admit replaces, not duplicates");
        assert_eq!(
            roster.check("b2:1234", Some(&old_token)),
            Err(AdmissionError::TokenMismatch)
        );
        assert!(roster.check("b2:1234", Some(&new_token)).is_ok());
    }

    #[test]
    fn tokens_are_never_stored_in_plaintext() {
        let mut roster = RelayAdmissionRoster::default();
        let token = roster.admit("b2:1234".to_string(), "test".to_string());
        for entry in &roster.entries {
            assert_ne!(
                entry.token_hash_hex, token,
                "roster must store a hash, not the raw token"
            );
            assert_eq!(entry.token_hash_hex, hash_token(&token));
        }
    }

    #[test]
    fn is_active_true_for_admitted_unrevoked_fingerprint() {
        let mut roster = RelayAdmissionRoster::default();
        roster.admit("b2:guard".to_string(), "guard-01".to_string());
        assert!(roster.is_active("b2:guard"));
    }

    #[test]
    fn is_active_false_for_unknown_fingerprint() {
        let roster = RelayAdmissionRoster::default();
        assert!(!roster.is_active("b2:never-admitted"));
    }

    #[test]
    fn is_active_false_after_revoke() {
        let mut roster = RelayAdmissionRoster::default();
        roster.admit("b2:placeholder".to_string(), "test".to_string());
        assert!(roster.is_active("b2:placeholder"));
        assert!(roster.revoke("b2:placeholder"));
        assert!(
            !roster.is_active("b2:placeholder"),
            "revoked entries must never read back as active, regardless of token"
        );
    }

    #[test]
    fn is_active_requires_no_token_unlike_check() {
        // The whole point of `is_active`: reconciliation has no bearer
        // token to present (it isn't a submission), so it must not
        // require one the way `check` does.
        let mut roster = RelayAdmissionRoster::default();
        roster.admit("b2:guard".to_string(), "guard-01".to_string());
        assert_eq!(roster.check("b2:guard", None), Err(AdmissionError::NoToken));
        assert!(roster.is_active("b2:guard"));
    }
}
