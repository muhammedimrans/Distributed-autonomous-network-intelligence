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
    // --- ADR 0041 extension: all optional, all `None` for a legacy entry, which then
    // behaves exactly as before (no expiry, reusable, unbound). They are the SAME
    // credential as the legacy token, not a second one: `issue` stores one hashed
    // token in this entry and `check_submission` verifies it through the same
    // constant-time path.
    /// Unix time at/after which the token is no longer accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Set on the first accepted submission; a redeemed one-time token is invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redeemed_at: Option<u64>,
    /// The enrollment request this token was issued for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// The single role the submitted descriptor must carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_role: Option<String>,
    /// The single `ip:port` the submitted descriptor must advertise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_endpoint: Option<String>,
}

/// What an issued (short-lived, one-time) token is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueBinding {
    pub request_id: String,
    pub role: String,
    pub endpoint: String,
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
    /// (ADR 0041) valid token, but past its `expires_at`.
    Expired,
    /// (ADR 0041) valid one-time token that was already redeemed.
    AlreadyRedeemed,
    /// (ADR 0041) valid token, but the descriptor's role/endpoint differ from the
    /// approved request.
    BindingMismatch,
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
            Self::Expired => write!(f, "admission token has expired"),
            Self::AlreadyRedeemed => write!(f, "admission token was already redeemed"),
            Self::BindingMismatch => write!(f, "descriptor does not match the approved request"),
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

static ROSTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Why [`RelayAdmissionRoster::update`] did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// The closure refused (e.g. admission check failed). Nothing was written.
    Rejected(String),
    /// The roster could not be read (missing/empty/corrupt) — fail closed.
    Unavailable(String),
    /// The lock or the write failed. The roster on disk is unchanged.
    Storage(String),
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpdateError::Rejected(s) | UpdateError::Unavailable(s) | UpdateError::Storage(s) => {
                f.write_str(s)
            }
        }
    }
}

/// Sibling lock file for a roster path.
pub fn lock_path_for(roster: &Path) -> PathBuf {
    let name = roster
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "relay_admission.toml".to_string());
    roster.with_file_name(format!("{name}.lock"))
}

/// Serialises load-modify-save cycles on the roster within this process (Admin DA
/// request handlers). Cross-process writers are protected by the atomic `save`.
pub fn roster_lock() -> std::sync::MutexGuard<'static, ()> {
    ROSTER_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

impl RelayAdmissionRoster {
    /// Atomically apply a change to the roster on disk: take the cross-process lock,
    /// load the CURRENT roster, run `f`, and save only if `f` reports it changed
    /// something. Every writer (Admin DA request handlers and every `relay-admission`
    /// subcommand) must go through this, otherwise concurrent cycles lose updates.
    /// `create_if_missing` allows the first-ever write to a brand-new roster; a
    /// present-but-corrupt file is still an error (never silently overwritten).
    pub fn update<R>(
        path: &Path,
        create_if_missing: bool,
        f: impl FnOnce(&mut Self) -> Result<(R, bool), String>,
    ) -> Result<R, UpdateError> {
        let _proc = roster_lock();
        let _file = crate::enrollment::lock_exclusive(&lock_path_for(path))
            .map_err(|e| UpdateError::Storage(format!("cannot lock roster: {e}")))?;
        let mut roster = if path.exists() {
            Self::load(path).map_err(|e| UpdateError::Unavailable(e.to_string()))?
        } else if create_if_missing {
            Self::default()
        } else {
            return Err(UpdateError::Unavailable(
                AdmissionError::RosterUnavailable {
                    path: path.to_path_buf(),
                }
                .to_string(),
            ));
        };
        let (out, changed) = f(&mut roster).map_err(UpdateError::Rejected)?;
        if changed {
            roster.save(path).map_err(|e| {
                UpdateError::Storage(format!("failed to save roster {}: {e}", path.display()))
            })?;
        }
        Ok(out)
    }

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

    /// Atomic (temp file + rename), mode 0600 on Unix. The Admin DA and the
    /// `relay-admission` CLI both write this file; a torn write would otherwise
    /// make the fail-closed loader reject every relay.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let s = toml::to_string_pretty(self).map_err(|e| std::io::Error::other(e.to_string()))?;
        crate::enrollment::write_atomic(path, s.as_bytes(), 0o600)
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
            expires_at: None,
            redeemed_at: None,
            request_id: None,
            approved_role: None,
            approved_endpoint: None,
        });
        token
    }

    /// (ADR 0041) Like [`Self::admit`], but the token is short-lived, one-time, and
    /// bound to an approved request (role + endpoint). Replaces any prior entry for
    /// the fingerprint — re-issuing rotates the token. Returns the plaintext token
    /// exactly once, and its `expires_at`.
    pub fn issue(
        &mut self,
        fingerprint: String,
        label: String,
        binding: IssueBinding,
        ttl_secs: u64,
        now: u64,
    ) -> (String, u64) {
        let token = generate_token();
        let expires_at = now.saturating_add(ttl_secs);
        self.entries.retain(|e| e.fingerprint != fingerprint);
        self.entries.push(RelayAdmissionEntry {
            fingerprint,
            token_hash_hex: hash_token(&token),
            label,
            revoked: false,
            expires_at: Some(expires_at),
            redeemed_at: None,
            request_id: Some(binding.request_id),
            approved_role: Some(binding.role),
            approved_endpoint: Some(binding.endpoint),
        });
        (token, expires_at)
    }

    /// (ADR 0041) Full submission check: the legacy fingerprint/revoked/token check
    /// (constant-time), then expiry, single-use and the request binding. The extra
    /// conditions are evaluated only AFTER the token matched, so an unauthenticated
    /// caller learns nothing about an entry's state. Legacy entries (no ADR 0041
    /// fields) pass exactly as under [`Self::check`].
    pub fn check_submission(
        &self,
        desc: &crate::descriptor::RelayDescriptor,
        token: Option<&str>,
        now: u64,
    ) -> Result<(), AdmissionError> {
        self.check(&desc.fingerprint, token)?;
        let entry = self
            .entries
            .iter()
            .find(|e| e.fingerprint == desc.fingerprint)
            .ok_or(AdmissionError::UnknownFingerprint)?;
        if let Some(exp) = entry.expires_at {
            if now >= exp {
                return Err(AdmissionError::Expired);
            }
        }
        if entry.redeemed_at.is_some() {
            return Err(AdmissionError::AlreadyRedeemed);
        }
        if let Some(role) = &entry.approved_role {
            if desc.roles.len() != 1 || &desc.roles[0] != role {
                return Err(AdmissionError::BindingMismatch);
            }
        }
        if let Some(ep) = &entry.approved_endpoint {
            let matches = desc.endpoints.len() == 1
                && crate::enrollment::endpoint_string(
                    &desc.endpoints[0].ip,
                    desc.endpoints[0].port,
                )
                .as_deref()
                    == Some(ep.as_str());
            if !matches {
                return Err(AdmissionError::BindingMismatch);
            }
        }
        Ok(())
    }

    /// Whether this entry is a one-time (ADR 0041) credential.
    pub fn is_one_time(entry: &RelayAdmissionEntry) -> bool {
        entry.expires_at.is_some() || entry.request_id.is_some()
    }

    /// Mark a one-time token redeemed. Returns `true` if it was claimed now; legacy
    /// (reusable) entries and already-redeemed ones return `false`. Admission
    /// itself (`is_active`) is unaffected: redemption only retires the credential.
    pub fn redeem(&mut self, fingerprint: &str, now: u64) -> bool {
        match self
            .entries
            .iter_mut()
            .find(|e| e.fingerprint == fingerprint)
        {
            Some(e) if Self::is_one_time(e) && e.redeemed_at.is_none() => {
                e.redeemed_at = Some(now);
                true
            }
            _ => false,
        }
    }

    /// Undo a claim made by [`Self::redeem`] at exactly `claimed_at` (used when the
    /// downstream submission was refused, so the operator may retry with the same
    /// code). Does nothing if the entry was redeemed at a different time.
    pub fn unredeem(&mut self, fingerprint: &str, claimed_at: u64) {
        if let Some(e) = self
            .entries
            .iter_mut()
            .find(|e| e.fingerprint == fingerprint)
        {
            if e.redeemed_at == Some(claimed_at) {
                e.redeemed_at = None;
            }
        }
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

    // ---- ADR 0041 extension ------------------------------------------------

    fn desc_for(
        role: crate::node_install::NodeRole,
        addr: &str,
    ) -> crate::descriptor::RelayDescriptor {
        let id = crate::node_install::generate_identity(role, "0.0.0.0:9001".to_string());
        crate::relay_publish::build_self_descriptor_for(&id, addr).unwrap()
    }

    fn binding(d: &crate::descriptor::RelayDescriptor, rid: &str) -> IssueBinding {
        IssueBinding {
            request_id: rid.to_string(),
            role: d.roles[0].clone(),
            endpoint: format!("{}:{}", d.endpoints[0].ip, d.endpoints[0].port),
        }
    }

    #[test]
    fn legacy_roster_files_parse_and_stay_reusable() {
        let legacy = r#"
[[entries]]
fingerprint = "b2:aa"
token_hash_hex = "00"
label = "old"
revoked = false
"#;
        let r: RelayAdmissionRoster = toml::from_str(legacy).unwrap();
        let e = &r.entries[0];
        assert!(e.expires_at.is_none() && e.redeemed_at.is_none() && e.request_id.is_none());
        assert!(!RelayAdmissionRoster::is_one_time(e));
        // and legacy entries serialize without the new keys
        let out = toml::to_string_pretty(&r).unwrap();
        assert!(!out.contains("expires_at") && !out.contains("redeemed_at"));
    }

    #[test]
    fn legacy_admit_token_is_multi_use_and_unbound() {
        let d = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.60:9001");
        let mut r = RelayAdmissionRoster::default();
        let tok = r.admit(d.fingerprint.clone(), "legacy".into());
        for now in [1u64, 10, 10_000_000_000] {
            assert!(r.check_submission(&d, Some(&tok), now).is_ok());
        }
        assert!(
            !r.redeem(&d.fingerprint, 5),
            "legacy entries are never redeemed"
        );
        assert!(r.check_submission(&d, Some(&tok), 6).is_ok());
    }

    #[test]
    fn issued_token_valid_until_expiry_then_rejected() {
        let d = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.61:9001");
        let mut r = RelayAdmissionRoster::default();
        let (tok, exp) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            100,
            1_000,
        );
        assert_eq!(exp, 1_100);
        assert!(r.check_submission(&d, Some(&tok), 1_000).is_ok());
        assert!(r.check_submission(&d, Some(&tok), 1_099).is_ok());
        assert_eq!(
            r.check_submission(&d, Some(&tok), 1_100),
            Err(AdmissionError::Expired)
        );
        assert_eq!(
            r.check_submission(&d, Some(&tok), 9_999),
            Err(AdmissionError::Expired)
        );
    }

    #[test]
    fn issued_token_is_single_use() {
        let d = desc_for(crate::node_install::NodeRole::Mix, "203.0.113.62:9002");
        let mut r = RelayAdmissionRoster::default();
        let (tok, _) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            600,
            1_000,
        );
        assert!(r.check_submission(&d, Some(&tok), 1_001).is_ok());
        assert!(r.redeem(&d.fingerprint, 1_001));
        assert!(!r.redeem(&d.fingerprint, 1_002), "second claim must fail");
        assert_eq!(
            r.check_submission(&d, Some(&tok), 1_003),
            Err(AdmissionError::AlreadyRedeemed)
        );
        // admission itself persists after redemption
        assert!(r.is_active(&d.fingerprint));
        // a released claim can be retried, but only by the claimant
        let (tok2, _) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            600,
            2_000,
        );
        assert!(r.redeem(&d.fingerprint, 2_001));
        r.unredeem(&d.fingerprint, 9_999); // wrong claim time: no effect
        assert_eq!(
            r.check_submission(&d, Some(&tok2), 2_002),
            Err(AdmissionError::AlreadyRedeemed)
        );
        r.unredeem(&d.fingerprint, 2_001);
        assert!(r.check_submission(&d, Some(&tok2), 2_002).is_ok());
    }

    #[test]
    fn invalid_wrong_fingerprint_and_missing_tokens_are_rejected() {
        let d = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.63:9001");
        let other = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.64:9001");
        let mut r = RelayAdmissionRoster::default();
        let (tok, _) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            600,
            1_000,
        );
        assert_eq!(
            r.check_submission(&d, None, 1_001),
            Err(AdmissionError::NoToken)
        );
        assert_eq!(
            r.check_submission(&d, Some("wrong"), 1_001),
            Err(AdmissionError::TokenMismatch)
        );
        assert_eq!(
            r.check_submission(&d, Some(&"0".repeat(64)), 1_001),
            Err(AdmissionError::TokenMismatch)
        );
        // the right token presented for a different fingerprint
        assert_eq!(
            r.check_submission(&other, Some(&tok), 1_001),
            Err(AdmissionError::UnknownFingerprint)
        );
        r.revoke(&d.fingerprint);
        assert_eq!(
            r.check_submission(&d, Some(&tok), 1_001),
            Err(AdmissionError::Revoked)
        );
    }

    #[test]
    fn issued_token_is_bound_to_role_and_endpoint() {
        let d = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.65:9001");
        let mut r = RelayAdmissionRoster::default();
        let mut b = binding(&d, "rid");
        b.role = "exit".into();
        let (tok, _) = r.issue(d.fingerprint.clone(), "x".into(), b, 600, 1_000);
        assert_eq!(
            r.check_submission(&d, Some(&tok), 1_001),
            Err(AdmissionError::BindingMismatch)
        );

        let mut r = RelayAdmissionRoster::default();
        let mut b = binding(&d, "rid");
        b.endpoint = "203.0.113.99:9001".into();
        let (tok, _) = r.issue(d.fingerprint.clone(), "x".into(), b, 600, 1_000);
        assert_eq!(
            r.check_submission(&d, Some(&tok), 1_001),
            Err(AdmissionError::BindingMismatch)
        );

        let mut r = RelayAdmissionRoster::default();
        let (tok, _) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            600,
            1_000,
        );
        assert!(r.check_submission(&d, Some(&tok), 1_001).is_ok());
    }

    #[test]
    fn reissue_rotates_the_token_and_clears_redemption() {
        let d = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.66:9001");
        let mut r = RelayAdmissionRoster::default();
        let (t1, _) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            600,
            1_000,
        );
        let (t2, _) = r.issue(
            d.fingerprint.clone(),
            "x".into(),
            binding(&d, "rid"),
            600,
            1_010,
        );
        assert_ne!(t1, t2);
        assert_eq!(r.entries.len(), 1);
        assert_eq!(
            r.check_submission(&d, Some(&t1), 1_011),
            Err(AdmissionError::TokenMismatch)
        );
        assert!(r.check_submission(&d, Some(&t2), 1_011).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn save_is_atomic_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let path = tmp_path("atomic_private");
        let mut r = RelayAdmissionRoster::default();
        r.admit("b2:aa".into(), "x".into());
        r.save(&path).unwrap();
        r.admit("b2:bb".into(), "y".into());
        r.save(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(RelayAdmissionRoster::load(&path).unwrap().entries.len(), 2);
        let dir = path.parent().unwrap();
        let stem = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(!std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with(&format!(".{stem}.tmp."))));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn concurrent_updates_preserve_every_change_including_a_redemption() {
        let path = tmp_path("conc_update");
        let d = desc_for(crate::node_install::NodeRole::Guard, "203.0.113.70:9001");
        RelayAdmissionRoster::update(&path, true, |r| {
            let _ = r.issue(
                d.fingerprint.clone(),
                "x".into(),
                binding(&d, "rid"),
                600,
                1_000,
            );
            Ok(((), true))
        })
        .unwrap();

        let path = std::sync::Arc::new(path);
        let mut handles = Vec::new();
        for t in 0..8usize {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..10usize {
                    let fp = format!("b2:{:02}{:062}", t, i);
                    RelayAdmissionRoster::update(&p, false, |r| {
                        r.admit(fp.clone(), "c".into());
                        Ok(((), true))
                    })
                    .unwrap();
                }
            }));
        }
        // a redemption racing the writers above must not be overwritten by them
        let p = path.clone();
        let fp = d.fingerprint.clone();
        handles.push(std::thread::spawn(move || {
            RelayAdmissionRoster::update(&p, false, |r| Ok((r.redeem(&fp, 1_001), true))).unwrap();
        }));
        for h in handles {
            h.join().unwrap();
        }
        let r = RelayAdmissionRoster::load(&path).unwrap();
        assert_eq!(
            r.entries.len(),
            81,
            "1 issued + 80 admitted; none may be lost"
        );
        let e = r
            .entries
            .iter()
            .find(|e| e.fingerprint == d.fingerprint)
            .unwrap();
        assert!(
            e.redeemed_at.is_some(),
            "the redemption must survive concurrent writers"
        );
        let _ = std::fs::remove_file(&*path);
    }

    #[test]
    fn update_that_fails_writes_nothing_and_never_overwrites_a_corrupt_roster() {
        let path = tmp_path("update_fail");
        RelayAdmissionRoster::update(&path, true, |r| {
            r.admit("b2:aa".into(), "x".into());
            Ok(((), true))
        })
        .unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        let e = RelayAdmissionRoster::update(&path, false, |_| Err::<((), bool), _>("no".into()));
        assert_eq!(e, Err(UpdateError::Rejected("no".into())));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        std::fs::write(&path, "not toml [[[").unwrap();
        let e = RelayAdmissionRoster::update(&path, true, |r| {
            r.admit("b2:bb".into(), "x".into());
            Ok(((), true))
        });
        assert!(matches!(e, Err(UpdateError::Unavailable(_))));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not toml [[[");
        // a missing roster is only created when the caller says so
        let missing = tmp_path("update_missing");
        assert!(matches!(
            RelayAdmissionRoster::update(&missing, false, |_| Ok(((), false))),
            Err(UpdateError::Unavailable(_))
        ));
        let _ = std::fs::remove_file(&path);
    }
}
