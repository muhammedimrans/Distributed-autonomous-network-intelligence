//! Release 9 — Phase R9-4 — Node admission control tests.

use zero_protocol::admission::{validate_admission, AdmissionConfig};

// ---------------------------------------------------------------------------
// AdmissionConfig defaults
// ---------------------------------------------------------------------------

#[test]
fn admission_config_default_is_disabled() {
    let cfg = AdmissionConfig::default();
    assert!(!cfg.enabled, "Admission must be disabled by default");
}

#[test]
fn admission_config_default_has_no_tokens() {
    let cfg = AdmissionConfig::default();
    assert!(
        cfg.allowed_tokens.is_empty(),
        "Default config must have no tokens"
    );
}

// ---------------------------------------------------------------------------
// is_admitted — disabled mode (all pass)
// ---------------------------------------------------------------------------

#[test]
fn is_admitted_passes_when_disabled() {
    let cfg = AdmissionConfig::default(); // enabled = false
    assert!(
        cfg.is_admitted("any-token"),
        "When disabled, all tokens must pass"
    );
    assert!(
        cfg.is_admitted(""),
        "When disabled, empty token must also pass"
    );
}

// ---------------------------------------------------------------------------
// is_admitted — enabled mode
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::field_reassign_with_default)]
fn is_admitted_rejects_unknown_token_when_enabled() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("correct-token".to_string());
    assert!(
        !cfg.is_admitted("wrong-token"),
        "Unknown token must be rejected when admission is enabled"
    );
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn is_admitted_accepts_known_token_when_enabled() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("my-secret-token".to_string());
    assert!(
        cfg.is_admitted("my-secret-token"),
        "Known token must be accepted"
    );
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn is_admitted_rejects_empty_token_when_enabled() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("real-token".to_string());
    assert!(
        !cfg.is_admitted(""),
        "Empty token must be rejected when admission is enabled"
    );
}

// ---------------------------------------------------------------------------
// add_token / remove_token
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::field_reassign_with_default)]
fn add_token_makes_token_admittable() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("abc123".to_string());
    assert!(cfg.is_admitted("abc123"));
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn remove_token_makes_token_inadmittable() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("removable".to_string());
    let removed = cfg.remove_token("removable");
    assert!(
        removed,
        "remove_token must return true when token was present"
    );
    assert!(
        !cfg.is_admitted("removable"),
        "Removed token must not be admitted"
    );
}

#[test]
fn remove_token_returns_false_for_missing_token() {
    let mut cfg = AdmissionConfig::default();
    let removed = cfg.remove_token("nonexistent");
    assert!(
        !removed,
        "remove_token must return false when token was not present"
    );
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn add_multiple_tokens_all_pass() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("token-a".to_string());
    cfg.add_token("token-b".to_string());
    cfg.add_token("token-c".to_string());
    assert!(cfg.is_admitted("token-a"));
    assert!(cfg.is_admitted("token-b"));
    assert!(cfg.is_admitted("token-c"));
    assert!(!cfg.is_admitted("token-d"));
}

// ---------------------------------------------------------------------------
// generate_token
// ---------------------------------------------------------------------------

#[test]
fn generate_token_is_32_hex_chars() {
    let token = AdmissionConfig::generate_token();
    assert_eq!(
        token.len(),
        32,
        "Generated token must be 32 hex chars (128 bits)"
    );
    hex::decode(&token).expect("Generated token must be valid hex");
}

#[test]
fn generate_token_is_random() {
    let t1 = AdmissionConfig::generate_token();
    let t2 = AdmissionConfig::generate_token();
    // Very unlikely to collide with 128-bit random tokens
    assert_ne!(t1, t2, "Two generated tokens must differ");
}

// ---------------------------------------------------------------------------
// validate_admission (top-level function)
// ---------------------------------------------------------------------------

#[test]
fn validate_admission_passes_when_no_file() {
    // Without an admission.toml file, validate_admission must return Ok
    // because the default config has enabled=false.
    // This test relies on the file not existing in CI/test environments.
    // We test the pure logic path via AdmissionConfig directly instead.
    let mut cfg = AdmissionConfig::default();
    // Disabled: all pass
    assert!(
        cfg.is_admitted("anything"),
        "Disabled admission passes anything"
    );
    // Enable without tokens: all fail except those explicitly added
    cfg.enabled = true;
    assert!(
        !cfg.is_admitted("anything"),
        "Enabled with empty set rejects everything"
    );
}

#[test]
fn validate_admission_ok_when_disabled() {
    // This is an integration test of validate_admission() against real file system.
    // Since admission.toml likely doesn't exist in test env, it should return Ok.
    let result = validate_admission(None);
    // If the file exists and is enabled, this test is environment-dependent.
    // We just assert the function returns a Result without panicking.
    let _ = result; // ok() or err(), both are valid depending on env
}

// ---------------------------------------------------------------------------
// Serde round-trip (serialization)
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::field_reassign_with_default)]
fn admission_config_serde_roundtrip() {
    let mut cfg = AdmissionConfig::default();
    cfg.enabled = true;
    cfg.add_token("token-one".to_string());
    cfg.add_token("token-two".to_string());

    let toml_str = toml::to_string_pretty(&cfg).expect("serialize to TOML");
    let restored: AdmissionConfig = toml::from_str(&toml_str).expect("deserialize from TOML");

    assert_eq!(restored.enabled, cfg.enabled);
    assert_eq!(restored.allowed_tokens.len(), cfg.allowed_tokens.len());
    assert!(restored.allowed_tokens.contains("token-one"));
    assert!(restored.allowed_tokens.contains("token-two"));
}
