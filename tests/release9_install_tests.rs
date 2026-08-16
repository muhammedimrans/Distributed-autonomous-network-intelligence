//! Release 9 — Phase R9-2 — Node installation framework tests.

use zero_protocol::node_install::{
    generate_identity, generate_systemd_unit, validate_bind_addr, NodeRole,
};

// ---------------------------------------------------------------------------
// NodeRole tests
// ---------------------------------------------------------------------------

#[test]
fn node_role_guard_str() {
    assert_eq!(NodeRole::Guard.as_str(), "guard");
}

#[test]
fn node_role_mix_str() {
    assert_eq!(NodeRole::Mix.as_str(), "mix");
}

#[test]
fn node_role_exit_str() {
    assert_eq!(NodeRole::Exit.as_str(), "exit");
}

#[test]
fn node_role_from_str_guard() {
    assert_eq!(NodeRole::from_str("guard"), Some(NodeRole::Guard));
}

#[test]
fn node_role_from_str_mix() {
    assert_eq!(NodeRole::from_str("mix"), Some(NodeRole::Mix));
}

#[test]
fn node_role_from_str_exit() {
    assert_eq!(NodeRole::from_str("exit"), Some(NodeRole::Exit));
}

#[test]
fn node_role_from_str_invalid() {
    assert_eq!(NodeRole::from_str("unknown"), None);
    assert_eq!(NodeRole::from_str(""), None);
    assert_eq!(NodeRole::from_str("GUARD"), None);
}

#[test]
fn node_role_from_str_case_sensitive() {
    // Role matching is case-sensitive
    assert_eq!(NodeRole::from_str("Guard"), None);
    assert_eq!(NodeRole::from_str("EXIT"), None);
}

// ---------------------------------------------------------------------------
// generate_identity tests
// ---------------------------------------------------------------------------

#[test]
fn generate_identity_has_valid_pubkeys() {
    let identity = generate_identity(NodeRole::Guard, "1.2.3.4:9001".to_string());
    // Ed25519 public key must be 64 hex chars (32 bytes)
    assert_eq!(identity.signing_pk.len(), 64);
    // X25519 public key must be 64 hex chars (32 bytes)
    assert_eq!(identity.x25519_pk.len(), 64);
    // Secret keys must also be hex (plaintext 32 B → 64 chars when unprotected)
    assert_eq!(identity.signing_sk.len(), 64);
    assert_eq!(identity.x25519_sk.len(), 64);
    // ML-DSA-65 verifying key: 1952 bytes → 3904 hex chars
    assert_eq!(identity.ml_dsa65_pk.len(), 3904);
    assert_eq!(identity.ml_dsa65_sk.len(), 64);
    hex::decode(&identity.ml_dsa65_pk).expect("ml_dsa65_pk hex");
    hex::decode(&identity.ml_dsa65_sk).expect("ml_dsa65_sk hex");
}

#[test]
fn generate_identity_pubkeys_are_valid_hex() {
    let identity = generate_identity(NodeRole::Mix, "5.6.7.8:9002".to_string());
    hex::decode(&identity.signing_pk).expect("signing_pk must be valid hex");
    hex::decode(&identity.x25519_pk).expect("x25519_pk must be valid hex");
    hex::decode(&identity.signing_sk).expect("signing_sk must be valid hex");
    hex::decode(&identity.x25519_sk).expect("x25519_sk must be valid hex");
}

#[test]
fn generate_identity_sets_role() {
    let identity = generate_identity(NodeRole::Exit, "9.10.11.12:9003".to_string());
    assert_eq!(identity.role, NodeRole::Exit);
}

#[test]
fn generate_identity_sets_bind_addr() {
    let addr = "203.0.113.1:9001";
    let identity = generate_identity(NodeRole::Guard, addr.to_string());
    assert_eq!(identity.bind_addr, addr);
}

#[test]
fn generate_identity_sets_created_at() {
    let identity = generate_identity(NodeRole::Mix, "203.0.113.2:9002".to_string());
    assert!(
        identity.created_at > 0,
        "created_at must be a nonzero unix timestamp"
    );
}

#[test]
fn generate_identity_different_keys_each_call() {
    let id1 = generate_identity(NodeRole::Guard, "203.0.113.3:9001".to_string());
    let id2 = generate_identity(NodeRole::Guard, "203.0.113.3:9001".to_string());
    // Two calls must produce different keys (random)
    assert_ne!(
        id1.signing_pk, id2.signing_pk,
        "Each call must generate a unique Ed25519 key"
    );
    assert_ne!(
        id1.x25519_pk, id2.x25519_pk,
        "Each call must generate a unique X25519 key"
    );
}

#[test]
fn generate_identity_pk_sk_differ() {
    let identity = generate_identity(NodeRole::Guard, "203.0.113.4:9001".to_string());
    assert_ne!(
        identity.signing_pk, identity.signing_sk,
        "Ed25519 public and secret keys must differ"
    );
    assert_ne!(
        identity.x25519_pk, identity.x25519_sk,
        "X25519 public and secret keys must differ"
    );
}

// ---------------------------------------------------------------------------
// validate_bind_addr tests
// ---------------------------------------------------------------------------

#[test]
fn validate_bind_addr_rejects_loopback() {
    // validate_announce_addr rejects loopback addresses
    assert!(
        validate_bind_addr("127.0.0.1:9001").is_err(),
        "Loopback address must be rejected for public node announcement"
    );
}

#[test]
fn validate_bind_addr_rejects_zero_port() {
    assert!(
        validate_bind_addr("203.0.113.1:0").is_err(),
        "Port 0 must be rejected"
    );
}

#[test]
fn validate_bind_addr_rejects_private_range() {
    assert!(
        validate_bind_addr("192.168.1.1:9001").is_err(),
        "Private range 192.168.x.x must be rejected"
    );
    assert!(
        validate_bind_addr("10.0.0.1:9001").is_err(),
        "Private range 10.x.x.x must be rejected"
    );
}

#[test]
fn validate_bind_addr_rejects_unspecified() {
    assert!(
        validate_bind_addr("0.0.0.0:9001").is_err(),
        "Unspecified (0.0.0.0) must be rejected"
    );
}

#[test]
fn validate_bind_addr_rejects_malformed() {
    assert!(validate_bind_addr("not-an-addr").is_err());
    assert!(validate_bind_addr("").is_err());
}

// ---------------------------------------------------------------------------
// generate_systemd_unit tests
// ---------------------------------------------------------------------------

#[test]
fn generate_systemd_unit_contains_role_guard() {
    let content = generate_systemd_unit(&NodeRole::Guard, "203.0.113.1:9001");
    assert!(
        content.contains("guard"),
        "Systemd unit must contain the role string 'guard'"
    );
}

#[test]
fn generate_systemd_unit_contains_role_exit() {
    let content = generate_systemd_unit(&NodeRole::Exit, "203.0.113.1:9001");
    assert!(
        content.contains("exit"),
        "Systemd unit must contain the role string 'exit'"
    );
}

#[test]
fn generate_systemd_unit_contains_bind_addr() {
    let bind = "203.0.113.5:9007";
    let content = generate_systemd_unit(&NodeRole::Mix, bind);
    assert!(
        content.contains(bind),
        "Systemd unit must include the bind address"
    );
}

#[test]
fn generate_systemd_unit_has_required_sections() {
    let content = generate_systemd_unit(&NodeRole::Guard, "203.0.113.1:9001");
    assert!(content.contains("[Unit]"), "Must have [Unit] section");
    assert!(content.contains("[Service]"), "Must have [Service] section");
    assert!(content.contains("[Install]"), "Must have [Install] section");
}

#[test]
fn generate_systemd_unit_has_restart_policy() {
    let content = generate_systemd_unit(&NodeRole::Mix, "203.0.113.1:9001");
    assert!(
        content.contains("Restart=on-failure"),
        "Unit must include restart policy"
    );
}

#[test]
fn generate_systemd_unit_has_after_network() {
    let content = generate_systemd_unit(&NodeRole::Exit, "203.0.113.1:9001");
    assert!(
        content.contains("After=network-online.target"),
        "Unit must start after network-online (stronger than network.target)"
    );
    assert!(
        content.contains("Wants=network-online.target"),
        "Unit must declare Wants=network-online.target"
    );
}
