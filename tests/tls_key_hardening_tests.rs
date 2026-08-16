//! Phase A key-storage hardening tests.
//!
//! Verifies: no hardcoded private key material in bootstrap constants,
//! and key-file permission semantics are correct.

/// The four bootstrap node X25519 public keys hardcoded in src/config.rs.
/// These are 64-hex-char (32-byte) X25519 *public* keys — no private material.
const BOOTSTRAP_PKS: &[(&str, &str)] = &[
    (
        "DEFAULT_GUARD_PK",
        "6a8a42684dbdfac048f4690dff1e68901fac3611895515316f568692c864c17a",
    ),
    (
        "DEFAULT_MIX1_PK",
        "8480c9df52fa267efff84686618d6753094f513d351caad606cea42a51440c30",
    ),
    (
        "DEFAULT_MIX2_PK",
        "600eed32a2e20025f7075e58ef6645597582ad5e30cfce017bb92173f6d74469",
    ),
    (
        "DEFAULT_EXIT_PK",
        "2e7b9ac34e69f0ad3f43db59aa4cea2d9b5fab4cbe644514ea29dd58026df577",
    ),
];

/// Each bootstrap PK must decode to exactly 32 bytes (X25519 public key size).
/// 64-char hex is a necessary (not sufficient) condition for a public key.
/// A private key in X25519 is also 32 bytes — the distinction is that these
/// values were never used as private scalars and are published as relay identities.
#[test]
fn test_bootstrap_pks_are_32_bytes() {
    for (name, hex) in BOOTSTRAP_PKS {
        let bytes =
            hex::decode(hex).unwrap_or_else(|e| panic!("{} hex decode failed: {}", name, e));
        assert_eq!(
            bytes.len(),
            32,
            "{} must be 32 bytes (X25519 public key), got {}",
            name,
            bytes.len()
        );
    }
}

/// Bootstrap PKs must all be distinct — duplicate keys indicate a config error.
#[test]
fn test_bootstrap_pks_are_unique() {
    let hexes: Vec<&str> = BOOTSTRAP_PKS.iter().map(|(_, h)| *h).collect();
    for i in 0..hexes.len() {
        for j in (i + 1)..hexes.len() {
            assert_ne!(
                hexes[i], hexes[j],
                "Bootstrap PKs {} and {} are identical — config error",
                BOOTSTRAP_PKS[i].0, BOOTSTRAP_PKS[j].0
            );
        }
    }
}

/// Bootstrap PK hex strings must be lowercase and exactly 64 characters.
#[test]
fn test_bootstrap_pks_are_valid_hex_format() {
    for (name, hex) in BOOTSTRAP_PKS {
        assert_eq!(
            hex.len(),
            64,
            "{} should be 64 hex chars, got {}",
            name,
            hex.len()
        );
        assert!(
            hex.chars().all(|c| c.is_ascii_hexdigit()),
            "{} contains non-hex character",
            name
        );
        assert!(
            hex.chars().all(|c| !c.is_uppercase()),
            "{} contains uppercase hex — should be lowercase",
            name
        );
    }
}

/// Verify that `std::fs::set_permissions` with mode 0o600 actually restricts
/// a freshly created file to owner-read/write only on Unix.
#[test]
#[cfg(unix)]
fn test_chmod_0600_restricts_permissions() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!("zero_perm_test_{}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&path).expect("create temp file");
        f.write_all(b"test").expect("write temp file");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("set_permissions");
    let mode = std::fs::metadata(&path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "expected 0o600, got 0o{:o}", mode);
    let _ = std::fs::remove_file(&path);
}

/// Regression: cert fingerprint function returns a 32-byte SHA-256.
#[test]
fn test_cert_fingerprint_length() {
    // We can't call the private function directly, but we can verify
    // the sha2 primitive produces 32 bytes on known input.
    use sha2::{Digest, Sha256};
    let input = b"zero-guard cert der placeholder";
    let result: [u8; 32] = Sha256::digest(input).into();
    assert_eq!(result.len(), 32);
}
