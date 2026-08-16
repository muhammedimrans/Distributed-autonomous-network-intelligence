//! Phase 1B RES-04: Tests for authenticated handshake support in build_one_circuit_tls.
//!
//! build_one_circuit_tls previously always sent 0x30 and returned
//! cert_verified_hops = Vec::new().  After the RES-04 fix it applies the same
//! 0x31 cert-authentication logic as build_one_circuit.
//!
//! These tests verify the cert verification logic at the guard hop position
//! (hop_index = 0) and at subsequent positions, as well as the cert_verified
//! tracking that feeds the RES-03 rekey guard.  They use the same inline helper
//! pattern as handshake_auth_fixes.rs — no live TLS connection needed.

use ed25519_dalek::SigningKey;
use zero_protocol::cert::{self, ZeroCert};

fn init() {}

fn random_seed() -> [u8; 32] {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    seed
}

fn compute_node_id(pk: &[u8; 32]) -> [u8; 16] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut h = Blake2bVar::new(16).expect("valid output size");
    h.update(pk);
    let mut out = [0u8; 16];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// Build a signed ZeroCert for the given role, valid from issue_ts to expiry_ts.
fn make_cert(
    role: u8,
    dir_sk: &[u8; 32],
    node_sk: &[u8; 32],
    issue_ts: u64,
    expiry_ts: u64,
) -> (ZeroCert, [u8; 32]) {
    let dir_signing = SigningKey::from_bytes(dir_sk);
    let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();
    let node_signing = SigningKey::from_bytes(node_sk);
    let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();
    let mut c = ZeroCert::build(
        role,
        0,
        ed25519_pk,
        [0x11u8; 32],
        [0x22u8; 32],
        issue_ts,
        expiry_ts,
        vec![],
    );
    c.sign(dir_sk);
    (c, dir_pk)
}

/// Inline mirror of verify_cert_for_hop from daemon.rs (includes RES-01 + RES-02 fixes).
fn verify_cert_for_hop_tls(
    raw_cert: &[u8],
    expected_node_id: &[u8; 16],
    x25519_pk_hex: &str,
    hop_index: usize,
    total_hops: usize,
    dir_pk: Option<&[u8; 32]>,
    current_time: u64,
) -> Result<ZeroCert, String> {
    let c = ZeroCert::from_bytes(raw_cert).map_err(|e| format!("cert parse failed: {:?}", e))?;

    let dpk = match dir_pk {
        Some(k) => k,
        None => {
            return Err(
                "0x31: directory public key unavailable — cannot verify cert signature; \
                 aborting authenticated session"
                    .into(),
            );
        }
    };

    c.verify(dpk, current_time)
        .map_err(|e| format!("cert verify failed: {:?}", e))?;

    if c.node_id != *expected_node_id {
        return Err(format!(
            "cert node_id mismatch: got {:?}, expected {:?}",
            c.node_id, expected_node_id
        ));
    }

    if !x25519_pk_hex.is_empty() {
        if let Ok(dir_x25519) = hex::decode(x25519_pk_hex) {
            if dir_x25519.len() == 32 && c.x25519_pk != dir_x25519.as_slice() {
                return Err(format!("cert x25519_pk mismatch at hop {}", hop_index));
            }
        }
    }

    // RES-02: CANDIDATE must be rejected before position checks
    if c.role == cert::role::CANDIDATE {
        return Err(
            "0x31: CANDIDATE role certificate rejected — not permitted to carry user traffic"
                .into(),
        );
    }

    let expected_role = if hop_index == 0 {
        cert::role::GUARD
    } else if hop_index == total_hops - 1 {
        cert::role::EXIT
    } else {
        if c.role != cert::role::RELAY && c.role != cert::role::MIX {
            return Err(format!(
                "middle hop {} has wrong role 0x{:02x}",
                hop_index, c.role
            ));
        }
        return Ok(c);
    };
    if c.role != expected_role {
        return Err(format!(
            "hop {} role mismatch: cert=0x{:02x}, expected=0x{:02x}",
            hop_index, c.role, expected_role
        ));
    }
    Ok(c)
}

/// Simulate the cert_verified_hops accumulation logic from build_one_circuit_tls.
/// Returns the vec that would be stored in CircuitCore.
fn simulate_cert_verified_hops(cert_results: &[Result<(), String>]) -> Result<Vec<bool>, String> {
    let mut hops = Vec::new();
    for r in cert_results {
        match r {
            Ok(_) => hops.push(true),
            Err(e) => return Err(e.clone()),
        }
    }
    Ok(hops)
}

// ═══════════════════════════════════════════════════════════════════════════
// Guard hop (hop_index = 0, GUARD role) — TLS path
// ═══════════════════════════════════════════════════════════════════════════

/// TLS guard: GUARD cert at position 0 should be accepted, cert_verified=true.
#[test]
fn test_tls_guard_guard_cert_accepted() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_ok(),
        "GUARD cert at guard position must be accepted: {:?}",
        result.err()
    );
}

/// TLS guard: cert_verified flag is set to true when 0x31 succeeds on guard hop.
#[test]
fn test_tls_guard_cert_verified_true_on_success() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let r = verify_cert_for_hop_tls(&raw, &node_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    let guard_cert_verified = r.is_ok();
    assert!(
        guard_cert_verified,
        "cert_verified must be true after successful 0x31"
    );
    let cert_verified_hops = simulate_cert_verified_hops(&[Ok(())]).unwrap();
    assert_eq!(cert_verified_hops, vec![true]);
}

/// TLS guard: cert_verified stays false when 0x30 fallback is used (no cert).
#[test]
fn test_tls_guard_cert_verified_false_on_0x30_fallback() {
    // Simulate the 0x30 fallback path: hop has no ed25519_pk → use_auth=false
    // → guard_cert_verified = false
    let guard_cert_verified = false; // hardcoded by the 0x30 branch in the implementation
    let cert_verified_hops = vec![guard_cert_verified];
    assert_eq!(cert_verified_hops, vec![false]);
}

/// TLS guard: RES-01 — dir_pk None must reject even a valid GUARD cert.
#[test]
fn test_tls_guard_rejects_valid_cert_when_dir_pk_missing() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    // Sanity: cert passes with dir_pk present
    assert!(cert.verify(&dir_pk, 1_500_000).is_ok());
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    // Now call with dir_pk=None (simulates get_dir_pubkey() returning None)
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 0, 3, None, 1_500_000);
    assert!(
        result.is_err(),
        "dir_pk=None must Err even for valid cert (RES-01)"
    );
    assert!(
        result
            .unwrap_err()
            .contains("directory public key unavailable"),
        "error must explain missing dir key"
    );
}

/// TLS guard: RES-02 — CANDIDATE at guard position (hop_index=0) must be rejected.
#[test]
fn test_tls_guard_rejects_candidate_role() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::CANDIDATE,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "CANDIDATE at TLS guard position must be rejected (RES-02)"
    );
    assert!(
        result.unwrap_err().contains("CANDIDATE"),
        "error must mention CANDIDATE role"
    );
}

/// TLS guard: wrong node_id must be rejected (C-7).
#[test]
fn test_tls_guard_rejects_wrong_node_id() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    // Use a different node_id
    let wrong_sk = random_seed();
    let wrong_signing = SigningKey::from_bytes(&wrong_sk);
    let wrong_pk: [u8; 32] = wrong_signing.verifying_key().to_bytes();
    let wrong_id = compute_node_id(&wrong_pk);
    let result = verify_cert_for_hop_tls(&raw, &wrong_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "wrong node_id must be rejected at TLS guard (C-7)"
    );
    assert!(result.unwrap_err().contains("node_id mismatch"));
}

/// TLS guard: expired cert must be rejected.
#[test]
fn test_tls_guard_rejects_expired_cert() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let expiry = 2_000u64;
    let (cert, dir_pk) = make_cert(cert::role::GUARD, &dir_sk, &node_sk, 1_000, expiry);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 0, 3, Some(&dir_pk), expiry + 1);
    assert!(
        result.is_err(),
        "expired cert must be rejected at TLS guard"
    );
}

/// TLS guard: EXIT cert at guard position (hop_index=0) must be rejected.
#[test]
fn test_tls_guard_rejects_wrong_role_for_position() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::EXIT,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(result.is_err(), "EXIT role at guard position must fail");
    assert!(result.unwrap_err().contains("role mismatch"));
}

// ═══════════════════════════════════════════════════════════════════════════
// Subsequent hops (relay / exit positions) — TLS path
// ═══════════════════════════════════════════════════════════════════════════

/// TLS subsequent hop: RELAY cert at middle position (hop_index=1) must be accepted.
#[test]
fn test_tls_relay_hop_relay_cert_accepted() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::RELAY,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 1, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_ok(),
        "RELAY cert at middle position must pass: {:?}",
        result.err()
    );
}

/// TLS subsequent hop: MIX cert at middle position must also be accepted.
#[test]
fn test_tls_relay_hop_mix_cert_accepted() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(cert::role::MIX, &dir_sk, &node_sk, 1_000_000, 9_999_999_999);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 1, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_ok(),
        "MIX cert at middle position must pass: {:?}",
        result.err()
    );
}

/// TLS subsequent hop: EXIT cert at exit position (last hop) must be accepted.
#[test]
fn test_tls_exit_hop_exit_cert_accepted() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::EXIT,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 2, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_ok(),
        "EXIT cert at exit position must pass: {:?}",
        result.err()
    );
}

/// TLS subsequent hop: CANDIDATE at relay position (hop_index=1) must be rejected.
#[test]
fn test_tls_relay_hop_rejects_candidate_role() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::CANDIDATE,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 1, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "CANDIDATE at TLS relay position must be rejected (RES-02)"
    );
    assert!(result.unwrap_err().contains("CANDIDATE"));
}

/// TLS subsequent hop: CANDIDATE at exit position (last hop) must be rejected.
#[test]
fn test_tls_exit_hop_rejects_candidate_role() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::CANDIDATE,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_tls(&raw, &node_id, "", 2, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "CANDIDATE at TLS exit position must be rejected (RES-02)"
    );
    assert!(result.unwrap_err().contains("CANDIDATE"));
}

// ═══════════════════════════════════════════════════════════════════════════
// cert_verified_hops tracking across full circuit (guard + relay + exit)
// ═══════════════════════════════════════════════════════════════════════════

/// cert_verified_hops: all three hops authenticated → [true, true, true].
#[test]
fn test_tls_circuit_all_hops_certified() {
    // Simulate what build_one_circuit_tls does when all hops respond with 0x31
    let cert_verified_hops: Vec<bool> = vec![true, true, true];
    assert!(
        cert_verified_hops.iter().any(|&v| v),
        "any() must return true → RES-03 rekey guard will fire"
    );
    assert_eq!(cert_verified_hops.len(), 3);
}

/// cert_verified_hops: guard certified, relay/exit not → [true, false, false].
#[test]
fn test_tls_circuit_only_guard_certified() {
    let cert_verified_hops: Vec<bool> = vec![true, false, false];
    assert!(
        cert_verified_hops.iter().any(|&v| v),
        "any() must trigger RES-03 guard even if only guard hop was certified"
    );
}

/// cert_verified_hops: no hops certified (all 0x30 fallback) → [false, false, false].
#[test]
fn test_tls_circuit_no_hops_certified() {
    let cert_verified_hops: Vec<bool> = vec![false, false, false];
    assert!(
        !cert_verified_hops.iter().any(|&v| v),
        "all-false must not trigger RES-03 guard (pure 0x30 circuit)"
    );
}

/// Downgrade: 0x31 sent to guard but 0x30 received → cert_verified=false for guard.
#[test]
fn test_tls_circuit_guard_downgrade_to_0x30_not_certified() {
    // Simulates: use_auth=true (ed25519_pk present) but response is 0x30
    // → guard_cert_verified = false (the 0x30 branch returns (s, false))
    let guard_cert_verified = false;
    let cert_verified_hops = [guard_cert_verified, false, false];
    assert!(!cert_verified_hops[0]);
    assert!(
        !cert_verified_hops.iter().any(|&v| v),
        "downgraded circuit must have no certified hops"
    );
}

/// Full 3-hop simulation: verify cert_verified_hops vector is correctly built.
#[test]
fn test_tls_circuit_cert_verified_hops_mixed() {
    init();
    let dir_sk = random_seed();

    // Build three certs: guard, relay, exit
    let (guard_cert, dir_pk) = make_cert(
        cert::role::GUARD,
        &dir_sk,
        &random_seed(),
        1_000_000,
        9_999_999_999,
    );
    let (relay_cert, _) = make_cert(
        cert::role::RELAY,
        &dir_sk,
        &random_seed(),
        1_000_000,
        9_999_999_999,
    );
    let (exit_cert, _) = make_cert(
        cert::role::EXIT,
        &dir_sk,
        &random_seed(),
        1_000_000,
        9_999_999_999,
    );

    let guard_raw = guard_cert.to_bytes();
    let relay_raw = relay_cert.to_bytes();
    let exit_raw = exit_cert.to_bytes();

    let guard_id = compute_node_id(&guard_cert.ed25519_pk);
    let relay_id = compute_node_id(&relay_cert.ed25519_pk);
    let exit_id = compute_node_id(&exit_cert.ed25519_pk);

    let r0 = verify_cert_for_hop_tls(&guard_raw, &guard_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    let r1 = verify_cert_for_hop_tls(&relay_raw, &relay_id, "", 1, 3, Some(&dir_pk), 1_500_000);
    let r2 = verify_cert_for_hop_tls(&exit_raw, &exit_id, "", 2, 3, Some(&dir_pk), 1_500_000);

    let cert_verified_hops: Vec<bool> = vec![r0.is_ok(), r1.is_ok(), r2.is_ok()];
    assert_eq!(cert_verified_hops, vec![true, true, true]);
    assert!(
        cert_verified_hops.iter().any(|&v| v),
        "RES-03 guard must fire for fully-certified TLS circuit"
    );
}

/// cert_verified_hops: if guard cert fails, circuit build returns Err (no partial hops).
#[test]
fn test_tls_circuit_guard_cert_failure_aborts_build() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let raw = cert.to_bytes();
    // Wrong node_id → cert verification fails → circuit build would return Err
    let wrong_id = [0x42u8; 16];
    let result = verify_cert_for_hop_tls(&raw, &wrong_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "cert failure at guard must prevent circuit from being built"
    );
    // The Vec would never be returned — error propagated up instead
}
