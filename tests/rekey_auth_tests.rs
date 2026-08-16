//! Phase 1B RES-03: Authenticated-rekey tests.
//!
//! `rekey_circuit_sessions` is deeply coupled to socket I/O so direct unit
//! testing is impractical.  These tests instead verify:
//!
//!   1. The `any_cert_verified` guard logic: a circuit that was cert-verified
//!      must NOT silently downgrade to 0x30 during rekey.
//!   2. The `cert_verified_hops` flag propagation: an all-false slice → rekey
//!      allowed; any true entry → rekey aborted.
//!   3. An expired cert during the equivalent of rekey cert-check fails.
//!   4. A wrong NodeID during the equivalent of rekey cert-check fails.
//!   5. A circuit that was originally 0x30 (no cert_verified) should be allowed
//!      to rekey without the abort guard firing.
//!
//! All helpers are inlined — binary-only crate, no lib.rs.

use ed25519_dalek::SigningKey;
use zero_protocol::cert::{self, ZeroCert};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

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

/// Build, sign, and return a ZeroCert with the given role and timestamps.
fn make_cert_with_ts(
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

/// The guard logic extracted from `rekey_circuit_sessions`:
/// returns Err when any hop was cert-verified (mirrors the RES-03 guard).
fn rekey_cert_guard(cert_verified_hops: &[bool]) -> Result<(), String> {
    if cert_verified_hops.iter().any(|&v| v) {
        return Err(
            "RES-03: cert-authenticated circuit rekey not yet implemented — \
             tearing down circuit"
                .into(),
        );
    }
    Ok(())
}

/// Simulate a cert-verification step during rekey (mirrors verify_cert_for_hop).
/// Returns Err when dir_pk is None or when expiry/node_id checks fail.
fn rekey_verify_cert(
    cert: &ZeroCert,
    dir_pk: Option<&[u8; 32]>,
    expected_node_id: &[u8; 16],
    current_time: u64,
) -> Result<(), String> {
    let dpk = dir_pk.ok_or_else(|| {
        "0x31: directory public key unavailable — cannot verify cert during rekey".to_string()
    })?;
    cert.verify(dpk, current_time)
        .map_err(|e| format!("cert verify failed during rekey: {:?}", e))?;
    if cert.node_id != *expected_node_id {
        return Err(format!(
            "rekey: cert node_id mismatch — got {:?}, expected {:?}",
            cert.node_id, expected_node_id
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

/// RES-03: a circuit with ANY cert_verified=true hop must trigger the abort guard.
#[test]
fn test_authenticated_rekey_aborts_for_cert_verified_circuit() {
    // Represents a circuit where hop 0 was verified via 0x31
    let cert_verified_hops = vec![true, false, false];
    let result = rekey_cert_guard(&cert_verified_hops);
    assert!(
        result.is_err(),
        "cert-verified circuit rekey must abort (RES-03)"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("RES-03"),
        "error must reference RES-03, got: {}",
        msg
    );
}

/// RES-03: a circuit with ALL cert_verified=false hops should NOT trigger abort.
#[test]
fn test_unauthenticated_circuit_stays_unauthenticated_on_rekey() {
    // Represents a circuit that was established via 0x30 — no hop was cert-verified
    let cert_verified_hops = vec![false, false, false];
    let result = rekey_cert_guard(&cert_verified_hops);
    assert!(
        result.is_ok(),
        "0x30-only circuit must be allowed to rekey without aborting"
    );
}

/// RES-03: a single-hop circuit with cert_verified=true triggers the abort.
#[test]
fn test_single_hop_cert_verified_aborts_rekey() {
    let cert_verified_hops = vec![true];
    let result = rekey_cert_guard(&cert_verified_hops);
    assert!(
        result.is_err(),
        "single-hop cert-verified circuit must abort rekey"
    );
}

/// RES-03: an empty cert_verified_hops slice (no hops) should not abort.
#[test]
fn test_empty_cert_verified_hops_does_not_abort_rekey() {
    let cert_verified_hops: Vec<bool> = vec![];
    let result = rekey_cert_guard(&cert_verified_hops);
    assert!(
        result.is_ok(),
        "empty cert_verified_hops must not trigger abort"
    );
}

/// RES-03: rekey cert check fails for an expired cert (simulates cert change during rekey).
#[test]
fn test_rekey_with_expired_cert_fails() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let expiry_ts = 2_000u64;
    let current_time = expiry_ts + 1; // past expiry
    let (cert, dir_pk) = make_cert_with_ts(cert::role::GUARD, &dir_sk, &node_sk, 1_000, expiry_ts);
    let expected_id = compute_node_id(&cert.ed25519_pk);
    let result = rekey_verify_cert(&cert, Some(&dir_pk), &expected_id, current_time);
    assert!(result.is_err(), "expired cert during rekey must fail");
    let msg = result.unwrap_err();
    assert!(
        msg.contains("cert verify failed"),
        "error must indicate cert verify failure, got: {}",
        msg
    );
}

/// RES-03: rekey cert check fails when node_id has changed (wrong NodeID).
#[test]
fn test_rekey_with_wrong_nodeid_fails() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert_with_ts(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    // Use a different node_id (from a different key)
    let wrong_node_sk = random_seed();
    let wrong_signing = ed25519_dalek::SigningKey::from_bytes(&wrong_node_sk);
    let wrong_pk: [u8; 32] = wrong_signing.verifying_key().to_bytes();
    let wrong_id = compute_node_id(&wrong_pk);
    let result = rekey_verify_cert(&cert, Some(&dir_pk), &wrong_id, 1_500_000);
    assert!(
        result.is_err(),
        "wrong NodeID during rekey cert check must fail"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("node_id mismatch"),
        "error must mention node_id mismatch, got: {}",
        msg
    );
}

/// RES-03: rekey cert check fails when dir_pk is unavailable (simulates missing key file).
#[test]
fn test_rekey_downgrade_blocked_when_dir_pk_missing() {
    init();
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, _dir_pk) = make_cert_with_ts(
        cert::role::GUARD,
        &dir_sk,
        &node_sk,
        1_000_000,
        9_999_999_999,
    );
    let expected_id = compute_node_id(&cert.ed25519_pk);
    // dir_pk = None simulates get_dir_pubkey() returning None (e.g. missing file)
    let result = rekey_verify_cert(&cert, None, &expected_id, 1_500_000);
    assert!(
        result.is_err(),
        "missing dir_pk during rekey cert check must fail (no silent downgrade)"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("directory public key unavailable"),
        "error must explain why it failed, got: {}",
        msg
    );
}

/// RES-03: cert_verified_hops with the LAST hop being true also triggers abort.
#[test]
fn test_last_hop_cert_verified_aborts_rekey() {
    let cert_verified_hops = vec![false, false, true]; // exit hop was cert-verified
    let result = rekey_cert_guard(&cert_verified_hops);
    assert!(
        result.is_err(),
        "circuit with cert-verified exit hop must abort rekey"
    );
}
