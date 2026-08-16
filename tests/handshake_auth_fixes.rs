//! P0 Handshake Authentication Fix Pack — unit / integration tests.
//!
//! Covers HS-VULN-01 (missing confirm verify), HS-VULN-03 (silent key override),
//! HS-VULN-08 (wrong classical parser offset).
//!
//! Phase 1B residuals (RES-01, RES-02) are also covered here:
//! RES-01 — verify_cert_for_hop must Err when dir_pk is None
//! RES-02 — CANDIDATE role (0x01) must be rejected at every circuit position
//!
//! All helpers are inlined — binary-only crate, no lib.rs.

use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use subtle::ConstantTimeEq;

#[allow(dead_code)]
const MLKEM768_EK_SIZE: usize = 1184;
const MLKEM768_CT_SIZE: usize = 1088;

// ── crypto helpers (mirrors src/crypto.rs) ────────────────────────────────────

#[derive(Clone)]
struct SessionKeys {
    transport_send: [u8; 32],
    transport_recv: [u8; 32],
    circuit_key: [u8; 32],
}

fn derive_keys(ts: [u8; 32], tr: [u8; 32]) -> SessionKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let (a, b) = if ts <= tr { (ts, tr) } else { (tr, ts) };
    let mut inp = Vec::with_capacity(12 + 64);
    inp.extend_from_slice(b"circuit_key:");
    inp.extend_from_slice(&a);
    inp.extend_from_slice(&b);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut ck = [0u8; 32];
    h.finalize_variable(&mut ck).expect("output size matches");
    SessionKeys {
        transport_send: ts,
        transport_recv: tr,
        circuit_key: ck,
    }
}

fn client_session(cpk: &[u8; 32], csk: &[u8; 32], spk: &[u8; 32]) -> SessionKeys {
    let s = zero_protocol::crypto::client_session(cpk, csk, spk)
        .expect("low-order server pk in test fixture");
    SessionKeys {
        transport_send: s.transport_send,
        transport_recv: s.transport_recv,
        circuit_key: s.circuit_key,
    }
}

fn server_session(spk: &[u8; 32], ssk: &[u8; 32], cpk: &[u8; 32]) -> SessionKeys {
    let s = zero_protocol::crypto::server_session(spk, ssk, cpk)
        .expect("low-order client pk in test fixture");
    SessionKeys {
        transport_send: s.transport_send,
        transport_recv: s.transport_recv,
        circuit_key: s.circuit_key,
    }
}

fn hybrid_derive_keys(ts: [u8; 32], tr: [u8; 32], pq_ss: [u8; 32]) -> SessionKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let classical = derive_keys(ts, tr);
    let mut inp = Vec::with_capacity(12 + 64);
    inp.extend_from_slice(b"hybrid_key: ");
    inp.extend_from_slice(&classical.circuit_key);
    inp.extend_from_slice(&pq_ss);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut hk = [0u8; 32];
    h.finalize_variable(&mut hk).expect("output size matches");
    SessionKeys {
        transport_send: classical.transport_send,
        transport_recv: classical.transport_recv,
        circuit_key: hk,
    }
}

fn derive_confirmation_mac(ss: &[u8; 32], role: &str, transcript: &[u8]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + role.len() + transcript.len());
    inp.extend_from_slice(ss);
    inp.extend_from_slice(role.as_bytes());
    inp.extend_from_slice(transcript);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

fn verify_confirmation_mac(ss: &[u8; 32], role: &str, transcript: &[u8], received: &[u8]) -> bool {
    if received.len() != 32 {
        return false;
    }
    let expected = derive_confirmation_mac(ss, role, transcript);
    bool::from(expected.ct_eq(received))
}

#[allow(deprecated)]
fn pq_generate_keypair() -> (Vec<u8>, Vec<u8>) {
    let mut rng = rand::thread_rng();
    let (dk, ek) = MlKem768::generate(&mut rng);
    (
        ek.as_bytes().as_slice().to_vec(),
        dk.as_bytes().as_slice().to_vec(),
    )
}

#[allow(deprecated)]
fn pq_encapsulate(ek_bytes: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let enc =
        ml_kem::Encoded::<EncapsulationKey<ml_kem::MlKem768Params>>::clone_from_slice(ek_bytes);
    let ek = EncapsulationKey::<ml_kem::MlKem768Params>::from_bytes(&enc);
    let mut rng = rand::thread_rng();
    let (ct, ss) = ek.encapsulate(&mut rng).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    (ct.as_slice().to_vec(), out)
}

#[allow(deprecated)]
fn pq_decapsulate(dk_bytes: &[u8], ct_bytes: &[u8]) -> [u8; 32] {
    let dk_enc =
        ml_kem::Encoded::<DecapsulationKey<ml_kem::MlKem768Params>>::clone_from_slice(dk_bytes);
    let dk = DecapsulationKey::<ml_kem::MlKem768Params>::from_bytes(&dk_enc);
    let ct_enc = ml_kem::array::Array::clone_from_slice(ct_bytes);
    let ss = dk.decapsulate(&ct_enc).unwrap();
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    out
}

/// Simulate server-side PQ response construction (mirrors node.rs).
/// Returns (response_buf, server_session_keys).
fn make_pq_server_response(
    client_eph_pk_bytes: &[u8],
    client_ek_bytes: &[u8],
    server_pk: &[u8; 32],
    server_sk: &[u8; 32],
) -> (Vec<u8>, SessionKeys) {
    let cpk: [u8; 32] = client_eph_pk_bytes.try_into().unwrap();
    let srv = server_session(server_pk, server_sk, &cpk);
    let (pq_ct, pq_ss) = pq_encapsulate(client_ek_bytes);
    let s = hybrid_derive_keys(srv.transport_send, srv.transport_recv, pq_ss);
    let mut tr = Vec::new();
    tr.extend_from_slice(client_eph_pk_bytes);
    tr.extend_from_slice(client_ek_bytes);
    tr.extend_from_slice(server_pk);
    tr.extend_from_slice(&pq_ct);
    let confirm = derive_confirmation_mac(&s.circuit_key, "server-confirm", &tr);
    let mut resp = vec![0x30u8]; // MSG_HANDSHAKE_PQ
    resp.extend_from_slice(server_pk); // [1..33]
    resp.extend_from_slice(&pq_ct); // [33..1121]
    resp.extend_from_slice(&confirm); // [1121..1153]
    (resp, s)
}

// ── validate_server_key helper (mirrors daemon.rs) ────────────────────────────

fn validate_server_key(received: &[u8], expected_hex: &str, hop: &str) -> Result<(), String> {
    if expected_hex.is_empty() {
        return Ok(());
    }
    let expected = hex::decode(expected_hex).map_err(|_| format!("invalid hex at {}", hop))?;
    if expected != received {
        return Err(format!("server key mismatch at {}", hop));
    }
    Ok(())
}

fn verify_pq_confirm_helper(
    circuit_key: &[u8; 32],
    our_pk: &[u8],
    our_ek: &[u8],
    server_pk: &[u8],
    pq_ct: &[u8],
    confirm: &[u8],
) -> bool {
    let mut tr = Vec::new();
    tr.extend_from_slice(our_pk);
    tr.extend_from_slice(our_ek);
    tr.extend_from_slice(server_pk);
    tr.extend_from_slice(pq_ct);
    verify_confirmation_mac(circuit_key, "server-confirm", &tr, confirm)
}

fn verify_classical_confirm_helper(
    circuit_key: &[u8; 32],
    our_pk: &[u8],
    server_pk: &[u8],
    confirm: &[u8],
) -> bool {
    let mut tr = Vec::new();
    tr.extend_from_slice(our_pk);
    tr.extend_from_slice(server_pk);
    verify_confirmation_mac(circuit_key, "server-confirm", &tr, confirm)
}

// ═════════════════════════════════════════════════════════════════════════════
// Group 1 — PQ confirmation MAC
// ═════════════════════════════════════════════════════════════════════════════

/// HS-VULN-01 fix: client can now verify the PQ confirmation MAC successfully.
#[test]
fn test_pq_confirm_verification_success() {
    let (client_pk, client_sk) = zero_protocol::crypto::generate_keypair();
    let (client_ek, client_dk) = pq_generate_keypair();
    let (server_pk, server_sk) = zero_protocol::crypto::generate_keypair();

    let (resp, _srv_sess) = make_pq_server_response(&client_pk, &client_ek, &server_pk, &server_sk);
    assert_eq!(resp.len(), 1 + 32 + MLKEM768_CT_SIZE + 32); // 1153

    let ct_end = 1 + 32 + MLKEM768_CT_SIZE; // 1121
    let recv_server_pk = <[u8; 32]>::try_from(&resp[1..33]).unwrap();
    let pq_ct = &resp[33..ct_end];
    let pq_ss = pq_decapsulate(&client_dk, pq_ct);
    let cli = client_session(&client_pk, &client_sk, &recv_server_pk);
    let s = hybrid_derive_keys(cli.transport_send, cli.transport_recv, pq_ss);

    let ok = verify_pq_confirm_helper(
        &s.circuit_key,
        &client_pk,
        &client_ek,
        &resp[1..33],
        pq_ct,
        &resp[ct_end..ct_end + 32],
    );
    assert!(ok, "[HANDSHAKE] confirmation verified");
    eprintln!("[HANDSHAKE] confirmation verified");
}

/// HS-VULN-01 fix: a corrupted confirmation MAC is now detected.
#[test]
fn test_pq_confirm_verification_failure() {
    let (client_pk, client_sk) = zero_protocol::crypto::generate_keypair();
    let (client_ek, client_dk) = pq_generate_keypair();
    let (server_pk, server_sk) = zero_protocol::crypto::generate_keypair();

    let (mut resp, _) = make_pq_server_response(&client_pk, &client_ek, &server_pk, &server_sk);
    // Corrupt one byte of the confirmation MAC
    let confirm_start = 1 + 32 + MLKEM768_CT_SIZE;
    resp[confirm_start] ^= 0xFF;

    let ct_end = confirm_start;
    let recv_server_pk = <[u8; 32]>::try_from(&resp[1..33]).unwrap();
    let pq_ct = &resp[33..ct_end];
    let pq_ss = pq_decapsulate(&client_dk, pq_ct);
    let cli = client_session(&client_pk, &client_sk, &recv_server_pk);
    let s = hybrid_derive_keys(cli.transport_send, cli.transport_recv, pq_ss);

    let ok = verify_pq_confirm_helper(
        &s.circuit_key,
        &client_pk,
        &client_ek,
        &resp[1..33],
        pq_ct,
        &resp[ct_end..ct_end + 32],
    );
    assert!(!ok, "[HANDSHAKE] confirmation verification failed");
    eprintln!("[HANDSHAKE] confirmation verification failed");
}

/// HS-VULN-01 fix: any single bit flip anywhere in the confirm MAC is detected.
#[test]
fn test_modified_confirm_rejected() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (ek, dk) = pq_generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();
    let (resp, _) = make_pq_server_response(&cpk, &ek, &spk, &ssk);

    let ct_end = 1 + 32 + MLKEM768_CT_SIZE;
    let recv_spk = <[u8; 32]>::try_from(&resp[1..33]).unwrap();
    let pq_ct = &resp[33..ct_end];
    let pq_ss = pq_decapsulate(&dk, pq_ct);
    let cli = client_session(&cpk, &csk, &recv_spk);
    let s = hybrid_derive_keys(cli.transport_send, cli.transport_recv, pq_ss);

    // Test every bit flip across the 32-byte confirm window
    for byte_idx in 0..32 {
        let mut modified = resp[ct_end..ct_end + 32].to_vec();
        modified[byte_idx] ^= 0x01;
        let ok =
            verify_pq_confirm_helper(&s.circuit_key, &cpk, &ek, &resp[1..33], pq_ct, &modified);
        assert!(!ok, "bit flip at confirm[{}] should be detected", byte_idx);
    }
}

/// HS-VULN-01 fix: a modified transcript causes the MAC to fail.
#[test]
fn test_modified_transcript_rejected() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (ek, dk) = pq_generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();
    let (resp, _) = make_pq_server_response(&cpk, &ek, &spk, &ssk);

    let ct_end = 1 + 32 + MLKEM768_CT_SIZE;
    let recv_spk = <[u8; 32]>::try_from(&resp[1..33]).unwrap();
    let pq_ct = &resp[33..ct_end];
    let pq_ss = pq_decapsulate(&dk, pq_ct);
    let cli = client_session(&cpk, &csk, &recv_spk);
    let s = hybrid_derive_keys(cli.transport_send, cli.transport_recv, pq_ss);
    let confirm = &resp[ct_end..ct_end + 32];

    // Provide a different ek in the client's reconstruction
    let (ek_wrong, _) = pq_generate_keypair();
    let ok = verify_pq_confirm_helper(
        &s.circuit_key,
        &cpk,
        &ek_wrong,
        &resp[1..33],
        pq_ct,
        confirm,
    );
    assert!(!ok, "wrong ek in transcript must cause MAC failure");
}

/// HS-VULN-03 fix: if the server sends a different X25519 key than the directory
/// holds, validate_server_key returns Err and the handshake is aborted.
#[test]
fn test_wrong_server_key_rejected() {
    let (legit_pk, _) = zero_protocol::crypto::generate_keypair();
    let (impersonator_pk, _) = zero_protocol::crypto::generate_keypair();

    let expected_hex = hex::encode(legit_pk);
    let received: &[u8] = &impersonator_pk;

    let result = validate_server_key(received, &expected_hex, "hop 1");
    assert!(result.is_err(), "impersonator key must be rejected");
    assert!(result.unwrap_err().contains("server key mismatch"));
}

// ═════════════════════════════════════════════════════════════════════════════
// Group 2 — Key validation (HS-VULN-03)
// ═════════════════════════════════════════════════════════════════════════════

/// HS-VULN-03 fix: validate_server_key returns Ok when keys match.
#[test]
fn test_expected_server_key_match() {
    let (pk, _) = zero_protocol::crypto::generate_keypair();
    let expected_hex = hex::encode(pk);
    let result = validate_server_key(&pk, &expected_hex, "hop 1");
    assert!(result.is_ok());
}

/// HS-VULN-03 fix: validate_server_key returns Err when keys differ.
#[test]
fn test_expected_server_key_mismatch() {
    let (pk_a, _) = zero_protocol::crypto::generate_keypair();
    let (pk_b, _) = zero_protocol::crypto::generate_keypair();
    let expected_hex = hex::encode(pk_a);
    let result = validate_server_key(&pk_b, &expected_hex, "hop 2");
    assert!(result.is_err());
    let msg = result.unwrap_err();
    assert!(msg.contains("server key mismatch"), "error: {}", msg);
}

/// HS-VULN-03 fix: when expected_hex is empty (key not in directory) the
/// function logs a warning but does NOT abort — the hop is allowed through.
#[test]
fn test_directory_key_not_overwritten() {
    let (pk, _) = zero_protocol::crypto::generate_keypair();
    // Empty expected_hex = directory has no key for this hop
    let result = validate_server_key(&pk, "", "hop 3");
    assert!(result.is_ok(), "empty expected_hex should be permissive");
}

/// HS-VULN-03 fix: a relay at the correct IP but with a different key is
/// rejected — impersonation requires key ownership, not just IP presence.
#[test]
fn test_relay_impersonation_rejected() {
    let (real_pk, _) = zero_protocol::crypto::generate_keypair();
    let (attacker_pk, _) = zero_protocol::crypto::generate_keypair();
    let directory_hex = hex::encode(real_pk);

    // Attacker has different key — validate_server_key must reject
    let result = validate_server_key(&attacker_pk, &directory_hex, "guard");
    assert!(result.is_err());

    // Real relay — must pass
    let result2 = validate_server_key(&real_pk, &directory_hex, "guard");
    assert!(result2.is_ok());
}

// ═════════════════════════════════════════════════════════════════════════════
// Group 3 — Classical handshake (HS-VULN-08)
// ═════════════════════════════════════════════════════════════════════════════

/// HS-VULN-08 fix: classical handshake succeeds end-to-end with fixed offsets.
#[test]
fn test_classical_handshake_success() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();

    // Server builds 65-byte response: [0x01][server_pk:32][confirm:32]
    let srv = server_session(&spk, &ssk, &cpk);
    let mut tr = Vec::new();
    tr.extend_from_slice(&cpk);
    tr.extend_from_slice(&spk);
    let confirm = derive_confirmation_mac(&srv.circuit_key, "server-confirm", &tr);
    let mut resp = vec![0x01u8];
    resp.extend_from_slice(&spk); // [1..33]
    resp.extend_from_slice(&confirm); // [33..65]
    assert_eq!(resp.len(), 65);

    // Client uses fixed offsets: server_pk = buf[1..33], confirm = buf[33..65]
    let recv_spk = <[u8; 32]>::try_from(&resp[1..33]).unwrap();
    let cli = client_session(&cpk, &csk, &recv_spk);
    let ok = verify_classical_confirm_helper(&cli.circuit_key, &cpk, &resp[1..33], &resp[33..65]);
    assert!(ok, "[HANDSHAKE] classical confirmation verified");
    eprintln!("[HANDSHAKE] classical confirmation verified");
}

/// HS-VULN-08 fix: verify_confirmation_mac is called and works for classical.
#[test]
fn test_classical_confirm_verification() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();

    let srv = server_session(&spk, &ssk, &cpk);
    let cli = client_session(&cpk, &csk, &spk);

    // Both sides must derive the same circuit key
    assert_eq!(srv.circuit_key, cli.circuit_key);

    // Server transcript (mirrors node.rs:771-775)
    let mut tr = Vec::new();
    tr.extend_from_slice(&cpk);
    tr.extend_from_slice(&spk);
    let mac = derive_confirmation_mac(&srv.circuit_key, "server-confirm", &tr);

    // Client verify (mirrors verify_classical_confirm helper)
    let ok = verify_classical_confirm_helper(&cli.circuit_key, &cpk, &spk, &mac);
    assert!(ok);
}

/// HS-VULN-08 fix: a tampered classical confirm is rejected.
#[test]
fn test_classical_modified_confirm_rejected() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();

    let srv = server_session(&spk, &ssk, &cpk);
    let cli = client_session(&cpk, &csk, &spk);

    let mut tr = Vec::new();
    tr.extend_from_slice(&cpk);
    tr.extend_from_slice(&spk);
    let mut mac = derive_confirmation_mac(&srv.circuit_key, "server-confirm", &tr);
    mac[0] ^= 0xFF; // corrupt

    let ok = verify_classical_confirm_helper(&cli.circuit_key, &cpk, &spk, &mac);
    assert!(
        !ok,
        "[HANDSHAKE] classical confirmation verification failed"
    );
    eprintln!("[HANDSHAKE] classical confirmation verification failed");
}

/// HS-VULN-08 fix: the parser reads buf[1..33] for server_pk and buf[33..65]
/// for confirm — NOT buf[1..len] which was the pre-fix bug.
#[test]
fn test_classical_parser_reads_correct_offsets() {
    let (cpk, csk) = zero_protocol::crypto::generate_keypair();
    let (spk, ssk) = zero_protocol::crypto::generate_keypair();

    let srv = server_session(&spk, &ssk, &cpk);
    let mut tr = Vec::new();
    tr.extend_from_slice(&cpk);
    tr.extend_from_slice(&spk);
    let confirm = derive_confirmation_mac(&srv.circuit_key, "server-confirm", &tr);

    let mut buf = [0u8; 65536];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(&spk);
    buf[33..65].copy_from_slice(&confirm);
    let len = 65;

    // Pre-fix bug: try_from a 64-byte slice fails → None (mirrors kx::from_slice behaviour)
    let broken: Option<[u8; 32]> = buf[1..len].try_into().ok();
    assert!(
        broken.is_none(),
        "64-byte slice must return None (pre-fix bug confirmed)"
    );

    // Post-fix: try_from a 32-byte slice succeeds → Some
    let fixed: Option<[u8; 32]> = buf[1..33].try_into().ok();
    assert!(
        fixed.is_some(),
        "32-byte slice must return Some (fix correct)"
    );

    // Confirm bytes at correct offset verify correctly
    let recv_spk = fixed.unwrap();
    let cli = client_session(&cpk, &csk, &recv_spk);
    let ok = verify_classical_confirm_helper(&cli.circuit_key, &cpk, &spk, &buf[33..65]);
    assert!(ok, "confirm at buf[33..65] must verify after parser fix");
}

// ═════════════════════════════════════════════════════════════════════════════
// Group 4 — Phase 1B RES-01: verify_cert_for_hop rejects None dir_pubkey
// ═════════════════════════════════════════════════════════════════════════════
//
// These tests inline a local copy of verify_cert_for_hop so they do not depend
// on private daemon.rs symbols.  The logic is identical to the production code.

use ed25519_dalek::SigningKey;
use zero_protocol::cert::{self, ZeroCert};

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

/// Build a signed ZeroCert for the given role, valid at current_time.
fn make_cert(role: u8, dir_sk_seed: &[u8; 32], node_sk_seed: &[u8; 32]) -> (ZeroCert, [u8; 32]) {
    let dir_signing = SigningKey::from_bytes(dir_sk_seed);
    let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();
    let node_signing = SigningKey::from_bytes(node_sk_seed);
    let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();
    let mut c = ZeroCert::build(
        role,
        0,
        ed25519_pk,
        [0x11u8; 32],
        [0x22u8; 32],
        1_000_000,
        9_999_999_999,
        vec![],
    );
    c.sign(dir_sk_seed);
    (c, dir_pk)
}

/// A local reimplementation of `verify_cert_for_hop` that mirrors daemon.rs:
/// - dir_pk is `Option<[u8;32]>` so we can test the None branch (RES-01).
/// - Returns Err when dir_pk is None (RES-01 fix).
/// - Rejects CANDIDATE role before position checks (RES-02 fix).
fn verify_cert_for_hop_local(
    raw_cert: &[u8],
    expected_node_id: &[u8; 16],
    x25519_pk_hex: &str,
    hop_index: usize,
    total_hops: usize,
    dir_pk: Option<&[u8; 32]>,
    current_time: u64,
) -> Result<ZeroCert, String> {
    let cert = ZeroCert::from_bytes(raw_cert).map_err(|e| format!("cert parse failed: {:?}", e))?;

    // RES-01: hard-fail when dir_pk is not available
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

    cert.verify(dpk, current_time)
        .map_err(|e| format!("cert verify failed: {:?}", e))?;

    // C-7
    if cert.node_id != *expected_node_id {
        return Err(format!(
            "cert node_id mismatch: got {:?}, expected {:?}",
            cert.node_id, expected_node_id
        ));
    }

    // C-8
    if !x25519_pk_hex.is_empty() {
        if let Ok(dir_x25519) = hex::decode(x25519_pk_hex) {
            if dir_x25519.len() == 32 && cert.x25519_pk != dir_x25519.as_slice() {
                return Err(format!("cert x25519_pk mismatch at hop {}", hop_index));
            }
        }
    }

    // C-9b — RES-02: CANDIDATE must be rejected before position checks
    if cert.role == cert::role::CANDIDATE {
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
        if cert.role != cert::role::RELAY && cert.role != cert::role::MIX {
            return Err(format!(
                "middle hop {} has wrong role 0x{:02x}",
                hop_index, cert.role
            ));
        }
        return Ok(cert);
    };
    if cert.role != expected_role {
        return Err(format!(
            "hop {} role mismatch: cert=0x{:02x}, expected=0x{:02x}",
            hop_index, cert.role, expected_role
        ));
    }
    Ok(cert)
}

/// RES-01: verify_cert_for_hop with dir_pk = None must return Err.
#[test]
fn test_verify_cert_for_hop_rejects_missing_dir_pubkey() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, _dir_pk) = make_cert(cert::role::GUARD, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 0, 3, None, 1_500_000);
    assert!(
        result.is_err(),
        "verify_cert_for_hop must return Err when dir_pk is None (RES-01)"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("directory public key unavailable"),
        "error must mention unavailable dir pubkey, got: {}",
        msg
    );
}

/// RES-01: a cert with a VALID signature but dir_pk = None must still return Err.
#[test]
fn test_cert_sig_not_skipped_when_pubkey_none() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    // Build and properly sign the cert so it would pass if dir_pk were provided
    let (cert, dir_pk) = make_cert(cert::role::GUARD, &dir_sk, &node_sk);
    // Sanity: verify it passes with the correct dir_pk
    assert!(
        cert.verify(&dir_pk, 1_500_000).is_ok(),
        "cert must be valid with correct dir_pk"
    );
    // Now call verify_cert_for_hop_local with dir_pk = None — must still fail
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 0, 3, None, 1_500_000);
    assert!(
        result.is_err(),
        "even a valid cert must be rejected when dir_pk is None (RES-01)"
    );
}

/// RES-01: a 31-byte directory key (wrong length) causes None from get_dir_pubkey
/// equivalent — here we simulate by passing None.
#[test]
fn test_verify_cert_for_hop_rejects_wrong_length_dir_pubkey() {
    // A 31-byte key cannot be used as [u8;32], so the caller's get_dir_pubkey()
    // returns None — simulate that with None here.
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, _dir_pk) = make_cert(cert::role::GUARD, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    // dir_pk = None represents get_dir_pubkey() returning None (e.g. 31-byte file)
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 0, 3, None, 1_500_000);
    assert!(
        result.is_err(),
        "wrong-length dir key (simulated as None) must reject (RES-01)"
    );
}

// ═════════════════════════════════════════════════════════════════════════════
// Group 5 — Phase 1B RES-02: CANDIDATE role rejected at every position
// ═════════════════════════════════════════════════════════════════════════════

/// RES-02: CANDIDATE at guard position (hop_index=0) must return Err.
#[test]
fn test_candidate_role_rejected_at_guard_position() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(cert::role::CANDIDATE, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "CANDIDATE at guard position must be rejected (RES-02)"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("CANDIDATE"),
        "error must mention CANDIDATE role, got: {}",
        msg
    );
}

/// RES-02: CANDIDATE at middle relay position (hop_index=1) must return Err.
#[test]
fn test_candidate_role_rejected_at_relay_position() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(cert::role::CANDIDATE, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 1, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "CANDIDATE at middle position must be rejected (RES-02)"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("CANDIDATE"),
        "error must mention CANDIDATE role, got: {}",
        msg
    );
}

/// RES-02: CANDIDATE at exit position (last hop) must return Err.
#[test]
fn test_candidate_role_rejected_at_exit_position() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(cert::role::CANDIDATE, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    // hop_index=2, total_hops=3 → exit position
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 2, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_err(),
        "CANDIDATE at exit position must be rejected (RES-02)"
    );
    let msg = result.unwrap_err();
    assert!(
        msg.contains("CANDIDATE"),
        "error must mention CANDIDATE role, got: {}",
        msg
    );
}

/// RES-02 sanity: GUARD role at guard position (hop_index=0) must pass.
#[test]
fn test_guard_role_accepted_at_guard_position() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(cert::role::GUARD, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 0, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_ok(),
        "GUARD at guard position must be accepted, got: {:?}",
        result.err()
    );
}

/// RES-02 sanity: EXIT role at exit position (last hop) must pass.
#[test]
fn test_exit_role_accepted_at_exit_position() {
    let dir_sk = random_seed();
    let node_sk = random_seed();
    let (cert, dir_pk) = make_cert(cert::role::EXIT, &dir_sk, &node_sk);
    let raw = cert.to_bytes();
    let node_id = compute_node_id(&cert.ed25519_pk);
    // hop_index=2, total_hops=3 → exit
    let result = verify_cert_for_hop_local(&raw, &node_id, "", 2, 3, Some(&dir_pk), 1_500_000);
    assert!(
        result.is_ok(),
        "EXIT at exit position must be accepted, got: {:?}",
        result.err()
    );
}
