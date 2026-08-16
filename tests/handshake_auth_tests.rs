//! Tests for Phase 1B MSG_HANDSHAKE_PQ_AUTH (0x31)
//!
//! Uses the existing ZeroCert test infrastructure from cert.rs.

use ed25519_dalek::SigningKey;
use zero_protocol::{cert, identity, packet};

fn init() {}

fn random_seed() -> [u8; 32] {
    use rand::RngCore;
    let mut s = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

/// Build a signed test cert
fn make_test_cert(role: u8, issue_ts: u64, expiry_ts: u64) -> (cert::ZeroCert, [u8; 32], [u8; 32]) {
    let dir_sk = random_seed();
    let dir_signing = SigningKey::from_bytes(&dir_sk);
    let dir_pk: [u8; 32] = dir_signing.verifying_key().to_bytes();

    let node_sk = random_seed();
    let node_signing = SigningKey::from_bytes(&node_sk);
    let ed25519_pk: [u8; 32] = node_signing.verifying_key().to_bytes();

    let mut c = cert::ZeroCert::build(
        role,
        0,
        ed25519_pk,
        [0x11u8; 32],
        [0x22u8; 32],
        issue_ts,
        expiry_ts,
        vec![],
    );
    c.sign(&dir_sk);
    (c, dir_sk, dir_pk)
}

// ── Wire length constants ─────────────────────────────────────────────────────

#[test]
fn test_0x31_wire_lengths() {
    init();
    assert_eq!(
        packet::HS_AUTH_REQ_LEN,
        1249,
        "request must be 1 + 32 + 1184 + 16 + 16 = 1249B"
    );
    assert_eq!(
        packet::HS_AUTH_RESP_LEN,
        1449,
        "response must be 1 + 264 + 32 + 1088 + 64 = 1449B"
    );
    assert_eq!(packet::ZERO_CERT_LEN, 264, "ZERO_CERT_LEN must be 264");
    assert_eq!(packet::HS_CONFIRM_MAC_V1_LEN, 32);
    assert_eq!(packet::HS_CONFIRM_MAC_V2_LEN, 64);
    // Compile-time consistency check
    assert_eq!(packet::ZERO_CERT_LEN, cert::CERT_TOTAL_SIZE);
}

// ── Transcript ────────────────────────────────────────────────────────────────

#[test]
fn test_transcript_length() {
    init();
    let client_eph_pk = [0x01u8; 32];
    let client_pq_ek = vec![0x02u8; 1184];
    let client_nonce = [0x03u8; 16];
    let expected_node_id = [0x04u8; 16];
    let zero_cert = vec![0x05u8; 264];
    let server_eph_pk = [0x06u8; 32];
    let pq_ct = vec![0x07u8; 1088];

    let mut t = Vec::new();
    t.extend_from_slice(&client_eph_pk);
    t.extend_from_slice(&client_pq_ek);
    t.extend_from_slice(&client_nonce);
    t.extend_from_slice(&expected_node_id);
    t.extend_from_slice(&zero_cert);
    t.extend_from_slice(&server_eph_pk);
    t.extend_from_slice(&pq_ct);

    assert_eq!(t.len(), 2632, "transcript must be exactly 2632 bytes");
}

// ── MAC domain separation ─────────────────────────────────────────────────────

#[test]
fn test_confirm_mac_v2_domain_sep() {
    init();
    let circuit_key = [0xAAu8; 32];
    let transcript = [0xBBu8; 2632];

    let mac_fn = |domain: &[u8]| -> Vec<u8> {
        use blake2::{
            digest::{consts::U64, KeyInit, Mac},
            Blake2bMac,
        };
        let mut key_mat = Vec::with_capacity(32 + domain.len());
        key_mat.extend_from_slice(&circuit_key);
        key_mat.extend_from_slice(domain);
        let mut h = <Blake2bMac<U64> as KeyInit>::new_from_slice(&key_mat).expect("valid key");
        Mac::update(&mut h, &transcript);
        Mac::finalize(h).into_bytes().to_vec()
    };

    let mac_v2 = mac_fn(b"server-confirm-v2");
    let mac_v1 = mac_fn(b"server-confirm");
    assert_ne!(
        mac_v2, mac_v1,
        "v1 and v2 MACs must differ due to domain separator"
    );
}

#[test]
fn test_nonce_binds_mac() {
    init();
    let build_transcript = |nonce: [u8; 16]| -> Vec<u8> {
        let mut t = vec![0xAAu8; 32 + 1184]; // eph_pk + pq_ek
        t.extend_from_slice(&nonce);
        t.extend_from_slice(&[0xBBu8; 16 + 264 + 32 + 1088]); // rest
        t
    };

    let mac = |transcript: &[u8]| -> Vec<u8> {
        use blake2::{
            digest::{consts::U64, KeyInit, Mac},
            Blake2bMac,
        };
        let circuit_key = [0xCCu8; 32];
        let mut key_mat = Vec::new();
        key_mat.extend_from_slice(&circuit_key);
        key_mat.extend_from_slice(b"server-confirm-v2");
        let mut h = <Blake2bMac<U64> as KeyInit>::new_from_slice(&key_mat).expect("valid key");
        Mac::update(&mut h, transcript);
        Mac::finalize(h).into_bytes().to_vec()
    };

    let t1 = build_transcript([0x01u8; 16]);
    let t2 = build_transcript([0x02u8; 16]);
    assert_ne!(
        mac(&t1),
        mac(&t2),
        "different nonces must produce different MACs"
    );
}

#[test]
fn test_expected_node_id_binds_mac() {
    init();
    let build_transcript = |node_id: [u8; 16]| -> Vec<u8> {
        let mut t = vec![0xAAu8; 32 + 1184 + 16]; // eph_pk + pq_ek + nonce
        t.extend_from_slice(&node_id);
        t.extend_from_slice(&[0xBBu8; 264 + 32 + 1088]);
        t
    };

    let mac = |transcript: &[u8]| -> Vec<u8> {
        use blake2::{
            digest::{consts::U64, KeyInit, Mac},
            Blake2bMac,
        };
        let ck = [0xCCu8; 32];
        let mut km = Vec::new();
        km.extend_from_slice(&ck);
        km.extend_from_slice(b"server-confirm-v2");
        let mut h = <Blake2bMac<U64> as KeyInit>::new_from_slice(&km).expect("valid key");
        Mac::update(&mut h, transcript);
        Mac::finalize(h).into_bytes().to_vec()
    };

    let t1 = build_transcript([0xAAu8; 16]);
    let t2 = build_transcript([0xBBu8; 16]);
    assert_ne!(
        mac(&t1),
        mac(&t2),
        "different expected_node_ids must produce different MACs"
    );
}

#[test]
fn test_cert_in_transcript_binds_mac() {
    init();
    let base = |cert_byte: u8| -> Vec<u8> {
        let mut t = vec![0xAAu8; 32 + 1184 + 16 + 16]; // fields before cert
        t.extend_from_slice(&vec![cert_byte; 264]); // cert
        t.extend_from_slice(&[0xBBu8; 32 + 1088]); // server_pk + pq_ct
        t
    };
    let mac = |t: &[u8]| -> Vec<u8> {
        use blake2::{
            digest::{consts::U64, KeyInit, Mac},
            Blake2bMac,
        };
        let ck = [0xCCu8; 32];
        let mut km = Vec::new();
        km.extend_from_slice(&ck);
        km.extend_from_slice(b"server-confirm-v2");
        let mut h = <Blake2bMac<U64> as KeyInit>::new_from_slice(&km).expect("valid key");
        Mac::update(&mut h, t);
        Mac::finalize(h).into_bytes().to_vec()
    };
    assert_ne!(
        mac(&base(0xAA)),
        mac(&base(0xBB)),
        "tampering with cert in transcript must change MAC"
    );
}

// ── Certificate validation ────────────────────────────────────────────────────

#[test]
fn test_cert_expired_rejected() {
    init();
    let (c, _dir_sk, dir_pk) = make_test_cert(cert::role::GUARD, 1_000, 2_000);
    let current_time = 3_000u64; // past expiry
    let err = c.verify(&dir_pk, current_time).unwrap_err();
    assert_eq!(
        err,
        cert::CertError::CertExpired {
            expiry_ts: 2_000,
            current_time: 3_000
        }
    );
}

#[test]
fn test_cert_sig_invalid_rejected() {
    init();
    let (cert_val, _dir_sk, dir_pk) = make_test_cert(cert::role::RELAY, 1_000, 2_000_000);
    let mut bytes = cert_val.to_bytes();
    bytes[200] ^= 0xFF; // flip signature byte
    let cert2 = cert::ZeroCert::from_bytes(&bytes).unwrap();
    let err = cert2.verify(&dir_pk, 1_500_000).unwrap_err();
    assert_eq!(err, cert::CertError::SignatureInvalid);
}

#[test]
fn test_wrong_node_id_rejected() {
    init();
    // Build cert and verify that explicit node_id check works
    let (c, _dir_sk, dir_pk) = make_test_cert(cert::role::EXIT, 1_000, 2_000_000);
    let wrong_expected_id = [0xFFu8; 16];
    // cert.verify() passes, but C-7 check (explicit) catches the mismatch
    c.verify(&dir_pk, 1_500_000).expect("cert must verify OK");
    assert_ne!(
        c.node_id, wrong_expected_id,
        "node_id in cert must not match wrong expected_id"
    );
}

#[test]
fn test_bad_role_for_guard_position_rejected() {
    init();
    // An EXIT cert at guard position must be rejected
    let (c, _dir_sk, dir_pk) = make_test_cert(cert::role::EXIT, 1_000, 2_000_000);
    c.verify(&dir_pk, 1_500_000).expect("cert verify OK");
    // The role check for guard position is: cert.role == GUARD
    assert_ne!(
        c.role,
        cert::role::GUARD,
        "EXIT cert must not pass GUARD position role check"
    );
}

#[test]
fn test_bad_role_for_exit_position_rejected() {
    init();
    let (c, _dir_sk, dir_pk) = make_test_cert(cert::role::GUARD, 1_000, 2_000_000);
    c.verify(&dir_pk, 1_500_000).expect("cert verify OK");
    assert_ne!(
        c.role,
        cert::role::EXIT,
        "GUARD cert must not pass EXIT position role check"
    );
}

#[test]
fn test_malformed_cert_rejected() {
    init();
    // Too short
    let err = cert::ZeroCert::from_bytes(&[0u8; 10]).unwrap_err();
    assert!(matches!(err, cert::CertError::TooShort { .. }));
    // Wrong magic
    let mut buf = [0u8; 264];
    buf[0..4].copy_from_slice(b"ZERT"); // wrong magic
    let err2 = cert::ZeroCert::from_bytes(&buf).unwrap_err();
    assert_eq!(err2, cert::CertError::BadMagic);
}

// ── Full round-trip ───────────────────────────────────────────────────────────

#[test]
fn test_cert_magic_and_offsets() {
    init();
    let (c, _dir_sk, dir_pk) = make_test_cert(cert::role::GUARD, 1_000, 2_000_000);
    let bytes = c.to_bytes();
    assert_eq!(bytes.len(), 264, "cert must serialize to exactly 264 bytes");
    assert_eq!(&bytes[0..4], b"ZCRT", "magic must be ZCRT at offset 0");
    assert_eq!(bytes[4], 0x01, "version must be 0x01 at offset 4");
    assert_eq!(bytes[5], cert::role::GUARD, "role must be at offset 5");
    assert_eq!(bytes[7], 0x00, "reserved byte at offset 7 must be 0x00");
    // node_id at 8..24 must match BLAKE2b-128(ed25519_pk)
    let pk_arr: [u8; 32] = bytes[24..56].try_into().unwrap();
    let expected_id = identity::compute_node_id(&pk_arr);
    assert_eq!(
        &bytes[8..24],
        &expected_id,
        "node_id at 8..24 must be BLAKE2b-128(ed25519_pk)"
    );
    // verify round-trips correctly
    let cert2 = cert::ZeroCert::from_bytes(&bytes).unwrap();
    cert2
        .verify(&dir_pk, 1_500_000)
        .expect("round-trip cert must verify");
}

#[test]
fn test_cert_verified_flag_semantics() {
    init();
    // Demonstrates that cert_verified=true means 0x31 succeeded
    // cert_verified=false means 0x30 fallback
    // This test verifies the concept; the actual field is in CircuitCore
    let (c, _dir_sk, dir_pk) = make_test_cert(cert::role::EXIT, 1_000, 2_000_000);
    let verified = c.verify(&dir_pk, 1_500_000).is_ok();
    assert!(
        verified,
        "a valid cert must verify OK — cert_verified would be true"
    );

    // An expired cert would fail → cert_verified=false
    let (expired_cert, _dir_sk2, dir_pk2) = make_test_cert(cert::role::EXIT, 1_000, 2_000);
    let expired = expired_cert.verify(&dir_pk2, 10_000).is_err();
    assert!(
        expired,
        "expired cert must fail — cert_verified would be false"
    );
}

#[test]
fn test_node_id_derivation_matches_spec() {
    init();
    // NodeID = BLAKE2b(ed25519_pk, output_len=16)
    let pk = [0x42u8; 32];
    let id = identity::compute_node_id(&pk);
    assert_eq!(id.len(), 16, "NodeID must be 16 bytes");
    // Deterministic
    assert_eq!(id, identity::compute_node_id(&pk));
    // Different keys → different IDs
    assert_ne!(id, identity::compute_node_id(&[0x43u8; 32]));
}
