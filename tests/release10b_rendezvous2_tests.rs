//! R10B-6 — RENDEZVOUS2 delivery and session key derivation tests.
//!
//! Validates:
//!   * RENDEZVOUS2 encoding/decoding round-trips correctly
//!   * `verify_rendezvous2_and_derive_keys()` returns Some on valid inputs
//!   * Wrong auth tag returns None
//!   * Session keys k_cs and k_sc differ
//!   * Repeated calls with same inputs produce identical session keys
//!   * Different cookies produce different session keys
//!   * RENDEZVOUS_JOINED encoding/decoding round-trip

use zero_protocol::{
    hs_client::{build_introduce2_payload, verify_rendezvous2_and_derive_keys},
    packet::{HsMessage, HS_MSG_RENDEZVOUS2, HS_MSG_RENDEZVOUS_JOINED},
    zero_dns::RendezvousCookie,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn make_cookie() -> RendezvousCookie {
    RendezvousCookie::generate()
}

fn make_service_keypair() -> (x25519_dalek::StaticSecret, [u8; 32]) {
    let sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
    (sk, pk)
}

/// Compute the RENDEZVOUS1 auth tag as the service would.
fn compute_rz1_auth_tag(
    client_eph_pk: &[u8; 32],
    svc_eph_sk: &x25519_dalek::StaticSecret,
    cookie: &RendezvousCookie,
) -> [u8; 32] {
    use blake2::{Blake2b, Digest};
    type Blake2b256 = Blake2b<blake2::digest::consts::U32>;
    let client_eph = x25519_dalek::PublicKey::from(*client_eph_pk);
    let dh = svc_eph_sk.diffie_hellman(&client_eph);
    let mut h = Blake2b256::new();
    h.update(b"zero-hs-v1-rz1-auth");
    h.update(dh.as_bytes());
    h.update(cookie.0);
    h.finalize().into()
}

// ── RENDEZVOUS2 encoding ──────────────────────────────────────────────────────

#[test]
fn rendezvous2_first_byte_is_discriminator() {
    let msg = HsMessage::Rendezvous2 {
        service_eph_pk: [0x11u8; 32],
        auth_tag: [0x22u8; 32],
    };
    assert_eq!(msg.to_bytes()[0], HS_MSG_RENDEZVOUS2);
}

#[test]
fn rendezvous2_round_trip_preserves_all_fields() {
    let eph_pk = [0xAAu8; 32];
    let tag = [0xBBu8; 32];
    let msg = HsMessage::Rendezvous2 {
        service_eph_pk: eph_pk,
        auth_tag: tag,
    };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).expect("decode must succeed");
    match decoded {
        HsMessage::Rendezvous2 {
            service_eph_pk,
            auth_tag,
        } => {
            assert_eq!(service_eph_pk, eph_pk);
            assert_eq!(auth_tag, tag);
        }
        other => panic!("expected Rendezvous2, got {:?}", other),
    }
}

#[test]
fn rendezvous2_layout_eph_pk_at_bytes_1_to_33() {
    let eph_pk = [0x55u8; 32];
    let msg = HsMessage::Rendezvous2 {
        service_eph_pk: eph_pk,
        auth_tag: [0u8; 32],
    };
    let bytes = msg.to_bytes();
    // Layout: [disc:1][service_eph_pk:32][auth_tag:32]
    let decoded: [u8; 32] = bytes[1..33].try_into().unwrap();
    assert_eq!(decoded, eph_pk);
}

#[test]
fn rendezvous2_from_bytes_fails_on_truncated() {
    // Minimum is 1+32+32 = 65 bytes
    let truncated = vec![HS_MSG_RENDEZVOUS2; 40];
    assert!(HsMessage::from_bytes(&truncated).is_none());
}

// ── RENDEZVOUS_JOINED encoding ────────────────────────────────────────────────

#[test]
fn rendezvous_joined_first_byte_is_discriminator() {
    let msg = HsMessage::RendezvousJoined {
        cookie: make_cookie(),
    };
    assert_eq!(msg.to_bytes()[0], HS_MSG_RENDEZVOUS_JOINED);
}

#[test]
fn rendezvous_joined_round_trip() {
    let cookie = make_cookie();
    let msg = HsMessage::RendezvousJoined { cookie };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).unwrap();
    match decoded {
        HsMessage::RendezvousJoined { cookie: c } => assert_eq!(c, cookie),
        other => panic!("expected RendezvousJoined, got {:?}", other),
    }
}

// ── verify_rendezvous2_and_derive_keys ────────────────────────────────────────

#[test]
fn verify_rendezvous2_returns_some_on_valid_inputs() {
    let cookie = make_cookie();
    let (svc_static_sk, svc_static_pk) = make_service_keypair();

    // Simulate build_introduce2_payload
    let (client_eph_sk, client_eph_pk, _payload) =
        build_introduce2_payload("10.0.0.1:9001", &[0xCCu8; 32], &cookie, &svc_static_pk).unwrap();

    // Service generates its own ephemeral pair
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();

    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);
    let _ = svc_static_sk; // used to create svc_static_pk above

    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    );
    assert!(session.is_some(), "must verify with correct inputs");
}

#[test]
fn verify_rendezvous2_returns_none_on_wrong_auth_tag() {
    let cookie = make_cookie();
    let (svc_static_sk, svc_static_pk) = make_service_keypair();
    let (client_eph_sk, _, _) =
        build_introduce2_payload("10.0.0.1:9001", &[0u8; 32], &cookie, &svc_static_pk).unwrap();
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let bad_tag = [0xFFu8; 32];
    let _ = svc_static_sk;

    let result = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &bad_tag,
        &cookie,
    );
    assert!(result.is_none(), "wrong tag must be rejected");
}

#[test]
fn session_keys_k_cs_and_k_sc_differ() {
    let cookie = make_cookie();
    let (svc_static_sk, svc_static_pk) = make_service_keypair();
    let (client_eph_sk, client_eph_pk, _) =
        build_introduce2_payload("10.0.0.1:9001", &[0u8; 32], &cookie, &svc_static_pk).unwrap();
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);
    let _ = svc_static_sk;

    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .unwrap();
    assert_ne!(
        session.k_cs, session.k_sc,
        "k_cs and k_sc must be independent keys"
    );
}

#[test]
fn session_key_derivation_is_deterministic() {
    // Two separate verify calls with the same DH inputs must produce the same keys.
    let cookie = make_cookie();
    let (svc_static_sk, svc_static_pk) = make_service_keypair();
    // Use fixed ephemerals
    let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);
    let _ = svc_static_sk;

    let s1 = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .unwrap();
    let s2 = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .unwrap();
    assert_eq!(s1.k_cs, s2.k_cs);
    assert_eq!(s1.k_sc, s2.k_sc);
}

#[test]
fn different_cookies_produce_different_session_keys() {
    let cookie1 = make_cookie();
    let cookie2 = make_cookie();
    let (svc_static_sk, svc_static_pk) = make_service_keypair();
    let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let _ = svc_static_sk;

    let tag1 = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie1);
    let tag2 = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie2);

    let s1 = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &tag1,
        &cookie1,
    )
    .unwrap();
    let s2 = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &tag2,
        &cookie2,
    )
    .unwrap();
    assert_ne!(
        s1.k_cs, s2.k_cs,
        "different cookies must produce different session keys"
    );
}

#[test]
fn session_cookie_field_matches_input() {
    let cookie = make_cookie();
    let (_svc_static_sk, svc_static_pk) = make_service_keypair();
    let client_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let client_eph_pk = x25519_dalek::PublicKey::from(&client_eph_sk).to_bytes();
    let svc_eph_sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    let svc_eph_pk = x25519_dalek::PublicKey::from(&svc_eph_sk).to_bytes();
    let auth_tag = compute_rz1_auth_tag(&client_eph_pk, &svc_eph_sk, &cookie);

    let session = verify_rendezvous2_and_derive_keys(
        &client_eph_sk,
        &svc_static_pk,
        &svc_eph_pk,
        &auth_tag,
        &cookie,
    )
    .unwrap();
    assert_eq!(session.cookie, cookie);
}
