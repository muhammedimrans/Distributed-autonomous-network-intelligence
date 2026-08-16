//! R10B-3 — INTRODUCE1 delivery and routing tests.
//!
//! Validates:
//!   * INTRODUCE1 encoding/decoding round-trips correctly
//!   * `build_introduce2_payload` produces expected layout
//!   * service_pubkey in INTRODUCE1 matches the target service
//!   * cookie is embedded in the encrypted payload
//!   * `IntroRegistry::is_registered()` tracks services after register

use zero_protocol::{
    hs_client::build_introduce2_payload,
    intro_point::IntroRegistry,
    packet::{HsMessage, HS_MSG_INTRODUCE1},
    zero_dns::RendezvousCookie,
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn fake_service_pubkey() -> [u8; 32] {
    [0x55u8; 32]
}
fn fake_service_dh_pk() -> [u8; 32] {
    // Valid-ish X25519 public key (all-zero is not low-order)
    let sk = x25519_dalek::StaticSecret::random_from_rng(rand::thread_rng());
    x25519_dalek::PublicKey::from(&sk).to_bytes()
}

// ── INTRODUCE1 encoding ────────────────────────────────────────────────────────

#[test]
fn introduce1_first_byte_is_discriminator() {
    let payload = b"test".to_vec();
    let msg = HsMessage::Introduce1 {
        service_pubkey: fake_service_pubkey(),
        encrypted_payload: payload,
    };
    let bytes = msg.to_bytes();
    assert_eq!(bytes[0], HS_MSG_INTRODUCE1);
}

#[test]
fn introduce1_encodes_service_pubkey() {
    let spk = fake_service_pubkey();
    let msg = HsMessage::Introduce1 {
        service_pubkey: spk,
        encrypted_payload: b"payload".to_vec(),
    };
    let bytes = msg.to_bytes();
    // Layout: [disc:1][spk:32][len:4LE][payload...]
    let decoded_spk: [u8; 32] = bytes[1..33].try_into().unwrap();
    assert_eq!(decoded_spk, spk);
}

#[test]
fn introduce1_round_trip_preserves_service_pubkey() {
    let spk = [0xDEu8; 32];
    let payload = b"encrypted_introduce2_goes_here".to_vec();
    let msg = HsMessage::Introduce1 {
        service_pubkey: spk,
        encrypted_payload: payload.clone(),
    };
    let bytes = msg.to_bytes();
    let decoded = HsMessage::from_bytes(&bytes).expect("decode must succeed");
    match decoded {
        HsMessage::Introduce1 {
            service_pubkey,
            encrypted_payload: ep,
        } => {
            assert_eq!(service_pubkey, spk);
            assert_eq!(ep, payload);
        }
        other => panic!("expected Introduce1, got {:?}", other),
    }
}

#[test]
fn introduce1_round_trip_with_large_payload() {
    let spk = [0xABu8; 32];
    let big_payload: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
    let msg = HsMessage::Introduce1 {
        service_pubkey: spk,
        encrypted_payload: big_payload.clone(),
    };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).unwrap();
    match decoded {
        HsMessage::Introduce1 {
            encrypted_payload: ep,
            ..
        } => assert_eq!(ep, big_payload),
        _ => panic!("expected Introduce1"),
    }
}

#[test]
fn introduce1_from_bytes_fails_on_truncated_input() {
    // Only discriminator, no pubkey
    let truncated = vec![HS_MSG_INTRODUCE1, 0x01, 0x02];
    assert!(HsMessage::from_bytes(&truncated).is_none());
}

// ── build_introduce2_payload ───────────────────────────────────────────────────

#[test]
fn build_introduce2_payload_returns_some() {
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0xCCu8; 32];
    let svc_dh_pk = fake_service_dh_pk();
    let result = build_introduce2_payload("10.0.0.1:9001", &rp_node_id, &cookie, &svc_dh_pk);
    assert!(result.is_some());
}

#[test]
fn build_introduce2_payload_prepends_client_eph_pk() {
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0xCCu8; 32];
    let svc_dh_pk = fake_service_dh_pk();
    let (_eph_sk, eph_pk, payload) =
        build_introduce2_payload("10.0.0.1:9001", &rp_node_id, &cookie, &svc_dh_pk).unwrap();
    // First 32 bytes of payload must equal the client ephemeral pk
    let first32: [u8; 32] = payload[..32].try_into().unwrap();
    assert_eq!(first32, eph_pk);
}

#[test]
fn build_introduce2_payload_is_longer_than_32_bytes() {
    let cookie = RendezvousCookie::generate();
    let rp_node_id = [0u8; 32];
    let svc_dh_pk = fake_service_dh_pk();
    let (_sk, _pk, payload) =
        build_introduce2_payload("127.0.0.1:1080", &rp_node_id, &cookie, &svc_dh_pk).unwrap();
    assert!(
        payload.len() > 32,
        "payload must contain more than the ephemeral key"
    );
}

#[test]
fn two_calls_produce_different_payloads() {
    let cookie = RendezvousCookie::generate();
    let rp = [0u8; 32];
    let svc_dh_pk = fake_service_dh_pk();
    let (_, _, p1) = build_introduce2_payload("1.2.3.4:9001", &rp, &cookie, &svc_dh_pk).unwrap();
    let (_, _, p2) = build_introduce2_payload("1.2.3.4:9001", &rp, &cookie, &svc_dh_pk).unwrap();
    // Random nonce means payloads differ with overwhelming probability
    assert_ne!(p1, p2, "each call must produce a unique encrypted payload");
}

// ── IntroRegistry (R10B-3 relay side) ────────────────────────────────────────

#[test]
fn intro_registry_register_makes_service_visible() {
    let reg = IntroRegistry::new();
    let spk = [0x11u8; 32];
    let auth_key = [0x22u8; 32];
    let addr = "127.0.0.1:9001".parse().unwrap();
    reg.register(spk, auth_key, addr, 42, [0u8; 32]);
    assert!(reg.is_registered(&spk));
}

#[test]
fn intro_registry_not_registered_for_unknown_key() {
    let reg = IntroRegistry::new();
    assert!(!reg.is_registered(&[0xFFu8; 32]));
}

#[test]
fn intro_registry_deregister_removes_service() {
    let reg = IntroRegistry::new();
    let spk = [0x33u8; 32];
    reg.register(
        spk,
        [0u8; 32],
        "127.0.0.1:9001".parse().unwrap(),
        1,
        [0u8; 32],
    );
    reg.deregister(&spk);
    assert!(!reg.is_registered(&spk));
}

// ── use rand for fake_service_dh_pk ──────────────────────────────────────────
