//! R10B-4 — INTRODUCE2 handling and forwarding tests.
//!
//! Validates:
//!   * INTRODUCE2 encoding/decoding round-trips correctly
//!   * `IntroRegistry::prepare_forward()` returns seq, addr, cid, auth_tag
//!   * Auth tag is deterministic given same inputs
//!   * Sequence increments on each call
//!   * Rate limiting rejects excess introductions per circuit
//!   * Different source circuits have independent rate limits
//!   * Unknown service returns Err
//!   * INTRODUCE2 from_bytes fails on truncated input

use zero_protocol::{
    intro_point::IntroRegistry,
    packet::{HsMessage, HS_MSG_INTRODUCE2},
};

// ── Helpers ───────────────────────────────────────────────────────────────────

fn fake_spk() -> [u8; 32] {
    [0xABu8; 32]
}
fn fake_auth_key() -> [u8; 32] {
    [0x11u8; 32]
}
fn fake_addr() -> std::net::SocketAddr {
    "127.0.0.1:9001".parse().unwrap()
}

// ── INTRODUCE2 encoding ───────────────────────────────────────────────────────

#[test]
fn introduce2_first_byte_is_discriminator() {
    let msg = HsMessage::Introduce2 {
        encrypted_payload: b"secret".to_vec(),
        intro_auth_tag: [0xCCu8; 32],
        sequence: 7,
    };
    assert_eq!(msg.to_bytes()[0], HS_MSG_INTRODUCE2);
}

#[test]
fn introduce2_encodes_sequence_at_bytes_1_to_9() {
    let seq = 0x0102030405060708u64;
    let msg = HsMessage::Introduce2 {
        encrypted_payload: vec![0u8; 4],
        intro_auth_tag: [0u8; 32],
        sequence: seq,
    };
    let bytes = msg.to_bytes();
    // Layout: [disc:1][seq:8LE][auth_tag:32][len:4LE][payload...]
    let decoded_seq = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
    assert_eq!(decoded_seq, seq);
}

#[test]
fn introduce2_encodes_auth_tag_at_bytes_9_to_41() {
    let tag = [0xDEu8; 32];
    let msg = HsMessage::Introduce2 {
        encrypted_payload: vec![],
        intro_auth_tag: tag,
        sequence: 0,
    };
    let bytes = msg.to_bytes();
    let decoded_tag: [u8; 32] = bytes[9..41].try_into().unwrap();
    assert_eq!(decoded_tag, tag);
}

#[test]
fn introduce2_round_trip() {
    let payload = b"encrypted_introduce2_payload".to_vec();
    let tag = [0x55u8; 32];
    let seq = 42u64;
    let msg = HsMessage::Introduce2 {
        encrypted_payload: payload.clone(),
        intro_auth_tag: tag,
        sequence: seq,
    };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).expect("decode must succeed");
    match decoded {
        HsMessage::Introduce2 {
            encrypted_payload,
            intro_auth_tag,
            sequence,
        } => {
            assert_eq!(encrypted_payload, payload);
            assert_eq!(intro_auth_tag, tag);
            assert_eq!(sequence, seq);
        }
        other => panic!("expected Introduce2, got {:?}", other),
    }
}

#[test]
fn introduce2_round_trip_zero_sequence() {
    let msg = HsMessage::Introduce2 {
        encrypted_payload: b"data".to_vec(),
        intro_auth_tag: [0u8; 32],
        sequence: 0,
    };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).unwrap();
    match decoded {
        HsMessage::Introduce2 { sequence, .. } => assert_eq!(sequence, 0),
        _ => panic!("expected Introduce2"),
    }
}

#[test]
fn introduce2_from_bytes_fails_on_truncated_input() {
    // Minimum is 1+8+32+4 = 45 bytes; give only 20
    let truncated = vec![HS_MSG_INTRODUCE2; 20];
    assert!(HsMessage::from_bytes(&truncated).is_none());
}

#[test]
fn introduce2_round_trip_with_large_payload() {
    let big: Vec<u8> = (0..2048).map(|i| (i % 256) as u8).collect();
    let msg = HsMessage::Introduce2 {
        encrypted_payload: big.clone(),
        intro_auth_tag: [0xFFu8; 32],
        sequence: u64::MAX,
    };
    let decoded = HsMessage::from_bytes(&msg.to_bytes()).unwrap();
    match decoded {
        HsMessage::Introduce2 {
            encrypted_payload,
            sequence,
            ..
        } => {
            assert_eq!(encrypted_payload, big);
            assert_eq!(sequence, u64::MAX);
        }
        _ => panic!("expected Introduce2"),
    }
}

// ── IntroRegistry::prepare_forward ───────────────────────────────────────────

#[test]
fn prepare_forward_returns_seq_zero_on_first_call() {
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    reg.register(spk, fake_auth_key(), fake_addr(), 42, [0u8; 32]);
    let (seq, _, _, _) = reg.prepare_forward(&spk, 100, b"payload").unwrap();
    assert_eq!(seq, 0);
}

#[test]
fn prepare_forward_returns_correct_addr_and_cid() {
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    let addr: std::net::SocketAddr = "10.0.0.5:9999".parse().unwrap();
    reg.register(spk, fake_auth_key(), addr, 77, [0u8; 32]);
    let (_, got_addr, got_cid, _) = reg.prepare_forward(&spk, 1, b"x").unwrap();
    assert_eq!(got_addr, addr);
    assert_eq!(got_cid, 77);
}

#[test]
fn prepare_forward_sequence_increments_per_call() {
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    reg.register(spk, fake_auth_key(), fake_addr(), 1, [0u8; 32]);
    let (s0, _, _, _) = reg.prepare_forward(&spk, 1, b"a").unwrap();
    let (s1, _, _, _) = reg.prepare_forward(&spk, 2, b"b").unwrap();
    let (s2, _, _, _) = reg.prepare_forward(&spk, 3, b"c").unwrap();
    assert_eq!(s0, 0);
    assert_eq!(s1, 1);
    assert_eq!(s2, 2);
}

#[test]
fn prepare_forward_auth_tag_deterministic() {
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    let auth_key = fake_auth_key();
    reg.register(spk, auth_key, fake_addr(), 1, [0u8; 32]);
    let (_, _, _, tag1) = reg.prepare_forward(&spk, 1, b"payload").unwrap();

    // Re-register to reset seq to 0
    reg.deregister(&spk);
    reg.register(spk, auth_key, fake_addr(), 1, [0u8; 32]);
    let (_, _, _, tag2) = reg.prepare_forward(&spk, 2, b"payload").unwrap();
    // Same key, same payload, same seq (0) → same tag
    assert_eq!(tag1, tag2);
}

#[test]
fn prepare_forward_auth_tag_differs_with_different_payload() {
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    reg.register(spk, fake_auth_key(), fake_addr(), 1, [0u8; 32]);
    let (_, _, _, tag1) = reg.prepare_forward(&spk, 1, b"payload_a").unwrap();
    reg.deregister(&spk);
    reg.register(spk, fake_auth_key(), fake_addr(), 1, [0u8; 32]);
    let (_, _, _, tag2) = reg.prepare_forward(&spk, 2, b"payload_b").unwrap();
    assert_ne!(tag1, tag2);
}

#[test]
fn prepare_forward_unknown_service_returns_err() {
    let reg = IntroRegistry::new();
    let unknown = [0xFFu8; 32];
    assert!(reg.prepare_forward(&unknown, 1, b"x").is_err());
}

#[test]
fn prepare_forward_rate_limits_per_source_circuit() {
    use zero_protocol::intro_point::INTRO_RATE_PER_MIN;
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    reg.register(spk, fake_auth_key(), fake_addr(), 1, [0u8; 32]);
    for _ in 0..INTRO_RATE_PER_MIN {
        assert!(reg.prepare_forward(&spk, 99, b"x").is_ok());
    }
    assert!(
        reg.prepare_forward(&spk, 99, b"x").is_err(),
        "must be rate limited after INTRO_RATE_PER_MIN"
    );
}

#[test]
fn prepare_forward_different_circuits_independent_rate_limits() {
    use zero_protocol::intro_point::INTRO_RATE_PER_MIN;
    let reg = IntroRegistry::new();
    let spk = fake_spk();
    reg.register(spk, fake_auth_key(), fake_addr(), 1, [0u8; 32]);
    for _ in 0..INTRO_RATE_PER_MIN {
        reg.prepare_forward(&spk, 10, b"x").unwrap();
    }
    // Circuit 11 has its own fresh bucket
    assert!(
        reg.prepare_forward(&spk, 11, b"x").is_ok(),
        "circuit 11 must not be rate-limited"
    );
}
