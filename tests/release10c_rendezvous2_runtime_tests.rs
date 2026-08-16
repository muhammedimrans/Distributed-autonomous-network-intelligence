//! R10C-6 — RENDEZVOUS2 delivery via Sphinx circuit tests.
//!
//! Validates the circuit-based reply path:
//!   - `HsSphinxCircuit::send_hs_reply_to()` produces a valid `RelayCell`
//!   - `onion_encrypt`/`onion_decrypt` form a correct roundtrip
//!   - The `RelayCell` is decodable with `MSG_RELAY` discriminator
//!   - Decrypted payload from `RelayCell.blob` matches the original
//!   - Loopback send+recv validates the full wire format
//!   - `recv_hs_message` exists and is callable (not a stub)

use std::sync::Arc;
use zero_protocol::{
    crypto::{onion_decrypt, onion_encrypt, SessionKeys},
    hs_circuit::{HsSphinxCircuit, HS_CIRCUIT_ID_FLAG},
    packet::{RelayCell, MSG_RELAY},
};

fn dummy_session(key: u8) -> SessionKeys {
    SessionKeys {
        transport_send: [key; 32],
        transport_recv: [key; 32],
        circuit_key: [key; 32],
    }
}

// ── onion_encrypt / onion_decrypt roundtrip ───────────────────────────────────

#[test]
fn onion_encrypt_decrypt_roundtrip() {
    let key = [0x42u8; 32];
    let plaintext = b"RENDEZVOUS2_session_key_payload";
    let ciphertext = onion_encrypt(&key, plaintext, None);
    let recovered = onion_decrypt(&key, &ciphertext).expect("decryption must succeed");
    assert_eq!(recovered, plaintext);
}

#[test]
fn onion_encrypt_with_wrong_key_fails_to_decrypt() {
    let key1 = [0x11u8; 32];
    let key2 = [0x22u8; 32];
    let plaintext = b"hello";
    let ciphertext = onion_encrypt(&key1, plaintext, None);
    let result = onion_decrypt(&key2, &ciphertext);
    assert!(result.is_none(), "wrong key must not decrypt successfully");
}

#[test]
fn onion_encrypt_includes_24_byte_nonce_prefix() {
    let key = [0xAAu8; 32];
    let plaintext = b"x";
    let ciphertext = onion_encrypt(&key, plaintext, None);
    // 24 nonce + 1 plaintext + 16 tag = 41 bytes minimum
    assert!(ciphertext.len() >= 24 + 1 + 16);
}

#[test]
fn onion_decrypt_returns_none_on_truncated_input() {
    let key = [0x11u8; 32];
    // Less than 24 bytes → can't even read the nonce
    let truncated = vec![0u8; 10];
    assert!(onion_decrypt(&key, &truncated).is_none());
}

// ── RelayCell serialization/deserialization ───────────────────────────────────

#[test]
fn relay_cell_serialize_starts_with_msg_relay() {
    let cell = RelayCell {
        circuit_id: 0x8000_0001,
        blob: b"test".to_vec(),
    };
    let bytes = cell.serialize();
    assert_eq!(bytes[0], MSG_RELAY);
}

#[test]
fn relay_cell_serialize_encodes_circuit_id_big_endian() {
    let cell = RelayCell {
        circuit_id: 0x12345678,
        blob: vec![],
    };
    let bytes = cell.serialize();
    assert_eq!(&bytes[1..5], &[0x12, 0x34, 0x56, 0x78]);
}

#[test]
fn relay_cell_roundtrip() {
    let cell = RelayCell {
        circuit_id: 0x8000_00FF,
        blob: b"RENDEZVOUS2".to_vec(),
    };
    let bytes = cell.serialize();
    let decoded = RelayCell::deserialize(&bytes).expect("deserialize must succeed");
    assert_eq!(decoded.circuit_id, cell.circuit_id);
    assert_eq!(decoded.blob, cell.blob);
}

#[test]
fn relay_cell_deserialize_returns_none_on_wrong_discriminator() {
    let mut bytes = RelayCell {
        circuit_id: 1,
        blob: vec![0u8; 10],
    }
    .serialize();
    bytes[0] = 0x99; // corrupt discriminator
    assert!(RelayCell::deserialize(&bytes).is_none());
}

#[test]
fn relay_cell_deserialize_returns_none_when_too_short() {
    let bytes = vec![MSG_RELAY, 0x00, 0x00]; // only 3 bytes, need ≥ 5
    assert!(RelayCell::deserialize(&bytes).is_none());
}

// ── send_hs_reply_to produces a valid RelayCell ───────────────────────────────

#[tokio::test]
async fn send_hs_reply_to_produces_valid_relay_cell_on_loopback() {
    // Listener simulates the upstream relay (or circuit endpoint)
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let listener_addr = listener.local_addr().unwrap();

    // Sender simulates the IP relay or RP relay
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let circuit_key = [0x77u8; 32];
    let circuit_id = 0x8000_0099u32;
    let payload = b"RENDEZVOUS2_session_key";

    HsSphinxCircuit::send_hs_reply_to(&sender, &circuit_key, circuit_id, listener_addr, payload)
        .await
        .expect("send_hs_reply_to must succeed on loopback");

    let mut buf = [0u8; 65536];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        listener.recv_from(&mut buf),
    )
    .await
    .expect("timeout")
    .expect("recv_from must succeed");

    // Must be a RelayCell
    assert_eq!(
        buf[0], MSG_RELAY,
        "first byte must be MSG_RELAY discriminator"
    );
    let cell = RelayCell::deserialize(&buf[..n]).expect("must parse as RelayCell");
    assert_eq!(cell.circuit_id, circuit_id);

    // Decrypt the blob and verify payload
    let decrypted = onion_decrypt(&circuit_key, &cell.blob)
        .expect("blob must decrypt with the same circuit_key");
    assert_eq!(decrypted.as_slice(), payload as &[u8]);
}

#[tokio::test]
async fn send_hs_reply_to_with_different_keys_produce_different_blobs() {
    let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let key1 = [0x11u8; 32];
    let key2 = [0x22u8; 32];
    let payload = b"same_payload";

    HsSphinxCircuit::send_hs_reply_to(&sender, &key1, 1, addr, payload)
        .await
        .unwrap();
    let mut buf1 = [0u8; 65536];
    let (n1, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        listener.recv_from(&mut buf1),
    )
    .await
    .unwrap()
    .unwrap();
    let blob1 = buf1[5..n1].to_vec();

    HsSphinxCircuit::send_hs_reply_to(&sender, &key2, 1, addr, payload)
        .await
        .unwrap();
    let mut buf2 = [0u8; 65536];
    let (n2, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        listener.recv_from(&mut buf2),
    )
    .await
    .unwrap()
    .unwrap();
    let blob2 = buf2[5..n2].to_vec();

    // Same payload encrypted with different keys → different ciphertext (with negligible prob collision)
    assert_ne!(
        blob1, blob2,
        "different keys must produce different ciphertexts"
    );
}

// ── recv_hs_message is callable ──────────────────────────────────────────────

#[tokio::test]
async fn recv_hs_message_times_out_gracefully_when_no_data() {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr: std::net::SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let c = HsSphinxCircuit {
        circuit_id: 1 | HS_CIRCUIT_ID_FLAG,
        sessions: vec![dummy_session(1), dummy_session(2), dummy_session(3)],
        socket,
        hop_addrs: vec![addr, addr, addr],
        created_at: std::time::Instant::now(),
        pq: None,
    };
    // With timeout_secs = 0, should return an error immediately (not hang)
    // We wrap in outer timeout to ensure the test itself does not hang.
    let result =
        tokio::time::timeout(std::time::Duration::from_millis(500), c.recv_hs_message(0)).await;
    // Either the outer timeout fires or recv_hs_message returns an error
    match result {
        Ok(Err(_)) => {} // recv_hs_message timed out internally
        Err(_) => {}     // outer timeout
        Ok(Ok(_)) => panic!("should not succeed with no data and 0-second timeout"),
    }
}

#[tokio::test]
async fn recv_hs_message_delivers_payload_sent_by_send_hs_reply_to() {
    // Bind a socket to receive on
    let receiver_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let receiver_addr = receiver_sock.local_addr().unwrap();

    let circuit_key = [0x33u8; 32];
    let circuit_id = 0x8000_0007u32;

    let c = HsSphinxCircuit {
        circuit_id,
        sessions: vec![
            SessionKeys {
                transport_send: [0u8; 32],
                transport_recv: [0u8; 32],
                circuit_key,
            },
            SessionKeys {
                transport_send: [0u8; 32],
                transport_recv: [0u8; 32],
                circuit_key,
            },
            SessionKeys {
                transport_send: [0u8; 32],
                transport_recv: [0u8; 32],
                circuit_key,
            },
        ],
        socket: receiver_sock,
        hop_addrs: vec![receiver_addr, receiver_addr, receiver_addr],
        created_at: std::time::Instant::now(),
        pq: None,
    };

    // Send a reply (simulating what the IP relay would do)
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let original = b"RENDEZVOUS2 payload from RP";

    // Spawn send task
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        HsSphinxCircuit::send_hs_reply_to(
            &sender,
            &circuit_key,
            circuit_id,
            receiver_addr,
            original,
        )
        .await
        .unwrap();
    });

    // Receive via recv_hs_message
    let received = tokio::time::timeout(std::time::Duration::from_secs(2), c.recv_hs_message(2))
        .await
        .expect("outer timeout")
        .expect("recv_hs_message must succeed");

    assert_eq!(received.as_slice(), original as &[u8]);
}
