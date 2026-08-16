//! R10C-7 — Circuit splicing with real session keys tests.
//!
//! Validates the relay-opaque splice path:
//!   - After splice, `RendezvousCircuit.session_key` enables encrypt/decrypt
//!   - `send_hs_reply_to()` with a spliced `session_key` produces ciphertext
//!     the other endpoint can decrypt with the same key
//!   - `RendezvousTable` only stores `CircuitRef` (circuit IDs + keys), not
//!     plaintext payloads — the relay is blind to content
//!   - Multiple independent spliced circuits use distinct keys
//!   - Spliced circuit session key is non-zero after `splice()`
//!   - The relay-forward path: `onion_encrypt(circuit_key, payload)` ↔
//!     `onion_decrypt(circuit_key, ciphertext)` roundtrip is lossless

use zero_protocol::{
    crypto::{onion_decrypt, onion_encrypt},
    hs_circuit::HsSphinxCircuit,
    packet::RelayCell,
    rendezvous::{CircuitRef, RendezvousTable},
    rendezvous_circuit::{RendezvousCircuit, RendezvousCircuitRequest, RendezvousCircuitState},
    zero_dns::RendezvousCookie,
};

fn make_cookie() -> RendezvousCookie {
    RendezvousCookie::generate()
}

fn cr(id: u32, key_byte: u8) -> CircuitRef {
    CircuitRef {
        addr: format!("10.0.0.{}:9001", id % 250 + 1).parse().unwrap(),
        circuit_id: id,
        circuit_key: [key_byte; 32],
    }
}

fn make_rz_request(cookie: RendezvousCookie) -> RendezvousCircuitRequest {
    RendezvousCircuitRequest {
        rp_signing_pk: [0x10u8; 32],
        rp_x25519_pk: [0x20u8; 32],
        rp_address: "10.0.0.5:9001".to_string(),
        cookie,
        guard_spec: None,
        mix_spec: None,
        l2_vanguard_spec: None,
        l3_vanguard_spec: None,
    }
}

// ── Splice installs session_key and can encrypt/decrypt ───────────────────────

#[test]
fn splice_session_key_enables_onion_encrypt_decrypt() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_rz_request(cookie));
    let session_key = [0x77u8; 32];
    c.splice(session_key);

    let payload = b"application data from hidden service";
    let ciphertext = onion_encrypt(&c.session_key, payload, None);
    let plaintext = onion_decrypt(&c.session_key, &ciphertext).expect("must decrypt");
    assert_eq!(plaintext.as_slice(), payload as &[u8]);
}

#[test]
fn spliced_session_key_is_non_zero() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_rz_request(cookie));
    assert_eq!(c.session_key, [0u8; 32], "session_key must start zeroed");
    c.splice([0x99u8; 32]);
    assert_ne!(
        c.session_key, [0u8; 32],
        "session_key must be non-zero after splice"
    );
}

#[test]
fn spliced_circuit_state_is_spliced() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(1, make_rz_request(cookie));
    c.splice([0x42u8; 32]);
    assert_eq!(c.state, RendezvousCircuitState::Spliced);
    assert!(c.is_established(), "Spliced implies Established");
    assert!(c.is_spliced());
}

// ── Relay only sees circuit IDs, not plaintext ────────────────────────────────

#[test]
fn rendezvous_table_only_stores_circuit_refs_not_payload() {
    let table = RendezvousTable::new();
    let cookie = make_cookie();
    let client = cr(10, 0x11);

    // Relay establishes: only stores circuit ref, no payload
    table.establish(cookie, client.clone()).unwrap();

    let service = cr(20, 0x22);
    let returned = table.join(&cookie, service.clone()).unwrap();

    // The relay returns circuit refs — not any plaintext
    assert_eq!(returned, client);
    assert_eq!(table.get_service_circuit(&cookie), Some(service));

    // The relay does not know the payload — it only forwards
    // encrypted blobs via circuit_id
    assert_eq!(returned.circuit_key, [0x11u8; 32]);
}

// ── send_hs_reply_to with spliced key is encrypt/decrypt consistent ───────────

#[tokio::test]
async fn splice_key_matches_relay_deliver_key() {
    // Set up receiver (simulates the client side after splice)
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let receiver_addr = receiver.local_addr().unwrap();

    // Shared session key (result of RENDEZVOUS2 key derivation)
    let session_key = [0xABu8; 32];
    let circuit_id = 0x8000_0042u32;
    let message = b"spliced_circuit_app_data";

    // RP relay side: encrypt and forward via send_hs_reply_to
    let relay_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    HsSphinxCircuit::send_hs_reply_to(
        &relay_socket,
        &session_key,
        circuit_id,
        receiver_addr,
        message,
    )
    .await
    .unwrap();

    // Client side: receive and decrypt with the splice session key
    let mut buf = [0u8; 65536];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        receiver.recv_from(&mut buf),
    )
    .await
    .unwrap()
    .unwrap();

    let cell = RelayCell::deserialize(&buf[..n]).expect("must parse as RelayCell");
    assert_eq!(cell.circuit_id, circuit_id);

    // Client decrypts with session_key (same key used in splice)
    let decrypted = onion_decrypt(&session_key, &cell.blob).expect("must decrypt");
    assert_eq!(decrypted.as_slice(), message as &[u8]);
}

// ── Multiple spliced circuits use independent keys ─────────────────────────────

#[test]
fn two_spliced_circuits_have_independent_session_keys() {
    let k1 = [0x11u8; 32];
    let k2 = [0x22u8; 32];
    let c1 = make_cookie();
    let c2 = make_cookie();

    let mut circ1 = RendezvousCircuit::new_established(1, make_rz_request(c1));
    let mut circ2 = RendezvousCircuit::new_established(2, make_rz_request(c2));
    circ1.splice(k1);
    circ2.splice(k2);

    assert_eq!(circ1.session_key, k1);
    assert_eq!(circ2.session_key, k2);
    assert_ne!(circ1.session_key, circ2.session_key);

    // Cross-decryption must fail
    let payload = b"payload";
    let ct1 = onion_encrypt(&k1, payload, None);
    assert!(
        onion_decrypt(&k2, &ct1).is_none(),
        "key2 must not decrypt key1 ciphertext"
    );
}

// ── Relay circuit_key drives the blind-forward encrypt path ───────────────────

#[test]
fn relay_encrypt_with_circuit_key_roundtrips() {
    let circuit_key = [0x55u8; 32];
    let payload = b"blind forward payload";

    // Relay encrypts
    let blob = onion_encrypt(&circuit_key, payload, None);

    // Circuit endpoint decrypts
    let recovered = onion_decrypt(&circuit_key, &blob).expect("must decrypt");
    assert_eq!(recovered.as_slice(), payload as &[u8]);
}

#[test]
fn relay_cell_with_spliced_circuit_id_has_correct_flag() {
    use zero_protocol::hs_circuit::HS_CIRCUIT_ID_FLAG;
    let circuit_id = 0x8000_0099u32;
    assert_eq!(
        circuit_id & HS_CIRCUIT_ID_FLAG,
        HS_CIRCUIT_ID_FLAG,
        "HS circuit must have bit 31 set"
    );

    let cell = RelayCell {
        circuit_id,
        blob: b"encrypted_payload".to_vec(),
    };
    let bytes = cell.serialize();
    let decoded = RelayCell::deserialize(&bytes).unwrap();
    assert_eq!(decoded.circuit_id & HS_CIRCUIT_ID_FLAG, HS_CIRCUIT_ID_FLAG);
}

// ── Splice from Building state (via daemon after real handshake) ───────────────

#[test]
fn splice_from_established_transitions_to_spliced() {
    let cookie = make_cookie();
    let mut c = RendezvousCircuit::new_established(7, make_rz_request(cookie));
    assert_eq!(c.state, RendezvousCircuitState::Established);
    let key = [0xFEu8; 32];
    c.splice(key);
    assert_eq!(c.state, RendezvousCircuitState::Spliced);
    assert_eq!(c.session_key, key);
}

// ── Different payloads with same key produce different ciphertext ─────────────

#[test]
fn different_payloads_same_key_produce_different_ciphertext() {
    let key = [0x33u8; 32];
    let p1 = b"payload_one";
    let p2 = b"payload_two";
    let ct1 = onion_encrypt(&key, p1, None);
    let ct2 = onion_encrypt(&key, p2, None);
    // Different payloads → different ciphertext (nonce is random)
    assert_ne!(ct1, ct2);
}
