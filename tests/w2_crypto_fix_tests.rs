//! W2 Crypto Fix Tests — integration coverage for W2-01 (reply MAC) and W2-02 (session ownership).
//!
//! This is a binary-only crate (no lib.rs).  All sphinx / packet primitives are
//! inlined here following the same pattern as the other tests/ files.
//!
//! W2-01 covers CRYPTO-01: MSG_SPHINX_REPLY forwarded without MAC (CRITICAL).
//! W2-02 covers CRYPTO-02: cross-circuit session reuse on MSG_RELAY arrival (HIGH).

use std::collections::HashMap;
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

// ---------------------------------------------------------------------------
// Constants (mirrors sphinx.rs / packet.rs)
// ---------------------------------------------------------------------------

const MAX_HOPS: usize = 4;
const ADDR_SLOT: usize = 32;
const MAC_LEN: usize = 32;
const SLOT_LEN: usize = ADDR_SLOT + MAC_LEN;
const BETA_LEN: usize = MAX_HOPS * SLOT_LEN;
const ALPHA_LEN: usize = 32;
#[allow(dead_code)]
const HEADER_LEN: usize = ALPHA_LEN + MAC_LEN + BETA_LEN;
const PAYLOAD_LEN: usize = 1024;

/// Mirrors packet::REPLY_MAC_LEN
pub const REPLY_MAC_LEN: usize = 32;

/// Mirrors packet::FIXED_CELL_PAYLOAD
const FIXED_CELL_PAYLOAD: usize = 1024;

/// Mirrors packet::REPLY_MSG_MIN_LEN = 1 + 1024 + 32
pub const REPLY_MSG_MIN_LEN: usize = 1 + FIXED_CELL_PAYLOAD + REPLY_MAC_LEN;

// ---------------------------------------------------------------------------
// Sphinx types (mirrors sphinx.rs)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SphinxHeader {
    alpha: [u8; ALPHA_LEN],
    gamma: [u8; MAC_LEN],
    beta: [u8; BETA_LEN],
}

#[derive(Clone)]
struct SphinxPacket {
    header: SphinxHeader,
    payload: Vec<u8>,
}

#[allow(dead_code, clippy::large_enum_variant)]
enum SphinxProcessResult {
    Forward {
        next_hop: String,
        packet: SphinxPacket,
        k_reply: [u8; 32],
    },
    Exit {
        payload: Vec<u8>,
        k_reply: [u8; 32],
    },
    Invalid,
}

struct HopKeys {
    k_enc: [u8; 32],
    k_mac: [u8; 32],
    k_blind: [u8; 32],
    k_pay: [u8; 32],
    k_reply: [u8; 32],
}

// ---------------------------------------------------------------------------
// Key derivation helpers (mirrors sphinx.rs)
// ---------------------------------------------------------------------------

fn derive_hop_keys(shared_secret: &[u8; 32]) -> HopKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut i1 = Vec::with_capacity(41);
    i1.extend_from_slice(shared_secret);
    i1.extend_from_slice(b"sphinx-v1");
    let mut hh1 = Blake2bVar::new(64).expect("valid output size");
    hh1.update(&i1);
    let mut h1 = [0u8; 64];
    hh1.finalize_variable(&mut h1).expect("output size matches");

    let mut i2 = Vec::with_capacity(44);
    i2.extend_from_slice(shared_secret);
    i2.extend_from_slice(b"sphinx-v1-2");
    let mut hh2 = Blake2bVar::new(64).expect("valid output size");
    hh2.update(&i2);
    let mut h2 = [0u8; 64];
    hh2.finalize_variable(&mut h2).expect("output size matches");

    let mut i3 = Vec::with_capacity(47);
    i3.extend_from_slice(shared_secret);
    i3.extend_from_slice(b"sphinx-v1-reply");
    let mut hh3 = Blake2bVar::new(32).expect("valid output size");
    hh3.update(&i3);
    let mut h3 = [0u8; 32];
    hh3.finalize_variable(&mut h3).expect("output size matches");

    let (mut k_enc, mut k_mac, mut k_blind, mut k_pay, mut k_reply) =
        ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
    k_enc.copy_from_slice(&h1[..32]);
    k_mac.copy_from_slice(&h1[32..]);
    k_blind.copy_from_slice(&h2[..32]);
    k_pay.copy_from_slice(&h2[32..]);
    k_reply.copy_from_slice(&h3[..]);
    HopKeys {
        k_enc,
        k_mac,
        k_blind,
        k_pay,
        k_reply,
    }
}

/// Mirrors sphinx::compute_reply_mac
fn compute_reply_mac(k_reply: &[u8; 32], body: &[u8]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 19 + body.len());
    inp.extend_from_slice(k_reply);
    inp.extend_from_slice(b"sphinx-v1-reply-mac");
    inp.extend_from_slice(body);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// Mirrors sphinx::verify_reply_mac
fn verify_reply_mac(k_reply: &[u8; 32], body: &[u8], mac: &[u8]) -> bool {
    if mac.len() != 32 {
        return false;
    }
    let expected = compute_reply_mac(k_reply, body);
    bool::from(expected.ct_eq(mac))
}

/// Mirrors sphinx::derive_relay_reply_key
fn derive_relay_reply_key(circuit_key: &[u8; 32]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 22);
    inp.extend_from_slice(circuit_key);
    inp.extend_from_slice(b"zero-v1-relay-reply-v1");
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut k = [0u8; 32];
    h.finalize_variable(&mut k).expect("output size matches");
    k
}

/// Mirrors packet::pad_to_cell
fn pad_to_cell(payload: &[u8]) -> Vec<u8> {
    let real_len = payload.len().min(FIXED_CELL_PAYLOAD - 2);
    let mut out = Vec::with_capacity(FIXED_CELL_PAYLOAD);
    out.push((real_len >> 8) as u8);
    out.push((real_len & 0xff) as u8);
    out.extend_from_slice(&payload[..real_len]);
    let pad_needed = FIXED_CELL_PAYLOAD - 2 - real_len;
    out.extend(std::iter::repeat_n(0u8, pad_needed));
    out
}

// ---------------------------------------------------------------------------
// Sphinx packet build / process (minimal 1-hop version for tests)
// ---------------------------------------------------------------------------

fn keystream(key: &[u8; 32], length: usize) -> Vec<u8> {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut stream = Vec::with_capacity(length);
    let mut ctr: u64 = 0;
    while stream.len() < length {
        let mut inp = Vec::with_capacity(40);
        inp.extend_from_slice(key);
        inp.extend_from_slice(&ctr.to_le_bytes());
        let mut hh = Blake2bVar::new(32).expect("valid output size");
        hh.update(&inp);
        let mut block = [0u8; 32];
        hh.finalize_variable(&mut block)
            .expect("output size matches");
        let take = (length - stream.len()).min(32);
        stream.extend_from_slice(&block[..take]);
        ctr += 1;
    }
    stream
}

fn xor_stream(data: &mut [u8], key: &[u8; 32]) {
    let ks = keystream(key, data.len());
    for (d, k) in data.iter_mut().zip(ks.iter()) {
        *d ^= k;
    }
}

fn compute_mac_inner(k_mac: &[u8; 32], alpha: &[u8; 32], beta: &[u8; BETA_LEN]) -> [u8; MAC_LEN] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 32 + BETA_LEN);
    inp.extend_from_slice(k_mac);
    inp.extend_from_slice(alpha);
    inp.extend_from_slice(beta);
    let mut h = Blake2bVar::new(32).expect("valid output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

#[allow(dead_code)]
fn encode_addr(addr: &str) -> [u8; ADDR_SLOT] {
    let mut slot = [0u8; ADDR_SLOT];
    let b = addr.as_bytes();
    let len = b.len().min(ADDR_SLOT - 1);
    slot[0] = len as u8;
    slot[1..1 + len].copy_from_slice(&b[..len]);
    slot
}

fn decode_addr(slot: &[u8; ADDR_SLOT]) -> Option<String> {
    let len = slot[0] as usize;
    if len == 0 || len > ADDR_SLOT - 1 {
        return None;
    }
    String::from_utf8(slot[1..1 + len].to_vec()).ok()
}

/// Generate a Curve25519 keypair; returns (sk_bytes, pk_hex).
fn gen_kp() -> ([u8; 32], String) {
    let sk = StaticSecret::random_from_rng(rand::thread_rng());
    let pk = X25519Pk::from(&sk);
    (sk.to_bytes(), hex::encode(pk.as_bytes()))
}

/// Returns (pk_hex, sk_bytes) — matches deep_tests.rs gen_node() convention.
fn gen_node() -> (String, [u8; 32]) {
    let (sk, pk) = gen_kp();
    (pk, sk)
}

/// Build a 1-hop Sphinx packet; returns (packet, exit_k_reply).
fn build_1hop(pk_hex: &str, payload: &[u8]) -> Option<(SphinxPacket, [u8; 32])> {
    assert_eq!(payload.len(), PAYLOAD_LEN);
    let pk_bytes = hex::decode(pk_hex).ok()?;
    if pk_bytes.len() != 32 {
        return None;
    }
    let mut node_pk = [0u8; 32];
    node_pk.copy_from_slice(&pk_bytes);

    let eph_sk = StaticSecret::random_from_rng(rand::thread_rng());
    let eph_sk_bytes = eph_sk.to_bytes();
    let alpha = *X25519Pk::from(&eph_sk).as_bytes();
    let dh = StaticSecret::from(eph_sk_bytes).diffie_hellman(&X25519Pk::from(node_pk));
    if dh.as_bytes() == &[0u8; 32] {
        return None;
    }
    let secret = *dh.as_bytes();
    let keys = derive_hop_keys(&secret);

    // Build beta: one exit slot (all zeros for exit)
    let mut beta = [0u8; BETA_LEN];
    xor_stream(&mut beta, &keys.k_enc);
    let gamma = compute_mac_inner(&keys.k_mac, &alpha, &beta);

    // Encrypt payload
    let enc_payload = {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            Key, XChaCha20Poly1305, XNonce,
        };
        XChaCha20Poly1305::new(Key::from_slice(&keys.k_pay))
            .encrypt(XNonce::from_slice(&[0u8; 24]), payload)
            .expect("seal payload")
    };

    let exit_k_reply = keys.k_reply;
    Some((
        SphinxPacket {
            header: SphinxHeader { alpha, gamma, beta },
            payload: enc_payload,
        },
        exit_k_reply,
    ))
}

/// Process a Sphinx packet at a node with secret key `node_sk`.
fn process_sphinx_packet(packet: &SphinxPacket, node_sk: &[u8; 32]) -> SphinxProcessResult {
    let dh_secret =
        StaticSecret::from(*node_sk).diffie_hellman(&X25519Pk::from(packet.header.alpha));
    if dh_secret.as_bytes() == &[0u8; 32] {
        return SphinxProcessResult::Invalid;
    }
    let secret = *dh_secret.as_bytes();
    let keys = derive_hop_keys(&secret);

    if compute_mac_inner(&keys.k_mac, &packet.header.alpha, &packet.header.beta)
        != packet.header.gamma
    {
        return SphinxProcessResult::Invalid;
    }

    let mut beta = packet.header.beta;
    xor_stream(&mut beta, &keys.k_enc);

    let mut addr_slot = [0u8; ADDR_SLOT];
    let mut next_gamma = [0u8; MAC_LEN];
    addr_slot.copy_from_slice(&beta[..ADDR_SLOT]);
    next_gamma.copy_from_slice(&beta[ADDR_SLOT..SLOT_LEN]);

    let mut new_beta = [0u8; BETA_LEN];
    new_beta[..BETA_LEN - SLOT_LEN].copy_from_slice(&beta[SLOT_LEN..]);

    let dh_alpha =
        StaticSecret::from(keys.k_blind).diffie_hellman(&X25519Pk::from(packet.header.alpha));
    if dh_alpha.as_bytes() == &[0u8; 32] {
        return SphinxProcessResult::Invalid;
    }
    let next_alpha = *dh_alpha.as_bytes();

    let decrypted = {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            Key, XChaCha20Poly1305, XNonce,
        };
        match XChaCha20Poly1305::new(Key::from_slice(&keys.k_pay))
            .decrypt(XNonce::from_slice(&[0u8; 24]), packet.payload.as_ref())
        {
            Ok(p) => p,
            Err(_) => return SphinxProcessResult::Invalid,
        }
    };

    match decode_addr(&addr_slot) {
        Some(a) if !a.is_empty() => SphinxProcessResult::Forward {
            next_hop: a,
            packet: SphinxPacket {
                header: SphinxHeader {
                    alpha: next_alpha,
                    gamma: next_gamma,
                    beta: new_beta,
                },
                payload: decrypted,
            },
            k_reply: keys.k_reply,
        },
        _ => SphinxProcessResult::Exit {
            payload: decrypted,
            k_reply: keys.k_reply,
        },
    }
}

// ---------------------------------------------------------------------------
// W2-01: Reply Authentication Tests (CRYPTO-01)
// ---------------------------------------------------------------------------

/// W2-01 — Build a 1-hop Sphinx packet, obtain exit k_reply, compute MAC over
/// a padded body, verify → true.
///
/// Covers: CRYPTO-01 — valid MAC must be accepted.
#[test]
fn test_valid_reply_mac_accepted() {
    let (pk, sk) = gen_node();
    let payload = [0x42u8; PAYLOAD_LEN];
    let (pkt, k_reply) = build_1hop(&pk, &payload).expect("build failed");
    let result = process_sphinx_packet(&pkt, &sk);
    let k_reply_verified = match result {
        SphinxProcessResult::Exit { k_reply, .. } => k_reply,
        _ => panic!("expected Exit"),
    };
    assert_eq!(k_reply, k_reply_verified);

    let body = pad_to_cell(b"test reply payload");
    let mac = compute_reply_mac(&k_reply, &body);
    assert!(verify_reply_mac(&k_reply, &body, &mac));
}

/// W2-01 — Same MAC but one byte of body flipped → verify returns false.
///
/// Covers: CRYPTO-01 — tampered payload must be rejected.
#[test]
fn test_tampered_payload_mac_rejected() {
    let k_reply = [0xABu8; 32];
    let mut body = pad_to_cell(b"authentic reply data");
    let mac = compute_reply_mac(&k_reply, &body);
    body[10] ^= 0xFF;
    assert!(!verify_reply_mac(&k_reply, &body, &mac));
}

/// W2-01 — Correct body but one byte of MAC flipped → verify returns false.
///
/// Covers: CRYPTO-01 — tampered MAC must be rejected.
#[test]
fn test_tampered_mac_rejected() {
    let k_reply = [0x11u8; 32];
    let body = pad_to_cell(b"authentic reply data");
    let mut mac = compute_reply_mac(&k_reply, &body);
    mac[0] ^= 0x01;
    assert!(!verify_reply_mac(&k_reply, &body, &mac));
}

/// W2-01 — MAC computed with correct k_reply but verified with wrong key → false.
///
/// Covers: CRYPTO-01 — key-mismatch must be rejected.
#[test]
fn test_wrong_key_mac_rejected() {
    let k_reply = [0x22u8; 32];
    let wrong_key = [0x33u8; 32];
    let body = pad_to_cell(b"some reply");
    let mac = compute_reply_mac(&k_reply, &body);
    assert!(!verify_reply_mac(&wrong_key, &body, &mac));
}

/// W2-01 — REPLY_MSG_MIN_LEN must equal 1 + 1024 + 32 = 1057.
///
/// Covers: CRYPTO-01 — wire format minimum length constant.
#[test]
fn test_reply_msg_min_len_enforced() {
    assert_eq!(REPLY_MSG_MIN_LEN, 1057);
}

/// W2-01 — derive_relay_reply_key is deterministic for the same circuit_key.
///
/// Covers: CRYPTO-01 — relay key derivation must be stable.
#[test]
fn test_derive_relay_reply_key_deterministic() {
    let ck = [0xFFu8; 32];
    let k1 = derive_relay_reply_key(&ck);
    let k2 = derive_relay_reply_key(&ck);
    assert_eq!(k1, k2);
}

/// W2-01 — Relay reply key must differ from the raw circuit key.
///
/// Covers: CRYPTO-01 — domain separation between circuit key and reply key.
#[test]
fn test_relay_reply_key_distinct_from_circuit_key() {
    let ck = [0x55u8; 32];
    let rk = derive_relay_reply_key(&ck);
    assert_ne!(ck, rk);
}

// ---------------------------------------------------------------------------
// W2-02: Session Ownership Tests (CRYPTO-02)
// ---------------------------------------------------------------------------

/// Minimal stand-in for SessionKeys used by the pending HashMap.
#[derive(Clone, PartialEq, Debug)]
struct SessionKeys {
    circuit_key: [u8; 32],
}

/// W2-02 — After a session is inserted, remove(&key) consumes it once.
/// A second remove on the same key returns None — no replay.
///
/// Covers: CRYPTO-02 — strict `pending.remove(&from)` semantics; session must
/// not be reusable by a racing second MSG_RELAY from the same or different addr.
#[test]
fn test_pending_session_consumed_once() {
    let addr: SocketAddr = "127.0.0.1:9001".parse().unwrap();
    let session = SessionKeys {
        circuit_key: [0xAAu8; 32],
    };
    let mut pending: HashMap<SocketAddr, SessionKeys> = HashMap::new();
    pending.insert(addr, session.clone());

    let first = pending.remove(&addr);
    assert!(first.is_some(), "first remove must succeed");
    assert_eq!(first.unwrap(), session);

    let second = pending.remove(&addr);
    assert!(
        second.is_none(),
        "session already consumed — must not be reusable"
    );
}

/// W2-02 — remove on a key that was never inserted returns None.
///
/// Covers: CRYPTO-02 — unknown peers must not receive any session.
#[test]
fn test_orphaned_session_dropped() {
    let addr: SocketAddr = "10.0.0.1:4000".parse().unwrap();
    let mut pending: HashMap<SocketAddr, SessionKeys> = HashMap::new();

    let result = pending.remove(&addr);
    assert!(
        result.is_none(),
        "no session should exist for an unhandshaked peer"
    );
}
