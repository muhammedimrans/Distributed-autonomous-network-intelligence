//! Sphinx packet format for Zero Protocol.
//!
//! Three guarantees:
//! 1. Fixed header size (576 bytes) regardless of path length
//! 2. Per-hop alpha re-randomisation (packets unlinkable across nodes)
//! 3. MAC verification (tampering detected at each hop)
//!
//! The filler ensures each built beta's tail = zeros so that the
//! zero-padding appended during processing produces correct MACs.
#![allow(clippy::needless_range_loop)]
#![allow(clippy::large_enum_variant)]

use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

pub const MAX_HOPS: usize = 4; // 4 hops keeps Sphinx packet ≤ 1437 bytes (fits single Ethernet frame, avoids Jio fragment drops)
pub const ADDR_SLOT: usize = 32;
pub const MAC_LEN: usize = 32;
pub const SLOT_LEN: usize = ADDR_SLOT + MAC_LEN; // 64
pub const BETA_LEN: usize = MAX_HOPS * SLOT_LEN; // 512
pub const ALPHA_LEN: usize = 32;
pub const HEADER_LEN: usize = ALPHA_LEN + MAC_LEN + BETA_LEN; // 576
pub const PAYLOAD_LEN: usize = 1024;
pub const SPHINX_LEN: usize = HEADER_LEN + PAYLOAD_LEN; // 1600

// ── Types ────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct SphinxHeader {
    pub alpha: [u8; ALPHA_LEN],
    pub gamma: [u8; MAC_LEN],
    pub beta: [u8; BETA_LEN],
}

#[derive(Clone)]
pub struct SphinxPacket {
    pub header: SphinxHeader,
    pub payload: Vec<u8>,
}

impl SphinxPacket {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SPHINX_LEN);
        out.extend_from_slice(&self.header.alpha);
        out.extend_from_slice(&self.header.gamma);
        out.extend_from_slice(&self.header.beta);
        out.extend_from_slice(&self.payload);
        out
    }
    pub fn deserialize(buf: &[u8]) -> Option<Self> {
        if buf.len() < HEADER_LEN {
            return None;
        } // payload is variable
        let mut alpha = [0u8; ALPHA_LEN];
        let mut gamma = [0u8; MAC_LEN];
        let mut beta = [0u8; BETA_LEN];
        alpha.copy_from_slice(&buf[0..32]);
        gamma.copy_from_slice(&buf[32..64]);
        beta.copy_from_slice(&buf[64..HEADER_LEN]);
        // Payload is variable size: PAYLOAD_LEN + n*16 (AEAD tag per hop)
        Some(Self {
            header: SphinxHeader { alpha, gamma, beta },
            payload: buf[HEADER_LEN..].to_vec(),
        })
    }
}

// ── Key derivation ────────────────────────────────────────────────────────────

#[derive(zeroize::ZeroizeOnDrop)]
struct HopKeys {
    k_enc: [u8; 32],
    k_mac: [u8; 32],
    k_blind: [u8; 32],
    k_pay: [u8; 32],
    k_reply: [u8; 32],
}

// C04-4: BLAKE2b KDF tree — one independent 32-byte derivation per key.
// Labels follow "zero-sphinx-v1-<purpose>" convention (unambiguous, prefix-free).
// Replaces the old output-splitting construction (BLAKE2b-64 split at byte 32)
// and the ambiguous "sphinx-v1-2" label. Wire-breaking change; see
// Security/C04_4_DESIGN_REVIEW.md and Security/C04_4_IMPLEMENTATION_REPORT.md.
fn derive_hop_keys(shared_secret: &[u8; 32]) -> HopKeys {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let derive = |label: &[u8]| -> [u8; 32] {
        let mut inp = Vec::with_capacity(32 + label.len());
        inp.extend_from_slice(shared_secret);
        inp.extend_from_slice(label);
        let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
        h.update(&inp);
        let mut out = [0u8; 32];
        h.finalize_variable(&mut out).expect("output size matches");
        out
    };
    HopKeys {
        k_enc: derive(b"zero-sphinx-v1-enc"),
        k_mac: derive(b"zero-sphinx-v1-mac"),
        k_blind: derive(b"zero-sphinx-v1-blind"),
        k_pay: derive(b"zero-sphinx-v1-pay"),
        k_reply: derive(b"zero-sphinx-v1-reply"),
    }
}

/// Compute a 32-byte BLAKE2b MAC over `body` keyed by `k_reply`.
/// Domain-separated to prevent cross-protocol confusion.
pub fn compute_reply_mac(k_reply: &[u8; 32], body: &[u8]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 19 + body.len());
    inp.extend_from_slice(k_reply);
    inp.extend_from_slice(b"sphinx-v1-reply-mac");
    inp.extend_from_slice(body);
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut out = [0u8; 32];
    h.finalize_variable(&mut out).expect("output size matches");
    out
}

/// Constant-time MAC verification for MSG_SPHINX_REPLY.
pub fn verify_reply_mac(k_reply: &[u8; 32], body: &[u8], mac: &[u8]) -> bool {
    if mac.len() != 32 {
        return false;
    }
    let expected = compute_reply_mac(k_reply, body);
    bool::from(expected.ct_eq(mac))
}

/// Derive a reply-authentication key for the classical relay path (MSG_RELAY).
/// Uses the circuit's shared secret and a domain separator distinct from the
/// Sphinx per-hop k_reply to prevent cross-context confusion.
pub fn derive_relay_reply_key(circuit_key: &[u8; 32]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 22);
    inp.extend_from_slice(circuit_key);
    inp.extend_from_slice(b"zero-v1-relay-reply-v1");
    let mut h = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut k = [0u8; 32];
    h.finalize_variable(&mut k).expect("output size matches");
    k
}

// ── Keystream ─────────────────────────────────────────────────────────────────

pub(crate) fn xor_stream(data: &mut [u8], key: &[u8; 32]) {
    // ChaCha20 replaces bespoke BLAKE2b-CTR (C03-1 fix).
    // k_enc is per-packet unique (ephemeral ECDH scalar), so (k_enc, nonce=0) is a
    // unique (key, nonce) pair per packet. ChaCha20 is the IETF standard stream cipher.
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20;
    let mut cipher = ChaCha20::new_from_slices(key, &[0u8; 12])
        .expect("key is 32 B and nonce is 12 B — lengths are fixed");
    cipher.apply_keystream(data);
}

// ── Payload nonce ─────────────────────────────────────────────────────────────

pub(crate) fn sphinx_payload_nonce(k_pay: &[u8; 32]) -> [u8; 24] {
    // Deterministic nonce derived from k_pay — removes the zero literal (C04-1).
    // k_pay is per-packet unique (ephemeral ECDH), so (k_pay, nonce) remains a unique pair.
    // Domain label prevents collisions with other BLAKE2b uses of k_pay.
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    let mut inp = Vec::with_capacity(32 + 24);
    inp.extend_from_slice(k_pay);
    inp.extend_from_slice(b"sphinx-v1-payload-nonce");
    let mut h = Blake2bVar::new(24).expect("24 is a valid BLAKE2b output size");
    h.update(&inp);
    let mut n = [0u8; 24];
    h.finalize_variable(&mut n).expect("output size matches");
    n
}

// ── MAC ───────────────────────────────────────────────────────────────────────

pub(crate) fn compute_mac(
    k_mac: &[u8; 32],
    alpha: &[u8; 32],
    beta: &[u8; BETA_LEN],
) -> [u8; MAC_LEN] {
    // BLAKE2b native keyed mode (RFC 7693 §2.9) — replaces H(k||m) key-prepend (C04-3).
    // The key is passed as BLAKE2b's dedicated key parameter, not as message prefix.
    use blake2::{
        digest::{consts::U32, KeyInit, Mac},
        Blake2bMac,
    };
    let mut msg = Vec::with_capacity(32 + BETA_LEN);
    msg.extend_from_slice(alpha);
    msg.extend_from_slice(beta);
    let mut h = <Blake2bMac<U32> as KeyInit>::new_from_slice(k_mac).expect("32-byte key is valid");
    Mac::update(&mut h, &msg);
    let result = Mac::finalize(h).into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

// ── Address encoding ──────────────────────────────────────────────────────────

pub fn encode_addr(addr: &str) -> [u8; ADDR_SLOT] {
    let mut slot = [0u8; ADDR_SLOT];
    let b = addr.as_bytes();
    let len = b.len().min(ADDR_SLOT - 1);
    slot[0] = len as u8;
    slot[1..1 + len].copy_from_slice(&b[..len]);
    slot
}

pub fn decode_addr(slot: &[u8; ADDR_SLOT]) -> Option<String> {
    let len = slot[0] as usize;
    if len == 0 || len > ADDR_SLOT - 1 {
        return None;
    }
    String::from_utf8(slot[1..1 + len].to_vec()).ok()
}

// ── Filler computation ────────────────────────────────────────────────────────
//
// The Sphinx filler ensures that each built beta B[i+1] has its last SLOT_LEN
// bytes equal to zeros. This is needed because during processing at hop i,
// we append zeros(SLOT_LEN) to the shifted beta, and for the MAC at hop i+1
// to verify, B[i+1][BETA_LEN-SLOT_LEN..] must equal those zeros.
//
// For each j in 0..n-1, the filler piece at initial_beta position
// [BETA_LEN-(j+2)*SLOT_LEN .. BETA_LEN-(j+1)*SLOT_LEN] is set to:
//
//   XOR_{k=0..j} ks[n-1-k][BETA_LEN-(j+1-k)*SLOT_LEN .. BETA_LEN-(j-k)*SLOT_LEN]
//
// This cancels the keystream contributions to B[n-1-j]'s tail bytes.

pub(crate) fn compute_filler_start(secrets: &[[u8; 32]], n: usize) -> [u8; BETA_LEN] {
    let mut beta_init = [0u8; BETA_LEN];

    for j in 0..(n - 1) {
        // Position in initial_beta to set the filler piece
        // (note: last SLOT_LEN bytes are never used, so j+2 must be ≤ n)
        if (j + 2) * SLOT_LEN > BETA_LEN {
            break;
        }
        let pos_start = BETA_LEN - (j + 2) * SLOT_LEN;
        let pos_end = BETA_LEN - (j + 1) * SLOT_LEN;

        let mut piece = [0u8; SLOT_LEN];
        for k in 0..=j {
            let hop_idx = n - 1 - k;
            // We need bytes at position BETA_LEN-(j+1-k)*SLOT_LEN in ks[hop_idx]
            let ks_start = BETA_LEN - (j + 1 - k) * SLOT_LEN;
            let ks_needed = ks_start + SLOT_LEN;
            let keys = derive_hop_keys(&secrets[hop_idx]);
            // Extract keystream by XOR-ing a zero buffer: xor_stream(zeros, k) = keystream.
            let mut ks = vec![0u8; ks_needed];
            xor_stream(&mut ks, &keys.k_enc);
            for l in 0..SLOT_LEN {
                piece[l] ^= ks[ks_start + l];
            }
        }
        beta_init[pos_start..pos_end].copy_from_slice(&piece);
    }

    beta_init
}

// ── Build Sphinx packet ───────────────────────────────────────────────────────

/// Shared builder used by both build_sphinx_packet and build_sphinx_packet_with_exit_key.
fn build_sphinx_packet_inner(
    hops: &[(String, String)],
    payload: &[u8],
) -> Option<(SphinxPacket, [u8; 32])> {
    if hops.is_empty() || hops.len() > MAX_HOPS {
        return None;
    }
    if payload.len() != PAYLOAD_LEN {
        return None;
    }
    let n = hops.len();

    // Decode node public keys
    let node_pks: Vec<[u8; 32]> = hops
        .iter()
        .map(|(_, pk_hex)| {
            let b = hex::decode(pk_hex).ok()?;
            if b.len() != 32 {
                return None;
            }
            let mut a = [0u8; 32];
            a.copy_from_slice(&b);
            Some(a)
        })
        .collect::<Option<Vec<_>>>()?;

    // Random ephemeral scalar x (X25519 clamped)
    let mut x = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut x);
    x[0] &= 248;
    x[31] &= 127;
    x[31] |= 64;

    // alpha_0 = x * G (base-point multiplication)
    let alpha_0 = *X25519Pk::from(&StaticSecret::from(x)).as_bytes();

    // Compute alphas, secrets, blinding factors
    let mut alphas: Vec<[u8; 32]> = vec![alpha_0];
    let mut secrets: Vec<[u8; 32]> = Vec::with_capacity(n);
    let mut blinds: Vec<[u8; 32]> = Vec::with_capacity(n);

    for i in 0..n {
        let dh_si = StaticSecret::from(x).diffie_hellman(&X25519Pk::from(node_pks[i]));
        if dh_si.as_bytes() == &[0u8; 32] {
            return None;
        }
        let mut si = *dh_si.as_bytes();
        for j in 0..i {
            let dh = StaticSecret::from(blinds[j]).diffie_hellman(&X25519Pk::from(si));
            if dh.as_bytes() == &[0u8; 32] {
                return None;
            }
            si = *dh.as_bytes();
        }
        let keys = derive_hop_keys(&si);
        secrets.push(si);
        blinds.push(keys.k_blind);

        if i + 1 < n {
            let dh = StaticSecret::from(keys.k_blind).diffie_hellman(&X25519Pk::from(alphas[i]));
            if dh.as_bytes() == &[0u8; 32] {
                return None;
            }
            alphas.push(*dh.as_bytes());
        }
    }

    // Compute filler-initialised beta
    let mut beta = compute_filler_start(&secrets, n);
    let mut gammas: Vec<[u8; MAC_LEN]> = vec![[0u8; MAC_LEN]; n + 1];

    for i in (0..n).rev() {
        let keys = derive_hop_keys(&secrets[i]);
        let addr_slot = if i + 1 < n {
            encode_addr(&hops[i + 1].0)
        } else {
            [0u8; ADDR_SLOT]
        };
        let next_gamma = gammas[i + 1];
        let mut new_beta = [0u8; BETA_LEN];
        new_beta[..ADDR_SLOT].copy_from_slice(&addr_slot);
        new_beta[ADDR_SLOT..SLOT_LEN].copy_from_slice(&next_gamma);
        new_beta[SLOT_LEN..].copy_from_slice(&beta[..BETA_LEN - SLOT_LEN]);
        beta = new_beta;
        xor_stream(&mut beta, &keys.k_enc);
        gammas[i] = compute_mac(&keys.k_mac, &alphas[i], &beta);
    }

    let mut enc_payload = payload.to_vec();
    for i in (0..n).rev() {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            Key, XChaCha20Poly1305, XNonce,
        };
        let keys = derive_hop_keys(&secrets[i]);
        let nonce = sphinx_payload_nonce(&keys.k_pay); // C04-1: non-zero per-key nonce
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.k_pay));
        enc_payload = cipher
            .encrypt(XNonce::from_slice(&nonce), enc_payload.as_ref())
            .expect("sphinx payload encrypt: infallible with valid key/nonce");
    }

    // Exit's k_reply (for client-side reply MAC verification)
    let exit_k_reply = derive_hop_keys(&secrets[n - 1]).k_reply;

    Some((
        SphinxPacket {
            header: SphinxHeader {
                alpha: alphas[0],
                gamma: gammas[0],
                beta,
            },
            payload: enc_payload,
        },
        exit_k_reply,
    ))
}

pub fn build_sphinx_packet(hops: &[(String, String)], payload: &[u8]) -> Option<SphinxPacket> {
    build_sphinx_packet_inner(hops, payload).map(|(pkt, _)| pkt)
}

/// Like build_sphinx_packet but also returns the exit node's k_reply so the
/// client can verify MSG_SPHINX_REPLY authentication tags.
pub fn build_sphinx_packet_with_exit_key(
    hops: &[(String, String)],
    payload: &[u8],
) -> Option<(SphinxPacket, [u8; 32])> {
    build_sphinx_packet_inner(hops, payload)
}

// ── Process at relay node ─────────────────────────────────────────────────────

pub enum SphinxProcessResult {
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

pub fn process_sphinx_packet(packet: &SphinxPacket, node_sk: &[u8; 32]) -> SphinxProcessResult {
    // 1. ECDH shared secret
    let dh_secret =
        StaticSecret::from(*node_sk).diffie_hellman(&X25519Pk::from(packet.header.alpha));
    if dh_secret.as_bytes() == &[0u8; 32] {
        return SphinxProcessResult::Invalid;
    }
    let secret = *dh_secret.as_bytes();

    // 2. Derive keys
    let keys = derive_hop_keys(&secret);

    // 3. Verify MAC (F6: constant-time compare)
    let computed_mac = compute_mac(&keys.k_mac, &packet.header.alpha, &packet.header.beta);
    if !bool::from(computed_mac.ct_eq(&packet.header.gamma)) {
        return SphinxProcessResult::Invalid;
    }

    // 4. Decrypt beta
    let mut beta = packet.header.beta;
    xor_stream(&mut beta, &keys.k_enc);

    // 5. Extract routing slot
    let mut addr_slot = [0u8; ADDR_SLOT];
    let mut next_gamma = [0u8; MAC_LEN];
    addr_slot.copy_from_slice(&beta[..ADDR_SLOT]);
    next_gamma.copy_from_slice(&beta[ADDR_SLOT..SLOT_LEN]);

    // 6. Shift beta left, zero-pad tail (filler ensures this matches next built beta)
    let mut new_beta = [0u8; BETA_LEN];
    new_beta[..BETA_LEN - SLOT_LEN].copy_from_slice(&beta[SLOT_LEN..]);

    // 7. Blind alpha for next hop
    let dh_alpha =
        StaticSecret::from(keys.k_blind).diffie_hellman(&X25519Pk::from(packet.header.alpha));
    if dh_alpha.as_bytes() == &[0u8; 32] {
        return SphinxProcessResult::Invalid;
    }
    let next_alpha = *dh_alpha.as_bytes();

    // 8. Decrypt one payload layer
    let decrypted = {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            Key, XChaCha20Poly1305, XNonce,
        };
        let nonce = sphinx_payload_nonce(&keys.k_pay); // C04-1: non-zero per-key nonce
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&keys.k_pay));
        match cipher.decrypt(XNonce::from_slice(&nonce), packet.payload.as_ref()) {
            Ok(p) => p,
            Err(_) => return SphinxProcessResult::Invalid,
        }
    };

    // 9. Exit if addr_slot is zeros
    let next_hop = match decode_addr(&addr_slot) {
        Some(a) if !a.is_empty() => a,
        _ => {
            return SphinxProcessResult::Exit {
                payload: decrypted,
                k_reply: keys.k_reply,
            }
        }
    };

    SphinxProcessResult::Forward {
        next_hop,
        packet: SphinxPacket {
            header: SphinxHeader {
                alpha: next_alpha,
                gamma: next_gamma,
                beta: new_beta,
            },
            payload: decrypted,
        },
        k_reply: keys.k_reply,
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

pub fn path_to_sphinx_hops(path: &crate::directory::CircuitPath) -> Vec<(String, String)> {
    path.hops
        .iter()
        .map(|h| (h.address.to_string(), h.public_key.clone()))
        .collect()
}

/// Self-test: generate random keypairs, build a 3-hop Sphinx packet,
/// process it through all hops, verify payload matches.
pub fn self_test() -> bool {
    let n = 4; // Test with 4 hops to match L3 circuit
    let mut sks: Vec<[u8; 32]> = Vec::new();
    let mut pks: Vec<[u8; 32]> = Vec::new();
    for _ in 0..n {
        let mut sk = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        let pk = *X25519Pk::from(&StaticSecret::from(sk)).as_bytes();
        sks.push(sk);
        pks.push(pk);
    }
    let addrs = [
        "127.0.0.1:9001",
        "127.0.0.1:9002",
        "127.0.0.1:9003",
        "127.0.0.1:9004",
    ];
    let hops: Vec<(String, String)> = (0..n)
        .map(|i| (addrs[i].to_string(), hex::encode(pks[i])))
        .collect();

    let payload = vec![0x42u8; PAYLOAD_LEN];
    let sp = match build_sphinx_packet(&hops, &payload) {
        Some(p) => p,
        None => {
            eprintln!("self_test: build failed");
            return false;
        }
    };

    let mut current = sp;
    for i in 0..n {
        match process_sphinx_packet(&current, &sks[i]) {
            SphinxProcessResult::Forward {
                next_hop, packet, ..
            } => {
                eprintln!("[sphinx_test] hop{} OK → {}", i, next_hop);
                current = packet;
            }
            SphinxProcessResult::Exit { payload: dec, .. } => {
                if dec == payload {
                    eprintln!("[sphinx_test] hop{} EXIT OK — payload matches!", i);
                    return true;
                } else {
                    eprintln!("[sphinx_test] hop{} EXIT payload MISMATCH", i);
                    return false;
                }
            }
            SphinxProcessResult::Invalid => {
                eprintln!("[sphinx_test] hop{} MAC FAILED", i);
                return false;
            }
        }
    }
    eprintln!("[sphinx_test] never reached exit");
    false
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn init() {}

    /// Generate a random clamped X25519 keypair and return (sk, pk_hex).
    fn gen_keypair() -> ([u8; 32], String) {
        let mut sk = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut sk);
        sk[0] &= 248;
        sk[31] &= 127;
        sk[31] |= 64;
        let pk = *X25519Pk::from(&StaticSecret::from(sk)).as_bytes();
        (sk, hex::encode(pk))
    }

    // ── Packet structure ──────────────────────────────────────────────────────

    #[test]
    fn sphinx_packet_size_constants() {
        // HEADER_LEN = ALPHA_LEN(32) + MAC_LEN(32) + BETA_LEN(MAX_HOPS*SLOT_LEN)
        //            = 32 + 32 + 4*64 = 320
        assert_eq!(
            HEADER_LEN,
            ALPHA_LEN + MAC_LEN + BETA_LEN,
            "HEADER_LEN must equal ALPHA+MAC+BETA"
        );
        assert_eq!(
            BETA_LEN,
            MAX_HOPS * SLOT_LEN,
            "BETA_LEN must equal MAX_HOPS * SLOT_LEN"
        );
        assert_eq!(
            SPHINX_LEN,
            HEADER_LEN + PAYLOAD_LEN,
            "SPHINX_LEN must equal HEADER_LEN + PAYLOAD_LEN"
        );
        // Verify current values match expected for MAX_HOPS=4
        assert_eq!(MAX_HOPS, 4, "MAX_HOPS changed — update this test");
        assert_eq!(
            SLOT_LEN,
            ADDR_SLOT + MAC_LEN,
            "SLOT_LEN must be ADDR_SLOT+MAC_LEN"
        );
        assert_eq!(HEADER_LEN, 320, "Header must be 320 bytes for MAX_HOPS=4");
        assert_eq!(
            SPHINX_LEN, 1344,
            "Wire packet must be 1344 bytes for MAX_HOPS=4"
        );
    }

    #[test]
    fn sphinx_serialize_deserialize_roundtrip() {
        init();
        let mut alpha = [0u8; ALPHA_LEN];
        alpha.fill(0xAA);
        let mut gamma = [0u8; MAC_LEN];
        gamma.fill(0xBB);
        let mut beta = [0u8; BETA_LEN];
        beta.fill(0xCC);
        let packet = SphinxPacket {
            header: SphinxHeader { alpha, gamma, beta },
            payload: vec![0xDD; PAYLOAD_LEN],
        };
        let bytes = packet.serialize();
        let recovered = SphinxPacket::deserialize(&bytes).expect("deserialize failed");
        assert_eq!(recovered.header.alpha, packet.header.alpha);
        assert_eq!(recovered.header.gamma, packet.header.gamma);
        assert_eq!(recovered.header.beta, packet.header.beta);
        assert_eq!(recovered.payload, packet.payload);
    }

    #[test]
    fn sphinx_deserialize_too_short_returns_none() {
        assert!(SphinxPacket::deserialize(&[0u8; HEADER_LEN - 1]).is_none());
        assert!(SphinxPacket::deserialize(&[]).is_none());
    }

    // ── Address encoding ──────────────────────────────────────────────────────

    #[test]
    fn encode_decode_addr_roundtrip() {
        for addr in ["127.0.0.1:9001", "10.0.0.1:443", "192.168.1.100:8080"] {
            let slot = encode_addr(addr);
            let decoded = decode_addr(&slot).expect("decode failed");
            assert_eq!(decoded, addr, "address roundtrip failed for {}", addr);
        }
    }

    #[test]
    fn decode_addr_zero_slot_returns_none() {
        let slot = [0u8; ADDR_SLOT];
        assert!(
            decode_addr(&slot).is_none(),
            "zero slot must decode to None (exit signal)"
        );
    }

    // ── 1-hop circuit (L1 — single Exit) ─────────────────────────────────────

    #[test]
    fn sphinx_1hop_build_and_exit() {
        init();
        let (sk, pk_hex) = gen_keypair();
        let hops = vec![("127.0.0.1:9001".to_string(), pk_hex)];
        let payload = vec![0x11u8; PAYLOAD_LEN];

        let packet = build_sphinx_packet(&hops, &payload).expect("build 1-hop failed");

        match process_sphinx_packet(&packet, &sk) {
            SphinxProcessResult::Exit { payload: dec, .. } => {
                assert_eq!(dec, payload, "1-hop: decrypted payload must match original");
            }
            SphinxProcessResult::Forward { .. } => panic!("1-hop: expected Exit not Forward"),
            SphinxProcessResult::Invalid => panic!("1-hop: MAC validation failed"),
        }
    }

    // ── 2-hop circuit (L2 — Entry + Exit) ────────────────────────────────────

    #[test]
    fn sphinx_2hop_build_and_process() {
        init();
        let (sk0, pk0) = gen_keypair();
        let (sk1, pk1) = gen_keypair();
        let hops = vec![
            ("127.0.0.1:9001".to_string(), pk0),
            ("127.0.0.1:9002".to_string(), pk1),
        ];
        let payload = vec![0x22u8; PAYLOAD_LEN];
        let mut packet = build_sphinx_packet(&hops, &payload).expect("build 2-hop failed");

        // Hop 0 — should Forward to hop 1
        packet = match process_sphinx_packet(&packet, &sk0) {
            SphinxProcessResult::Forward {
                next_hop, packet, ..
            } => {
                assert_eq!(next_hop, "127.0.0.1:9002");
                packet
            }
            SphinxProcessResult::Exit { .. } => panic!("hop0: unexpected Exit"),
            SphinxProcessResult::Invalid => panic!("hop0: MAC failed"),
        };

        // Hop 1 — should Exit with correct payload
        match process_sphinx_packet(&packet, &sk1) {
            SphinxProcessResult::Exit { payload: dec, .. } => {
                assert_eq!(dec, payload, "2-hop: payload mismatch");
            }
            SphinxProcessResult::Forward { .. } => panic!("hop1: unexpected Forward"),
            SphinxProcessResult::Invalid => panic!("hop1: MAC failed"),
        }
    }

    // ── 4-hop circuit (L3 — Entry + Relay + Mix + Exit) ───────────────────────

    #[test]
    fn sphinx_4hop_full_circuit() {
        init();
        let keypairs: Vec<_> = (0..4).map(|_| gen_keypair()).collect();
        let addrs = [
            "127.0.0.1:9001",
            "127.0.0.1:9002",
            "127.0.0.1:9003",
            "127.0.0.1:9004",
        ];
        let hops: Vec<_> = keypairs
            .iter()
            .enumerate()
            .map(|(i, (_, pk))| (addrs[i].to_string(), pk.clone()))
            .collect();

        let payload = vec![0x33u8; PAYLOAD_LEN];
        let mut packet = build_sphinx_packet(&hops, &payload).expect("build 4-hop failed");

        for (i, (sk, _)) in keypairs.iter().enumerate() {
            match process_sphinx_packet(&packet, sk) {
                SphinxProcessResult::Forward {
                    next_hop,
                    packet: next,
                    ..
                } => {
                    assert_eq!(
                        next_hop,
                        addrs[i + 1],
                        "hop{}: next_hop address mismatch",
                        i
                    );
                    packet = next;
                }
                SphinxProcessResult::Exit { payload: dec, .. } => {
                    assert_eq!(i, 3, "exit must happen at the last hop (hop 3)");
                    assert_eq!(dec, payload, "4-hop: payload mismatch");
                    return; // Test passed
                }
                SphinxProcessResult::Invalid => panic!("hop{}: MAC validation failed", i),
            }
        }
        panic!("never reached Exit after 4 hops");
    }

    // ── Security: MAC failure on tampered packet ──────────────────────────────

    #[test]
    fn sphinx_tampered_alpha_rejected() {
        init();
        let (sk, pk) = gen_keypair();
        let hops = vec![("127.0.0.1:9001".to_string(), pk)];
        let payload = vec![0xFFu8; PAYLOAD_LEN];
        let mut packet = build_sphinx_packet(&hops, &payload).unwrap();

        // Flip a bit in alpha — MAC must fail
        packet.header.alpha[0] ^= 0x01;

        assert!(
            matches!(
                process_sphinx_packet(&packet, &sk),
                SphinxProcessResult::Invalid
            ),
            "tampered alpha must produce Invalid result"
        );
    }

    #[test]
    fn sphinx_tampered_gamma_rejected() {
        init();
        let (sk, pk) = gen_keypair();
        let hops = vec![("127.0.0.1:9001".to_string(), pk)];
        let payload = vec![0x44u8; PAYLOAD_LEN];
        let mut packet = build_sphinx_packet(&hops, &payload).unwrap();

        // Corrupt the MAC (gamma)
        packet.header.gamma[4] ^= 0xFF;

        assert!(
            matches!(
                process_sphinx_packet(&packet, &sk),
                SphinxProcessResult::Invalid
            ),
            "corrupted gamma must produce Invalid result"
        );
    }

    #[test]
    fn sphinx_tampered_beta_rejected() {
        init();
        let (sk, pk) = gen_keypair();
        let hops = vec![("127.0.0.1:9001".to_string(), pk)];
        let payload = vec![0x55u8; PAYLOAD_LEN];
        let mut packet = build_sphinx_packet(&hops, &payload).unwrap();

        // Flip a byte in the routing header
        packet.header.beta[32] ^= 0xAB;

        assert!(
            matches!(
                process_sphinx_packet(&packet, &sk),
                SphinxProcessResult::Invalid
            ),
            "tampered beta must produce Invalid result"
        );
    }

    // ── Payload size enforcement ──────────────────────────────────────────────

    #[test]
    fn sphinx_build_requires_exact_payload_size() {
        init();
        let (_, pk) = gen_keypair();
        let hops = vec![("127.0.0.1:9001".to_string(), pk)];

        assert!(
            build_sphinx_packet(&hops, &vec![0u8; PAYLOAD_LEN - 1]).is_none(),
            "too-short payload must be rejected"
        );
        assert!(
            build_sphinx_packet(&hops, &vec![0u8; PAYLOAD_LEN + 1]).is_none(),
            "too-long payload must be rejected"
        );
        assert!(
            build_sphinx_packet(&hops, &vec![0u8; PAYLOAD_LEN]).is_some(),
            "exact payload size must succeed"
        );
    }

    #[test]
    fn sphinx_build_empty_hops_returns_none() {
        init();
        let payload = vec![0u8; PAYLOAD_LEN];
        assert!(
            build_sphinx_packet(&[], &payload).is_none(),
            "empty hop list must return None"
        );
    }

    // ── Alpha unlinkability — each hop sees a different alpha ─────────────────

    #[test]
    fn sphinx_alpha_changes_at_each_hop() {
        init();
        let keypairs: Vec<_> = (0..3).map(|_| gen_keypair()).collect();
        let addrs = ["127.0.0.1:9001", "127.0.0.1:9002", "127.0.0.1:9003"];
        let hops: Vec<_> = keypairs
            .iter()
            .enumerate()
            .map(|(i, (_, pk))| (addrs[i].to_string(), pk.clone()))
            .collect();
        let payload = vec![0u8; PAYLOAD_LEN];
        let mut packet = build_sphinx_packet(&hops, &payload).unwrap();

        let alpha0 = packet.header.alpha;

        packet = match process_sphinx_packet(&packet, &keypairs[0].0) {
            SphinxProcessResult::Forward { packet, .. } => packet,
            _ => panic!("hop0 failed"),
        };
        let alpha1 = packet.header.alpha;

        assert_ne!(
            alpha0, alpha1,
            "alpha must be re-randomised at each hop (unlinkability property)"
        );
    }

    // ── self_test wrapper ─────────────────────────────────────────────────────

    #[test]
    fn sphinx_self_test_passes() {
        init();
        assert!(self_test(), "sphinx::self_test() must pass");
    }
}
