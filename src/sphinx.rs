//! Sphinx wire-format packet creation and unwrapping for Zero Protocol.

use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};

pub const MAX_HOPS: usize = 4;
pub const ADDR_SLOT: usize = 32;
pub const MAC_LEN: usize = 32;
pub const SLOT_LEN: usize = ADDR_SLOT + MAC_LEN; // 64
pub const BETA_LEN: usize = MAX_HOPS * SLOT_LEN; // 256
pub const ALPHA_LEN: usize = 32;
pub const HEADER_LEN: usize = ALPHA_LEN + MAC_LEN + BETA_LEN; // 320
pub const PAYLOAD_LEN: usize = 1024;
pub const SPHINX_LEN: usize = HEADER_LEN + PAYLOAD_LEN; // 1344

#[derive(Clone, Debug)]
pub struct SphinxHeader {
    pub alpha: [u8; ALPHA_LEN],
    pub gamma: [u8; MAC_LEN],
    pub beta: [u8; BETA_LEN],
}

#[derive(Clone, Debug)]
pub struct SphinxPacket {
    pub header: SphinxHeader,
    pub payload: Vec<u8>,
}

impl SphinxPacket {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.header.alpha);
        out.extend_from_slice(&self.header.gamma);
        out.extend_from_slice(&self.header.beta);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.len() < HEADER_LEN {
            return None;
        }
        let mut alpha = [0u8; ALPHA_LEN];
        let mut gamma = [0u8; MAC_LEN];
        let mut beta = [0u8; BETA_LEN];

        alpha.copy_from_slice(&data[..ALPHA_LEN]);
        gamma.copy_from_slice(&data[ALPHA_LEN..ALPHA_LEN + MAC_LEN]);
        beta.copy_from_slice(&data[ALPHA_LEN + MAC_LEN..HEADER_LEN]);
        let payload = data[HEADER_LEN..].to_vec();

        Some(SphinxPacket {
            header: SphinxHeader { alpha, gamma, beta },
            payload,
        })
    }
}

#[derive(Debug)]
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

pub struct HopKeys {
    pub k_enc: [u8; 32],
    pub k_mac: [u8; 32],
    pub k_blind: [u8; 32],
    pub k_pay: [u8; 32],
    pub k_reply: [u8; 32],
}

fn blake2b_derive(shared_secret: &[u8; 32], label: &[u8]) -> [u8; 32] {
    use blake2::{
        digest::{consts::U32, Digest},
        Blake2b,
    };
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(shared_secret);
    hasher.update(label);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

pub fn derive_hop_keys(shared_secret: &[u8; 32]) -> HopKeys {
    HopKeys {
        k_enc: blake2b_derive(shared_secret, b"zero-sphinx-v1-enc"),
        k_mac: blake2b_derive(shared_secret, b"zero-sphinx-v1-mac"),
        k_blind: blake2b_derive(shared_secret, b"zero-sphinx-v1-blind"),
        k_pay: blake2b_derive(shared_secret, b"zero-sphinx-v1-pay"),
        k_reply: blake2b_derive(shared_secret, b"zero-sphinx-v1-reply"),
    }
}

pub fn compute_mac(k_mac: &[u8; 32], alpha: &[u8; 32], beta: &[u8; BETA_LEN]) -> [u8; MAC_LEN] {
    use blake2::{
        digest::{consts::U32, KeyInit, Mac},
        Blake2bMac,
    };
    let mut msg = Vec::with_capacity(ALPHA_LEN + BETA_LEN);
    msg.extend_from_slice(alpha);
    msg.extend_from_slice(beta);
    let mut h = <Blake2bMac<U32> as KeyInit>::new_from_slice(k_mac).expect("valid key");
    Mac::update(&mut h, &msg);
    let result = Mac::finalize(h).into_bytes();
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&result);
    out
}

pub fn xor_stream(data: &mut [u8], key: &[u8; 32]) {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20;
    let mut cipher =
        ChaCha20::new_from_slices(key, &[0u8; 12]).expect("key/nonce lengths are fixed");
    cipher.apply_keystream(data);
}

pub fn compute_reply_mac(k_reply: &[u8; 32], body: &[u8]) -> [u8; 32] {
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

pub fn verify_reply_mac(k_reply: &[u8; 32], body: &[u8], mac: &[u8]) -> bool {
    if mac.len() != 32 {
        return false;
    }
    let expected = compute_reply_mac(k_reply, body);
    bool::from(expected.ct_eq(mac))
}

pub fn derive_relay_reply_key(circuit_key: &[u8; 32]) -> [u8; 32] {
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

pub fn path_to_sphinx_hops(path: &crate::circuit::CircuitPath) -> Vec<(String, String)> {
    path.hops
        .iter()
        .map(|h| (h.address.to_string(), h.public_key.clone()))
        .collect()
}

pub fn build_sphinx_packet(hops: &[(String, String)], payload: &[u8]) -> Option<SphinxPacket> {
    build_sphinx_packet_with_exit_key(hops, payload).map(|(pkt, _)| pkt)
}

pub fn build_sphinx_packet_with_exit_key(
    hops: &[(String, String)],
    payload: &[u8],
) -> Option<(SphinxPacket, [u8; 32])> {
    let num_hops = hops.len();
    if num_hops == 0 || num_hops > MAX_HOPS {
        return None;
    }

    let mut node_pks = Vec::with_capacity(num_hops);
    for (_, pk_hex) in hops {
        let pk_bytes = hex::decode(pk_hex).ok()?;
        if pk_bytes.len() != 32 {
            return None;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pk_bytes);
        node_pks.push(pk);
    }

    let eph_sk = StaticSecret::random_from_rng(rand::thread_rng());
    let mut current_eph_sk = eph_sk;
    let mut alphas = Vec::with_capacity(num_hops);
    let mut shared_secrets = Vec::with_capacity(num_hops);
    let mut hop_keys_list = Vec::with_capacity(num_hops);

    for pk in &node_pks {
        let alpha = *X25519Pk::from(&current_eph_sk).as_bytes();
        alphas.push(alpha);

        let dh = current_eph_sk.diffie_hellman(&X25519Pk::from(*pk));
        if dh.as_bytes() == &[0u8; 32] {
            return None;
        }
        let ss = *dh.as_bytes();
        shared_secrets.push(ss);

        let keys = derive_hop_keys(&ss);
        hop_keys_list.push(keys);

        let blind_sk = StaticSecret::from(hop_keys_list.last().unwrap().k_blind);
        let next_dh = blind_sk.diffie_hellman(&X25519Pk::from(alpha));
        current_eph_sk = StaticSecret::from(*next_dh.as_bytes());
    }

    let exit_k_reply = hop_keys_list.last()?.k_reply;

    let mut enc_payload = payload.to_vec();
    enc_payload.resize(PAYLOAD_LEN, 0);
    for keys in hop_keys_list.iter().rev() {
        xor_stream(&mut enc_payload, &keys.k_pay);
    }

    let mut beta = [0u8; BETA_LEN];
    let mut gammas = vec![[0u8; MAC_LEN]; num_hops];

    for i in (0..num_hops).rev() {
        let keys = &hop_keys_list[i];
        let next_hop_addr = if i + 1 < num_hops {
            hops[i + 1].0.as_str()
        } else {
            ""
        };
        let addr_slot = encode_addr(next_hop_addr);
        let next_gamma = if i + 1 < num_hops {
            gammas[i + 1]
        } else {
            [0u8; MAC_LEN]
        };

        let mut slot = [0u8; SLOT_LEN];
        slot[..ADDR_SLOT].copy_from_slice(&addr_slot);
        slot[ADDR_SLOT..].copy_from_slice(&next_gamma);

        let mut shifted = [0u8; BETA_LEN];
        shifted[..SLOT_LEN].copy_from_slice(&slot);
        shifted[SLOT_LEN..].copy_from_slice(&beta[..BETA_LEN - SLOT_LEN]);

        xor_stream(&mut shifted, &keys.k_enc);
        beta = shifted;
        gammas[i] = compute_mac(&keys.k_mac, &alphas[i], &beta);
    }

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

pub fn process_sphinx_packet(packet: &SphinxPacket, node_sk: &[u8; 32]) -> SphinxProcessResult {
    let dh_secret =
        StaticSecret::from(*node_sk).diffie_hellman(&X25519Pk::from(packet.header.alpha));
    if dh_secret.as_bytes() == &[0u8; 32] {
        return SphinxProcessResult::Invalid;
    }
    let secret = *dh_secret.as_bytes();
    let keys = derive_hop_keys(&secret);

    if compute_mac(&keys.k_mac, &packet.header.alpha, &packet.header.beta)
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

    let mut decrypted_payload = packet.payload.clone();
    xor_stream(&mut decrypted_payload, &keys.k_pay);

    match decode_addr(&addr_slot) {
        Some(a) if !a.is_empty() => SphinxProcessResult::Forward {
            next_hop: a,
            packet: SphinxPacket {
                header: SphinxHeader {
                    alpha: next_alpha,
                    gamma: next_gamma,
                    beta: new_beta,
                },
                payload: decrypted_payload,
            },
            k_reply: keys.k_reply,
        },
        _ => SphinxProcessResult::Exit {
            payload: decrypted_payload,
            k_reply: keys.k_reply,
        },
    }
}
