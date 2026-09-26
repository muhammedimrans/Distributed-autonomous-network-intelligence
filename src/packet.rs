//! Wire format for Zero Protocol.
//!
//! Two packet types on the wire:
//!
//!  MSG_HANDSHAKE (0x01): client→node key exchange
#![allow(dead_code)]
//!    [0x01][32 bytes public key]
//!
//!  MSG_CELL (0x02): fixed-size encrypted transport cell (client ↔ first hop only)
//!    [0x02][circuit_id 4B][epoch 2B][nonce 24B][ciphertext ...]
//!    Total: 1 + CELL_SIZE bytes
//!    epoch: ratchet epoch counter for forward secrecy
//!
//!  MSG_RELAY (0x03): raw forwarded onion blob (hop → hop, no re-encryption)
//!    [0x03][circuit_id 4B][blob ...]
//!    The blob is the inner onion — already encrypted by the client for the next hop.
//!
//! After a node decrypts its transport cell + onion layer, it reads a RelayPayload:
//!
//!  RELAY_HOP  (0x01): [type][addr_len 1B][addr ...][inner_onion ...]  → forward
//!  RELAY_DATA (0x02): [type][payload ...]                              → exit/deliver

// ---------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------

pub const NONCE_SIZE: usize = 24;
pub const EPOCH_SIZE: usize = 2;
/// circuit_id(4) + epoch(2) + nonce(24) = 30
pub const HEADER_SIZE: usize = 4 + EPOCH_SIZE + NONCE_SIZE;

/// Fixed onion payload size — all relay payloads are padded to this size
/// before encryption so a passive observer cannot correlate packets by size.
///
/// Scheme: [real_len 2B][payload][random padding to FIXED_CELL_PAYLOAD]
///
/// Spec: `spec/wire.md` §1 — cell payload is 1280 B (transport 16 + routing 24
/// + payload 1280 = 1320 total). Re-exports `handshake_codec::CELL_PAYLOAD_LEN`
///   (the definition site) — not a second literal.
pub use crate::handshake_codec::CELL_PAYLOAD_LEN as FIXED_CELL_PAYLOAD;

/// Pad `payload` to exactly `FIXED_CELL_PAYLOAD` bytes.
/// Prepends a 2-byte big-endian real length prefix, then fills
/// the remainder with cryptographically random bytes.
/// If payload exceeds FIXED_CELL_PAYLOAD - 2, it is truncated.
pub fn pad_to_cell(payload: &[u8]) -> Vec<u8> {
    let real_len = payload.len().min(FIXED_CELL_PAYLOAD - 2);
    let mut out = Vec::with_capacity(FIXED_CELL_PAYLOAD);
    out.push((real_len >> 8) as u8);
    out.push((real_len & 0xff) as u8);
    out.extend_from_slice(&payload[..real_len]);
    // Fill remainder with random bytes — prevents compression analysis
    let pad_needed = FIXED_CELL_PAYLOAD - 2 - real_len;
    let pad: Vec<u8> = (0..pad_needed).map(|_| rand::random::<u8>()).collect();
    out.extend_from_slice(&pad);
    out
}

/// Strip padding from a cell payload.
/// Reads the 2-byte real length prefix and returns the original payload.
/// Returns None if the data is too short or length prefix is invalid.
pub fn unpad_cell(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 2 {
        return None;
    }
    let real_len = ((data[0] as usize) << 8) | (data[1] as usize);
    if data.len() < 2 + real_len {
        return None;
    }
    Some(data[2..2 + real_len].to_vec())
}

// ---------------------------------------------------------------------------
// Wire message type bytes
// ---------------------------------------------------------------------------

pub const MSG_HANDSHAKE: u8 = 0x01;
pub const MSG_HANDSHAKE_WITH_CID: u8 = 0x04; // classical handshake + circuit-id hint for relay forwarding
pub const MSG_PUNCH: u8 = 0x10; // NAT hole-punch  (must stay != MSG_SPHINX)
pub const MSG_KEEPALIVE: u8 = 0x11; // NAT keepalive
pub const MSG_GOSSIP: u8 = 0x20; // P2P gossip
pub const MSG_HANDSHAKE_PQ: u8 = 0x30; // Post-quantum hybrid handshake (Phase 1, no cert)
pub const MSG_HANDSHAKE_PQ_AUTH: u8 = 0x31; // Phase 1B: ZeroCert-authenticated hybrid handshake

/// Wire lengths for MSG_HANDSHAKE_PQ_AUTH (0x31):
/// Request:  1+32+1184+16+16 = 1249 B  [type|eph_X25519|pq_ek|nonce|expected_node_id]
/// Response: 1+264+32+1088+64 = 1449 B [type|zero_cert|eph_X25519|pq_ct|confirm_mac]
pub const HS_AUTH_REQ_LEN: usize = 1249;
pub const HS_AUTH_RESP_LEN: usize = 1449;
/// Full ZeroCert on wire: body(200) + dir_signature(64) = 264 bytes.
pub const ZERO_CERT_LEN: usize = 264;
/// 0x30 confirm MAC length (BLAKE2b-256, 32 bytes).
pub const HS_CONFIRM_MAC_V1_LEN: usize = 32;
/// 0x31 confirm MAC length (BLAKE2b-512, 64 bytes).
pub const HS_CONFIRM_MAC_V2_LEN: usize = 64;

pub const MSG_CELL: u8 = 0x02;
pub const MSG_RELAY: u8 = 0x03; // raw hop-to-hop forwarding

// ---------------------------------------------------------------------------
// RelayPayload type bytes (inside decrypted onion layer)
// ---------------------------------------------------------------------------

pub const RELAY_HOP: u8 = 0x01; // more hops ahead — forward inner blob
pub const RELAY_DATA: u8 = 0x02; // final hop — deliver payload
pub const RELAY_COVER: u8 = 0x07; // cover traffic — drop silently at exit
pub const RELAY_LOOP: u8 = 0x06; // loop traffic — fake flows, drop silently at exit

// Sphinx packet type (outer transport message)
pub const MSG_SPHINX: u8 = 0x05; // Sphinx onion packet (L3) — forward direction
pub const MSG_SPHINX_REPLY: u8 = 0x08; // Sphinx reply — raw IP packet relayed backward, MAC-authenticated
                                       // NOTE: 0x06 is taken by RELAY_LOOP — must not collide

/// Length of the BLAKE2b reply authentication tag appended to MSG_SPHINX_REPLY.
pub const REPLY_MAC_LEN: usize = 32;

/// Minimum total length of an authenticated MSG_SPHINX_REPLY datagram:
/// type byte (1) + padded payload (FIXED_CELL_PAYLOAD) + MAC (REPLY_MAC_LEN).
pub const REPLY_MSG_MIN_LEN: usize = 1 + FIXED_CELL_PAYLOAD + REPLY_MAC_LEN;
pub const MSG_DHT: u8 = 0x50; // Kademlia DHT peer discovery

/// The classical (pre-V3) data-plane message types a relay handles: the
/// X25519 / hybrid / ZeroCert handshakes, telescoped cells and Sphinx. A
/// relay that refuses the classical plane (P3-3, `relay_accept_classical =
/// false`) drops exactly these. Discovery (DHT, gossip) and NAT control are
/// not in the list; V3 cells are handled before this check is reached.
pub fn is_classical_message(msg_type: u8) -> bool {
    matches!(
        msg_type,
        MSG_HANDSHAKE
            | MSG_HANDSHAKE_WITH_CID
            | MSG_HANDSHAKE_PQ
            | MSG_HANDSHAKE_PQ_AUTH
            | MSG_CELL
            | MSG_RELAY
            | MSG_SPHINX
            | MSG_SPHINX_REPLY
    )
}
pub const RELAY_PING: u8 = 0x04; // congestion probe:  [seq 4B][sent_ms 8B]
pub const RELAY_PONG: u8 = 0x05; // congestion reply:  [seq 4B][sent_ms 8B]

// ---------------------------------------------------------------------------
// RelayPayload
// ---------------------------------------------------------------------------

pub enum RelayPayload {
    /// Intermediate hop: peel this layer, forward inner_onion to next_hop.
    Hop {
        next_hop: String,
        inner_onion: Vec<u8>,
    },
    /// Exit hop: deliver data to application.
    Data(Vec<u8>),
    /// Cover traffic: drop silently at exit, never inject to TUN.
    Cover,
    /// Congestion probe sent by client.
    Ping { seq: u32, sent_ms: u64 },
    /// Congestion reply echoed by exit node.
    Pong { seq: u32, sent_ms: u64 },
    /// Loop traffic: drop silently at exit, creates fake flows.
    Loop,
}

impl RelayPayload {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            RelayPayload::Hop {
                next_hop,
                inner_onion,
            } => {
                let addr = next_hop.as_bytes();
                assert!(addr.len() <= 255, "next_hop address too long");
                let mut out = Vec::with_capacity(2 + addr.len() + inner_onion.len());
                out.push(RELAY_HOP);
                out.push(addr.len() as u8);
                out.extend_from_slice(addr);
                out.extend_from_slice(inner_onion);
                out
            }
            RelayPayload::Data(payload) => {
                let mut out = Vec::with_capacity(1 + payload.len());
                out.push(RELAY_DATA);
                out.extend_from_slice(payload);
                out
            }
            RelayPayload::Cover => {
                vec![RELAY_COVER]
            }
            RelayPayload::Loop => {
                vec![RELAY_LOOP]
            }
            RelayPayload::Ping { seq, sent_ms } => {
                let mut out = Vec::with_capacity(13);
                out.push(RELAY_PING);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&sent_ms.to_be_bytes());
                out
            }
            RelayPayload::Pong { seq, sent_ms } => {
                let mut out = Vec::with_capacity(13);
                out.push(RELAY_PONG);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&sent_ms.to_be_bytes());
                out
            }
        }
    }

    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.is_empty() {
            return None;
        }
        match data[0] {
            RELAY_HOP => {
                if data.len() < 2 {
                    return None;
                }
                let addr_len = data[1] as usize;
                if data.len() < 2 + addr_len {
                    return None;
                }
                let next_hop = String::from_utf8(data[2..2 + addr_len].to_vec()).ok()?;
                let inner_onion = data[2 + addr_len..].to_vec();
                Some(RelayPayload::Hop {
                    next_hop,
                    inner_onion,
                })
            }
            RELAY_DATA => Some(RelayPayload::Data(data[1..].to_vec())),
            RELAY_COVER => Some(RelayPayload::Cover),
            RELAY_LOOP => Some(RelayPayload::Loop),
            RELAY_PING => {
                if data.len() < 13 {
                    return None;
                }
                let seq = u32::from_be_bytes(data[1..5].try_into().ok()?);
                let sent_ms = u64::from_be_bytes(data[5..13].try_into().ok()?);
                Some(RelayPayload::Ping { seq, sent_ms })
            }
            RELAY_PONG => {
                if data.len() < 13 {
                    return None;
                }
                let seq = u32::from_be_bytes(data[1..5].try_into().ok()?);
                let sent_ms = u64::from_be_bytes(data[5..13].try_into().ok()?);
                Some(RelayPayload::Pong { seq, sent_ms })
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Cell — transport cell (client ↔ first hop only)
// ---------------------------------------------------------------------------

pub struct Cell {
    pub circuit_id: u32,
    /// Ratchet epoch — increments every RATCHET_INTERVAL packets.
    /// Receiver uses this to advance their RatchetState to the correct key.
    pub epoch: u16,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl Cell {
    pub fn serialize(&self) -> Vec<u8> {
        // Variable-length: [0x02][circuit_id 4B][epoch 2B][nonce 24B][ciphertext ...]
        let mut buf = Vec::with_capacity(1 + HEADER_SIZE + self.ciphertext.len());
        buf.push(MSG_CELL);
        buf.extend_from_slice(&self.circuit_id.to_be_bytes());
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(self.nonce.as_ref());
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    pub fn deserialize(data: &[u8]) -> Option<Self> {
        // Minimum: 1 (type) + 4 (cid) + 2 (epoch) + 24 (nonce) + 16 (AEAD tag) = 47
        if data.len() < 1 + HEADER_SIZE + 16 {
            return None;
        }
        if data[0] != MSG_CELL {
            return None;
        }
        let circuit_id = u32::from_be_bytes(data[1..5].try_into().ok()?);
        let epoch = u16::from_be_bytes(data[5..7].try_into().ok()?);
        let nonce: [u8; 24] = data[7..31].try_into().ok()?;
        let ciphertext = data[31..].to_vec();
        Some(Cell {
            circuit_id,
            epoch,
            nonce,
            ciphertext,
        })
    }
}

// ---------------------------------------------------------------------------
// Cover packet helpers
// ---------------------------------------------------------------------------

/// Build a RELAY_COVER payload padded to FIXED_CELL_PAYLOAD bytes.
/// Indistinguishable in size from real traffic.
pub fn build_cover_payload(_target_size: usize) -> Vec<u8> {
    let mut payload = vec![RELAY_COVER];
    let pad_len = FIXED_CELL_PAYLOAD - 1;
    let random_bytes: Vec<u8> = (0..pad_len).map(|_| rand::random::<u8>()).collect();
    payload.extend_from_slice(&random_bytes);
    payload
}

/// Build a RELAY_LOOP payload padded to FIXED_CELL_PAYLOAD bytes.
///
/// Loop packets are cryptographically indistinguishable from real user
/// traffic at every intermediate hop — same size, same encryption,
/// same Poisson delays. They are only identified and dropped when
/// the final hop decrypts the innermost onion layer and sees RELAY_LOOP.
///
/// This creates fake flows in the network that a passive observer
/// cannot distinguish from real user flows, making traffic correlation
/// attacks substantially harder.
pub fn build_loop_payload() -> Vec<u8> {
    let mut payload = vec![RELAY_LOOP];
    let pad_len = FIXED_CELL_PAYLOAD - 1;
    let random_bytes: Vec<u8> = (0..pad_len).map(|_| rand::random::<u8>()).collect();
    payload.extend_from_slice(&random_bytes);
    payload
}

// ── Hidden Service payload discriminators ─────────────────────────────────────
// These ride inside existing MSG_SPHINX exit payloads or MSG_RELAY Data cells.
// They are NOT wire-level message type bytes.

pub const HS_MSG_INTRODUCE1: u8 = 0x40;
pub const HS_MSG_INTRODUCE2: u8 = 0x41;
pub const HS_MSG_RENDEZVOUS_ESTABLISH: u8 = 0x42;
pub const HS_MSG_RENDEZVOUS1: u8 = 0x43;
pub const HS_MSG_RENDEZVOUS2: u8 = 0x44;
pub const HS_MSG_RENDEZVOUS_JOINED: u8 = 0x45;
pub const HS_MSG_INTRODUCE_REGISTER: u8 = 0x46;
pub const HS_MSG_INTRODUCE_REGISTER_ACK: u8 = 0x47;

/// Hidden service payload messages. Carried as the body of a RelayPayload::Data cell
/// or a Sphinx exit payload. First byte is the HS_MSG_* discriminator.
#[derive(Clone, Debug)]
pub enum HsMessage {
    /// Client → Introduction Point.
    Introduce1 {
        service_pubkey: [u8; 32],
        encrypted_payload: Vec<u8>,
    },
    /// Introduction Point → Service (forwarded).
    Introduce2 {
        encrypted_payload: Vec<u8>,
        intro_auth_tag: [u8; 32],
        sequence: u64,
    },
    /// Client → Rendezvous Point: deposit cookie and wait.
    RendezvousEstablish {
        cookie: crate::zero_dns::RendezvousCookie,
    },
    /// Service → Rendezvous Point: present cookie + eph key.
    Rendezvous1 {
        cookie: crate::zero_dns::RendezvousCookie,
        service_eph_pk: [u8; 32],
        auth_tag: [u8; 32],
    },
    /// Rendezvous Point → Client: deliver service eph key.
    Rendezvous2 {
        service_eph_pk: [u8; 32],
        auth_tag: [u8; 32],
    },
    /// Rendezvous Point → both sides: circuits joined.
    RendezvousJoined {
        cookie: crate::zero_dns::RendezvousCookie,
    },
    /// Service → Introduction Point: register service circuit.
    IntroduceRegister {
        service_pubkey: [u8; 32],
        intro_auth_pubkey: [u8; 32],
    },
    /// Introduction Point → Service: registration acknowledged.
    IntroduceRegisterAck { service_pubkey: [u8; 32] },
}

impl HsMessage {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            HsMessage::Introduce1 {
                service_pubkey,
                encrypted_payload,
            } => {
                let mut v = vec![HS_MSG_INTRODUCE1];
                v.extend_from_slice(service_pubkey);
                v.extend_from_slice(&(encrypted_payload.len() as u32).to_le_bytes());
                v.extend_from_slice(encrypted_payload);
                v
            }
            HsMessage::Introduce2 {
                encrypted_payload,
                intro_auth_tag,
                sequence,
            } => {
                let mut v = vec![HS_MSG_INTRODUCE2];
                v.extend_from_slice(&sequence.to_le_bytes());
                v.extend_from_slice(intro_auth_tag);
                v.extend_from_slice(&(encrypted_payload.len() as u32).to_le_bytes());
                v.extend_from_slice(encrypted_payload);
                v
            }
            HsMessage::RendezvousEstablish { cookie } => {
                let mut v = vec![HS_MSG_RENDEZVOUS_ESTABLISH];
                v.extend_from_slice(&cookie.0);
                v
            }
            HsMessage::Rendezvous1 {
                cookie,
                service_eph_pk,
                auth_tag,
            } => {
                let mut v = vec![HS_MSG_RENDEZVOUS1];
                v.extend_from_slice(&cookie.0);
                v.extend_from_slice(service_eph_pk);
                v.extend_from_slice(auth_tag);
                v
            }
            HsMessage::Rendezvous2 {
                service_eph_pk,
                auth_tag,
            } => {
                let mut v = vec![HS_MSG_RENDEZVOUS2];
                v.extend_from_slice(service_eph_pk);
                v.extend_from_slice(auth_tag);
                v
            }
            HsMessage::RendezvousJoined { cookie } => {
                let mut v = vec![HS_MSG_RENDEZVOUS_JOINED];
                v.extend_from_slice(&cookie.0);
                v
            }
            HsMessage::IntroduceRegister {
                service_pubkey,
                intro_auth_pubkey,
            } => {
                let mut v = vec![HS_MSG_INTRODUCE_REGISTER];
                v.extend_from_slice(service_pubkey);
                v.extend_from_slice(intro_auth_pubkey);
                v
            }
            HsMessage::IntroduceRegisterAck { service_pubkey } => {
                let mut v = vec![HS_MSG_INTRODUCE_REGISTER_ACK];
                v.extend_from_slice(service_pubkey);
                v
            }
        }
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let disc = *b.first()?;
        let b = &b[1..];
        match disc {
            HS_MSG_INTRODUCE1 => {
                if b.len() < 32 + 4 {
                    return None;
                }
                let service_pubkey = b[0..32].try_into().ok()?;
                let len = u32::from_le_bytes(b[32..36].try_into().ok()?) as usize;
                if b.len() < 36 + len {
                    return None;
                }
                let encrypted_payload = b[36..36 + len].to_vec();
                Some(HsMessage::Introduce1 {
                    service_pubkey,
                    encrypted_payload,
                })
            }
            HS_MSG_INTRODUCE2 => {
                if b.len() < 8 + 32 + 4 {
                    return None;
                }
                let sequence = u64::from_le_bytes(b[0..8].try_into().ok()?);
                let intro_auth_tag = b[8..40].try_into().ok()?;
                let len = u32::from_le_bytes(b[40..44].try_into().ok()?) as usize;
                if b.len() < 44 + len {
                    return None;
                }
                let encrypted_payload = b[44..44 + len].to_vec();
                Some(HsMessage::Introduce2 {
                    encrypted_payload,
                    intro_auth_tag,
                    sequence,
                })
            }
            HS_MSG_RENDEZVOUS_ESTABLISH => {
                if b.len() < 32 {
                    return None;
                }
                let cookie = crate::zero_dns::RendezvousCookie(b[0..32].try_into().ok()?);
                Some(HsMessage::RendezvousEstablish { cookie })
            }
            HS_MSG_RENDEZVOUS1 => {
                if b.len() < 96 {
                    return None;
                }
                let cookie = crate::zero_dns::RendezvousCookie(b[0..32].try_into().ok()?);
                let service_eph_pk = b[32..64].try_into().ok()?;
                let auth_tag = b[64..96].try_into().ok()?;
                Some(HsMessage::Rendezvous1 {
                    cookie,
                    service_eph_pk,
                    auth_tag,
                })
            }
            HS_MSG_RENDEZVOUS2 => {
                if b.len() < 64 {
                    return None;
                }
                let service_eph_pk = b[0..32].try_into().ok()?;
                let auth_tag = b[32..64].try_into().ok()?;
                Some(HsMessage::Rendezvous2 {
                    service_eph_pk,
                    auth_tag,
                })
            }
            HS_MSG_RENDEZVOUS_JOINED => {
                if b.len() < 32 {
                    return None;
                }
                let cookie = crate::zero_dns::RendezvousCookie(b[0..32].try_into().ok()?);
                Some(HsMessage::RendezvousJoined { cookie })
            }
            HS_MSG_INTRODUCE_REGISTER => {
                if b.len() < 64 {
                    return None;
                }
                let service_pubkey = b[0..32].try_into().ok()?;
                let intro_auth_pubkey = b[32..64].try_into().ok()?;
                Some(HsMessage::IntroduceRegister {
                    service_pubkey,
                    intro_auth_pubkey,
                })
            }
            HS_MSG_INTRODUCE_REGISTER_ACK => {
                if b.len() < 32 {
                    return None;
                }
                let service_pubkey = b[0..32].try_into().ok()?;
                Some(HsMessage::IntroduceRegisterAck { service_pubkey })
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// RelayCell — hop-to-hop raw forwarding (no re-encryption needed)
// ---------------------------------------------------------------------------

/// Sent by intermediate nodes to the next hop.
/// Contains the raw inner onion blob — already encrypted by the client
/// for that next node.  No transport key needed; the onion itself provides
/// authentication and confidentiality.
pub struct RelayCell {
    pub circuit_id: u32,
    pub blob: Vec<u8>,
}

impl RelayCell {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 4 + self.blob.len());
        out.push(MSG_RELAY);
        out.extend_from_slice(&self.circuit_id.to_be_bytes());
        out.extend_from_slice(&self.blob);
        out
    }

    pub fn deserialize(data: &[u8]) -> Option<Self> {
        if data.len() < 5 {
            return None;
        }
        if data[0] != MSG_RELAY {
            return None;
        }
        let circuit_id = u32::from_be_bytes(data[1..5].try_into().ok()?);
        let blob = data[5..].to_vec();
        Some(RelayCell { circuit_id, blob })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── pad_to_cell / unpad_cell ─────────────────────────────────────────────

    #[test]
    fn pad_to_cell_is_fixed_size() {
        for payload_len in [0, 1, 100, 500, FIXED_CELL_PAYLOAD - 2] {
            let payload: Vec<u8> = (0..payload_len).map(|i| i as u8).collect();
            let padded = pad_to_cell(&payload);
            assert_eq!(
                padded.len(),
                FIXED_CELL_PAYLOAD,
                "pad_to_cell output must always be {} bytes (payload_len={})",
                FIXED_CELL_PAYLOAD,
                payload_len
            );
        }
    }

    #[test]
    fn pad_unpad_roundtrip() {
        let payload = b"L2 cell payload test";
        let padded = pad_to_cell(payload);
        let recovered = unpad_cell(&padded).expect("unpad failed");
        assert_eq!(recovered, payload, "unpad must recover original payload");
    }

    #[test]
    fn pad_to_cell_length_prefix_big_endian() {
        let payload = b"hello";
        let padded = pad_to_cell(payload);
        let real_len = ((padded[0] as usize) << 8) | (padded[1] as usize);
        assert_eq!(
            real_len,
            payload.len(),
            "2-byte BE length prefix must encode payload length"
        );
    }

    #[test]
    fn unpad_cell_rejects_short_input() {
        assert!(unpad_cell(&[]).is_none());
        assert!(unpad_cell(&[0x00]).is_none());
    }

    #[test]
    fn unpad_cell_rejects_truncated_payload() {
        // Claim 100 bytes but only provide 10
        let mut data = vec![0x00u8, 100u8]; // real_len = 100
        data.extend_from_slice(&[0u8; 10]);
        assert!(unpad_cell(&data).is_none());
    }

    // ── RelayPayload ─────────────────────────────────────────────────────────

    #[test]
    fn relay_hop_roundtrip() {
        let original = RelayPayload::Hop {
            next_hop: "192.168.1.100:9001".to_string(),
            inner_onion: vec![0xAA, 0xBB, 0xCC, 0xDD],
        };
        let serialized = original.serialize();
        assert_eq!(serialized[0], RELAY_HOP, "first byte must be RELAY_HOP");
        let recovered = RelayPayload::deserialize(&serialized).expect("deserialize failed");
        match recovered {
            RelayPayload::Hop {
                next_hop,
                inner_onion,
            } => {
                assert_eq!(next_hop, "192.168.1.100:9001");
                assert_eq!(inner_onion, vec![0xAA, 0xBB, 0xCC, 0xDD]);
            }
            _ => panic!("expected Hop variant"),
        }
    }

    #[test]
    fn relay_data_roundtrip() {
        let payload = b"decrypted exit payload";
        let msg = RelayPayload::Data(payload.to_vec());
        let serialized = msg.serialize();
        assert_eq!(serialized[0], RELAY_DATA);
        let recovered = RelayPayload::deserialize(&serialized).expect("deserialize failed");
        match recovered {
            RelayPayload::Data(d) => assert_eq!(d, payload),
            _ => panic!("expected Data variant"),
        }
    }

    #[test]
    fn relay_cover_roundtrip() {
        let msg = RelayPayload::Cover;
        let serialized = msg.serialize();
        assert_eq!(serialized, vec![RELAY_COVER]);
        let recovered = RelayPayload::deserialize(&serialized).expect("deserialize failed");
        assert!(matches!(recovered, RelayPayload::Cover));
    }

    #[test]
    fn relay_loop_roundtrip() {
        let msg = RelayPayload::Loop;
        let serialized = msg.serialize();
        assert_eq!(serialized, vec![RELAY_LOOP]);
        let recovered = RelayPayload::deserialize(&serialized).expect("deserialize failed");
        assert!(matches!(recovered, RelayPayload::Loop));
    }

    #[test]
    fn relay_ping_pong_roundtrip() {
        let ping = RelayPayload::Ping {
            seq: 42,
            sent_ms: 1_700_000_000_000,
        };
        let bytes = ping.serialize();
        assert_eq!(bytes[0], RELAY_PING);
        let recovered = RelayPayload::deserialize(&bytes).expect("ping deserialize failed");
        match recovered {
            RelayPayload::Ping { seq, sent_ms } => {
                assert_eq!(seq, 42);
                assert_eq!(sent_ms, 1_700_000_000_000);
            }
            _ => panic!("expected Ping"),
        }

        let pong = RelayPayload::Pong {
            seq: 7,
            sent_ms: 9999,
        };
        let bytes = pong.serialize();
        assert_eq!(bytes[0], RELAY_PONG);
        let recovered = RelayPayload::deserialize(&bytes).expect("pong deserialize failed");
        match recovered {
            RelayPayload::Pong { seq, sent_ms } => {
                assert_eq!(seq, 7);
                assert_eq!(sent_ms, 9999);
            }
            _ => panic!("expected Pong"),
        }
    }

    #[test]
    fn relay_deserialize_unknown_type() {
        assert!(RelayPayload::deserialize(&[0xFF]).is_none());
        assert!(RelayPayload::deserialize(&[]).is_none());
    }

    #[test]
    fn relay_ping_rejects_short_data() {
        // RELAY_PING needs at least 13 bytes
        let short = vec![RELAY_PING, 0x00, 0x00];
        assert!(RelayPayload::deserialize(&short).is_none());
    }

    // ── Cell (transport cell) ────────────────────────────────────────────────

    #[test]
    fn cell_serialize_deserialize_roundtrip() {
        let nonce: [u8; 24] = rand::random();
        let cell = Cell {
            circuit_id: 0xDEAD_BEEF,
            epoch: 7,
            nonce,
            ciphertext: vec![0x11; 32], // fake ciphertext (>= 16 bytes for AEAD tag)
        };
        let serialized = cell.serialize();
        assert_eq!(serialized[0], MSG_CELL, "first byte must be MSG_CELL");

        // circuit_id at bytes 1-4
        let cid = u32::from_be_bytes([serialized[1], serialized[2], serialized[3], serialized[4]]);
        assert_eq!(cid, 0xDEAD_BEEF);

        // epoch at bytes 5-6
        let epoch = u16::from_be_bytes([serialized[5], serialized[6]]);
        assert_eq!(epoch, 7);

        let recovered = Cell::deserialize(&serialized).expect("cell deserialize failed");
        assert_eq!(recovered.circuit_id, 0xDEAD_BEEF);
        assert_eq!(recovered.epoch, 7);
        assert_eq!(recovered.ciphertext, cell.ciphertext);
    }

    #[test]
    fn cell_deserialize_wrong_type() {
        let nonce: [u8; 24] = rand::random();
        let cell = Cell {
            circuit_id: 1,
            epoch: 0,
            nonce,
            ciphertext: vec![0u8; 16],
        };
        let mut bytes = cell.serialize();
        bytes[0] = 0xFF; // corrupt type byte
        assert!(Cell::deserialize(&bytes).is_none());
    }

    // ── RelayCell ────────────────────────────────────────────────────────────

    #[test]
    fn relay_cell_roundtrip() {
        let rc = RelayCell {
            circuit_id: 0x1234_5678,
            blob: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let bytes = rc.serialize();
        assert_eq!(bytes[0], MSG_RELAY);
        let cid = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        assert_eq!(cid, 0x1234_5678);

        let recovered = RelayCell::deserialize(&bytes).expect("relay_cell deserialize failed");
        assert_eq!(recovered.circuit_id, 0x1234_5678);
        assert_eq!(recovered.blob, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn relay_cell_deserialize_too_short() {
        assert!(RelayCell::deserialize(&[]).is_none());
        assert!(RelayCell::deserialize(&[MSG_RELAY, 0, 0]).is_none());
    }

    // ── Cover and loop payloads ──────────────────────────────────────────────

    #[test]
    fn cover_payload_fixed_size_and_type() {
        let p = build_cover_payload(0);
        assert_eq!(
            p.len(),
            FIXED_CELL_PAYLOAD,
            "cover payload must be FIXED_CELL_PAYLOAD bytes"
        );
        assert_eq!(
            p[0], RELAY_COVER,
            "cover payload first byte must be RELAY_COVER"
        );
    }

    #[test]
    fn loop_payload_fixed_size_and_type() {
        let p = build_loop_payload();
        assert_eq!(
            p.len(),
            FIXED_CELL_PAYLOAD,
            "loop payload must be FIXED_CELL_PAYLOAD bytes"
        );
        assert_eq!(
            p[0], RELAY_LOOP,
            "loop payload first byte must be RELAY_LOOP"
        );
    }

    #[test]
    fn cover_and_loop_indistinguishable_by_size() {
        let cover = build_cover_payload(0);
        let looop = build_loop_payload();
        assert_eq!(
            cover.len(),
            looop.len(),
            "cover and loop payloads must be identical size (indistinguishable by observer)"
        );
    }
}

#[cfg(test)]
mod classical_plane_tests {
    use super::*;

    #[test]
    fn classical_set_is_exactly_the_pre_v3_data_plane() {
        for t in [
            MSG_HANDSHAKE,
            MSG_HANDSHAKE_WITH_CID,
            MSG_HANDSHAKE_PQ,
            MSG_HANDSHAKE_PQ_AUTH,
            MSG_CELL,
            MSG_RELAY,
            MSG_SPHINX,
            MSG_SPHINX_REPLY,
        ] {
            assert!(is_classical_message(t), "{t:#04x}");
        }
        for t in [MSG_DHT, MSG_GOSSIP, MSG_PUNCH, MSG_KEEPALIVE] {
            assert!(
                !is_classical_message(t),
                "{t:#04x} is not classical data plane"
            );
        }
    }
}
