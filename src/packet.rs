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

// P3-10: the classical plane's message bytes (`MSG_HANDSHAKE` 0x01,
// `MSG_CELL` 0x02, `MSG_RELAY` 0x03, `MSG_HANDSHAKE_WITH_CID` 0x04,
// `MSG_SPHINX` 0x05, `MSG_SPHINX_REPLY` 0x08, `MSG_HANDSHAKE_PQ` 0x30,
// `MSG_HANDSHAKE_PQ_AUTH` 0x31), the ZeroCert wire lengths and the
// `RelayPayload` type bytes for hop/data/ping/pong are deleted along with
// the code that spoke them. A V3 cell is recognised by its own version
// byte (`wire_cell::PROTOCOL_VERSION`, 0x30 at offset 0 of a 1320-byte
// datagram) and packet type, never by these.
//
// What remains below is the discovery, NAT-control and cover/loop traffic
// that is not part of the classical data plane and is still spoken.

pub const MSG_PUNCH: u8 = 0x10; // NAT hole-punch
pub const MSG_KEEPALIVE: u8 = 0x11; // NAT keepalive
pub const MSG_GOSSIP: u8 = 0x20; // P2P gossip
pub const MSG_DHT: u8 = 0x50; // Kademlia DHT peer discovery

pub const RELAY_COVER: u8 = 0x07; // cover traffic — drop silently at exit
pub const RELAY_LOOP: u8 = 0x06; // loop traffic — fake flows, drop silently at exit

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

    // P3-10: the `RelayPayload`, `Cell` and `RelayCell` round-trip tests
    // went with the types. V3 cell encoding is vector-pinned against
    // `spec/vectors/` in `src/v3/wire_cell.rs`.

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
