//! V3-native hidden-service control framing (ADR 0039, `spec/wire.md`
//! §5.11-5.12).
//!
//! HS control messages ride ordinary V3 DATA cells; this module only frames
//! the *inner body* that follows the exit-layer redundancy header —
//! `opcode(1) ‖ message`. The caller carries it with the matching flag
//! (`onion_fwd::FLAG_INTRO` / `FLAG_RENDEZVOUS`) via
//! `onion_fwd::build_client_forward_payload_with_flags`, and the terminal
//! hop recognises it by that flag. No crypto lives here: the INTRODUCE
//! payload and the rendezvous ephemeral/auth values are opaque and passed
//! through byte-for-byte. Pinned to `spec/vectors/hs_control.json`.

/// Largest inner body we will frame or accept — one cell's worth, minus the
/// redundancy header. Bounds allocation from network input (CLAUDE.md).
pub const MAX_CONTROL_BODY: usize = crate::onion_fwd::MAX_IP_PACKET_LEN;

// INTRO opcodes (§5.11).
const OP_INTRO_REGISTER: u8 = 0x01;
const OP_INTRO_REGISTER_ACK: u8 = 0x02;
const OP_INTRODUCE: u8 = 0x03;

// RENDEZVOUS opcodes (§5.12).
const OP_RV_ESTABLISH: u8 = 0x01;
const OP_RV_ESTABLISHED: u8 = 0x02;
const OP_RV_JOIN: u8 = 0x03;
const OP_RV_JOINED: u8 = 0x04;
const OP_RV_DELIVER: u8 = 0x05;

/// An INTRO-flagged control message (§5.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntroControl {
    /// service → intro point: register a service circuit for `service_pubkey`.
    Register {
        service_pubkey: [u8; 32],
        intro_auth_pubkey: [u8; 32],
    },
    /// intro point → service: registration acknowledged.
    RegisterAck { service_pubkey: [u8; 32] },
    /// client → intro point → service: the opaque §13.3 INTRODUCE payload,
    /// demuxed at the intro point by `service_pubkey`.
    Introduce {
        service_pubkey: [u8; 32],
        payload: Vec<u8>,
    },
}

/// A RENDEZVOUS-flagged control message (§5.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RendezvousControl {
    /// client → RP: deposit a cookie and wait.
    Establish { cookie: [u8; 32] },
    /// RP → client: cookie deposited.
    Established { cookie: [u8; 32] },
    /// service → RP: present cookie + ephemeral key + auth tag.
    Join {
        cookie: [u8; 32],
        service_eph_pk: [u8; 32],
        auth_tag: [u8; 32],
    },
    /// RP → service: circuits joined.
    Joined { cookie: [u8; 32] },
    /// RP → client: the service's ephemeral key + auth tag.
    Deliver {
        service_eph_pk: [u8; 32],
        auth_tag: [u8; 32],
    },
}

impl IntroControl {
    /// Frame as the inner body (`opcode ‖ message`).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Register {
                service_pubkey,
                intro_auth_pubkey,
            } => {
                let mut v = Vec::with_capacity(65);
                v.push(OP_INTRO_REGISTER);
                v.extend_from_slice(service_pubkey);
                v.extend_from_slice(intro_auth_pubkey);
                v
            }
            Self::RegisterAck { service_pubkey } => {
                let mut v = Vec::with_capacity(33);
                v.push(OP_INTRO_REGISTER_ACK);
                v.extend_from_slice(service_pubkey);
                v
            }
            Self::Introduce {
                service_pubkey,
                payload,
            } => {
                let mut v = Vec::with_capacity(35 + payload.len());
                v.push(OP_INTRODUCE);
                v.extend_from_slice(service_pubkey);
                v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                v.extend_from_slice(payload);
                v
            }
        }
    }

    /// Parse an inner body. `None` on any malformed input (silent discard).
    pub fn decode(body: &[u8]) -> Option<Self> {
        let (&op, rest) = body.split_first()?;
        match op {
            OP_INTRO_REGISTER => {
                let (service_pubkey, intro_auth_pubkey) = two_keys(rest)?;
                Some(Self::Register {
                    service_pubkey,
                    intro_auth_pubkey,
                })
            }
            OP_INTRO_REGISTER_ACK => Some(Self::RegisterAck {
                service_pubkey: one_key(rest)?,
            }),
            OP_INTRODUCE => {
                let service_pubkey: [u8; 32] = rest.get(..32)?.try_into().ok()?;
                let len = u16::from_be_bytes(rest.get(32..34)?.try_into().ok()?) as usize;
                if len > MAX_CONTROL_BODY {
                    return None;
                }
                let payload = rest.get(34..34 + len)?;
                if 34 + len != rest.len() {
                    return None;
                }
                Some(Self::Introduce {
                    service_pubkey,
                    payload: payload.to_vec(),
                })
            }
            _ => None,
        }
    }
}

impl RendezvousControl {
    /// Frame as the inner body (`opcode ‖ message`).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Establish { cookie } => op_and(OP_RV_ESTABLISH, &[cookie]),
            Self::Established { cookie } => op_and(OP_RV_ESTABLISHED, &[cookie]),
            Self::Join {
                cookie,
                service_eph_pk,
                auth_tag,
            } => op_and(OP_RV_JOIN, &[cookie, service_eph_pk, auth_tag]),
            Self::Joined { cookie } => op_and(OP_RV_JOINED, &[cookie]),
            Self::Deliver {
                service_eph_pk,
                auth_tag,
            } => op_and(OP_RV_DELIVER, &[service_eph_pk, auth_tag]),
        }
    }

    /// Parse an inner body. `None` on any malformed input.
    pub fn decode(body: &[u8]) -> Option<Self> {
        let (&op, rest) = body.split_first()?;
        match op {
            OP_RV_ESTABLISH => Some(Self::Establish {
                cookie: one_key(rest)?,
            }),
            OP_RV_ESTABLISHED => Some(Self::Established {
                cookie: one_key(rest)?,
            }),
            OP_RV_JOIN => {
                let (cookie, service_eph_pk, auth_tag) = three_keys(rest)?;
                Some(Self::Join {
                    cookie,
                    service_eph_pk,
                    auth_tag,
                })
            }
            OP_RV_JOINED => Some(Self::Joined {
                cookie: one_key(rest)?,
            }),
            OP_RV_DELIVER => {
                let (service_eph_pk, auth_tag) = two_keys(rest)?;
                Some(Self::Deliver {
                    service_eph_pk,
                    auth_tag,
                })
            }
            _ => None,
        }
    }
}

fn op_and(op: u8, keys: &[&[u8; 32]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + 32 * keys.len());
    v.push(op);
    for k in keys {
        v.extend_from_slice(*k);
    }
    v
}

fn one_key(b: &[u8]) -> Option<[u8; 32]> {
    if b.len() != 32 {
        return None;
    }
    b.try_into().ok()
}

fn two_keys(b: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if b.len() != 64 {
        return None;
    }
    Some((b[..32].try_into().ok()?, b[32..].try_into().ok()?))
}

fn three_keys(b: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
    if b.len() != 96 {
        return None;
    }
    Some((
        b[..32].try_into().ok()?,
        b[32..64].try_into().ok()?,
        b[64..].try_into().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onion_fwd::FLAG_INTRO;
    use crate::onion_fwd::FLAG_RENDEZVOUS;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../spec/vectors/hs_control.json")).unwrap()
    }

    fn hexb(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    fn arr(v: &Value) -> [u8; 32] {
        hexb(v).try_into().unwrap()
    }

    #[test]
    fn flags_match_the_spec() {
        assert_eq!(FLAG_INTRO, 0x0008);
        assert_eq!(FLAG_RENDEZVOUS, 0x0010);
        let v = vectors();
        assert_eq!(v["intro"]["flag"].as_u64().unwrap() as u16, FLAG_INTRO);
        assert_eq!(
            v["rendezvous"]["flag"].as_u64().unwrap() as u16,
            FLAG_RENDEZVOUS
        );
    }

    #[test]
    fn intro_messages_match_vectors_and_round_trip() {
        let v = vectors();
        let f = &v["fields"];
        let cases = [
            (
                IntroControl::Register {
                    service_pubkey: arr(&f["service_pubkey"]),
                    intro_auth_pubkey: arr(&f["intro_auth_pubkey"]),
                },
                &v["intro"]["register"],
            ),
            (
                IntroControl::RegisterAck {
                    service_pubkey: arr(&f["service_pubkey"]),
                },
                &v["intro"]["register_ack"],
            ),
            (
                IntroControl::Introduce {
                    service_pubkey: arr(&f["service_pubkey"]),
                    payload: hexb(&f["introduce_payload"]),
                },
                &v["intro"]["introduce"],
            ),
        ];
        for (msg, vec) in cases {
            assert_eq!(hex::encode(msg.encode()), vec.as_str().unwrap());
            assert_eq!(IntroControl::decode(&msg.encode()), Some(msg.clone()));
        }
    }

    #[test]
    fn rendezvous_messages_match_vectors_and_round_trip() {
        let v = vectors();
        let f = &v["fields"];
        let cases = [
            (
                RendezvousControl::Establish {
                    cookie: arr(&f["cookie"]),
                },
                &v["rendezvous"]["establish"],
            ),
            (
                RendezvousControl::Established {
                    cookie: arr(&f["cookie"]),
                },
                &v["rendezvous"]["established"],
            ),
            (
                RendezvousControl::Join {
                    cookie: arr(&f["cookie"]),
                    service_eph_pk: arr(&f["service_eph_pk"]),
                    auth_tag: arr(&f["auth_tag"]),
                },
                &v["rendezvous"]["join"],
            ),
            (
                RendezvousControl::Joined {
                    cookie: arr(&f["cookie"]),
                },
                &v["rendezvous"]["joined"],
            ),
            (
                RendezvousControl::Deliver {
                    service_eph_pk: arr(&f["service_eph_pk"]),
                    auth_tag: arr(&f["auth_tag"]),
                },
                &v["rendezvous"]["deliver"],
            ),
        ];
        for (msg, vec) in cases {
            assert_eq!(hex::encode(msg.encode()), vec.as_str().unwrap());
            assert_eq!(RendezvousControl::decode(&msg.encode()), Some(msg.clone()));
        }
    }

    #[test]
    fn malformed_bodies_are_rejected() {
        assert!(IntroControl::decode(&[]).is_none(), "empty");
        assert!(
            IntroControl::decode(&[0x09, 1, 2]).is_none(),
            "unknown opcode"
        );
        assert!(
            IntroControl::decode(&[OP_INTRO_REGISTER, 0, 0]).is_none(),
            "short register"
        );
        // INTRODUCE with a length past the buffer.
        assert!(IntroControl::decode(&[OP_INTRODUCE, 0xFF, 0xFF, 1, 2]).is_none());
        assert!(
            RendezvousControl::decode(&[OP_RV_JOIN]).is_none(),
            "short join"
        );
        // Trailing bytes past a fixed-length message are rejected (exact len).
        let mut over = RendezvousControl::Establish { cookie: [7; 32] }.encode();
        over.push(0);
        assert!(RendezvousControl::decode(&over).is_none());
    }

    #[test]
    fn introduce_payload_is_bounded() {
        // A declared length past the bound is refused before allocation.
        let mut body = vec![OP_INTRODUCE];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&((MAX_CONTROL_BODY + 1) as u16).to_be_bytes());
        body.extend_from_slice(&[0u8; 4]);
        assert!(IntroControl::decode(&body).is_none());
    }
}
