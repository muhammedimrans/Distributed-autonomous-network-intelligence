//! Zero Protocol V3 Handshake Runtime Adapter.
//!
//! Bridges the frozen cryptographic `handshake_engine` and `handshake_codec`
//! into the live daemon and node loop runtime.
//!
//! Protocol flow:
//!   Client
//!     ↓
//!   V3 CREATE WireCell (1320 bytes, packet_type = 0x01)
//!     ↓
//!   Relay/Guard V3 handshake engine (`relay_process_create`)
//!     ↓
//!   V3 CREATED WireCell (1320 bytes, packet_type = 0x81)
//!     ↓
//!   V3 session keys established (`client_complete`)
//!     ↓
//!   Circuit marked V3-ready

#[cfg(any(test, feature = "internals"))]
use std::net::SocketAddr;
use std::time::Duration;
#[cfg(any(test, feature = "internals"))]
use tokio::net::UdpSocket;

use crate::handshake_codec::{
    parse, serialize, HandshakeMessage, PROTOCOL_VERSION_ZP3, SUITE_ZP3_A,
};
use crate::handshake_engine::{
    client_complete, client_initiate, relay_process_create, HandshakeError, V3SessionKeys,
    SUPPORTED_CAPS,
};
use crate::wire_cell::{
    RoutingHeader, TransportHeader, WireCell, WirePacketType, CELL_TOTAL_LEN, PROTOCOL_VERSION,
    TRANSPORT_HEADER_LEN,
};

/// Derive a deterministic 32-byte relay fingerprint from the node's signing public key
/// and X25519 public key if not explicitly configured from descriptor.
#[cfg(any(test, feature = "internals"))]
pub fn derive_relay_fingerprint(signing_pub_hex: &str, node_pk: &[u8; 32]) -> [u8; 32] {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };
    if let Ok(spk) = hex::decode(signing_pub_hex) {
        let mut h = Blake2bVar::new(32).expect("32 is valid output size for blake2b");
        h.update(&spk);
        h.update(node_pk);
        let mut out = [0u8; 32];
        h.finalize_variable(&mut out).expect("output matches");
        out
    } else {
        *node_pk
    }
}

/// Why a hop's V3 keys could not be taken from its consensus record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HopKeyError {
    /// `x25519_pk` absent or not exactly 32 bytes of hex.
    StaticX25519,
    /// `ml_kem_768` absent or not exactly 1184 bytes of hex.
    MlKem768,
    /// `fingerprint` not in consensus form (`b2:` + 64 hex).
    Fingerprint,
}

impl std::fmt::Display for HopKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticX25519 => write!(f, "hop has no consensus static X25519 key"),
            Self::MlKem768 => write!(f, "hop has no consensus ML-KEM-768 key"),
            Self::Fingerprint => write!(f, "hop has no consensus fingerprint"),
        }
    }
}

/// `(static_x25519, static_ml_kem_768, fingerprint)` of one hop.
pub type HopV3Keys = ([u8; 32], [u8; 1184], [u8; 32]);

/// P0-4 / D-A2: strict V3 key extraction for `build_one_circuit_v3`.
///
/// Every value must come from the hop's consensus record exactly as
/// published: `x25519_pk` (never the legacy `public_key` field), the
/// 1184-byte ML-KEM key, and the `b2:` consensus fingerprint (never a
/// locally derived substitute). Any missing or malformed field is an error
/// — the circuit build fails closed instead of binding the transcript to
/// zeroed or guessed values.
pub fn extract_hop_v3_keys_strict(
    hop: &crate::directory::HopInfo,
) -> Result<HopV3Keys, HopKeyError> {
    let x: [u8; 32] = hex::decode(&hop.x25519_pk)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(HopKeyError::StaticX25519)?;
    let mlkem: [u8; 1184] = hex::decode(&hop.ml_kem_768)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(HopKeyError::MlKem768)?;
    let fp: [u8; 32] = hop
        .fingerprint
        .strip_prefix("b2:")
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or(HopKeyError::Fingerprint)?;
    Ok((x, mlkem, fp))
}

/// ADR 0028 follow-on: derives the per-link `K_hdr` two ADJACENT RELAYS use
/// to authenticate `header_mac` on cells one forwards to the other.
///
/// This is deliberately NOT part of the per-circuit `V3SessionKeys` key
/// schedule (spec/handshake.md §6) — that schedule is end-to-end between the
/// client and one specific hop, and CLAUDE.md/ADR 0028 both require that an
/// extending relay never learn the next hop's client-shared session secrets
/// (fwd/bwd/e2e/hdr/etc). A relay forwarding a cell to its downstream peer
/// therefore cannot compute that peer's real session `hdr` key — only the
/// peer's own `V3RelaySession` (built from the client's own handshake) can.
///
/// What two ADJACENT relays legitimately share, without any new handshake
/// round trip and without touching client secrets, is their own long-term
/// static X25519 identity keys — the exact same keys already published in
/// the verified consensus and already used as the DH2 term in every circuit
/// handshake. A static-static X25519 ECDH between them, run through the
/// same HKDF (HMAC-SHA-512, `crate::kdf`) already used everywhere else in
/// this codebase, gives both sides an identical 32-byte value with zero new
/// primitives and zero new wire messages — reusing exactly what CLAUDE.md
/// and this task's own constraints require ("no new cryptographic
/// primitive", "reuse existing... do not duplicate").
///
/// `fingerprint_a`/`fingerprint_b` are hashed in sorted order so both
/// directions of the same link derive the identical value regardless of
/// which side's fingerprint is passed first.
///
/// Returns `None` on a low-order-point DH output (adversarial or malformed
/// peer public key) — caller MUST silently discard, matching every other
/// handshake failure in this module (spec §9.7).
pub fn derive_link_hdr_key(
    my_static_x25519_sk: &[u8; 32],
    peer_static_x25519_pk: &[u8; 32],
    my_fingerprint: &[u8; 32],
    peer_fingerprint: &[u8; 32],
) -> Option<[u8; 32]> {
    use x25519_dalek::{PublicKey as X25519Pk, StaticSecret};
    let sk = StaticSecret::from(*my_static_x25519_sk);
    let pk = X25519Pk::from(*peer_static_x25519_pk);
    let shared = sk.diffie_hellman(&pk);
    if shared.as_bytes() == &[0u8; 32] {
        return None;
    }
    let (a, b) = if my_fingerprint <= peer_fingerprint {
        (my_fingerprint, peer_fingerprint)
    } else {
        (peer_fingerprint, my_fingerprint)
    };
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(a);
    info.extend_from_slice(b);
    let prk = crate::kdf::hkdf_extract_raw(b"zero/v3.0/link-hdr", shared.as_bytes());
    let okm = crate::kdf::hkdf_expand_raw(&prk[..], &info, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    Some(out)
}

/// A `client_handshake_v3` failure, tagged with the
/// `HandshakeFailureClass` the caller should report to `ReputationStore`.
///
/// `Display` renders identically to the plain-`String` messages this type
/// replaces, so existing `format!("...: {}", e)` call sites are unaffected.
#[derive(Debug)]
pub struct V3HandshakeError {
    pub class: crate::reputation::HandshakeFailureClass,
    /// The relay answered, but under different transcript inputs: the one
    /// failure that may be retried against the previous period (ADR 0050).
    pub auth_tag_mismatch: bool,
    pub message: String,
}

impl std::fmt::Display for V3HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn transient_err(message: String) -> V3HandshakeError {
    V3HandshakeError {
        class: crate::reputation::HandshakeFailureClass::Transient,
        auth_tag_mismatch: false,
        message,
    }
}

/// `client_complete` refused the relay's answer.
pub(crate) fn completion_err(e: HandshakeError, message: String) -> V3HandshakeError {
    V3HandshakeError {
        class: crate::reputation::HandshakeFailureClass::of(&e),
        auth_tag_mismatch: e == HandshakeError::AuthTagMismatch,
        message,
    }
}

/// [`client_handshake_v3`] over an already-established [`GuardLink`], so the
/// same CREATE/CREATED exchange runs unchanged whether the Guard leg is raw
/// UDP or a real TLS 1.3 stream.
///
/// The UDP entry point above is a thin wrapper around this; there is one
/// handshake state machine, one RETRY rule and one set of verification steps
/// regardless of transport. A transport can only change how a cell is
/// carried, never whether it is checked — the `#[allow]`ed argument count is
/// the same protocol input list, minus the socket and peer address the link
/// now owns.
///
/// [`GuardLink`]: crate::guard_link::GuardLink
#[allow(clippy::too_many_arguments)] // see `client_handshake_v3`
pub async fn client_handshake_v3_over(
    link: &mut crate::guard_link::GuardLink<'_>,
    hop_index: u8,
    cid: [u8; 8],
    epoch: u16,
    network_id: u32,
    relay_fingerprint: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    consensus_hash: &[u8; 32],
    timeout: Duration,
) -> Result<V3SessionKeys, V3HandshakeError> {
    let hop_addr = link.peer_label();
    // 1–4. Send CREATE and await CREATED. A relay under load may answer
    // with RETRY (spec/handshake.md §8): the client then sends one more
    // CREATE carrying the cookie, with FRESH ephemeral keys (§3 forbids
    // reusing them across CREATE messages). At most one retry.
    let mut retry_cookie = [0u8; 16];
    let mut attempts = 0u8;
    let mut recv_buf = [0u8; 65536];
    let (pending, len) = 'attempt: loop {
        attempts += 1;
        let (mut create_payload, pending) = client_initiate(
            network_id,
            PROTOCOL_VERSION_ZP3,
            SUITE_ZP3_A,
            SUPPORTED_CAPS,
            hop_index,
            epoch,
        );
        create_payload.retry_cookie = retry_cookie;
        let payload_bytes = serialize(&HandshakeMessage::Create(create_payload));
        let cell = WireCell {
            transport: TransportHeader {
                version: PROTOCOL_VERSION,
                packet_type: WirePacketType::Create,
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: RoutingHeader {
                cid,
                sequence: hop_index as u64,
                epoch,
                reserved: [0u8; 6],
            },
            payload: payload_bytes,
        };
        link.send_cell(&cell.serialize())
            .await
            .map_err(|e| transient_err(format!("V3 handshake send to {}: {}", hop_addr, e)))?;

        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(transient_err(format!(
                    "V3 handshake timeout with {}",
                    hop_addr
                )));
            }
            // The link already drops anything not from this hop (UDP) or
            // authenticates the peer wholesale (TLS) — see `GuardLink`.
            let n = match link.recv_cell(&mut recv_buf, deadline).await {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return Err(transient_err(format!(
                        "V3 handshake timeout with {}",
                        hop_addr
                    )))
                }
                Err(e) => {
                    return Err(transient_err(format!(
                        "V3 handshake recv from {}: {}",
                        hop_addr, e
                    )))
                }
            };
            // Only well-formed cells for our CID.
            if n != CELL_TOTAL_LEN
                || recv_buf[0] != PROTOCOL_VERSION
                || recv_buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + 8] != cid[..]
            {
                continue;
            }
            if recv_buf[1] == WirePacketType::Created.as_u8() {
                break 'attempt (pending, n);
            }
            if recv_buf[1] == WirePacketType::Retry.as_u8() && attempts == 1 {
                if let Ok(c) = WireCell::parse(&recv_buf[..n]) {
                    if let Ok(HandshakeMessage::Retry(r)) = parse(&c.payload) {
                        if r.cookie != [0u8; 16] {
                            retry_cookie = r.cookie;
                            continue 'attempt;
                        }
                    }
                }
            }
        }
    };

    // 5. Parse WireCell
    let resp_cell = WireCell::parse(&recv_buf[..len]).map_err(|e| {
        transient_err(format!(
            "V3 WireCell parse error from {}: {:?}",
            hop_addr, e
        ))
    })?;

    if resp_cell.transport.packet_type != WirePacketType::Created {
        return Err(transient_err(format!(
            "V3 handshake expected WirePacketType::Created (0x81), got 0x{:02x} from {}",
            resp_cell.transport.packet_type.as_u8(),
            hop_addr
        )));
    }

    // 6. Parse HandshakeMessage::Created
    let created_payload = match parse(&resp_cell.payload) {
        Ok(HandshakeMessage::Created(p)) => p,
        Ok(other) => {
            return Err(transient_err(format!(
                "V3 handshake expected HandshakeMessage::Created, got {:?}",
                other
            )));
        }
        Err(e) => {
            return Err(transient_err(format!(
                "V3 HandshakeCodec parse error: {:?}",
                e
            )));
        }
    };

    // 7. Complete handshake: verify echo, caps, auth tag, and derive V3SessionKeys
    let session_keys = client_complete(
        pending,
        &created_payload,
        relay_fingerprint,
        relay_static_x25519_pk,
        relay_static_mlkem_ek,
        consensus_hash,
    )
    .map_err(|e| {
        let message = format!(
            "V3 handshake client_complete failed with {}: {:?}",
            hop_addr, e
        );
        completion_err(e, message)
    })?;

    Ok(session_keys)
}

/// Process an incoming V3 CREATE WireCell on the relay side and return the response WireCell and session keys.
pub fn relay_handle_v3_create(
    cell: &WireCell,
    relay_static_x25519_sk: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    relay_fingerprint: &[u8; 32],
    network_id: u32,
    consensus_hash: &[u8; 32],
) -> Result<(WireCell, V3SessionKeys), HandshakeError> {
    if cell.transport.version != PROTOCOL_VERSION {
        return Err(HandshakeError::EchoMismatch);
    }
    if cell.transport.packet_type != WirePacketType::Create {
        return Err(HandshakeError::EchoMismatch);
    }

    // Parse CREATE payload
    let create_payload = match parse(&cell.payload) {
        Ok(HandshakeMessage::Create(p)) => p,
        _ => return Err(HandshakeError::EchoMismatch),
    };

    let hop_index = (cell.routing.sequence & 0xFF) as u8;
    let epoch = cell.routing.epoch;

    let (created_payload, session_keys) = relay_process_create(
        &create_payload,
        relay_static_x25519_sk,
        relay_static_x25519_pk,
        relay_static_mlkem_ek,
        relay_fingerprint,
        network_id,
        consensus_hash,
        hop_index,
        epoch,
    )?;

    let resp_payload = serialize(&HandshakeMessage::Created(created_payload));

    let resp_cell = WireCell {
        transport: TransportHeader {
            version: PROTOCOL_VERSION,
            packet_type: WirePacketType::Created,
            flags: 0,
            reserved: 0,
            header_mac: [0u8; 8],
        },
        routing: RoutingHeader {
            cid: cell.routing.cid,
            sequence: cell.routing.sequence,
            epoch: cell.routing.epoch,
            reserved: [0u8; 6],
        },
        payload: resp_payload,
    };

    Ok((resp_cell, session_keys))
}

#[cfg(any(test, feature = "internals"))]
/// Extract V3 cryptographic public parameters from a directory HopInfo.
/// Returns (relay_static_x25519_pk, relay_static_mlkem_ek, relay_fingerprint).
pub fn extract_hop_v3_keys(hop: &crate::directory::HopInfo) -> ([u8; 32], [u8; 1184], [u8; 32]) {
    // 1. Static X25519 public key
    let mut static_x25519 = [0u8; 32];
    if !hop.x25519_pk.is_empty() {
        if let Ok(bytes) = hex::decode(&hop.x25519_pk) {
            if bytes.len() == 32 {
                static_x25519.copy_from_slice(&bytes);
            }
        }
    }
    if static_x25519 == [0u8; 32] && !hop.public_key.is_empty() {
        if let Ok(bytes) = hex::decode(&hop.public_key) {
            if bytes.len() == 32 {
                static_x25519.copy_from_slice(&bytes);
            }
        }
    }

    // 2. Static ML-KEM-768 encapsulation key
    let mut static_mlkem = [0u8; 1184];
    if !hop.ml_kem_768.is_empty() {
        if let Ok(bytes) = hex::decode(&hop.ml_kem_768) {
            if bytes.len() == 1184 {
                static_mlkem.copy_from_slice(&bytes);
            }
        }
    }

    // 3. Relay fingerprint
    let mut fingerprint = [0u8; 32];
    if !hop.fingerprint.is_empty() {
        let hex_str = if hop.fingerprint.starts_with("b2:") {
            &hop.fingerprint[3..]
        } else {
            &hop.fingerprint
        };
        if let Ok(bytes) = hex::decode(hex_str) {
            if bytes.len() == 32 {
                fingerprint.copy_from_slice(&bytes);
            }
        }
    }
    if fingerprint == [0u8; 32] && !hop.ed25519_pk.is_empty() {
        fingerprint = derive_relay_fingerprint(&hop.ed25519_pk, &static_x25519);
    }

    (static_x25519, static_mlkem, fingerprint)
}

#[cfg(any(test, feature = "internals"))]
/// Perform a V3 CREATE / CREATED handshake from the client side over a UDP socket.
///
/// Sends a 1320-byte `WireCell` containing a `CreatePayload`, waits for a 1320-byte
/// `WireCell` containing a `CreatedPayload`, verifies the transcript and auth tag,
/// and derives the 9 `V3SessionKeys`.
///
/// Under spec §9.7 and migration requirements:
/// Any failure (timeout, network error, echo mismatch, capability violation,
/// decapsulation failure, auth tag mismatch) returns an `Err(V3HandshakeError)` and
/// NEVER performs an automatic downgrade to V2. The error's `class` distinguishes
/// transport/IO/malformed-wire failures (externally inducible, not proof of
/// malicious behavior) from cryptographic verification failures (relay static
/// keys come from the verified consensus, never the wire, so these cannot occur
/// from ordinary network loss) — see
/// `docs/migration/V3_HANDSHAKE_FAILURE_REPUTATION_POLICY_DECISION.md`.
#[allow(clippy::too_many_arguments)] // each param is a distinct handshake-runtime input; restructuring the protocol hot path is out of scope for a lint-only pass
pub async fn client_handshake_v3(
    socket: &UdpSocket,
    hop_addr: SocketAddr,
    hop_index: u8,
    cid: [u8; 8],
    epoch: u16,
    network_id: u32,
    relay_fingerprint: &[u8; 32],
    relay_static_x25519_pk: &[u8; 32],
    relay_static_mlkem_ek: &[u8; 1184],
    consensus_hash: &[u8; 32],
    timeout: Duration,
) -> Result<V3SessionKeys, V3HandshakeError> {
    let mut link = crate::guard_link::GuardLink::Udp {
        socket,
        peer: hop_addr,
    };
    client_handshake_v3_over(
        &mut link,
        hop_index,
        cid,
        epoch,
        network_id,
        relay_fingerprint,
        relay_static_x25519_pk,
        relay_static_mlkem_ek,
        consensus_hash,
        timeout,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake_codec::CELL_PAYLOAD_LEN;

    #[test]
    fn test_derive_link_hdr_key_symmetric() {
        let (a_pk, a_sk) = crate::crypto::generate_keypair();
        let (b_pk, b_sk) = crate::crypto::generate_keypair();
        let fp_a = [0x11u8; 32];
        let fp_b = [0x22u8; 32];

        let from_a = derive_link_hdr_key(&a_sk, &b_pk, &fp_a, &fp_b).expect("a side");
        let from_b = derive_link_hdr_key(&b_sk, &a_pk, &fp_b, &fp_a).expect("b side");
        assert_eq!(
            from_a, from_b,
            "both adjacent relays must derive the identical link key"
        );
    }

    #[test]
    fn test_derive_link_hdr_key_differs_per_pair() {
        let (_a_pk, a_sk) = crate::crypto::generate_keypair();
        let (b_pk, _b_sk) = crate::crypto::generate_keypair();
        let (c_pk, _c_sk) = crate::crypto::generate_keypair();
        let fp_a = [0x11u8; 32];
        let fp_b = [0x22u8; 32];
        let fp_c = [0x33u8; 32];

        let key_ab = derive_link_hdr_key(&a_sk, &b_pk, &fp_a, &fp_b).unwrap();
        let key_ac = derive_link_hdr_key(&a_sk, &c_pk, &fp_a, &fp_c).unwrap();
        assert_ne!(
            key_ab, key_ac,
            "different peers must yield different link keys"
        );
    }

    #[test]
    fn test_derive_link_hdr_key_rejects_low_order_point() {
        let (_pk, sk) = crate::crypto::generate_keypair();
        let fp_a = [0x11u8; 32];
        let fp_b = [0x22u8; 32];
        assert_eq!(derive_link_hdr_key(&sk, &[0u8; 32], &fp_a, &fp_b), None);
    }

    #[tokio::test]
    async fn test_v3_handshake_runtime_roundtrip() {
        // Setup Relay Keys
        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_pq = crate::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_pq.ek.as_slice().try_into().unwrap();
        let relay_fingerprint = [0x55u8; 32];
        let consensus_hash = [0xAAu8; 32];
        let network_id = 1u32;
        let epoch = 7u16;
        let hop_index = 0u8;
        let cid = [1, 2, 3, 4, 5, 6, 7, 8];

        // Relay UDP socket
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();

        // Client UDP socket
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Relay loop task
        let relay_sk_clone = relay_sk;
        let relay_pk_clone = relay_pk;
        let relay_mlkem_clone = relay_mlkem_ek;
        let relay_fp_clone = relay_fingerprint;
        let c_hash_clone = consensus_hash;

        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, CELL_TOTAL_LEN);

            let cell = WireCell::parse(&buf[..n]).unwrap();
            assert_eq!(cell.transport.version, PROTOCOL_VERSION);
            assert_eq!(cell.transport.packet_type, WirePacketType::Create);

            let (resp_cell, relay_keys) = relay_handle_v3_create(
                &cell,
                &relay_sk_clone,
                &relay_pk_clone,
                &relay_mlkem_clone,
                &relay_fp_clone,
                network_id,
                &c_hash_clone,
            )
            .unwrap();

            let resp_bytes = resp_cell.serialize();
            relay_sock.send_to(&resp_bytes, from).await.unwrap();
            relay_keys
        });

        // Client performs handshake
        let client_keys = client_handshake_v3(
            &client_sock,
            relay_addr,
            hop_index,
            cid,
            epoch,
            network_id,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &consensus_hash,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        let relay_keys = relay_task.await.unwrap();

        // Verify identical session keys across all 9 derived keys
        assert_eq!(client_keys, relay_keys);
        assert_eq!(client_keys.fwd, relay_keys.fwd);
        assert_eq!(client_keys.bwd, relay_keys.bwd);
        assert_eq!(client_keys.hdr, relay_keys.hdr);
        assert_eq!(client_keys.replay, relay_keys.replay);
        assert_eq!(client_keys.keepalive, relay_keys.keepalive);
        assert_eq!(client_keys.e2e, relay_keys.e2e);
        assert_eq!(client_keys.pad, relay_keys.pad);
        assert_eq!(client_keys.r#loop, relay_keys.r#loop);
        assert_eq!(client_keys.ratchet, relay_keys.ratchet);
    }

    /// The same CREATE/CREATED exchange over a real TLS 1.3 Guard leg, end
    /// to end: a real `GuardTlsListener`, the real `run_tls_udp_bridge` the
    /// Guard runs, a real relay UDP socket behind it, and a real
    /// `connect_tls_guard` on the client. Nothing here is mocked except the
    /// relay's own consensus inputs, which the UDP sibling test above mocks
    /// identically.
    ///
    /// What this pins is the claim the `GuardLink` refactor rests on: the
    /// transport changes, and the derived session keys do not.
    #[tokio::test]
    async fn test_v3_handshake_over_tls_matches_the_udp_path() {
        // `main()` installs this once per process; a test binary has no
        // `main()` of ours, so install it here and tolerate another test in
        // the same binary having got there first.
        let _ = rustls::crypto::ring::default_provider().install_default();

        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_pq = crate::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_pq.ek.as_slice().try_into().unwrap();
        let relay_fingerprint = [0x55u8; 32];
        let consensus_hash = [0xAAu8; 32];
        let network_id = 1u32;
        let epoch = 7u16;
        let hop_index = 0u8;
        let cid = [8, 7, 6, 5, 4, 3, 2, 1];

        // The relay's ordinary UDP port — the TLS bridge feeds this exactly
        // as a UDP client would.
        let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, from) = relay_sock.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, CELL_TOTAL_LEN, "the bridge must deliver a whole cell");
            let cell = WireCell::parse(&buf[..n]).unwrap();
            assert_eq!(cell.transport.packet_type, WirePacketType::Create);
            let (resp_cell, relay_keys) = relay_handle_v3_create(
                &cell,
                &relay_sk,
                &relay_pk,
                &relay_mlkem_ek,
                &relay_fingerprint,
                network_id,
                &consensus_hash,
            )
            .unwrap();
            relay_sock
                .send_to(&resp_cell.serialize(), from)
                .await
                .unwrap();
            relay_keys
        });

        // The Guard's real TLS listener, bridged to that UDP port.
        let (cert_der, key_der) = crate::tls_transport::generate_or_load_node_tls_cert(0);
        let listener =
            crate::tls_transport::GuardTlsListener::bind("127.0.0.1:0", cert_der.clone(), key_der)
                .await
                .expect("bind guard TLS listener");
        let tls_addr = listener.local_addr().expect("listener addr");
        tokio::spawn(async move {
            if let Some(session) = listener.accept().await.unwrap().handshake().await {
                crate::tls_transport::run_tls_udp_bridge(session, relay_addr).await;
            }
        });

        // Client side: a real TLS session, driven through GuardLink::Tls.
        let stream = crate::tls_transport::connect_tls_guard(tls_addr, cert_der)
            .await
            .expect("client TLS connect");
        let (mut read, mut write) = tokio::io::split(stream);
        let mut link = crate::guard_link::GuardLink::Tls {
            read: &mut read,
            write: &mut write,
        };

        let client_keys = client_handshake_v3_over(
            &mut link,
            hop_index,
            cid,
            epoch,
            network_id,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &consensus_hash,
            Duration::from_secs(10),
        )
        .await
        .expect("V3 handshake over TLS");

        let relay_keys = relay_task.await.unwrap();
        assert_eq!(
            client_keys, relay_keys,
            "all nine derived keys must match — the transport must not touch the key schedule"
        );
    }

    #[test]
    fn test_relay_handle_v3_create_invalid_cell_version() {
        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_mlkem_ek = [0u8; 1184];
        let relay_fingerprint = [0u8; 32];
        let consensus_hash = [0u8; 32];

        let cell = WireCell {
            transport: TransportHeader {
                version: 0x20, // invalid version (not 0x30)
                packet_type: WirePacketType::Create,
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: RoutingHeader {
                cid: [0u8; 8],
                sequence: 0,
                epoch: 1,
                reserved: [0u8; 6],
            },
            payload: [0u8; CELL_PAYLOAD_LEN],
        };

        let res = relay_handle_v3_create(
            &cell,
            &relay_sk,
            &relay_pk,
            &relay_mlkem_ek,
            &relay_fingerprint,
            1,
            &consensus_hash,
        );
        assert!(res.is_err());
    }

    #[test]
    fn test_relay_handle_v3_create_invalid_packet_type() {
        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_mlkem_ek = [0u8; 1184];
        let relay_fingerprint = [0u8; 32];
        let consensus_hash = [0u8; 32];

        let cell = WireCell {
            transport: TransportHeader {
                version: PROTOCOL_VERSION,
                packet_type: WirePacketType::Data, // invalid for handshake (relay_handle_v3_create requires Create)
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: RoutingHeader {
                cid: [0u8; 8],
                sequence: 0,
                epoch: 1,
                reserved: [0u8; 6],
            },
            payload: [0u8; CELL_PAYLOAD_LEN],
        };

        let res = relay_handle_v3_create(
            &cell,
            &relay_sk,
            &relay_pk,
            &relay_mlkem_ek,
            &relay_fingerprint,
            1,
            &consensus_hash,
        );
        assert!(res.is_err());
    }

    #[test]
    fn test_v3_handshake_transcript_mismatch_fails() {
        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_pq = crate::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_pq.ek.as_slice().try_into().unwrap();
        let relay_fingerprint = [0x55u8; 32];
        let consensus_hash = [0xAAu8; 32];
        let network_id = 1u32;
        let epoch = 7u16;
        let hop_index = 0u8;

        let (create_payload, pending) = client_initiate(
            network_id,
            PROTOCOL_VERSION_ZP3,
            SUITE_ZP3_A,
            SUPPORTED_CAPS,
            hop_index,
            epoch,
        );

        let cell = WireCell {
            transport: TransportHeader {
                version: PROTOCOL_VERSION,
                packet_type: WirePacketType::Create,
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: RoutingHeader {
                cid: [0u8; 8],
                sequence: hop_index as u64,
                epoch,
                reserved: [0u8; 6],
            },
            payload: serialize(&HandshakeMessage::Create(create_payload)),
        };

        // Relay processes with consensus_hash = 0xAA
        let (resp_cell, _relay_keys) = relay_handle_v3_create(
            &cell,
            &relay_sk,
            &relay_pk,
            &relay_mlkem_ek,
            &relay_fingerprint,
            network_id,
            &consensus_hash,
        )
        .unwrap();

        let created_payload = match parse(&resp_cell.payload).unwrap() {
            HandshakeMessage::Created(p) => p,
            _ => panic!("expected created"),
        };

        // Client completes with a mismatched consensus_hash = 0xBB
        let bad_consensus_hash = [0xBBu8; 32];
        let res = client_complete(
            pending,
            &created_payload,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &bad_consensus_hash,
        );

        // Must fail with AuthTagMismatch — never establish session with forged/mismatched TH.
        assert!(matches!(res.err(), Some(HandshakeError::AuthTagMismatch)));
    }

    #[tokio::test]
    async fn test_v3_network_handshake_roundtrip() {
        let relay_sock =
            std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();

        let client_sock =
            std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());

        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_kp = crate::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_kp.ek.try_into().unwrap();
        let relay_ed25519 = hex::encode([0x33u8; 32]);
        let relay_fingerprint = derive_relay_fingerprint(&relay_ed25519, &relay_pk);

        let network_id = 1u32;
        let consensus_hash = [0x55u8; 32];
        let cid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        let relay_sock_clone = relay_sock.clone();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 65536];
            let (n, from) = relay_sock_clone.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, crate::wire_cell::CELL_TOTAL_LEN);
            let cell = WireCell::parse(&buf[..n]).unwrap();
            assert_eq!(cell.transport.packet_type, WirePacketType::Create);

            let (resp_cell, relay_keys) = relay_handle_v3_create(
                &cell,
                &relay_sk,
                &relay_pk,
                &relay_mlkem_ek,
                &relay_fingerprint,
                network_id,
                &consensus_hash,
            )
            .unwrap();

            let resp_bytes = resp_cell.serialize();
            relay_sock_clone.send_to(&resp_bytes, from).await.unwrap();
            relay_keys
        });

        let client_keys = client_handshake_v3(
            &client_sock,
            relay_addr,
            0,
            cid,
            0,
            network_id,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &consensus_hash,
            std::time::Duration::from_secs(5),
        )
        .await
        .unwrap();

        let relay_keys = relay_task.await.unwrap();
        assert_eq!(client_keys, relay_keys);
    }
}

#[cfg(test)]
mod strict_hop_key_tests {
    use super::*;

    fn hop() -> crate::directory::HopInfo {
        crate::directory::HopInfo {
            address: "1.1.0.1:9001".parse().unwrap(),
            public_key: hex::encode([7u8; 32]),
            node_type: "guard".into(),
            ed25519_pk: hex::encode([8u8; 32]),
            ml_dsa65_pk: String::new(),
            x25519_pk: hex::encode([1u8; 32]),
            ml_kem_768: hex::encode(vec![2u8; 1184]),
            fingerprint: format!("b2:{}", hex::encode([3u8; 32])),
        }
    }

    #[test]
    fn full_consensus_record_is_accepted_verbatim() {
        let (x, k, fp) = extract_hop_v3_keys_strict(&hop()).unwrap();
        assert_eq!(x, [1u8; 32]);
        assert_eq!(k, [2u8; 1184]);
        assert_eq!(fp, [3u8; 32]);
    }

    #[test]
    fn legacy_public_key_is_never_used_as_the_static_x25519_key() {
        let mut h = hop();
        h.x25519_pk.clear();
        assert_eq!(
            extract_hop_v3_keys_strict(&h),
            Err(HopKeyError::StaticX25519)
        );
    }

    #[test]
    fn missing_or_short_mlkem_key_fails() {
        let mut h = hop();
        h.ml_kem_768 = hex::encode(vec![2u8; 1183]);
        assert_eq!(extract_hop_v3_keys_strict(&h), Err(HopKeyError::MlKem768));
    }

    #[test]
    fn fingerprint_is_never_derived_locally() {
        let mut h = hop();
        h.fingerprint.clear();
        assert_eq!(
            extract_hop_v3_keys_strict(&h),
            Err(HopKeyError::Fingerprint)
        );
        h.fingerprint = hex::encode([3u8; 32]); // no b2: prefix
        assert_eq!(
            extract_hop_v3_keys_strict(&h),
            Err(HopKeyError::Fingerprint)
        );
    }
}

#[cfg(test)]
mod retry_handshake_tests {
    use super::*;

    /// P2-6: a loaded relay answers the first CREATE with RETRY; the client
    /// re-sends CREATE with the cookie and FRESH ephemeral keys; the relay
    /// verifies the cookie before any KEM work and completes the handshake.
    #[tokio::test]
    async fn client_completes_after_one_retry_with_fresh_ephemerals() {
        let relay_sock =
            std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_addr = relay_sock.local_addr().unwrap();
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let (relay_pk, relay_sk) = crate::crypto::generate_keypair();
        let relay_kp = crate::crypto::pq_generate_keypair();
        let relay_mlkem_ek: [u8; 1184] = relay_kp.ek.try_into().unwrap();
        let relay_fingerprint = [0x44u8; 32];
        let consensus_hash = [0x55u8; 32];
        let cid = [9u8; 8];

        let rs = relay_sock.clone();
        let relay = tokio::spawn(async move {
            let now = 1_800_000_000u64;
            let mut keys = crate::retry::RetryCookieKeys::new(now);
            let mut buf = [0u8; 65536];

            // First CREATE: no cookie -> RETRY.
            let (n, from) = rs.recv_from(&mut buf).await.unwrap();
            let first = WireCell::parse(&buf[..n]).unwrap();
            assert_eq!(&first.payload[1225..1241], &[0u8; 16]);
            let cookie = keys.issue(from, now).unwrap();
            rs.send_to(
                &crate::retry::build_retry_cell(cid, cookie).serialize(),
                from,
            )
            .await
            .unwrap();

            // Second CREATE: cookie echoed, ephemerals fresh.
            let (n, from2) = rs.recv_from(&mut buf).await.unwrap();
            let second = WireCell::parse(&buf[..n]).unwrap();
            let mut echoed = [0u8; 16];
            echoed.copy_from_slice(&second.payload[1225..1241]);
            assert_eq!(echoed, cookie);
            assert!(keys.verify(from2, &echoed, now));
            assert_ne!(
                &first.payload[9..41],
                &second.payload[9..41],
                "client X25519 ephemeral must be fresh on the retried CREATE"
            );
            let (resp, relay_keys) = relay_handle_v3_create(
                &second,
                &relay_sk,
                &relay_pk,
                &relay_mlkem_ek,
                &relay_fingerprint,
                1,
                &consensus_hash,
            )
            .unwrap();
            rs.send_to(&resp.serialize(), from2).await.unwrap();
            relay_keys
        });

        let client_keys = client_handshake_v3(
            &client_sock,
            relay_addr,
            0,
            cid,
            0,
            1,
            &relay_fingerprint,
            &relay_pk,
            &relay_mlkem_ek,
            &consensus_hash,
            std::time::Duration::from_secs(5),
        )
        .await
        .expect("handshake completes after one RETRY");
        assert_eq!(client_keys, relay.await.unwrap());
    }

    /// A second RETRY is ignored: the client retries at most once, then
    /// times out (fail closed) instead of looping.
    #[tokio::test]
    async fn client_does_not_retry_twice() {
        let relay_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_sock.local_addr().unwrap();
        let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cid = [3u8; 8];
        let relay = tokio::spawn(async move {
            let mut buf = [0u8; 65536];
            let mut creates = 0;
            while let Ok(Ok((_, from))) = tokio::time::timeout(
                std::time::Duration::from_millis(900),
                relay_sock.recv_from(&mut buf),
            )
            .await
            {
                creates += 1;
                let _ = relay_sock
                    .send_to(
                        &crate::retry::build_retry_cell(cid, [7u8; 16]).serialize(),
                        from,
                    )
                    .await;
            }
            creates
        });
        let (pk, _) = crate::crypto::generate_keypair();
        let res = client_handshake_v3(
            &client_sock,
            relay_addr,
            0,
            cid,
            0,
            1,
            &[1u8; 32],
            &pk,
            &[2u8; 1184],
            &[3u8; 32],
            std::time::Duration::from_millis(300),
        )
        .await;
        assert!(res.is_err());
        assert_eq!(relay.await.unwrap(), 2, "exactly one retried CREATE");
    }
}
