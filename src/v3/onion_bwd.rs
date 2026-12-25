//! Backward onion layer — architecture §9.3.
//!
//! Exit seals with XChaCha20-Poly1305; each hop applies a length-preserving
//! ChaCha20 XOR layer under nonce `N(i)`. Client peels every XOR layer, then
//! opens the AEAD. Intermediate return layers are malleable by design; the
//! exit AEAD is the integrity boundary.
//!
//! ## Cell payload layout (1280 B) after all ChaCha20 layers peeled
//!
//! ```text
//!  offset  size  field
//!       0    24  nonce192     CSPRNG, carried in the cell (§9.3)
//!      24  1256  aead_ct      XChaCha20-Poly1305 ciphertext (pt ‖ tag16)
//! ```
//!
//! ## AEAD plaintext (1240 B) = `ip_packet ‖ redundancy`
//!
//! ```text
//!  offset           size  field
//!       0              n  ip_packet     n = inner_len ≤ 1220 (inner MTU)
//!       n       1224−n    zero padding
//!    1224             16  redundancy header (inner_len, flags, segment_id, check=0)
//! ```
//!
//! `check` is zero on seal — integrity is the AEAD tag. The trailing header
//! carries `inner_len` / `flags` / `segment_id` for §10.3 return segmentation.
//!
//! ## Hop nonce
//!
//! `N(i) = u8(0x01) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence)` (12 B),
//! identical encoding to §9.2's Adiantum tweak with `direction = BACKWARD`.

use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    Key, XChaCha20Poly1305, XNonce,
};
use subtle::ConstantTimeEq;

use crate::handshake_codec::CELL_PAYLOAD_LEN;
use crate::onion_fwd::{
    build_tweak, parse_header, serialize_header, RedundancyHeader, DIRECTION_BACKWARD,
    REDUNDANCY_HEADER_LEN, TWEAK_LEN,
};

/// 192-bit CSPRNG nonce carried in the cell (§9.3).
pub const EXIT_NONCE_LEN: usize = 24;
/// XChaCha20-Poly1305 authentication tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// AEAD plaintext length: 1280 − 24 − 16 = 1240.
pub const AEAD_PT_LEN: usize = CELL_PAYLOAD_LEN - EXIT_NONCE_LEN - AEAD_TAG_LEN;
/// Bytes available for IP packet + zero pad before the trailing redundancy header.
pub const IP_AREA_LEN: usize = AEAD_PT_LEN - REDUNDANCY_HEADER_LEN; // 1224
/// Architecture §10.1 inner MTU — maximum IP packet the exit may seal.
pub const MAX_BWD_IP_LEN: usize = 1220;

#[derive(Debug, PartialEq)]
pub enum OnionBwdError {
    InvalidPayloadLength {
        got: usize,
        expected: usize,
    },
    IpTooLong {
        got: usize,
        max: usize,
    },
    /// AEAD failure, bad length, non-zero pad, or out-of-bounds inner_len.
    /// Caller MUST silently discard — no error cell, no ICMP, no timing signal.
    OpenFailed,
}

impl core::fmt::Display for OnionBwdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OnionBwdError::InvalidPayloadLength { got, expected } => {
                write!(f, "backward payload length {got} != {expected}")
            }
            OnionBwdError::IpTooLong { got, max } => {
                write!(f, "ip packet length {got} > max {max}")
            }
            OnionBwdError::OpenFailed => f.write_str("backward open failed"),
        }
    }
}

/// Build hop nonce `N(i)` (§9.3) — same bytes as `build_tweak(BACKWARD, ...)`.
pub fn build_hop_nonce(hop_index: u8, epoch: u16, sequence: u64) -> [u8; TWEAK_LEN] {
    build_tweak(DIRECTION_BACKWARD, hop_index, epoch, sequence)
}

/// Apply (or peel) one ChaCha20 XOR layer in place (§9.3).
///
/// Stream-cipher XOR is an involution: the same call encrypts on the return
/// path and decrypts at the client. `buf` MUST be exactly `CELL_PAYLOAD_LEN`.
pub fn apply_layer(
    key: &[u8; 32],
    hop_index: u8,
    epoch: u16,
    sequence: u64,
    buf: &mut [u8],
) -> Result<(), OnionBwdError> {
    if buf.len() != CELL_PAYLOAD_LEN {
        return Err(OnionBwdError::InvalidPayloadLength {
            got: buf.len(),
            expected: CELL_PAYLOAD_LEN,
        });
    }
    let nonce = build_hop_nonce(hop_index, epoch, sequence);
    let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
    cipher.apply_keystream(buf);
    Ok(())
}

/// Exit: seal `ip_packet ‖ redundancy` under `K_e2e`, return the 1280-byte `inner`.
///
/// Does **not** apply any ChaCha20 hop layer — the caller applies `K_bwd[h-1]`
/// (and intermediate hops apply theirs) before the cell goes on the wire.
///
/// `nonce192` MUST be fresh CSPRNG bits; it is written into bytes `[0..24)` of
/// the returned buffer.
pub fn exit_seal(
    k_e2e: &[u8; 32],
    nonce192: &[u8; EXIT_NONCE_LEN],
    ip_packet: &[u8],
    flags: u16,
    segment_id: u32,
) -> Result<[u8; CELL_PAYLOAD_LEN], OnionBwdError> {
    if ip_packet.len() > MAX_BWD_IP_LEN {
        return Err(OnionBwdError::IpTooLong {
            got: ip_packet.len(),
            max: MAX_BWD_IP_LEN,
        });
    }

    let mut pt = [0u8; AEAD_PT_LEN];
    pt[..ip_packet.len()].copy_from_slice(ip_packet);
    let hdr = RedundancyHeader {
        inner_len: ip_packet.len() as u16,
        flags,
        segment_id,
        check: [0u8; 8],
    };
    pt[IP_AREA_LEN..].copy_from_slice(&serialize_header(&hdr));

    let cipher = XChaCha20Poly1305::new(&Key::from(*k_e2e));
    let ct = cipher
        .encrypt(&XNonce::from(*nonce192), pt.as_ref())
        .map_err(|_| OnionBwdError::OpenFailed)?;

    if ct.len() != AEAD_PT_LEN + AEAD_TAG_LEN {
        return Err(OnionBwdError::OpenFailed);
    }

    let mut out = [0u8; CELL_PAYLOAD_LEN];
    out[..EXIT_NONCE_LEN].copy_from_slice(nonce192);
    out[EXIT_NONCE_LEN..].copy_from_slice(&ct);
    Ok(out)
}

/// Client (after peeling all ChaCha20 layers): open the exit AEAD.
///
/// Returns `(header, ip_packet_bytes)`. Verification order:
///   1. `buf.len() == 1280`
///   2. AEAD decrypt succeeds
///   3. trailing redundancy header parses
///   4. `inner_len ≤ MAX_BWD_IP_LEN`
///   5. padding `[inner_len..IP_AREA_LEN)` is all zero (constant-time)
///
/// Any failure → `OpenFailed`. Caller MUST silently discard.
///
/// Bound every slice against `buf.len()` / `AEAD_PT_LEN` before indexing —
/// a malicious exit must not be able to panic the client via `inner_len`.
pub fn exit_open(
    k_e2e: &[u8; 32],
    buf: &[u8],
) -> Result<(RedundancyHeader, Vec<u8>), OnionBwdError> {
    if buf.len() != CELL_PAYLOAD_LEN {
        return Err(OnionBwdError::InvalidPayloadLength {
            got: buf.len(),
            expected: CELL_PAYLOAD_LEN,
        });
    }

    let nonce: [u8; EXIT_NONCE_LEN] = match buf[..EXIT_NONCE_LEN].try_into() {
        Ok(n) => n,
        Err(_) => return Err(OnionBwdError::OpenFailed),
    };
    let ct = &buf[EXIT_NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new(&Key::from(*k_e2e));
    let pt = cipher
        .decrypt(&XNonce::from(nonce), ct)
        .map_err(|_| OnionBwdError::OpenFailed)?;

    if pt.len() != AEAD_PT_LEN {
        return Err(OnionBwdError::OpenFailed);
    }

    // Trailing redundancy header — bounds checked via fixed AEAD_PT_LEN.
    let hdr_bytes: [u8; REDUNDANCY_HEADER_LEN] = match pt[IP_AREA_LEN..AEAD_PT_LEN].try_into() {
        Ok(h) => h,
        Err(_) => return Err(OnionBwdError::OpenFailed),
    };
    let hdr = parse_header(&hdr_bytes).map_err(|_| OnionBwdError::OpenFailed)?;

    let inner_len = hdr.inner_len as usize;
    // Absolute caps: never slice past IP_AREA_LEN, and respect inner MTU.
    if inner_len > MAX_BWD_IP_LEN || inner_len > IP_AREA_LEN {
        return Err(OnionBwdError::OpenFailed);
    }

    let padding = &pt[inner_len..IP_AREA_LEN];
    let zero_pad = vec![0u8; padding.len()];
    if padding.ct_eq(zero_pad.as_slice()).unwrap_u8() != 1 {
        return Err(OnionBwdError::OpenFailed);
    }

    Ok((hdr, pt[..inner_len].to_vec()))
}

/// Convenience builder with explicit nonce for test deterministic vectors.
///
/// `flags`/`segment_id` are the §9.4/§10.3 redundancy-header fields — pass
/// `(0, 0)` for an unsegmented reply (every pre-Runtime-4 caller's
/// behavior, preserved exactly) or `(FLAG_SEGMENT_CONTINUES, n)` /
/// `(0, n)` (last segment) when the general TCP/UDP return path (Runtime-4)
/// must split a response larger than `MAX_BWD_IP_LEN` across multiple
/// backward cells — the same wire-level mechanism this function always
/// exposed via `exit_seal`'s own parameters, just not previously threaded
/// through by any caller.
#[allow(clippy::too_many_arguments)] // each param is a distinct backward-cell input required by exit_seal; restructuring the data-plane hot path is out of scope for a lint-only pass
pub fn build_exit_return_cell_with_nonce(
    exit_session: &crate::handshake_engine::V3SessionKeys,
    header_mac_key: &[u8; 32],
    exit_hop_index: u8,
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    ip_packet: &[u8],
    nonce192: &[u8; EXIT_NONCE_LEN],
    flags: u16,
    segment_id: u32,
) -> Result<crate::wire_cell::WireCell, OnionBwdError> {
    let mut payload = exit_seal(&exit_session.e2e, nonce192, ip_packet, flags, segment_id)?;
    apply_layer(
        &exit_session.bwd,
        exit_hop_index,
        epoch,
        sequence,
        &mut payload,
    )?;

    let routing = crate::wire_cell::RoutingHeader {
        cid,
        sequence,
        epoch,
        reserved: [0u8; 6],
    };
    let mut transport = crate::wire_cell::TransportHeader {
        version: crate::wire_cell::PROTOCOL_VERSION,
        packet_type: crate::wire_cell::WirePacketType::Data,
        flags: 0,
        reserved: 0,
        header_mac: [0u8; 8],
    };
    transport.header_mac =
        crate::wire_cell::compute_header_mac(header_mac_key, &transport, &routing);

    Ok(crate::wire_cell::WireCell {
        transport,
        routing,
        payload,
    })
}

/// Convenience builder: transforms exit IP packet into a backward 1320-byte WireCell ready for transmission.
pub fn build_exit_return_cell(
    exit_session: &crate::handshake_engine::V3SessionKeys,
    header_mac_key: &[u8; 32],
    exit_hop_index: u8,
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    ip_packet: &[u8],
) -> Result<crate::wire_cell::WireCell, OnionBwdError> {
    build_exit_return_cell_segment(
        exit_session,
        header_mac_key,
        exit_hop_index,
        cid,
        epoch,
        sequence,
        ip_packet,
        0,
        0,
    )
}

/// Runtime-4: same as `build_exit_return_cell`, but exposes the §9.4/§10.3
/// `flags`/`segment_id` redundancy-header fields already defined on the wire
/// instead of hardcoding them to zero. Used by the general TCP/UDP return
/// path when a single response exceeds `MAX_BWD_IP_LEN` and must be split
/// across multiple backward cells. No cryptographic primitive below
/// `exit_seal`/`apply_layer` was touched — this only threads two
/// already-existing parameters through that no caller previously used.
#[allow(clippy::too_many_arguments)] // each param is a distinct backward-cell input required by exit_seal; restructuring the data-plane hot path is out of scope for a lint-only pass
pub fn build_exit_return_cell_segment(
    exit_session: &crate::handshake_engine::V3SessionKeys,
    header_mac_key: &[u8; 32],
    exit_hop_index: u8,
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    ip_packet: &[u8],
    flags: u16,
    segment_id: u32,
) -> Result<crate::wire_cell::WireCell, OnionBwdError> {
    use rand::{rngs::OsRng, RngCore};
    let mut nonce192 = [0u8; EXIT_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce192);
    build_exit_return_cell_with_nonce(
        exit_session,
        header_mac_key,
        exit_hop_index,
        cid,
        epoch,
        sequence,
        ip_packet,
        &nonce192,
        flags,
        segment_id,
    )
}

/// Apply one backward onion layer at a relay hop (Mix2, Mix1, Guard).
pub fn apply_relay_backward_layer(
    relay_session: &crate::handshake_engine::V3SessionKeys,
    hop_index: u8,
    cell: &mut crate::wire_cell::WireCell,
) -> Result<(), OnionBwdError> {
    apply_layer(
        &relay_session.bwd,
        hop_index,
        cell.routing.epoch,
        cell.routing.sequence,
        &mut cell.payload,
    )
}

/// ADR 0028: build the backward cell an extending relay sends toward the
/// client carrying its own `HandshakeMessage::Extended` response.
///
/// Deliberately does **not** call `exit_seal`: the key an EXTENDED lets the
/// client derive is the NEW hop's, which the client does not have yet, and
/// `extended_payload`'s authenticity comes from the handshake's own
/// `auth_tag` (verified by the client's `client_complete`,
/// spec/handshake.md §6-§7), exactly as `CREATED` needs no extra AEAD.
///
/// This function returns the cell **without** any `bwd` layer. The caller —
/// the EXTENDING relay — then applies its own backward layer with
/// `apply_relay_backward_layer`, as does every relay the cell transits on
/// the way to the client (ADR 0047). The extending relay's keys are an
/// established session the client already holds, so there is no reason to
/// leave its layer off; before ADR 0047 the comment here claimed the
/// opposite, conflating the extending relay's keys with the new hop's, and
/// the EXTENDED crossed the extending relay's upstream link as the same
/// bytes the new hop had sent it.
pub fn build_extended_return_cell(
    header_mac_key: &[u8; 32],
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    extended_payload: &[u8; CELL_PAYLOAD_LEN],
) -> crate::wire_cell::WireCell {
    let payload = *extended_payload;

    let routing = crate::wire_cell::RoutingHeader {
        cid,
        sequence,
        epoch,
        reserved: [0u8; 6],
    };
    let mut transport = crate::wire_cell::TransportHeader {
        version: crate::wire_cell::PROTOCOL_VERSION,
        packet_type: crate::wire_cell::WirePacketType::Extended,
        flags: 0,
        reserved: 0,
        header_mac: [0u8; 8],
    };
    transport.header_mac =
        crate::wire_cell::compute_header_mac(header_mac_key, &transport, &routing);

    crate::wire_cell::WireCell {
        transport,
        routing,
        payload,
    }
}

/// ADR 0028 / ADR 0047: client-side counterpart to
/// `build_extended_return_cell` — peels the bwd layer of every ESTABLISHED
/// hop, the extending relay's included (i.e. the same `established_sessions`
/// slice `build_client_extend_payload` used for the matching EXTEND), then
/// returns the raw plaintext bytes for `handshake_codec::parse` to decode
/// as `HandshakeMessage::Extended`. Unlike
/// `client_peel_and_open_return_cell`, this never calls `exit_open` — see
/// `build_extended_return_cell`'s doc comment for why no AEAD step belongs
/// here.
pub fn client_peel_extended_cell(
    established_sessions: &[crate::handshake_engine::V3SessionKeys],
    cell: &crate::wire_cell::WireCell,
) -> Result<[u8; CELL_PAYLOAD_LEN], OnionBwdError> {
    let mut payload = cell.payload;
    for (hop_idx, hop_keys) in established_sessions.iter().enumerate() {
        apply_layer(
            &hop_keys.bwd,
            hop_idx as u8,
            cell.routing.epoch,
            cell.routing.sequence,
            &mut payload,
        )?;
    }
    Ok(payload)
}

/// Client (receives WireCell from Guard): peels all hop layers and opens Exit AEAD.
pub fn client_peel_and_open_return_cell(
    v3_sessions: &[crate::handshake_engine::V3SessionKeys],
    cell: &crate::wire_cell::WireCell,
) -> Result<(RedundancyHeader, Vec<u8>), OnionBwdError> {
    if v3_sessions.is_empty() {
        return Err(OnionBwdError::OpenFailed);
    }
    let mut payload = cell.payload;
    // Peel backward layers in forward order (hop 0 -> hop 1 -> hop 2 -> hop 3)
    for (hop_idx, hop_keys) in v3_sessions.iter().enumerate() {
        apply_layer(
            &hop_keys.bwd,
            hop_idx as u8,
            cell.routing.epoch,
            cell.routing.sequence,
            &mut payload,
        )?;
    }
    let exit_idx = v3_sessions.len() - 1;
    exit_open(&v3_sessions[exit_idx].e2e, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn load_vectors() -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/spec/vectors/onion_bwd.json");
        let raw = std::fs::read_to_string(path).expect("onion_bwd.json missing");
        serde_json::from_str(&raw).expect("onion_bwd.json invalid JSON")
    }

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex")
    }

    fn hex_to_array<const N: usize>(s: &str) -> [u8; N] {
        let v = hex_to_bytes(s);
        v.as_slice().try_into().expect("hex length")
    }

    #[test]
    fn nonce_construction_matches_vectors() {
        let v = load_vectors();
        for case in v["cases"].as_array().unwrap() {
            if case["name"] != "nonce_construction" {
                continue;
            }
            for row in case["vectors"].as_array().unwrap() {
                let hop = row["hop_index"].as_u64().unwrap() as u8;
                let epoch = row["epoch"].as_u64().unwrap() as u16;
                let seq = row["sequence"].as_u64().unwrap();
                let expected = hex_to_array::<12>(row["N"].as_str().unwrap());
                assert_eq!(build_hop_nonce(hop, epoch, seq), expected);
            }
        }
    }

    #[test]
    fn exit_seal_open_roundtrip_matches_vector() {
        let v = load_vectors();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "exit_seal_open_roundtrip_small")
            .unwrap();

        let k_e2e: [u8; 32] = hex_to_array(case["k_e2e"].as_str().unwrap());
        let nonce: [u8; 24] = hex_to_array(case["nonce192"].as_str().unwrap());
        let ip = hex_to_bytes(case["ip_packet"].as_str().unwrap());
        let expected_inner = hex_to_bytes(case["inner"].as_str().unwrap());

        let inner = exit_seal(&k_e2e, &nonce, &ip, 0, 0).unwrap();
        assert_eq!(inner.as_slice(), expected_inner.as_slice());

        let (hdr, got_ip) = exit_open(&k_e2e, &inner).unwrap();
        assert_eq!(got_ip, ip);
        assert_eq!(hdr.inner_len as usize, ip.len());
        assert_eq!(hdr.check, [0u8; 8]);
    }

    #[test]
    fn exit_seal_max_ip_matches_vector() {
        let v = load_vectors();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "exit_seal_max_ip")
            .unwrap();

        let k_e2e: [u8; 32] = hex_to_array(case["k_e2e"].as_str().unwrap());
        let nonce: [u8; 24] = hex_to_array(case["nonce192"].as_str().unwrap());
        let ip = hex_to_bytes(case["ip_packet"].as_str().unwrap());
        assert_eq!(ip.len(), MAX_BWD_IP_LEN);

        let inner = exit_seal(&k_e2e, &nonce, &ip, 0, 1).unwrap();
        assert_eq!(
            inner.as_slice(),
            hex_to_bytes(case["inner"].as_str().unwrap()).as_slice()
        );
        let (hdr, got) = exit_open(&k_e2e, &inner).unwrap();
        assert_eq!(got, ip);
        assert_eq!(hdr.segment_id, 1);
    }

    #[test]
    fn layer_involution_matches_vector() {
        let v = load_vectors();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "layer_involution")
            .unwrap();

        let key: [u8; 32] = hex_to_array(case["k_bwd0"].as_str().unwrap());
        let hop = case["hop_index"].as_u64().unwrap() as u8;
        let epoch = case["epoch"].as_u64().unwrap() as u16;
        let seq = case["sequence"].as_u64().unwrap();
        let before = hex_to_bytes(case["before"].as_str().unwrap());
        let after_one = hex_to_bytes(case["after_one_apply"].as_str().unwrap());

        let mut buf = before.clone();
        apply_layer(&key, hop, epoch, seq, &mut buf).unwrap();
        assert_eq!(buf, after_one);
        apply_layer(&key, hop, epoch, seq, &mut buf).unwrap();
        assert_eq!(buf, before);
    }

    #[test]
    fn three_hop_backward_roundtrip_matches_vector() {
        let v = load_vectors();
        let case = v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "three_hop_backward_roundtrip")
            .unwrap();

        let k_e2e: [u8; 32] = hex_to_array(case["k_e2e"].as_str().unwrap());
        let k_bwd: Vec<[u8; 32]> = case["k_bwd"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| hex_to_array(x.as_str().unwrap()))
            .collect();
        let nonce: [u8; 24] = hex_to_array(case["nonce192"].as_str().unwrap());
        let epoch = case["epoch"].as_u64().unwrap() as u16;
        let seq = case["sequence"].as_u64().unwrap();
        let flags = case["flags"].as_u64().unwrap() as u16;
        let segment_id = case["segment_id"].as_u64().unwrap() as u32;
        let ip = hex_to_bytes(case["ip_packet"].as_str().unwrap());
        let expected_wire = hex_to_bytes(case["wire_after_all_layers"].as_str().unwrap());

        for (h, n) in case["N"].as_array().unwrap().iter().enumerate() {
            assert_eq!(
                build_hop_nonce(h as u8, epoch, seq).as_slice(),
                hex_to_bytes(n.as_str().unwrap()).as_slice()
            );
        }

        let mut buf = exit_seal(&k_e2e, &nonce, &ip, flags, segment_id).unwrap();
        for hop in [2u8, 1, 0] {
            apply_layer(&k_bwd[hop as usize], hop, epoch, seq, &mut buf).unwrap();
        }
        assert_eq!(buf.as_slice(), expected_wire.as_slice());

        // Client peels guard → exit.
        let mut peeled = expected_wire;
        for hop in [0u8, 1, 2] {
            apply_layer(&k_bwd[hop as usize], hop, epoch, seq, &mut peeled).unwrap();
        }
        let (hdr, got) = exit_open(&k_e2e, &peeled).unwrap();
        assert_eq!(got, ip);
        assert_eq!(hdr.flags, flags);
        assert_eq!(hdr.segment_id, segment_id);
    }

    #[test]
    fn exit_seal_rejects_oversized_ip() {
        let k = [0x11u8; 32];
        let nonce = [0x22u8; 24];
        let ip = vec![0u8; MAX_BWD_IP_LEN + 1];
        assert_eq!(
            exit_seal(&k, &nonce, &ip, 0, 0),
            Err(OnionBwdError::IpTooLong {
                got: MAX_BWD_IP_LEN + 1,
                max: MAX_BWD_IP_LEN
            })
        );
    }

    #[test]
    fn exit_open_rejects_wrong_length_without_panic() {
        let k = [0x33u8; 32];
        // Malicious short buffer — must not panic (the DoS class caught previously).
        assert!(matches!(
            exit_open(&k, &[0u8; 64]),
            Err(OnionBwdError::InvalidPayloadLength { .. })
        ));
        assert!(matches!(
            exit_open(&k, &[]),
            Err(OnionBwdError::InvalidPayloadLength { .. })
        ));
    }

    #[test]
    fn exit_open_rejects_tampered_ciphertext() {
        let k = [0x44u8; 32];
        let nonce = [0x55u8; 24];
        let mut inner = exit_seal(&k, &nonce, b"abc", 0, 0).unwrap();
        inner[100] ^= 0xff;
        assert_eq!(exit_open(&k, &inner), Err(OnionBwdError::OpenFailed));
    }

    #[test]
    fn apply_layer_rejects_wrong_length() {
        let k = [0u8; 32];
        let mut buf = [0u8; 16];
        assert!(matches!(
            apply_layer(&k, 0, 0, 0, &mut buf),
            Err(OnionBwdError::InvalidPayloadLength { .. })
        ));
    }

    fn make_test_session(seed: u8) -> crate::handshake_engine::V3SessionKeys {
        crate::handshake_engine::V3SessionKeys {
            fwd: [seed; 32],
            bwd: [seed.wrapping_add(1); 32],
            hdr: [seed.wrapping_add(2); 32],
            e2e: [seed.wrapping_add(3); 32],
            replay: [seed.wrapping_add(4); 32],
            keepalive: [seed.wrapping_add(5); 32],
            pad: [seed.wrapping_add(6); 32],
            r#loop: [seed.wrapping_add(7); 32],
            ratchet: [seed.wrapping_add(8); 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        }
    }

    #[test]
    fn test_four_hop_backward_roundtrip() {
        let guard_keys = make_test_session(0x10);
        let mix1_keys = make_test_session(0x20);
        let mix2_keys = make_test_session(0x30);
        let exit_keys = make_test_session(0x40);
        let sessions = vec![
            guard_keys.clone(),
            mix1_keys.clone(),
            mix2_keys.clone(),
            exit_keys.clone(),
        ];

        let cid = [0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let epoch = 5u16;
        let seq = 42u64;
        let original_ip = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nHello Return";

        // Exit builds 1320-byte WireCell
        let mut cell = build_exit_return_cell(
            &exit_keys,
            &guard_keys.hdr, // or mix2 header key
            3,
            cid,
            epoch,
            seq,
            original_ip,
        )
        .expect("Exit return cell build failed");

        assert_eq!(cell.serialize().len(), crate::wire_cell::CELL_TOTAL_LEN);

        // Mix2 (hop 2) applies backward layer
        apply_relay_backward_layer(&mix2_keys, 2, &mut cell).expect("Mix2 apply layer failed");

        // Mix1 (hop 1) applies backward layer
        apply_relay_backward_layer(&mix1_keys, 1, &mut cell).expect("Mix1 apply layer failed");

        // Guard (hop 0) applies backward layer
        apply_relay_backward_layer(&guard_keys, 0, &mut cell).expect("Guard apply layer failed");

        // Client peels and opens
        let (hdr, recovered_ip) = client_peel_and_open_return_cell(&sessions, &cell)
            .expect("Client peel and open failed");

        assert_eq!(recovered_ip, original_ip);
        assert_eq!(hdr.inner_len as usize, original_ip.len());
        assert_eq!(hdr.flags, 0);
        assert_eq!(hdr.segment_id, 0);
    }

    #[test]
    fn test_four_hop_backward_negative_tampered_payload() {
        let guard_keys = make_test_session(0x10);
        let mix1_keys = make_test_session(0x20);
        let mix2_keys = make_test_session(0x30);
        let exit_keys = make_test_session(0x40);
        let sessions = vec![
            guard_keys.clone(),
            mix1_keys.clone(),
            mix2_keys.clone(),
            exit_keys.clone(),
        ];

        let cid = [1u8; 8];
        let mut cell =
            build_exit_return_cell(&exit_keys, &guard_keys.hdr, 3, cid, 1, 10, b"Secret").unwrap();
        apply_relay_backward_layer(&mix2_keys, 2, &mut cell).unwrap();
        apply_relay_backward_layer(&mix1_keys, 1, &mut cell).unwrap();
        apply_relay_backward_layer(&guard_keys, 0, &mut cell).unwrap();

        // Tamper payload byte
        cell.payload[200] ^= 0x01;

        assert_eq!(
            client_peel_and_open_return_cell(&sessions, &cell),
            Err(OnionBwdError::OpenFailed)
        );
    }

    #[test]
    fn test_four_hop_backward_negative_wrong_sequence() {
        let guard_keys = make_test_session(0x10);
        let mix1_keys = make_test_session(0x20);
        let mix2_keys = make_test_session(0x30);
        let exit_keys = make_test_session(0x40);
        let sessions = vec![
            guard_keys.clone(),
            mix1_keys.clone(),
            mix2_keys.clone(),
            exit_keys.clone(),
        ];

        let cid = [1u8; 8];
        let mut cell =
            build_exit_return_cell(&exit_keys, &guard_keys.hdr, 3, cid, 1, 10, b"Secret").unwrap();
        apply_relay_backward_layer(&mix2_keys, 2, &mut cell).unwrap();
        apply_relay_backward_layer(&mix1_keys, 1, &mut cell).unwrap();
        apply_relay_backward_layer(&guard_keys, 0, &mut cell).unwrap();

        // Wrong sequence in routing header
        cell.routing.sequence = 999;

        assert_eq!(
            client_peel_and_open_return_cell(&sessions, &cell),
            Err(OnionBwdError::OpenFailed)
        );
    }

    #[test]
    fn test_four_hop_backward_negative_wrong_epoch() {
        let guard_keys = make_test_session(0x10);
        let mix1_keys = make_test_session(0x20);
        let mix2_keys = make_test_session(0x30);
        let exit_keys = make_test_session(0x40);
        let sessions = vec![
            guard_keys.clone(),
            mix1_keys.clone(),
            mix2_keys.clone(),
            exit_keys.clone(),
        ];

        let cid = [1u8; 8];
        let mut cell =
            build_exit_return_cell(&exit_keys, &guard_keys.hdr, 3, cid, 1, 10, b"Secret").unwrap();
        apply_relay_backward_layer(&mix2_keys, 2, &mut cell).unwrap();
        apply_relay_backward_layer(&mix1_keys, 1, &mut cell).unwrap();
        apply_relay_backward_layer(&guard_keys, 0, &mut cell).unwrap();

        // Wrong epoch in routing header
        cell.routing.epoch = 99;

        assert_eq!(
            client_peel_and_open_return_cell(&sessions, &cell),
            Err(OnionBwdError::OpenFailed)
        );
    }

    #[test]
    fn test_extend_extended_layering_roundtrip() {
        // 3 already-established hops (Guard, Mix1, Mix2) extending to a 4th
        // (Exit). ADR 0047: the client layers the EXTEND under ALL THREE
        // established hops' fwd keys, the extending relay's (Mix2's) own
        // included, and NOT the Exit's (it has no session yet — that is what
        // this EXTEND establishes). Each of Guard, Mix1 and Mix2 peels its
        // own layer; only then is the EXTEND readable.
        let guard_keys = make_test_session(0x10);
        let mix1_keys = make_test_session(0x20);
        let mix2_keys = make_test_session(0x30); // the extending (terminal) relay
        let established = vec![guard_keys.clone(), mix1_keys.clone(), mix2_keys.clone()];

        let epoch = 3u16;
        let seq = 77u64;
        let mut extend_payload = [0u8; CELL_PAYLOAD_LEN];
        extend_payload[0] = 0x02; // MSG_EXTEND
        extend_payload[100] = 0xAB; // stand-in for real handshake bytes

        let layered = crate::onion_fwd::build_client_extend_payload(
            &established,
            epoch,
            seq,
            &extend_payload,
        );
        assert_ne!(
            layered, extend_payload,
            "layering must change the ciphertext"
        );

        let mut cell = crate::wire_cell::WireCell {
            transport: crate::wire_cell::TransportHeader {
                version: crate::wire_cell::PROTOCOL_VERSION,
                packet_type: crate::wire_cell::WirePacketType::Extend,
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: crate::wire_cell::RoutingHeader {
                cid: [0u8; 8],
                sequence: seq,
                epoch,
                reserved: [0u8; 6],
            },
            payload: layered,
        };
        crate::onion_fwd::peel_forward_layer(&guard_keys, 0, &mut cell).expect("guard peel");
        assert_ne!(
            cell.payload, extend_payload,
            "after the Guard's peel the EXTEND must still be wrapped for Mix1 and Mix2"
        );
        crate::onion_fwd::peel_forward_layer(&mix1_keys, 1, &mut cell).expect("mix1 peel");
        assert_ne!(
            cell.payload, extend_payload,
            "the link INTO the extending relay must not carry the EXTEND in the clear"
        );
        // Mix2 is the extending relay: it peels its own layer, then reads the EXTEND.
        crate::onion_fwd::peel_forward_layer(&mix2_keys, 2, &mut cell).expect("mix2 peel");
        assert_eq!(
            cell.payload, extend_payload,
            "the extending relay must recover the original EXTEND bytes"
        );

        // Mix2 originates EXTENDED and applies its own bwd layer (ADR 0047).
        let mut extended_payload = [0u8; CELL_PAYLOAD_LEN];
        extended_payload[0] = 0x82; // MSG_EXTENDED
        extended_payload[200] = 0xCD;
        let cid = [9u8; 8];
        let mut ret_cell =
            build_extended_return_cell(&guard_keys.hdr, cid, epoch, seq, &extended_payload);
        assert_eq!(
            ret_cell.transport.packet_type,
            crate::wire_cell::WirePacketType::Extended
        );
        apply_relay_backward_layer(&mix2_keys, 2, &mut ret_cell).expect("mix2 bwd layer");
        assert_ne!(
            ret_cell.payload, extended_payload,
            "the EXTENDED must leave the extending relay wrapped"
        );
        // Mix1 and Guard each apply their own bwd layer as it transits back.
        apply_relay_backward_layer(&mix1_keys, 1, &mut ret_cell).expect("mix1 bwd layer");
        apply_relay_backward_layer(&guard_keys, 0, &mut ret_cell).expect("guard bwd layer");

        // The client peels all three established hops' layers.
        let recovered =
            client_peel_extended_cell(&established, &ret_cell).expect("client peel extended");
        assert_eq!(
            recovered, extended_payload,
            "client must recover the exact EXTENDED bytes"
        );
    }

    /// The first EXTEND (to hop 2) is the cell that used to cross the Guard
    /// unchanged. Measured the way CLAUDE.md's proof test measures data
    /// cells: the payload the client puts on the client<->Guard link and the
    /// payload the Guard then forwards to the next hop must differ in over
    /// 99 % of positions in aggregate. Keys and plaintexts are fixed, so the
    /// outcome is deterministic. The per-cell floor is 97 %, not 99 %, for the
    /// reason progress.md P1-8 records: independent bytes coincide at 1/256,
    /// which puts a single-cell 99 % gate only about 3 sigma from the mean.
    #[test]
    fn first_extend_is_not_visible_across_the_guard() {
        let guard_keys = make_test_session(0x10);
        let established = vec![guard_keys.clone()];
        let epoch = 3u16;

        let mut total = 0usize;
        let mut same = 0usize;
        let mut worst_pair_diff = 1.0f64;
        let mut state = 0x1234_5678_9abc_def0u64;
        for seq in 1..=64u64 {
            // Fixed pseudo-random plaintext EXTEND-shaped payload: 1241 bytes
            // of content, then the 39-byte tail (32-byte fingerprint + 7
            // reserved), like the real EXTEND.
            let mut plain = [0u8; CELL_PAYLOAD_LEN];
            for b in plain.iter_mut().take(1241) {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (state >> 56) as u8;
            }
            plain[0] = 0x02;
            for b in plain.iter_mut().skip(1241).take(32) {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (state >> 56) as u8 | 1;
            }

            let on_client_guard_link =
                crate::onion_fwd::build_client_extend_payload(&established, epoch, seq, &plain);

            // The Guard peels and forwards `plain` to the next hop as a CREATE.
            let mut cell = crate::wire_cell::WireCell {
                transport: crate::wire_cell::TransportHeader {
                    version: crate::wire_cell::PROTOCOL_VERSION,
                    packet_type: crate::wire_cell::WirePacketType::Extend,
                    flags: 0,
                    reserved: 0,
                    header_mac: [0u8; 8],
                },
                routing: crate::wire_cell::RoutingHeader {
                    cid: [0u8; 8],
                    sequence: seq,
                    epoch,
                    reserved: [0u8; 6],
                },
                payload: on_client_guard_link,
            };
            crate::onion_fwd::peel_forward_layer(&guard_keys, 0, &mut cell).expect("guard peel");
            assert_eq!(cell.payload, plain, "the Guard must recover the EXTEND");

            let coincide = on_client_guard_link
                .iter()
                .zip(plain.iter())
                .filter(|(a, b)| a == b)
                .count();
            same += coincide;
            total += CELL_PAYLOAD_LEN;
            let pair_diff = 1.0 - coincide as f64 / CELL_PAYLOAD_LEN as f64;
            if pair_diff < worst_pair_diff {
                worst_pair_diff = pair_diff;
            }
        }
        let aggregate_diff = 1.0 - same as f64 / total as f64;
        assert!(
            aggregate_diff > 0.99,
            "client->Guard EXTEND vs Guard->next-hop CREATE payloads differ in only {:.4} of positions",
            aggregate_diff
        );
        assert!(
            worst_pair_diff > 0.97,
            "one pair differs in only {:.4} of positions",
            worst_pair_diff
        );
    }

    /// Documents what the unlayered build did: with no layers the payload
    /// the client sends IS the payload the relay reads.
    #[test]
    fn unlayered_extend_is_the_plaintext() {
        let mut plain = [0u8; CELL_PAYLOAD_LEN];
        plain[0] = 0x02;
        plain[1] = 0x77;
        let sent = crate::onion_fwd::build_client_extend_payload(&[], 3, 5, &plain);
        assert_eq!(sent, plain);
    }

    #[test]
    fn test_exit_return_rejects_oversized_payload() {
        let exit_keys = make_test_session(0x40);
        let hdr_key = [0x50; 32];
        let oversized = vec![0x99u8; MAX_BWD_IP_LEN + 1];
        let res = build_exit_return_cell(&exit_keys, &hdr_key, 3, [0u8; 8], 1, 1, &oversized);
        assert_eq!(
            res,
            Err(OnionBwdError::IpTooLong {
                got: MAX_BWD_IP_LEN + 1,
                max: MAX_BWD_IP_LEN,
            })
        );
    }
}
