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

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    Key, XChaCha20Poly1305, XNonce,
};
use subtle::ConstantTimeEq;

use crate::handshake_codec::CELL_PAYLOAD_LEN;
use crate::onion_fwd::{
    build_tweak, parse_header, serialize_header, DIRECTION_BACKWARD, REDUNDANCY_HEADER_LEN,
    RedundancyHeader, TWEAK_LEN,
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
    InvalidPayloadLength { got: usize, expected: usize },
    IpTooLong { got: usize, max: usize },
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
    let hdr_bytes: [u8; REDUNDANCY_HEADER_LEN] =
        match pt[IP_AREA_LEN..AEAD_PT_LEN].try_into() {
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
}
