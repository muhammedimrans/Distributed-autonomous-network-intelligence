/// Adiantum forward onion layer — spec §9.1 / §9.2 / §9.4.
///
/// Construction: Adiantum(XChaCha12, AES-256), key = 32 B.
/// Tweak: u8(direction) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence),
///        big-endian, 12 bytes total (§9.2, frozen).
/// Payload: exactly CELL_PAYLOAD_LEN (1280 B).
use adiantum::cipher::{array::Array, KeyInit as AdiantumKeyInit};
use adiantum::Cipher;
use aes::Aes256;
use blake2::{
    digest::{consts::U8, Mac},
    Blake2bMac,
};
use chacha20::XChaCha12;
use subtle::ConstantTimeEq;

use crate::handshake_codec::CELL_PAYLOAD_LEN;
use crate::handshake_engine::V3SessionKeys;
use crate::wire_cell::{
    compute_header_mac, RoutingHeader, TransportHeader, WireCell, WirePacketType, PROTOCOL_VERSION,
};

// --- §9.2 tweak constants (frozen) ---
pub const TWEAK_LEN: usize = 12;
pub const DIRECTION_FORWARD: u8 = 0x00;
pub const DIRECTION_BACKWARD: u8 = 0x01;

// --- §9.4 redundancy header constants ---
pub const REDUNDANCY_HEADER_LEN: usize = 16;
/// Maximum IP packet that fits after the 16-byte redundancy header.
pub const MAX_IP_PACKET_LEN: usize = CELL_PAYLOAD_LEN - REDUNDANCY_HEADER_LEN; // 1264

/// §9.4 flag bit: cover traffic (IP packet is synthetic padding).
pub const FLAG_COVER: u16 = 1 << 0;
/// §9.4 flag bit: relay-generated loopback probe.
pub const FLAG_LOOP: u16 = 1 << 1;
/// §9.4 flag bit: segment continues in the next cell.
pub const FLAG_SEGMENT_CONTINUES: u16 = 1 << 2;
/// §9.4 flag bit: HS introduction control (ADR 0039 §5.11); terminal hop is
/// an introduction point.
pub const FLAG_INTRO: u16 = 1 << 3;
/// §9.4 flag bit: HS rendezvous control (ADR 0039 §5.12); terminal hop is a
/// rendezvous point.
pub const FLAG_RENDEZVOUS: u16 = 1 << 4;
/// Several whole IP packets in one cell (`spec/wire.md` §5.9a).
pub const FLAG_PACKED: u16 = 1 << 5;

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
pub enum OnionError {
    InvalidPayloadLength { got: usize, expected: usize },
}

impl core::fmt::Display for OnionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OnionError::InvalidPayloadLength { got, expected } => {
                write!(f, "onion payload length {got} != {expected}")
            }
        }
    }
}

/// Returned by `verify_payload` on any structural or authentication failure.
///
/// Caller MUST silently discard — no error cell, no ICMP, no timing signal.
#[derive(Debug, PartialEq)]
pub enum RedundancyError {
    Invalid,
}

impl core::fmt::Display for RedundancyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("redundancy check failed")
    }
}

// ---------------------------------------------------------------------------
// §9.4 redundancy header struct
// ---------------------------------------------------------------------------

/// §9.4 redundancy header: 16 bytes at the front of every decrypted cell payload.
///
/// Byte layout (all fields big-endian):
///   [0..2]  inner_len  : u16
///   [2..4]  flags      : u16
///   [4..8]  segment_id : u32
///   [8..16] check      : [u8; 8]
///
/// ip_packet occupies [16..16+inner_len]; bytes [16+inner_len..1280] are zero padding.
#[derive(Debug, PartialEq, Clone)]
pub struct RedundancyHeader {
    /// Byte length of the IP packet following the header.
    pub inner_len: u16,
    /// Flag bits (see FLAG_* constants).
    pub flags: u16,
    /// Segment identifier used for reassembly.
    pub segment_id: u32,
    /// Blake2bMac-8 authentication tag (keyed, §9.4).
    pub check: [u8; 8],
}

// ---------------------------------------------------------------------------
// §9.2 Adiantum tweak and encrypt/decrypt
// ---------------------------------------------------------------------------

/// Build the §9.2 Adiantum tweak for a single packet.
///
/// Layout (big-endian): u8(direction) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence).
pub fn build_tweak(direction: u8, hop_index: u8, epoch: u16, sequence: u64) -> [u8; TWEAK_LEN] {
    let mut t = [0u8; TWEAK_LEN];
    t[0] = direction;
    t[1] = hop_index;
    t[2..4].copy_from_slice(&epoch.to_be_bytes());
    t[4..12].copy_from_slice(&sequence.to_be_bytes());
    t
}

/// Adiantum-Enc: encrypt `buf` in-place (§9.1 client layering / relay peel).
///
/// Returns `Err(InvalidPayloadLength)` if `buf.len() != CELL_PAYLOAD_LEN`.
/// Construct `tweak` via `build_tweak`.
pub fn encrypt(key: &[u8; 32], tweak: &[u8; TWEAK_LEN], buf: &mut [u8]) -> Result<(), OnionError> {
    if buf.len() != CELL_PAYLOAD_LEN {
        return Err(OnionError::InvalidPayloadLength {
            got: buf.len(),
            expected: CELL_PAYLOAD_LEN,
        });
    }
    let key_arr: &Array<u8, _> = Array::slice_as_array(key).expect("key is 32 B");
    Cipher::<XChaCha12, Aes256>::new(key_arr).encrypt(buf, tweak);
    Ok(())
}

/// Adiantum-Dec: decrypt `buf` in-place (§9.1 relay step 4).
///
/// Returns `Err(InvalidPayloadLength)` if `buf.len() != CELL_PAYLOAD_LEN`.
pub fn decrypt(key: &[u8; 32], tweak: &[u8; TWEAK_LEN], buf: &mut [u8]) -> Result<(), OnionError> {
    if buf.len() != CELL_PAYLOAD_LEN {
        return Err(OnionError::InvalidPayloadLength {
            got: buf.len(),
            expected: CELL_PAYLOAD_LEN,
        });
    }
    let key_arr: &Array<u8, _> = Array::slice_as_array(key).expect("key is 32 B");
    Cipher::<XChaCha12, Aes256>::new(key_arr).decrypt(buf, tweak);
    Ok(())
}

// ---------------------------------------------------------------------------
// §9.4 redundancy header: serialize / parse / compute_check / verify_payload
// ---------------------------------------------------------------------------

/// Serialize the §9.4 header into exactly 16 bytes (all fields big-endian).
///
/// Byte layout: [0..2]=inner_len, [2..4]=flags, [4..8]=segment_id, [8..16]=check.
pub fn serialize_header(hdr: &RedundancyHeader) -> [u8; REDUNDANCY_HEADER_LEN] {
    let mut buf = [0u8; REDUNDANCY_HEADER_LEN];
    buf[0..2].copy_from_slice(&hdr.inner_len.to_be_bytes());
    buf[2..4].copy_from_slice(&hdr.flags.to_be_bytes());
    buf[4..8].copy_from_slice(&hdr.segment_id.to_be_bytes());
    buf[8..16].copy_from_slice(&hdr.check);
    buf
}

/// Parse 16 bytes into a §9.4 header (all fields big-endian).
///
/// Returns `Err(RedundancyError::Invalid)` if any sub-slice conversion fails.
/// The input is already `&[u8; 16]` so failures are impossible today, but the
/// `map_err()?` pattern matches the convention in `handshake_codec::parse` so
/// the invariant does not silently depend on no-one refactoring the caller.
pub fn parse_header(
    buf: &[u8; REDUNDANCY_HEADER_LEN],
) -> Result<RedundancyHeader, RedundancyError> {
    let inner_len = u16::from_be_bytes(buf[0..2].try_into().map_err(|_| RedundancyError::Invalid)?);
    let flags = u16::from_be_bytes(buf[2..4].try_into().map_err(|_| RedundancyError::Invalid)?);
    let segment_id =
        u32::from_be_bytes(buf[4..8].try_into().map_err(|_| RedundancyError::Invalid)?);
    let mut check = [0u8; 8];
    check.copy_from_slice(&buf[8..16]);
    Ok(RedundancyHeader {
        inner_len,
        flags,
        segment_id,
        check,
    })
}

/// Compute the 8-byte check tag (§9.4).
///
/// check = Blake2bMac-8( key = K_fwd[h-1],
///                       msg = T(h-1) ‖ u16(inner_len) ‖ ip_packet )
///
/// `tweak` is the §9.2 T(h-1) from `build_tweak`.
/// `ip_packet` is the `inner_len`-byte slice following the header.
///
/// Keyed, not concatenated-then-hashed: an unkeyed Blake2b<U8> over
/// K_fwd[h-1] || T || ... would be forgeable by anyone holding those same
/// public/observable inputs, since it doesn't require possessing K_fwd[h-1]
/// as an actual secret to reproduce.  Keyed MAC is required for `check` to
/// mean anything as tamper detection.
pub fn compute_check(
    key: &[u8; 32],
    tweak: &[u8; TWEAK_LEN],
    inner_len: u16,
    ip_packet: &[u8],
) -> [u8; 8] {
    let mut mac = Blake2bMac::<U8>::new_from_slice(key)
        .expect("32-byte key is within Blake2bMac max key size");
    mac.update(tweak);
    mac.update(&inner_len.to_be_bytes());
    mac.update(ip_packet);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    tag
}

/// Verify and parse a 1280-byte Adiantum-decrypted cell payload (§9.4).
///
/// Verification order (normative, spec §9.4):
///   1. inner_len ≤ MAX_IP_PACKET_LEN
///   2. check tag matches (constant-time via Blake2bMac::verify_slice)
///   3. padding bytes [16+inner_len..1280] are all zero (constant-time via subtle)
///
/// Any failure → Err(RedundancyError::Invalid). Caller MUST silently discard.
pub fn verify_payload(
    key: &[u8; 32],
    tweak: &[u8; TWEAK_LEN],
    payload: &[u8],
) -> Result<RedundancyHeader, RedundancyError> {
    if payload.len() != CELL_PAYLOAD_LEN {
        return Err(RedundancyError::Invalid);
    }

    let hdr = parse_header(
        payload[..REDUNDANCY_HEADER_LEN]
            .try_into()
            .map_err(|_| RedundancyError::Invalid)?,
    )?;

    // 1. inner_len bounds
    if hdr.inner_len as usize > MAX_IP_PACKET_LEN {
        return Err(RedundancyError::Invalid);
    }

    let ip_end = REDUNDANCY_HEADER_LEN + hdr.inner_len as usize;
    let ip_packet = &payload[REDUNDANCY_HEADER_LEN..ip_end];

    // 2. check tag — constant-time via Blake2bMac::verify_slice
    let mut mac = Blake2bMac::<U8>::new_from_slice(key)
        .expect("32-byte key is within Blake2bMac max key size");
    mac.update(tweak);
    mac.update(&hdr.inner_len.to_be_bytes());
    mac.update(ip_packet);
    mac.verify_slice(&hdr.check)
        .map_err(|_| RedundancyError::Invalid)?;

    // 3. padding all zero — constant-time via subtle
    let padding = &payload[ip_end..];
    let zero_pad = vec![0u8; padding.len()];
    if padding.ct_eq(&zero_pad).unwrap_u8() != 1 {
        return Err(RedundancyError::Invalid);
    }

    Ok(hdr)
}

/// Build multi-layer encrypted forward payload for a client sending an IP packet.
/// Encrypts from exit hop (last hop in `v3_sessions`) down to guard hop (index 0).
pub fn build_client_forward_payload(
    v3_sessions: &[V3SessionKeys],
    epoch: u16,
    sequence: u64,
    ip_packet: &[u8],
) -> Result<[u8; CELL_PAYLOAD_LEN], RedundancyError> {
    build_client_forward_payload_with_flags(v3_sessions, epoch, sequence, ip_packet, 0)
}

/// As `build_client_forward_payload`, with §9.4 redundancy-header `flags`
/// on the exit layer (e.g. `FLAG_LOOP` for an ADR 0038 loop cell).
pub fn build_client_forward_payload_with_flags(
    v3_sessions: &[V3SessionKeys],
    epoch: u16,
    sequence: u64,
    ip_packet: &[u8],
    flags: u16,
) -> Result<[u8; CELL_PAYLOAD_LEN], RedundancyError> {
    if v3_sessions.is_empty() {
        return Err(RedundancyError::Invalid);
    }
    if ip_packet.len() > MAX_IP_PACKET_LEN {
        return Err(RedundancyError::Invalid);
    }

    let exit_hop_index = (v3_sessions.len() - 1) as u8;
    let tweak_exit = build_tweak(DIRECTION_FORWARD, exit_hop_index, epoch, sequence);
    let check = compute_check(
        &v3_sessions[exit_hop_index as usize].fwd,
        &tweak_exit,
        ip_packet.len() as u16,
        ip_packet,
    );

    let hdr = RedundancyHeader {
        inner_len: ip_packet.len() as u16,
        flags,
        segment_id: 0,
        check,
    };

    let mut payload = [0u8; CELL_PAYLOAD_LEN];
    payload[..REDUNDANCY_HEADER_LEN].copy_from_slice(&serialize_header(&hdr));
    payload[REDUNDANCY_HEADER_LEN..REDUNDANCY_HEADER_LEN + ip_packet.len()]
        .copy_from_slice(ip_packet);

    // Layered encryption: Exit (hop N-1) -> Mix2 -> Mix1 -> Guard (hop 0)
    for i in (0..v3_sessions.len()).rev() {
        let tweak = build_tweak(DIRECTION_FORWARD, i as u8, epoch, sequence);
        encrypt(&v3_sessions[i].fwd, &tweak, &mut payload).map_err(|_| RedundancyError::Invalid)?;
    }

    Ok(payload)
}

/// Wrap a 1280-byte payload into a 1320-byte WireCell with Data packet type and valid header_mac.
pub fn build_forward_data_cell(
    guard_session: &V3SessionKeys,
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    payload: [u8; CELL_PAYLOAD_LEN],
) -> WireCell {
    let routing = RoutingHeader {
        cid,
        sequence,
        epoch,
        reserved: [0u8; 6],
    };
    let mut transport = TransportHeader {
        version: PROTOCOL_VERSION,
        packet_type: WirePacketType::Data,
        flags: 0,
        reserved: 0,
        header_mac: [0u8; 8],
    };
    transport.header_mac = compute_header_mac(&guard_session.hdr, &transport, &routing);

    WireCell {
        transport,
        routing,
        payload,
    }
}

/// Convenience builder: transforms client IP packet into a fully encrypted 1320-byte WireCell ready for transmission.
pub fn build_client_forward_cell(
    v3_sessions: &[V3SessionKeys],
    guard_cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    ip_packet: &[u8],
) -> Result<WireCell, RedundancyError> {
    let payload = build_client_forward_payload(v3_sessions, epoch, sequence, ip_packet)?;
    Ok(build_forward_data_cell(
        &v3_sessions[0],
        guard_cid,
        epoch,
        sequence,
        payload,
    ))
}

/// ADR 0028: layer a serialized `HandshakeMessage::Extend` payload under the
/// Adiantum fwd keys of every ALREADY-established hop strictly before the
/// hop being extended to — i.e. `established_sessions` excludes the
/// extending relay's own session (it doesn't have one yet; that's the whole
/// point of this EXTEND). Each of those hops peels its own layer exactly as
/// `peel_forward_layer` already does for `Data` cells (same function, same
/// key, unchanged), so the extending relay receives the payload as
/// plaintext with zero new onion machinery. No redundancy-header framing is
/// applied — unlike IP traffic, `extend_payload` is already exactly
/// `CELL_PAYLOAD_LEN` bytes and is authenticated by the handshake's own
/// `auth_tag`, not by the §9.4 check tag.
pub fn build_client_extend_payload(
    established_sessions: &[V3SessionKeys],
    epoch: u16,
    sequence: u64,
    extend_payload: &[u8; CELL_PAYLOAD_LEN],
) -> [u8; CELL_PAYLOAD_LEN] {
    let mut payload = *extend_payload;
    for i in (0..established_sessions.len()).rev() {
        let tweak = build_tweak(DIRECTION_FORWARD, i as u8, epoch, sequence);
        let _ = encrypt(&established_sessions[i].fwd, &tweak, &mut payload);
    }
    payload
}

/// Peel one forward onion layer at a relay hop.
pub fn peel_forward_layer(
    relay_session: &V3SessionKeys,
    hop_index: u8,
    cell: &mut WireCell,
) -> Result<(), OnionError> {
    let tweak = build_tweak(
        DIRECTION_FORWARD,
        hop_index,
        cell.routing.epoch,
        cell.routing.sequence,
    );
    decrypt(&relay_session.fwd, &tweak, &mut cell.payload)
}

/// Attempt to recover inner IP packet at the Exit hop.
pub fn recover_exit_payload(
    exit_session: &V3SessionKeys,
    exit_hop_index: u8,
    cell: &WireCell,
) -> Result<(RedundancyHeader, Vec<u8>), RedundancyError> {
    let tweak = build_tweak(
        DIRECTION_FORWARD,
        exit_hop_index,
        cell.routing.epoch,
        cell.routing.sequence,
    );
    let hdr = verify_payload(&exit_session.fwd, &tweak, &cell.payload)?;
    let ip_packet = cell.payload
        [REDUNDANCY_HEADER_LEN..REDUNDANCY_HEADER_LEN + hdr.inner_len as usize]
        .to_vec();
    Ok((hdr, ip_packet))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    // Distinct key for the redundancy MAC — never reuse TEST_KEY across labels.
    const REDUNDANCY_KEY: [u8; 32] = [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
        0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d,
        0x3e, 0x3f,
    ];

    fn test_plaintext() -> Vec<u8> {
        (0u32..1280).map(|i| (i & 0xFF) as u8).collect()
    }

    // --- §9.2 Adiantum tests (unchanged from ONION-1) ---

    #[test]
    fn tweak_layout_matches_spec() {
        // §9.2: u8(direction) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence), big-endian.
        let t = build_tweak(0x00, 0x02, 0x0003, 0x0000_0000_0000_0004);
        assert_eq!(t[0], 0x00); // direction
        assert_eq!(t[1], 0x02); // hop_index
        assert_eq!(&t[2..4], &[0x00, 0x03]); // epoch BE
        assert_eq!(&t[4..12], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04]); // sequence BE
        assert_eq!(t.len(), TWEAK_LEN);
    }

    #[test]
    fn invalid_payload_length_returns_err() {
        let tweak = build_tweak(DIRECTION_FORWARD, 0, 1, 1);
        let mut short = vec![0u8; 64];
        assert_eq!(
            encrypt(&TEST_KEY, &tweak, &mut short),
            Err(OnionError::InvalidPayloadLength {
                got: 64,
                expected: CELL_PAYLOAD_LEN
            }),
        );
        assert_eq!(
            decrypt(&TEST_KEY, &tweak, &mut short),
            Err(OnionError::InvalidPayloadLength {
                got: 64,
                expected: CELL_PAYLOAD_LEN
            }),
        );
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let pt = test_plaintext();
        let tweak = build_tweak(DIRECTION_FORWARD, 0, 1, 1);
        let mut buf = pt.clone();
        encrypt(&TEST_KEY, &tweak, &mut buf).unwrap();
        assert_ne!(buf, pt, "ciphertext must differ from plaintext");
        decrypt(&TEST_KEY, &tweak, &mut buf).unwrap();
        assert_eq!(buf, pt, "round-trip must recover plaintext");
    }

    #[test]
    fn different_tweaks_produce_different_ciphertexts() {
        // Extends the raw-crate sanity check (adiantum_reference.json) to the
        // protocol-level wrapper: each §9.2 tweak field independently changes output.
        let pt = test_plaintext();
        let enc = |direction, hop_index, epoch, sequence| {
            let tweak = build_tweak(direction, hop_index, epoch, sequence);
            let mut buf = pt.clone();
            encrypt(&TEST_KEY, &tweak, &mut buf).unwrap();
            buf
        };
        let base = enc(DIRECTION_FORWARD, 0, 1, 1);
        let diff_dir = enc(DIRECTION_BACKWARD, 0, 1, 1);
        let diff_hop = enc(DIRECTION_FORWARD, 1, 1, 1);
        let diff_seq = enc(DIRECTION_FORWARD, 0, 1, 2);
        let diff_epo = enc(DIRECTION_FORWARD, 0, 2, 1);
        assert_ne!(base, diff_dir, "direction change must alter ciphertext");
        assert_ne!(base, diff_hop, "hop_index change must alter ciphertext");
        assert_ne!(base, diff_seq, "sequence change must alter ciphertext");
        assert_ne!(base, diff_epo, "epoch change must alter ciphertext");
    }

    #[test]
    fn vector_regression() {
        // Vectors from spec/vectors/adiantum_onion_fwd.json.
        // Generated by vlad9486/adiantum 0.2.0 via examples/gen_adiantum_vectors.rs.
        // NOT an independent cross-check — regression fixture only.
        // Cipher correctness: adiantum_reference.json (Google reference impl).
        struct Case {
            direction: u8,
            hop_index: u8,
            epoch: u16,
            sequence: u64,
            ciphertext_hex: &'static str,
        }
        let pt = test_plaintext();
        let cases = [
            Case { direction: 0x00, hop_index: 0, epoch: 0x0001, sequence: 1,
                   ciphertext_hex: "00bc4f3caeab856f489589b9e5e46fbf7b0498b5b2e4427f0a4e293feb2012bc95cd7e3f50d388d53c77e9aaa35d1a02535df196e35519d596b1012c39cf937c6c3bb5e0ec2c21826b8547efcda6b48477b93d36e2a018c7943c894190694472ffc8588643c05d79edc28424a0520d3a52097e1b800529042cf4038f9e0af9daa3d011fd7258e52099559b9aa5585f9dc4e1cdd68075cd5a28fbd10b6f007e8910880cd1ab1463e27e173e2e371145ef56a96d961d74ad1635d6617e194e0adc25a9675133432188028863cfe9d39aaea96b20e742eec9302fc9973c0439c9b8b7778b49d79bac7f756f0882a90c079e00a91453cba2ab96a2aa2a8cf8039ef9bd04d2444094eda456fbe40171d3e3f96fc9b2336a9405e551670028dca39cc547d193f45b059d8d0856c7605575a109dfe09d34052437ce3add1470f4da0cc7b2705b7d5e3a848db8a7040414d5e843a43efde971f459367844d0b7c65822a98fe3cba6c8b28f27828e31b461f44f4aaaf973c256cb4834a5170ccf548891af7d6739b70fc854636dc2ca86498512db0a7417af41de23313ac859508de2224d6a7f1c2112efaf51b83c0a09bab0ffec1379e8378a6472442f536d523225d7c53b70ed19349c3568b00a8eae9730654be74fa46bfaa6c4cedd0fbcc50e14c3ba58ef4f2e044bf918d595c45cb8c4fb1578b671c793abe8de85ba915bfc2960f1b5d5dddf7e0270a6d78428643ee5df82fb4039f2003beb5ee98e84246578880cbf879c51a6f5c3cfb360afc338a5c86c4cae4f04b243152d69668c58d5af012ae201a8304218a4f5da87351ed9cfdb574835ede456dcaf73076328413d3501b369172898083afacaaab249a9ddadee4a4cbcf7097822ec3e11abf7dcbaf990fd12a715b9f5ac6b5006c676abf7cb3906d57fac29aa9772a65755398851aef4718bb5a4ff46fd26d352904bbcdccaaa4a9992f558367e90d0fc13149d96e7d5b6f56aded18580e8444acb7ed314741b5a20b2f4ea211c0747b376c923a977b17c10a56e0aec7adb8e97d1bbce47fbc87d3883f44998bfcc09425f2efa50fd978b1031b6477991483b906eb388569b2ab6b8026bb22223d60532efe43a3ba0eb0e9d33b006a9cf5d55b52d302115efb3189f380eb4eb131fc94759ef7bf7ead40091aaade738f220cd8adaaec70ae21b7cf5f6aced781118f9a40e8f3e8b5697d1bc1bc645d841fe7ea83337828a21ec321e7ffa70e5eac029c8c5950f2f4de44756d18d90f26fffbc9785923a757a347bea537918cddf449931fb4db45a8af6ddc5d8d503cd030fa2ef05d1e68394fa38c38a2c640147097fe28839f8f747008c601978106bd1cd684e51605a748d16b2784ffff766e8edb251fd89b094c7059addde24ff8cce35de39b434ac5f228d210a24891e8095da031aa721884434585199def50f183cb7bfda2312f41b28cea8209eab41342c2627b842b36c147ed356660e7a1674b998b357a6a682bfe58c0905f00c372630853c2cd9ad8854d4efc26597bf18a1ee5ec5455f7c9fe55adb3620726dbee2e5f43ced2df6d66b3b9956c6a36e0dbc378993612d76cb31bc900ad1561ab2304c184c9bd46acce8252ffb14418c858f080cc9a43a9aa4c118af096177581e3a688b11485f342fde055231e20a4c69e458773e3533a9cc67ccc80fb1e9c97c5e992fbba929b62d9e7fd43752bb05eb629baf1d6570b6c34aebea5cf97dcb555bf573d5a59c8d772869a069d1b03ed2257f08dd65d21049d09de8d3b84c9e50b032097db3364a983608a5f5" },
            Case { direction: 0x00, hop_index: 2, epoch: 0x0001, sequence: 1,
                   ciphertext_hex: "c06701b380f277cdfa0178a231b261b16fb7440513b5843343f8da3e352408898eb576397f58e209e606a745e00969383b9c188c4c1562f579630c2f6c69f7726606d359d0810827b2838801bf49df78b88fdaac2ad3c8b5b31d590c0c530c6ca11032f24611274c1b95890b888a331595de3d0a870d1d2df7459e3f094e28468e80dc8e5aec484d8310f1b7752e01c0e191541e974a721419fe72ee6d891e2978771ba1f7796e61ef933ca286d1706ce858c94577a4b97fe174cd9ad735269795c5384c7ab23443a89d1fa9722ad0851abb603b4b5aec06911cf2871907f6233144cf3b94cded0458adadeafaf2b6759106f0b7f7e7ca05386559f19d87f433d073c410afaf00c74e042a8975fa59f678ddf7365c8ffa68a687cffe114481eb377431e5c535de3367da0cfe4efb4d2760d62a81cb66c33c4b11f3d5893abb9743219e6d2354da0b6ec909438f69f7f0091a488ba5533049a1b47f12f04f82a03a31e5418e4a504c514508a53f4452010a131109800f2465fab78614fc503e17f9791427afd40e3922062600724fb8d6f3064b1a2d9a79059e33ae542dce5936ff1874aa3d6487139e6fccf1d51ca423e1f28afd46d9598c1fa5f632cc6b5515789483a2cd699ff21559557f110c4010b53a5825177f7a4bb2fa0366b588b4f7fe21b480050024ce5b45b189100b2d22ccf8c03bc75cc5c8cfec36805d714ec0a95b0fbee0c82e89f027bbf06822faca6c8317fd46059d1d7255c79918fdbc8c740b1f29df748363a287cc7fdaacdc50277f5871778ce2c273a212b23d4bd5b71a0330672eb408ae01dd971acf8f3cccaa708066219b10723f28ef2caaa55e74d57de3bdff64da663dd0cd1269ddf25f90cfa21b25aa6ceacb74bcd02c44a5b1a9bb8d3eec001e4a301c97de0077fd0c67cdeb6bb3dc109ba7af08bf8fc50ca5e454c9f8e6269c5f2d181b66c9c85354969b0e0b4fb6715245ebd0a6a1177e4c78f45ba414888d30f8a8af65d4ac879f2c9417c438e707d6fd4526295518cbe80a84f4ac8a98ad628c490b7779b39fed7d2dc595a0adef10b1db65b323e861ffb4fab063636e8c9c1ef412c9d93ce204e2b581d666f903e63fd5350fd49718d6fd71de06384cf1cdb0b0e27c2075ea9716f0a932469571ba6b9a316eafbcf7983c926d977c1d6f4e5a1d53d00dfd38c0b4e81d9017aa11ad8005c26344f85422c1bbf929c9f1810db541bb33c20ac8a8513aab0435c1ddfe0ac1ebf09afc7c278be5c1882f8d7bee34e2a6a92569e4d5973e7ed63cb51579e72e9692e02f386bb1080ee3d930227a86ad54f00d9b016347f5514f2e2f19281422d679da52ff8e0c1d0a681c313152bc61e345ec598b311ca129bffd2aa939b9831238e0a23330cbddc6da65a462c3e61258b1eeff0aa566f8b9c593aac2b1e7122ceee5e91710b00358c1910dd60f56a319b46f4b98cdfccd9d3ebb9703a46c1194975e7d55f4af19a4f13cbc84a09ae6f5a56e6031d4c57478c5e22d7223c65f5947e0136a905a12a939fcde24cbef4387756c58a4c50e1aaebac58be435c27812c2288794f747f13321b11d7ef9ff5bc1891f96e9433b83c287484a7e39640ad6aa913ca61d360fb03eb287b9951e0f4af03b8decee31a85d43a3b846fa382450a85f049af463ad8a0f8e6e63d08bf795ba8ebbb8bb6fe7a22a50c323309e2820917fad2136c429614248175d9bd3cf748784097bdc9e674aa3af84a522c0a1cd9768940617fe2390bbabdbb810d13b57de7d958949c994b7c508f9b688f8667ea3a3a7ac18" },
            Case { direction: 0x01, hop_index: 0, epoch: 0x0001, sequence: 1,
                   ciphertext_hex: "82b5991be9e5485adf3d398e729955629b1eba601cbd6f4c1619e74a2bee2b2d2c2a0b2bae6ec6332c85ba25b608c6438047a7eb9cf76f54d4d044a8caed0b691b06a63f714d54d7f407b080cb4824fc4dd70b1327d3be8548fda15cdd59b6312ac078641edc64e3c0a2feedf9f07ab97b353819ae0415909c3d13ba67ee96333cf4256774810e6a62b82659daae9e144103e92120a57a5571f364d5f712a55ddb43c423ef5d203636f8934376900c2f6d7b45bbaebcfda0ecbefc22026833be80a54927286590a52ab3737818a49af5531cef1eb02b21e728dc60fe6331b5bf8854354e27079a9837132511f8a7e0c1466048f28b23b04685a9fc6858b8bb70f606ad53f008fbeca0bc387fa1eeb46f41f77671d239e7babe55a59782d57dacc0b568b11c57de7afbca8a9f30a852ac9809d76598212655ae3f9ac8777e9557af282fb99c58f1b7eef4dbb697aabdcedcff25c5312ddb684d63cd2b38febb217d90865a15f65c2386c102bf0d4e38a7c474d7051afd46f5a3ad2ee4b3bf2bd31dee3afa9bc9bd0398b8efd044ea228c5a05682093ff5a246191d9fde76afe99b5d88c3c3500ab090c85f70e1559399e5f0d60d247a00cd5b6117bfc66ab6fd9aa6fa7bd0447c3ce359747ba4e49aae271bb2bd6c81cae0ef65e93b62c84206c4699d0a1ac5314fcaca38bfef0a8b4361888a0446a2618eb80c905df4afde3b9ca4cff1f6e4e4a136ca9649ba869900d83d3e35ab2a61b490641db13fe9e4235ff7e96cc3102a787ac76cac32a12ae45f9c0118630e5022fc33c26a23017b0deb099657fe34886b389ec2f4c0d75e48d1f7104ce84f0750c16c66de7699c719bc1664ac31169d77666650e6e431ba601139b83f13bba1477ba320a0e6a44c28610dce22ca223ef039ed16431eb9987a7e3f9f676e3a46a788a59b5b9fa38595ba7bf679f012d688499df77c72bfac889d8596742b0cec3cfd15970fe3ef23ca4954de0777a67429e285caf085532fb1812e2aa6c8660a9c11ad6437c376bd5a24f84096b204308f90e0274bf07e1ef5692b9a20a2fcec1cf4ea2d47e5f3ba8dd59aef121e3b6efe39427fd80d12412acba5a65f3bf71717fe46055c91053dc5c808ebc22e57796e5cbedadaf762862e68eb2588a428181a1d91ac940609a3cbcf479581157b866d81554019d6358d44f2f5c303759bd477c0ac383a25f990cce8c12e9576a4e89f7d52ff497e8d8d0d22fbd321179706767f2d1c6f02679cef008bb2099eb2a656e08be816f7b17a3985b38bddee1c7a3733bf1ff9f6a1c84ccb55ba258d0d6a40b16d9834624ce2dc125103a7045f1a7dfa7ecec4e1151a971d5d6da301e62d5145ce8f90e0486fcccc9d81840dcd7f5f1229d30a786e180a0bdb2fee6e7a1e9d181f5bf1a87ec944c235542eeb59440f544b44db382734d79b59546d0b334f6cbf3fa88cc759268f411ddb6a36cb8b0a4b7389a45f7f3ef1e802b8105753ac3e18afa28cb941babdbb04fda2cb998b931e85afa1f704f6d3757ac5f23e86d7b8c25dee7a0a6ef0f7c623ca61534087a8dea680c9a355da47d8daff63bd02478efa1d916e81997bdfce4a038b6285f532e20ceb1a7bddd941fe34fdc664df4e92cbe27ca922e2d397e61babbab3582093dfd08a6137fe2720dd252324ff3023f555bceba79a6f534cf5eb0f5ea17724dfeffdfd9b905b0d739e229764d5ac39dd065f3bd511bc34b76fb8b52788b0ea319691b8f5cb8b7d506aacde0c7173bef4070f95e066eafca035b15b7a99cd460fcbbcb4ea5a7df9d1a" },
        ];
        for c in &cases {
            if c.ciphertext_hex.starts_with("FILL_") {
                continue;
            }
            let tweak = build_tweak(c.direction, c.hop_index, c.epoch, c.sequence);
            let expected = hex::decode(c.ciphertext_hex).expect("valid hex");
            let mut buf = pt.clone();
            encrypt(&TEST_KEY, &tweak, &mut buf).unwrap();
            assert_eq!(
                buf, expected,
                "vector mismatch dir={:#04x} hop={} epoch={:#06x} seq={}",
                c.direction, c.hop_index, c.epoch, c.sequence
            );
        }
    }

    // --- §9.4 Redundancy header tests (ONION-2) ---

    #[test]
    fn redundancy_header_layout() {
        // Verify exact byte offsets match §9.4 field table.
        let hdr = RedundancyHeader {
            inner_len: 0x1234,
            flags: 0x0005, // FLAG_COVER | FLAG_SEGMENT_CONTINUES
            segment_id: 0xDEAD_BEEF,
            check: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        };
        let buf = serialize_header(&hdr);
        assert_eq!(&buf[0..2], &[0x12, 0x34]); // inner_len BE
        assert_eq!(&buf[2..4], &[0x00, 0x05]); // flags BE
        assert_eq!(&buf[4..8], &[0xDE, 0xAD, 0xBE, 0xEF]); // segment_id BE
        assert_eq!(
            &buf[8..16],
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        ); // check
        assert_eq!(buf.len(), REDUNDANCY_HEADER_LEN);
        assert_eq!(parse_header(&buf).unwrap(), hdr);
    }

    #[test]
    fn verify_payload_valid() {
        let tweak = build_tweak(DIRECTION_FORWARD, 0, 1, 1);
        let ip_packet = vec![0xAA_u8; 100];
        let inner_len = ip_packet.len() as u16;
        let check = compute_check(&REDUNDANCY_KEY, &tweak, inner_len, &ip_packet);

        let mut payload = vec![0u8; CELL_PAYLOAD_LEN];
        let hdr_bytes = serialize_header(&RedundancyHeader {
            inner_len,
            flags: 0,
            segment_id: 42,
            check,
        });
        payload[..REDUNDANCY_HEADER_LEN].copy_from_slice(&hdr_bytes);
        payload[REDUNDANCY_HEADER_LEN..REDUNDANCY_HEADER_LEN + ip_packet.len()]
            .copy_from_slice(&ip_packet);

        let result = verify_payload(&REDUNDANCY_KEY, &tweak, &payload);
        assert!(result.is_ok(), "valid payload must succeed: {:?}", result);
        let parsed = result.unwrap();
        assert_eq!(parsed.inner_len, inner_len);
        assert_eq!(parsed.flags, 0);
        assert_eq!(parsed.segment_id, 42);
        assert_eq!(parsed.check, check);
    }

    #[test]
    fn verify_payload_inner_len_out_of_bounds() {
        let tweak = build_tweak(DIRECTION_FORWARD, 0, 1, 1);
        let mut payload = vec![0u8; CELL_PAYLOAD_LEN];
        let bad_len = (MAX_IP_PACKET_LEN + 1) as u16;
        payload[0..2].copy_from_slice(&bad_len.to_be_bytes());
        assert_eq!(
            verify_payload(&REDUNDANCY_KEY, &tweak, &payload),
            Err(RedundancyError::Invalid),
        );
    }

    #[test]
    fn verify_payload_wrong_check() {
        let tweak = build_tweak(DIRECTION_FORWARD, 0, 1, 1);
        let ip_packet = vec![0xBB_u8; 50];
        let inner_len = ip_packet.len() as u16;
        let mut check = compute_check(&REDUNDANCY_KEY, &tweak, inner_len, &ip_packet);
        check[0] ^= 0xFF; // corrupt one byte of the tag

        let mut payload = vec![0u8; CELL_PAYLOAD_LEN];
        let hdr_bytes = serialize_header(&RedundancyHeader {
            inner_len,
            flags: 0,
            segment_id: 1,
            check,
        });
        payload[..REDUNDANCY_HEADER_LEN].copy_from_slice(&hdr_bytes);
        payload[REDUNDANCY_HEADER_LEN..REDUNDANCY_HEADER_LEN + ip_packet.len()]
            .copy_from_slice(&ip_packet);
        assert_eq!(
            verify_payload(&REDUNDANCY_KEY, &tweak, &payload),
            Err(RedundancyError::Invalid),
        );
    }

    #[test]
    fn verify_payload_nonzero_padding() {
        let tweak = build_tweak(DIRECTION_FORWARD, 0, 1, 1);
        let ip_packet = vec![0xCC_u8; 30];
        let inner_len = ip_packet.len() as u16;
        let check = compute_check(&REDUNDANCY_KEY, &tweak, inner_len, &ip_packet);

        let mut payload = vec![0u8; CELL_PAYLOAD_LEN];
        let hdr_bytes = serialize_header(&RedundancyHeader {
            inner_len,
            flags: 0,
            segment_id: 1,
            check,
        });
        payload[..REDUNDANCY_HEADER_LEN].copy_from_slice(&hdr_bytes);
        payload[REDUNDANCY_HEADER_LEN..REDUNDANCY_HEADER_LEN + ip_packet.len()]
            .copy_from_slice(&ip_packet);
        payload[REDUNDANCY_HEADER_LEN + ip_packet.len()] = 0x01; // corrupt one padding byte
        assert_eq!(
            verify_payload(&REDUNDANCY_KEY, &tweak, &payload),
            Err(RedundancyError::Invalid),
        );
    }

    #[test]
    fn check_vector_regression() {
        // spec/vectors/redundancy_check.json — computed by tools/gen-redundancy-vectors.py
        // using Python hashlib.blake2b independently of the Rust blake2 crate.
        use serde_json::Value;
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/redundancy_check.json"
        );
        let raw =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {}", path, e));
        let vectors: Vec<Value> =
            serde_json::from_str(&raw).expect("redundancy_check.json is not valid JSON");

        for entry in &vectors {
            let direction = entry["direction"].as_u64().unwrap() as u8;
            let hop_index = entry["hop_index"].as_u64().unwrap() as u8;
            let epoch = entry["epoch"].as_u64().unwrap() as u16;
            let sequence = entry["sequence"].as_u64().unwrap();
            let key_hex = entry["key"].as_str().unwrap();
            let inner_len = entry["inner_len"].as_u64().unwrap() as u16;
            let ip_packet_hex = entry["ip_packet"].as_str().unwrap();
            let expected_hex = entry["check"].as_str().unwrap();

            if expected_hex.starts_with("FILL_") {
                continue;
            }

            let key: [u8; 32] = hex::decode(key_hex).unwrap().try_into().unwrap();
            let ip_packet = hex::decode(ip_packet_hex).unwrap();
            let expected: [u8; 8] = hex::decode(expected_hex).unwrap().try_into().unwrap();

            let tweak = build_tweak(direction, hop_index, epoch, sequence);
            let got = compute_check(&key, &tweak, inner_len, &ip_packet);
            assert_eq!(
                got,
                expected,
                "check mismatch dir={} hop={} epoch={} seq={} key={}...",
                direction,
                hop_index,
                epoch,
                sequence,
                &key_hex[..8],
            );
        }
    }

    // --- Forward Cell Builder and Multi-hop Peeling Pipeline Tests ---

    #[test]
    fn forward_builder_and_multihop_peeling_roundtrip() {
        use crate::wire_cell::verify_header_mac;

        // 4 hops: Guard (0), Mix1 (1), Mix2 (2), Exit (3)
        // `V3SessionKeys` gained replay/keepalive/e2e/pad/loop/ratchet fields
        // since this fixture was written (it previously listed
        // fwd/bwd/hdr/seq/salt/cover, three of which no longer exist) — the
        // ordinal byte-per-field pattern is preserved and extended so every
        // field across all 4 hops stays distinct, which is all this
        // round-trip peeling test relies on.
        let keys_hop0 = V3SessionKeys {
            fwd: [0x10; 32],
            bwd: [0x11; 32],
            hdr: [0x12; 32],
            replay: [0x13; 32],
            keepalive: [0x14; 32],
            e2e: [0x15; 32],
            pad: [0x16; 32],
            r#loop: [0x17; 32],
            ratchet: [0x18; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };
        let keys_hop1 = V3SessionKeys {
            fwd: [0x20; 32],
            bwd: [0x21; 32],
            hdr: [0x22; 32],
            replay: [0x23; 32],
            keepalive: [0x24; 32],
            e2e: [0x25; 32],
            pad: [0x26; 32],
            r#loop: [0x27; 32],
            ratchet: [0x28; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };
        let keys_hop2 = V3SessionKeys {
            fwd: [0x30; 32],
            bwd: [0x31; 32],
            hdr: [0x32; 32],
            replay: [0x33; 32],
            keepalive: [0x34; 32],
            e2e: [0x35; 32],
            pad: [0x36; 32],
            r#loop: [0x37; 32],
            ratchet: [0x38; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };
        let keys_hop3 = V3SessionKeys {
            fwd: [0x40; 32],
            bwd: [0x41; 32],
            hdr: [0x42; 32],
            replay: [0x43; 32],
            keepalive: [0x44; 32],
            e2e: [0x45; 32],
            pad: [0x46; 32],
            r#loop: [0x47; 32],
            ratchet: [0x48; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };

        let session_keys = vec![
            keys_hop0.clone(),
            keys_hop1.clone(),
            keys_hop2.clone(),
            keys_hop3.clone(),
        ];
        let cid: [u8; 8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let epoch: u16 = 1;
        let sequence: u64 = 42;

        let original_ip = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";

        // Client builds forward cell
        let mut cell = build_client_forward_cell(&session_keys, cid, epoch, sequence, original_ip)
            .expect("cell build must succeed");

        // Verify cell structure
        assert_eq!(cell.transport.version, PROTOCOL_VERSION);
        assert_eq!(cell.transport.packet_type, WirePacketType::Data);
        assert_eq!(cell.routing.cid, cid);
        assert_eq!(cell.routing.epoch, epoch);
        assert_eq!(cell.routing.sequence, sequence);
        assert_eq!(cell.serialize().len(), crate::wire_cell::CELL_TOTAL_LEN);

        // Guard verifies header MAC
        assert!(verify_header_mac(
            &keys_hop0.hdr,
            &cell.transport,
            &cell.routing
        ));

        // Guard (hop 0) peels
        peel_forward_layer(&keys_hop0, 0, &mut cell).expect("peel hop 0 ok");
        // Intermediate node (hop 0) cannot recover exit payload
        assert!(recover_exit_payload(&keys_hop0, 0, &cell).is_err());

        // Mix 1 (hop 1) peels
        peel_forward_layer(&keys_hop1, 1, &mut cell).expect("peel hop 1 ok");
        assert!(recover_exit_payload(&keys_hop1, 1, &cell).is_err());

        // Mix 2 (hop 2) peels
        peel_forward_layer(&keys_hop2, 2, &mut cell).expect("peel hop 2 ok");
        assert!(recover_exit_payload(&keys_hop2, 2, &cell).is_err());

        // Exit (hop 3) peels and recovers
        peel_forward_layer(&keys_hop3, 3, &mut cell).expect("peel hop 3 ok");
        let (hdr, recovered_ip) =
            recover_exit_payload(&keys_hop3, 3, &cell).expect("exit recovery must succeed");

        assert_eq!(hdr.inner_len as usize, original_ip.len());
        assert_eq!(recovered_ip, original_ip);
    }

    /// CLAUDE.md, "Test that proves the protocol works": "Capture two
    /// consecutive links of one circuit. Payload bytes MUST differ in >99%
    /// of positions. If they match, onion routing is not implemented,
    /// regardless of what else passes."
    ///
    /// Exercises the real production forward path — `build_client_forward_cell`,
    /// `peel_forward_layer`, and `wire_cell::compute_header_mac` — the exact
    /// sequence node_loop.rs's intermediate-hop relay logic uses (its
    /// "Intermediate hop — forward downstream" arm: peel one layer, rewrite
    /// the routing CID to the downstream link's own CID — never reuse a
    /// Circuit ID across links — recompute header_mac under the downstream
    /// hop's key, retransmit). Not a parallel reimplementation.
    #[test]
    fn two_consecutive_links_differ_in_over_99_percent_of_payload_bytes() {
        use crate::wire_cell::compute_header_mac;

        let keys_hop0 = V3SessionKeys {
            fwd: [0x50; 32],
            bwd: [0x51; 32],
            hdr: [0x52; 32],
            replay: [0x53; 32],
            keepalive: [0x54; 32],
            e2e: [0x55; 32],
            pad: [0x56; 32],
            r#loop: [0x57; 32],
            ratchet: [0x58; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };
        let keys_hop1 = V3SessionKeys {
            fwd: [0x60; 32],
            bwd: [0x61; 32],
            hdr: [0x62; 32],
            replay: [0x63; 32],
            keepalive: [0x64; 32],
            e2e: [0x65; 32],
            pad: [0x66; 32],
            r#loop: [0x67; 32],
            ratchet: [0x68; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };
        let keys_hop2 = V3SessionKeys {
            fwd: [0x70; 32],
            bwd: [0x71; 32],
            hdr: [0x72; 32],
            replay: [0x73; 32],
            keepalive: [0x74; 32],
            e2e: [0x75; 32],
            pad: [0x76; 32],
            r#loop: [0x77; 32],
            ratchet: [0x78; 32],
            ms: [0u8; 64],
            th: [0u8; 32],
            hop_index: 0,
            epoch: 0,
        };

        let session_keys = vec![keys_hop0.clone(), keys_hop1.clone(), keys_hop2.clone()];
        // Distinct CIDs per link — never reuse a Circuit ID across links.
        let link1_cid: [u8; 8] = [0xA1; 8];
        let link2_cid: [u8; 8] = [0xB2; 8];
        let epoch: u16 = 7;
        let sequence: u64 = 3;
        let ip_packet = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

        // Link 1: client -> Guard (hop 0).
        let mut cell =
            build_client_forward_cell(&session_keys, link1_cid, epoch, sequence, ip_packet)
                .expect("cell build must succeed");
        let link1_payload = cell.payload;

        // Link 2: Guard (hop 0) -> Mix1 (hop 1) — real intermediate-hop
        // forwarding: peel, rewrite CID, re-MAC under the downstream key.
        peel_forward_layer(&keys_hop0, 0, &mut cell).expect("hop 0 peel must succeed");
        cell.routing.cid = link2_cid;
        cell.transport.header_mac =
            compute_header_mac(&keys_hop1.hdr, &cell.transport, &cell.routing);
        let link2_payload = cell.payload;

        assert_ne!(
            link1_payload.to_vec(),
            link2_payload.to_vec(),
            "byte-identical payload across two consecutive links means no onion \
             transformation occurred at all"
        );

        let differing = link1_payload
            .iter()
            .zip(link2_payload.iter())
            .filter(|(a, b)| a != b)
            .count();
        let differing_pct = 100.0 * differing as f64 / CELL_PAYLOAD_LEN as f64;
        assert!(
            differing_pct > 99.0,
            "CLAUDE.md requirement violated: only {differing_pct:.2}% of payload byte \
             positions differ between two consecutive links of one circuit (expected \
             >99%) — onion routing is not genuinely implemented if this fails, \
             regardless of what else passes"
        );
    }
}
