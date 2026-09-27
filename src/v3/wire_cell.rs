//! Spec-correct cell format — `spec/wire.md` §1–§7.
//!
//! Isolated from the legacy `packet.rs` MSG_* / Cell types. No daemon wiring yet.
//!
//! Geometry (frozen): transport 16 B ‖ routing 24 B ‖ payload 1280 B = 1320 B.

use blake2::{
    digest::{consts::U8, Mac},
    Blake2bMac,
};
use subtle::ConstantTimeEq;

use crate::handshake_codec::CELL_PAYLOAD_LEN;
use crate::replay::SlidingReplayWindow;

/// Protocol version byte — `spec/wire.md` §2 / CLAUDE.md wire constants.
pub const PROTOCOL_VERSION: u8 = 0x30;

pub const TRANSPORT_HEADER_LEN: usize = 16;
pub const ROUTING_HEADER_LEN: usize = 24;
pub const CELL_TOTAL_LEN: usize = TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN + CELL_PAYLOAD_LEN; // 1320
pub const HEADER_MAC_LEN: usize = 8;
pub const FRAG_HEADER_LEN: usize = 12;

/// Flag bit 0 — fragmentation header present in payload (§6).
pub const FLAG_FRAGMENT: u16 = 1 << 0;
/// Flag bit 1 — cover cell.
pub const FLAG_COVER: u16 = 1 << 1;
/// Flag bit 2 — loop cell.
pub const FLAG_LOOP: u16 = 1 << 2;

// ---------------------------------------------------------------------------
// Packet type registry — §5 (17 registered values)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WirePacketType {
    Create = 0x01,
    Extend = 0x02,
    Data = 0x03,
    Keepalive = 0x04,
    Destroy = 0x05,
    Padding = 0x06,
    Loop = 0x07,
    Retry = 0x08,
    KeyUpdate = 0x09,
    KeyUpdateAck = 0x0A,
    ConsensusReq = 0x0B,
    ConsensusResp = 0x0C,
    Intro = 0x0D,
    Rendezvous = 0x0E,
    Receipt = 0x0F,
    /// B′ bilateral increment-closure proposal, client → Guard —
    /// `spec/wire.md` §5.5, ADR 0027. Terminates at the receiving hop;
    /// MUST NOT be forwarded.
    BPrimeIncrementClose = 0x10,
    /// B′ increment-closure status, Guard → client — `spec/wire.md` §5.6,
    /// ADR 0027. Informational only.
    BPrimeIncrementAck = 0x11,
    Created = 0x81,
    Extended = 0x82,
}

impl WirePacketType {
    /// Map a wire byte to a registered type. Reserved ranges reject.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Create),
            0x02 => Some(Self::Extend),
            0x03 => Some(Self::Data),
            0x04 => Some(Self::Keepalive),
            0x05 => Some(Self::Destroy),
            0x06 => Some(Self::Padding),
            0x07 => Some(Self::Loop),
            0x08 => Some(Self::Retry),
            0x09 => Some(Self::KeyUpdate),
            0x0A => Some(Self::KeyUpdateAck),
            0x0B => Some(Self::ConsensusReq),
            0x0C => Some(Self::ConsensusResp),
            0x0D => Some(Self::Intro),
            0x0E => Some(Self::Rendezvous),
            0x0F => Some(Self::Receipt),
            0x10 => Some(Self::BPrimeIncrementClose),
            0x11 => Some(Self::BPrimeIncrementAck),
            0x81 => Some(Self::Created),
            0x82 => Some(Self::Extended),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

// ---------------------------------------------------------------------------
// Headers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportHeader {
    pub version: u8,
    pub packet_type: WirePacketType,
    pub flags: u16,
    /// MUST be zero on send; IGNORED on receive.
    pub reserved: u32,
    /// Authentication tag. NEVER compare this field with `==`/derived
    /// PartialEq in any code path that runs on untrusted input —
    /// verify_header_mac's ct_eq is the only constant-time comparison.
    /// PartialEq is derived here only for test assertions on fully-known,
    /// non-secret-dependent values.
    pub header_mac: [u8; HEADER_MAC_LEN],
}

impl TransportHeader {
    pub fn serialize(&self) -> [u8; TRANSPORT_HEADER_LEN] {
        let mut buf = [0u8; TRANSPORT_HEADER_LEN];
        buf[0] = self.version;
        buf[1] = self.packet_type.as_u8();
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.reserved.to_be_bytes());
        buf[8..16].copy_from_slice(&self.header_mac);
        buf
    }

    /// First 8 bytes covered by `header_mac` (excludes the MAC field itself).
    pub fn mac_prefix(&self) -> [u8; 8] {
        let mut p = [0u8; 8];
        p[0] = self.version;
        p[1] = self.packet_type.as_u8();
        p[2..4].copy_from_slice(&self.flags.to_be_bytes());
        p[4..8].copy_from_slice(&self.reserved.to_be_bytes());
        p
    }

    pub fn parse(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < TRANSPORT_HEADER_LEN {
            return Err(WireError::InvalidLength {
                got: buf.len(),
                expected: TRANSPORT_HEADER_LEN,
            });
        }
        let packet_type =
            WirePacketType::from_u8(buf[1]).ok_or(WireError::UnregisteredType(buf[1]))?;
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let reserved = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut header_mac = [0u8; HEADER_MAC_LEN];
        header_mac.copy_from_slice(&buf[8..16]);
        Ok(Self {
            version: buf[0],
            packet_type,
            flags,
            reserved,
            header_mac,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingHeader {
    pub cid: [u8; 8],
    pub sequence: u64,
    pub epoch: u16,
    /// MUST be zero on send; IGNORED on receive.
    pub reserved: [u8; 6],
}

impl RoutingHeader {
    pub fn serialize(&self) -> [u8; ROUTING_HEADER_LEN] {
        let mut buf = [0u8; ROUTING_HEADER_LEN];
        buf[0..8].copy_from_slice(&self.cid);
        buf[8..16].copy_from_slice(&self.sequence.to_be_bytes());
        buf[16..18].copy_from_slice(&self.epoch.to_be_bytes());
        buf[18..24].copy_from_slice(&self.reserved);
        buf
    }

    pub fn parse(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < ROUTING_HEADER_LEN {
            return Err(WireError::InvalidLength {
                got: buf.len(),
                expected: ROUTING_HEADER_LEN,
            });
        }
        let mut cid = [0u8; 8];
        cid.copy_from_slice(&buf[0..8]);
        let sequence = u64::from_be_bytes(buf[8..16].try_into().map_err(|_| WireError::Parse)?);
        let epoch = u16::from_be_bytes(buf[16..18].try_into().map_err(|_| WireError::Parse)?);
        let mut reserved = [0u8; 6];
        reserved.copy_from_slice(&buf[18..24]);
        Ok(Self {
            cid,
            sequence,
            epoch,
            reserved,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragHeader {
    pub frag_id: u32,
    pub frag_index: u16,
    pub frag_count: u16,
    pub total_len: u32,
}

impl FragHeader {
    pub fn serialize(&self) -> [u8; FRAG_HEADER_LEN] {
        let mut buf = [0u8; FRAG_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.frag_id.to_be_bytes());
        buf[4..6].copy_from_slice(&self.frag_index.to_be_bytes());
        buf[6..8].copy_from_slice(&self.frag_count.to_be_bytes());
        buf[8..12].copy_from_slice(&self.total_len.to_be_bytes());
        buf
    }

    pub fn parse(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < FRAG_HEADER_LEN {
            return Err(WireError::InvalidLength {
                got: buf.len(),
                expected: FRAG_HEADER_LEN,
            });
        }
        let frag_id = u32::from_be_bytes(buf[0..4].try_into().map_err(|_| WireError::Parse)?);
        let frag_index = u16::from_be_bytes(buf[4..6].try_into().map_err(|_| WireError::Parse)?);
        let frag_count = u16::from_be_bytes(buf[6..8].try_into().map_err(|_| WireError::Parse)?);
        let total_len = u32::from_be_bytes(buf[8..12].try_into().map_err(|_| WireError::Parse)?);
        if frag_count == 0 || frag_index >= frag_count {
            return Err(WireError::InvalidFragment);
        }
        Ok(Self {
            frag_id,
            frag_index,
            frag_count,
            total_len,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireCell {
    pub transport: TransportHeader,
    pub routing: RoutingHeader,
    pub payload: [u8; CELL_PAYLOAD_LEN],
}

impl WireCell {
    pub fn serialize(&self) -> [u8; CELL_TOTAL_LEN] {
        let mut buf = [0u8; CELL_TOTAL_LEN];
        buf[..TRANSPORT_HEADER_LEN].copy_from_slice(&self.transport.serialize());
        buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN]
            .copy_from_slice(&self.routing.serialize());
        buf[TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN..].copy_from_slice(&self.payload);
        buf
    }

    pub fn parse(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != CELL_TOTAL_LEN {
            return Err(WireError::InvalidLength {
                got: buf.len(),
                expected: CELL_TOTAL_LEN,
            });
        }
        let transport = TransportHeader::parse(&buf[..TRANSPORT_HEADER_LEN])?;
        let routing = RoutingHeader::parse(
            &buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN],
        )?;
        let mut payload = [0u8; CELL_PAYLOAD_LEN];
        payload.copy_from_slice(&buf[TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN..]);
        Ok(Self {
            transport,
            routing,
            payload,
        })
    }
}

// ---------------------------------------------------------------------------
// header_mac — §2
// ---------------------------------------------------------------------------

/// Compute `header_mac` = Blake2bMac-8(K_hdr, transport[0..8] ‖ routing[0..24]).
pub fn compute_header_mac(
    k_hdr: &[u8; 32],
    transport: &TransportHeader,
    routing: &RoutingHeader,
) -> [u8; HEADER_MAC_LEN] {
    let mut mac = Blake2bMac::<U8>::new_from_slice(k_hdr)
        .expect("32-byte key is within Blake2bMac max key size");
    mac.update(&transport.mac_prefix());
    mac.update(&routing.serialize());
    let mut tag = [0u8; HEADER_MAC_LEN];
    tag.copy_from_slice(&mac.finalize().into_bytes());
    tag
}

/// Constant-time verify of `transport.header_mac` against `K_hdr`.
pub fn verify_header_mac(
    k_hdr: &[u8; 32],
    transport: &TransportHeader,
    routing: &RoutingHeader,
) -> bool {
    let expected = compute_header_mac(k_hdr, transport, routing);
    expected.ct_eq(&transport.header_mac).unwrap_u8() == 1
}

// ---------------------------------------------------------------------------
// validate_cell — §7 pipeline
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    InvalidLength { got: usize, expected: usize },
    BadVersion(u8),
    UnregisteredType(u8),
    UnknownCircuit,
    BadHeaderMac,
    ReplayRejected,
    InvalidFragment,
    Parse,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WireError::InvalidLength { got, expected } => {
                write!(f, "cell length {got} != {expected}")
            }
            WireError::BadVersion(v) => write!(f, "bad version {v:#04x}"),
            WireError::UnregisteredType(t) => write!(f, "unregistered packet type {t:#04x}"),
            WireError::UnknownCircuit => f.write_str("unknown circuit"),
            WireError::BadHeaderMac => f.write_str("header_mac check failed"),
            WireError::ReplayRejected => f.write_str("replay rejected"),
            WireError::InvalidFragment => f.write_str("invalid fragment header"),
            WireError::Parse => f.write_str("parse error"),
        }
    }
}

impl std::error::Error for WireError {}

/// Validate a received cell per `spec/wire.md` §7.
///
/// **Structural ordering (not just comments):** after size + version checks,
/// the routing `cid` is read and `lookup` is invoked **before** any
/// `header_mac` verification. That makes step-4-before-step-3 a data
/// dependency: the MAC check receives `K_hdr` only from a successful lookup.
///
/// Steps:
/// 1. size == 1320
/// 2. version == 0x30; packet_type registered
/// 4. circuit lookup by cid → K_hdr
/// 3. header_mac verify (constant-time)
/// 5. sliding replay window on `sequence`
pub fn validate_cell<F>(
    buf: &[u8],
    lookup: F,
    replay: &mut SlidingReplayWindow,
) -> Result<WireCell, WireError>
where
    F: Fn([u8; 8]) -> Option<[u8; 32]>,
{
    // 1. Size check
    if buf.len() != CELL_TOTAL_LEN {
        return Err(WireError::InvalidLength {
            got: buf.len(),
            expected: CELL_TOTAL_LEN,
        });
    }

    // 2. Version check (byte 0) — before further parse
    let version = buf[0];
    if version != PROTOCOL_VERSION {
        return Err(WireError::BadVersion(version));
    }

    // Packet type must be registered (§2 / §5) — reject before circuit work
    let packet_type_byte = buf[1];
    if WirePacketType::from_u8(packet_type_byte).is_none() {
        return Err(WireError::UnregisteredType(packet_type_byte));
    }

    // Parse routing early enough to obtain cid for lookup.
    // Transport MAC field is not trusted yet.
    let routing = RoutingHeader::parse(
        &buf[TRANSPORT_HEADER_LEN..TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN],
    )?;

    // 4. Circuit lookup — MUST precede header_mac (step 3)
    let k_hdr = match lookup(routing.cid) {
        Some(k) => k,
        None => return Err(WireError::UnknownCircuit),
    };

    // Parse full transport now that type is known registered
    let transport = TransportHeader::parse(&buf[..TRANSPORT_HEADER_LEN])?;

    // 3. header_mac check — uses K_hdr from step 4 (structural dependency)
    if !verify_header_mac(&k_hdr, &transport, &routing) {
        return Err(WireError::BadHeaderMac);
    }

    // 5. Replay check
    if !replay.check_and_insert(routing.sequence) {
        return Err(WireError::ReplayRejected);
    }

    let mut payload = [0u8; CELL_PAYLOAD_LEN];
    payload.copy_from_slice(&buf[TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN..]);

    Ok(WireCell {
        transport,
        routing,
        payload,
    })
}

/// Fill `transport.header_mac` in place using `K_hdr`.
pub fn seal_header_mac(k_hdr: &[u8; 32], cell: &mut WireCell) {
    cell.transport.header_mac = compute_header_mac(k_hdr, &cell.transport, &cell.routing);
}

// ---------------------------------------------------------------------------
// KEEPALIVE (`0x04`) — ADR 0006 / spec/wire.md §5.1
// ---------------------------------------------------------------------------

pub const KEEPALIVE_PERIOD_LEN: usize = 8;
pub const KEEPALIVE_HASH_LEN: usize = 32;
pub const KEEPALIVE_CONTENT_LEN: usize = KEEPALIVE_PERIOD_LEN + KEEPALIVE_HASH_LEN; // 40

/// Encode §5.1 payload (period ‖ hash ‖ zero pad to 1280).
pub fn encode_keepalive_payload(period: u64, consensus_hash: &[u8; 32]) -> [u8; CELL_PAYLOAD_LEN] {
    let mut payload = [0u8; CELL_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&period.to_be_bytes());
    payload[8..40].copy_from_slice(consensus_hash);
    payload
}

/// Decode §5.1 fields from a 1280 B payload. Padding is not checked.
pub fn decode_keepalive_payload(payload: &[u8]) -> Option<(u64, [u8; 32])> {
    if payload.len() < KEEPALIVE_CONTENT_LEN {
        return None;
    }
    let mut period_bytes = [0u8; 8];
    period_bytes.copy_from_slice(&payload[..8]);
    let period = u64::from_be_bytes(period_bytes);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&payload[8..40]);
    Some((period, hash))
}

/// Build a full 1320 B KEEPALIVE cell for Part A unauthenticated link advertise
/// (`cid` / `header_mac` / routing counters all zero — ADR 0006).
pub fn encode_consensus_keepalive_cell(
    period: u64,
    consensus_hash: &[u8; 32],
) -> [u8; CELL_TOTAL_LEN] {
    let transport = TransportHeader {
        version: PROTOCOL_VERSION,
        packet_type: WirePacketType::Keepalive,
        flags: 0,
        reserved: 0,
        header_mac: [0u8; HEADER_MAC_LEN],
    };
    let routing = RoutingHeader {
        cid: [0u8; 8],
        sequence: 0,
        epoch: 0,
        reserved: [0u8; 6],
    };
    let payload = encode_keepalive_payload(period, consensus_hash);
    let cell = WireCell {
        transport,
        routing,
        payload,
    };
    cell.serialize()
}

/// If `buf` is a geometrically valid Part A KEEPALIVE advertise cell, return
/// `(period, consensus_hash)`. Does not verify `header_mac` (ADR 0006 Part A).
pub fn try_parse_consensus_keepalive(buf: &[u8]) -> Option<(u64, [u8; 32])> {
    if buf.len() != CELL_TOTAL_LEN {
        return None;
    }
    if buf[0] != PROTOCOL_VERSION {
        return None;
    }
    if WirePacketType::from_u8(buf[1]) != Some(WirePacketType::Keepalive) {
        return None;
    }
    let payload = &buf[TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN..];
    decode_keepalive_payload(payload)
}

// ---------------------------------------------------------------------------
// Fragmentation (§6) — pack / reassemble using [`FragHeader`]
// ---------------------------------------------------------------------------

/// Bytes of message content per fragmented cell (`1280 − 12`).
pub const FRAG_CONTENT_LEN: usize = CELL_PAYLOAD_LEN - FRAG_HEADER_LEN; // 1268

/// Build a geometric cell (version + type + flags; zero reserved/mac/routing).
/// Used for payload-layout vectors and unauthenticated geometric tests.
pub fn encode_geometric_cell(
    packet_type: WirePacketType,
    flags: u16,
    payload: [u8; CELL_PAYLOAD_LEN],
) -> [u8; CELL_TOTAL_LEN] {
    let cell = WireCell {
        transport: TransportHeader {
            version: PROTOCOL_VERSION,
            packet_type,
            flags,
            reserved: 0,
            header_mac: [0u8; HEADER_MAC_LEN],
        },
        routing: RoutingHeader {
            cid: [0u8; 8],
            sequence: 0,
            epoch: 0,
            reserved: [0u8; 6],
        },
        payload,
    };
    cell.serialize()
}

/// Split `message` into one or more geometric cells of `packet_type` per §6.
///
/// If `message.len() ≤ 1280`, returns a single cell with `FLAG_FRAGMENT`
/// clear. Otherwise sets bit 0 and prefixes each cell with [`FragHeader`].
pub fn fragment_message(
    packet_type: WirePacketType,
    message: &[u8],
    frag_id: u32,
) -> Result<Vec<[u8; CELL_TOTAL_LEN]>, WireError> {
    if message.is_empty() {
        return Err(WireError::InvalidFragment);
    }
    let total_len = message.len();
    if total_len <= CELL_PAYLOAD_LEN {
        let mut payload = [0u8; CELL_PAYLOAD_LEN];
        payload[..total_len].copy_from_slice(message);
        return Ok(vec![encode_geometric_cell(packet_type, 0, payload)]);
    }
    let frag_count_usize = total_len.div_ceil(FRAG_CONTENT_LEN);
    if frag_count_usize > u16::MAX as usize {
        return Err(WireError::InvalidFragment);
    }
    let frag_count = frag_count_usize as u16;
    let mut out = Vec::with_capacity(frag_count_usize);
    for frag_index in 0..frag_count {
        let start = frag_index as usize * FRAG_CONTENT_LEN;
        let end = (start + FRAG_CONTENT_LEN).min(total_len);
        let chunk = &message[start..end];
        let hdr = FragHeader {
            frag_id,
            frag_index,
            frag_count,
            total_len: total_len as u32,
        };
        let mut payload = [0u8; CELL_PAYLOAD_LEN];
        payload[..FRAG_HEADER_LEN].copy_from_slice(&hdr.serialize());
        payload[FRAG_HEADER_LEN..FRAG_HEADER_LEN + chunk.len()].copy_from_slice(chunk);
        out.push(encode_geometric_cell(packet_type, FLAG_FRAGMENT, payload));
    }
    Ok(out)
}

/// Reassemble a complete §6 fragment set (or a single non-fragmented cell)
/// into the original message bytes. Silent-fail style: `None` on any mismatch.
pub fn reassemble_message(cells: &[[u8; CELL_TOTAL_LEN]]) -> Option<Vec<u8>> {
    if cells.is_empty() {
        return None;
    }
    let first = WireCell::parse(&cells[0]).ok()?;
    if first.transport.version != PROTOCOL_VERSION {
        return None;
    }
    let fragmented = (first.transport.flags & FLAG_FRAGMENT) != 0;
    if !fragmented {
        if cells.len() != 1 {
            return None;
        }
        // Trim is caller's job for status-carrying payloads; return full
        // payload — consensus RESP helpers interpret status + body length.
        return Some(first.payload.to_vec());
    }
    let first_fh = FragHeader::parse(&first.payload[..FRAG_HEADER_LEN]).ok()?;
    if first_fh.frag_count as usize != cells.len() {
        return None;
    }
    let total_len = first_fh.total_len as usize;
    if total_len == 0 {
        return None;
    }
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; first_fh.frag_count as usize];
    for cell_bytes in cells {
        let cell = WireCell::parse(cell_bytes).ok()?;
        if cell.transport.packet_type != first.transport.packet_type {
            return None;
        }
        if (cell.transport.flags & FLAG_FRAGMENT) == 0 {
            return None;
        }
        let fh = FragHeader::parse(&cell.payload[..FRAG_HEADER_LEN]).ok()?;
        if fh.frag_id != first_fh.frag_id
            || fh.frag_count != first_fh.frag_count
            || fh.total_len != first_fh.total_len
        {
            return None;
        }
        let idx = fh.frag_index as usize;
        if idx >= slots.len() || slots[idx].is_some() {
            return None;
        }
        let content = cell.payload[FRAG_HEADER_LEN..].to_vec();
        slots[idx] = Some(content);
    }
    let mut buf = Vec::with_capacity(total_len);
    for (i, slot) in slots.into_iter().enumerate() {
        let chunk = slot?;
        let remaining = total_len - buf.len();
        let take = remaining.min(FRAG_CONTENT_LEN);
        if chunk.len() < take {
            return None;
        }
        // Final fragment may be shorter in the sense of trailing zero pad;
        // content length for non-final must be full FRAG_CONTENT_LEN.
        if i + 1 < first_fh.frag_count as usize && take != FRAG_CONTENT_LEN {
            return None;
        }
        buf.extend_from_slice(&chunk[..take]);
    }
    if buf.len() != total_len {
        return None;
    }
    Some(buf)
}

// ---------------------------------------------------------------------------
// Endpoint reassembly state (§6 "Reassembly rules")
// ---------------------------------------------------------------------------

/// §6 RECOMMENDED bound: cells per `frag_id`.
pub const FRAG_MAX_CELLS: usize = 16;
/// §6 RECOMMENDED expiry for an incomplete set.
pub const FRAG_EXPIRY: std::time::Duration = std::time::Duration::from_secs(5);
/// Incomplete sets held at once per reassembler (oldest evicted first).
pub const FRAG_MAX_SETS: usize = 64;

/// Result of feeding one cell to a [`FragmentReassembler`].
#[derive(Debug, PartialEq, Eq)]
pub enum FragFeed {
    /// A whole message: its cells in `frag_index` order (one cell when the
    /// message was not fragmented). Decode with [`reassemble_message`] or a
    /// type-specific decoder.
    Complete(Vec<[u8; CELL_TOTAL_LEN]>),
    /// Stored; more fragments needed.
    Pending,
    /// Violates §6 (too many cells, inconsistent headers, ...); dropped
    /// silently, together with any set it contradicted.
    Discarded,
}

struct FragSet {
    packet_type: WirePacketType,
    frag_count: u16,
    total_len: u32,
    cells: Vec<Option<[u8; CELL_TOTAL_LEN]>>,
    received: u16,
    started: std::time::Instant,
}

/// The one §6 endpoint reassembler: bounded cells per `frag_id`, bounded
/// number of open sets, 5 s expiry, silent discard of anything
/// inconsistent. `K` scopes `frag_id`s to their sender (a circuit, a peer),
/// since ids are only unique per (link, sender).
pub struct FragmentReassembler<K> {
    sets: std::collections::HashMap<(K, u32), FragSet>,
    max_cells: usize,
    max_sets: usize,
    expiry: std::time::Duration,
}

impl<K: std::hash::Hash + Eq + Clone> Default for FragmentReassembler<K> {
    fn default() -> Self {
        Self::new(FRAG_MAX_CELLS)
    }
}

impl<K: std::hash::Hash + Eq + Clone> FragmentReassembler<K> {
    /// A reassembler accepting messages of at most `max_cells` fragments.
    /// Use [`FRAG_MAX_CELLS`] unless a message type is specified larger
    /// (a consensus document, ADR 0008).
    pub fn new(max_cells: usize) -> Self {
        Self {
            sets: std::collections::HashMap::new(),
            max_cells: max_cells.clamp(1, u16::MAX as usize),
            max_sets: FRAG_MAX_SETS,
            expiry: FRAG_EXPIRY,
        }
    }

    /// Open (incomplete) sets.
    pub fn open_sets(&self) -> usize {
        self.sets.len()
    }

    /// Drop every set older than the expiry.
    pub fn expire(&mut self, now: std::time::Instant) {
        let expiry = self.expiry;
        self.sets
            .retain(|_, s| now.saturating_duration_since(s.started) < expiry);
    }

    /// Feed one received cell from `sender`.
    pub fn feed(
        &mut self,
        sender: K,
        raw: &[u8; CELL_TOTAL_LEN],
        now: std::time::Instant,
    ) -> FragFeed {
        self.expire(now);
        let Ok(cell) = WireCell::parse(raw) else {
            return FragFeed::Discarded;
        };
        if cell.transport.flags & FLAG_FRAGMENT == 0 {
            return FragFeed::Complete(vec![*raw]);
        }
        let Ok(fh) = FragHeader::parse(&cell.payload[..FRAG_HEADER_LEN]) else {
            return FragFeed::Discarded;
        };
        let count = fh.frag_count as usize;
        let total = fh.total_len as usize;
        let fits = total > (count - 1) * FRAG_CONTENT_LEN && total <= count * FRAG_CONTENT_LEN;
        let key = (sender, fh.frag_id);
        if count > self.max_cells || !fits {
            self.sets.remove(&key);
            return FragFeed::Discarded;
        }
        if !self.sets.contains_key(&key) && self.sets.len() >= self.max_sets {
            if let Some(oldest) = self
                .sets
                .iter()
                .min_by_key(|(_, s)| s.started)
                .map(|(k, _)| k.clone())
            {
                self.sets.remove(&oldest);
            }
        }
        let set = self.sets.entry(key.clone()).or_insert_with(|| FragSet {
            packet_type: cell.transport.packet_type,
            frag_count: fh.frag_count,
            total_len: fh.total_len,
            cells: vec![None; count],
            received: 0,
            started: now,
        });
        if set.packet_type != cell.transport.packet_type
            || set.frag_count != fh.frag_count
            || set.total_len != fh.total_len
        {
            self.sets.remove(&key);
            return FragFeed::Discarded;
        }
        let slot = &mut set.cells[fh.frag_index as usize];
        if slot.is_none() {
            *slot = Some(*raw);
            set.received += 1;
        }
        if set.received < set.frag_count {
            return FragFeed::Pending;
        }
        match self.sets.remove(&key) {
            Some(done) => FragFeed::Complete(done.cells.into_iter().flatten().collect()),
            None => FragFeed::Discarded,
        }
    }
}

// ---------------------------------------------------------------------------
// CONSENSUS_REQ / CONSENSUS_RESP — ADR 0008 / spec/wire.md §5.2–§5.3
// ---------------------------------------------------------------------------

pub const CONSENSUS_REQ_CONTENT_LEN: usize = 40;
pub const CONSENSUS_RESP_STATUS_UNCHANGED: u8 = 0x01;
pub const CONSENSUS_RESP_STATUS_FULL_DOCUMENT: u8 = 0x02;

/// Encode §5.2 REQ payload (`held_period` ‖ `held_hash` ‖ zero pad).
pub fn encode_consensus_req_payload(
    held_period: u64,
    held_hash: &[u8; 32],
) -> [u8; CELL_PAYLOAD_LEN] {
    let mut payload = [0u8; CELL_PAYLOAD_LEN];
    payload[..8].copy_from_slice(&held_period.to_be_bytes());
    payload[8..40].copy_from_slice(held_hash);
    payload
}

/// Decode §5.2 fields. Padding is not checked.
pub fn decode_consensus_req_payload(payload: &[u8]) -> Option<(u64, [u8; 32])> {
    if payload.len() < CONSENSUS_REQ_CONTENT_LEN {
        return None;
    }
    let mut period_bytes = [0u8; 8];
    period_bytes.copy_from_slice(&payload[..8]);
    let period = u64::from_be_bytes(period_bytes);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&payload[8..40]);
    Some((period, hash))
}

pub fn encode_consensus_req_cell(held_period: u64, held_hash: &[u8; 32]) -> [u8; CELL_TOTAL_LEN] {
    encode_geometric_cell(
        WirePacketType::ConsensusReq,
        0,
        encode_consensus_req_payload(held_period, held_hash),
    )
}

pub fn try_parse_consensus_req(buf: &[u8]) -> Option<(u64, [u8; 32])> {
    if buf.len() != CELL_TOTAL_LEN {
        return None;
    }
    if buf[0] != PROTOCOL_VERSION {
        return None;
    }
    if WirePacketType::from_u8(buf[1]) != Some(WirePacketType::ConsensusReq) {
        return None;
    }
    let payload = &buf[TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN..];
    decode_consensus_req_payload(payload)
}

/// Fresh verified consensus cache tip held by a serving relay (ADR 0008 §3).
#[derive(Debug, Clone)]
pub struct ConsensusServeCache {
    pub period: u64,
    pub hash: [u8; 32],
    /// Raw consensus document bytes (as served on `FULL_DOCUMENT`).
    pub document: Vec<u8>,
}

/// Encode a single-cell `UNCHANGED` RESP (`0x01` + zero pad; never fragmented).
pub fn encode_consensus_resp_unchanged_cell() -> [u8; CELL_TOTAL_LEN] {
    let mut payload = [0u8; CELL_PAYLOAD_LEN];
    payload[0] = CONSENSUS_RESP_STATUS_UNCHANGED;
    encode_geometric_cell(WirePacketType::ConsensusResp, 0, payload)
}

/// Encode `FULL_DOCUMENT` RESP cells (`0x02` ‖ document) with §6 fragmentation.
///
/// Always uses the fragment header (even when `frag_count == 1`) so
/// `total_len` carries the exact reassembled length — there is no other
/// length prefix on the RESP body (ADR 0008 / wire §5.3).
pub fn encode_consensus_resp_full_document(
    document: &[u8],
    frag_id: u32,
) -> Result<Vec<[u8; CELL_TOTAL_LEN]>, WireError> {
    let mut msg = Vec::with_capacity(1 + document.len());
    msg.push(CONSENSUS_RESP_STATUS_FULL_DOCUMENT);
    msg.extend_from_slice(document);
    fragment_message_forced(WirePacketType::ConsensusResp, &msg, frag_id)
}

/// Like [`fragment_message`], but always sets `FLAG_FRAGMENT` and writes a
/// [`FragHeader`] (including when the message fits in one content slot).
pub fn fragment_message_forced(
    packet_type: WirePacketType,
    message: &[u8],
    frag_id: u32,
) -> Result<Vec<[u8; CELL_TOTAL_LEN]>, WireError> {
    if message.is_empty() {
        return Err(WireError::InvalidFragment);
    }
    let total_len = message.len();
    let frag_count_usize = total_len.div_ceil(FRAG_CONTENT_LEN).max(1);
    if frag_count_usize > u16::MAX as usize {
        return Err(WireError::InvalidFragment);
    }
    let frag_count = frag_count_usize as u16;
    let mut out = Vec::with_capacity(frag_count_usize);
    for frag_index in 0..frag_count {
        let start = frag_index as usize * FRAG_CONTENT_LEN;
        let end = (start + FRAG_CONTENT_LEN).min(total_len);
        let chunk = &message[start..end];
        let hdr = FragHeader {
            frag_id,
            frag_index,
            frag_count,
            total_len: total_len as u32,
        };
        let mut payload = [0u8; CELL_PAYLOAD_LEN];
        payload[..FRAG_HEADER_LEN].copy_from_slice(&hdr.serialize());
        payload[FRAG_HEADER_LEN..FRAG_HEADER_LEN + chunk.len()].copy_from_slice(chunk);
        out.push(encode_geometric_cell(packet_type, FLAG_FRAGMENT, payload));
    }
    Ok(out)
}

/// Serve a CONSENSUS_REQ against an optional fresh cache.
///
/// - `None` cache → **silent discard**: returns `None` (no RESP cells).
/// - Tip matches `(held_period, held_hash)` → `UNCHANGED` (one cell).
/// - Otherwise → `FULL_DOCUMENT` cells for `cache.document`.
///
/// This is the protocol primitive only — not wired into bootstrap yet.
pub fn serve_consensus_req(
    cache: Option<&ConsensusServeCache>,
    held_period: u64,
    held_hash: &[u8; 32],
    frag_id: u32,
) -> Option<Vec<[u8; CELL_TOTAL_LEN]>> {
    let cache = cache?;
    if cache.period == held_period && cache.hash.ct_eq(held_hash).into() {
        return Some(vec![encode_consensus_resp_unchanged_cell()]);
    }
    encode_consensus_resp_full_document(&cache.document, frag_id).ok()
}

/// Parsed CONSENSUS_RESP after reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusRespBody {
    Unchanged,
    FullDocument(Vec<u8>),
}

/// Interpret a reassembled RESP payload (status byte + optional document).
pub fn parse_consensus_resp_payload(reassembled: &[u8]) -> Option<ConsensusRespBody> {
    if reassembled.is_empty() {
        return None;
    }
    match reassembled[0] {
        CONSENSUS_RESP_STATUS_UNCHANGED => Some(ConsensusRespBody::Unchanged),
        CONSENSUS_RESP_STATUS_FULL_DOCUMENT => {
            Some(ConsensusRespBody::FullDocument(reassembled[1..].to_vec()))
        }
        _ => None,
    }
}

/// Reassemble geometric CONSENSUS_RESP cells and parse the status body.
///
/// Empty `cells` → `None` (silence / non-answer). Distinguishes absence of
/// response from `UNCHANGED`.
pub fn reassemble_consensus_resp(cells: &[[u8; CELL_TOTAL_LEN]]) -> Option<ConsensusRespBody> {
    if cells.is_empty() {
        return None;
    }
    for c in cells {
        if c[0] != PROTOCOL_VERSION {
            return None;
        }
        if WirePacketType::from_u8(c[1]) != Some(WirePacketType::ConsensusResp) {
            return None;
        }
    }
    let first = WireCell::parse(&cells[0]).ok()?;
    let fragmented = (first.transport.flags & FLAG_FRAGMENT) != 0;
    if !fragmented {
        if cells.len() != 1 {
            return None;
        }
        // UNCHANGED only on the non-fragment path (ADR 0008 §2.2).
        if first.payload[0] != CONSENSUS_RESP_STATUS_UNCHANGED {
            return None;
        }
        return Some(ConsensusRespBody::Unchanged);
    }
    let msg = reassemble_message(cells)?;
    parse_consensus_resp_payload(&msg)
}

// ---------------------------------------------------------------------------
// BPRIME_INCREMENT_CLOSE / BPRIME_INCREMENT_ACK — spec/wire.md §5.5–§5.6,
// ADR 0027.
//
// Deliberately operates on raw byte components (`Vec<u8>`/fixed arrays),
// not on `payments_bprime::identity::DualPublicKey`/`crypto::DualSignature`
// — this module is not feature-gated (always compiled, like the rest of
// `wire_cell.rs`), matching the existing CONSENSUS_REQ/RESP precedent of
// working on primitive wire fields rather than importing a higher-level
// domain type. `bprime_bridge.rs` (which does have both `wire_cell` and
// `payments_bprime` in scope) converts between these raw fields and real
// `GuardBoundIncrement`/`DualPublicKey`/`DualSignature` values.
// ---------------------------------------------------------------------------

use crate::crypto::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN};

/// Decoded `BPRIME_INCREMENT_CLOSE` payload fields (§5.5). `credential`, if
/// present, is `(ml_dsa65_pk, ed25519_pk)`; `client_sig` is
/// `(ml_dsa65_sig, ed25519_sig)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BPrimeIncrementCloseFields {
    pub credential: Option<(Vec<u8>, [u8; 32])>,
    pub nonce: [u8; 16],
    pub epoch_id: u64,
    pub version: u16,
    pub client_sig: (Vec<u8>, [u8; 64]),
}

/// Encodes the §5.5 reassembled payload (pre-fragmentation). Returns
/// `Err(WireError::InvalidLength)` if `ml_dsa65_pk`/`ml_dsa65_sig` are not
/// exactly [`MLDSA65_PK_LEN`]/[`MLDSA65_SIG_LEN`] bytes — the length
/// prefix exists for future ML-DSA parameter-set agility (ADR 0027 §5.3),
/// not to carry an arbitrary-length value today.
pub fn encode_bprime_increment_close_payload(
    fields: &BPrimeIncrementCloseFields,
) -> Result<Vec<u8>, WireError> {
    if let Some((ml_dsa65_pk, _)) = &fields.credential {
        if ml_dsa65_pk.len() != MLDSA65_PK_LEN {
            return Err(WireError::InvalidLength {
                got: ml_dsa65_pk.len(),
                expected: MLDSA65_PK_LEN,
            });
        }
    }
    if fields.client_sig.0.len() != MLDSA65_SIG_LEN {
        return Err(WireError::InvalidLength {
            got: fields.client_sig.0.len(),
            expected: MLDSA65_SIG_LEN,
        });
    }
    let mut out =
        Vec::with_capacity(1 + 2 + MLDSA65_PK_LEN + 32 + 16 + 8 + 2 + 2 + MLDSA65_SIG_LEN + 64);
    match &fields.credential {
        Some((ml_dsa65_pk, ed25519_pk)) => {
            out.push(0x01);
            out.extend_from_slice(&(ml_dsa65_pk.len() as u16).to_be_bytes());
            out.extend_from_slice(ml_dsa65_pk);
            out.extend_from_slice(ed25519_pk);
        }
        None => out.push(0x00),
    }
    out.extend_from_slice(&fields.nonce);
    out.extend_from_slice(&fields.epoch_id.to_be_bytes());
    out.extend_from_slice(&fields.version.to_be_bytes());
    out.extend_from_slice(&(fields.client_sig.0.len() as u16).to_be_bytes());
    out.extend_from_slice(&fields.client_sig.0);
    out.extend_from_slice(&fields.client_sig.1);
    Ok(out)
}

/// Decodes a reassembled §5.5 payload. Fails closed on any structural
/// mismatch — truncation, a length prefix inconsistent with
/// [`MLDSA65_PK_LEN`]/[`MLDSA65_SIG_LEN`], trailing bytes, or an invalid
/// `credential_present` value — never partially parses, never guesses a
/// default, never panics (all indexing is bounds-checked before use).
pub fn decode_bprime_increment_close_payload(
    msg: &[u8],
) -> Result<BPrimeIncrementCloseFields, WireError> {
    let mut pos = 0usize;
    let credential_present = *msg.get(pos).ok_or(WireError::Parse)?;
    pos += 1;
    let credential = match credential_present {
        0x00 => None,
        0x01 => {
            let len_bytes = msg.get(pos..pos + 2).ok_or(WireError::Parse)?;
            let ml_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
            pos += 2;
            if ml_len != MLDSA65_PK_LEN {
                return Err(WireError::InvalidLength {
                    got: ml_len,
                    expected: MLDSA65_PK_LEN,
                });
            }
            let ml_dsa65_pk = msg.get(pos..pos + ml_len).ok_or(WireError::Parse)?.to_vec();
            pos += ml_len;
            let ed_bytes = msg.get(pos..pos + 32).ok_or(WireError::Parse)?;
            let mut ed25519_pk = [0u8; 32];
            ed25519_pk.copy_from_slice(ed_bytes);
            pos += 32;
            Some((ml_dsa65_pk, ed25519_pk))
        }
        _ => return Err(WireError::Parse),
    };
    let nonce_bytes = msg.get(pos..pos + 16).ok_or(WireError::Parse)?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(nonce_bytes);
    pos += 16;
    let epoch_bytes = msg.get(pos..pos + 8).ok_or(WireError::Parse)?;
    let epoch_id = u64::from_be_bytes(epoch_bytes.try_into().map_err(|_| WireError::Parse)?);
    pos += 8;
    let version_bytes = msg.get(pos..pos + 2).ok_or(WireError::Parse)?;
    let version = u16::from_be_bytes([version_bytes[0], version_bytes[1]]);
    pos += 2;
    let sig_len_bytes = msg.get(pos..pos + 2).ok_or(WireError::Parse)?;
    let sig_len = u16::from_be_bytes([sig_len_bytes[0], sig_len_bytes[1]]) as usize;
    pos += 2;
    if sig_len != MLDSA65_SIG_LEN {
        return Err(WireError::InvalidLength {
            got: sig_len,
            expected: MLDSA65_SIG_LEN,
        });
    }
    let ml_dsa65_sig = msg
        .get(pos..pos + sig_len)
        .ok_or(WireError::Parse)?
        .to_vec();
    pos += sig_len;
    let ed_sig_bytes = msg.get(pos..pos + 64).ok_or(WireError::Parse)?;
    let mut ed25519_sig = [0u8; 64];
    ed25519_sig.copy_from_slice(ed_sig_bytes);
    pos += 64;
    // No ambiguous parsing / no silent truncation: the message must end
    // exactly here — any trailing byte is malformed, not ignorable
    // padding (unlike a fixed-size zero-padded single-cell payload, this
    // is the *reassembled*, exact-length logical message).
    if pos != msg.len() {
        return Err(WireError::Parse);
    }
    Ok(BPrimeIncrementCloseFields {
        credential,
        nonce,
        epoch_id,
        version,
        client_sig: (ml_dsa65_sig, ed25519_sig),
    })
}

/// Fragments an encoded §5.5 payload into cells per §6 — every `CLOSE`
/// exceeds one cell's fragment-content capacity (ADR 0027 §6), so this is
/// the only encoding entry point real call sites should use.
pub fn encode_bprime_increment_close_cells(
    fields: &BPrimeIncrementCloseFields,
    frag_id: u32,
) -> Result<Vec<[u8; CELL_TOTAL_LEN]>, WireError> {
    let payload = encode_bprime_increment_close_payload(fields)?;
    fragment_message(WirePacketType::BPrimeIncrementClose, &payload, frag_id)
}

/// Reassembles and decodes a complete §6 fragment set (or, in principle, a
/// single-cell message, though every real `CLOSE` fragments per §6).
pub fn decode_bprime_increment_close_cells(
    cells: &[[u8; CELL_TOTAL_LEN]],
) -> Result<BPrimeIncrementCloseFields, WireError> {
    for c in cells {
        if c[0] != PROTOCOL_VERSION {
            return Err(WireError::BadVersion(c[0]));
        }
        if WirePacketType::from_u8(c[1]) != Some(WirePacketType::BPrimeIncrementClose) {
            return Err(WireError::UnregisteredType(c[1]));
        }
    }
    let msg = reassemble_message(cells).ok_or(WireError::InvalidFragment)?;
    decode_bprime_increment_close_payload(&msg)
}

/// §5.6 `ACK` status — exact 1:1 mapping to
/// `payments_bprime::acceptance::AcceptanceOutcome`, kept as a plain wire
/// enum here since this module is not feature-gated on `payments_bprime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BPrimeAckStatus {
    Accepted = 0x01,
    RejectedOptimisticWindowExhausted = 0x02,
    RejectedVersionNotAccepted = 0x03,
    RejectedSignatureInvalid = 0x04,
    RejectedDuplicateNullifier = 0x05,
}

impl BPrimeAckStatus {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Accepted),
            0x02 => Some(Self::RejectedOptimisticWindowExhausted),
            0x03 => Some(Self::RejectedVersionNotAccepted),
            0x04 => Some(Self::RejectedSignatureInvalid),
            0x05 => Some(Self::RejectedDuplicateNullifier),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

pub const BPRIME_ACK_CONTENT_LEN: usize = 25;

/// Encodes a single-cell §5.6 `ACK` payload (geometric — real call sites
/// still need to set real `cid`/`header_mac`/`sequence` before send, same
/// as every other authenticated cell; this mirrors
/// `encode_consensus_req_cell`'s existing geometric-only scope).
pub fn encode_bprime_increment_ack_cell(
    nonce: &[u8; 16],
    epoch_id: u64,
    status: BPrimeAckStatus,
) -> [u8; CELL_TOTAL_LEN] {
    let mut payload = [0u8; CELL_PAYLOAD_LEN];
    payload[..16].copy_from_slice(nonce);
    payload[16..24].copy_from_slice(&epoch_id.to_be_bytes());
    payload[24] = status.as_u8();
    encode_geometric_cell(WirePacketType::BPrimeIncrementAck, 0, payload)
}

/// Decodes a §5.6 `ACK` payload. Padding (bytes 25..1280) is not checked
/// per spec. Rejects any `status` byte outside the registered set.
pub fn decode_bprime_increment_ack_payload(
    payload: &[u8],
) -> Result<([u8; 16], u64, BPrimeAckStatus), WireError> {
    if payload.len() < BPRIME_ACK_CONTENT_LEN {
        return Err(WireError::InvalidLength {
            got: payload.len(),
            expected: BPRIME_ACK_CONTENT_LEN,
        });
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&payload[..16]);
    let epoch_id = u64::from_be_bytes(payload[16..24].try_into().map_err(|_| WireError::Parse)?);
    let status = BPrimeAckStatus::from_u8(payload[24]).ok_or(WireError::Parse)?;
    Ok((nonce, epoch_id, status))
}

/// Parses a full single-cell `ACK` wire buffer (version + type check,
/// then payload decode) — mirrors `try_parse_consensus_req`.
pub fn try_parse_bprime_increment_ack(
    buf: &[u8],
) -> Result<([u8; 16], u64, BPrimeAckStatus), WireError> {
    if buf.len() != CELL_TOTAL_LEN {
        return Err(WireError::InvalidLength {
            got: buf.len(),
            expected: CELL_TOTAL_LEN,
        });
    }
    if buf[0] != PROTOCOL_VERSION {
        return Err(WireError::BadVersion(buf[0]));
    }
    if WirePacketType::from_u8(buf[1]) != Some(WirePacketType::BPrimeIncrementAck) {
        return Err(WireError::UnregisteredType(buf[1]));
    }
    let payload = &buf[TRANSPORT_HEADER_LEN + ROUTING_HEADER_LEN..];
    decode_bprime_increment_ack_payload(payload)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn hex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex")
    }

    fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
        hex(s).as_slice().try_into().expect("len")
    }

    fn sample_cell(k_hdr: &[u8; 32]) -> WireCell {
        let mut cell = WireCell {
            transport: TransportHeader {
                version: PROTOCOL_VERSION,
                packet_type: WirePacketType::Data,
                flags: 0,
                reserved: 0,
                header_mac: [0u8; 8],
            },
            routing: RoutingHeader {
                cid: hex_arr("0102030405060708"),
                sequence: 1,
                epoch: 1,
                reserved: [0u8; 6],
            },
            payload: [0u8; CELL_PAYLOAD_LEN],
        };
        seal_header_mac(k_hdr, &mut cell);
        cell
    }

    #[test]
    fn transport_header_roundtrip() {
        let h = TransportHeader {
            version: PROTOCOL_VERSION,
            packet_type: WirePacketType::Create,
            flags: FLAG_COVER | FLAG_LOOP,
            reserved: 0,
            header_mac: [0xAB; 8],
        };
        let bytes = h.serialize();
        assert_eq!(bytes.len(), 16);
        assert_eq!(TransportHeader::parse(&bytes).unwrap(), h);
    }

    #[test]
    fn routing_header_roundtrip() {
        let h = RoutingHeader {
            cid: [1, 2, 3, 4, 5, 6, 7, 8],
            sequence: 0x0102030405060708,
            epoch: 0xABCD,
            reserved: [0; 6],
        };
        assert_eq!(RoutingHeader::parse(&h.serialize()).unwrap(), h);
    }

    #[test]
    fn frag_header_roundtrip() {
        let h = FragHeader {
            frag_id: 0xDEAD_BEEF,
            frag_index: 1,
            frag_count: 3,
            total_len: 4000,
        };
        assert_eq!(FragHeader::parse(&h.serialize()).unwrap(), h);
    }

    #[test]
    fn wire_cell_roundtrip() {
        let k = [0x11u8; 32];
        let cell = sample_cell(&k);
        let bytes = cell.serialize();
        assert_eq!(bytes.len(), CELL_TOTAL_LEN);
        assert_eq!(WireCell::parse(&bytes).unwrap(), cell);
    }

    #[test]
    fn wire_packet_type_all_nineteen() {
        // ADR 0027 registered two more types (0x10/0x11) in what was
        // previously the start of the `0x10-0x7F` reserved range —
        // spec/wire.md §5's reserved range is now `0x12-0x7F`.
        let registered: [u8; 19] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x81, 0x82,
        ];
        for &b in &registered {
            let t = WirePacketType::from_u8(b).expect("registered");
            assert_eq!(t.as_u8(), b);
        }
        // Reserved ranges
        assert!(WirePacketType::from_u8(0x00).is_none());
        assert!(WirePacketType::from_u8(0x12).is_none());
        assert!(WirePacketType::from_u8(0x80).is_none());
        assert!(WirePacketType::from_u8(0x83).is_none());
        assert!(WirePacketType::from_u8(0xFF).is_none());
    }

    #[test]
    fn header_mac_matches_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/spec/vectors/cell_header.json");
        let raw = std::fs::read_to_string(path).expect("cell_header.json");
        let v: Value = serde_json::from_str(&raw).unwrap();
        let baseline_mac = v["cases"][0]["header_mac"].as_str().unwrap().to_string();

        for case in v["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let k_hdr: [u8; 32] = hex_arr(case["k_hdr"].as_str().unwrap());
            let prefix = hex(case["transport_prefix"].as_str().unwrap());
            let routing_bytes = hex(case["routing_header"].as_str().unwrap());
            let expected: [u8; 8] = hex_arr(case["header_mac"].as_str().unwrap());

            assert_eq!(prefix.len(), 8, "{name}");
            assert_eq!(routing_bytes.len(), 24, "{name}");

            let transport = TransportHeader {
                version: prefix[0],
                packet_type: WirePacketType::from_u8(prefix[1]).unwrap(),
                flags: u16::from_be_bytes([prefix[2], prefix[3]]),
                reserved: u32::from_be_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]),
                header_mac: [0u8; 8],
            };
            let routing = RoutingHeader::parse(&routing_bytes).unwrap();
            let got = compute_header_mac(&k_hdr, &transport, &routing);
            assert_eq!(got, expected, "MAC mismatch for {name}");

            if name != "baseline" {
                assert_ne!(
                    hex::encode(got),
                    baseline_mac,
                    "{name} must differ from baseline"
                );
            }
        }
    }

    #[test]
    fn validate_accepts_valid_cell() {
        let k = hex_arr::<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let cell = sample_cell(&k);
        let bytes = cell.serialize();
        let mut rw = SlidingReplayWindow::new();
        let lookup = |cid: [u8; 8]| -> Option<[u8; 32]> {
            if cid == cell.routing.cid {
                Some(k)
            } else {
                None
            }
        };
        let got = validate_cell(&bytes, lookup, &mut rw).expect("valid cell");
        assert_eq!(got.routing.sequence, 1);
        assert_eq!(got.transport.packet_type, WirePacketType::Data);
    }

    #[test]
    fn validate_rejects_wrong_size() {
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_cid: [u8; 8]| Some([0u8; 32]);
        assert!(matches!(
            validate_cell(&[0u8; 64], lookup, &mut rw),
            Err(WireError::InvalidLength { .. })
        ));
    }

    #[test]
    fn validate_rejects_wrong_version() {
        let k = [0x42u8; 32];
        let mut cell = sample_cell(&k);
        cell.transport.version = 0x20;
        seal_header_mac(&k, &mut cell); // re-seal so failure is version, not mac
                                        // Actually version is checked before mac — corrupt version without caring about mac
        let mut bytes = cell.serialize();
        bytes[0] = 0x20;
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_c: [u8; 8]| Some(k);
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::BadVersion(0x20))
        );
    }

    #[test]
    fn validate_rejects_unregistered_type() {
        let k = [0x42u8; 32];
        let mut cell = sample_cell(&k);
        let mut bytes = cell.serialize();
        // ADR 0027 registered 0x10/0x11; reserved now starts at 0x12.
        bytes[1] = 0x12; // reserved
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_c: [u8; 8]| Some(k);
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::UnregisteredType(0x12))
        );
        let _ = &mut cell;
    }

    #[test]
    fn validate_rejects_unknown_circuit() {
        let k = [0x42u8; 32];
        let cell = sample_cell(&k);
        let bytes = cell.serialize();
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_c: [u8; 8]| None;
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::UnknownCircuit)
        );
    }

    #[test]
    fn validate_rejects_bad_header_mac() {
        let k = [0x42u8; 32];
        let cell = sample_cell(&k);
        let mut bytes = cell.serialize();
        // Flip a bit in the MAC field (offset 8..16)
        bytes[8] ^= 0xff;
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_c: [u8; 8]| Some(k);
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::BadHeaderMac)
        );
    }

    #[test]
    fn validate_rejects_wrong_key() {
        let k_right = [0x42u8; 32];
        let k_wrong = [0x43u8; 32];
        let cell = sample_cell(&k_right);
        let bytes = cell.serialize();
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_c: [u8; 8]| Some(k_wrong);
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::BadHeaderMac)
        );
    }

    #[test]
    fn validate_rejects_replay() {
        let k = [0x42u8; 32];
        let cell = sample_cell(&k);
        let bytes = cell.serialize();
        let mut rw = SlidingReplayWindow::new();
        let lookup = |_c: [u8; 8]| Some(k);
        assert!(validate_cell(&bytes, lookup, &mut rw).is_ok());
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::ReplayRejected)
        );
    }

    /// Step-4-before-step-3: lookup that fails must yield UnknownCircuit,
    /// never BadHeaderMac — even when the MAC bytes are corrupted.
    #[test]
    fn validate_lookup_precedes_mac_structurally() {
        use std::cell::Cell;
        let k = [0x42u8; 32];
        let mut cell = sample_cell(&k);
        // Corrupt MAC so that IF mac ran without requiring lookup success
        // we'd be tempted to return BadHeaderMac.
        cell.transport.header_mac[0] ^= 0xff;
        let bytes = cell.serialize();
        let mut rw = SlidingReplayWindow::new();
        let lookups = Cell::new(0u32);
        let lookup = |_c: [u8; 8]| {
            lookups.set(lookups.get() + 1);
            None // unknown circuit
        };
        assert_eq!(
            validate_cell(&bytes, lookup, &mut rw),
            Err(WireError::UnknownCircuit)
        );
        assert_eq!(lookups.get(), 1, "lookup must run");
    }

    #[test]
    fn keepalive_vector_encode_matches() {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_keepalive.json"
        ))
        .unwrap();
        let v: Value = serde_json::from_str(&raw).unwrap();
        let case = &v["cases"][0];
        let period = case["period"].as_u64().unwrap();
        let hash = {
            let h = hex(case["consensus_hash_hex"].as_str().unwrap());
            let mut a = [0u8; 32];
            a.copy_from_slice(&h);
            a
        };
        let payload = encode_keepalive_payload(period, &hash);
        assert_eq!(hex::encode(payload), case["payload_hex"].as_str().unwrap());
        let cell = encode_consensus_keepalive_cell(period, &hash);
        assert_eq!(hex::encode(cell), case["cell_hex"].as_str().unwrap());
        let parsed = try_parse_consensus_keepalive(&cell).unwrap();
        assert_eq!(parsed.0, period);
        assert_eq!(parsed.1, hash);
    }

    fn load_fetch_vectors() -> Value {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/consensus_fetch.json"
        ))
        .unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    fn case_by_id<'a>(v: &'a Value, id: &str) -> &'a Value {
        v["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("missing case {id}"))
    }

    fn hex_cell(s: &str) -> [u8; CELL_TOTAL_LEN] {
        let b = hex(s);
        b.as_slice().try_into().expect("cell len")
    }

    #[test]
    fn consensus_fetch_req_empty_held_vector() {
        let v = load_fetch_vectors();
        let case = case_by_id(&v, "req_empty_held");
        let payload = encode_consensus_req_payload(0, &[0u8; 32]);
        assert_eq!(hex::encode(payload), case["payload_hex"].as_str().unwrap());
        let cell = encode_consensus_req_cell(0, &[0u8; 32]);
        assert_eq!(hex::encode(cell), case["cell_hex"].as_str().unwrap());
        let (p, h) = try_parse_consensus_req(&cell).unwrap();
        assert_eq!(p, 0);
        assert_eq!(h, [0u8; 32]);
    }

    #[test]
    fn consensus_fetch_unchanged_cache_hit_vector() {
        let v = load_fetch_vectors();
        let case = case_by_id(&v, "resp_unchanged_on_cache_hit");
        let period = case["req"]["held_period"].as_u64().unwrap();
        let hash = hex_arr::<32>(case["req"]["held_hash_hex"].as_str().unwrap());
        let doc = hex(case["server_cache"]["document_hex"].as_str().unwrap());
        let cache = ConsensusServeCache {
            period,
            hash,
            document: doc,
        };
        let cells = serve_consensus_req(Some(&cache), period, &hash, 0).expect("must RESP");
        assert_eq!(cells.len(), 1);
        assert_eq!(
            hex::encode(cells[0]),
            case["expect_resp_cells"][0].as_str().unwrap()
        );
        match reassemble_consensus_resp(&cells).unwrap() {
            ConsensusRespBody::Unchanged => {}
            other => panic!("expected UNCHANGED, got {other:?}"),
        }
    }

    #[test]
    fn consensus_fetch_full_document_stale_hash_vector() {
        let v = load_fetch_vectors();
        let case = case_by_id(&v, "resp_full_document_stale_hash");
        let tip_period = case["server_cache"]["period"].as_u64().unwrap();
        let tip_hash = hex_arr::<32>(case["server_cache"]["hash_hex"].as_str().unwrap());
        let doc = hex(case["server_cache"]["document_hex"].as_str().unwrap());
        let held_period = case["req"]["held_period"].as_u64().unwrap();
        let held_hash = hex_arr::<32>(case["req"]["held_hash_hex"].as_str().unwrap());
        let frag_id = case["frag_id"].as_u64().unwrap() as u32;
        let cache = ConsensusServeCache {
            period: tip_period,
            hash: tip_hash,
            document: doc.clone(),
        };
        let cells =
            serve_consensus_req(Some(&cache), held_period, &held_hash, frag_id).expect("must RESP");
        assert_eq!(
            cells.len(),
            case["expect_frag_count"].as_u64().unwrap() as usize
        );
        let expected: Vec<[u8; CELL_TOTAL_LEN]> = case["expect_resp_cells"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| hex_cell(c.as_str().unwrap()))
            .collect();
        assert_eq!(cells, expected);
        // Confirm FLAG_FRAGMENT on every cell
        for c in &cells {
            let flags = u16::from_be_bytes([c[2], c[3]]);
            assert_ne!(flags & FLAG_FRAGMENT, 0);
        }
        match reassemble_consensus_resp(&cells).unwrap() {
            ConsensusRespBody::FullDocument(body) => {
                assert_eq!(body, doc);
                assert_eq!(
                    hex::encode(body),
                    case["expect_document_hex"].as_str().unwrap()
                );
            }
            other => panic!("expected FULL_DOCUMENT, got {other:?}"),
        }
    }

    #[test]
    fn consensus_fetch_silent_discard_no_cache_vector() {
        let v = load_fetch_vectors();
        let case = case_by_id(&v, "silent_discard_no_fresh_cache");
        assert!(case["expect_silence"].as_bool().unwrap());
        let held_period = case["req"]["held_period"].as_u64().unwrap();
        let held_hash = hex_arr::<32>(case["req"]["held_hash_hex"].as_str().unwrap());
        let resp = serve_consensus_req(None, held_period, &held_hash, 0);
        // Absence of response — not an error variant, not empty UNCHANGED.
        assert!(resp.is_none(), "no-cache MUST yield no RESP at all");
        let empty: [[u8; CELL_TOTAL_LEN]; 0] = [];
        assert!(
            reassemble_consensus_resp(&empty).is_none(),
            "empty cell list is silence, not UNCHANGED"
        );
    }

    // =====================================================================
    // ADR 0027 §5.5/§5.6/§6 — BPRIME_INCREMENT_CLOSE / BPRIME_INCREMENT_ACK
    // (Phase 12 items 1-6: CLOSE encode/decode, ACK encode/decode,
    // malformed CLOSE, malformed ACK, fragmentation, reassembly)
    // =====================================================================

    fn load_bprime_close_vectors() -> Value {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/bprime_increment_close.json"
        ))
        .unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    fn load_bprime_ack_vectors() -> Value {
        let raw = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/spec/vectors/bprime_increment_ack.json"
        ))
        .unwrap();
        serde_json::from_str(&raw).unwrap()
    }

    // --- 1: CLOSE encode/decode ---

    #[test]
    fn bprime_close_encode_decode_first_use_vector() {
        let v = load_bprime_close_vectors();
        let case = case_by_id(&v, "first_use_close_with_credential");
        let nonce: [u8; 16] = hex_arr(case["nonce_hex"].as_str().unwrap());
        let epoch_id = case["epoch_id"].as_u64().unwrap();
        let version = case["version"].as_u64().unwrap() as u16;
        let frag_id = case["frag_id"].as_u64().unwrap() as u32;

        let fields = BPrimeIncrementCloseFields {
            credential: Some((vec![0x22u8; MLDSA65_PK_LEN], [0x33u8; 32])),
            nonce,
            epoch_id,
            version,
            client_sig: (vec![0x44u8; MLDSA65_SIG_LEN], [0x55u8; 64]),
        };

        let payload = encode_bprime_increment_close_payload(&fields).unwrap();
        assert_eq!(hex::encode(&payload), case["payload_hex"].as_str().unwrap());
        assert_eq!(
            payload.len(),
            case["payload_len"].as_u64().unwrap() as usize
        );

        let cells = encode_bprime_increment_close_cells(&fields, frag_id).unwrap();
        assert_eq!(cells.len(), case["cell_count"].as_u64().unwrap() as usize);
        let expected_cells = case["cell_hex"].as_array().unwrap();
        assert_eq!(cells.len(), expected_cells.len());
        for (c, e) in cells.iter().zip(expected_cells.iter()) {
            assert_eq!(hex::encode(c), e.as_str().unwrap());
        }

        let decoded = decode_bprime_increment_close_cells(&cells).unwrap();
        assert_eq!(
            decoded, fields,
            "decode(encode(fields)) must round-trip exactly"
        );
    }

    // --- 11 (part): subsequent CLOSE behavior — credential omitted ---

    #[test]
    fn bprime_close_encode_decode_subsequent_vector() {
        let v = load_bprime_close_vectors();
        let case = case_by_id(&v, "subsequent_close_without_credential");
        let nonce: [u8; 16] = hex_arr(case["nonce_hex"].as_str().unwrap());
        let epoch_id = case["epoch_id"].as_u64().unwrap();
        let version = case["version"].as_u64().unwrap() as u16;
        let frag_id = case["frag_id"].as_u64().unwrap() as u32;

        let fields = BPrimeIncrementCloseFields {
            credential: None,
            nonce,
            epoch_id,
            version,
            client_sig: (vec![0x44u8; MLDSA65_SIG_LEN], [0x55u8; 64]),
        };

        let payload = encode_bprime_increment_close_payload(&fields).unwrap();
        assert_eq!(hex::encode(&payload), case["payload_hex"].as_str().unwrap());

        let cells = encode_bprime_increment_close_cells(&fields, frag_id).unwrap();
        assert_eq!(cells.len(), case["cell_count"].as_u64().unwrap() as usize);
        let expected_cells = case["cell_hex"].as_array().unwrap();
        for (c, e) in cells.iter().zip(expected_cells.iter()) {
            assert_eq!(hex::encode(c), e.as_str().unwrap());
        }

        let decoded = decode_bprime_increment_close_cells(&cells).unwrap();
        assert_eq!(decoded, fields);
        assert!(
            decoded.credential.is_none(),
            "subsequent CLOSE must not carry a credential"
        );
    }

    // --- 3: malformed CLOSE ---

    #[test]
    fn bprime_close_malformed_payloads_rejected() {
        let v = load_bprime_close_vectors();
        for id in [
            "malformed_bad_credential_present_byte",
            "malformed_truncated_after_credential_present",
            "malformed_bad_ml_dsa65_pk_length_prefix",
            "malformed_trailing_garbage",
        ] {
            let case = case_by_id(&v, id);
            let payload = hex(case["payload_hex"].as_str().unwrap());
            assert!(
                decode_bprime_increment_close_payload(&payload).is_err(),
                "{id} must be rejected, not silently accepted or truncated"
            );
        }
    }

    // --- 2: ACK encode/decode ---

    #[test]
    fn bprime_ack_encode_decode_all_status_vectors() {
        let v = load_bprime_ack_vectors();
        let cases = [
            ("ack_accepted", BPrimeAckStatus::Accepted),
            (
                "ack_rejected_optimistic_window_exhausted",
                BPrimeAckStatus::RejectedOptimisticWindowExhausted,
            ),
            (
                "ack_rejected_version_not_accepted",
                BPrimeAckStatus::RejectedVersionNotAccepted,
            ),
            (
                "ack_rejected_signature_invalid",
                BPrimeAckStatus::RejectedSignatureInvalid,
            ),
            (
                "ack_rejected_duplicate_nullifier",
                BPrimeAckStatus::RejectedDuplicateNullifier,
            ),
        ];
        for (id, status) in cases {
            let case = case_by_id(&v, id);
            let nonce: [u8; 16] = hex_arr(case["nonce_hex"].as_str().unwrap());
            let epoch_id = case["epoch_id"].as_u64().unwrap();
            assert_eq!(case["status"].as_u64().unwrap() as u8, status.as_u8());

            let cell = encode_bprime_increment_ack_cell(&nonce, epoch_id, status);
            assert_eq!(
                hex::encode(cell),
                case["cell_hex"].as_str().unwrap(),
                "{id}"
            );

            let (got_nonce, got_epoch, got_status) = try_parse_bprime_increment_ack(&cell).unwrap();
            assert_eq!(got_nonce, nonce, "{id}");
            assert_eq!(got_epoch, epoch_id, "{id}");
            assert_eq!(got_status, status, "{id}");
        }
    }

    // --- 4: malformed ACK ---

    #[test]
    fn bprime_ack_malformed_payloads_rejected() {
        let v = load_bprime_ack_vectors();
        for id in ["malformed_bad_status_byte", "malformed_truncated_payload"] {
            let case = case_by_id(&v, id);
            let payload = hex(case["payload_hex"].as_str().unwrap());
            assert!(
                decode_bprime_increment_ack_payload(&payload).is_err(),
                "{id} must be rejected"
            );
        }
    }

    // --- 5: fragmentation ---

    #[test]
    fn bprime_close_fragmentation_matches_frag_header_bounds() {
        // A CLOSE always fragments (its minimum size — one ML-DSA-65
        // signature alone — already exceeds one cell's 1268 B fragment
        // capacity), so `FLAG_FRAGMENT` must be set on every fragment and
        // every `FragHeader` must agree on `frag_id`/`frag_count`/`total_len`.
        let fields = BPrimeIncrementCloseFields {
            credential: Some((vec![0xAAu8; MLDSA65_PK_LEN], [0xBBu8; 32])),
            nonce: [0xCCu8; 16],
            epoch_id: 42,
            version: 1,
            client_sig: (vec![0xDDu8; MLDSA65_SIG_LEN], [0xEEu8; 64]),
        };
        let payload_len = encode_bprime_increment_close_payload(&fields)
            .unwrap()
            .len();
        let cells = encode_bprime_increment_close_cells(&fields, 0xF00D).unwrap();
        assert!(cells.len() > 1, "a CLOSE payload must always fragment");

        for (i, raw) in cells.iter().enumerate() {
            let cell = WireCell::parse(raw).unwrap();
            assert_eq!(
                cell.transport.packet_type,
                WirePacketType::BPrimeIncrementClose
            );
            assert_ne!(
                cell.transport.flags & FLAG_FRAGMENT,
                0,
                "fragment {i} must set FLAG_FRAGMENT"
            );
            let fh = FragHeader::parse(&cell.payload[..FRAG_HEADER_LEN]).unwrap();
            assert_eq!(fh.frag_id, 0xF00D);
            assert_eq!(fh.frag_index as usize, i);
            assert_eq!(fh.frag_count as usize, cells.len());
            assert_eq!(fh.total_len as usize, payload_len);
        }
    }

    // --- 6: reassembly (order-independence + duplicate-fragment rejection) ---

    #[test]
    fn bprime_close_reassembly_is_order_independent() {
        let fields = BPrimeIncrementCloseFields {
            credential: None,
            nonce: [0x01u8; 16],
            epoch_id: 1,
            version: 1,
            client_sig: (vec![0x02u8; MLDSA65_SIG_LEN], [0x03u8; 64]),
        };
        let mut cells = encode_bprime_increment_close_cells(&fields, 7).unwrap();
        assert!(
            cells.len() >= 3,
            "subsequent CLOSE must still fragment into >=3 cells"
        );
        cells.reverse();
        let decoded = decode_bprime_increment_close_cells(&cells).unwrap();
        assert_eq!(
            decoded, fields,
            "reassembly must not depend on cell arrival order"
        );
    }

    #[test]
    fn bprime_close_reassembly_rejects_duplicate_fragment_index() {
        let fields = BPrimeIncrementCloseFields {
            credential: None,
            nonce: [0x01u8; 16],
            epoch_id: 1,
            version: 1,
            client_sig: (vec![0x02u8; MLDSA65_SIG_LEN], [0x03u8; 64]),
        };
        let cells = encode_bprime_increment_close_cells(&fields, 7).unwrap();
        // Replace the last fragment with a duplicate of the first — same
        // frag_id/frag_count, but frag_index collides with an already-filled
        // slot. reassemble_message (via decode_bprime_increment_close_cells)
        // must reject this, not silently drop or overwrite a fragment.
        let mut tampered = cells.clone();
        let last = tampered.len() - 1;
        tampered[last] = cells[0];
        assert!(
            decode_bprime_increment_close_cells(&tampered).is_err(),
            "a duplicate fragment index must never silently reassemble"
        );
    }

    // ── §6 endpoint reassembler (P2-10) ──────────────────────────────────

    fn frags(len: usize, id: u32) -> Vec<[u8; CELL_TOTAL_LEN]> {
        let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        fragment_message_forced(WirePacketType::ConsensusResp, &msg, id).unwrap()
    }

    #[test]
    fn reassembler_completes_out_of_order_and_ignores_duplicates() {
        let t = std::time::Instant::now();
        let cells = frags(3 * FRAG_CONTENT_LEN - 5, 7);
        let mut r: FragmentReassembler<u8> = FragmentReassembler::default();
        assert_eq!(r.feed(1, &cells[2], t), FragFeed::Pending);
        assert_eq!(
            r.feed(1, &cells[2], t),
            FragFeed::Pending,
            "duplicate ignored"
        );
        assert_eq!(r.feed(1, &cells[0], t), FragFeed::Pending);
        let FragFeed::Complete(done) = r.feed(1, &cells[1], t) else {
            panic!("complete")
        };
        assert_eq!(done, cells, "cells returned in frag_index order");
        assert_eq!(
            reassemble_message(&done).unwrap().len(),
            3 * FRAG_CONTENT_LEN - 5
        );
        assert_eq!(r.open_sets(), 0);
    }

    #[test]
    fn reassembler_passes_unfragmented_cells_through() {
        let mut r: FragmentReassembler<u8> = FragmentReassembler::default();
        let c = encode_consensus_resp_unchanged_cell();
        assert_eq!(
            r.feed(1, &c, std::time::Instant::now()),
            FragFeed::Complete(vec![c])
        );
    }

    #[test]
    fn reassembler_enforces_the_cell_bound() {
        let t = std::time::Instant::now();
        let big = frags(FRAG_MAX_CELLS * FRAG_CONTENT_LEN + 1, 9);
        let mut r: FragmentReassembler<u8> = FragmentReassembler::default();
        assert_eq!(r.feed(1, &big[0], t), FragFeed::Discarded, "17 > 16 cells");
        let mut wide: FragmentReassembler<u8> = FragmentReassembler::new(64);
        assert_eq!(
            wide.feed(1, &big[0], t),
            FragFeed::Pending,
            "a wider bound is explicit"
        );
    }

    #[test]
    fn reassembler_expires_incomplete_sets() {
        let t = std::time::Instant::now();
        let cells = frags(2 * FRAG_CONTENT_LEN, 3);
        let mut r: FragmentReassembler<u8> = FragmentReassembler::default();
        assert_eq!(r.feed(1, &cells[0], t), FragFeed::Pending);
        assert_eq!(
            r.feed(1, &cells[1], t + FRAG_EXPIRY),
            FragFeed::Pending,
            "old half expired"
        );
        assert_eq!(r.open_sets(), 1);
    }

    #[test]
    fn reassembler_discards_inconsistent_sets_and_scopes_ids_by_sender() {
        let t = std::time::Instant::now();
        let a = frags(2 * FRAG_CONTENT_LEN, 5);
        let b = frags(3 * FRAG_CONTENT_LEN, 5); // same frag_id, other shape
        let mut r: FragmentReassembler<u8> = FragmentReassembler::default();
        assert_eq!(r.feed(1, &a[0], t), FragFeed::Pending);
        assert_eq!(
            r.feed(1, &b[1], t),
            FragFeed::Discarded,
            "contradicting header"
        );
        assert_eq!(r.open_sets(), 0, "the contradicted set is dropped too");
        assert_eq!(r.feed(1, &a[0], t), FragFeed::Pending);
        assert_eq!(
            r.feed(2, &b[0], t),
            FragFeed::Pending,
            "another sender, own namespace"
        );
        assert!(matches!(r.feed(1, &a[1], t), FragFeed::Complete(_)));
    }

    #[test]
    fn reassembler_rejects_a_total_len_that_does_not_fit_the_count() {
        let t = std::time::Instant::now();
        let mut cells = frags(2 * FRAG_CONTENT_LEN, 1);
        // Claim 3 fragments for a 2-fragment length.
        let mut c = WireCell::parse(&cells[0]).unwrap();
        let mut fh = FragHeader::parse(&c.payload[..FRAG_HEADER_LEN]).unwrap();
        fh.frag_count = 3;
        c.payload[..FRAG_HEADER_LEN].copy_from_slice(&fh.serialize());
        cells[0] = c.serialize();
        let mut r: FragmentReassembler<u8> = FragmentReassembler::default();
        assert_eq!(r.feed(1, &cells[0], t), FragFeed::Discarded);
    }

    #[test]
    fn reassembler_bounds_open_sets() {
        let t = std::time::Instant::now();
        let mut r: FragmentReassembler<u32> = FragmentReassembler::default();
        for id in 0..(FRAG_MAX_SETS as u32 + 10) {
            let c = frags(2 * FRAG_CONTENT_LEN, id);
            assert_eq!(r.feed(id, &c[0], t), FragFeed::Pending);
        }
        assert_eq!(r.open_sets(), FRAG_MAX_SETS);
    }
}
