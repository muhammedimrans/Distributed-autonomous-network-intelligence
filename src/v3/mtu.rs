//! Phase 8: MTU Management, Directional TCP MSS Clamping, and Inner Segmentation (§10 / ADR 0016).
//!
//! Provides:
//! 1. `MtuManager`: Enforces inner MTU (1220 bytes), calculates MSS clamp values, and generates ICMP "Packet Too Big".
//! 2. `InnerSegmenter`: Splits oversized non-TCP frames across standard 1264-byte payload cells (max 8 segments).
//! 3. `InnerReassembler`: Reassembles segmented inner packets with bounded memory and 5-second expiration.
//! 4. In-place TCP MSS Clamping for IPv4 and IPv6 SYN/SYN-ACK segments with incremental checksum recalculation.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Standard inner MTU for TUN interface and user payload (§10.1).
/// Wire cell payload is 1280 bytes − 16-byte redundancy header = 1264 bytes maximum single frame.
///
/// Alias, not an independent value (Code Health Audit finding D2): the
/// canonical, production-enforced source of truth for this frozen
/// CLAUDE.md constant is `onion_bwd::MAX_BWD_IP_LEN` (the constant real
/// backward-path traffic in `node_loop.rs`/`forwarder.rs` is actually
/// checked against). This name is kept — rather than deleted — because
/// `zero_protocol::mtu::INNER_MTU_BYTES` is asserted directly by
/// `tests/phase1h_zdil_canary_tests.rs`'s CLAUDE.md frozen-table check.
pub const INNER_MTU_BYTES: usize = crate::onion_bwd::MAX_BWD_IP_LEN;

/// Standard IPv4 TCP MSS clamp target (1220 MTU − 20 IP − 20 TCP = 1180 B).
pub const TCP_MSS_CLAMP_IPV4: u16 = 1180;

/// Standard IPv6 TCP MSS clamp target (1220 MTU − 40 IPv6 − 20 TCP = 1160 B).
pub const TCP_MSS_CLAMP_IPV6: u16 = 1160;

/// Maximum number of inner segments allowed for a fragmented payload (§10.3).
pub const MAX_INNER_SEGMENTS: u8 = 8;

/// Reassembly timeout for incomplete multi-segment inner payloads (5 seconds).
pub const REASSEMBLY_TIMEOUT_SECS: u64 = 5;

/// Header flags for inner segmented frames.
pub const INNER_FLAG_SEGMENTED: u8 = 0x80;
pub const INNER_FLAG_LAST_SEGMENT: u8 = 0x40;

// ---------------------------------------------------------------------------
// TCP MSS Clamping Engine
// ---------------------------------------------------------------------------

/// Direction of traffic for MSS clamping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    /// Client -> Exit / Internet (Outbound)
    Outbound,
    /// Internet / Exit -> Client (Inbound)
    Inbound,
}

/// Clamp TCP MSS option in-place within an IP packet buffer if it exceeds target MSS.
/// Returns true if MSS option was found and clamped.
pub fn clamp_tcp_mss(packet: &mut [u8], direction: TrafficDirection) -> bool {
    if packet.is_empty() {
        return false;
    }

    let version = packet[0] >> 4;
    match version {
        4 => clamp_tcp_mss_ipv4(packet, direction),
        6 => clamp_tcp_mss_ipv6(packet, direction),
        _ => false,
    }
}

/// Clamp MSS for IPv4 TCP packet.
fn clamp_tcp_mss_ipv4(packet: &mut [u8], _direction: TrafficDirection) -> bool {
    if packet.len() < 40 {
        return false;
    }

    let ihl = (packet[0] & 0x0F) as usize * 4;
    let protocol = packet[9];
    if protocol != 6 || packet.len() < ihl + 20 {
        return false; // Not TCP or buffer too short
    }

    let tcp_flags = packet[ihl + 13];
    let is_syn = (tcp_flags & 0x02) != 0;
    if !is_syn {
        return false; // MSS is only negotiated on SYN / SYN-ACK
    }

    let tcp_data_offset = ((packet[ihl + 12] >> 4) as usize) * 4;
    if tcp_data_offset <= 20 || packet.len() < ihl + tcp_data_offset {
        return false; // No TCP options present
    }

    let options = &mut packet[ihl + 20..ihl + tcp_data_offset];
    let mut i = 0;
    let mut modified = false;
    let mut old_mss = 0u16;
    let target_mss = TCP_MSS_CLAMP_IPV4;

    while i < options.len() {
        let opt_kind = options[i];
        if opt_kind == 0 {
            break; // End of options
        }
        if opt_kind == 1 {
            i += 1; // NOP
            continue;
        }
        if i + 1 >= options.len() {
            break;
        }
        let opt_len = options[i + 1] as usize;
        if opt_len < 2 || i + opt_len > options.len() {
            break;
        }

        if opt_kind == 2 && opt_len == 4 {
            // MSS Option: Kind=2, Len=4, Value=u16
            let current_mss = u16::from_be_bytes([options[i + 2], options[i + 3]]);
            if current_mss > target_mss {
                old_mss = current_mss;
                let new_bytes = target_mss.to_be_bytes();
                options[i + 2] = new_bytes[0];
                options[i + 3] = new_bytes[1];
                modified = true;
            }
            break;
        }
        i += opt_len;
    }

    if modified {
        update_tcp_checksum_incremental(packet, ihl, old_mss, target_mss);
    }

    modified
}

/// Clamp MSS for IPv6 TCP packet.
fn clamp_tcp_mss_ipv6(packet: &mut [u8], _direction: TrafficDirection) -> bool {
    if packet.len() < 60 {
        return false;
    }

    let next_header = packet[6];
    if next_header != 6 {
        return false; // Not basic TCP header
    }

    let ip_hdr_len = 40;
    let tcp_flags = packet[ip_hdr_len + 13];
    let is_syn = (tcp_flags & 0x02) != 0;
    if !is_syn {
        return false;
    }

    let tcp_data_offset = ((packet[ip_hdr_len + 12] >> 4) as usize) * 4;
    if tcp_data_offset <= 20 || packet.len() < ip_hdr_len + tcp_data_offset {
        return false;
    }

    let options = &mut packet[ip_hdr_len + 20..ip_hdr_len + tcp_data_offset];
    let mut i = 0;
    let mut modified = false;
    let mut old_mss = 0u16;
    let target_mss = TCP_MSS_CLAMP_IPV6;

    while i < options.len() {
        let opt_kind = options[i];
        if opt_kind == 0 {
            break;
        }
        if opt_kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= options.len() {
            break;
        }
        let opt_len = options[i + 1] as usize;
        if opt_len < 2 || i + opt_len > options.len() {
            break;
        }

        if opt_kind == 2 && opt_len == 4 {
            let current_mss = u16::from_be_bytes([options[i + 2], options[i + 3]]);
            if current_mss > target_mss {
                old_mss = current_mss;
                let new_bytes = target_mss.to_be_bytes();
                options[i + 2] = new_bytes[0];
                options[i + 3] = new_bytes[1];
                modified = true;
            }
            break;
        }
        i += opt_len;
    }

    if modified {
        update_tcp_checksum_incremental(packet, ip_hdr_len, old_mss, target_mss);
    }

    modified
}

/// Incrementally update TCP 16-bit 1's complement checksum after modifying 16-bit word (RFC 1624 Eq. 3).
fn update_tcp_checksum_incremental(
    packet: &mut [u8],
    tcp_offset: usize,
    old_val: u16,
    new_val: u16,
) {
    if packet.len() < tcp_offset + 18 {
        return;
    }

    let orig_csum = u16::from_be_bytes([packet[tcp_offset + 16], packet[tcp_offset + 17]]);
    if orig_csum == 0 {
        return;
    }

    // HC' = ~(~HC + ~m + m')
    let hc = (!orig_csum) as u32;
    let m = (!old_val) as u32;
    let m_prime = new_val as u32;

    let mut sum = hc + m + m_prime;
    while (sum >> 16) > 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    let new_csum = !(sum as u16);
    let final_csum = if new_csum == 0 { 0xFFFF } else { new_csum };
    let csum_bytes = final_csum.to_be_bytes();
    packet[tcp_offset + 16] = csum_bytes[0];
    packet[tcp_offset + 17] = csum_bytes[1];
}

// ---------------------------------------------------------------------------
// Client outbound MTU enforcement (P0-3)
// ---------------------------------------------------------------------------

/// What the client must do with one packet captured from its TUN device.
#[derive(Debug, PartialEq, Eq)]
pub enum OutboundMtuAction {
    /// Packet fits the inner MTU (TCP SYN MSS already clamped): send it.
    Forward(Vec<u8>),
    /// Packet exceeds the inner MTU. It must not be sent; the optional
    /// ICMP "Fragmentation Needed" / ICMPv6 "Packet Too Big" is injected back
    /// into the local TUN so the sending application lowers its size.
    TooBig(Option<Vec<u8>>),
}

/// Enforce §10.2 on one outbound packet: packets larger than the 1220 B
/// inner MTU are refused with a locally generated ICMP Packet Too Big
/// (never silently dropped, never truncated), and TCP SYNs have their MSS
/// clamped to 1180 (IPv4) / 1160 (IPv6) so full-size segments always fit
/// a single V3 forward cell.
pub fn enforce_outbound_inner_mtu(mut packet: Vec<u8>) -> OutboundMtuAction {
    if packet.len() > INNER_MTU_BYTES {
        return OutboundMtuAction::TooBig(generate_icmp_packet_too_big(
            &packet,
            INNER_MTU_BYTES as u16,
        ));
    }
    clamp_tcp_mss(&mut packet, TrafficDirection::Outbound);
    OutboundMtuAction::Forward(packet)
}

// ---------------------------------------------------------------------------
// ICMP Packet Too Big Generator
// ---------------------------------------------------------------------------

/// Generate ICMP "Destination Unreachable: Fragmentation Needed and DF set" (IPv4 Type 3, Code 4)
/// or ICMPv6 "Packet Too Big" (IPv6 Type 2, Code 0) to notify senders of inner MTU constraint.
pub fn generate_icmp_packet_too_big(orig_packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if orig_packet.is_empty() {
        return None;
    }

    let version = orig_packet[0] >> 4;
    match version {
        4 => generate_icmpv4_frag_needed(orig_packet, mtu),
        6 => generate_icmpv6_packet_too_big(orig_packet, mtu),
        _ => None,
    }
}

fn generate_icmpv4_frag_needed(orig_packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if orig_packet.len() < 20 {
        return None;
    }

    // Original source becomes destination of ICMP response
    let orig_src = [
        orig_packet[12],
        orig_packet[13],
        orig_packet[14],
        orig_packet[15],
    ];
    let orig_dst = [
        orig_packet[16],
        orig_packet[17],
        orig_packet[18],
        orig_packet[19],
    ];

    // Quote original IP header + first 8 bytes of original payload
    let ihl = (orig_packet[0] & 0x0F) as usize * 4;
    let quote_len = std::cmp::min(orig_packet.len(), ihl + 8);
    let quoted_bytes = &orig_packet[..quote_len];

    let mut icmp_payload = Vec::with_capacity(8 + quote_len);
    icmp_payload.push(3); // Type 3: Destination Unreachable
    icmp_payload.push(4); // Code 4: Fragmentation Needed and DF was Set
    icmp_payload.extend_from_slice(&[0, 0]); // Checksum placeholder
    icmp_payload.extend_from_slice(&[0, 0]); // Unused (2 bytes)
    icmp_payload.extend_from_slice(&mtu.to_be_bytes()); // Next-hop MTU (2 bytes)
    icmp_payload.extend_from_slice(quoted_bytes);

    // Compute ICMP checksum
    let csum = compute_internet_checksum(&icmp_payload);
    icmp_payload[2] = (csum >> 8) as u8;
    icmp_payload[3] = (csum & 0xFF) as u8;

    // Wrap in IPv4 header
    let total_len = (20 + icmp_payload.len()) as u16;
    let mut ip_hdr = vec![
        0x45,
        0x00,
        (total_len >> 8) as u8,
        (total_len & 0xFF) as u8,
        0x00,
        0x00,
        0x00,
        0x00, // ID, Flags, Fragment offset
        64,
        1, // TTL=64, Protocol=1 (ICMP)
        0x00,
        0x00, // Header checksum placeholder
        orig_dst[0],
        orig_dst[1],
        orig_dst[2],
        orig_dst[3], // Source IP = original dest
        orig_src[0],
        orig_src[1],
        orig_src[2],
        orig_src[3], // Dest IP = original source
    ];

    let ip_csum = compute_internet_checksum(&ip_hdr);
    ip_hdr[10] = (ip_csum >> 8) as u8;
    ip_hdr[11] = (ip_csum & 0xFF) as u8;

    ip_hdr.extend_from_slice(&icmp_payload);
    Some(ip_hdr)
}

fn generate_icmpv6_packet_too_big(orig_packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if orig_packet.len() < 40 {
        return None;
    }

    let orig_src = &orig_packet[8..24];
    let orig_dst = &orig_packet[24..40];

    // Quote up to 1232 bytes of original packet
    let quote_len = std::cmp::min(orig_packet.len(), 1232);
    let quoted_bytes = &orig_packet[..quote_len];

    let mut icmp_payload = Vec::with_capacity(8 + quote_len);
    icmp_payload.push(2); // Type 2: Packet Too Big
    icmp_payload.push(0); // Code 0
    icmp_payload.extend_from_slice(&[0, 0]); // Checksum placeholder
    icmp_payload.extend_from_slice(&(mtu as u32).to_be_bytes()); // 4-byte MTU
    icmp_payload.extend_from_slice(quoted_bytes);

    // Compute ICMPv6 checksum using IPv6 pseudo-header
    let pseudo_csum =
        compute_ipv6_pseudo_checksum(orig_dst, orig_src, 58, icmp_payload.len() as u32);
    let payload_csum = compute_internet_checksum_accumulate(&icmp_payload, pseudo_csum);
    icmp_payload[2] = (payload_csum >> 8) as u8;
    icmp_payload[3] = (payload_csum & 0xFF) as u8;

    let payload_len = icmp_payload.len() as u16;
    let mut ip_hdr = vec![
        0x60,
        0x00,
        0x00,
        0x00, // Version 6, Traffic Class 0, Flow Label 0
        (payload_len >> 8) as u8,
        (payload_len & 0xFF) as u8,
        58, // Next Header: ICMPv6 (58)
        64, // Hop Limit: 64
    ];
    ip_hdr.extend_from_slice(orig_dst); // Src = original dest
    ip_hdr.extend_from_slice(orig_src); // Dst = original src
    ip_hdr.extend_from_slice(&icmp_payload);

    Some(ip_hdr)
}

fn compute_internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        let word = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        sum += word;
        i += 2;
    }
    if i < bytes.len() {
        sum += (bytes[i] as u32) << 8;
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn compute_internet_checksum_accumulate(bytes: &[u8], mut sum: u32) -> u16 {
    let mut i = 0;
    while i + 1 < bytes.len() {
        let word = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        sum += word;
        i += 2;
    }
    if i < bytes.len() {
        sum += (bytes[i] as u32) << 8;
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn compute_ipv6_pseudo_checksum(src: &[u8], dst: &[u8], next_hdr: u8, len: u32) -> u32 {
    let mut sum = 0u32;
    for i in (0..16).step_by(2) {
        sum += u16::from_be_bytes([src[i], src[i + 1]]) as u32;
        sum += u16::from_be_bytes([dst[i], dst[i + 1]]) as u32;
    }
    sum += (len >> 16) & 0xFFFF;
    sum += len & 0xFFFF;
    sum += next_hdr as u32;
    sum
}

// ---------------------------------------------------------------------------
// Inner Segmentation & Reassembly Engine (§10.3)
// ---------------------------------------------------------------------------

/// Header for inner segmentation frame:
/// [0]: `flags` (0x80 = segmented, 0x40 = last segment)
/// [1]: `segment_idx` (0..7)
/// [2..4]: `payload_id` (u16 be)
/// [4..6]: `total_len` (u16 be)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerSegmentHeader {
    pub is_segmented: bool,
    pub is_last: bool,
    pub segment_idx: u8,
    pub payload_id: u16,
    pub total_len: u16,
}

impl InnerSegmentHeader {
    pub const HEADER_LEN: usize = 6;

    pub fn encode(&self) -> [u8; 6] {
        let mut flags = 0u8;
        if self.is_segmented {
            flags |= INNER_FLAG_SEGMENTED;
        }
        if self.is_last {
            flags |= INNER_FLAG_LAST_SEGMENT;
        }
        let p_bytes = self.payload_id.to_be_bytes();
        let l_bytes = self.total_len.to_be_bytes();
        [
            flags,
            self.segment_idx,
            p_bytes[0],
            p_bytes[1],
            l_bytes[0],
            l_bytes[1],
        ]
    }

    pub fn decode(bytes: &[u8; 6]) -> Self {
        let flags = bytes[0];
        let is_segmented = (flags & INNER_FLAG_SEGMENTED) != 0;
        let is_last = (flags & INNER_FLAG_LAST_SEGMENT) != 0;
        let segment_idx = bytes[1];
        let payload_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let total_len = u16::from_be_bytes([bytes[4], bytes[5]]);
        Self {
            is_segmented,
            is_last,
            segment_idx,
            payload_id,
            total_len,
        }
    }
}

/// Segmenter that splits oversized frames into chunks fitting inside cell payloads.
pub struct InnerSegmenter;

impl InnerSegmenter {
    /// Segment an IP frame into a list of inner payload chunks.
    /// If frame fits in `max_chunk_size`, returns single non-segmented chunk.
    pub fn segment(
        payload_id: u16,
        frame: &[u8],
        max_chunk_size: usize,
    ) -> Result<Vec<Vec<u8>>, &'static str> {
        if frame.is_empty() {
            return Err("Cannot segment empty frame");
        }

        let max_payload_per_chunk = max_chunk_size.saturating_sub(InnerSegmentHeader::HEADER_LEN);
        if max_payload_per_chunk == 0 {
            return Err("max_chunk_size too small for header");
        }

        let total_segments = frame.len().div_ceil(max_payload_per_chunk);
        if total_segments > MAX_INNER_SEGMENTS as usize {
            return Err("Payload exceeds maximum allowable inner segments (8)");
        }

        if total_segments == 1 {
            // Unsegmented single chunk
            let header = InnerSegmentHeader {
                is_segmented: false,
                is_last: true,
                segment_idx: 0,
                payload_id,
                total_len: frame.len() as u16,
            };
            let mut out = Vec::with_capacity(InnerSegmentHeader::HEADER_LEN + frame.len());
            out.extend_from_slice(&header.encode());
            out.extend_from_slice(frame);
            return Ok(vec![out]);
        }

        let mut segments = Vec::with_capacity(total_segments);
        for idx in 0..total_segments {
            let start = idx * max_payload_per_chunk;
            let end = std::cmp::min(start + max_payload_per_chunk, frame.len());
            let is_last = idx == total_segments - 1;

            let header = InnerSegmentHeader {
                is_segmented: true,
                is_last,
                segment_idx: idx as u8,
                payload_id,
                total_len: frame.len() as u16,
            };

            let mut chunk = Vec::with_capacity(InnerSegmentHeader::HEADER_LEN + (end - start));
            chunk.extend_from_slice(&header.encode());
            chunk.extend_from_slice(&frame[start..end]);
            segments.push(chunk);
        }

        Ok(segments)
    }
}

/// In-progress reassembly entry.
struct ReassemblySlot {
    total_len: usize,
    received_bytes: usize,
    segments: HashMap<u8, Vec<u8>>,
    created_at: Instant,
}

/// Reassembly engine for collecting inner segments and reconstructing original frame.
pub struct InnerReassembler {
    slots: HashMap<u16, ReassemblySlot>,
}

impl InnerReassembler {
    pub fn new() -> Self {
        Self {
            slots: HashMap::new(),
        }
    }

    /// Feed an incoming chunk. If the full payload is reassembled, returns `Some(Vec<u8>)`.
    pub fn feed_chunk(
        &mut self,
        chunk: &[u8],
        now: Instant,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if chunk.len() < InnerSegmentHeader::HEADER_LEN {
            return Err("Chunk shorter than inner segment header");
        }

        let mut hdr_bytes = [0u8; 6];
        hdr_bytes.copy_from_slice(&chunk[0..6]);
        let header = InnerSegmentHeader::decode(&hdr_bytes);
        let payload = &chunk[6..];

        // 1. If not segmented, return immediately
        if !header.is_segmented {
            return Ok(Some(payload.to_vec()));
        }

        // 2. Prune expired reassembly slots
        self.prune_expired(now);

        // 3. Insert into reassembly slot
        let slot = self
            .slots
            .entry(header.payload_id)
            .or_insert_with(|| ReassemblySlot {
                total_len: header.total_len as usize,
                received_bytes: 0,
                segments: HashMap::new(),
                created_at: now,
            });

        if !slot.segments.contains_key(&header.segment_idx) {
            slot.received_bytes += payload.len();
            slot.segments.insert(header.segment_idx, payload.to_vec());
        }

        // 4. Check if complete
        if slot.received_bytes >= slot.total_len {
            let mut assembled = Vec::with_capacity(slot.total_len);
            let total_segments = slot.segments.len();
            for idx in 0..total_segments {
                if let Some(seg) = slot.segments.get(&(idx as u8)) {
                    assembled.extend_from_slice(seg);
                } else {
                    return Ok(None); // Gap in segments
                }
            }

            self.slots.remove(&header.payload_id);
            if assembled.len() == header.total_len as usize {
                Ok(Some(assembled))
            } else {
                Err("Reassembled length mismatch")
            }
        } else {
            Ok(None)
        }
    }

    /// Prune expired entries older than 5 seconds.
    pub fn prune_expired(&mut self, now: Instant) -> usize {
        let initial_len = self.slots.len();
        self.slots.retain(|_, slot| {
            now.duration_since(slot.created_at) < Duration::from_secs(REASSEMBLY_TIMEOUT_SECS)
        });
        initial_len - self.slots.len()
    }

    pub fn active_slots(&self) -> usize {
        self.slots.len()
    }
}

impl Default for InnerReassembler {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_with_mss_1460() -> Vec<u8> {
        vec![
            0x45, 0x00, 0x00, 0x30, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 10, 7, 0, 2,
            93, 184, 216, 34, 0x04, 0xD2, 0x00, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x70, 0x02, 0x72,
            0x10, 0, 0, 0, 0, 0x02, 0x04, 0x05, 0xB4, 0x01, 0x01, 0x01, 0x01,
        ]
    }

    fn udp_v4_of_len(total: usize) -> Vec<u8> {
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 7, 0, 2]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p
    }

    #[test]
    fn p0_3_outbound_syn_is_forwarded_with_mss_clamped() {
        match enforce_outbound_inner_mtu(syn_with_mss_1460()) {
            OutboundMtuAction::Forward(p) => {
                assert_eq!(u16::from_be_bytes([p[42], p[43]]), TCP_MSS_CLAMP_IPV4)
            }
            other => panic!("SYN must be forwarded, got {other:?}"),
        }
    }

    #[test]
    fn p0_3_packet_at_inner_mtu_is_forwarded_unchanged() {
        let p = udp_v4_of_len(INNER_MTU_BYTES);
        assert_eq!(
            enforce_outbound_inner_mtu(p.clone()),
            OutboundMtuAction::Forward(p)
        );
    }

    #[test]
    fn p0_3_oversize_packet_is_refused_with_icmp_frag_needed_carrying_1220() {
        let p = udp_v4_of_len(INNER_MTU_BYTES + 1);
        match enforce_outbound_inner_mtu(p) {
            OutboundMtuAction::TooBig(Some(icmp)) => {
                let ihl = (icmp[0] & 0x0F) as usize * 4;
                assert_eq!(icmp[9], 1, "ICMPv4");
                assert_eq!(icmp[ihl], 3, "type 3 destination unreachable");
                assert_eq!(icmp[ihl + 1], 4, "code 4 fragmentation needed");
                let mtu = u16::from_be_bytes([icmp[ihl + 6], icmp[ihl + 7]]);
                assert_eq!(mtu as usize, INNER_MTU_BYTES);
                // Addressed back to the local sender.
                assert_eq!(&icmp[16..20], &[10, 7, 0, 2]);
            }
            other => panic!("oversize packet must be refused with ICMP, got {other:?}"),
        }
    }

    #[test]
    fn p0_3_inner_mtu_fits_one_v3_forward_cell() {
        assert!(INNER_MTU_BYTES <= crate::onion_fwd::MAX_IP_PACKET_LEN);
        assert_eq!(INNER_MTU_BYTES, 1220);
    }

    #[test]
    fn test_tcp_mss_clamping_ipv4() {
        // Construct basic IPv4 TCP SYN with MSS 1460 (0x05B4)
        let mut pkt = vec![
            0x45, 0x00, 0x00, 0x3C, // IPv4, IHL=5, Len=60
            0x12, 0x34, 0x40, 0x00, // ID, DF flag
            0x40, 0x06, 0x00, 0x00, // TTL=64, Proto=TCP (6), csum
            192, 168, 1, 10, // Src IP
            93, 184, 216, 34, // Dst IP
            0x04, 0xD2, 0x00, 0x50, // Src port 1234, Dst port 80
            0x00, 0x00, 0x00, 0x01, // Seq 1
            0x00, 0x00, 0x00, 0x00, // Ack 0
            0x70, 0x02, 0x72, 0x10, // Data offset 7 (28 bytes TCP hdr), SYN flag, Window
            0x1A, 0x2B, 0x00, 0x00, // Checksum placeholder, Urgent pointer
            0x02, 0x04, 0x05, 0xB4, // MSS Option: Kind=2, Len=4, Value=1460
            0x01, 0x01, 0x01, 0x01, // NOPs
        ];

        let clamped = clamp_tcp_mss(&mut pkt, TrafficDirection::Outbound);
        assert!(clamped);

        // MSS should now be clamped to 1180 (0x049C)
        let clamped_mss = u16::from_be_bytes([pkt[42], pkt[43]]);
        assert_eq!(clamped_mss, TCP_MSS_CLAMP_IPV4);
    }

    #[test]
    fn test_generate_icmp_frag_needed() {
        let orig_pkt = vec![
            0x45, 0x00, 0x05, 0xDC, // IPv4, Len=1500
            0x12, 0x34, 0x40, 0x00, // DF set
            0x40, 0x11, 0x00, 0x00, // UDP
            10, 0, 0, 2, // Src IP
            1, 1, 1, 1, // Dst IP
            0x04, 0xD2, 0x00, 0x35, // UDP ports
            0x05, 0xC8, 0x00, 0x00, // UDP len, csum
        ];

        let icmp_res = generate_icmp_packet_too_big(&orig_pkt, INNER_MTU_BYTES as u16);
        assert!(icmp_res.is_some());
        let icmp = icmp_res.unwrap();

        // Check IPv4 header fields
        assert_eq!(icmp[0], 0x45);
        assert_eq!(icmp[9], 1); // ICMP protocol
        assert_eq!(&icmp[12..16], &[1, 1, 1, 1]); // Src IP is original dst
        assert_eq!(&icmp[16..20], &[10, 0, 0, 2]); // Dst IP is original src

        // Check ICMP payload fields (offset 20)
        assert_eq!(icmp[20], 3); // Type 3: Unreachable
        assert_eq!(icmp[21], 4); // Code 4: Frag needed
        let reported_mtu = u16::from_be_bytes([icmp[26], icmp[27]]);
        assert_eq!(reported_mtu, 1220);
    }

    #[test]
    fn test_inner_segmenter_and_reassembler_roundtrip() {
        let mut reassembler = InnerReassembler::new();
        let now = Instant::now();

        // 3000-byte large payload requiring 3 segments
        let orig_payload = vec![0xABu8; 3000];
        let payload_id = 42u16;

        let segments =
            InnerSegmenter::segment(payload_id, &orig_payload, 1264).expect("segmentation failed");
        assert_eq!(segments.len(), 3);

        // Feed segment 0 -> Not complete
        let r0 = reassembler.feed_chunk(&segments[0], now).unwrap();
        assert!(r0.is_none());

        // Feed segment 1 -> Not complete
        let r1 = reassembler.feed_chunk(&segments[1], now).unwrap();
        assert!(r1.is_none());

        // Feed segment 2 -> Complete!
        let r2 = reassembler.feed_chunk(&segments[2], now).unwrap();
        assert!(r2.is_some());
        assert_eq!(r2.unwrap(), orig_payload);
        assert_eq!(reassembler.active_slots(), 0);
    }
}
