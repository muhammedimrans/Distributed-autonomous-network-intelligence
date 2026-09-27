//! ADR 0038 circuit-control cells: `DESTROY` (`spec/wire.md` §5.7), link
//! `PADDING` (§5.9) and L3 `LOOP` (§5.10).
//!
//! Pure builders and checks — no I/O, no session state — so client and
//! relay share one implementation and the vectors in
//! `spec/vectors/circuit_control.json` pin it.

use crate::handshake_codec::CELL_PAYLOAD_LEN;
use crate::wire_cell::{
    compute_header_mac, RoutingHeader, TransportHeader, WireCell, WirePacketType, PROTOCOL_VERSION,
};

/// `DESTROY` for `cid` on one link, authenticated with that link's header
/// key (§5.7): all-zero payload, no reason code.
pub fn build_destroy_cell(k_hdr: &[u8; 32], cid: [u8; 8], epoch: u16, sequence: u64) -> WireCell {
    let mut cell = WireCell {
        transport: TransportHeader {
            version: PROTOCOL_VERSION,
            packet_type: WirePacketType::Destroy,
            flags: 0,
            reserved: 0,
            header_mac: [0u8; 8],
        },
        routing: RoutingHeader {
            cid,
            sequence,
            epoch,
            reserved: [0u8; 6],
        },
        payload: [0u8; CELL_PAYLOAD_LEN],
    };
    cell.transport.header_mac = compute_header_mac(k_hdr, &cell.transport, &cell.routing);
    cell
}

// ---------------------------------------------------------------------------
// PADDING (§5.9) — wire-identical to DATA, client↔guard only
// ---------------------------------------------------------------------------

use crate::handshake_engine::V3SessionKeys;
use crate::onion_fwd::{
    build_tweak, compute_check, DIRECTION_BACKWARD, DIRECTION_FORWARD, FLAG_COVER,
    REDUNDANCY_HEADER_LEN,
};
use subtle::ConstantTimeEq;

/// `P` = `{inner_len 0, flags cover, segment_id 0, check}` ‖ 1264 zeros.
fn padding_plaintext(k_pad: &[u8; 32], tweak: &[u8; 12]) -> [u8; CELL_PAYLOAD_LEN] {
    let mut p = [0u8; CELL_PAYLOAD_LEN];
    p[2..4].copy_from_slice(&FLAG_COVER.to_be_bytes());
    p[8..16].copy_from_slice(&compute_check(k_pad, tweak, 0, &[]));
    p
}

/// Constant-time: is `p` (layer 0 already removed) exactly the padding
/// plaintext for `tweak`? No early exit on content.
fn is_padding_plaintext(k_pad: &[u8; 32], tweak: &[u8; 12], p: &[u8; CELL_PAYLOAD_LEN]) -> bool {
    let expected = padding_plaintext(k_pad, tweak);
    let head_ok = p[..REDUNDANCY_HEADER_LEN].ct_eq(&expected[..REDUNDANCY_HEADER_LEN]);
    let rest = p[REDUNDANCY_HEADER_LEN..]
        .iter()
        .fold(0u8, |acc, b| acc | b);
    bool::from(head_ok & rest.ct_eq(&0u8))
}

/// Client → guard padding cell (§5.9): one Adiantum layer under the
/// guard's `fwd` key, header MAC under the guard's `hdr` key.
pub fn build_forward_padding_cell(
    guard: &V3SessionKeys,
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
) -> Result<WireCell, crate::onion_fwd::OnionError> {
    let tweak = build_tweak(DIRECTION_FORWARD, 0, epoch, sequence);
    let mut payload = padding_plaintext(&guard.pad, &tweak);
    crate::onion_fwd::encrypt(&guard.fwd, &tweak, &mut payload)?;
    Ok(crate::onion_fwd::build_forward_data_cell(
        guard, cid, epoch, sequence, payload,
    ))
}

/// Most padding cells sent in one scheduler wake-up. Equal to the backlog
/// window so a delayed wake (a CPU-starved runtime) can catch the link's
/// missed slots back up to the average rate, not merely one.
pub const MAX_PADDING_BURST: u64 = 10;
/// Missed slots remembered after a stall; older ones are forgiven rather
/// than paid back in one long burst.
pub const MAX_PADDING_BACKLOG_SLOTS: u64 = 10;

/// Top-up rule (ADR 0038 implementation notes): over `slots` elapsed
/// step-0 slots the circuit must have sent at least one cell per slot;
/// `real_sent` cells went out, so pad the shortfall, bounded per wake-up.
pub fn padding_shortfall(slots: u64, real_sent: u64) -> u64 {
    slots
        .min(MAX_PADDING_BACKLOG_SLOTS)
        .saturating_sub(real_sent)
        .min(MAX_PADDING_BURST)
}

/// Guard: after peeling its own forward layer, is this cell link padding?
pub fn is_forward_padding(guard: &V3SessionKeys, cell: &WireCell) -> bool {
    let tweak = build_tweak(
        DIRECTION_FORWARD,
        0,
        cell.routing.epoch,
        cell.routing.sequence,
    );
    is_padding_plaintext(&guard.pad, &tweak, &cell.payload)
}

/// Guard → client padding cell (§5.9): the guard's backward ChaCha20 layer
/// over `P`, header MAC under `hdr_key` (the guard's session `hdr`).
pub fn build_backward_padding_cell(
    guard: &V3SessionKeys,
    hdr_key: &[u8; 32],
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
) -> Result<WireCell, crate::onion_bwd::OnionBwdError> {
    let tweak = build_tweak(DIRECTION_BACKWARD, 0, epoch, sequence);
    let mut payload = padding_plaintext(&guard.pad, &tweak);
    crate::onion_bwd::apply_layer(&guard.bwd, 0, epoch, sequence, &mut payload)?;
    let mut cell = WireCell {
        transport: TransportHeader {
            version: PROTOCOL_VERSION,
            packet_type: WirePacketType::Data,
            flags: 0,
            reserved: 0,
            header_mac: [0u8; 8],
        },
        routing: RoutingHeader {
            cid,
            sequence,
            epoch,
            reserved: [0u8; 6],
        },
        payload,
    };
    cell.transport.header_mac = compute_header_mac(hdr_key, &cell.transport, &cell.routing);
    Ok(cell)
}

/// Client: is this (header-MAC-verified) backward cell link padding from
/// the guard? Works on a copy; the cell is left untouched for DATA
/// processing when it is not.
pub fn is_backward_padding(guard: &V3SessionKeys, cell: &WireCell) -> bool {
    let (epoch, seq) = (cell.routing.epoch, cell.routing.sequence);
    let mut p = cell.payload;
    if crate::onion_bwd::apply_layer(&guard.bwd, 0, epoch, seq, &mut p).is_err() {
        return false;
    }
    let tweak = build_tweak(DIRECTION_BACKWARD, 0, epoch, seq);
    is_padding_plaintext(&guard.pad, &tweak, &p)
}

// ---------------------------------------------------------------------------
// LOOP (§5.10) — an ordinary DATA cell to the exit, echoed back
// ---------------------------------------------------------------------------

/// Loop body length (`loop_id`).
pub const LOOP_ID_LEN: usize = 16;
/// A loop not back within this long is lost (§5.10).
pub const LOOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Outstanding loops remembered per circuit (bounded; oldest dropped as lost).
pub const MAX_PENDING_LOOPS: usize = 64;
/// Consecutive lost loops after which the circuit is treated as under
/// active attack (architecture §12.4) and replaced.
pub const LOST_LOOPS_BEFORE_REBUILD: u32 = 3;

/// Loop cells per minute: consensus `loop_rate_l3` (capped at its bound,
/// 60), optionally *raised* for testing by `ZERO_V3_LOOP_RATE_PER_MIN` —
/// more loops cost bandwidth but never weaken anything, fewer would.
pub fn loop_rate_with_override(consensus_per_min: u64, override_per_min: Option<&str>) -> u32 {
    let base = consensus_per_min.min(60);
    let rate = match override_per_min.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(v) if v > base && v <= 60 => v,
        _ => base,
    };
    rate as u32
}

/// `loop_id = BLAKE2b-128-MAC(key = K_loop[h-1], u64(counter))`.
pub fn loop_id(k_loop: &[u8; 32], counter: u64) -> [u8; LOOP_ID_LEN] {
    use blake2::digest::{consts::U16, Mac};
    let mut mac = match blake2::Blake2bMac::<U16>::new_from_slice(k_loop) {
        Ok(m) => m,
        Err(_) => return [0u8; LOOP_ID_LEN], // unreachable: 32-byte key
    };
    mac.update(&counter.to_be_bytes());
    let mut id = [0u8; LOOP_ID_LEN];
    id.copy_from_slice(&mac.finalize().into_bytes());
    id
}

/// Forward loop cell: all h layers, exit-layer flags `FLAG_LOOP`, body
/// `loop_id` (§5.10).
pub fn build_loop_cell(
    hops: &[V3SessionKeys],
    cid: [u8; 8],
    epoch: u16,
    sequence: u64,
    id: &[u8; LOOP_ID_LEN],
) -> Result<WireCell, crate::onion_fwd::RedundancyError> {
    let guard = hops
        .first()
        .ok_or(crate::onion_fwd::RedundancyError::Invalid)?;
    let payload = crate::onion_fwd::build_client_forward_payload_with_flags(
        hops,
        epoch,
        sequence,
        id,
        crate::onion_fwd::FLAG_LOOP,
    )?;
    Ok(crate::onion_fwd::build_forward_data_cell(
        guard, cid, epoch, sequence, payload,
    ))
}

/// Exit side: is a recovered forward payload a loop to echo? (Its body is
/// never injected anywhere.)
pub fn is_loop(flags: u16, body: &[u8]) -> bool {
    flags & crate::onion_fwd::FLAG_LOOP != 0 && body.len() == LOOP_ID_LEN
}

/// Client-side loop bookkeeping for one circuit.
#[derive(Debug, Default)]
pub struct LoopTracker {
    counter: u64,
    pending: std::collections::VecDeque<([u8; LOOP_ID_LEN], std::time::Instant)>,
    pub sent: u64,
    pub returned: u64,
    pub lost: u64,
    consecutive_lost: u32,
}

impl LoopTracker {
    /// Allocate the next `loop_id` (under the exit's current `loop` key)
    /// and remember it as outstanding.
    pub fn next(&mut self, k_loop: &[u8; 32], now: std::time::Instant) -> [u8; LOOP_ID_LEN] {
        let id = loop_id(k_loop, self.counter);
        self.counter = self.counter.wrapping_add(1);
        if self.pending.len() >= MAX_PENDING_LOOPS {
            self.pending.pop_front();
            self.record_lost(1);
        }
        self.pending.push_back((id, now));
        self.sent += 1;
        id
    }

    /// A loop came back. `true` if it matched an outstanding id (compared
    /// in constant time); unknown or duplicate ids are ignored.
    pub fn on_return(&mut self, body: &[u8]) -> bool {
        let mut hit = None;
        for (i, (id, _)) in self.pending.iter().enumerate() {
            if bool::from(id[..].ct_eq(body)) {
                hit = Some(i);
            }
        }
        match hit {
            Some(i) => {
                self.pending.remove(i);
                self.returned += 1;
                self.consecutive_lost = 0;
                true
            }
            None => false,
        }
    }

    /// Expire loops older than `LOOP_TIMEOUT`; returns how many were lost.
    pub fn expire(&mut self, now: std::time::Instant) -> u32 {
        let mut n = 0;
        while let Some((_, sent)) = self.pending.front() {
            if now.saturating_duration_since(*sent) < LOOP_TIMEOUT {
                break;
            }
            self.pending.pop_front();
            n += 1;
        }
        self.record_lost(n);
        n
    }

    fn record_lost(&mut self, n: u32) {
        self.lost += u64::from(n);
        self.consecutive_lost = self.consecutive_lost.saturating_add(n);
    }

    /// Too many consecutive losses: replace the circuit.
    pub fn should_rebuild(&self) -> bool {
        self.consecutive_lost >= LOST_LOOPS_BEFORE_REBUILD
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vector() -> serde_json::Value {
        serde_json::from_str(include_str!("../../spec/vectors/circuit_control.json")).unwrap()
    }

    fn arr<const N: usize>(v: &serde_json::Value) -> [u8; N] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn destroy_matches_spec_vector() {
        let v = &vector()["destroy"];
        let cell = build_destroy_cell(
            &arr::<32>(&v["K_hdr"]),
            arr::<8>(&v["cid"]),
            v["epoch"].as_u64().unwrap() as u16,
            v["sequence"].as_u64().unwrap(),
        );
        assert_eq!(cell.transport.header_mac, arr::<8>(&v["header_mac"]));
        let mut mac_input = cell.transport.mac_prefix().to_vec();
        mac_input.extend_from_slice(&cell.routing.serialize());
        assert_eq!(hex::encode(mac_input), v["mac_input"].as_str().unwrap());
    }

    #[test]
    fn destroy_is_a_full_size_zero_payload_cell_that_parses_back() {
        let cell = build_destroy_cell(&[9; 32], [1; 8], 0, 5);
        let bytes = cell.serialize();
        assert_eq!(bytes.len(), crate::wire_cell::CELL_TOTAL_LEN);
        let back = WireCell::parse(&bytes).unwrap();
        assert_eq!(back.transport.packet_type, WirePacketType::Destroy);
        assert!(back.payload.iter().all(|b| *b == 0));
        assert!(crate::wire_cell::verify_header_mac(
            &[9; 32],
            &back.transport,
            &back.routing
        ));
        assert!(!crate::wire_cell::verify_header_mac(
            &[8; 32],
            &back.transport,
            &back.routing
        ));
    }

    fn guard(pad: [u8; 32]) -> V3SessionKeys {
        let mut k = V3SessionKeys::derive(&[3; 64], &[4; 32], 0, 2);
        k.pad = pad;
        k
    }

    #[test]
    fn padding_checks_and_plaintext_match_spec_vector() {
        let v = &vector()["padding"];
        let k_pad = arr::<32>(&v["K_pad"]);
        let t_f = arr::<12>(&v["forward_tweak"]);
        let t_b = arr::<12>(&v["backward_tweak"]);
        let (epoch, seq) = (
            v["epoch"].as_u64().unwrap() as u16,
            v["sequence"].as_u64().unwrap(),
        );
        assert_eq!(build_tweak(DIRECTION_FORWARD, 0, epoch, seq), t_f);
        assert_eq!(build_tweak(DIRECTION_BACKWARD, 0, epoch, seq), t_b);
        let pf = padding_plaintext(&k_pad, &t_f);
        assert_eq!(pf[8..16], arr::<8>(&v["forward_check"]));
        assert_eq!(
            hex::encode(&pf[..16]),
            v["forward_plaintext_prefix"].as_str().unwrap()
        );
        assert!(pf[16..].iter().all(|b| *b == 0));
        assert_eq!(pf.len() as u64, v["plaintext_len"].as_u64().unwrap());
        assert_eq!(
            padding_plaintext(&k_pad, &t_b)[8..16],
            arr::<8>(&v["backward_check"])
        );
    }

    #[test]
    fn forward_padding_round_trips_through_the_guard_layer() {
        let g = guard([0x5a; 32]);
        let mut cell = build_forward_padding_cell(&g, [1; 8], 2, 41).unwrap();
        assert_eq!(
            cell.transport.packet_type,
            WirePacketType::Data,
            "wire-identical to DATA"
        );
        assert_eq!(cell.transport.flags, 0);
        assert!(crate::wire_cell::verify_header_mac(
            &g.hdr,
            &cell.transport,
            &cell.routing
        ));
        assert!(
            !is_forward_padding(&g, &cell),
            "ciphertext is not recognised before peeling"
        );
        crate::onion_fwd::peel_forward_layer(&g, 0, &mut cell).unwrap();
        assert!(is_forward_padding(&g, &cell));
    }

    #[test]
    fn data_cells_are_never_mistaken_for_padding() {
        let g = guard([0x5a; 32]);
        let others: Vec<V3SessionKeys> = (1..3)
            .map(|h| V3SessionKeys::derive(&[h; 64], &[h; 32], h, 2))
            .collect();
        let hops = [vec![g.clone()], others].concat();
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45; // IPv4, 20-byte header
        pkt[3] = 28;
        let mut cell =
            crate::onion_fwd::build_client_forward_cell(&hops, [1; 8], 2, 41, &pkt).unwrap();
        crate::onion_fwd::peel_forward_layer(&g, 0, &mut cell).unwrap();
        assert!(!is_forward_padding(&g, &cell));
    }

    #[test]
    fn padding_is_bound_to_key_sequence_and_epoch() {
        let g = guard([0x5a; 32]);
        let mut cell = build_forward_padding_cell(&g, [1; 8], 2, 41).unwrap();
        crate::onion_fwd::peel_forward_layer(&g, 0, &mut cell).unwrap();
        assert!(
            !is_forward_padding(&guard([0x5b; 32]), &cell),
            "other pad key"
        );
        let mut moved = cell.clone();
        moved.routing.sequence = 42;
        assert!(!is_forward_padding(&g, &moved), "other sequence");
        let mut tail = cell.clone();
        tail.payload[1000] = 1;
        assert!(!is_forward_padding(&g, &tail), "non-zero body");
    }

    #[test]
    fn backward_padding_is_recognised_by_the_client_only_under_its_guard_keys() {
        let g = guard([0x5a; 32]);
        let cell = build_backward_padding_cell(&g, &g.hdr, [1; 8], 2, 7).unwrap();
        assert_eq!(cell.transport.packet_type, WirePacketType::Data);
        assert!(crate::wire_cell::verify_header_mac(
            &g.hdr,
            &cell.transport,
            &cell.routing
        ));
        assert!(is_backward_padding(&g, &cell));
        assert!(!is_backward_padding(&guard([0x5b; 32]), &cell));
        let bytes = cell.serialize();
        let parsed = WireCell::parse(&bytes).unwrap();
        assert!(is_backward_padding(&g, &parsed));
        // Forward and backward padding are not interchangeable.
        let fwd = build_forward_padding_cell(&g, [1; 8], 2, 7).unwrap();
        assert!(!is_backward_padding(&g, &fwd));
    }

    #[test]
    fn padding_shortfall_tops_up_to_one_cell_per_slot() {
        assert_eq!(padding_shortfall(1, 0), 1, "idle slot: one padding cell");
        assert_eq!(padding_shortfall(1, 3), 0, "busy slot: nothing");
        assert_eq!(
            padding_shortfall(4, 1),
            3,
            "late wake-up: pay back missed slots"
        );
        assert_eq!(padding_shortfall(20, 0), MAX_PADDING_BURST, "bounded burst");
        assert_eq!(
            padding_shortfall(1000, 0),
            MAX_PADDING_BURST,
            "stall forgiven, not replayed"
        );
        assert_eq!(padding_shortfall(0, 0), 0);
    }

    #[test]
    fn padding_ciphertext_looks_like_data_ciphertext() {
        // Byte-level sanity: the encrypted payload is not mostly zeros.
        let g = guard([0x5a; 32]);
        let f = build_forward_padding_cell(&g, [1; 8], 2, 41).unwrap();
        let b = build_backward_padding_cell(&g, &g.hdr, [1; 8], 2, 41).unwrap();
        for c in [f, b] {
            let zeros = c.payload.iter().filter(|x| **x == 0).count();
            assert!(zeros < 40, "ciphertext has {zeros} zero bytes");
        }
    }

    #[test]
    fn loop_ids_match_spec_vector() {
        let v = &vector()["loop"];
        let k = arr::<32>(&v["K_loop"]);
        for c in ["counter_0", "counter_1"] {
            let e = &v[c];
            assert_eq!(
                loop_id(&k, e["counter"].as_u64().unwrap()),
                arr::<16>(&e["loop_id"]),
                "{c}"
            );
        }
    }

    fn three_hops() -> Vec<V3SessionKeys> {
        (0..3u8)
            .map(|h| V3SessionKeys::derive(&[h + 1; 64], &[h + 9; 32], h, 0))
            .collect()
    }

    #[test]
    fn loop_cell_is_a_data_cell_the_exit_recognises_after_all_layers() {
        let hops = three_hops();
        let id = loop_id(&hops[2].r#loop, 0);
        let mut cell = build_loop_cell(&hops, [5; 8], 0, 9, &id).unwrap();
        assert_eq!(cell.transport.packet_type, WirePacketType::Data);
        assert_eq!(cell.transport.flags, 0);
        for (h, k) in hops.iter().enumerate().take(2) {
            crate::onion_fwd::peel_forward_layer(k, h as u8, &mut cell).unwrap();
            assert!(
                crate::onion_fwd::recover_exit_payload(k, h as u8, &cell).is_err(),
                "hop {h} cannot read it"
            );
        }
        crate::onion_fwd::peel_forward_layer(&hops[2], 2, &mut cell).unwrap();
        let (hdr, body) = crate::onion_fwd::recover_exit_payload(&hops[2], 2, &cell).unwrap();
        assert!(is_loop(hdr.flags, &body));
        assert_eq!(body, id);
        assert!(!is_loop(0, &body), "ordinary data is not a loop");
    }

    #[test]
    fn exit_echo_opens_at_the_client_with_the_loop_flag() {
        let hops = three_hops();
        let id = loop_id(&hops[2].r#loop, 3);
        let mut back = crate::onion_bwd::build_exit_return_cell_segment(
            &hops[2],
            &hops[0].hdr,
            2,
            [5; 8],
            0,
            77,
            &id,
            crate::onion_fwd::FLAG_LOOP,
            0,
        )
        .unwrap();
        for h in (0..2).rev() {
            crate::onion_bwd::apply_relay_backward_layer(&hops[h], h as u8, &mut back).unwrap();
        }
        let (hdr, body) = crate::onion_bwd::client_peel_and_open_return_cell(&hops, &back).unwrap();
        assert!(hdr.flags & crate::onion_fwd::FLAG_LOOP != 0);
        let mut t = LoopTracker::default();
        let now = std::time::Instant::now();
        t.counter = 3;
        let sent = t.next(&hops[2].r#loop, now);
        assert_eq!(sent, id);
        assert!(t.on_return(&body));
        assert_eq!((t.sent, t.returned, t.lost), (1, 1, 0));
    }

    #[test]
    fn tracker_ignores_unknown_and_duplicate_returns() {
        let mut t = LoopTracker::default();
        let now = std::time::Instant::now();
        let id = t.next(&[1; 32], now);
        assert!(!t.on_return(&[0u8; 16]));
        assert!(!t.on_return(&id[..8]), "short body never matches");
        assert!(t.on_return(&id));
        assert!(!t.on_return(&id), "a loop is matched once");
    }

    #[test]
    fn tracker_counts_losses_and_asks_for_rebuild_after_three_in_a_row() {
        let mut t = LoopTracker::default();
        let t0 = std::time::Instant::now();
        let a = t.next(&[1; 32], t0);
        assert_eq!(t.expire(t0 + std::time::Duration::from_secs(9)), 0);
        assert!(t.on_return(&a));
        for _ in 0..2 {
            t.next(&[1; 32], t0);
        }
        assert_eq!(t.expire(t0 + LOOP_TIMEOUT), 2);
        assert!(!t.should_rebuild());
        let b = t.next(&[1; 32], t0 + LOOP_TIMEOUT);
        assert!(t.on_return(&b), "a success resets the streak");
        for _ in 0..3 {
            t.next(&[1; 32], t0);
        }
        assert_eq!(t.expire(t0 + LOOP_TIMEOUT * 2), 3);
        assert!(t.should_rebuild());
        assert_eq!(t.lost, 5);
    }

    #[test]
    fn loop_rate_override_only_raises() {
        assert_eq!(loop_rate_with_override(4, None), 4);
        assert_eq!(loop_rate_with_override(4, Some("60")), 60);
        assert_eq!(loop_rate_with_override(4, Some("2")), 4, "never lowers");
        assert_eq!(
            loop_rate_with_override(4, Some("61")),
            4,
            "never above the bound"
        );
        assert_eq!(loop_rate_with_override(4, Some("x")), 4);
        assert_eq!(loop_rate_with_override(500, None), 60);
        assert_eq!(
            loop_rate_with_override(0, None),
            0,
            "consensus may turn loops off"
        );
    }

    #[test]
    fn tracker_memory_is_bounded() {
        let mut t = LoopTracker::default();
        let now = std::time::Instant::now();
        for _ in 0..(MAX_PENDING_LOOPS + 10) {
            t.next(&[1; 32], now);
        }
        assert_eq!(t.pending.len(), MAX_PENDING_LOOPS);
        assert_eq!(t.lost, 10);
    }
}
