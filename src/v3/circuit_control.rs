//! ADR 0038 circuit-control cells: `DESTROY` (`spec/wire.md` §5.7) and
//! link `PADDING` (§5.9).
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
}
