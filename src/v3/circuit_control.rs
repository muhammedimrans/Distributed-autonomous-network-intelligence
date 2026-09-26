//! ADR 0038 circuit-control cells: `DESTROY` (`spec/wire.md` §5.7).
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
}
