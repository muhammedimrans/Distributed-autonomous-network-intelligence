//! Wire format for Zero Protocol.
//!
//! Two packet types on the wire:
//!
//!  MSG_HANDSHAKE (0x01): client→node key exchange
//!    [0x01][32 bytes public key]
//!
//!  MSG_CELL (0x02): fixed-size encrypted transport cell (client ↔ first hop only)
//!    [0x02][circuit_id 4B][epoch 2B][nonce 24B][ciphertext ...]
//!    Total: 1 + CELL_SIZE bytes
//!    epoch: ratchet epoch counter for forward secrecy
//!
//!  MSG_RELAY (0x03): raw forwarded onion blob (hop → hop, no re-encryption)
//!    [0x03][circuit_id 4B][blob ...]
//!    The blob is the inner onion — already encrypted by the client for the next hop.
//!
//! After a node decrypts its transport cell + onion layer, it reads a RelayPayload:
//!
//!  RELAY_HOP  (0x01): [type][addr_len 1B][addr ...][inner_onion ...]  → forward
//!  RELAY_DATA (0x02): [type][payload ...]                              → exit/deliver

// ---------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------

/// Fixed onion payload size — all relay payloads are padded to this size
/// before encryption so a passive observer cannot correlate packets by size.
///
/// Scheme: [real_len 2B][payload][random padding to FIXED_CELL_PAYLOAD]
///
/// Spec: `spec/wire.md` §1 — cell payload is 1280 B (transport 16 + routing 24
/// + payload 1280 = 1320 total). Re-exports `handshake_codec::CELL_PAYLOAD_LEN`
///   (the definition site) — not a second literal.

// ---------------------------------------------------------------------------
// Wire message type bytes
// ---------------------------------------------------------------------------

// P3-10: the classical plane's message bytes (`MSG_HANDSHAKE` 0x01,
// `MSG_CELL` 0x02, `MSG_RELAY` 0x03, `MSG_HANDSHAKE_WITH_CID` 0x04,
// `MSG_SPHINX` 0x05, `MSG_SPHINX_REPLY` 0x08, `MSG_HANDSHAKE_PQ` 0x30,
// `MSG_HANDSHAKE_PQ_AUTH` 0x31), the ZeroCert wire lengths and the
// `RelayPayload` type bytes for hop/data/ping/pong are deleted along with
// the code that spoke them. A V3 cell is recognised by its own version
// byte (`wire_cell::PROTOCOL_VERSION`, 0x30 at offset 0 of a 1320-byte
// datagram) and packet type, never by these.
//
// What remains below is the discovery, NAT-control and cover/loop traffic
// that is not part of the classical data plane and is still spoken.

pub const MSG_PUNCH: u8 = 0x10; // NAT hole-punch
pub const MSG_KEEPALIVE: u8 = 0x11; // NAT keepalive

// ---------------------------------------------------------------------------
// Cover packet helpers
// ---------------------------------------------------------------------------

// ── Hidden Service payload discriminators ─────────────────────────────────────
// These ride inside existing MSG_SPHINX exit payloads or MSG_RELAY Data cells.
// They are NOT wire-level message type bytes.

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── pad_to_cell / unpad_cell ─────────────────────────────────────────────

    #[test]
    fn pad_to_cell_is_fixed_size() {
        for payload_len in [0, 1, 100, 500, FIXED_CELL_PAYLOAD - 2] {
            let payload: Vec<u8> = (0..payload_len).map(|i| i as u8).collect();
            let padded = pad_to_cell(&payload);
            assert_eq!(
                padded.len(),
                FIXED_CELL_PAYLOAD,
                "pad_to_cell output must always be {} bytes (payload_len={})",
                FIXED_CELL_PAYLOAD,
                payload_len
            );
        }
    }

    #[test]
    fn pad_unpad_roundtrip() {
        let payload = b"L2 cell payload test";
        let padded = pad_to_cell(payload);
        let recovered = unpad_cell(&padded).expect("unpad failed");
        assert_eq!(recovered, payload, "unpad must recover original payload");
    }

    #[test]
    fn pad_to_cell_length_prefix_big_endian() {
        let payload = b"hello";
        let padded = pad_to_cell(payload);
        let real_len = ((padded[0] as usize) << 8) | (padded[1] as usize);
        assert_eq!(
            real_len,
            payload.len(),
            "2-byte BE length prefix must encode payload length"
        );
    }

    #[test]
    fn unpad_cell_rejects_short_input() {
        assert!(unpad_cell(&[]).is_none());
        assert!(unpad_cell(&[0x00]).is_none());
    }

    #[test]
    fn unpad_cell_rejects_truncated_payload() {
        // Claim 100 bytes but only provide 10
        let mut data = vec![0x00u8, 100u8]; // real_len = 100
        data.extend_from_slice(&[0u8; 10]);
        assert!(unpad_cell(&data).is_none());
    }

    // P3-10: the `RelayPayload`, `Cell` and `RelayCell` round-trip tests
    // went with the types. V3 cell encoding is vector-pinned against
    // `spec/vectors/` in `src/v3/wire_cell.rs`.

    // ── Cover and loop payloads ──────────────────────────────────────────────

    #[test]
    fn cover_payload_fixed_size_and_type() {
        let p = build_cover_payload(0);
        assert_eq!(
            p.len(),
            FIXED_CELL_PAYLOAD,
            "cover payload must be FIXED_CELL_PAYLOAD bytes"
        );
        assert_eq!(
            p[0], RELAY_COVER,
            "cover payload first byte must be RELAY_COVER"
        );
    }

    #[test]
    fn loop_payload_fixed_size_and_type() {
        let p = build_loop_payload();
        assert_eq!(
            p.len(),
            FIXED_CELL_PAYLOAD,
            "loop payload must be FIXED_CELL_PAYLOAD bytes"
        );
        assert_eq!(
            p[0], RELAY_LOOP,
            "loop payload first byte must be RELAY_LOOP"
        );
    }

    #[test]
    fn cover_and_loop_indistinguishable_by_size() {
        let cover = build_cover_payload(0);
        let looop = build_loop_payload();
        assert_eq!(
            cover.len(),
            looop.len(),
            "cover and loop payloads must be identical size (indistinguishable by observer)"
        );
    }
}
