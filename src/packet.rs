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

    // P3-10: the `RelayPayload`, `Cell` and `RelayCell` round-trip tests
    // went with the types. V3 cell encoding is vector-pinned against
    // `spec/vectors/` in `src/v3/wire_cell.rs`.

    // ── Cover and loop payloads ──────────────────────────────────────────────
}
