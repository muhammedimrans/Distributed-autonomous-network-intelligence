//! Small datagrams that share the relay socket with V3 cells, and the
//! application payload tags. The V3 cell format itself is `wire_cell.rs`.

// NAT-control message bytes. They share the socket with V3 cells, which are
// recognised by their size and version byte, never by these.
pub const MSG_PUNCH: u8 = 0x10; // NAT hole-punch
pub const MSG_KEEPALIVE: u8 = 0x11; // NAT keepalive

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
