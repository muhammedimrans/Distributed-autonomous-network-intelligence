# Wire Protocol and Cell Format

## What It Is

The fixed-size, frozen binary framing every message in Zero Protocol V3 rides in: the `WireCell` structure (`src/wire_cell.rs`), a 1320-byte unit split into a 16-byte transport header, a 24-byte routing header, and a 1280-byte payload, plus the complete registry of message types (`WirePacketType`) that can appear in that payload.

## Why Zero Protocol Uses It

A fixed cell size is the foundation every other traffic-analysis defense in this document set builds on (mixing, padding, traffic shaping): if cells varied in size, packet lengths alone would leak information about what's inside them. A single, frozen geometry also means every downstream component (crypto, replay windows, fragmentation, MTU handling) can reason about exact byte offsets without per-message-type special-casing.

## Why It Matters for Privacy

Without uniform cell size, an observer watching encrypted traffic on the wire could distinguish a `DATA` cell from a `KEEPALIVE` from a `BPRIME_INCREMENT_CLOSE` purely by length, narrowing down what's happening inside an otherwise-opaque encrypted stream. CLAUDE.md freezes this geometry explicitly: "Anything computing a size other than these is a bug, not a variation."

## Advantages

- Uniform on-wire size for every message type, including control messages — no length-based traffic classification.
- A single length-prefixed fragmentation mechanism (§6) handles any message too large for one cell, so large message types (like a B′ `CLOSE` carrying a full credential) don't need a bespoke framing scheme.
- Reserved-range design (`0x12–0x7F`, `0x83–0xFF`) lets new message types be added by future ADRs without breaking older relays, which silently discard unrecognized types.

## Where It Is Used

Every role, every packet, all the time — this is the base layer everything else (handshake, circuit data, replay, B′ payments) is framed in.

## When It Is Used

Continuously, for the entire lifetime of every connection.

## Wire Cell Geometry (frozen constants)

| Constant | Value | Source |
|---|---|---|
| Protocol version byte | `0x30` | `wire_cell.rs:17` |
| Transport header | 16 B | `wire_cell.rs:19` |
| Routing header | 24 B | `wire_cell.rs:20` |
| Cell payload | 1280 B | `handshake_codec.rs` (imported into `wire_cell.rs:13`) |
| Cell total | 1320 B | `wire_cell.rs:21` |
| Header MAC | 8 B | `wire_cell.rs:22` |
| Fragment header | 12 B | `wire_cell.rs:23` |
| Max on wire (IPv6) | 1368 B | `spec/wire.md:34` |
| Inner MTU | 1220 B | `onion_bwd.rs:56` (`MAX_BWD_IP_LEN`), matches `mtu.rs:14` |

All match CLAUDE.md's frozen wire-constants table exactly.

## Message Type Registry (`WirePacketType`, 19 registered values)

| Byte | Name | Byte | Name |
|---|---|---|---|
| 0x01 | Create | 0x0D | Intro |
| 0x02 | Extend | 0x0E | Rendezvous |
| 0x03 | Data | 0x0F | Receipt |
| 0x04 | Keepalive | 0x10 | BPrimeIncrementClose |
| 0x05 | Destroy | 0x11 | BPrimeIncrementAck |
| 0x06 | Padding | 0x81 | Created |
| 0x07 | Loop | 0x82 | Extended |
| 0x08 | Retry | | |
| 0x09 | KeyUpdate | | |
| 0x0A | KeyUpdateAck | | |
| 0x0B | ConsensusReq | | |
| 0x0C | ConsensusResp | | |

`0x12–0x7F` and `0x83–0xFF` are reserved — an unrecognized type is silently discarded by a relay that doesn't implement it (per `spec/wire.md` §7 and ADR 0027 §13), which is how new message types (like `0x10`/`0x11` for B′) can be added additively without breaking older relays.

## Protocol Flow

```
[TransportHeader: 16B]  version(1) | packet_type(1) | flags(2) | reserved(4) | header_mac(8)
[RoutingHeader:   24B]  cid(8) | sequence(8) | epoch(2) | reserved(6)
[Payload:       1280B]  message-type-specific content, or fragment content + FragHeader(12B) if FLAG_FRAGMENT set
```

Fragmentation: any message whose reassembled content exceeds one cell's payload capacity (minus the 12-byte `FragHeader`) spans multiple cells, each carrying `frag_id`/`frag_index`/`frag_count`/`total_len`. Reassembly is bounded (16 cells / 5-second TTL per `frag_id`, per spec/wire.md §6) and is endpoint-only — an intermediate relay that isn't the terminating hop for a given message type never reassembles it.

## Cryptography

`header_mac` (8 bytes) authenticates the transport header + routing header under the per-hop `V3SessionKeys.hdr` key (`compute_header_mac`/`verify_header_mac`, `wire_cell.rs:285-310`); this is checked before any payload processing, and before the replay window is consulted (a structural ordering, proven by test `validate_lookup_precedes_mac_structurally`).

## Security Properties

- **Uniform traffic shape** across all message types (see Advantages/Why It Matters).
- **Header-MAC integrity** — a cell whose transport/routing header was tampered with fails verification before any downstream logic runs.
- **Bounded fragmentation resources** — the 16-cell/5-second reassembly bound prevents an attacker from exhausting relay memory with an incomplete, never-finishing fragment set.

## Failure Behavior

- Malformed length / unregistered packet type: rejected at parse time (`WireCell::parse` returns `WireError`), never panics.
- Bad `header_mac`: discarded with `DiscardReason::Auth`, no response.
- Wrong version byte: rejected, discarded.
- All of the above are silent, fail-closed discards — CLAUDE.md's rule "Never let a cryptographic failure produce an observable response."

## Configuration

None — every constant here is compile-time frozen; CLAUDE.md explicitly states "Anything computing a size other than these is a bug, not a variation."

## Production Status

**Production implemented.**

## Tests and Validation

- `wire_cell.rs:1174` `wire_cell_roundtrip` — full serialize/parse round trip.
- `wire_cell.rs:1183` `wire_packet_type_all_nineteen` — confirms the exact registry size/contents.
- `wire_cell.rs:1204` `header_mac_matches_vectors` — cross-checked against `spec/vectors/cell_header.json`.
- `wire_cell.rs:1242` `validate_accepts_valid_cell`, `:1345` `validate_rejects_replay`, `:1361` `validate_lookup_precedes_mac_structurally` — proves the MAC-before-replay-window ordering.
- `spec/vectors/handshake_codec.json` — wire-level handshake message encode/decode vectors.

## Source Code

`src/wire_cell.rs`, `src/handshake_codec.rs` (source of `CELL_PAYLOAD_LEN`), `src/packet.rs` (classical/legacy packet types, distinct from `WirePacketType`).

## Related ADRs / Documentation

`spec/wire.md` (normative), CLAUDE.md's "Wire constants" table, `document/decisions/0027-bprime-increment-closure-wire-messages.md` (an example of the reserved-range extension mechanism in practice).

## Known Limitations / Gaps

None found — this layer is stable, frozen by explicit project policy, and has no known open gaps in the reviewed source.
