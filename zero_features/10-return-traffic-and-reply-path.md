# Return Traffic and the Reply Path

## What It Is

The mechanism by which a response — from an Exit's destination connection back to the Client — travels back through a circuit. Two distinct mechanisms coexist: the **V3 backward onion-layer path** (Data cells, see `07-onion-routing-and-layered-encryption.md`) and a **separate, classical `MSG_SPHINX_REPLY` mechanism** (`0x08`, in `src/packet.rs`/`src/reply.rs`/`src/circuit.rs`), plus a **reassembly layer** (`src/bwd_reassembly.rs`) for backward IP packets too large for one cell.

## Why Zero Protocol Uses It

A circuit is not automatically bidirectional just because the forward path exists — each hop needs to know where to send a backward-traveling cell without knowing the full path, and a large response IP packet needs a way to be split and reassembled without breaking the fixed-size cell invariant (`05-wire-protocol-and-cells.md`).

## Why It Matters for Privacy

The backward path re-uses the same per-hop routing-table indirection as the forward path (rewriting `cid` per hop), so a relay forwarding a reply still only knows its immediate neighbors — the same hop-isolation property that protects the forward path protects the reply.

## Advantages

- Per-hop circuit-table indirection (`cid_in → cid_out`, `V3RelaySession.downstream_cid`) means each relay only needs local state to route a backward cell correctly — no full-path knowledge required anywhere but the client and (for its own connection) the Exit.
- A dedicated reassembler bounded by `MAX_SEGMENTS = 8` and a 5-second timeout prevents an oversized or never-completing response from consuming unbounded client-side memory.

## Where It Is Used

Exit (originates backward Data cells via `exit_seal`/`build_exit_return_cell`), every intermediate hop (applies its ChaCha20 backward layer and forwards using its own downstream-routing state), Client (peels every hop's layer, opens the Exit's AEAD, reassembles if segmented).

## When It Is Used

Whenever the Exit's destination connection produces a response — continuously, for the lifetime of any open TCP/UDP flow through the circuit.

## Protocol Flow

```
Exit's real destination connection produces response bytes
        |
        v
exit_seal (XChaCha20-Poly1305 AEAD, e2e key) -> build_exit_return_cell[_segment]
        |
        v (WireCell, packet_type=Data, same routing cid the forward cell used at this hop)
Mix-2  -- apply_relay_backward_layer(bwd key) -->
        |
        v
Mix-1  -- apply_relay_backward_layer(bwd key) -->
        |
        v
Guard  -- apply_relay_backward_layer(bwd key) -->
        |
        v
Client -- client_peel_and_open_return_cell() -->
        |
        v
BackwardReassembler::feed()  <- only invoked if the response was segmented
        |
        v
reassembled IP packet
        |
        v
daemon.rs dispatch: is this a SOCKS5-V3 synthetic-port packet, or a real TUN flow?
   (V3SocksFlowTable::try_deliver_backward_packet)
        |                                  |
       yes                                 no
        |                                  |
        v                                  v
deliver to SOCKS5 flow's mpsc channel   inject into real TUN device
```

## Traffic Lifecycle

Data-plane (application response traffic). Runs continuously for the lifetime of any open flow, symmetric in cadence to the forward path but cryptographically distinct (see `07-onion-routing-and-layered-encryption.md`).

## Cryptography

See `07-onion-routing-and-layered-encryption.md` for the backward-direction cipher details (ChaCha20 intermediate layers, XChaCha20-Poly1305 AEAD at the Exit/client boundary). The separate classical `MSG_SPHINX_REPLY` path uses `session.circuit_key`-based onion encryption plus a 32-byte BLAKE2b MAC (`REPLY_MAC_LEN`), authenticated by a `ReplyRoute{upstream, k_reply}` reverse-route entry populated at CREATE/EXTEND-analogous points.

## Security Properties

- **Integrity boundary at the Exit's AEAD** for the V3 path (see `07-onion-routing-and-layered-encryption.md`).
- **Bounded reassembly resources**: `MAX_SEGMENTS = 8`, `REASSEMBLY_TIMEOUT = 5s`, per-circuit-slot keyed — an attacker cannot force unbounded reassembly-buffer growth.
- **Correct routing without full-path relay knowledge**, via per-hop `cid` rewriting.

## Failure Behavior

- A response segment that would exceed `MAX_SEGMENTS` is dropped rather than accepted incomplete/oversized.
- A reassembly that doesn't complete within `REASSEMBLY_TIMEOUT` (5s) is abandoned, freeing its slot.
- A tampered AEAD ciphertext at the Exit boundary fails to open — no plaintext is ever produced from tampered backward data (see `07-onion-routing-and-layered-encryption.md`).
- On the client side, `try_deliver_backward_packet` returning `false` (not addressed to a synthetic SOCKS5-V3 port) falls through to real TUN injection — this is the shared dispatch point deciding which of the two application-ingress paths (see `19-socks5-and-tcp-udp-bridging.md`) a given backward packet belongs to.

## Performance / Cost Considerations

One additional reassembly step only for responses exceeding the 1220-byte inner MTU (`06-circuit-construction-and-extend.md`'s sibling doc `05-wire-protocol-and-cells.md` has the exact byte figures). No numerical latency/throughput data is present in the repository.

## Configuration

None specific to this feature; `MAX_SEGMENTS`/`REASSEMBLY_TIMEOUT_SECS` are compile-time constants in `bwd_reassembly.rs`.

## Production Status

**Production implemented** for both the V3 backward-onion path and the classical `MSG_SPHINX_REPLY` mechanism — the two coexist as distinct, separately-used systems (V3 relay-hop Data-cell traffic vs. classical Sphinx/`RelayCell` traffic), not one superseding the other in the reviewed source.

## Tests and Validation

See `07-onion-routing-and-layered-encryption.md` for the onion-layer-specific backward tests (`three_hop_backward_roundtrip_matches_vector`, `test_four_hop_backward_roundtrip`, `exit_open_rejects_tampered_ciphertext`). No dedicated `bwd_reassembly.rs`-specific test names were confirmed in this research pass beyond the general onion_bwd coverage; a direct reader should check `src/bwd_reassembly.rs`'s own test module for segment-timeout and max-segment-exceeded coverage before citing specific test names here.

## Source Code

`src/onion_bwd.rs` (V3 backward layering), `src/bwd_reassembly.rs` (`BackwardReassembler`), `src/reply.rs`/`src/packet.rs`/`src/circuit.rs` (`MSG_SPHINX_REPLY`, `ReplyRoute`), `src/daemon.rs` (backward-packet dispatch, `V3SocksFlowTable::try_deliver_backward_packet`).

## Related ADRs / Documentation

`spec/wire.md` §7 (per-hop backward-cell routing), `docs/migration/CRITICAL_TCP_V3_BYPASS_REMEDIATION_REPORT.md` (referenced in `socks5.rs`/`forwarder.rs` comments for the SOCKS5-side dispatch this feature feeds into).

## Known Limitations / Gaps

Two parallel backward-traffic mechanisms (V3 onion-layer Data cells vs. classical `MSG_SPHINX_REPLY`) exist side by side; this is a documented architectural split, not itself a gap, but a reader should be careful not to conflate the two when tracing a specific traffic flow.
