# NAT Traversal, STUN, and MTU Handling

## What It Is

Three related connectivity-hardening mechanisms: UDP hole-punching and keepalive (`src/nat.rs`), STUN-based external-address discovery (`src/stun.rs`), and path-MTU-safe cell/segment handling (`src/mtu.rs`).

## Why Zero Protocol Uses It

Zero Protocol's transport is fundamentally UDP-based (see `16-transport-adaptation-and-bridges.md`), and most real-world clients sit behind a NAT that won't accept unsolicited inbound UDP without an existing outbound mapping. Separately, the network's fixed 1320-byte cell (`05-wire-protocol-and-cells.md`) can exceed common real-world path MTUs (historically ~900B links caused silent failures, especially for QUIC/HTTP-3 paths that enforce a strict 1200B initial-packet floor), so MTU-safe framing and TCP MSS clamping are needed for reliable delivery.

## Why It Matters for Privacy

Indirectly: a client that can't establish or maintain a NAT-punched path, or whose traffic is silently black-holed by an MTU mismatch, has no working connection at all — reliability underpins every other privacy mechanism in this document set. These are not anonymity-enhancing mechanisms in themselves.

**Directly, as of a 2026-09-02 fix**: at privacy level L3, `daemon.rs::build_one_circuit_v3`'s NAT-punch step used to send its hole-punch traffic to *every* hop in the circuit — Guard, Mix1, Mix2, and Exit alike — a leftover from the pre-ADR-0028 direct-dial design that put the client's real source IP on every hop's network stack at the transport layer, even though relays drop the punch payload unprocessed. This has been fixed: `daemon::nat_punch_targets_v3` now scopes the punch target list to the Guard's address only, matching the client's actual direct-dial model under relay-mediated `EXTEND` telescoping. See `06-circuit-construction-and-extend.md`'s "Known Limitations / Gaps" section for the full root cause, fix, and test evidence.

## Advantages

- STUN discovery runs on the *actual socket* that will receive replies, so the discovered NAT mapping is guaranteed to match the socket actually used for the circuit — not a separate probe socket whose mapping might differ.
- MTU handling includes both proactive TCP MSS clamping and reactive ICMP "Packet Too Big"/"Fragmentation Needed" generation, covering both TCP's own self-limiting behavior and protocols (like raw UDP/QUIC) that rely on ICMP feedback.

## Where It Is Used

Client and relay both use NAT punching/keepalive to maintain circuit-hop UDP mappings; MTU handling applies at the Exit (constructing/clamping outbound TCP segments) and throughout the onion-layer stack (bounding the inner MTU all cells must respect).

## When It Is Used

NAT punching: at circuit build. Keepalive: continuously, every 4 seconds, for the circuit's lifetime. MTU clamping: per TCP SYN/SYN-ACK segment; segmentation/reassembly: per oversized non-TCP frame.

## Protocol Flow

```
Circuit hop UDP path established
        |
        v
nat_punch_targets_v3(path): Guard's address only (as of the 2026-09-02 fix —
   previously every hop address, a real IP-exposure leak; see Known
   Limitations in 06-circuit-construction-and-extend.md)
        |
        v
punch_circuit(): sends MSG_PUNCH (0x10) x5 at 50ms intervals to each target
        |
        v
start_keepalive_with_tip(): every 4s, sends MSG_KEEPALIVE (0x11);
   additionally, when holding a consensus tip, sends a full 1320B wire
   0x04 KEEPALIVE cell advertising (period, hash) on the same UDP path
```

```
Oversized inner packet (>1220B inner MTU)
        |
        v
InnerSegmenter splits into <=8 segments (MAX_INNER_SEGMENTS)
        |
        v
InnerReassembler on the receiving end, 5s timeout (REASSEMBLY_TIMEOUT_SECS)
```

## Traffic Lifecycle

Transport/link-layer, applies to all traffic categories uniformly (control and data) since every cell must fit within the same MTU-safe framing.

## Cryptography

None — these are connectivity/framing mechanisms operating below the encryption layer.

## Security Properties

Not a security or privacy boundary in itself; correctness here is a reliability property, not an anonymity property. The one exception is the punch *target list* itself: which addresses receive hole-punch traffic is a hop-isolation property, and is now scoped to the Guard only — see "Why It Matters for Privacy" above.

## Failure Behavior

- STUN discovery failure: falls back to the local address (`external_addr_or_local`) rather than blocking indefinitely.
- Reassembly not completing within 5 seconds: abandoned, freeing the reassembly slot (bounded resource use, same pattern as `10-return-traffic-and-reply-path.md`'s backward reassembly).

## Performance / Cost Considerations

`INNER_MTU_BYTES = 1220` (Payload 1280B − 16B redundancy header = 1264B, further bounded to 1220B for the actual inner MTU); `TCP_MSS_CLAMP_IPV4 = 1180`, `TCP_MSS_CLAMP_IPV6 = 1160`. These constants match CLAUDE.md's frozen wire table exactly (see `05-wire-protocol-and-cells.md`).

## Configuration

STUN server defaults to `stun.l.google.com:19302`; not otherwise configurable in the reviewed source. MTU constants are compile-time fixed.

## Production Status

**Production implemented.**

## Tests and Validation

Constant-value cross-checks against `CLAUDE.md`'s frozen wire table (performed directly in this documentation pass, matched exactly); specific `#[test]` function names for `mtu.rs`'s segmenter/reassembler and `nat.rs`'s punch/keepalive logic were not individually enumerated in this research pass — a reader adding test citations here should check `src/mtu.rs`'s and `src/nat.rs`'s own test modules directly.

## Source Code

`src/nat.rs`, `src/stun.rs`, `src/mtu.rs`.

## Related ADRs / Documentation

`document/decisions/0016-phase-8-mtu-exit-hardening-and-hidden-services.md` §1.1/1.2 (MTU/exit-hardening portion; the hidden-services portion of this ADR is covered in `21-hidden-services.md`).

## Known Limitations / Gaps

None currently found specific to this feature beyond the inherent limitation that STUN-based discovery cannot guarantee traversal through every NAT topology (e.g., symmetric NATs are a known-hard case for any hole-punching scheme, though this is a general networking limitation, not something this codebase claims to solve universally). A real IP-exposure gap (the L3 NAT-punch target list including Mix1/Mix2/Exit) was found and fixed on 2026-09-02 — see `06-circuit-construction-and-extend.md`.
