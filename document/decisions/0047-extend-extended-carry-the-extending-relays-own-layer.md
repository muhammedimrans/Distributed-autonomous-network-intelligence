# 0047 — EXTEND and EXTENDED Carry the Extending Relay's Own Onion Layer

**Date:** 2026-12-12
**Status:** **Proposed** (found and fixed during the 2026-12-12 six-VM testnet; needs maintainer review)
**Affects:** `spec/handshake.md` §2 (one sentence), `src/client_runtime/daemon.rs`
(EXTEND build and EXTENDED peel), `src/relay/node_loop.rs` (EXTEND and EXTENDED handling),
`src/v3/onion_bwd.rs`, `src/v3/onion_fwd.rs` (doc comments), plus the cell-size and
status changes in §6 below.
**Does not affect:** the CREATE/CREATED handshake, key schedule, transcript hash, DATA-cell
layering, the consensus format, or the on-wire cell layout.

## 1. Question

`spec/handshake.md` §2 says each `EXTEND` travels inside the already-established onion layers.
The 2026-12-12 packet capture showed the first `EXTEND` (client → Guard, to reach hop 2)
crossing the client–Guard link with **no** layer on it. Was that intended?

## 2. Findings

| Question | Answer | Evidence |
|---|---|---|
| Was the first EXTEND wrapped? | **No.** Layers were applied under hops `1..n-2` only, so for the first EXTEND the set was empty. | `daemon.rs` EXTEND build loop: the slice excluded the extending relay. |
| What did the relay do with it? | A TERMINAL branch parsed the EXTEND directly without peeling; a TRANSIT branch peeled. | `node_loop.rs`, `sess.downstream` is `None` / `Some`. |
| Why was it left off? | The code comment (and the `build_extended_return_cell` doc) reasoned that the client "does not have the key yet". That is true of the **new** hop's key, not of the extending relay's, which the client derived one round trip earlier. | `onion_bwd.rs` doc comment. |
| Does it contradict the spec? | Yes: spec §2 and ADR 0028 §9/§10 both assume the EXTEND is inside the layers. | |
| What was exposed? | On the client–Guard link: the hop-2 handshake bytes and the next-hop fingerprint. On the Guard–Mix1 link: the same for hop 3. The same payload bytes were then visible on two consecutive links, the property the CLAUDE.md DATA proof test exists to rule out. The `EXTENDED` return was likewise identical on both sides of the extending relay. | Capture on the Guard, `analyze_cap.py` v4. |

## 3. Decision

The extending relay's own layer is part of the circuit and is used like any other:

1. **Client.** The `EXTEND` is layered under **every established session**, the extending relay's included.
   The returned `EXTENDED` is peeled with every established session's backward key.
2. **Extending relay (terminal).** Peel its own forward layer first, then parse the `EXTEND`.
3. **Extending relay, on `EXTENDED`.** Apply its own backward layer to the `EXTENDED` it originates before sending it upstream,
   as every relay already does for cells that transit it.
4. The `CREATED`/`CREATE` of the **first** hop is unchanged: there is no established session yet, and the CREATE carries its own handshake.

No new key, nonce or domain separator is introduced: the layers use the existing `fwd`/`bwd` keys with the existing per-cell nonce construction.

## 4. Compatibility

This is a wire-visible change to what an EXTEND/EXTENDED payload looks like on the link, so client and relays must change together.
V3 is pre-release and `require_v3` is on, so there is no deployed population to keep compatible. A new client against an old relay (or the reverse) fails the
authentication check on the first EXTEND and fails closed with no response, as the fail-closed tests expect.

## 5. Tests

- `onion_bwd::test_extend_extended_layering_roundtrip` rewritten for the new layering (three established hops extending to a fourth).
- `onion_bwd::first_extend_is_not_visible_across_the_guard`: the client→Guard payload and the Guard's onward payload differ in more than 99 % of positions in aggregate over 64 cells (≥ 97 % per cell).
- `tests/adr0028_extend_fail_closed_tests.rs`: every EXTEND sent straight to a Guard is layered under the Guard's own forward key first.
- Live: a Guard-side capture of one build must show no matching payload pair across the two links for CREATE/EXTEND and CREATED/EXTENDED.

### Live result (2026-12-12 six-VM testnet, patched build `293605d9`, window containing one client connect with 3 circuits)

| Check | Result |
|---|---|
| client EXTEND (0x02, 9 cells on client->guard) == guard CREATE (0x01, 3 cells guard->mix) | 0 identical payloads |
| mix CREATED (0x81, 3 cells mix->guard) == guard EXTENDED (0x82, 9 cells guard->client) | 0 identical payloads |
| client EXTEND == guard EXTEND (6 cells guard->mix) | 0 identical payloads |
| DATA-cell proof test, every one-minute window of the run | PASS |
| Client circuit build and full matrix (ping, TUN HTTP/HTTPS, DoH, SOCKS) with the new layering | PASS |

Before the change the same capture showed the hop-2 EXTEND and the guard's CREATE differing in only about 33 payload positions, and CREATED/EXTENDED in one byte.

## 6. Related changes made in the same pass (not part of the spec change)

- Relays poll for a new consensus every 5 s for 300 s after an hourly boundary (every 60 s otherwise) instead of every 60 s always, which shrinks the window where a client holding the new document and a relay holding the old one disagree.
  *Correction (2026-12-14 testnet, 11:00 UTC):* as first written this did not shrink the window. The delay was chosen from the state at the previous poll, so the last pre-boundary sleep was still 60 s and the 5 s cadence began only after the first late fetch. Three of four relays accepted the new period 45 to 59 s after the boundary, and a client that fetched it at 11:00:19 was refused with `AuthTagMismatch` by the relays still holding the old one. A caught-up relay now sleeps `min(60 s, time to the next boundary)`, so it wakes at the boundary and then polls every 5 s until caught up; a refresh the verifier rejects is now logged (once per distinct error, at most every 10 minutes) instead of dropped. A relay and a client holding different documents still fail closed during the remaining seconds; closing that completely needs the relay to accept the previous period's hash for a short grace window, which is a spec change and is not made here.
- The 4-byte NAT punch/keepalive datagrams are sent as full 1320-byte datagrams (byte 0 keeps the tag the relay fast path keys on), and the separate keepalive is skipped when the 0x04 advertise cell is available.
- The client no longer contacts a public STUN server while building an L3 circuit, and no longer pings the DHT seed addresses from its own address unless `ZERO_DHT_DIRECT_BOOTSTRAP=1`.
- `--status` prints the exit of the live circuit, not the configured default. The first version of this parsed the last hop literally and printed `unknown` on the real status string, which ends in a rotation tag (`... :9004 [r0]`); found live, fixed by dropping the tag before parsing (unit test uses the real string).
- The exit answers a **retransmitted SYN for an already-open flow** with the same SYN-ACK again (same ISN), instead of ignoring it. This is standard proxy behaviour and is harmless, but it did **not** remove the intermittent TUN connect timeouts (see the 2026-12-12 run-3 results); the root cause of those is still open.
