# 0038 — V3 circuit lifecycle and cover cells: DESTROY, epoch rekey, PADDING, LOOP

**Date:** 2026-09-26
**Status:** Accepted (decided under the project owner's delegation, 2026-09-26)
**Spec sections added:** `spec/wire.md` §5.7 (DESTROY), §5.8 (epoch rollover),
§5.9 (PADDING), §5.10 (LOOP); `spec/handshake.md` §6.1 (ratchet)
**Vectors:** `spec/vectors/circuit_control.json` (generator
`tools/gen-circuit-control-vectors.py`); `spec/vectors/ratchet.json`
(existing, unchanged)
**Progress items:** P2-1, P2-2, P2-3, P2-4, P2-5

## Problem

`spec/wire.md` §5 registers `DESTROY` (0x05), `PADDING` (0x06), `LOOP`
(0x07), `KEY_UPDATE` (0x09) and `KEY_UPDATE_ACK` (0x0A) but defines no
payload or processing for any of them, and none is implemented. As a result,
V3 circuits are never torn down on the wire, never rekeyed (`epoch` is always
0, so the 2³² sequence limit of architecture §9.3 is unenforced), carry no
link padding (the V3 runtime suppresses the legacy cover traffic and puts
nothing in its place), and L3 has no loop cells. CLAUDE.md rule 1 forbids
putting anything on the wire that `spec/` does not define, so the formats
must be specified first.

## Decisions

### 1. DESTROY is a link-level cell

`DESTROY` travels on one link at a time (client↔guard or relay↔relay) with
`packet_type = 0x05`, `routing.cid` = the circuit's CID on that link, and an
all-zero 1280-byte payload (no reason code — `spec/wire.md` §0: failures are
indistinguishable). It is authenticated by the normal `header_mac`, keyed
with that link's existing header key: the guard hop's session `hdr` key on
the client↔guard link, the ADR 0028 static-ECDH link key between relays.

The receiver verifies the MAC, tears down and zeroizes its session for that
CID, and sends its own `DESTROY` on the circuit's other link (if it has
one). Nothing is sent back on the arrival link. A relay that drops a session
for its own reasons (eviction, failed rekey) sends `DESTROY` on both links.

Rationale: the header MAC and both link keys already exist, so no new key or
payload structure is needed; a relay cannot build onion layers for other
hops, so a hop-by-hop link cell is the only way a relay-originated teardown
can propagate. Revealing "a circuit ended here" on a link leaks nothing an
observer does not already learn when the traffic stops.

### 2. Epoch rollover is signalled by the routing header `epoch` field

`KEY_UPDATE`/`KEY_UPDATE_ACK` stay registered but are **not sent** in v3.0.
The rekey signal is the cleartext `epoch` field every cell already carries
(and that the guard's `header_mac` already authenticates):

- The client, when a rekey trigger fires (§3), ratchets every hop to epoch
  `e+1` with the §9.6 ratchet (`spec/handshake.md` §6.1), derives all session
  keys for `e+1`, and from then on sends forward cells with `epoch = e+1` and
  a sequence that restarts at 1.
- A relay receiving a cell for a known CID whose `epoch` equals its current
  epoch + 1 derives the `e+1` keys from its retained `MS_e`. The guard
  commits only if the `header_mac` verifies under the new `hdr` key; later
  hops (whose `header_mac` is the link key) commit on the epoch value, with
  end-to-end integrity checked by the exit's redundancy check (§9.4) — a
  relay that tampers with `epoch` only causes its own circuit to fail, which
  it could already do by dropping cells.
- On commit the relay replaces its keys, starts fresh replay windows, and
  keeps the epoch-`e` keys for `PREVIOUS_EPOCH_GRACE_SECS` = 10 s to process
  cells still in flight, then zeroizes them. Any other epoch value is a
  silent discard.
- Backward cells are sealed under the epoch of the most recently committed
  forward epoch; the client accepts its current and previous epoch during
  the same grace window.

Rationale: no new message, no extra round trip, no ACK state machine, and
no window in which the two sides disagree about which keys a cell uses —
the epoch number is carried by the cell itself. An explicit ACK would add
state and a new failure mode without adding a security property.

### 3. Rekey and rotation triggers (client)

- Rekey when `rekey_interval_s` (consensus parameter, default 600 s) has
  elapsed or 2²⁰ cells were sent in the current epoch (SHOULD, architecture
  §9.6); rekey is mandatory before the sequence reaches 2³² — a circuit that
  cannot rekey is destroyed.
- Rotate (build a fresh circuit with a fresh hybrid handshake, then
  `DESTROY` the old one) at `circuit_max_lifetime_s` (default 3600 s): the
  ratchet is forward-secret within a circuit but does not re-run the KEM.

### 4. PADDING and LOOP are DATA cells on the wire

`spec/wire.md` §5 requires `PADDING` to be "wire-identical to `DATA`". A
cleartext `packet_type = 0x06` would make every cover cell recognisable, so
cover and loop cells are sent with `packet_type = 0x03` and transport flags
bits 1–2 zero. Types 0x06 and 0x07 stay registered and are not sent.

- **Link padding, client → guard.** A single-layer cell: `P` = redundancy
  header `{inner_len = 0, flags = 0x0001 (cover), segment_id = 0,
  check = MAC(K_pad[0], T(0) ‖ u16(0))}` followed by zeros, encrypted with the
  guard's forward layer. The guard, after peeling its layer, recognises it
  because `check` verifies under its `pad` key (a DATA cell's check is keyed
  with the exit's `fwd` key, so this cannot collide), and discards it.
- **Link padding, guard → client.** The same structure with the backward
  tweak `N(0)` and `K_pad[0]`, XORed with the guard's backward keystream. The
  client recognises it after peeling layer 0 and discards it.
- **LOOP (L3).** A normal forward DATA cell to the exit whose redundancy
  header has `flags = 0x0002 (loop)` and whose 16-byte body is
  `loop_id = MAC16(K_loop[h-1], u64(counter))`. The exit never injects it;
  it returns the same body as a backward DATA cell (e2e AEAD) with the loop
  flag. The client matches `loop_id`; a loop not returned within 10 s counts
  as lost (active-attack signal, architecture §12.4).

`MAC(K, m)` is keyed BLAKE2b-64 exactly as the §9.4 `check`; `MAC16` is keyed
BLAKE2b-128.

### 5. Runtime switches

Cover traffic costs bandwidth, and test networks need to turn it off. Link
padding (`link_padding`, default on, rate ladder step 0 = 50 cells/s) and
loop cells (`loop_cells`, default on for L3) are config options with the
environment overrides `ZERO_LINK_PADDING=0|1` and `ZERO_LOOP_CELLS=0|1`.
Turning them off is an explicit, logged choice; it never happens silently.

## Implementation notes (scheduling, not wire format)

- **Client link padding is top-up, not a full shaping queue.** Every
  step-0 slot (20 ms) a V3 circuit that sent no forward cell in that slot
  sends one PADDING cell, so the client→guard rate never drops below
  50 cells/s per circuit; real traffic above that rate is sent unshaped.
- **The guard pads the return direction only in answer to forward
  padding**, and only when no real backward cell went to that client in the
  current slot. This bounds guard padding by the client's own padding rate
  (and needs no per-session timer on the relay), and stops automatically
  when the client turns padding off.
- **Guard padding uses the guard session's own backward counter**, a
  different sequence space from the exit's return traffic on the same link,
  so the client recognises it (keyed check) *before* the data replay window
  and checks it against a separate padding window.

## Security notes

- No new key labels: `hdr`, `pad`, `loop` and `ratchet` already exist in the
  frozen key schedule (`spec/handshake.md` §6) for exactly these purposes.
- Every recognition check is a keyed MAC compared in constant time; a failed
  check means "not addressed to me", never an error response.
- `MS` is retained only to feed HKDF (ratchet), zeroized on commit of the
  next epoch and on teardown (CLAUDE.md invariant 5).

## Rejected alternatives

- **Explicit KEY_UPDATE/ACK exchange:** extra round trip and state machine,
  and a window where the two sides disagree about keys; no added property.
- **Cleartext 0x06/0x07 cover cells:** contradicts "wire-identical to DATA".
- **Onion-layered DESTROY from the client only:** relays could not originate
  teardown, so evicted or failed sessions would leak state.
