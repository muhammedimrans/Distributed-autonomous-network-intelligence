# 0006 — Transparency: client equivocation detection vs public log

**Date:** 2026-08-08  
**Status:** Accepted  
**Affects:** client consensus observation / §2.3 step 7 / §2.4–§2.5;
`spec/wire.md` §5 `KEEPALIVE` payload layout (was registry-only);
does **not** freeze a public transparency-log schema  
**Spec sections:** architecture §2.3 steps 5–8, §2.4 (transparency),
§2.5 (gossip cross-check); `spec/wire.md` cell types `0x04` KEEPALIVE,
`0x0B`/`0x0C` CONSENSUS_REQ/RESP

---

## Context

Architecture §2.4 is three sentences:

> Every consensus MUST be appended to a public, hash-chained
> transparency log. Clients MUST verify `prev_hash` continuity across
> the consensuses they observe. Any client holding two valid consensuses
> at the same `period` with different hashes possesses non-repudiable
> proof of DirAuth equivocation.

§2.5 adds:

> Relays MUST advertise `(period, consensus_hash)` in every keepalive.
> Clients MUST compare across independent circuits and MUST fail closed
> on a mismatch at equal period.

Neither section defines a log entry schema, who appends, fetch transport,
retention, or inclusion proofs. Inventory lists `dirauth/log.rs` as NEW
"append-only transparency log." Treating "implement §2.4" as one blob
would either (a) build an entire CT-like subsystem prematurely, or
(b) defer everything and leave equivocation silent.

### Investigation (codebase, 2026-08-08)

| Question | Finding |
|---|---|
| Multiple independent consensus-fetch paths today? | **No.** Only live document path: `DirectoryClient::fetch_nodes` → `GET {base}/api/v1/consensus`. |
| Second `(period, hash)` observation today? | **No.** `gossip.rs` is peer discovery only. NAT `0x11` is hole-punch, not §2.5. |
| `0x04` KEEPALIVE payload layout in `spec/wire.md`? | **Absent.** Registry row only (“Carries `(period, consensus_hash)`”). Same gap class as RETRY before `spec/handshake.md` §8 got an offset table. |
| Does Part A couple to Part B (public log)? | **No.** |
| Does Part A stand alone with zero new observation infra? | **No** — needs a second channel. That channel is §2.5 / wire `0x04`, not Part B. |

**Coupling verdict:** Part A is not tightly coupled to Part B (unlike F-017 ↔ F-008a). Part A **is** tightly coupled to ≥2 independent `(period, hash)` inputs. Those come from §2.5 keepalive advertise, not from inventing the public log first.

---

## Decision

### Wire layout — `0x04` KEEPALIVE payload (frozen here + `spec/wire.md`)

Confirmed gap: no offset table existed. Freeze now (RETRY treatment).

`packet_type = 0x04` in the transport header (`spec/wire.md` §2 / §5).
Cell geometry unchanged: transport 16 B ‖ routing 24 B ‖ payload 1280 B = 1320 B.

**`KEEPALIVE` cell payload (1280 B):**

```
 offset  size  field            type       validity
 ------  ----  ---------------  ---------  --------
      0     8  period           u64 BE     Consensus period (architecture §2.3
                                            `period` / unix_hour). MUST NOT be 0
                                            on send for a real advertise.
      8    32  consensus_hash   [u8;32]    BLAKE2b-256 of the consensus body
                                            (JCS of content excluding
                                            `signatures[]`) — raw bytes, not
                                            `b2:`-hex.
     40  1240  padding          [u8;1240]  MUST be all zero on send.
                                            MUST NOT be checked on receive.
```

Integers big-endian per `spec/wire.md` §0. Vectors:
`spec/vectors/consensus_keepalive.json`.

**Part A header_mac / cid note:** Full `K_hdr`-authenticated circuit cells
remain the long-term path (`wire_cell` daemon wiring). For Part A’s minimum
advertise on the existing UDP keepalive path, senders MAY emit a
geometrically correct 1320 B cell with `cid = 0`, `sequence = 0`,
`epoch = 0`, and `header_mac = 0` when no per-hop `K_hdr` is available on
that socket. Receivers of §2.5 advertise MUST accept that form after
validating `version == 0x30`, `packet_type == 0x04`, and payload field
sizes — they MUST NOT require header_mac verification for this
unauthenticated link advertise. This exception is Part A only and MUST
be deleted when keepalive moves onto the authenticated cell path.

Legacy NAT hole-punch remains `MSG_KEEPALIVE = 0x11` / `MSG_PUNCH = 0x10`
and MUST NOT carry consensus fields. Wire `0x04` is distinguishable on
the wire: cells begin with `version = 0x30`, whereas legacy
`MSG_HANDSHAKE_WITH_CID` begins with bare `0x04`.

---

### Part A — implement now (scoped explicitly)

**Module:** `src/dirauth/observation.rs` (not `log.rs`).

**Store:**

```text
ObservedConsensusHashes:
  map: BTreeMap<u64, BTreeSet<[u8; 32]>>   // period → distinct hashes
```

Rules:

1. `observe(period, hash, source)` records the hash.
2. Same period, different hash → typed `EquivocationDetected` — hard error,
   no silent pick-one, no overwrite.
3. Same period, same hash → idempotent OK.
4. Bound retained periods (implementation: keep a fixed window; no
   unbounded growth from network input).
5. Does **not** replace `verify_consensus` step 5 (`prev_hash` continuity).

**Minimum second channel (mandatory in the same change set — not optional):**

Advertise and observe on the **existing daemon NAT keepalive path**
(`nat::start_keepalive` + the UDP recv loops that already skip `0x11`):

1. **Send (client → hops):** When a consensus tip `(period, hash)` is held,
   `nat::start_keepalive` additionally sends a 1320 B `0x04` KEEPALIVE cell
   (layout above) to each hop on the same interval as today’s `0x11`
   hole-punch keepalive. Tip is updated from `DirectoryClient` after a
   successful consensus verify/load.
2. **Reply (relay → client):** `node_loop` recv, on a geometrically valid
   `0x30`/`0x04` cell, replies once with the relay’s own tip (from its
   `DirectoryClient` load, when held). This is the simplest relay-facing
   advertise: one relay the client already talks to supplies an
   independently sourced hash — not a full gossip mesh.
3. **Observe (client):** Daemon inbound UDP path parses `0x30`/`0x04`,
   calls `observe(..., Source::KeepalivePeer)`. Successful HTTP/directory
   consensus load calls `observe(..., Source::DirectoryHttp)`.
4. On `EquivocationDetected`: fail closed — do not silently continue on the
   contested view; surface the error.

`observation.rs` without (1)–(3) is out of scope for “done.”

**Out of Part A:** multi-DirAuth HTTP mirrors, `CONSENSUS_REQ`/`RESP`
handlers, gossip-mesh fanout, public log.

| Observation | Effect |
|---|---|
| Two different hashes at equal `period` | Fail closed (§2.5) |
| Two fully verified documents at equal `period` | Non-repudiable proof (§2.4); retaining full docs is SHOULD when in hand |

---

### Part B — deferred → F-020

Public append-only transparency log (schema, writers, fetch, retention,
inclusion proofs). Tracked as **F-020** in `document/V3_MASTER.md`. Does
**not** block Phase 2 Part 2 completion. Future module: `dirauth/log.rs`.
Do not land an empty/fixture `log.rs` that pretends to satisfy §2.4.

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Full public log now | Underspecified; blocks Part 2 on missing DirAuth ops |
| Defer all of §2.4–§2.5 | Leaves split-view silent |
| Store-only Part A claiming existing multi-path sources | False today — vacuous |
| Require Part B before Part A | Wrong coupling |
| Put `(period, hash)` on NAT `0x11` | Wrong message; registry assigns `0x04` |
| Leave relay advertise as an open question | Would ship unfed `observation.rs` |
| Silent pick-one on mismatch | Violates §2.5 / F-019 defect class |

---

## Consequences

- `spec/wire.md` gains the `KEEPALIVE` payload offset table; vectors in
  `spec/vectors/consensus_keepalive.json` and observation vectors.
- Part A lands as `observation.rs` + `0x04` encode/decode +
  `nat::start_keepalive` / `node_loop` / daemon inbound wiring.
- **F-020** records Part B; non-blocking.
- Open questions from the Proposed draft are **closed** by this Accept:
  (1) relay advertise is mandatory in the same change set via the NAT
  keepalive path; (2) payload layout frozen above + wire.md; (3) module
  is `observation.rs`.
