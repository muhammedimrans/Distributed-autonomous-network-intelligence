# 0008 — In-network consensus fetch (`CONSENSUS_REQ` / `CONSENSUS_RESP`)

**Date:** 2026-08-08  
**Status:** Accepted  
**Affects:** `spec/wire.md` payload layouts for packet types `0x0B` /
`0x0C` (already registered); client bootstrap / directory fetch path;
relay consensus-cache serve path  
**Spec sections:** `spec/wire.md` §5 (registry), §6 (fragmentation);
architecture §2.3 (verify order); ADR 0005–0007 (consensus body /
verify / observation — reused, not redefined)

**Does not affect:** consensus document schema, DirAuth Aggregate,
`shared_random`, trust-root loading.

---

## Context

`spec/wire.md` §5 already registers:

| Type | Name | Notes today |
|---|---|---|
| `0x0B` | `CONSENSUS_REQ` | In-network directory fetch. |
| `0x0C` | `CONSENSUS_RESP` | Fragmented per §6. |

No payload offset table exists for either. Inventory Phase 2 lists
`bootstrap.rs` EXTEND: consensus-aware in-network `CONSENSUS_REQ`/`RESP`
fallback. Code today is enum-only (`wire_cell.rs`); live fetch remains
HTTP `DirectoryClient`.

Dependencies for a minimal fetch path are closed: fragmentation (§6),
`verify_consensus` / `verify_consensus_raw`, trust-root fail-closed
(F-019), and client observation (ADR 0006). Unlike ADR 0007 (SRV), this
ADR freezes **wire payload shape and serve rules**, not a new crypto
protocol.

Architecture does not specify who answers. This ADR does.

---

## Decision

### 1. `CONSENSUS_REQ` (`0x0B`) payload — FROZEN when Accepted

Cell payload 1280 B. Content 40 B, zero-padded.

```
 offset  size  field         type       validity
 ------  ----  ------------  ---------  --------
      0     8  held_period   u64 BE     Client's currently held consensus
                                         `period`, or 0 if none held.
      8    32  held_hash     [u8;32]    BLAKE2b-256 of held consensus body
                                         (JCS excluding `signatures[]`), or
                                         32 zero bytes if none held.
     40  1240  padding       [u8;1240]  MUST be all zero on send.
                                         MUST NOT be checked on receive.
```

Semantics: “Give me the current consensus, unless you hold exactly
`(held_period, held_hash)`.”

### 2. `CONSENSUS_RESP` (`0x0C`) payload — FROZEN when Accepted

#### 2.1 Status byte (mandatory, non-empty acknowledgment)

The **first byte** of the (reassembled) RESP payload is a status code:

| Value | Name | Meaning |
|---|---|---|
| `0x01` | `UNCHANGED` | Responder holds a verified consensus whose `(period, hash)` equals the REQ's `(held_period, held_hash)`. |
| `0x02` | `FULL_DOCUMENT` | Bytes after the status byte are a consensus document. |

**Cache-hit MUST NOT be silence.** `UNCHANGED` is a **successful, expected
outcome** and MUST be a real, non-empty RESP cell stream whose reassembled
payload begins with `0x01`. It is **not** the same class of event as
silent discard under `spec/wire.md` §0 / pipeline failures.

| Outcome | Wire behaviour |
|---|---|
| Cache hit (REQ matches responder's tip) | RESP with status `UNCHANGED` (`0x01`); no document bytes follow |
| Responder has a different / newer verified tip | RESP with status `FULL_DOCUMENT` (`0x02`) ‖ document bytes |
| Responder has no fresh verified cache, or will not answer | **Silent discard of the REQ** (no RESP) — §0 failure/non-match path |
| Malformed REQ / auth failure / etc. | Silent discard — §0 |

Confusing “no RESP” with “you're already current” is forbidden: clients
MUST treat absence of RESP as **non-answer** (timeout / try another path),
never as `UNCHANGED`.

#### 2.2 `FULL_DOCUMENT` body

After the status byte `0x02`, the remainder of the reassembled payload is
the **raw consensus document bytes** (the same signed JSON object clients
already consume). No additional length prefix or envelope: §6 `total_len`
covers the entire reassembled payload including the status byte.

Fragmentation: when the reassembled payload would exceed one cell,
`CONSENSUS_RESP` cells MUST set transport flag bit 0 and use the §6
fragmentation header. Relays forward fragments as ordinary cells; only
endpoints reassemble.

`UNCHANGED` responses fit in a single cell (status byte + zero padding);
fragmentation MUST NOT be used for `UNCHANGED`.

### 3. Who may answer

- **MAY answer:** any relay that holds a **fresh, locally verified**
  cached consensus (passed the same verify rules the client uses —
  trust set, k-of-n, etc.).
- **Typical target:** the client's **guard** (first hop already on a
  circuit). Not protocol-enforced: a client MAY send REQ to another
  circuit hop that implements this.
- **MUST silent-discard the REQ** (no RESP): relays with no fresh
  verified cache, or that do not implement serving. This **is** a
  failure/non-match case and correctly follows §0 silent discard —
  distinct from §2.1 cache-hit acknowledgment.

DirAuths are not required to serve user-path `CONSENSUS_REQ` (they are
not forwarding relays).

### 4. Client rules

1. On `FULL_DOCUMENT`: run `verify_consensus_raw` (or equivalent) on the
   document bytes **before** loading tip / observation / path use. Never
   trust responder-asserted freshness without verify.
2. On `UNCHANGED`: accept only if the client **already holds** a
   successfully verified document for that exact `(held_period,
   held_hash)` pair sent in the REQ. If the client has no such document
   (bug, wiped cache, lied-to-self), treat as failure — do **not** invent
   a consensus from `UNCHANGED` alone.
3. On timeout / no RESP: fail that attempt; fall back per bootstrap policy
   (other relay, HTTP directory, etc.). Do not interpret silence as
   current.
4. Successful load still feeds ADR 0006 observation (`DirectoryHttp` or a
   dedicated in-network source label as implementation chooses).

### 5. Security notes

- **Split-view:** In-network fetch does not replace k-of-n verify or
  ADR 0006 multi-source hash compare. A malicious guard can serve a bad
  document; verify must reject it. A malicious guard can refuse to
  answer; that is availability, not silent accept.
- **Relay silence as signal (accepted for v1):** Non-response from a
  relay that lacks a fresh verified cache is itself observable
  information (e.g. relay is new, just restarted, or has not yet fetched
  consensus). This is **accepted as low-value / non-blocking for v1**,
  same honesty standard as ADR 0007's last-revealer / 2^b framing — stated
  here so it is not an unacknowledged side channel. Mitigations (cover
  REQ/RESP, mandatory serve after bootstrap) are out of scope for this
  ADR.
- **Bandwidth:** Optional `(held_period, held_hash)` avoids re-sending
  full documents on refresh when unchanged; full document path remains
  correct when hashes differ.

### 6. Spec / code landing (after Accept)

1. Add `wire.md` §5.2 / §5.3 offset tables citing this ADR.  
2. Vectors: REQ encode; RESP `UNCHANGED` single-cell; RESP
   `FULL_DOCUMENT` multi-fragment round-trip; client MUST NOT treat
   silence as `UNCHANGED`.  
3. Implement serve path on relays with verified cache; client path in
   `directory` / `bootstrap` as fallback beside HTTP.  
4. Architecture registry note “Fragmented per §8.5” → align to wire §6
   when touching that table (editorial, may ride this ADR's wire edit).

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Silence = cache hit | Confuses success with §0 failure; client cannot distinguish “current” from “dead relay” |
| Always full document, no held_* fields | Simpler but wasteful; 40 B REQ fields are cheap |
| New framing beyond status ‖ document | Unnecessary; §6 `total_len` + status byte suffice |
| DirAuth-only or guard-only serve (enforced) | Over-constrains; any verified cache holder may answer |
| Design note only, no ADR | `wire.md` requires an ADR for structure changes; payload bytes are structure |
| Interpret `UNCHANGED` without a local verified doc | Would trust the network to assert consensus existence |

---

## Consequences

- **Before Accept:** Status remains Proposed; no `wire.md` payload tables
  or serve/fetch code until Accepted.
- **After Accept:** Thin implementation relative to 0005/0007 — reuse
  verify + fragmentation; freeze bytes; wire bootstrap fallback.
- Does not close HTTP directory fetch; in-network is an additional path.
- Does not implement bandwidth measurement (2H) or transparency log
  (F-020).

---

## Open for reviewers (defaults if no objection)

1. Status byte values `0x01` / `0x02` as above (reserve `0x00` unused).  
2. “Fresh” cache = passed verify and still within consensus validity
   window (± skew) at serve time.

## Implementation notes (2026-09-26, progress item P2-7)

Appended, not amending the decision above.

- **Relays serve only peers holding a live V3 session with them**, at most
  once per 10 s per peer (`consensus_fetch::ServeRateLimiter`). A
  `FULL_DOCUMENT` is many cells for one request cell; answering arbitrary
  source addresses would make every relay a UDP amplifier. A V3 session's
  address was validated by the handshake (and the RETRY cookie under load).
  Everyone else gets §3's silent discard.
- **What is served** is the raw bytes of the relay's own last
  `verify_consensus_raw` success, and only while that document is still
  fresh (`directory::fresh_serve_cache`).
- **Client use:** a refresh task re-fetches every 10 minutes over HTTP and,
  only when the directory is unreachable, asks the guard of a live V3
  circuit; a require_v3 circuit rebuild does the same. A verification
  failure never falls back. `FULL_DOCUMENT` goes through the same
  verify-then-load function as HTTP (`DirectoryClient::load_verified_raw`)
  and is observed as `ObservationSource::InNetwork`.
- Bootstrap (no consensus yet) still needs the HTTP directory: relay keys
  must come from a verified consensus before any circuit exists.
