# 0027 — B′ increment-closure wire messages (`BPRIME_INCREMENT_CLOSE` / `BPRIME_INCREMENT_ACK`)

**Date:** 2026-08-27
**Status:** Accepted
**Affects:** `spec/wire.md` §5 (new packet types `0x10`/`0x11`), §5.x payload
layouts; `src/payments_bprime/` (no changes — consumed as-is);
`src/bprime_bridge.rs` (client-side send/receive); `src/node_loop.rs`
(Guard-side dispatch, new)
**Spec sections:** `spec/wire.md` §5 (registry), §6 (fragmentation, reused
unmodified); `spec/handshake.md` §5 (transcript, unaffected — see §12
below); ADR 0008 (in-network fetch — same class of post-handshake
additive message, reused as structural precedent, not redefined)

**Does not affect:** `WireCell`/`TransportHeader`/`RoutingHeader` geometry,
the V3 handshake transcript computation, onion peeling (`onion_fwd.rs`/
`onion_bwd.rs`), hidden-service protocol, `credentials.rs`,
`link_handshake.rs`, `proof_of_relay.rs`, or any `payments_bprime/` core
type or accept/redeem logic (`acceptance.rs`, `concurrency.rs`,
`retention.rs`, `version.rs`, `recovery.rs`, `guard_binding.rs`).

---

## 1. Problem

B′ (PAY-001 Rev 2) is fully implemented as a prototype
(`src/payments_bprime/`) but has no way to reach the network: no client
credential flows through the V3 protocol, and no wire message lets a
client and its entry Guard bilaterally authorize a `GuardBoundIncrement`
(`guard_binding.rs`). `GuardPendingIncrementStore::accept` (P8) requires a
struct with both a client and a Guard signature over the same binding
message; today nothing produces that struct outside a test fixture.

## 2. Motivation

Two prior design passes (informal, not separately archived) established:
this is achievable as a **post-handshake additive extension** — no change
to `WireCell` geometry, the handshake transcript, onion crypto, or existing
fragmentation; two new packet types in the already-reserved `0x10–0x7F`
range; the message rides the existing authenticated hop-0 session (the
same key a `DATA` cell to that specific hop would use) and terminates at
the Guard, never forwarded further. This ADR freezes the exact bytes and
the credential-derivation scheme; it does not reopen B′'s core accounting
design (P1–P10), which is out of scope and unchanged.

## 3. Decision — exact message set

Two packet types, both single logical messages that may span multiple
cells via the existing §6 fragmentation mechanism:

| Type | Name | Direction | Notes |
|---|---|---|---|
| `0x10` | `BPRIME_INCREMENT_CLOSE` | client → Guard | Carries one client-signed increment-closure proposal; self-announces the Guard-stream's credential on first use. |
| `0x11` | `BPRIME_INCREMENT_ACK` | Guard → client | Single-cell, best-effort acceptance/rejection status. Informational only — gates nothing. |

No third message type. A dedicated `BPRIME_CREDENTIAL_ANNOUNCE` was
considered and rejected: folding credential presentation into the first
`CLOSE` on a Guard-stream removes an entire round trip and is naturally
self-correcting under loss (§9), at no cost to correctness.

## 4. Credential derivation

Per-Guard-stream credential, **not** one session-wide credential reused
across all of a client's simultaneously-open Guards (L3 has `C=3`
simultaneous Guards; reusing one credential pubkey across all three would
let colluding Guards correlate "the same paying client is active on us
simultaneously" — the cross-Guard-correlation problem this ADR closes).

```
ml_dsa65_seed = HKDF-Expand(root_secret, "zero-bprime-cred-mldsa65-v1" ‖ guard_fingerprint, 32)
ed25519_seed  = HKDF-Expand(root_secret, "zero-bprime-cred-ed25519-v1" ‖ guard_fingerprint, 32)
credential    = DualKeyPair::from_seeds(ml_dsa65_seed, ed25519_seed)
```

- **No new cryptographic primitive.** Reuses `kdf.rs`'s existing
  `hkdf_expand`/`hkdf_extract` (RFC 5869, HMAC-SHA-512 — the same function
  V3SessionKeys' `fwd`/`bwd`/`hdr`/etc. labels already use) and the
  existing seed-based ML-DSA-65/Ed25519 keypair construction
  (`crypto::ml_dsa65_signing_key_from_seed`, standard Ed25519
  seed-derivation) `identity.rs`'s `DualKeyPair` already relies on.
- **Domain separation**: two fixed, disjoint labels (one per algorithm, so
  the two seeds can never collide with each other or with any other HKDF
  use in the crate) each concatenated with the **target Guard's own
  identity** (`guard_fingerprint`, the same BLAKE2b-256-of-ml_dsa65_pk
  value already used throughout `directory.rs`), which is what makes the
  derived credential unrelated across different Guards while remaining
  **deterministic and stable** for one `(root_secret, guard)` pair.
- `root_secret` is a client-held, never-transmitted 32-byte value,
  generated once per daemon installation (or per B′-enabled connect,
  implementation's choice — this ADR does not mandate persistence
  granularity, only that it never appears on the wire and never appears
  in a log).
- **Accepted residual tradeoff**: stability *within* one Guard
  relationship (same root + same Guard ⇒ same credential, indefinitely)
  is deliberate, not an oversight — see prior design pass discussion,
  reproduced here: a Guard-scoped running balance (P8) inherently requires
  the Guard to recognize the same paying party across the relationship's
  lifetime. Only *cross*-Guard correlation is the problem this derivation
  eliminates.

## 5. Payload definitions

### 5.1 `BPRIME_INCREMENT_CLOSE` (`0x10`)

Reassembled (post-fragmentation) content, variable length:

```
 offset  size   field              type          validity
 ------  ----   -----------------  ------------  --------
      0     1   credential_present u8            0x00 or 0x01. MUST be 0x01 on the
                                                   first CLOSE sent on a given
                                                   authenticated circuit; MAY be 0x00
                                                   on any CLOSE once the sender has
                                                   received at least one ACK on that
                                                   circuit.
      1     ?   credential_pubkey  DualPublicKey  Present iff credential_present=0x01.
                                                   Wire form: u16 BE len ‖ ml_dsa65 pk
                                                   bytes ‖ 32-byte ed25519 pk (see §5.3).
      ?    16   nonce              [u8;16]        Per-increment uniqueness (already the
                                                   `GuardBoundIncrement.nonce` field).
      ?     8   epoch_id           u64 BE         Already `GuardBoundIncrement.epoch_id`.
      ?     2   version            u16 BE         Already `ProtocolVersion.0`.
      ?     ?   client_sig         DualSignature  Wire form: u16 BE len ‖ ml_dsa65 sig
                                                   bytes ‖ 64-byte ed25519 sig (see §5.3).
```

Guard identity and P1 denomination (`value`) are never transmitted —
Guard identity is implicit in which authenticated circuit carries the
message; denomination is a single network-fixed value both parties
already hold from configuration/consensus (unaffected by this ADR).

### 5.2 `BPRIME_INCREMENT_ACK` (`0x11`)

Fits in one cell, no fragmentation:

```
 offset  size  field      type    validity
 ------  ----  ---------  ------  --------
      0    16  nonce      [u8;16] Echoes the CLOSE this acks.
     16     8  epoch_id   u64 BE  Echoes the CLOSE this acks.
     24     1  status     u8      0x01 Accepted · 0x02 RejectedOptimisticWindowExhausted
                                   0x03 RejectedVersionNotAccepted · 0x04 RejectedSignatureInvalid
                                   0x05 RejectedDuplicateNullifier — exact 1:1 mapping to the
                                   existing `payments_bprime::acceptance::AcceptanceOutcome` enum.
     25  1255  padding    -       Zero-padded to the 1280 B cell payload; MUST NOT be checked
                                   on receive.
```

### 5.3 Shared length-prefixed encodings

`DualPublicKey` on the wire: `u16 BE len` (of the ML-DSA-65 component,
currently always 1952) ‖ `ml_dsa65 bytes` ‖ `32-byte ed25519 bytes`
(fixed width, no length prefix needed for Ed25519). `DualSignature`: `u16
BE len` (of the ML-DSA-65 component, currently always 3309) ‖ `ml_dsa65
sig bytes` ‖ `64-byte ed25519 sig bytes`. The explicit length prefix
(rather than hardcoding 1952/3309) exists so a future ML-DSA parameter-set
change does not require a new wire message — decoders MUST reject a
declared length that does not match a length the receiver's `ml_dsa65`
verifier actually accepts, rather than trusting the prefix blindly.

## 6. Fragmentation

`BPRIME_INCREMENT_CLOSE` mandatorily uses the existing, unmodified §6
mechanism: a lone `DualSignature` (3309+64 B) already exceeds one cell's
1268 B fragment-content capacity, so **every** CLOSE fragments (3 cells
steady-state; 5 cells when `credential_present=0x01`, since a
`DualPublicKey` adds another ~1984 B). `BPRIME_INCREMENT_ACK` is always
exactly one cell (`FLAG_FRAGMENT` clear) — its content is 25 B.
Reassembly bounds are the existing spec ones, unchanged: 16 cells per
`frag_id`, 5-second expiry, endpoint-only (a relay that is not this
circuit's Guard for this message never reassembles — see §11, it never
even sees `BPRIME_INCREMENT_CLOSE`, since it terminates at hop 0).

## 7. Authentication

Both message types ride the circuit's already-established hop-0 V3
session: encrypted with that hop's own session key (the same key a `DATA`
cell to that hop would use), and covered by the existing per-cell
`header_mac` (keyed `K_hdr`) and per-direction `sequence` replay window —
`spec/wire.md` §7's cell-processing pipeline applies unchanged. This is
deliberately **not** the weaker unauthenticated link-local path
`KEEPALIVE`/`CONSENSUS_REQ` currently document as permitted (`cid`/
`header_mac` all-zero) — B′ material must never ride that path.

Beyond the transport-level authentication, `client_sig` inside `CLOSE` is
independently verified against the presented (or previously-cached)
`credential_pubkey` by the Guard's existing, unmodified
`GuardBoundIncrement::verify_bilateral` — the wire layer's authentication
job is "is this really a message from someone who can talk on this
circuit," a separate and lower-level question than "is this a genuine,
authorized increment," which `payments_bprime` already owns in full.

## 8. Replay

Division of responsibility (unchanged from the prior design pass, frozen
here):

- **Transport layer** (`header_mac`, `sequence` window): prevents raw-cell
  forgery/injection/replay within one circuit's lifetime.
- **B′ layer** (`nonce`, `epoch_id`, `version`, and the resulting
  `nullifier` — all already `GuardBoundIncrement` fields, unmodified):
  prevents logical replay of an already-closed increment across
  *different* circuits/sessions, which the transport layer cannot see.
  This is why P8's nullifier-based duplicate check (already implemented,
  unmodified) remains load-bearing and is not superseded by anything in
  this ADR.

## 9. Retry

`CLOSE` is idempotent by construction (identical `nonce`/`client_sig` on
every resend — no re-signing on retry). Client behavior: resend the
identical `CLOSE` after an `ACK` timeout, indefinitely up to an
implementation-chosen retry cap; a resend that reaches an already-accepted
record returns `0x05 RejectedDuplicateNullifier` in the `ACK`, which the
client treats as a **successful, terminal** outcome (the increment landed
before, this is confirmation), not an error. `ACK` itself is never
retried or acknowledged (no ACK-of-ACK) — reliability comes entirely from
`CLOSE`'s idempotent resend, never from making `ACK` reliable.

## 10. Failure handling

| Scenario | Behavior |
|---|---|
| First credential-carrying `CLOSE` lost | Client has received no `ACK`; per §5.1's rule it keeps `credential_present=0x01` on every retry until one arrives — self-correcting, no special case. |
| `CLOSE` lost (non-first) | Ordinary retry per §9. |
| `ACK` lost | Client can't distinguish from `CLOSE` loss; identical retry; safe either way by idempotency. |
| Duplicate `CLOSE` (network duplication, not client retry) | Same idempotent handling — `0x05` response, no double credit. |
| Guard restart | The per-circuit credential cache is transient/in-memory only (never durably stored, matching `IncrementTracker`'s existing non-persistence); a post-restart `CLOSE` is indistinguishable from a first use and is handled identically. |
| Client reconnect / circuit rebuild | New `cid`; same *derived* credential (deterministic per §4) is presented again as a fresh first-use on the new circuit; Guard-side K/R accounting continuity is exactly P10's existing `open_stream(is_rebuild=true)` semantics, unmodified. |
| Epoch boundary crossed in flight | `epoch_id` is fixed at signing time inside the already-signed message; P9's accept-time gating (unmodified) is what actually decides eligibility, not the wire layer. |
| Old version during grace / after grace | Governed entirely by the already-signed `version` field and the existing, unmodified `VersionPolicy::accepts_new`/`accepts_redemption`. |

No change to P8/P9/P10 semantics anywhere in this design — every case above
resolves inside already-implemented, already-tested logic.

## 11. L3 privacy model

Credential is session-wide in the sense of being derived from one stable
root secret, but is establishied **per Guard-stream** (each circuit's
first `CLOSE` re-derives/re-presents the credential for *that* Guard).
Because the derivation is keyed on Guard identity (§4), the pubkeys a
client presents to its 3 simultaneous L3 Guards are cryptographically
unrelated — collusion between Guards cannot link them by comparing
credential pubkeys, ACK contents, retry timing, announcement bytes, or
increment values/epoch fields (none of these carry cross-Guard-comparable
identifying material). Residual, accepted tradeoff: longitudinal
correlation *by the same Guard* across reconnects is unavoidable and
intentional (§4) — it is what makes a running Guard-side balance possible
at all.

## 12. Capability negotiation

Optional, additive: `CAP_BPRIME = 0x0000_0004` (bit 2) may be added to
`handshake_engine.rs`'s `SUPPORTED_CAPS` (currently `0x0000_0003`) so a
client can learn from `capability_bitmap` (already part of `CREATE`/
`CREATED` and already part of the transcript `TH`) whether a candidate
Guard advertises B′ support before attempting a `CLOSE`. This is **not
required for correctness** — an unsupporting Guard already silently
discards an unrecognized packet type per `spec/wire.md` §7 — and does not
restructure the transcript's field list or ordering; it only grows the
set of *recognized* bits within an already-existing field. This ADR
authorizes the bit but does not mandate its use in v1.

## 13. Backward compatibility

Fully additive. `0x10`/`0x11` are previously-reserved (`spec/wire.md` §5:
"`0x10–0x7F` reserved... MUST be treated as an unrecognised type (discard)
until registered here by ADR"). A relay that does not implement this ADR
silently discards both types per the existing §7 pipeline — no crash, no
distinguishable error, no protocol break for any existing client or
relay.

## 14. Migration

No migration required for existing traffic — `DATA`, `CREATE`/`CREATED`,
`KEEPALIVE`, etc. are entirely unaffected. Rollout is purely additive:
relays and clients that implement this ADR gain the capability; those
that don't continue operating exactly as before (silent discard on
either side of an unsupported peer).

## 15. Security invariants

1. `client_sig`/derived `guard_sig` verification is exactly
   `GuardBoundIncrement::verify_bilateral` — not reimplemented at the wire
   layer.
2. The Guard's own signature is generated **locally**, at accept time,
   from fields the Guard already possesses (its own identity + the
   `CLOSE`'s fields) — never requested from or supplied by the client.
   See §16 rationale: the client has no operational use for `guard_sig`
   bytes (redemption is Guard-initiated and post-hoc, P7, unmodified).
3. `CLOSE` MUST terminate at the receiving hop when that hop is the
   circuit's Guard (`hop_index == 0`) — MUST NOT be forwarded onward under
   any circumstance, even if a well-formed onion-forwarding path would
   otherwise exist for other packet types on that circuit.
4. Acceptance MUST reach `payments_bprime` only through the existing
   composed path (`acceptance::accept_increment` /
   `recovery::durable_accept_increment`) — never a direct call to
   `GuardPendingIncrementStore::accept`.
5. `ACK` MUST NOT be treated as authorization by any component — it is
   informational only; the only durable acceptance record is the Guard's
   own `GuardPendingIncrementStore` entry.
6. `root_secret` MUST NOT appear in any wire message, log line, metric,
   or error message.

## 16. Privacy invariants

1. No client IP, destination address/port, circuit ID, session ID, packet
   timestamp, per-packet byte count, or per-circuit byte count may be
   added to any B′ persisted or wire-transmitted state by this ADR's
   messages (unchanged from every prior B′ task's invariant).
2. No plaintext, non-derived, cross-Guard-comparable payer identity may
   ever be transmitted — only the per-Guard-derived credential of §4.
3. `ACK` content MUST NOT include anything beyond `nonce`/`epoch_id`/
   `status` — no amount aggregation, no session metadata, nothing that
   could serve as an out-of-band correlation channel.

## 17. Implementation constraints

- No new cryptographic primitive (§4) — HKDF and seed-based ML-DSA-65/
  Ed25519 construction only, both already present in `kdf.rs`/`crypto.rs`/
  `identity.rs`.
- No change to `WireCell`/`TransportHeader`/`RoutingHeader` struct
  geometry, `transcript.rs`'s field list or order, `onion_fwd.rs`/
  `onion_bwd.rs` peeling logic, or `spec/handshake.md`.
- No touch to `hs_circuit.rs`/`intro_circuit.rs`/`rendezvous_circuit.rs`,
  `credentials.rs`, `link_handshake.rs`, or `proof_of_relay.rs`.
- `payments_bprime` core types and logic are consumed exactly as they
  exist today — this ADR adds a transport for them, not a redesign of
  them.
- All new code remains behind the existing `payments_bprime` Cargo
  feature (not default) and `BPrimeConfig::enabled` (defaults `false`);
  `PRODUCTION_SETTLEMENT_ENABLED` remains an unrelated, untouched,
  compile-time `false`.

## 18. Test-vector requirements

Per CLAUDE.md rule 3 (test vectors before implementation), the following
must exist and pass before `wire_cell.rs` encode/decode functions are
considered landed:

1. First-use `CLOSE` (credential present) — encode/decode round trip.
2. Subsequent `CLOSE` (credential absent) — encode/decode round trip.
3. `ACK` for each of the 5 status values — encode/decode round trip.
4. Malformed `CLOSE` payload (truncated, bad length prefix, trailing
   garbage) — decode MUST fail closed, never panic, never silently
   truncate.
5. Malformed `ACK` payload — same.
6. Fragmentation/reassembly of a multi-cell `CLOSE` (both first-use and
   subsequent-use sizes).
7. Credential derivation known-answer vectors: same root + same Guard ⇒
   identical derived keypair (determinism); same root + different Guard ⇒
   different derived keypair (unlinkability); a fixed reference input ⇒ a
   fixed, committed expected output (regression).

---

## Alternatives rejected

| Option | Why not |
|---|---|
| Reuse `RECEIPT` (`0x0F`) | Already spec'd for a different concept (architecture §16.4 bandwidth receipts) — repurposing it would collide with a future real implementation and misrepresent an undocumented payload as that type. |
| Session-wide (not per-Guard) credential | Reopens the cross-Guard correlation problem this ADR exists to close (see prior design pass). |
| Fresh credential per increment | Breaks P4's `K`-window enforcement — a credential that changes every increment gives the Guard nothing stable to rate-limit against. |
| Separate `BPRIME_CREDENTIAL_ANNOUNCE` message | Strictly more messages and one more mandatory round trip for no additional correctness — folding into `CLOSE` dominates it. |
| Return `guard_sig` in `ACK` | Wasted bandwidth (~3.3 KB) for data the client has no operational use for under this architecture's Guard-initiated, post-hoc redemption model. |
| Ride the unauthenticated Keepalive/ConsensusReq-style link-local path | Wrong trust tier entirely — B′ material requires the authenticated, per-circuit hop-0 session, not link-local unauthenticated cells. |
| New transcript field for B′ | Unnecessary — post-handshake message, transcript already finalized; capability bit (§12) is the only, optional, additive touch point. |

---

## Consequences

- **Before Accept:** Status remains Proposed; no `wire.md` payload tables,
  vectors, or code land until Accepted.
- **After Accept:** `spec/wire.md` §5 registry gains two rows; §5.x gains
  two payload tables; `spec/vectors/` gains three new files; `wire_cell.rs`
  gains encode/decode functions; `identity.rs` gains a real (non-dev)
  credential-derivation constructor; `node_loop.rs` gains two dispatch
  arms; relay startup gains one-time `NodeIdentity` loading;
  `bprime_bridge.rs` gains send/receive/retry logic. None of this enables
  production settlement — `BPrimeConfig::enabled` and
  `PRODUCTION_SETTLEMENT_ENABLED` remain unchanged, `false` gates.
- Does not implement `CAP_BPRIME` capability enforcement (§12) as a hard
  requirement — that remains an optional follow-up.
- Does not address §16.4 `RECEIPT`/bandwidth-accounting — orthogonal,
  untouched.
