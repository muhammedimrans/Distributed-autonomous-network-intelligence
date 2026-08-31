# 0028 — EXTEND next-hop identity: consensus fingerprint in existing padding

**Date:** 2026-08-31
**Status:** Accepted
**Affects:** `spec/handshake.md` §3 (`EXTEND` payload, editorial only — see §17), relay EXTEND-processing logic (not yet implemented), relay consensus retention (not yet implemented)
**Spec sections:** `spec/handshake.md` §2 (telescoping), §3 (`CREATE`/`EXTEND` payload), §5 (transcript `TH`); `spec/wire.md` §5 (packet type registry)
**Does not affect:** Cell geometry (`spec/wire.md` §1), transport header, routing header, `CREATED`/`EXTENDED` payload (§4), key schedule (§6), `WirePacketType` registry, DHT, hidden services, B′ (`BPRIME_*` messages), PG-5, onion crypto

---

## 1. TITLE

Next-hop identity conveyance for `EXTEND`: the extending relay must learn *which* consensus-listed relay to dial, without trusting the wire for its keys or address.

## 2. STATUS

Accepted. This ADR resolves the single open item identified by prior audit work: `EXTEND`'s cryptographic construction, `EXTENDED`, replay protection, and the key schedule are all already fully specified and require no change (confirmed by direct reading of `spec/wire.md` and `spec/handshake.md` in full). The one thing missing anywhere in the frozen structures is a way for the relay processing an `EXTEND` to know which relay is "next." This ADR specifies that mechanism. It does not implement it.

## 3. CONTEXT

`spec/handshake.md` §2 defines a telescoping circuit build:

```
Client ──► Guard                      (1 RTT)  CREATE  / CREATED
Client ──► Guard ──► Mix              (1 RTT)  EXTEND  / EXTENDED
Client ──► Guard ──► Mix ──► Exit     (1 RTT)  EXTEND  / EXTENDED
```

"Each `EXTEND` is carried inside the already-established onion layers of the partial circuit, so no relay learns the path beyond its immediate neighbours." `WirePacketType::Extend = 0x02` and `Extended = 0x82` are registered in `spec/wire.md` §5 and their payload layout is byte-identical to `CREATE`/`CREATED` (`spec/handshake.md` §3–§4). None of this has ever been dispatched anywhere in the codebase — confirmed by exhaustive grep across `daemon.rs`, `node_loop.rs`, and `handshake_runtime.rs` for `EXTEND`, `telescop`, `direct.dial`, `relay-mediated`, `star.topology`: zero matches outside the wire-type registry itself.

`V3RelaySession` (`node_loop.rs`) already carries `downstream: Option<SocketAddr>`, `downstream_cid: Option<[u8;8]>`, and `downstream_k_hdr: Option<[u8;32]>`, always initialized `None` at `CREATE` time and never written anywhere else. This is consistent with `spec/wire.md` §7's cell-processing pipeline, which already assumes a "circuit table" mapping `CID_in → CID_out` at every hop — the frozen spec anticipates this state; nothing populates it today.

Live diagnostic tracing (temporary, fully reverted) confirmed the practical consequence: application traffic silently dies at the first intermediate hop, 14/14 runs, because there is no downstream target recorded for any circuit.

## 4. CURRENT FAILURE

`daemon.rs::build_one_circuit_v3` directly UDP-dials **every** hop's real address from the client's own socket, in a loop over `path.hops`, always sending `HandshakeMessage::Create` regardless of hop index — never `Extend`. This is not a partial implementation of telescoping; it is a different, simpler, spec-incompatible topology that happens to make circuits "build" (each hop independently completes a `CREATE`/`CREATED` handshake with the client) while leaving every relay's `downstream*` fields empty, because no relay is ever asked to forward to a next hop — the client is doing that job itself, in the clear, at the network layer.

This also violates the architecture document's own threat model (`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` line 176): only the Guard is supposed to see the client's real IP; Mix and Exit relays are supposed to see only their immediate neighbours. Under the current implementation, every hop sees the client's real address. This is recorded here as the behavior being replaced, not extended — a fast path that skips a security property is exactly the defect class `CLAUDE.md` names ("the defect class that produced TCP-bypasses-Sphinx"). Rule 5 applies: the direct-dial path must eventually be deleted, not kept alongside telescoping. This ADR does not delete it (no source changes), but the decision below is chosen with deletion, not indefinite dual-path coexistence, as the intended outcome.

## 5. TELESCOPING REQUIREMENT

Restating the anonymity contract this decision must preserve, per the architecture document's threat-model table:

| Role | Knows |
|---|---|
| Client | Complete path (all hop identities) |
| Guard | Client's real address + immediate next hop only |
| Mix 1 | Previous hop + next hop only — **not** the client's real address |
| Mix 2 | Previous hop + next hop only — **not** the client's real address |
| Exit | Previous hop + the permitted destination — **not** the client's real address |

Mix1, Mix2, and Exit must never need the client's real network address to do their job. Whatever mechanism conveys "who is next" must work entirely from information the *extending relay* already has (its own verified consensus) plus a compact reference carried inside the onion-protected `EXTEND` payload — never a client-supplied address.

## 6. OPTIONS CONSIDERED

**Option A — compact relay fingerprint inside `EXTEND`'s existing padding.**
`spec/handshake.md` §3 freezes `EXTEND` at 1241 bytes of content, zero-padded to 1280: the last 39 bytes (offset 1241–1279) are `padding`, currently "MUST be all zero on send. MUST NOT be checked on receive beyond length." The canonical relay fingerprint (`descriptor::fingerprint_from_ml_dsa65_pk`) is `"b2:" + lowercase_hex(BLAKE2b-256(ml_dsa65_pk))` as a *display string* (67 ASCII bytes — does not fit), but the underlying value is a 32-byte BLAKE2b-256 digest. The raw 32-byte digest fits inside the 39-byte padding region with 7 bytes to spare. No offset moves, no field grows, no new packet type, no version bump. Byte cost: 32 of 39 already-reserved bytes. This does not touch the frozen cell geometry, the frozen `CREATED`/`EXTENDED` payload, or the packet-type registry.

**Option B — separate companion message before `EXTEND` (new `WirePacketType`).**
`spec/wire.md` §5 explicitly allows registering a new type via ADR (`0x12–0x7F` reserved for exactly this). But it buys nothing here: Option A already fits the fingerprint in existing space, so a companion message adds a second cell, a second dispatch path, and — critically — a new binding problem that doesn't otherwise exist: the companion message and the `EXTEND` it precedes would need to be cryptographically tied together, or an attacker could splice a captured `EXTEND` behind a different companion message and redirect a circuit build. That binding problem is pure added complexity with no corresponding benefit when the fingerprint already fits in the message it's naming. Rejected: strictly worse than A, no offsetting advantage.

**Option C — derive next-hop identity implicitly from existing path/circuit state.**
No such derivation exists or is derivable without either (a) the extending relay already knowing the full path, which breaks the anonymity table in §5 above, or (b) a second, deterministic path-selection function shared between client and relay, which is a second identity/selection system in the sense this task explicitly forbids inventing, and removes the client's ability to choose its own path. Rejected: not supported by current source or spec, and not achievable without violating an explicit constraint.

**Option D — another existing repo-defined mechanism.**
Searched deliberately rather than assumed absent: DHT (out of scope — solves hidden-service record storage, not per-hop circuit-build routing, and modifying it is explicitly forbidden), the consensus document itself (carries relay *listings*, not a per-circuit "next hop" pointer — using it as such would require the consensus to encode circuit topology, which is not its role and not how any other part of the spec uses it), and the routing header's `cid` (link-local only, remapped every hop, carries no relay-identity information by design — reusing it as an identity reference would break the very isolation property `spec/wire.md` §3 states it exists to preserve). None of these are genuine candidates; no Option D exists. Not invented to fill the table.

## 7. DECISION

**Option A.** The `EXTEND` payload's existing 39-byte `padding` field (offset 1241–1279) is split into two subfields:

```
 offset  size  field                type       validity
 ------  ----  -------------------  --------   --------
   1241    32  next_hop_fingerprint [u8;32]    BLAKE2b-256 digest of the next hop's ML-DSA-65 identity
                                                public key — the same 32-byte value inside
                                                fingerprint_from_ml_dsa65_pk's "b2:" + hex(...) string,
                                                carried raw (no "b2:" prefix, no hex encoding).
                                                MUST be all-zero when msg_type = CREATE (0x01) — there is
                                                no "next hop" to name when establishing the Guard leg.
                                                MUST be non-zero when msg_type = EXTEND (0x02).
   1273     7  reserved             [u8;7]     MUST be zero on send. MUST NOT be checked on receive beyond
                                               length — unchanged rule, narrowed scope.
```

**New cryptographic primitive = NONE.** `next_hop_fingerprint` is BLAKE2b-256, already in use for the exact same purpose (`fingerprint_from_ml_dsa65_pk`) everywhere a relay fingerprint is computed today. No new KDF label, no new AEAD, no new signature scheme.

This applies only to `EXTEND` (`msg_type = 0x02`). `CREATE` (`msg_type = 0x01`) is unaffected — the client dials the Guard directly and already knows the Guard's identity from path selection; there is no relay "extending toward" the Guard, so `CREATE`'s padding stays fully reserved, unchanged.

## 8. WIRE IMPACT

**Classification: A — existing payload sufficient.** No offset changes, no size changes to any frozen structure, no new `WirePacketType`, no protocol-version transition. The 1280-byte payload, the 1241-byte content boundary, and every other field in `EXTEND` are untouched.

This is nonetheless a normative change to `spec/handshake.md` §3's prose (the padding field's description narrows from "39 bytes, always zero" to "32 bytes carry `next_hop_fingerprint` when `msg_type = EXTEND`, 7 bytes remain reserved"). Per `CLAUDE.md` rule 2, that spec text change requires exactly this ADR, which it now has. **Editing `spec/handshake.md` itself is out of scope for this ADR** (this task creates one document, not two) and is listed as an explicit open implementation-impact item in §15 below.

No change to `spec/wire.md`'s packet-type registry, cell geometry, transport header, or routing header. No change to `CREATED`/`EXTENDED` (§4) — the response path carries no next-hop information; it never needed to.

## 9. CRYPTO IMPACT

None. `next_hop_fingerprint` travels inside the same `EXTEND` payload that is already carried, per §2's telescoping description, inside the onion layers established for the partial circuit — the same protection that already covers `client_x25519_pk`, `client_mlkem_ek`, and every other `EXTEND` field applies to this one, unchanged. It is not an input to `TH` (§5) and does not need to be: `TH` binds the *current* hop's own handshake (client ↔ the relay now being extended to); `next_hop_fingerprint` is routing instruction for what that relay does *after* its own handshake with the client completes, evaluated entirely against that relay's own locally-verified consensus, per the existing rule in §5: "Relay keys come from the consensus, never from the wire." That rule is not being changed — it is what makes this field safe to add: the relay never trusts `next_hop_fingerprint` for keys or an address, only as a lookup key into data it has already verified through the existing consensus pipeline.

Key schedule (§6), `auth_tag` construction, and forward/backward/header/replay/keepalive/e2e/pad/loop/ratchet labels are all unchanged.

## 10. SECURITY ANALYSIS

Walking the 14 required guarantees:

1. **Next-hop identity from authoritative consensus** — yes: the relay resolves `next_hop_fingerprint` only against its own locally-held, verified `NodeList` (the same one already used for `TH`'s `relay_fingerprint`/`relay_static_x25519_pk`/`relay_static_mlkem_ek` at every hop today). The wire never carries an address or key, only a fingerprint reference.
2. **Relay resolves next-hop locally** — yes, by construction: nothing in the wire format supplies an address. The relay must already possess a fingerprint→`RemoteNode` table built from its own `fetch_nodes()` call (see §15 — today this is discarded; retaining it is the implementation-impact item, not a new mechanism).
3. **Client cannot substitute arbitrary address** — the client supplies only a 32-byte fingerprint; there is no address field in `EXTEND` at all, before or after this decision. An unresolvable fingerprint fails closed (§13).
4. **Relay cannot silently replace requested next hop** — bounded by the same limit every onion-routing design has: a fully malicious extending relay can always choose to dial elsewhere, because it controls its own network stack. This is not a property the wire format can enforce on a dishonest relay; it is mitigated the way Tor-style designs already mitigate it — by path diversity and requiring compromise of consecutive hops, not by this field. What this field *does* guarantee is that an **honest** relay has an unambiguous, consensus-anchored instruction, and a network-level attacker between client and that honest relay cannot introduce an address (there isn't one to introduce).
5. **Wrong/revoked next-hop rejected** — yes: `RemoteNode.revoked` is already populated by `nodelist_from_consensus()` from the verified consensus's revocation list, matched by fingerprint format. A revoked fingerprint fails closed.
6. **Stale/expired consensus rejected** — yes, reusing the existing freshness mechanism (`fresh_consensus_hash()`/`live_consensus_freshness()`, already relied on by `KEEPALIVE` processing) rather than adding a new one.
7. **`EXTEND` cannot be replayed into another circuit or another hop** — unchanged, inherited for free: the payload (including `next_hop_fingerprint`) is only ever visible in plaintext to the relay that successfully removes the correct onion layer for the correct circuit's session keys; the routing header's per-link, CSPRNG-drawn, non-reused `cid` (§3) plus the per-direction monotonic `epoch`/`sequence` (§3) already prevent cross-circuit and cross-hop replay of the cell carrying it. No new replay-protection mechanism is introduced or needed.
8. **Next-hop identity bound to circuit** — same reasoning: it only decrypts correctly inside the one circuit's established onion-layer keys.
9. **Existing key schedule unchanged** — confirmed, §9 above.
10. **Guard never learns Mix1 session secrets** — unchanged; `next_hop_fingerprint` is a plaintext-to-the-relay-processing-it routing hint, not a secret, and it says nothing about a later hop's session keys, which are still established fresh, hop-by-hop, exactly as §6 already specifies.
11. **Mix1 never learns Mix2 session secrets** — same reasoning, one hop further out.

(The task's numbering runs to 14 items across two overlapping lists — items 12–14 restate anonymity properties, covered directly in §11 below.)

## 11. ANONYMITY ANALYSIS

Per §5's table: Client knows the complete path (unchanged — it originates every `next_hop_fingerprint` value along the way). Guard knows the client's real address (from the direct `CREATE` dial, which this ADR does not change) plus the immediate next hop (from the `next_hop_fingerprint` in the first `EXTEND` it processes). Mix1/Mix2 know only their immediate previous and next hop — they receive an already-onion-peeled `EXTEND` from the previous hop over an established link, and act on `next_hop_fingerprint` without ever seeing, needing, or being sent the client's real address. Exit knows its previous hop and the permitted destination, same as always.

This directly repairs the anonymity violation recorded in §4: once relay-mediated `EXTEND` forwarding exists (a separate, not-yet-implemented change), Mix1/Mix2/Exit stop being dialed directly by the client and instead are dialed by the *previous relay*, using an address it resolved from its own consensus via `next_hop_fingerprint` — never from the client. This ADR does not implement that forwarding; it specifies the one piece of information the forwarding logic needs and where that information lives on the wire.

## 12. CONSENSUS BINDING

`next_hop_fingerprint` is a bare lookup key. Resolution is: `next_hop_fingerprint` (32-byte digest) → matched against `RemoteNode.fingerprint` (the `"b2:" + hex(...)` string, so the relay compares against the hex-decoded 32-byte form, or equivalently re-derives the string form for comparison — an implementation detail, not a protocol one) in the relay's own `NodeList`, itself built by `nodelist_from_consensus()` from the verified consensus document — the same source of truth `TH` construction already requires (§5's "from the VERIFIED CONSENSUS — never from the wire" rule, unmodified). A successful match yields the `RemoteNode`'s `address`, `x25519_pk`, `ml_kem_768`, and `ml_dsa65_pk`/`fingerprint` — exactly the fields the relay already needs to open a fresh `CREATE`-equivalent handshake toward that hop, using the same TH/key-schedule machinery (§5–§6) unchanged. No new consensus field is introduced; no new document is added; `RelayListing`/`RemoteNode` already carry everything required.

## 13. REPLAY ANALYSIS

Covered substantively in §10 item 7. Summary: replay protection for `next_hop_fingerprint` is not a new mechanism — it is inherited entirely from the existing per-circuit onion-layer decryption requirement and the routing header's per-link CID uniqueness plus epoch/sequence monotonicity (`spec/wire.md` §3). A captured `EXTEND` cell cannot be replayed into a different circuit (wrong onion-layer keys → decrypt/auth failure, fails closed per §0's silent-discard rule) or a different hop (`hop_index` is bound into `TH`, unchanged, so a replayed `EXTEND` at the wrong position fails the handshake's own authentication).

## 14. FAILURE SEMANTICS

Per `spec/wire.md` §0 and `CLAUDE.md` invariant 7 (no observable response to a cryptographic or protocol failure): unknown fingerprint, revoked relay, stale/expired local consensus, or `next_hop_fingerprint` present-but-all-zero on an `EXTEND` (malformed — zero is reserved for `CREATE` only) all resolve to the same outcome — silent discard of the `EXTEND`, no `EXTENDED`, no `DESTROY` with a distinguishing reason, circuit-build attempt fails closed exactly as an ordinary handshake failure does today. No new observable timing or error channel is introduced. The trailing 7 reserved bytes remain "ignored on receive" per the existing convention — non-zero content there is not a rejection trigger, only the 32-byte `next_hop_fingerprint` subfield is meaningfully validated.

## 15. TEST VECTOR REQUIREMENTS

All 13 requested vectors are specifiable now — this decision leaves no wire question open:

1. Valid next-hop resolution — READY.
2. Unknown relay fingerprint — READY.
3. Revoked relay — READY (existing `RemoteNode.revoked`).
4. Stale consensus — READY (existing freshness mechanism).
5. Expired consensus — READY (same mechanism, validity-window variant).
6. Wrong next-hop binding (relay dials an address other than the one resolved for the exact fingerprint) — READY, negative/invariant test.
7. Replayed `EXTEND` — READY (existing CID/epoch/sequence protection).
8. Wrong circuit — READY (onion-layer key mismatch).
9. Wrong hop (`hop_index` mismatch) — READY (`TH` binding, unchanged).
10. Malformed next-hop reference (all-zero `next_hop_fingerprint` on an `EXTEND`, or a fingerprint that decodes but matches no consensus entry) — READY.
11. Invalid downstream identity (fingerprint resolves to a `RemoteNode` with an empty/malformed `address` or missing key material) — READY, defensive vector.
12. Successful `EXTEND` (hop_index = 1, Guard → Mix) — READY.
13. Successful `EXTENDED` (mirrors §4's existing frozen layout — no new content) — READY.

## 16. IMPLEMENTATION IMPACT

Not performed in this ADR — listed for the next task, per contract:

- **CLIENT:** populate `next_hop_fingerprint` when constructing each `EXTEND` (all-zero for `CREATE`).
- **GUARD / MIX:** on receiving `EXTEND`, resolve `next_hop_fingerprint` against local verified consensus; on success, populate `V3RelaySession.downstream`/`downstream_cid`/`downstream_k_hdr` (already-present, currently-unpopulated fields) and open the downstream `CREATE`-equivalent handshake; on failure, silent discard per §14.
- **EXIT:** no change — Exit never processes an `EXTEND` naming a further hop.
- **HANDSHAKE:** no change to `TH`, key schedule, or `CREATED`/`EXTENDED` — `handshake_engine.rs`/`handshake_codec.rs` need new dispatch for `EXTEND`/`EXTENDED` message types, not new cryptography.
- **CIRCUIT STATE:** `V3RelaySession.downstream*` fields need a writer — currently only initialized `None`.
- **CONSENSUS:** `node_loop.rs` line 873 (`let _ = dir.fetch_nodes().await;`) must retain the fetched `NodeList` (indexed by fingerprint) instead of discarding it — this is the concrete gap that makes local resolution (§12) possible in practice.
- **WIRE:** `spec/handshake.md` §3 prose needs an editorial update to describe the split `padding` field per §8 above — a spec-text change, not a source change, out of scope for this ADR.
- **CRYPTO:** none.
- Separately, and not conditioned on this ADR alone: `daemon.rs::build_one_circuit_v3`'s direct-dial-every-hop loop must be replaced by telescoped `CREATE` (hop 0 only) + `EXTEND` (hop ≥1, mediated by the previous relay) — per `CLAUDE.md` rule 5, the direct-dial path is deleted, not kept as a fallback alongside the new one.

## 17. MIGRATION/COMPATIBILITY

No protocol-version transition. `padding`'s "ignored on receive" convention (`spec/wire.md` §0) means an old relay that has not yet implemented this decision continues to ignore the newly-meaningful bytes exactly as it ignores padding today — it simply also continues to never populate `downstream*`, i.e. it exhibits today's existing failure mode, not a new one. There is no backward-incompatible wire change to migrate around: this is purely additive semantic assignment of already-reserved space, exactly the anti-ossification design `spec/wire.md` §0 states reserved fields exist to enable. Rollout is: implement resolution + retention + dispatch (this ADR's §16 items) on relays first (harmless no-op for old clients, since old clients send all-zero padding and old relays ignore it either way), then switch client circuit-building from direct-dial to telescoped `EXTEND` once relay support is confirmed present on the target hops.

## 18. NON-GOALS

- Not implementing `EXTEND`/`EXTENDED` dispatch, relay-mediated forwarding, or the `daemon.rs` direct-dial replacement — a separate, future task.
- Not modifying `WireCell`, the transport header, the routing header, or `CREATED`/`EXTENDED`.
- Not modifying onion crypto, the key schedule, or `TH` construction.
- Not modifying B′ (`BPRIME_INCREMENT_CLOSE`/`BPRIME_INCREMENT_ACK` are unaffected; CLOSE/ACK remain hop-0-terminating; this decision adds no new B′-adjacent control path).
- Not modifying PG-5 (PG-5 remains the sole authoritative source of relay identity and consensus; this decision adds no second authority mechanism — it only adds a lookup against PG-5's existing output).
- Not modifying the DHT or hidden services.
- Not inventing a new cryptographic primitive (confirmed: none required, §9).
- Not creating a second relay-identity system: `next_hop_fingerprint` is the exact same fingerprint (`fingerprint_from_ml_dsa65_pk`) already used everywhere else in the codebase, carried raw instead of as a display string.
- Not editing `spec/handshake.md` itself in this ADR (listed as an open implementation-impact item, §16).
