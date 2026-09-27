# Zero Protocol v3 — Wire Format Specification

**Status:** FROZEN
**Source:** `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §8 (Cell format), §9.1–9.2 (cell processing pipeline)
**Change process:** No structure in this document changes without an ADR in `document/decisions/`.
**Precedence:** If this document and the architecture document ever disagree, this document wins for anything byte-level. If this document and the actual code disagree, this document is still correct — the code has a bug.

This document exists so that "wrong" is testable, not arguable. Every structure below has an offset table. Every validation step is ordered. Test vectors live in `spec/vectors/` and are the final word — if a vector and this prose ever disagree, the vector wins and this document has a typo.

---

## 0. Global conventions

- All multi-byte integers are **big-endian**, no exceptions.
- Fields marked `reserved` **MUST be zero on send** and **MUST be ignored on receive** — not checked, not rejected. This is deliberate: a field that is checked-and-rejected on receive cannot ever be used by a later version without breaking every existing implementation. Ignored-on-receive keeps the reserved space usable. See architecture §16.4 (anti-ossification) and `CLAUDE.md`.
- The word **cell** in this document means exactly the 1320-byte value defined in §1 below — the fixed-size unit that crosses the `ZeroTransport` interface (architecture §11.1). It does not include IP/UDP headers or any transport-specific framing. Those are out of scope for this document; see §9.
- All processing failures are **silent discards** unless explicitly stated otherwise. No error cell, no ICMP, no distinguishable timing between failure causes. This is architecture §9.7 invariant 7, restated here because it governs every validation step below.

---

## 1. Cell geometry — FROZEN

```
+---------------------------+
| Transport header    16 B  |
| Routing header       24 B |
| Payload            1280 B |
+---------------------------+
  cell total: 1320 B
```

| Layer beneath the cell | Adds | Total on wire |
|---|---:|---:|
| RAW_UDP over IPv4 | UDP 8 B + IPv4 20 B | 1348 B |
| RAW_UDP over IPv6 | UDP 8 B + IPv6 40 B | 1368 B |
| Other transports (OBFS/TLS13/QUIC) | transport-specific, see architecture §11.2 | out of scope here |

1320 B is exact. There is no variant size for any packet type, including handshake messages, keepalives, and cover cells. Every cell on every link is exactly this size, in both directions, unconditionally.

---

## 2. Transport header — FROZEN

```
 offset  size  field         type    validity
 ------  ----  -----------   ----    --------
      0     1  version       u8      MUST equal 0x30. Any other value → discard, do not parse further.
      1     1  packet_type   u8      MUST be a registered value from §5. Unregistered → discard.
      2     2  flags         u16     bit 0 = fragment (§6) · bit 1 = cover · bit 2 = loop
                                      bits 3–15 MUST be zero on send, IGNORED on receive.
      4     4  reserved      u32     MUST be zero on send, IGNORED on receive.
      8     8  header_mac    [u8;8]  BLAKE2b-64 keyed with K_hdr, computed over
                                      bytes 0..7 of this header ‖ the 24-byte routing header (§3).
```

`header_mac` is computed with `K_hdr`, the per-hop key derived in the circuit handshake (`spec/handshake.md` §6, label `hdr`). It authenticates the header only — the payload's own integrity comes from the onion layering and, at the exit, the end-to-end AEAD. This is deliberate layering: a relay must be able to authenticate that a cell belongs to a circuit it knows about *before* doing any decryption work, so header authentication cannot depend on payload decryption succeeding first.

---

## 3. Routing header — FROZEN

```
 offset  size  field       type     validity
 ------  ----  ---------   -----    --------
      0     8  cid         [u8;8]   Link-local circuit identifier. Cleartext by design (see note).
      8     8  sequence    u64      Per-direction, per-epoch, monotonic. MUST NOT wrap within an epoch.
     16     2  epoch       u16      MUST NOT decrease. MUST NOT reset for the life of the circuit.
     18     6  reserved    [u8;6]   MUST be zero on send, IGNORED on receive.
```

**Note on `cid` being cleartext.** This is a stated trade, not an oversight: a relay must locate circuit state before it can decrypt anything, and trial decryption across a circuit table is not viable at line rate. The CID is remapped at every hop (§7), so this permits link-local circuit counting by an on-link observer but no cross-link correlation. See architecture §12.1/§12.3 for how link-level padding addresses the on-link consequence of this trade.

`cid` values MUST be drawn from the CSPRNG, MUST be unique per link at any given time, and MUST NOT be reused on that link until the previous circuit using that CID has been fully torn down and its state purged.

---

## 4. Cell payload — FROZEN size, structure defined per packet type

The 1280-byte payload's internal structure depends on `packet_type` (§5). This document does not specify the internal layout for every type — `CREATE`/`EXTEND`/`CREATED`/`EXTENDED` are specified in `spec/handshake.md`; `DATA`/onion-layered payloads are specified in the architecture document §9.1–9.4 (forward/backward onion layering, Adiantum tweak, redundancy header) pending their own `spec/onion.md` pass.

What is frozen here, regardless of type: the payload is always exactly 1280 bytes, and any unused trailing space within a type's structure MUST be zero-padded.

---

## 5. Packet type registry — FROZEN

| Type | Name | Notes |
|---|---|---|
| `0x01` | `CREATE` | Hop-1 circuit handshake. Layout: `spec/handshake.md` §3. |
| `0x02` | `EXTEND` | Handshake to hop *n*, carried inside existing onion layers. Same payload layout as `CREATE`. |
| `0x03` | `DATA` | Application traffic, onion-layered. |
| `0x04` | `KEEPALIVE` | Carries `(period, consensus_hash)` — architecture §2.5. Payload layout: §5.1. |
| `0x05` | `DESTROY` | Circuit teardown. |
| `0x06` | `PADDING` | Cover cell. MUST be wire-identical to `DATA`: same size, same header structure, same encryption path, valid sequence number. |
| `0x07` | `LOOP` | L3 loop cell — architecture §12.4. |
| `0x08` | `RETRY` | Stateless DoS cookie. Layout: `spec/handshake.md` §8. |
| `0x09` | `KEY_UPDATE` | Epoch rollover request. |
| `0x0A` | `KEY_UPDATE_ACK` | Epoch rollover acknowledgement. |
| `0x0B` | `CONSENSUS_REQ` | In-network directory fetch. Payload layout: §5.2. |
| `0x0C` | `CONSENSUS_RESP` | Fragmented per §6. Payload layout: §5.3. |
| `0x0D` | `INTRO` | Hidden service introduce. |
| `0x0E` | `RENDEZVOUS` | Hidden service rendezvous. |
| `0x0F` | `RECEIPT` | Signed bandwidth receipt — architecture §16.4. |
| `0x10` | `BPRIME_INCREMENT_CLOSE` | B′ bilateral increment-closure proposal, client → Guard. Payload layout: §5.5 (ADR 0027). |
| `0x11` | `BPRIME_INCREMENT_ACK` | B′ increment-closure status, Guard → client. Payload layout: §5.6 (ADR 0027). |
| `0x12–0x7F` | reserved | Future v3.x. MUST be treated as an unrecognised type (discard) until registered here by ADR. |
| `0x81` | `CREATED` | Response to `CREATE`. Layout: `spec/handshake.md` §4. |
| `0x82` | `EXTENDED` | Response to `EXTEND`. Same layout as `CREATED`. |
| `0x83–0xFF` | reserved | Future response variants. Same rule as `0x10–0x7F`. |

Adding a value to this table requires an ADR — this is the frozen tier, and a new packet type changes what every relay on the network must be able to parse.

### 5.1 `KEEPALIVE` (`0x04`) payload — FROZEN (ADR 0006)

Architecture §2.5: relays advertise `(period, consensus_hash)`; clients
compare across independent sources and fail closed on equal-period mismatch.

Total content: 40 bytes, zero-padded to the full 1280-byte cell payload.

```
 offset  size  field            type       validity
 ------  ----  ---------------  ---------  --------
      0     8  period           u64 BE     Consensus `period` (uint64, unix_hour).
                                            MUST NOT be 0 on send for a real advertise.
      8    32  consensus_hash   [u8;32]    BLAKE2b-256 of the consensus body
                                            (JCS excluding `signatures[]`), raw bytes.
     40  1240  padding          [u8;1240]  MUST be all zero on send.
                                            MUST NOT be checked on receive.
```

Vectors: `spec/vectors/consensus_keepalive.json`.

Unauthenticated link advertise (`cid` / `header_mac` all-zero) is permitted
only as specified in ADR 0006 Part A until keepalive rides the authenticated
cell path.

### 5.2 `CONSENSUS_REQ` (`0x0B`) payload — FROZEN (ADR 0008)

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

Vectors: `spec/vectors/consensus_fetch.json`.

### 5.3 `CONSENSUS_RESP` (`0x0C`) payload — FROZEN (ADR 0008)

The **first byte** of the (reassembled) RESP payload is a status code:

| Value | Name | Meaning |
|---|---|---|
| `0x01` | `UNCHANGED` | Responder holds a verified consensus whose `(period, hash)` equals the REQ's `(held_period, held_hash)`. |
| `0x02` | `FULL_DOCUMENT` | Bytes after the status byte are a consensus document. |

**Cache-hit MUST NOT be silence.** `UNCHANGED` is a successful, expected
outcome and MUST be a real, non-empty RESP whose reassembled payload begins
with `0x01`. It is not the same class of event as silent discard under §0.

| Outcome | Wire behaviour |
|---|---|
| Cache hit (REQ matches responder's tip) | RESP with status `UNCHANGED` (`0x01`); no document bytes follow |
| Responder has a different / newer verified tip | RESP with status `FULL_DOCUMENT` (`0x02`) ‖ document bytes |
| Responder has no fresh verified cache, or will not answer | Silent discard of the REQ (no RESP) — §0 |
| Malformed REQ / auth failure / etc. | Silent discard — §0 |

Clients MUST treat absence of RESP as **non-answer** (timeout / try another
path), never as `UNCHANGED`.

After status `0x02`, the remainder of the reassembled payload is the **raw
consensus document bytes**. No additional length prefix: §6 `total_len`
covers the entire reassembled payload including the status byte.

When the reassembled payload would exceed one cell, `CONSENSUS_RESP` cells
MUST set transport flag bit 0 and use the §6 fragmentation header. Relays
forward fragments as ordinary cells; only endpoints reassemble.

`UNCHANGED` responses fit in a single cell (status byte + zero padding);
fragmentation MUST NOT be used for `UNCHANGED`.

Who may answer, client verify rules, and the accepted relay-silence-as-signal
note are normative in ADR 0008 §§3–5.

Vectors: `spec/vectors/consensus_fetch.json`.

### 5.4 Consensus document `network_attribution` field — FROZEN (ADR 0010)

The consensus document carried in `CONSENSUS_RESP` (§5.3, status `0x02`)
includes a `network_attribution` field, sibling to `relays`/`families`/
`revocations`, documenting the DirAuth-computed AS number, hosting
provider, and country for relays that a quorum of DirAuths agree on.
This field does not change the `CONSENSUS_RESP`/`CONSENSUS_REQ` wire
framing above — it is part of the consensus document's own JSON content,
same tier as `relays`/`families`/`revocations`.

```jsonc
"network_attribution": [
  {
    "fingerprint": "b2:<64 hex>",   // matches a relays[] entry
    "as_number": 64512,             // u32, 4-byte ASN (RFC 6793)
    "provider": "example-hosting",  // string; MAY be "" (no clean org mapping)
    "country": "DE"                 // ISO 3166-1 alpha-2, uppercase
  },
  …
]
```

| Rule | Requirement |
|---|---|
| Origin | Every entry is DirAuth-computed from the relay's own already-verified `endpoints[].ip` (§3.2 / descriptor schema). A relay MUST NOT supply this data itself in any form this field consumes. |
| Sort order | Ascending by `fingerprint` (hex after `b2:`), same convention as `relays`. |
| Absence | A fingerprint absent from `network_attribution` means **unknown on this axis** — never encoded as a present entry with null/placeholder `as_number`/`country`. Diversity checks MUST treat an absent fingerprint as never matching anything on this axis, on either side — same convention as an unset/empty relay `fingerprint` elsewhere in this schema. |
| Partial entries | `provider` MAY be `""`. `as_number`/`country` MUST NOT be present with a sentinel value — if either is unknown, the entire entry for that fingerprint is omitted, not partially populated. |
| Aggregation | Per-fingerprint: requires ≥ `DIRAUTH_THRESHOLD` (k) admissible votes to include an identical `(as_number, provider, country)` tuple for that fingerprint. Below k, or no tuple reaching k-way byte-identical agreement, omits that fingerprint's entry — never the relay's `relays` entry. Full reasoning: ADR 0010 §§4–5. |
| Source data | DirAuths compute entries from a local, periodically-refreshed snapshot dataset. Constructing a vote's `network_attribution` MUST NOT require a live network call to a third party. Full reasoning: ADR 0010 §3. |

Normative for this section: field names, types, sort order, the
absence/unknown rule, and the aggregation requirement. DirAuth-side
lookup mechanism, dataset choice, refresh cadence, and caching are
operational and not specified here — ADR 0010 §§3, 6.

Vectors: pending implementation (ADR 0010 Consequences) — CLAUDE.md
rule 3 (test vectors before implementation) applies when that work
starts; none exist yet because no implementation has landed under this
schema.

### 5.5 `BPRIME_INCREMENT_CLOSE` (`0x10`) payload — FROZEN (ADR 0027)

Reassembled (post-§6-fragmentation) content, variable length. This
message rides the circuit's existing authenticated hop-0 V3 session
(same key/MAC/replay coverage as `DATA`) and MUST NOT be forwarded past
the receiving hop — see ADR 0027 §15 invariant 3.

```
 offset  size   field               type          validity
 ------  ----   ------------------  ------------  --------
      0     1   credential_present  u8            0x00 or 0x01. Any other value is malformed
                                                    — reject, do not parse further.
      1     ?   credential_pubkey   DualPublicKey  Present iff credential_present = 0x01.
                                                    u16 BE len(ml_dsa65) ‖ ml_dsa65 bytes ‖
                                                    32-byte ed25519 bytes.
      ?    16   nonce               [u8;16]        Per-increment uniqueness.
      ?     8   epoch_id            u64 BE
      ?     2   version             u16 BE
      ?     ?   client_sig          DualSignature  u16 BE len(ml_dsa65) ‖ ml_dsa65 sig bytes ‖
                                                    64-byte ed25519 sig bytes.
```

Guard identity and P1 denomination are never present in this payload —
Guard identity is implicit in the circuit carrying the message;
denomination is a single network-fixed value from configuration/
consensus. `credential_present = 0x01` is REQUIRED on the first `CLOSE`
sent on a given authenticated circuit and MAY be `0x00` on any `CLOSE`
sent after the sender has received at least one `BPRIME_INCREMENT_ACK`
on that same circuit (ADR 0027 §9).

**Malformed handling:** any length-prefix value that does not match the
receiver's ML-DSA-65 verifier's expected input length, any truncated
field, or any trailing bytes inconsistent with the declared structure —
reject the message (silent discard, `spec/wire.md` §0), never partially
parse, never guess a default.

**Maximum logical size:** ~5.4 KB with `credential_present = 0x01`
(1 + ~1986 + 16 + 8 + 2 + ~3373), ~3.4 KB without — both exceed one
cell's 1268 B fragment-content capacity and MUST use §6 fragmentation
(steady-state 3 cells, first-use 5 cells).

Vectors: `spec/vectors/bprime_increment_close.json`.

### 5.6 `BPRIME_INCREMENT_ACK` (`0x11`) payload — FROZEN (ADR 0027)

Single cell, `FLAG_FRAGMENT` MUST be clear — content 25 B, zero-padded to
1280 B.

```
 offset  size  field      type       validity
 ------  ----  ---------  ---------  --------
      0    16  nonce      [u8;16]    Echoes the `CLOSE` this acks.
     16     8  epoch_id   u64 BE     Echoes the `CLOSE` this acks.
     24     1  status     u8         MUST be one of the values below. Any other
                                       value is malformed — reject.
     25  1255  padding    [u8;1255]  MUST be all zero on send; MUST NOT be
                                       checked on receive.
```

| `status` | Name | Meaning |
|---|---|---|
| `0x01` | `Accepted` | Increment durably accepted into the Guard's pending store. |
| `0x02` | `RejectedOptimisticWindowExhausted` | P4 `K` window exhausted for this credential/Guard stream. |
| `0x03` | `RejectedVersionNotAccepted` | P9 version policy does not currently accept this `version` for new increments. |
| `0x04` | `RejectedSignatureInvalid` | Bilateral signature verification failed. |
| `0x05` | `RejectedDuplicateNullifier` | This exact increment was already accepted — treat as a successful, terminal confirmation, not an error (ADR 0027 §9). |

Exact 1:1 mapping to the existing, unmodified
`payments_bprime::acceptance::AcceptanceOutcome` enum. `ACK` is
informational only: it MUST NOT be treated as authorization by any
component, and no accounting state may be created from an `ACK` alone
(ADR 0027 §15 invariant 5) — the only durable acceptance record is the
Guard's own pending store, populated before the `ACK` is ever sent.

Vectors: `spec/vectors/bprime_increment_ack.json`.

---

### 5.7 `DESTROY` (`0x05`) — link-level teardown — FROZEN (ADR 0038)

Sent on one link at a time (client↔guard or relay↔relay).

```
 transport.packet_type  0x05
 transport.header_mac   BLAKE2b-64 under that link's K_hdr (§2):
                          client↔guard: the guard hop's session `hdr` key;
                          relay↔relay:  the ADR 0028 static-ECDH link key.
 routing.cid            the circuit's CID on this link.
 routing.sequence       sender's next sequence on this link direction.
 routing.epoch          sender's current epoch for the circuit.
 payload                1280 bytes, MUST be all zero on send, MUST NOT be
                        checked on receive. No reason code (§0).
```

Receiver: §7 steps 1–5 (size, version, MAC, lookup, replay); on success it
tears down and zeroizes its session for the CID and sends its own `DESTROY`
on the circuit's other link, if any. Nothing is sent on the arrival link. A
relay dropping a session for its own reasons sends `DESTROY` on both links.
Any failure is a silent discard.

### 5.8 Epoch rollover — FROZEN (ADR 0038)

`KEY_UPDATE` (`0x09`) and `KEY_UPDATE_ACK` (`0x0A`) are registered but MUST
NOT be sent in v3.0. The rollover signal is the routing header `epoch`:

1. The client ratchets every hop from epoch `e` to `e+1`
   (`spec/handshake.md` §6.1), derives all §6 keys for `e+1`, and sends all
   subsequent forward cells with `epoch = e+1`; `sequence` restarts at 1.
2. A relay receiving a cell for a known CID with `epoch = current + 1`
   derives the `e+1` keys from its retained `MS_e`. The guard commits only if
   `header_mac` verifies under the `e+1` `hdr` key; later hops commit on the
   epoch value (end-to-end integrity is the exit's §9.4 check). Commit =
   replace keys, fresh replay windows, retain the epoch-`e` keys for 10 s
   for in-flight cells, then zeroize them.
3. Any epoch other than `current` or `current + 1` (or `current − 1` within
   the 10 s grace) is a silent discard.
4. Backward cells use the most recently committed epoch; the client accepts
   its current and previous epoch within the same grace window.
5. A circuit MUST roll over before `sequence` reaches 2³² in either
   direction; a circuit that cannot MUST be destroyed (§5.7).

### 5.9 `PADDING` — FROZEN (ADR 0038)

`PADDING` MUST be wire-identical to `DATA`, so cover cells are sent with
`packet_type = 0x03` and transport flags bits 1–2 zero; `0x06` is never
sent. Link padding runs between client and guard only.

```
 P = redundancy header ‖ 1264 zero bytes
     inner_len  = 0
     flags      = 0x0001 (cover)
     segment_id = 0
     check      = BLAKE2b-64-MAC(key = K_pad[0], T ‖ u16(0))     (keyed, as §9.4)

 client → guard:  C = Adiantum-Enc(K_fwd[0], T(0), P)    T = tweak(0x00, 0, epoch, seq)
 guard → client:  L = ChaCha20(K_bwd[0], N(0)) ⊕ P       T = N(0) = tweak(0x01, 0, epoch, seq)
```

The guard (forward) or client (backward) recognises padding when, after
removing layer 0, `check` verifies under `K_pad[0]` in constant time and the
remaining 1264 bytes are zero; it then discards the cell (the sequence number
is consumed by the replay window). Otherwise the cell is processed as DATA.

### 5.10 `LOOP` — FROZEN (ADR 0038)

L3 loop cells are also sent as `packet_type = 0x03`; `0x07` is never sent.

```
 forward (client → exit): an ordinary DATA cell, all h layers, whose
   exit-layer redundancy header has flags = 0x0002 (loop), inner_len = 16,
   body = loop_id = BLAKE2b-128-MAC(key = K_loop[h-1], u64(counter)).
 backward (exit → client): an ordinary backward DATA cell (e2e AEAD) whose
   inner redundancy header has flags = 0x0002 and the same 16-byte body.
```

The exit MUST NOT inject a loop cell into its TUN or the internet. The
client matches `loop_id`; a loop not returned within 10 s is counted as lost.

### 5.11 `INTRO` control — FROZEN (ADR 0039)

Hidden-service introduction rides V3 DATA cells, not the registered `0x0D`
type (which stays registered and is never sent). An INTRO control cell is an
ordinary forward DATA cell whose exit-layer redundancy header (§9.4) sets
`flags` bit 3 (`FLAG_INTRO = 0x0008`); its terminal hop is an introduction
point. The exit-layer inner body is `opcode(1) ‖ message`:

```
 opcode  name                message
 ------  ------------------  ------------------------------------------------
   0x01  INTRO_REGISTER      service_pubkey(32) ‖ intro_auth_pubkey(32)
   0x02  INTRO_REGISTER_ACK  service_pubkey(32)                      (backward)
   0x03  INTRODUCE           service_pubkey(32) ‖ u16(len) BE ‖ introduce_payload[len]
```

`introduce_payload` is the §13.3-step-5 payload
(`client_eph_pk(32) ‖ XChaCha20-Poly1305 ciphertext`), opaque to the intro
point. The intro point keeps `service_pubkey → (service circuit,
intro_auth_pubkey)` from `INTRO_REGISTER`; on `INTRODUCE` it rate-limits
(§13.5) then re-emits the same `INTRODUCE` message as a backward cell on the
registered service circuit. No registration, or over the rate limit, is a
silent discard (§0).

Vectors: `spec/vectors/hs_control.json`.

### 5.12 `RENDEZVOUS` control and splice — FROZEN (ADR 0039)

Rendezvous also rides V3 DATA cells; `0x0E` stays registered and unsent. A
RENDEZVOUS control cell sets exit-layer `flags` bit 4
(`FLAG_RENDEZVOUS = 0x0010`); its terminal hop is a rendezvous point. Inner
body `opcode(1) ‖ message`:

```
 opcode  name             message
 ------  ---------------  ---------------------------------------------------
   0x01  RV_ESTABLISH     cookie(32)
   0x02  RV_ESTABLISHED   cookie(32)                                (backward)
   0x03  RV_JOIN          cookie(32) ‖ service_eph_pk(32) ‖ auth_tag(32)
   0x04  RV_JOINED        cookie(32)                                (backward)
   0x05  RV_DELIVER       service_eph_pk(32) ‖ auth_tag(32)         (backward)
```

`cookie` is the frozen `RendezvousCookie` (32 B). `service_eph_pk` and
`auth_tag` are the §13.3-step-7 rendezvous values, opaque to the RP. The RP
keeps `cookie → client circuit` from `RV_ESTABLISH` (answered `RV_ESTABLISHED`);
on a matching `RV_JOIN` it splices the two circuits, sends `RV_DELIVER`
backward to the client and `RV_JOINED` backward to the service, and forgets
the cookie (single use). No match, or a repeat, is a silent discard.

**Splice.** Once two circuits are joined the RP is the terminal hop of both.
A forward DATA cell with no HS/cover/loop flag arriving on one, peeled to the
RP's layer, is re-emitted as a backward cell on the other (RP applies that
circuit's backward layer per §9.3 and forwards it). The application payload
is end-to-end sealed under the client↔service key; the RP cross-connects
ciphertext and never opens it. `DESTROY` (§5.7) on either half tears down the
other.

Vectors: `spec/vectors/hs_control.json`.

## 6. Fragmentation header — FROZEN, universal

Applies to **every** packet type that exceeds one cell. There is no per-type exemption. This uniformity is itself a security property: if only handshakes fragmented, multi-cell bursts would be a reliable circuit-setup fingerprint for a passive DPI classifier.

```
 offset  size  field        type   validity
 ------  ----  ----------   ----   --------
      0     4  frag_id      u32    CSPRNG-drawn, unique per (link, sender) at any given time.
      4     2  frag_index   u16    0-indexed.
      6     2  frag_count   u16    MUST be ≥ 1. frag_index MUST be < frag_count.
      8     4  total_len    u32    Total reassembled length in bytes.
```

This 12-byte header occupies the start of the cell payload when the fragment flag (transport header, flags bit 0) is set. The remaining `1280 − 12 = 1268` bytes of that cell carry fragment content, zero-padded if the final fragment is shorter.

**Reassembly rules:**
- Receivers MUST bound reassembly state — RECOMMENDED 16 cells per `frag_id`.
- Receivers MUST expire incomplete fragment sets — RECOMMENDED 5 seconds.
- Only endpoints reassemble. Relays forward fragments as ordinary cells and hold no reassembly state.
- An incomplete or expired fragment set is discarded silently — no error, per §0.

---

## 7. Cell processing pipeline — ordered, normative

Every relay, on receiving a cell, performs exactly these steps in this order. **Abort at the first failure. Every failure is a silent discard** — no exceptions, no distinguishing behavior between failure causes (§0).

```
1. Size check       — the received cell MUST be exactly 1320 bytes. Not more, not less.
2. Version check     — transport header byte 0 MUST equal 0x30.
3. header_mac check  — verify against K_hdr for the circuit identified by cid.
                        (This requires step 4's lookup to happen first in practice —
                        see note below.)
4. Circuit lookup    — look up cid (routing header bytes 0–7) in the local circuit table.
                        No match → discard.
5. Replay check      — verify sequence (routing header bytes 8–15) against the
                        per-direction, per-hop sliding window. See architecture §9.5.
6. Peel one layer    — Adiantum-Dec (forward) or ChaCha20 (backward) with this hop's
                        key, using tweak/nonce derived from direction ‖ hop_index ‖
                        epoch ‖ sequence.
7. Rewrite routing   — CID_in → CID_out, per the circuit table's stored mapping.
8. Forward           — to the next hop.
```

**Note on step 3 vs step 4 ordering:** `header_mac` is keyed per-circuit (`K_hdr` is a per-hop, per-circuit derived key), so step 4's circuit lookup necessarily happens before step 3's MAC can be checked against the correct key. The numbering above reflects logical precedence (a cell is only worth MAC-checking if `version` is right), not strict temporal order at the implementation level. What is normative regardless of internal ordering: **no step past a failed check may execute**, and a cell failing at step 3 or step 5 must be indistinguishable, from the outside, from a cell failing at step 2.

This pipeline, applied uniformly, is what makes onion routing real rather than nominal: step 6 must actually execute at every hop, changing the ciphertext, or the payload is bit-identical across links and the network provides no anonymity regardless of what the handshake does. **This is the single test that proves the protocol works** (see `CLAUDE.md`): capture two consecutive links of one circuit; payload bytes must differ in more than 99% of positions.

---

## 8. Test vectors

| Vector file | Covers |
|---|---|
| `spec/vectors/cell_header.json` | `header_mac` computation: given `K_hdr`, transport header bytes, routing header bytes → expected 8-byte MAC. |
| `spec/vectors/fragmentation.json` | A multi-fragment message split and reassembled, with expected `frag_id`/`frag_index`/`frag_count`/`total_len` values at each step. |
| `spec/vectors/consensus_keepalive.json` | §5.1 KEEPALIVE payload / cell encode (ADR 0006). |
| `spec/vectors/consensus_fetch.json` | §5.2 / §5.3 `CONSENSUS_REQ` / `CONSENSUS_RESP` including `UNCHANGED`, fragmented `FULL_DOCUMENT`, and silent discard on no cache (ADR 0008). |
| `spec/vectors/circuit_control.json` | §5.7 DESTROY header MAC, §5.9 padding check (both directions), §5.10 loop id (ADR 0038). |

`fragmentation.json` is still outstanding as a standalone §6 vector file;
`consensus_fetch.json` exercises §6 reassembly on the `FULL_DOCUMENT` path.

---

## 9. Explicitly out of scope for this document

- **Transport-specific framing** below the `ZeroTransport` interface (how a cell is packed into a TLS record, a QUIC datagram, or OBFS framing). See architecture §11. A future `spec/transport.md` may formalize this; it is not required before Phase 1.
- **Versioned parameters** — padding rates, hop counts, timer defaults, replay window size. These live in the consensus document (architecture §2.6) and are deliberately not frozen here; freezing a tuning parameter in a byte-level spec would be a mistake, not rigor.
- **Onion layering internals** — Adiantum tweak construction, redundancy header, backward-path nonce construction. These are specified in architecture §9.2–9.4 and will get their own `spec/onion.md` in a later pass; they are not required to unblock the handshake work this document and `spec/handshake.md` exist to unblock.
