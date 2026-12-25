# Zero Protocol v3 — Handshake Specification

**Status:** FROZEN (circuit handshake only — see §10 for what is explicitly not yet frozen)
**Source:** `document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` §7 (Handshake)
**Incorporates:** `document/decisions/0001-network-id-domain-separation.md`
**Change process:** No structure in this document changes without an ADR.
**Precedence:** Same rule as `spec/wire.md` §0 — this document beats prose, vectors beat this document.

---

## 0. Global conventions

Same as `spec/wire.md` §0: big-endian, reserved-means-ignored-not-checked, silent discard on any failure, no distinguishable behavior between failure causes.

`lp(x)` denotes a length-prefixed field: `u16(len(x)) ‖ x`.

---

## 1. Two-stage handshake — scope of this document

Zero Protocol has two distinct handshakes that must not be confused with each other:

| Stage | Between | Frequency | Carries a credential | Frozen in this document? |
|---|---|---|---|---|
| **Circuit handshake** | Client ↔ each hop | Once per hop, per circuit | No | **Yes — §3–§9 below** |
| **Link handshake** | Client ↔ Guard | Once per session | Yes (anonymous credential) | **No — see §10** |

This document freezes the circuit handshake completely, because Phase 1 implements it directly. The link handshake carries the anonymous credential (architecture §5–§6) and is Phase 6 work; its exact byte layout is deliberately left open here rather than frozen prematurely — see §10 for why and what happens before Phase 6 starts.

---

## 2. Telescoping construction

Circuits are built hop by hop. Each `EXTEND` is carried inside the already-established onion layers of the partial circuit, **including the layer of the relay that performs the extension**, so no relay learns the path beyond its immediate neighbours and no link carries an `EXTEND` or `EXTENDED` payload in the clear. The extending relay removes its own forward layer before it parses the `EXTEND`, and puts its own backward layer on the `EXTENDED` it originates (ADR 0047).

```
Client ──► Guard                      (1 RTT)  CREATE  / CREATED
Client ──► Guard ──► Mix              (1 RTT)  EXTEND  / EXTENDED
Client ──► Guard ──► Mix ──► Exit     (1 RTT)  EXTEND  / EXTENDED
```

`CREATE` and `EXTEND` share an identical payload layout (§3); only `msg_type` differs. Likewise `CREATED`/`EXTENDED` (§4).

---

## 3. `CREATE` / `EXTEND` payload — FROZEN

Total: 1241 bytes of content, zero-padded to the full 1280-byte cell payload.

```
 offset  size  field              type       validity
 ------  ----  -----------------  --------   --------
      0     1  msg_type           u8         0x01 = CREATE (hop 1) · 0x02 = EXTEND (hop n)
      1     2  protocol_version   u16        MUST be a version this node implements. Currently 0x0300.
      3     2  suite_id           u16        MUST be a registered suite (architecture §5.2). Currently 0x0001 = ZP3-A.
      5     4  capability_bitmap  u32        Requested capabilities. Unrecognised bits are a request, not an error.
      9    32  client_x25519_pk   [u8;32]    Fresh ephemeral X25519 public key, this handshake only.
     41  1184  client_mlkem_ek    [u8;1184]  Fresh ephemeral ML-KEM-768 encapsulation key, this handshake only.
   1225    16  retry_cookie       [u8;16]    All-zero on a first-attempt CREATE. Set to the 16-byte cookie
                                             from the RETRY cell (§8) when this CREATE is a retry response.
                                             The relay MUST verify this field in constant time before
                                             performing any asymmetric operation — see §8.
   1241    32  next_hop_fingerprint [u8;32]  ADR 0028. Raw BLAKE2b-256 digest of the next hop's ML-DSA-65
                                             identity key — the same value `descriptor::
                                             fingerprint_from_ml_dsa65_pk` represents, carried raw rather
                                             than as the `"b2:"` + hex display string. MUST be all-zero
                                             when msg_type = CREATE (0x01) — there is no next hop when
                                             establishing the Guard leg. MUST be non-zero when msg_type =
                                             EXTEND (0x02). The extending relay resolves this fingerprint
                                             against its own locally verified consensus — never trusts an
                                             address supplied on the wire (see CLAUDE.md, and §5 below).
                                             Unknown, revoked, or zero-on-EXTEND / non-zero-on-CREATE MUST
                                             fail closed (silent discard, no distinguishable response).
   1273     7  reserved           [u8;7]     MUST be all zero on send. MUST NOT be checked on receive
                                             beyond length — receivers ignore its content.
```

`retry_cookie` MUST be all-zero in every `EXTEND` message — RETRY-based DoS protection operates at the guard relay before any circuit exists and does not apply to mid-circuit `EXTEND` messages, which already travel inside an authenticated onion.

`next_hop_fingerprint` occupies the first 32 bytes of what was previously the fully-reserved 39-byte padding region (ADR 0028: `document/decisions/0028-extend-next-hop-identity.md`) — the trailing 7 bytes remain reserved under the same anti-ossification rule as §0. This field is not an input to `TH` (§5) or the key schedule (§6): it is routing instruction for the relay processing the `EXTEND`, evaluated entirely against that relay's own verified consensus, orthogonal to the end-to-end handshake between the client and the hop being extended to.

Both `client_x25519_pk` and `client_mlkem_ek` MUST be freshly generated per handshake attempt. Reusing either across two `CREATE`/`EXTEND` messages — even to the same relay — is a protocol violation; it breaks the forward-secrecy property the whole key schedule (§6) depends on.

---

## 4. `CREATED` / `EXTENDED` payload — FROZEN

Total: 1161 bytes of content, zero-padded to the full 1280-byte cell payload.

```
 offset  size  field              type       validity
 ------  ----  -----------------  --------   --------
      0     1  msg_type           u8         0x81 = CREATED · 0x82 = EXTENDED
      1     2  protocol_version   u16        Echoed. MUST equal the value from the corresponding CREATE/EXTEND.
      3     2  suite_id           u16        Echoed. MUST equal the value from the corresponding CREATE/EXTEND.
      5     4  capability_bitmap  u32        Granted subset of the requested bitmap. MUST be a subset — a relay
                                             MUST NOT grant a capability it was not asked for.
      9    32  relay_x25519_pk    [u8;32]    Fresh ephemeral X25519 public key, this handshake only.
     41  1088  relay_mlkem_ct     [u8;1088]  ML-KEM-768 ciphertext, encapsulated against client_mlkem_ek.
   1129    32  auth_tag           [u8;32]    See §6. Proves the relay holds the private key matching its
                                             consensus-listed static keys, without a separate signature.
   1161   119  padding            [u8;119]   MUST be all zero on send. MUST NOT be checked on receive beyond
                                             length.
```

**There is no signature in this message.** Authentication is implicit, via `auth_tag` (§6) — this is the single largest sizing decision in the handshake. An ML-DSA-65 signature is 3309 bytes; including one here would force `CREATED` into three cells and require a signing operation on every handshake, on every relay, for every circuit. Implicit authentication via a double-X25519 construction (ephemeral×ephemeral, ephemeral×static) achieves the same authentication property in 32 bytes and zero signing operations.

---

## 5. Transcript construction — `TH` — FROZEN

**Incorporates ADR 0001.** `network_id` is the first field after the domain-separation label, before `protocol_version`.

```
TH = BLAKE2b-256(
       "zero/v3.0/transcript"            ‖
       u32(network_id)                   ‖   // per ADR 0001 — see note below
       u16(protocol_version)             ‖
       u16(suite_id)                     ‖
       u32(caps_requested)               ‖
       u32(caps_granted)                 ‖
       u8(hop_index)                     ‖   // 0 = guard, 1 = first mix, etc.
       lp(relay_fingerprint)             ‖   // from the VERIFIED CONSENSUS — never from the wire
       lp(relay_static_x25519_pk)        ‖   // from the VERIFIED CONSENSUS — never from the wire
       lp(relay_static_mlkem_ek)         ‖   // from the VERIFIED CONSENSUS — never from the wire
       lp(client_x25519_pk)              ‖   // from CREATE/EXTEND, §3
       lp(relay_x25519_pk)               ‖   // from CREATED/EXTENDED, §4
       lp(client_mlkem_ek)               ‖   // from CREATE/EXTEND, §3
       lp(relay_mlkem_ct)                ‖   // from CREATED/EXTENDED, §4
       lp(consensus_hash)                    // the client's currently-loaded consensus hash
     )
```

**Every field is mandatory. No field is reordered. No field is omitted, ever, regardless of suite or capability negotiation.** A transcript computed with fields in a different order, or with any field skipped, will not match the transcript computed by the other party, and the handshake will fail closed (§7) — which is the correct outcome for a serialization mismatch, and exactly why this ordering must never vary between implementations.

**`network_id` note (ADR 0001):** this value comes from the client's and relay's own locally-loaded consensus document (architecture §2.3) — it is never transmitted on the wire in `CREATE`/`EXTEND`/`CREATED`/`EXTENDED`. Both parties already know which network they believe they're on before the handshake starts. Binding it into `TH` means a client and relay with different `network_id` values (e.g. a testnet client reaching a mainnet relay by misconfiguration) will compute different `TH` values and therefore fail `auth_tag` verification (§6) — an ordinary handshake failure, indistinguishable from any other, per §0. No new error path is introduced by this field.

**Relay keys come from the consensus, never from the wire.** This is the single most important rule in this document. A relay's `relay_fingerprint`, `relay_static_x25519_pk`, and `relay_static_mlkem_ek` used in `TH` MUST be read from the client's verified, loaded consensus document — the same source of truth used for path selection. Code that reads a peer's claimed identity off the wire and verifies against *that* has verified nothing; it has only checked that the peer can compute a hash, which any peer can do. See `CLAUDE.md`.

---

### 5.1 Previous-period fallback (ADR 0050)

`consensus_hash` in `TH` is, on a first attempt at a hop, the chain hash of the consensus document the
client has loaded. A client MAY make one further attempt at the same hop, binding instead the chain hash
that the loaded document names as its predecessor, if and only if **all** of these hold:

1. The failed attempt ended at §7 client step 8 (`auth_tag` mismatch). A timeout, an echo mismatch, a
   capability violation or a decapsulation failure does not qualify.
2. The loaded document's period began less than 300 s ago by the client's clock.
3. The loaded document carries a well-formed `prev_hash` (`"b2:"` and 64 lowercase hex digits, not all
   zero) and it differs from the hash already tried.
4. No fallback attempt has yet been made at this hop in this circuit build.

The fallback attempt is made on a **new circuit, rebuilt from the Guard** along the same path: new Circuit
ID, fresh ephemeral X25519 and ML-KEM keys at every hop, and the failed circuit's state dropped and
zeroized first. It cannot reuse the failed circuit: the extending relay joined the failed hop to it when it
relayed the `EXTENDED`, so a second `EXTEND` would be passed on to that hop instead of being acted on.
Hops that needed the fallback keep it for the rest of the build; all others stay on the loaded document.
Relay identity and static keys are still read from the loaded, verified document; only the hash input
changes. A relay does nothing differently and learns nothing: it binds its own current hash as before. The
fallback reaches back exactly one period. It is not a mode and is never signalled.

Every fallback attempt MUST be logged, carrying the hop index and nothing per-circuit, so that it is never
silent.

---

## 6. Key schedule — FROZEN

```
SS_ec  = X25519(client_eph_sk, relay_eph_pk) ‖ X25519(client_eph_sk, relay_static_pk)
SS_pq  = ML-KEM-768 shared secret (from client_mlkem_ek / relay_mlkem_ct, §3–§4)
IKM    = SS_ec ‖ SS_pq

MS     = HKDF-Extract(salt = TH, IKM = IKM)          // HMAC-SHA-512

auth_tag = HKDF-Expand(MS, INFO("auth"), 32)

K_x      = HKDF-Expand(MS, INFO(label), len)

INFO(label) = "zero/v3.0/" ‖ label ‖ 0x00 ‖ u8(hop_index) ‖ u16(epoch) ‖ TH
```

**Why the double X25519.** `SS_ec` concatenates an ephemeral×ephemeral term with an ephemeral×static term. Only the relay holding the private half of its consensus-listed static key can compute the second term correctly. This is what makes `auth_tag` a valid proof of identity without a separate signature (§4) — it is the `ntor` pattern, extended here with a hybrid KEM contribution.

**Why hybrid.** `IKM` concatenates the classical (`SS_ec`) and post-quantum (`SS_pq`) contributions before a single `HKDF-Extract`. The resulting `MS` is secure if *either* contributing primitive holds — breaking X25519 alone, or ML-KEM-768 alone, yields nothing to an attacker.

**Label table:**

| Label | Output length | Purpose |
|---|---:|---|
| `auth` | 32 B | Handshake confirmation tag — §4 |
| `fwd` | 32 B | Adiantum key, forward direction, this hop |
| `bwd` | 32 B | ChaCha20 key, backward direction, this hop |
| `hdr` | 32 B | Routing-header MAC key, this hop — `spec/wire.md` §2 |
| `replay` | 32 B | Replay-window keying, this hop |
| `keepalive` | 32 B | Keepalive authentication |
| `e2e` | 32 B | XChaCha20-Poly1305, exit hop only |
| `pad` | 32 B | Padding-cell generation |
| `loop` | 32 B | Loop-cell authentication (L3) |
| `ratchet` | 32 B | Input to the next epoch's `MS`, on rekey |

Every `INFO()` call includes `hop_index`, `epoch`, and `TH`. This guarantees no two derived keys anywhere in the system can collide — not across hops, not across epochs, not across circuits, not across networks (since `network_id` is already inside `TH` itself, per §5).

`MS` MUST NOT be used directly for anything other than `HKDF-Expand`. It MUST be zeroized on circuit teardown, alongside every key derived from it (architecture §9.7 invariant 5, invariant on zeroization).

### 6.1 Epoch ratchet — FROZEN (ADR 0038)

```
IKM_{e+1} = HKDF-Expand(MS_e, INFO("ratchet") with epoch field = e+1, 32)
MS_{e+1}  = HKDF-Extract(salt = TH ‖ u16(e+1), IKM = IKM_{e+1})
K_x(e+1)  = HKDF-Expand(MS_{e+1}, INFO(label) with epoch field = e+1, len)
```

`INFO`'s epoch field is the epoch being derived (`e+1`), matching the salt.
`MS_e` is retained only to feed this derivation and MUST be zeroized once
`MS_{e+1}` is committed, and on teardown. Vector: `spec/vectors/ratchet.json`.
When and how a rollover is signalled on the wire: `spec/wire.md` §5.8.

---

## 7. Handshake validation — ordered, normative

**Client, verifying `CREATED`/`EXTENDED`:**

```
1. protocol_version echoed correctly           → mismatch: abort, teardown, zeroize
2. suite_id echoed correctly                    → mismatch: abort, teardown, zeroize
3. capability_bitmap is a subset of requested   → not a subset: abort, teardown, zeroize
4. relay_fingerprint / static keys resolved
   from the VERIFIED CONSENSUS for this hop     → not found / consensus not verified: abort
5. ML-KEM-768 decapsulate relay_mlkem_ct         → decapsulation failure: abort, teardown, zeroize
6. Compute TH (§5) using consensus-sourced
   relay keys, not wire-supplied ones            →
7. Compute MS, auth_tag (§6)                     →
8. Compare computed auth_tag to the received
   32 bytes at offset 1129, in constant time     → mismatch: abort, teardown, zeroize
```

**Relay, verifying `CREATE`/`EXTEND`:**

```
1. protocol_version is one this relay implements → not implemented: abort (see note)
2. suite_id is registered and implemented         → not implemented: abort
3. ML-KEM-768 decapsulate against own private key  → failure: abort
4. Compute TH (§5) using own identity keys and
   the received ephemeral keys                     →
5. Compute MS, auth_tag (§6)                        →
6. Return CREATED/EXTENDED with computed auth_tag   → (relay does not "verify" its own tag —
                                                        the client's step 8 above is the check)
```

**Every abort in both tables is: teardown the partial circuit state, zeroize any keys derived so far, and produce no observable response distinguishable from any other failure** (§0). There is no partial success, no fallback suite, no downgrade path. A handshake either completes with a verified `auth_tag`, or it does not exist.

**Note on relay step 1 (unimplemented version):** unlike most failures in this table, an unsupported `protocol_version` or `suite_id` MAY be handled by RETRY (§8) rather than silent discard. `RETRY` carries no version or capability information — it cannot signal which versions the relay supports. Its role here is narrower: avoiding a silent discard that is indistinguishable from network loss for a legitimate but version-mismatched client. A legitimate client already knows the relay's supported version range from its loaded consensus (architecture §2.3); the `RETRY` tells it only that the relay is reachable at this address. This is the one narrow exception to strict silent-discard-only handling, and it gives an attacker no information that a stateless cookie exchange does not already leak for free.

> **Implemented (ADR 0040).** Editorial pointer only — this note's normative content is unchanged. The relay side lives in `node_loop.rs`'s CREATE branch (version and suite read from the §3 payload offsets before any asymmetric work); the client side is `guard::is_reachable`, which uses this exchange as its liveness probe. ADR 0040 also records the one case where the "leaks nothing for free" argument above does **not** hold: for an *unlisted bridge* (ADR 0012) the address's existence is itself the secret, so a bridge MUST NOT expose this branch on a raw, unobfuscated port.

---

## 8. `RETRY` — stateless DoS defence — FROZEN

Every handshake attempt forces a relay to consider performing ML-KEM-768 decapsulation and computing a transcript hash — real CPU work — triggered by a single, easily-spoofed UDP-sourced cell. Under load, a relay MUST be able to respond with a stateless cookie **before** doing any of that work.

```
cookie = BLAKE2b-128(K_cookie ‖ src_ip ‖ src_port ‖ u32(time_slot))
```

`K_cookie` is 32 bytes, CSPRNG-generated.

- `K_cookie` is relay-local, never shared with any other relay, and MUST be rotated at least every 5 minutes.
- The relay MUST accept cookies computed against the current time slot and the immediately preceding one, to tolerate clock/RTT slop across a rotation boundary.
- The client, on receiving a `RETRY`, MUST echo the cookie in a repeated `CREATE`.
- The relay MUST verify the echoed cookie **before** performing ML-KEM-768 decapsulation or any other asymmetric operation.
- The relay keeps **no per-client state** between issuing a `RETRY` and receiving the retried `CREATE` — the cookie itself is the entire state, recomputed on verification rather than stored.

`RETRY` uses `packet_type = 0x08` — `spec/wire.md` §5.

**`RETRY` cell payload:**

Total: 17 bytes of content, zero-padded to the full 1280-byte cell payload.

```
 offset  size  field     type       validity
 ------  ----  --------  --------   --------
      0     1  msg_type  u8         MUST be 0x08.
      1    16  cookie    [u8;16]    The 16-byte BLAKE2b-128 output computed from the formula above.
     17  1263  padding   [u8;1263]  MUST be all zero on send. MUST NOT be checked on receive.
```

**Relay correlation.** The relay keeps no per-client state between sending a `RETRY` and receiving the retried `CREATE`. Correlation is implicit: when the relay receives a `CREATE` with a non-zero `retry_cookie` (§3), it recomputes the expected cookie from its own network-layer observation of `(src_ip, src_port)` and the current or immediately preceding `time_slot`, then compares to `retry_cookie` in constant time. A mismatch MUST be treated as a silent discard per §0 — no error response, no distinguishable behavior between a mismatched cookie and any other failure. A match proves the `CREATE` originated from the same UDP source the relay sent the `RETRY` to — no stored session identifier is required or used.

**Cookie verification is unconditional.** The relay MUST verify `retry_cookie` whenever the field is non-zero, regardless of current load. Verification is cheap (one BLAKE2b-128 call) and MUST precede all asymmetric work. The relay's decision to *issue* a `RETRY` rather than process a `CREATE` immediately is a load-management choice left to the implementation; the obligation to *verify* a non-zero `retry_cookie` in an incoming `CREATE` is not — it is mandatory unconditionally.

**Constant-time comparison.** Cookie comparison MUST be constant-time; see §7 step 8 for the same requirement on `auth_tag`. Any comparison that branches on secret-derived bytes is a timing side-channel.

IPv6 source serialization (16-byte packed binary, AF_INET6) is not yet specified; RETRY currently assumes IPv4 guards/bridges.

---

## 9. Test vectors

| Vector file | Covers |
|---|---|
| `spec/vectors/transcript.json` | `TH` computation. **MUST include at least two entries**: one with `network_id = 1`, one with `network_id = 2` and every other input identical, demonstrating the two produce different `TH` values (per ADR 0001, §Consequences item 3). |
| `spec/vectors/kdf.json` | One entry per label in §6's table — given `MS`, `hop_index`, `epoch`, `TH`, expected output bytes. |
| `spec/vectors/cookie.json` | `RETRY` cookie computation — given `K_cookie`, `src_ip`, `src_port`, `time_slot` → expected 16-byte cookie. |
| `spec/vectors/handshake_consensus_skew.json` | `TH` and `auth_tag` for a client and a relay one period apart, with and without the §5.1 fallback |

All of these vector files exist and are committed. Each was generated by the corresponding script in `tools/`, independently re-verified at the byte level against a separate implementation before commit, and confirmed internally consistent — `kdf.json` chains from the `network_id=1` entry of `transcript.json`.

---

## 10. Explicitly NOT frozen by this document — Link Handshake

The link handshake (client ↔ guard, credential-bearing, architecture §5–§6, §7.2) is **not** specified byte-for-byte here. What exists today is a sketch:

```
C → G :  version ‖ suite ‖ caps ‖ C_x25519_pk ‖ C_mlkem_ek ‖ blinded_token
G → C :  version ‖ suite ‖ caps ‖ G_x25519_pk ‖ G_mlkem_ct ‖ auth_tag ‖ token_ack
```

This is deliberately left open rather than frozen prematurely, for one concrete reason: the credential's exact byte size depends on the finalized blind-signature scheme (architecture §6.2 proposes Blind RSA-2048, RFC 9474, roughly 256 bytes, but this has not been implementation-tested), and freezing a byte layout around an estimate risks the same mistake this whole spec-lockdown effort exists to avoid. This message already spans multiple cells regardless (architecture §7.2), so there is no equivalent pressure to fit it in one cell the way `CREATE`/`EXTEND` needed 1280 bytes resolved before Phase 1.

**This must be specified with the same rigor as this document before Phase 6 (credentials) starts** — not before Phase 1. Treat it as a standing item, not a silent gap: the next document to write in this series, timed to Phase 6's start rather than now.
