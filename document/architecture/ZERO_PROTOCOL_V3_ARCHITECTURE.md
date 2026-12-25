# Zero Protocol v3.0 — Final Architecture

**Status:** Design Freeze
**Supersedes:** v2.1.1 (single-operator), v2.2 (freeze candidate)
**Target horizon:** 2026 → 2031, no breaking redesign

---

## What is built (25 December 2026)

This document is the design. The code implements part of it. Where the two differ, `spec/` and the ADRs decide;
what is left to do is in `progress.md`.

| Section | State |
|---|---|
| 2 Directory Authorities, consensus, `prev_hash` chain | Built. Each hour has one final document (ADR 0052). No public transparency log |
| 3 Roles | Guard, mix, exit and Directory Authority. No HSDir or bridge |
| 3.3 Admission, 4.2 stake weighting | An operator is admitted by hand. The weighting reads a stake field, but nothing locks or proves a stake. No probation |
| 4 Path selection and diversity | Built. AS, provider and country need a dataset at the Admin DA |
| 5, 7, 8, 9 Cryptography, handshake, cells, onion layers | Built |
| 6 Anonymous credentials | Retired, not built |
| 10 MTU | Built. TCP ends at the client and at the exit, which run their own stacks (ADRs 0053, 0054) |
| 11 Transports | `RAW_UDP`, and `TLS13` on the client-guard link, port 8443. No `OBFS`, `QUIC` or bridges |
| 12 Profiles, padding, loop cells | Built. Constant rate in both directions, up to the exit, is the default at level 3 and a setting (`steady_rate`, ADR 0055) at the others |
| 12.5 Mix delay | **Differs:** on at every mix, in both directions; see the note there |
| 13 Hidden services | Echo demonstration only. No vanguards |
| 14 DHT and names | Removed (ADR 0051) |
| 15 Telemetry | No export. Local counters only |
| 16 Payments, stake, rewards | Removed (ADR 0051) |

---

## 0. Why this is v3.0 and not v2.3

The v2.2 document stated that exactly two changes justify a major version bump. One of them was: *replacing manifest-based admission with decentralised, permissionless node admission.* Community-owned nodes with revenue sharing is that change. Everything downstream of it — Sybil resistance, path selection, accounting, abuse handling, the threat model itself — is different when relays are run by strangers.

This is the last structural change. §18 defines the agility mechanisms that make every subsequent change a data change, a capability bit, or a new suite ID.

### 0.1 Requirements language

RFC 2119 / RFC 8174. Capitalised keywords are normative; everything else is rationale.

### 0.2 Freeze tiers

| Tier | Meaning | Contents |
|---|---|---|
| **Frozen** | Breaking change requires v4 | Cell geometry, transport header, routing header, packet types, handshake structure, transcript construction, key schedule, onion layering, consensus document schema, signature containers, descriptor format |
| **Versioned** | Changes inside v3.x via capability negotiation | Cipher suite contents, padding rates, path length, cover parameters, replay window sizing, exit policy vocabulary, reward weights, timers |
| **Deferred** | No compatibility promise, additive only | Governance token, cross-chain settlement, new transports beyond the four defined, alternate KEMs |

### 0.3 What changed from v2.2

| # | Change | Reason |
|---|---|---|
| D-01 | Single operator → **federated Directory Authorities (DirAuths)** with k-of-n consensus | Community ownership. No single party can admit nodes or equivocate. |
| D-02 | **Path diversity enforcement** (operator / AS / prefix / family) | With community relays, cheap-VPS Sybils are the primary threat. Without diversity rules, multi-hop buys nothing. |
| D-03 | **ML-DSA-65 from day one**, not deferred | Node identity keys are long-lived and community-held. Cheap now; a flag day later. Standard is final (FIPS 204). |
| D-04 | **Per-packet KEM removed** from the data plane | Current PQ Sphinx v2 carries 4×1088 B ciphertexts in every packet (4929 B header). KEM belongs in circuit setup only. |
| D-05 | Cell **1600 B → 1320 B on the wire** | 1600 + UDP + IP = 1628 B, which exceeds a 1500 B MTU and fragments every packet. The current README's claim that it fits an Ethernet frame is incorrect. |
| D-06 | **Three profiles L1/L2/L3, all multi-hop, fixed at 2/3/4 hops** | Your requirement. Every profile is onion-routed — the 1-hop mode is removed, because a single relay seeing both client IP and destination is indefensible in a community network. §12.1 shows how identical link padding makes all three wire-indistinguishable apart from hop count. |
| D-07 | **Transport adaptation layer** formalised over your existing raw/obfs4-lite/TLS transports | §11. Closes the v2.2 open item. |
| D-08 | **Proof-of-relay** for rewards; guards paid on capacity, not bytes | 50 % revenue share without proof-of-relay is a faucet. Guards must be paid without per-byte metadata. |
| D-09 | **Stake + reputation + DirAuth measurement** as a three-part Sybil defence | Any one alone is defeatable. |
| D-10 | Hidden services and .zero DNS moved from "deferred" to **frozen** | They are already implemented. Freezing the formats you have is cheaper than redesigning them. |

---

## 1. System overview

```
┌──────────────────────────────────────────────────────────────────────┐
│  APPLICATION            browser · AI client · SOCKS5 · .zero service │
├──────────────────────────────────────────────────────────────────────┤
│  CLIENT DAEMON          TUN · DoH proxy · SOCKS5 · kill switch       │
│                         circuit pool · flow→circuit map · scheduler  │
├──────────────────────────────────────────────────────────────────────┤
│  PRIVACY PROFILE        L1 2-hop │ L2 3-hop │ L3 4-hop (loops+dummy) │
├──────────────────────────────────────────────────────────────────────┤
│  CIRCUIT LAYER          telescoping hybrid-PQ handshake · rekey       │
│                         per-hop keys · replay windows                │
├──────────────────────────────────────────────────────────────────────┤
│  CELL LAYER             1320 B fixed cell · onion layering both ways  │
├──────────────────────────────────────────────────────────────────────┤
│  TRANSPORT ADAPTATION   RAW-UDP │ OBFS │ TLS13 │ QUIC   (hop 1 only)  │
├──────────────────────────────────────────────────────────────────────┤
│  DISCOVERY              DirAuth consensus · DHT · gossip · bridges    │
├──────────────────────────────────────────────────────────────────────┤
│  ACCOUNTING             signed receipts · epoch settlement · payout   │
└──────────────────────────────────────────────────────────────────────┘
```

Each layer talks only to its neighbours. The accounting layer never touches the cell layer; the transport layer never sees plaintext; the discovery layer never participates in forwarding.

---

## 2. Trust architecture — federated Directory Authorities

### 2.1 Why this shape

Community ownership means node operators are untrusted, so *someone* must decide who is in the network, and that someone must not be a single party. Three models were considered:

| Model | Sybil defence | Failure mode | Verdict |
|---|---|---|---|
| Single operator manifest (v2.1.1/v2.2) | Operator signature | Operator compromise = total, silent | Incompatible with community ownership |
| Fully permissionless + stake only | Stake cost | Wealthy adversary buys the network; stake is refundable | Insufficient alone |
| **Federated DirAuths + stake + measurement** | Three independent gates | Requires ⌈n/2⌉+1 DirAuth compromise | **Selected** |

This is the model that has survived twenty years of adversarial pressure in Tor, with staking added because you have an economic layer and it costs nothing to include.

### 2.2 Directory Authority set

| Parameter | Value |
|---|---|
| `DIRAUTH_COUNT` (n) | 9 at maturity; 5 at launch; MUST be odd |
| `DIRAUTH_THRESHOLD` (k) | ⌊n/2⌋ + 1 → 5-of-9, 3-of-5 |
| Operator requirement | Distinct legal entity, distinct jurisdiction, distinct hosting provider |
| Consensus period | 60 min |
| Consensus validity | 3 h (tolerates 2 missed rounds) |
| Key type | ML-DSA-65 **and** Ed25519, both required |
| Root key type | SLH-DSA-128s (offline, hash-based, conservative) + Ed25519 |

DirAuths MUST NOT be operated by the same entity that operates a majority of relays. This is enforced socially and by public disclosure, not cryptographically — state it in the governance document rather than pretending otherwise.

### 2.3 Consensus document (frozen schema)

Each period, every DirAuth publishes a signed vote; DirAuths then compute a deterministic consensus from all votes received.

```jsonc
{
  "doc_type": "zero-consensus",
  "schema": 3,
  "protocol_versions": ["3.0"],
  "min_client_version": "3.0.0",
  "period": 918342,                     // uint64, monotonic, = unix_hour
  "valid_from": "2026-08-02T10:00:00Z",
  "valid_until": "2026-08-02T13:00:00Z",
  "prev_hash": "b2:...",                // BLAKE2b-256 of previous consensus
  "params": { /* §2.6 network parameters */ },
  "relays": [ /* §3.2 relay entries, sorted by fingerprint */ ],
  "families": [ ["fp1","fp2"], ... ],   // declared + detected operator families
  "bandwidth_weights": { /* Wgg, Wgd, Wmg, Wme, Wed … */ },
  "shared_random": "…",                 // §4.4, 32 B, commit-reveal across DirAuths
  "revocations": [ /* fingerprints, dirauth key ids */ ],
  "signatures": [
    { "alg":"ml-dsa-65", "key_id":"da-01", "sig":"…" },
    { "alg":"ed25519",   "key_id":"da-01", "sig":"…" },
    …
  ]
}
```

**Verification (normative order).** Abort on first failure.

1. Size ≤ 5 MB, reject before parsing.
2. Canonicalise (RFC 8785).
3. Count valid signatures from distinct, authorised, non-revoked DirAuth keys. MUST be ≥ k. Each DirAuth's ML-DSA **and** Ed25519 signature MUST both verify — a DirAuth with only one valid signature counts as zero.
4. `period > current.period`; reject rollback; reject jumps > `MAX_PERIOD_JUMP` (default 720).
5. `prev_hash` matches the stored previous consensus, if held.
6. Current time within validity window (±`MAX_CLOCK_SKEW` = 300 s).
7. Cross-check consensus hash against gossip (§2.5).
8. Load.

Requiring both a lattice signature and a classical signature from each authority is the cheapest possible hedge: an unexpected break in either family does not hand an attacker the directory.

### 2.4 Transparency

Every consensus MUST be appended to a public, hash-chained transparency log. Clients MUST verify `prev_hash` continuity across the consensuses they observe. Any client holding two valid consensuses at the same `period` with different hashes possesses non-repudiable proof of DirAuth equivocation.

### 2.5 Gossip cross-check

Relays MUST advertise `(period, consensus_hash)` in every keepalive. Clients MUST compare across independent circuits and MUST fail closed on a mismatch at equal period. This converts a targeted split-view attack from silent and undetectable into loud and provable.

### 2.6 Network parameters in consensus

Parameters live in the consensus, not in client binaries, so the network can be retuned without a release. All are **versioned**, not frozen.

| Parameter | Default | Range |
|---|---|---|
| `path_len_l2` | 3 | 2–4 |
| `path_len_l3` | 4 | 3–4 |
| `link_pad_rate` | 200 cells/s | ladder §12.2 |
| `loop_rate_l3` | 4 loops/min | 0–60 |
| `mix_delay_max_ms` | 0 (off) | 0–500 |
| `guard_lifetime_days` | 60 | 30–120 |
| `circuit_max_lifetime_s` | 3600 | 600–7200 |
| `rekey_interval_s` | 600 | 60–1800 |
| `replay_window` | 8192 | 1024–65536 |
| `min_stake_guard/mix/exit` | see §16.3 | — |
| `min_rep_for_role` | 40 / 25 / 50 | 0–100 |

---

## 3. Node roles and descriptors

### 3.1 Roles

| Role | Sees | Never sees | Stake tier | Paid on |
|---|---|---|---|---|
| **Guard** | Client IP, credential validity, next hop | Destination, payload, path ≥ hop 3 | High | Capacity + uptime (**not** bytes) |
| **Mix** | Previous hop, next hop | Client, exit, destination, payload | Medium | Bytes + uptime |
| **Exit** | Destination IP/port, plaintext if app is unencrypted | Client IP, client identity, full path | Highest | Bytes + uptime + abuse premium |
| **HSDir** | Blinded descriptor IDs | Service identity, intro points | Low | Uptime + lookups served |
| **Bridge** | Client IP (unlisted guard) | As guard | Medium | Capacity + uptime |
| **DirAuth** | Relay descriptors, aggregate stats | Client traffic (does not forward) | N/A | Fixed operational grant |

**Guards are paid on capacity and uptime, never on bytes relayed.** Per-byte guard accounting would require attributing volume to the hop that knows the client IP, which is precisely the metadata the design exists to eliminate. This is a deliberate cost: guards earn a predictable rate for proven capacity rather than a usage share.

### 3.2 Relay descriptor (frozen schema)

Self-published, signed by the relay, measured and included by DirAuths.

```jsonc
{
  "fingerprint": "b2:…",                // BLAKE2b-256 of ml_dsa_65 identity key
  "roles": ["mix","exit"],
  "identity": [
    { "alg":"ml-dsa-65", "key":"…" },   // REQUIRED, 1952 B public key
    { "alg":"ed25519",   "key":"…" }    // REQUIRED
  ],
  "onion_keys": {
    "x25519":      "…",                 // 32 B, rotated weekly
    "ml_kem_768":  "…"                  // 1184 B, rotated weekly
  },
  "endpoints": [
    { "transport":"raw-udp", "ip":"…", "port":9001, "family":"v4" },
    { "transport":"tls13",   "ip":"…", "port":443,  "family":"v4" }
  ],
  "capabilities": ["CAP_GUARD","CAP_MIX","CAP_EXIT","CAP_HSDIR",
                   "CAP_IPV6","CAP_PQ_V3","CAP_LOOP","CAP_BRIDGE"],
  "exit_policy": { "allow":["80","443","853","1024-65535"],
                   "deny":["25","465","587","135-139","445","119","6881-6999"] },
  "bandwidth": { "advertised_mbps": 500, "measured_mbps": 412 },
  "family": ["fp:…","fp:…"],            // self-declared sibling relays
  "contact": "operator@example.org",
  "stake": { "amount":"…", "locked_until":"…", "proof":"…" },
  "version": "3.0.0",
  "published": "2026-08-02T09:14:00Z",
  "signatures": [ {"alg":"ml-dsa-65",…}, {"alg":"ed25519",…} ]
}
```

`measured_mbps` is DirAuth-measured, never operator-claimed. A relay whose advertised bandwidth exceeds measured by more than 3× is flagged and down-weighted.

### 3.3 Admission pipeline

```
operator runs `zero node install`
        │
        ▼
generate ML-DSA-65 + Ed25519 + X25519 + ML-KEM-768 keys
        │
        ▼
lock stake  ──────────────►  stake proof
        │
        ▼
publish descriptor to DirAuths + DHT
        │
        ▼
DirAuth checks: reachability · stake · version · exit policy sanity
        │
        ▼
probation: 7 days at Untrusted weight, measured continuously
        │
        ▼
consensus inclusion at measured bandwidth weight
        │
        ▼
role eligibility unlocks by reputation × age
   mix    ≥ 25 rep, ≥ 3 days
   guard  ≥ 40 rep, ≥ 14 days, ≥ 95% uptime
   exit   ≥ 50 rep, ≥ 14 days, signed exit-operator agreement
```

Probation is what makes Sybil attacks expensive in time as well as money. A flood of new relays gets zero path weight for a week, during which DirAuths and reputation have time to see them.

---

## 4. Path selection — the security core

With community relays this is where the anonymity actually comes from. A four-hop path through four relays run by the same person is a one-hop path.

### 4.1 Mandatory diversity constraints

For any circuit, no two hops MAY share:

1. the same **fingerprint** (obviously);
2. the same **declared family**, or a family relationship detected by DirAuths (shared contact, shared stake source, correlated uptime);
3. the same **IPv4 /16** or **IPv6 /32**;
4. the same **autonomous system (AS)**, as recorded in consensus `network_attribution` (ADR 0010);
5. the same **hosting provider**, as recorded in consensus `network_attribution` (ADR 0010).

Additionally: guard and exit MUST NOT be in the same **country** (consensus `network_attribution`, ADR 0010), and MUST NOT be in the same AS as each other *or* as the client's own AS where the client can determine it.

A path that cannot satisfy these constraints MUST fail rather than relax them. Relaxing diversity to obtain a path is how anonymity networks quietly become one-hop proxies under load.

### 4.2 Weighting

```
weight(relay) = measured_bandwidth
              × rep_weight(reputation_score)      // 0.0 at <10, 1.0 at ≥75
              × stake_weight(stake)               // sublinear: min(1.0, (s/s_min)^0.5)
              × position_weight(role, position)   // Wgg/Wmg/Wed from consensus
```

Stake weight is **sublinear** by design. Linear stake weighting means the network is for sale: doubling stake doubles traffic share and doubles observation probability. A square-root curve means buying 50 % of path selection costs 4× the stake of buying 25 %.

### 4.3 Guard selection

| Parameter | Value |
|---|---|
| Primary guards | 2 (one active, one warm) |
| Guard set size | 4 |
| Guard lifetime | 60 days (consensus parameter, 30–120) |
| Rotation triggers | unreachable > 3 h, removed from consensus, revoked, reputation < 25, user request |
| Constraint | Guards in the guard set MUST satisfy §4.1 mutually |

### 4.4 Shared randomness

DirAuths run a commit-reveal protocol each consensus period producing
`shared_random` (see ADR 0007). It seeds HSDir placement (§13.2) so that
a relay that is not a DirAuth cannot predict or grind into becoming the
HSDir for a targeted service. As with Tor's SRV (proposal 250 /
srv-spec), commit-and-reveal allows up to 2^b distinct outcomes under
b colluding authorities via reveal-vs-abstain; it does not claim
bias-freeness against a DirAuth coalition. Stronger beacons (VDF /
threshold) are out of scope until a later ADR.

### 4.5 Path selection is client-side and unlogged

Clients select paths locally from the consensus. No path selection request is ever sent to any server. Relays learn nothing about selection beyond their own position.

---

## 5. Cryptographic suite

### 5.1 Selection rule

Every primitive below is either a **final** standard or a construction with a decade of deployed analysis. Nothing draft, nothing selected-but-unpublished. As of August 2026 this specifically excludes **HQC** (selected March 2025, standard still in development) and **FN-DSA / FIPS 206** (still draft). Both are reserved as future suite IDs, not used.

### 5.2 Suite `ZP3-A` (mandatory, frozen)

| Function | Primitive | Standard | Sizes |
|---|---|---|---|
| PQ key encapsulation | **ML-KEM-768** | FIPS 203 (final, Aug 2024) | ek 1184 B, ct 1088 B, ss 32 B |
| Classical key agreement | **X25519** | RFC 7748 | pk 32 B |
| PQ signature | **ML-DSA-65** | FIPS 204 (final, Aug 2024) | pk 1952 B, sig 3309 B |
| Classical signature | **Ed25519** | RFC 8032 | pk 32 B, sig 64 B |
| Offline root signature | **SLH-DSA-128s** | FIPS 205 (final, Aug 2024) | pk 32 B, sig 7856 B |
| Key derivation | **HKDF-SHA-512** | RFC 5869, SP 800-56C | — |
| Hash / transcript | **BLAKE2b-256** | RFC 7693 | — |
| Forward onion layer | **Adiantum** | Crowley–Biggers, deployed in Linux/Android since 2019 | length-preserving |
| Backward onion layer | **ChaCha20** | RFC 8439 | length-preserving |
| End-to-end AEAD | **XChaCha20-Poly1305** | draft-irtf-cfrg-xchacha, ubiquitous | 24 B nonce, 16 B tag |
| Key-at-rest | **Argon2id + XChaCha20-Poly1305** | RFC 9106 | m=64 MiB, t=3, p=1 |
| Anonymous credential | **Blind RSA-2048** or **VOPRF P-384** | RFC 9474 / RFC 9497, framed by RFC 9576/9578 | §6 |
| CSPRNG | OS entropy (`getrandom`/`BCryptGenRandom`) | — | — |

**Reserved suite IDs** — allocated now, unused until their standards finalise:

| ID | Contents | Unlocks when |
|---|---|---|
| `ZP3-B` | ML-KEM-1024 + ML-DSA-87 | Higher security tier requested |
| `ZP3-C` | ML-KEM-768 + **HQC** dual-KEM | HQC FIPS published |
| `ZP3-D` | ML-DSA-65 → **FN-DSA-512** | FIPS 206 published |

### 5.3 Why dual signatures everywhere

Every identity and every authority key carries **both** ML-DSA-65 and Ed25519, and verifiers require both. Reasoning:

- Ed25519 alone dies to a CRQC.
- ML-DSA alone is a single lattice assumption with two years of post-standardisation scrutiny.
- Requiring both means a break in either family is survivable without a flag day.

Cost is 3373 B per signature pair on directory objects, which are fetched hourly, not per packet. Handshakes carry **no** signature at all (§7.3), so this costs nothing on the hot path.

### 5.4 Why Adiantum for the forward path

Two properties, both load-bearing:

1. **Length preservation** — a layer is removed at each hop with no size change, which is what makes a constant 1280 B payload possible across four hops.
2. **Wide-block SPRP** — flipping one ciphertext bit randomises all 1280 bytes. This is what defeats **tagging attacks**, where a malicious guard marks a packet and a colluding exit recognises the mark to confirm a client↔destination pair. Against a stream cipher this attack works; against a wide-block permutation with an endpoint redundancy check (§9.4) it does not.

Adiantum is unauthenticated by construction. §9.4 supplies the integrity check that makes property 2 real rather than theoretical.

---

## 6. Anonymous credentials

> **Retired (ADR 0015, superseded by B′ / ADR 0027).** The Blind-RSA / VOPRF anonymous-credential design in this section is historical. Payment and accounting now use the B′ bilateral increment-closure protocol (ADR 0027, `payments_bprime`), not blind tokens at the guard handshake. This section is kept for rationale; it is not implemented and not on the V3 critical path.

### 6.1 Requirement

You are selling access and sharing 50 % of revenue. That requires knowing a session is paid for. It MUST NOT require knowing *who* paid, because the guard that checks the credential is the same relay that sees the client IP. A per-user key at the guard is a persistent pseudonym linking every session across every network the user connects from — strictly worse than the IP address you are protecting.

### 6.2 Design

```
   subscription payment (identified, over HTTPS, off-path)
                    │
                    ▼
             Token Issuer
                    │  blind signature — issuer never sees the token
                    ▼
    client holds N unlinkable single-use tokens
                    │
                    ▼
   link handshake with guard: spend ONE token
                    │
                    ▼
    guard: verify signature · check double-spend · admit session
```

| Property | Requirement |
|---|---|
| Unlinkability | Issuer + guard colluding MUST NOT link a spent token to the purchase |
| Single use | Guard maintains a double-spend set per epoch |
| Attributes | Exactly one coarse class field (`standard` / `high-capacity`). No more — every attribute narrows the anonymity set |
| Token lifetime | 30 days, epoch-scoped |
| Issuance batch | 500 tokens per subscription period, redeemed at ~1 per session |
| Offline check | Guard verifies locally; no per-request call to the issuer |

**Scheme:** Blind RSA-2048 (RFC 9474) for launch — publicly verifiable, so any guard can verify without issuer interaction, and the implementation is simple and audited. VOPRF (RFC 9497) is the privately verifiable alternative and is smaller, but requires guards to hold issuer secret material. Blind RSA is the correct trade here.

**Post-quantum note.** Blind RSA is not quantum-resistant. This is acceptable and is a deliberate, stated exception: forging a token requires a CRQC *at the time of forgery*, and the consequence of forgery is unpaid service, not deanonymisation. Token unlinkability — the privacy property — comes from the blinding, which is information-theoretic. A future CRQC cannot retroactively deanonymise past sessions. Migration path: PQ blind signatures when a standard exists, reserved as credential type `0x02`.

### 6.3 Free tier

Free/unpaid users MUST still present a token, issued by a rate-limited public issuer bound to a proof-of-work or CAPTCHA. If unpaid users skipped credentials entirely, "has no credential" would itself be a distinguishing attribute at the guard.

---

## 7. Handshake

### 7.1 Two-stage design

| Stage | Between | Frequency | Carries credential |
|---|---|---|---|
| **Link handshake** | Client ↔ Guard | Once per session | **Yes** |
| **Circuit handshake** | Client ↔ each hop | Once per hop per circuit | No |

Separating these is what keeps `CREATE`/`EXTEND` inside a single cell, and it means mixes and exits never see a credential — which is correct, since only the guard needs to know the session is paid for.

### 7.2 Link handshake

Runs over the selected transport (§11). Hybrid PQ, mutually fresh, credential-bearing. May span multiple cells; happens once.

```
C → G :  version ‖ suite ‖ caps ‖ C_x25519_pk ‖ C_mlkem_ek ‖ blinded_token
G → C :  version ‖ suite ‖ caps ‖ G_x25519_pk ‖ G_mlkem_ct ‖ auth_tag ‖ token_ack
```

Guard MUST verify the token before performing ML-KEM decapsulation, so that credential-less flooding costs the guard a signature verification rather than a KEM operation.

### 7.3 Circuit handshake — no online signatures

The relay's onion keys (`x25519`, `ml_kem_768`) are bound to its ML-DSA-65 identity **inside the consensus**, which the client has already verified. The handshake therefore does not need an online signature: the relay proves it holds the private halves by producing a correct auth tag. This is the `ntor` pattern extended to a hybrid KEM.

This single decision is worth stating plainly, because it removes the biggest sizing problem in the design: an ML-DSA-65 signature is 3309 B and would force every `CREATED` into three cells and a signing operation into every handshake. With implicit authentication, `CREATED` is one cell and the relay does zero asymmetric signing.

**CREATE / EXTEND payload (frozen), 1225 B:**

```
 offset  size  field
      0     1  msg_type          0x01 CREATE · 0x02 EXTEND
      1     2  protocol_version  0x0300
      3     2  suite_id          0x0001 = ZP3-A
      5     4  capability_bitmap
      9    32  client_x25519_pk  ephemeral
     41  1184  client_mlkem_ek   ephemeral ML-KEM-768 encapsulation key
   1225    55  padding           zeroes to 1280
```

**CREATED / EXTENDED payload (frozen), 1157 B:**

```
 offset  size  field
      0     1  msg_type          0x81 CREATED · 0x82 EXTENDED
      1     2  protocol_version  echoed, MUST match
      3     2  suite_id          echoed, MUST match
      5     4  capability_bitmap granted subset
      9    32  relay_x25519_pk   ephemeral
     41  1088  relay_mlkem_ct    ML-KEM-768 ciphertext
   1129    32  auth_tag          §7.5
   1161   119  padding
```

Both fit one cell. Circuit build for a 4-hop path is 4 RTT and 8 cells total.

### 7.4 Transcript (frozen, byte-exact)

Transcript binding prevents unknown-key-share and parameter substitution. It fails **silently** when two implementations serialise differently, so this is normative to the byte.

```
TH = BLAKE2b-256(
       "zero/v3.0/transcript"            ‖
       u16(protocol_version)             ‖
       u16(suite_id)                     ‖
       u32(caps_requested)               ‖
       u32(caps_granted)                 ‖
       u8(hop_index)                     ‖   // 0 = guard
       lp(relay_fingerprint)             ‖   // from consensus, NOT from the wire
       lp(relay_static_x25519_pk)        ‖   // from consensus
       lp(relay_static_mlkem_ek)         ‖   // from consensus
       lp(client_x25519_pk)              ‖
       lp(relay_x25519_pk)               ‖
       lp(client_mlkem_ek)               ‖
       lp(relay_mlkem_ct)                ‖
       lp(consensus_hash)                    // binds circuit to a network view
     )

lp(x) = u16(len(x)) ‖ x
```

Every field length-prefixed. No field optional. No field reorderable.

Binding `consensus_hash` means a relay operating under a different consensus view cannot complete the handshake — equivocation becomes a handshake failure rather than a silent success.

Relay keys come from the **consensus**, never from the handshake message. A client that reads the relay's key from the wire and then "verifies" against it has verified nothing.

### 7.5 Key schedule (frozen)

```
SS_ec  = X25519(client_eph_sk, relay_eph_pk) ‖ X25519(client_eph_sk, relay_static_pk)
SS_pq  = ML-KEM-768 shared secret
IKM    = SS_ec ‖ SS_pq
MS     = HKDF-Extract(salt = TH, IKM = IKM)

auth_tag = HKDF-Expand(MS, INFO("auth"), 32)

K_x    = HKDF-Expand(MS, INFO(label), len)
INFO(label) = "zero/v3.0/" ‖ label ‖ 0x00 ‖ u8(hop_index) ‖ u16(epoch) ‖ TH
```

The double X25519 (ephemeral×ephemeral and ephemeral×static) is what provides implicit authentication: only the relay holding the static private key can compute `SS_ec`, so a correct `auth_tag` proves identity without a signature.

| Label | Len | Purpose |
|---|---|---|
| `auth` | 32 | Handshake confirmation tag |
| `fwd` | 32 | Adiantum key, forward, this hop |
| `bwd` | 32 | ChaCha20 key, backward, this hop |
| `hdr` | 32 | Routing-header MAC key, this hop |
| `replay` | 32 | Replay window keying |
| `keepalive` | 32 | Keepalive authentication |
| `e2e` | 32 | XChaCha20-Poly1305, exit hop only |
| `pad` | 32 | Padding-cell generation |
| `loop` | 32 | Loop-cell authentication, L3 |
| `ratchet` | 32 | Input to next epoch (§9.6) |

`hop_index`, `epoch` and `TH` appear in every `info`, so no two keys anywhere in the system can collide.

### 7.6 Fail-closed

Any failure — unknown suite, unknown version, auth tag mismatch, decapsulation failure, relay absent from consensus, consensus expired, node revoked, credential invalid — results in teardown, zeroization, and an error to the caller. There is no fallback path and no partial state.

### 7.7 DoS defence — RETRY

Under load a relay MUST be able to reply with a stateless cookie before doing any asymmetric work:

```
cookie = BLAKE2b-128(K_cookie ‖ src_ip ‖ src_port ‖ u32(time_slot))
```

`K_cookie` is relay-local, rotated every 5 min. The client echoes it. The relay verifies **before** KEM decapsulation and keeps no per-client state. Current and previous time slots accepted.

---

## 8. Cell format

### 8.1 Geometry (frozen)

```
+---------------------------+
| IP header       20 / 40   |
| UDP header           8    |
+---------------------------+
| Transport header    16    |  cleartext, MAC-protected
| Routing header      24    |  CID · sequence · epoch
| Payload           1280    |  onion-encrypted, length-invariant
+---------------------------+
  wire total: 1348 B (IPv4) · 1368 B (IPv6)
```

**This replaces the current 1600 B Sphinx cell.** A 1600 B cell plus UDP and IPv4 headers is 1628 B, which exceeds a 1500 B path MTU and fragments *every packet in the network*. IP fragmentation on a UDP overlay causes loss amplification, MTU black holes, and a distinctive wire signature. 1320 B is chosen so that the wire cell stays under 1500 B with IPv6 headers and common tunnel overhead.

### 8.2 Transport header (frozen)

```
 offset  size  field
      0     1  version         0x30
      1     1  packet_type     §8.4
      2     2  flags           bit0 fragment · bit1 cover · bit2 loop
                               bits 3-15 MUST be zero on send, checked on receive
      4     4  reserved        MUST be zero on send, IGNORED on receive
      8     8  header_mac      BLAKE2b-64 keyed with K_hdr over bytes 0..7 ‖ routing header
```

`reserved` is *ignore-on-receive* rather than *check-on-receive* deliberately: check-on-receive is how TLS ossified for a decade. Ignore-on-receive keeps the field usable in v3.x.

### 8.3 Routing header (frozen)

```
 offset  size  field
      0     8  cid        link-local circuit identifier
      8     8  sequence   per-direction, per-epoch, monotonic
     16     2  epoch
     18     6  reserved   zero on send, ignored on receive
```

The CID is **cleartext**. This is a stated trade: a relay must find circuit state before it can decrypt, and trial decryption across a circuit table is not viable at line rate. Because the CID is remapped at every hop it permits link-local circuit counting but no cross-link correlation. §12.1 addresses the on-link consequence.

CIDs MUST be CSPRNG-drawn, unique per link, never reused after teardown.

### 8.4 Packet types (frozen)

| Type | Name | Notes |
|---|---|---|
| `0x01` | `CREATE` | Hop-1 circuit handshake |
| `0x02` | `EXTEND` | Handshake to hop n, inside existing layers |
| `0x03` | `DATA` | Application traffic |
| `0x04` | `KEEPALIVE` | Carries `(period, consensus_hash)` — §2.5 |
| `0x05` | `DESTROY` | Teardown |
| `0x06` | `PADDING` | Cover cell, wire-identical to DATA |
| `0x07` | `LOOP` | L3 loop cell — §12.4 |
| `0x08` | `RETRY` | Stateless DoS cookie |
| `0x09` | `KEY_UPDATE` | Epoch rollover |
| `0x0A` | `KEY_UPDATE_ACK` | |
| `0x0B` | `CONSENSUS_REQ` | In-network directory fetch |
| `0x0C` | `CONSENSUS_RESP` | Fragmented per §8.5 |
| `0x0D` | `INTRO` | Hidden service introduce |
| `0x0E` | `RENDEZVOUS` | Hidden service rendezvous |
| `0x0F` | `RECEIPT` | Signed bandwidth receipt — §16.4 |
| `0x10–0x7F` | reserved | Future v3.x |
| `0x80–0xFF` | reserved | Response variants |

### 8.5 Fragmentation (frozen, universal)

```
 offset  size  field
      0     4  frag_id
      4     2  frag_index
      6     2  frag_count
      8     4  total_len
```

Applies to **all** packet types. Fragments MUST be padded to full cell size including the last. Receivers MUST bound reassembly (16 cells per `frag_id`, 5 s expiry). Relays forward fragments as ordinary cells and hold no reassembly state.

Universal rather than per-type fragmentation matters: if only handshakes fragmented, multi-cell bursts would be a reliable circuit-setup fingerprint for a DPI classifier.

---

## 9. Data plane

### 9.1 Forward onion layering (normative)

Client holds one Adiantum key per hop, `K_fwd[0..h-1]`. Layers applied innermost-first:

```
P     = redundancy_header ‖ ip_packet ‖ zero_padding     (1280 B)
C_h-1 = Adiantum-Enc(K_fwd[h-1], T(h-1), P)              exit's layer, applied first
…
C_0   = Adiantum-Enc(K_fwd[0],   T(0),   C_1)            guard's layer, applied last
```

Each relay at hop `i` performs **exactly**:

```
1  verify transport header MAC
2  lookup circuit by CID_in
3  check and update replay window
4  C_{i+1} = Adiantum-Dec(K_fwd[i], T(i), C_i)
5  rewrite routing header, CID_in → CID_out
6  forward
```

Step 4 is not optional. Testable consequences:

- The payload bytes on link `i` and link `i+1` MUST differ in essentially every position. If a packet capture shows identical payload bytes on two links of the same circuit, onion routing is not implemented, whatever else is correct.
- Only the exit ever produces the inner payload.
- Payload length is invariant across all hops.

### 9.2 Adiantum tweak (frozen)

```
T(i) = u8(direction) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence)
       direction: 0x00 forward · 0x01 backward
```

All fields (epoch, sequence) are big-endian, per the global convention in spec/wire.md §0 ("all multi-byte integers are big-endian, no exceptions"). This applies identically to §9.3's backward nonce N(i), which reuses the same field encoding.

Without a per-packet tweak, identical plaintext under the same key yields identical ciphertext — cover cells become recognisable, repeated payloads linkable, replays indistinguishable at the cipher layer. The tweak MUST NOT repeat for a given key.

### 9.3 Backward onion (frozen)

```
inner = XChaCha20-Poly1305-Enc(K_e2e, nonce192, ip_packet ‖ redundancy)
L_h-1 = ChaCha20(K_bwd[h-1], N(h-1)) ⊕ inner
…
L_0   = ChaCha20(K_bwd[0],   N(0))   ⊕ L_1

N(i)  = u8(0x01) ‖ u8(hop_index) ‖ u16(epoch) ‖ u64(sequence)     // 96-bit
```

Intermediate return layers are malleable by design; the exit AEAD is the integrity boundary. Client removes all `h` layers, then verifies the AEAD.

**Nonce safety (normative — this is where stream ciphers kill protocols):**

- `sequence` MUST NOT wrap within an epoch.
- A circuit MUST rekey before `sequence` reaches 2³² in either direction.
- A circuit that cannot rekey MUST be destroyed, never continued.
- `epoch` MUST increment on every rekey and MUST NOT reset.
- The exit's XChaCha20 nonce MUST be 192 CSPRNG bits carried in the cell.

### 9.4 Forward integrity — redundancy header (frozen)

Adiantum provides no authentication. The wide-block property detects tampering only if the endpoint verifies structure.

```
 offset  size  field
      0     2  inner_len      length of the IP packet
      2     2  flags          bit0 cover · bit1 loop · bit2 segment-continues
      4     4  segment_id     §10.3
      8     8  check          BLAKE2b-64(K_fwd[h-1] ‖ T ‖ inner_len ‖ ip_packet)
     16     n  ip_packet
   16+n     m  padding        MUST be all zeroes
```

Exit MUST verify in order: `inner_len` in bounds → `check` matches → padding all zeroes. Any failure → **silent discard**. No ICMP, no error cell, no timing difference.

Because any modification randomises all 1280 bytes, both `check` and the zero padding fail with probability indistinguishable from 1. This is what makes tagging attacks unprofitable.

### 9.5 Replay windows

Per direction, per hop, independent sliding window:

- Let `H` be the highest accepted sequence.
- `seq > H` → accept, set `H := seq`.
- `H − W < seq ≤ H` and unseen in bitmap → accept, mark seen.
- Otherwise reject silently.

`W` from consensus (`replay_window`, default 8192). Windows are bounded, per-circuit, and destroyed with the circuit.

The current implementation's 65 536-entry `HashSet<[u8;24]>` plus `VecDeque` at ~4 MB per window does not scale to a community network — a relay carrying 10 000 circuits would need 40 GB. A 8192-bit bitmap is 1 KB per direction per circuit: **20 MB for 10 000 circuits**. Replace the set with a bitmap.

### 9.6 Rekey ratchet

```
MS_{e+1} = HKDF-Extract(salt = TH ‖ u16(e+1),
                        IKM  = HKDF-Expand(MS_e, INFO("ratchet"), 32))
```

INFO("ratchet")'s epoch field is e+1 — the epoch of the master secret being derived — matching the outer HKDF-Extract's salt (TH ‖ u16(e+1)). This is consistent with every other epoch-tagged key derivation in §6, which tags each derived key with its own epoch, never the epoch it supersedes: MS_e (the input, correctly still tagged with the current epoch e) feeds into HKDF-Expand, but what that expansion produces is precursor material for MS_{e+1}, and the domain separator should describe what's being derived toward, not what's being derived from.

Triggers: `rekey_interval_s` elapsed (SHOULD, default 600), 2²⁰ packets (SHOULD), 2³² packets (MUST), admin request, suspected compromise. Signalled by `KEY_UPDATE` / `KEY_UPDATE_ACK`. Old-epoch keys zeroized within one RTT of the switch.

The ratchet is forward-secret within a circuit but does not re-run the KEM. Full PQ forward secrecy comes from **circuit rotation** — a fresh hybrid handshake — at `circuit_max_lifetime_s` (default 3600). Adding a fresh ML-KEM encapsulation into the ratchet is a clean v3.1 upgrade that this structure already accommodates.

### 9.7 Cryptographic invariants

1. Never reuse a key across labels, hops, directions, or epochs.
2. Never reuse a `(key, nonce)` or `(key, tweak)` pair.
3. Never reuse a CID on a link.
4. Never authenticate with an encryption key or encrypt with an identity key.
5. Never expose `MS` outside HKDF-Expand.
6. Never downgrade silently.
7. Never let a cryptographic failure produce an observable response.

---

## 10. MTU and segmentation

### 10.1 Inner MTU

```
payload 1280 − redundancy header 16 = 1264
inner MTU: 1220 B
```

1220 clears the 1200 B floor that QUIC requires, so **HTTP/3 works through the tunnel**. At the current 900 B design MTU it does not, and a large share of modern web traffic silently breaks or falls back.

### 10.2 Client → internet

- TUN MTU 1220.
- Clamp TCP MSS on outbound SYN/SYN-ACK to 1180 (IPv4) / 1160 (IPv6).
- Non-TCP with DF set exceeding inner MTU → return ICMP "Fragmentation Needed" / ICMPv6 "Packet Too Big" to the local application with next-hop MTU 1220.

### 10.3 Internet → client

The exit MUST implement all three, in this order of preference:

1. **TCP** — clamp MSS on the SYN/SYN-ACK sent toward the destination so returning segments already fit. Covers the large majority of traffic.
2. **Non-TCP with DF** — perform PMTUD toward the destination, return ICMP Packet Too Big with MTU 1220, cache per-destination PMTU.
3. **Still oversized** (fragmented UDP, ICMP payloads, destinations that black-hole ICMP) — apply **inner segmentation** using `segment_id` and `flags` in the redundancy header. Client reassembles, bounded at 8 segments / 5 s, incomplete sets discarded silently.

This direction being unspecified is what produced the MTU truncation defect already seen in the Windows client. Silent truncation, hung connections, and ad-hoc IP fragmentation are the three failure modes; all three are cheap to prevent here and expensive to diagnose in production.

### 10.4 Overhead

| Case | Efficiency |
|---|---|
| Full 1220 B payload | 90.5 % |
| 64 B payload (bare TCP ACK) | 4.7 % |

The second row is the real cost of constant geometry and is why the padding ladder (§12.2) is sized in **cells per second**, not bits per second.

---

## 11. Transport adaptation layer

*This closes v2.2 §9.8, and formalises the raw / obfs4-lite / TLS transports already in the codebase.*

### 11.1 Interface contract (frozen)

The transport layer has exactly one obligation: move a 1320 B cell between two peers. It never sees plaintext, never parses the routing header, and never affects key derivation.

```rust
trait ZeroTransport {
    fn id(&self) -> TransportId;
    fn connect(&self, ep: &Endpoint, params: &TransportParams) -> Result<Conn>;
    fn listen(&self, bind: SocketAddr, params: &TransportParams) -> Result<Listener>;
    fn send_cell(&self, c: &Conn, cell: &[u8; 1320]) -> Result<()>;
    fn recv_cell(&self, c: &Conn) -> Result<[u8; 1320]>;
    fn wire_overhead(&self) -> usize;
    fn is_reliable(&self) -> bool;      // true ⇒ head-of-line blocking applies
}
```

**Scope rule (normative): transport selection applies to hop 1 only** — the client↔guard link. Inter-relay links MUST use `RAW_UDP`. Obfuscation exists to defeat a censor watching the client's access network; a censor is not watching relay-to-relay links, and running TCP-based transports between relays would introduce head-of-line blocking across every circuit sharing the link.

### 11.2 Registered transports (frozen IDs)

| ID | Name | Wire | Port | Purpose | Overhead |
|---|---|---|---|---|---|
| `0x01` | `RAW_UDP` | UDP datagram, cell verbatim | 9001+ | Default; lowest latency | 0 |
| `0x02` | `OBFS` | obfs4-style: handshake with node-published key, polymorphic framing, random padding, no fixed header bytes | any | Defeats signature-based DPI | 8–64 B/cell |
| `0x03` | `TLS13` | Real TLS 1.3 over TCP, valid cert, cells in application records | 443 | Indistinguishable from HTTPS to a passive classifier | ~29 B/record + TCP |
| `0x04` | `QUIC` | QUIC datagram extension over UDP/443 | 443 | HTTP/3-shaped; UDP semantics preserved | ~25 B/packet |
| `0x05–0x0F` | reserved | | | Future: DTLS/WebRTC, DNS, domain fronting | |

Every relay MUST support `RAW_UDP`. Guards SHOULD support at least one of `OBFS`, `TLS13`, `QUIC`. Support is advertised per-endpoint in the descriptor (§3.2) and selected by the client.

### 11.3 Selection policy

```
default            → RAW_UDP
UDP blocked        → QUIC (443) → TLS13 (443)
DPI suspected      → OBFS
censored region    → bridge + OBFS or TLS13
user override      → honoured
```

Clients MUST persist the last working transport per guard and retry it first. Transport probing MUST be sequential with jitter, never parallel — parallel probing produces a burst signature that identifies the client as running a censorship-circumvention tool.

### 11.4 Bridges (unlisted guards)

The consensus is public by design, so every listed relay IP is enumerable and blockable. Bridges answer this.

| Property | Rule |
|---|---|
| Listing | Bridges MUST NOT appear in the public consensus |
| Authorisation | DirAuth-signed bridge record, verifiable offline by the client |
| Distribution | Out-of-band: email autoresponder, per-user quota from a bridge pool, QR from a trusted contact, moderated social distribution |
| Enumeration defence | Each requester receives a deterministic subset keyed by a per-requester identifier, so an enumerating adversary learns only its own slice |
| Transport | Bridges SHOULD default to `OBFS` or `TLS13` |
| Role | Bridge acts as a guard; the rest of the path is normal |

Without bridges, a national firewall blocks the entire network in an afternoon by null-routing the published relay list. This is the single most important censorship-resistance component, and it is architectural, not optional.

### 11.5 Transport does not change the cell

A transport MAY add framing, padding, or its own handshake. It MUST NOT alter the 1320 B cell, MUST NOT reorder cells within a connection beyond what the underlying medium does, and MUST NOT expose cell boundaries in a way that reveals cell count when the transport is stream-based (TLS13 MUST pack cells into records of constant size).

---

## 12. Privacy profiles

*This closes v2.2 §11.3 and implements your three-level requirement.*

### 12.1 The design problem, and the solution

Multiple privacy levels normally fragment the anonymity set: if L3 users behave differently on the wire from L2 users, then being an L3 user is itself an identifying attribute, and the users who most need protection become the most identifiable.

**Constant-rate link padding dissolves this problem across all three profiles.** When the client↔guard link transmits at a fixed cell rate regardless of demand, every slot carries either a real cell or a padding cell. L3's loop and dummy traffic occupies slots that would otherwise have carried padding. The observable link behaviour is *identical*. L3 simply uses the slots productively instead of wasting them.

All three profiles therefore run **identical link padding at the same rate ladder**. The consequence is that the profiles differ only in what happens **inside** the encrypted layers, which no on-path observer can see, plus path length — which is visible only to the guard, and only during circuit construction as a count of EXTEND cells.

Since the guard can already bucket users by hop count, no second signal is given away for free: skipping padding on the faster profiles would have made those users identifiable by traffic shape *as well as* hop count.

### 12.2 Profiles (frozen semantics, versioned parameters)

**Every profile is multi-hop and onion-routed.** The 1-hop mode present in earlier drafts is removed: a single relay that sees both the client IP and the destination deanonymises the user with no collusion required, which is unacceptable when relays are run by unvetted community operators.

| | **L1 — Fast** | **L2 — Standard** | **L3 — Maximum** |
|---|---|---|---|
| Hops | 2 | 3 | 4 |
| Path | Guard → Exit | Guard → Mix → Exit | Guard → Mix → Mix → Exit |
| Link padding | Constant-rate | Constant-rate | Constant-rate |
| Loop cells | No | No | **Yes, user-configurable** |
| Dummy cells | Fills padding slots | Fills padding slots | Fills padding slots |
| Mix delay | No | No | Optional, bounded |
| Onion layers | 2 | 3 | 4 |
| Bandwidth overhead | padding rate | padding rate (same) | padding rate (same) |
| Latency | +2 hops | +3 hops | +4 hops (+delay if enabled) |
| Default | | **Yes** | |
| Honest label | **Onion routing.** The guard directly knows the exit — collusion is a lookup. | **Onion routing.** Guard and exit must actively correlate timing and volume to link you. | **Onion routing + active traffic-analysis defence.** |

**Why 2 hops and 3 hops are meaningfully different.** Guard+exit collusion defeats both — the middle relay does not prevent end-to-end correlation. What changes is what collusion *costs*:

- **L1 (2 hops):** the guard's next hop *is* the exit. The guard already knows "this client is talking to exit X." Linking the two is a table lookup requiring no traffic analysis at all.
- **L2 (3 hops):** the guard knows only the mix; the exit knows only the mix. To link them, guard and exit must run a statistical timing-and-volume correlation — an active attack that link padding degrades and that produces false positives at scale.

**L2 is the default.** This is deliberate and also protects network economics: mixes are paid on relayed bytes (§16.5), and L1 traffic never touches a mix. If the fastest profile were the default, mix operators would earn progressively less, leave, and remove the middle capacity that L2 and L3 depend on.

**Hop presets:**

| Preset | Profile | Hops | Guidance |
|---|---|---|---|
| `l1-2hop` | L1 | 2 | Guard + Exit. Fastest. Guard directly observes the exit. |
| `l2-3hop` | L2 | 3 | **Default.** Guard + Mix + Exit. |
| `l3-4hop` | L3 | 4 | Guard + Mix + Mix + Exit, plus loops and dummies. |

Path length is **fixed per profile**. Earlier drafts allowed a configurable 2–4 hop range within a profile; that is removed, because a configurable range multiplies the number of distinguishable behaviour classes without adding a security property that the profile itself does not already provide.

### 12.3 Link padding (normative)

Padding is applied to the **link**, not the circuit.

Reason: the CID is cleartext, so an on-link observer can separate a link's traffic into individual circuits. Per-circuit constant rate would make each circuit its own constant-rate stream with its own start and stop times — which makes a separable stream *more* identifiable, not less. Link-level shaping presents one aggregate; circuit boundaries inside it are not rate-observable.

```
                 per-circuit padding          link-level padding (v3.0)
observer sees:   N separable streams          1 aggregate stream
circuit start:   visible as new stream        invisible
circuit idle:    visible as that stream       invisible
```

Rules:

1. Each shaped link MUST transmit at a constant cell rate from the ladder while active.
2. Every slot MUST carry a real cell if queued, otherwise `PADDING`.
3. `PADDING` cells MUST be wire-identical to `DATA`: same size, same header structure, same encryption path, valid sequence numbers.
4. Rate MUST NOT track instantaneous demand. Changes occur only at ladder steps and at most once per 60 s.
5. **Additive** cover (real + dummy) MUST NOT be used — it leaks volume directly: `observed − constant = real`.

**Rate ladder** (versioned):

| Step | Cells/s | ≈ Throughput | ≈ Idle cost, each direction |
|---|---|---|---|
| 0 | 50 | 0.5 Mbit/s | 240 MB/h |
| 1 | 200 | 2 Mbit/s | 970 MB/h |
| 2 | 800 | 8 Mbit/s | 3.9 GB/h |
| 3 | 3200 | 32 Mbit/s | 15.5 GB/h |

> **As built (ADR 0055).** The costs above were given 30 times too low before 25 December 2026. The ladder is not used. By
> default the link has padding at 50 cells/s at levels 1 and 2, which fills silence but does not hide bursts. At level 3, and
> everywhere with `steady_rate`, the rule is met in full, in both directions, and up to the exit instead of only the guard.

Idle cost is real and MUST be surfaced in the UI. Mobile and metered users SHOULD default to step 0 or disable padding, and the client MUST tell them what that costs in privacy terms rather than silently choosing for them.

### 12.4 Loop cells (L3)

A loop cell is a `LOOP` packet the client sends to itself: it traverses the full circuit to the exit, which turns it around, and returns. Authenticated with `K_loop`.

| Property | Value |
|---|---|
| Rate | `loop_rate_l3`, default 4/min, range 0–60 |
| Timing | Exponential inter-arrival (memoryless) |
| Cost | **Zero additional bandwidth** — occupies padding slots |
| Exit behaviour | Turn around; never injected to TUN; never forwarded to the internet |

What loops actually buy:

1. **Active-attack detection.** A relay dropping or delaying traffic to correlate flows also drops or delays loops. Missing loops are direct evidence of interference on that circuit.
2. **Tagging detection.** A tagged loop fails its own authentication at the client, revealing the tampering hop range.
3. **Bidirectional realism.** Return-path traffic exists even when the user is idle, so idle periods are not visible as one-directional padding.
4. **Free.** Under constant-rate padding, loops consume slots that would have carried dummies.

Loops are the highest value-per-cost mechanism in the whole traffic-analysis section, which is why L3 is defined around them rather than around mix delay.

### 12.5 Mix delay — off by default, and why

> **As built (ADRs 0051, 0053).** A relay installed as a mix delays every cell, in both directions, by an
> exponentially distributed time with a mean of 20 ms and a cap of 200 ms. The reasoning below still holds: with
> stable circuit identifiers the delay blurs timing and does not hide which circuit a cell belongs to. It is
> one more obstacle for a correlation attack, not mixnet anonymity, and must not be described as such.

`mix_delay_max_ms` defaults to **0**.

Loopix-grade mixing derives anonymity from three properties together: single-use bitwise-unlinkable packets, independent per-hop exponential delays, and batching across *many different senders* at each mix. This architecture has persistent circuits with stable link-local CIDs, which gives only the second property. Delaying packets inside a stable circuit reorders one user's own traffic; it does not mix that user's packets with anyone else's. An observer of a mix's input and output links sees N stable circuits in and N stable circuits out, and per-packet jitter does not disturb that mapping.

The result of enabling it by default would be mixnet latency with onion-routing anonymity.

If enabled, delay MUST be bounded and the bound stated:

```
delay ~ Exponential(λ), resampled until delay < L
L = mix_delay_max_ms   (default 0, max 500)
max_reorder_delay = L × hop_count      → sizes the replay window
```

An unbounded exponential has unbounded support, so no finite replay window would be sufficient. Accepting truncation openly makes the window derivable; claiming an untruncated distribution while implementing resampling delivers truncation anyway, with the bias undocumented.

**Genuine mixnet properties are a v4 change**, not a parameter: they require per-packet Sphinx with no persistent circuits and cross-sender batching. That is a different data plane.

### 12.6 Profile switching

Changing profile MUST tear down all circuits and build new ones. A circuit MUST NOT change profile mid-life — the transition would be visible as a rate or path-length discontinuity on an existing CID.

### 12.7 What each profile does and does not defend against

| Adversary | L1 (2 hop) | L2 (3 hop) | L3 (4 hop) |
|---|---|---|---|
| Local network / café Wi-Fi | ✅ | ✅ | ✅ |
| ISP metadata collection | ✅ | ✅ | ✅ |
| DPI protocol identification | ✅ (with OBFS/TLS13) | ✅ | ✅ |
| Single malicious relay | ✅ | ✅ | ✅ |
| Malicious guard alone | ✅ | ✅ | ✅ |
| Malicious exit alone | ✅ | ✅ | ✅ |
| Colluding guard + exit | ❌ trivial — guard sees the exit directly | ❌ requires active correlation | ❌ requires active correlation (diversity rules reduce probability) |
| Destination learning client IP | ✅ | ✅ | ✅ |
| Active dropping / delay correlation | ❌ | ❌ | ✅ detected via loops |
| Tagging attack | ✅ (wide-block + redundancy) | ✅ | ✅ + detected |
| Volume / timing correlation at one link | ✅ (padding) | ✅ | ✅ |
| Global passive adversary | ❌ | ❌ | ❌ |
| Operator of every relay on the path | ❌ | ❌ | ❌ (diversity rules make this unlikely, not impossible) |

The guard+exit row is the honest difference between L1 and L2: both fail, but L1 fails to a lookup while L2 fails only to a statistical attack that padding degrades.

The last two rows are honest limits, not oversights. No software achieves them.

---

## 13. Hidden services (.zero) — now frozen

The v2.2 document deferred this. That was correct when nothing existed; it is wrong now, because a working implementation exists (intro circuits, rendezvous, vanguards, descriptor v3). Freezing what you have is cheaper and safer than redesigning it.

**Correction (ADR 0036, 2026-09-20):** this section's wire format, descriptor schema, and connection flow (§13.1–13.5) are frozen and unchanged by this correction. What is **not** independent of the classical/Sphinx data plane, contrary to any reading of "frozen" as "self-contained": `src/hs_relay.rs` unconditionally calls `sphinx::derive_relay_reply_key` (`hs_relay.rs:309`) and `sphinx::compute_reply_mac` (`hs_relay.rs:320`) — two helper functions that currently live in `src/sphinx.rs`. This has nothing to do with the Sphinx *packet format* (hidden services do not use `SphinxPacket`, and never consult `require_v3`); it is a reply-MAC construction that happens to be implemented in the same file as the classical data plane, for historical reasons, not structural ones. Practical consequence: `src/sphinx.rs` cannot be deleted while `hs_relay.rs` depends on these two functions, regardless of any decision about the classical (`require_v3=false`) data plane's fate. ADR 0036 (Proposed) records a relocation-only fix — moving these two functions out of `sphinx.rs`, not redesigning hidden services or making them "V3-native." Hidden services also depend throughout on `crypto.rs`'s classical session/onion family (`SessionKeys`, `onion_encrypt`/`onion_decrypt`, `client_session`, `hybrid_derive_keys`) — a separate, larger dependency ADR 0036 does not address.

**Update (ADR 0039, 2026-09-26):** the transport is now moving to V3. ADR 0039 keeps §13.1–13.5 (address, descriptor, PoW, vanguard topology, DoS defences) frozen and unchanged, and replaces only the data plane: introduction and rendezvous ride ordinary telescoped V3 circuits (ADR 0028), the INTRO/RENDEZVOUS control messages travel as V3 DATA cells tagged by exit-layer redundancy-header flags (`spec/wire.md` §5.11–5.12), and the rendezvous point splices two V3 circuits carrying end-to-end-sealed ciphertext it never opens. The frozen introduce/rendezvous key agreement is reused verbatim. When that migration lands in the daemon (progress P4-2/P4-4/P4-7), the `sphinx.rs`/`crypto.rs` classical dependencies described above are removed with the classical plane (progress P3, P4-6).

### 13.1 Address format (frozen)

```
addr = base32( version(1) ‖ ml_dsa_65_pk_hash(32) ‖ ed25519_pk(32) ‖ checksum(2) ) ‖ ".zero"
checksum = BLAKE2b-16("zero-hs-addr-v3" ‖ version ‖ pk_hash ‖ ed25519_pk)
```

Self-authenticating: the address *is* the key material. No certificate authority, no hijack without the private key. The ML-DSA-65 public key is stored in the descriptor and hashed into the address (the full 1952 B key is too large to encode in a hostname).

### 13.2 Descriptor (frozen)

Builds on the existing v3 descriptor. Changes: ML-DSA-65 signature added alongside Ed25519, and blinding derived from consensus `shared_random`.

| Field | Value |
|---|---|
| Blinded key | `blind(master_pk, time_period ‖ shared_random)` |
| Time period | 24 h |
| Nonce | 16 B CSPRNG, fresh per seal |
| Sequence | u64 monotonic; replay cache rejects equal-or-lower |
| Freshness | 7200 s |
| DHT lifetime | 14 400 s |
| Encryption | XChaCha20-Poly1305 under a key derived from the blinded identity |
| Signatures | ML-DSA-65 **and** Ed25519 |
| HSDir placement | `BLAKE2b-256(blinded_pk ‖ shared_random ‖ replica_index)`, `REPLICATION_K = 16` |

Deriving blinding and HSDir placement from `shared_random` (§4.4) is what stops a relay from grinding its identity to become the HSDir for a targeted service.

HSDirs store encrypted descriptors and cannot learn the service identity, its introduction points, or its metadata.

### 13.3 Connection flow (frozen)

```
1  service publishes descriptor to 16 HSDirs under blinded key
2  service maintains 3 intro circuits behind vanguards
3  client resolves .zero → blinded key → HSDir lookup → descriptor
4  client verifies both signatures, picks a rendezvous point
5  client → INTRODUCE1 via intro point (encrypted to service X25519 + ML-KEM)
6  intro point → INTRODUCE2 to service (rate-limited)
7  service builds circuit to RP → RENDEZVOUS1 with cookie
8  RP matches cookies, splices circuits → RENDEZVOUS2
9  end-to-end tunnel; both sides at full path length
```

### 13.4 Vanguards (frozen)

| Layer | Count | Rotation | Min reputation |
|---|---|---|---|
| L2 | 4 | 1–3 days | 25 |
| L3 | 8 | 1–7 days | 25 |

Topology: `Service → Guard → L2-vanguard → L3-vanguard → Intro/RP`. Cross-layer deduplication enforced. Vanguards defend against the guard-discovery attack, where an adversary forces repeated circuit construction to statistically identify the service's guard.

### 13.5 Intro point DoS defence

Introduction points are the pressure point that has caused the most operational pain in comparable networks.

| Defence | Setting |
|---|---|
| Rate limit per intro circuit | 5 INTRODUCE2/min (existing) |
| Client proof-of-work | Required when the intro point signals congestion; difficulty in the descriptor, client-solved, verified at the intro point |
| Credential requirement | Optional per-service: service publishes an issuer key, only credential-holders can introduce |
| Intro circuit rotation | On sustained overload |

Proof-of-work at the intro point is the difference between a service that survives a botnet and one that does not.

---

## 14. .zero namespace and DHT

### 14.1 Keeping what exists

The Kademlia DHT with self-certified Ed25519 records, first-come ownership, and the two-step name→pubkey→descriptor lookup is sound and is retained. Additions:

| Change | Reason |
|---|---|
| Records signed with **ML-DSA-65 + Ed25519** | Name ownership is long-lived; a CRQC forging a name record hijacks a service permanently |
| DHT node ID = `BLAKE2b-256(ml_dsa_65_pk)` | Consistent with fingerprints elsewhere |
| Node ID MUST be consensus-listed | Prevents DHT-only Sybils that never carry traffic |
| `REPLICATION_K = 16`, `K = 8`, `α = 3` | Unchanged |
| Renewal | Records expire; ownership persists only while renewed. Prevents permanent squatting on abandoned names |

### 14.2 DNS resolution path

```
*.zero          → DHT two-step lookup, never leaves the tunnel
everything else → DoH over the circuit to a pinned resolver
```

The DoH proxy MUST NOT be reachable when no circuit is up. DNS leaking outside the tunnel is the single most common practical deanonymisation of VPN users, and the kill switch MUST cover it explicitly.

---

## 15. Observability — health and transfer only

Per your constraint. Nothing else is collected, and the schema is closed rather than open-ended.

### 15.1 Permitted metrics (frozen schema)

```jsonc
{
  "fingerprint": "b2:…",
  "period": 918342,
  "health": {
    "uptime_s": 864000,
    "version": "3.0.0",
    "consensus_period": 918342,
    "consensus_hash": "b2:…",
    "cpu_pct": 34.1,
    "mem_used_mb": 412,
    "disk_free_gb": 88,
    "clock_skew_ms": 12,
    "reachable_v4": true,
    "reachable_v6": true
  },
  "transfer": {
    "bytes_relayed_total": 918273645,      // aggregate, all circuits, this epoch
    "cells_forwarded": 693849,
    "cells_dropped": 121,
    "circuits_served": 4021,
    "capacity_measured_mbps": 412
  },
  "signatures": [ {"alg":"ml-dsa-65",…}, {"alg":"ed25519",…} ]
}
```

### 15.2 Prohibited — MUST NEVER be collected, logged, or exported

Client IP addresses in any form, including hashed, truncated, or bucketed. Destination addresses or ports. Payload bytes. Circuit IDs. Session keys or any derived key. Per-packet or per-circuit timestamps. Credential tokens or token-derived values. Per-circuit byte counts. Anything joinable across two relays to reconstruct a path.

### 15.3 Rules

- Aggregation window ≥ 300 s before any export.
- Guards MUST NOT export per-circuit or per-client anything. Guard transfer metrics are **capacity measurements only**, not usage counts.
- Retention ≤ 30 days.
- Health endpoints MUST NOT expose per-peer detail.
- Relays MUST support running with telemetry fully disabled and MUST still be payable (payout falls back to DirAuth-measured capacity).
- DirAuth-side aggregation MUST add calibrated noise to published per-relay transfer figures before public display.

The tension to keep in view: the reward system needs enough measurement to be fair, and every increment of measurement is metadata. §16.4 resolves this by measuring at the coarsest granularity that still supports payout.

---

> **Partly retired (ADR 0017, superseded by B′ / ADR 0027).** The proof-of-relay and payout mechanics formerly in §16.4–16.5 are historical; settlement is now B′ (ADR 0027). The signed bandwidth `RECEIPT` (`spec/wire.md` §16.4 wire type `0x0F`) remains reserved but unimplemented.

## 16. Economic layer — community nodes and 50 % revenue share

### 16.1 Hard boundary (frozen)

> **The economic layer MUST NEVER participate in packet forwarding.**

No handshake, circuit build, forwarding, padding, hidden service operation, replay check, or teardown may require settlement, chain interaction, or issuer availability. If every economic component is offline, the network keeps carrying traffic; only payouts pause.

### 16.2 Revenue model

```
Gross revenue           subscriptions + enterprise + AI gateway
      −  Infrastructure  DirAuths · issuer · directory hosting · dev · support
      =  Net revenue
      ×  50 %            →  Operator Pool
      ×  50 %            →  Protocol treasury (development, audits, abuse fund, reserve)
```

Infrastructure cost MUST be published per period, itemised. A revenue-share promise where the deductible costs are opaque is not a promise. Publishing the deduction is what makes 50 % verifiable rather than rhetorical.

### 16.3 Stake tiers

| Role | Minimum stake | Lock | Slashable for |
|---|---|---|---|
| Mix | 1× base | 30 days | Proven equivocation, forged receipts, invalid descriptors |
| Guard | 3× base | 60 days | Same |
| Exit | 5× base | 90 days | Same |
| Bridge | 1× base | 30 days | Same |

Stake is **sublinear** in path weighting (§4.2). Slashing applies **only** to offences that are cryptographically provable to a third party: signed equivocation, forged receipts, invalid signed descriptors. Dropping, delaying, and correlating traffic are the misbehaviours that matter most, and none is distinguishable from congestion — so they are handled by **reputation and de-weighting**, not slashing. Claiming slashing for "malicious routing" would be unenforceable.

### 16.4 Proof-of-relay

Self-reported bandwidth is a faucet: two colluding relays manufacture traffic and mint rewards indefinitely. No scheme fully solves this. Four layers make it uneconomic:

**1 — Bilateral receipts.** Each relay obtains a signed `RECEIPT` from its next hop confirming cells received per epoch. A relay's claim is the *minimum* of its own count and its neighbours' countersigned counts. Forging requires both ends of a link to collude, and both have stake at risk.

**2 — DirAuth active measurement.** DirAuths build probe circuits indistinguishable from user traffic and measure real throughput and latency. `measured_mbps` in the consensus comes only from this, never from the operator.

**3 — Reward by sampling.** Payout draws on random epoch samples cross-checked against measurement, not on the full self-reported total. Inflating a claim raises the chance of a sampled mismatch, which costs reputation and stake.

**4 — Sublinear reward curve.** Payout share grows as `contribution^0.8`. Fabricating 10× traffic yields ~6.3× reward for 10× the resource cost and 10× the detection surface.

### 16.5 Payout formula

```
contribution(relay) =  0.35 · reputation_norm
                    +  0.30 · uptime_norm
                    +  0.25 · verified_transfer_norm
                    +  0.10 · service_norm            // HS relaying, HSDir, bridge

payout(relay) = OperatorPool × role_mult(role)
                             × contribution^0.8
                             / Σ(all relays, same expression)

role_mult:  mix 1.0 · guard 1.2 · exit 1.8 · bridge 1.3 · hsdir 0.8
```

**Guards** compute `verified_transfer_norm` from DirAuth-measured **capacity**, never from bytes relayed, because per-byte accounting at the hop that sees the client IP is exactly the metadata this design excludes. Their 1.2 multiplier compensates for being paid on availability rather than usage.

**Exits** carry 1.8 because they absorb the abuse complaints, the legal exposure, and the provider terminations. Under-paying exits is how community networks end up with no exit capacity.

The weights are consensus parameters (**versioned**) and will need empirical tuning. Publish them; changing them silently would destroy operator trust faster than any technical failure.

### 16.6 Exit operator protections

Non-optional if you want exit capacity:

- Published exit policy template with dangerous ports denied by default (25, 465, 587, 135–139, 445, 119, 6881–6999).
- Abuse-response templates and a legal FAQ, maintained by the project.
- Abuse indemnity fund from the treasury share, covering provider-termination and legal costs up to a published cap.
- Reverse DNS and a public exit-notice page for every exit IP, so complaint handlers reach the project rather than the operator's provider.
- No exit operator required to log anything. Ever.

### 16.7 Honest limits

- Blind RSA credentials are not post-quantum (§6.2). Stated exception, with reasoning.
- Payout requires *some* measurement; measurement is metadata. §15.3 sets it at the coarsest granularity that still supports payout, and it is still non-zero.
- A wealthy adversary can stake into the network. Sublinear weighting, probation, diversity rules, and DirAuth measurement raise the cost; they do not make it infinite.
- Revenue share creates an incentive to run relays, which is the point, and simultaneously an incentive to *appear* to run relays, which is §16.4's whole subject.

---

## 17. Security analysis

### 17.1 What this design provides

| Property | Mechanism |
|---|---|
| Confidentiality vs. network observers | Hybrid X25519 + ML-KEM-768, layered onion encryption |
| Post-quantum confidentiality | ML-KEM-768; recorded traffic stays sealed |
| Post-quantum authentication | ML-DSA-65 on all identities and directory objects |
| Forward secrecy | Ephemeral keys per circuit, ratchet per epoch, circuit rotation hourly |
| Tagging resistance | Wide-block Adiantum + endpoint redundancy check |
| Replay resistance | Per-hop sliding windows, bounded |
| Downgrade resistance | Suite ID bound into transcript, no fallback path |
| Equivocation detection | Hash-chained consensus + gossip cross-check + transparency log |
| Sybil resistance | DirAuth admission + stake + probation + measurement + diversity |
| Length correlation resistance | Constant 1320 B cells everywhere |
| Volume correlation resistance | Link-level constant-rate padding |
| Active-attack detection | L3 loop cells |
| Censorship resistance | Four transports + bridges |
| Client anonymity vs. payment | Blind-signed unlinkable credentials |

### 17.2 What it does not provide

1. **Anonymity against a global passive adversary.** Not achievable by any deployed system.
2. **Anonymity when guard and exit collude.** Diversity rules make it unlikely; they cannot make it impossible.
3. **Protection against endpoint compromise.** Malware, physical access, or a hostile OS defeats everything above.
4. **Protection against application-layer identification.** Logins, cookies, and browser fingerprints are outside the tunnel's reach.
5. **Exit-side confidentiality for unencrypted applications.** The exit sees plaintext if the application does not encrypt. TLS remains essential.
6. **Post-quantum credential unforgeability.** §6.2.
7. **Protection against a majority-compromised DirAuth set.** ⌈n/2⌉+1 colluding authorities can admit malicious relays. Jurisdictional and organisational diversity is the only defence, and it is social, not cryptographic.

Stating these precisely is a security control: users calibrate behaviour to claims, and an overstated claim produces real harm.

### 17.3 Residual risks ranked

| Risk | Severity | Mitigation | Residual |
|---|---|---|---|
| Guard+exit collusion by a funded adversary | High | Diversity, sublinear stake, probation, measurement | Medium |
| Exit-side abuse causing capacity collapse | High | Policies, indemnity fund, role multiplier | Medium |
| DirAuth capture | High | 9 authorities, jurisdictional spread, transparency log | Medium |
| Reward fraud | Medium | Four-layer proof-of-relay | Medium |
| Traffic-analysis by a regional adversary | Medium | Padding, loops, diversity | Medium |
| Implementation defects | High | Rust, fuzzing, audit gates (§ roadmap) | Low with discipline |
| Credential issuer compromise | Medium | Threshold issuance in v3.1; revocation lists at launch | Medium |

---

## 18. Five-year agility plan

The goal is not to freeze everything — protocols that freeze hardest ossify fastest. It is to freeze **structures** and pre-build the escape hatches.

### 18.1 Four extension mechanisms

**1 — Suite IDs.** New primitives enter as a new suite, negotiated once, bound into the transcript, never mixed. `ZP3-B/C/D` are already allocated (§5.2). Adopting ML-KEM-1024 or FN-DSA requires no structural change.

**2 — Algorithm-agile containers.** Every signature is `{alg, key_id, sig}`; every identity is an array. Verifiers ignore unknown algorithms and evaluate thresholds over what they recognise. Adding a signature algorithm is a *data* change.

**3 — Consensus parameters.** Every tunable lives in the consensus, not in binaries. Padding rates, hop counts, timers, reward weights, replay windows all retune network-wide within an hour, with no release.

**4 — Transport IDs.** New transports plug in below the cell layer without touching the core (§11.2).

### 18.2 Roadmap by year

| When | Change | Mechanism | Breaking? |
|---|---|---|---|
| v3.0 | Launch baseline | — | — |
| v3.1 | Threshold credential issuance; fresh ML-KEM in the ratchet | Capability bit | No |
| v3.2 | DTLS/WebRTC transport; domain fronting | Transport ID `0x05` | No |
| v3.3 | HQC dual-KEM once FIPS published | Suite `ZP3-C` | No |
| v3.4 | FN-DSA once FIPS 206 published | Suite `ZP3-D` | No |
| v3.5 | On-chain settlement, governance | Additive, economic layer only | No |
| **v4** | Per-packet Sphinx mixnet | New data plane | **Yes** |

Only the last row is a redesign, and only if you decide genuine mixnet properties are worth abandoning persistent circuits for. Everything else in the foreseeable backlog fits inside v3.x.

### 18.3 Anti-ossification

Reserved fields are *ignore-on-receive*, not check-on-receive. Implementations SHOULD periodically send unknown reserved capability bits during interoperability testing to verify peers genuinely ignore them, so the reserved space does not ossify through disuse.

---

## 19. Freeze register

**Frozen — breaking change requires v4**

Cell geometry 1320 B · transport header · routing header · packet types · fragmentation · CREATE/EXTEND layout · transcript construction · key schedule labels · forward and backward onion layering · Adiantum tweak · redundancy header · nonce and epoch rules · consensus schema · descriptor schema · signature containers · .zero address format · HS descriptor format · transport interface and IDs 0x01–0x04 · privacy profile semantics · economic/forwarding boundary.

**Versioned — changes within v3.x**

Suite contents · padding rates and ladder · path lengths · loop rates · mix delay · replay window size · guard lifetime · circuit lifetime · rekey interval · stake minimums · reward weights and role multipliers · exit policy vocabulary · reputation constants · DirAuth count.

**Deferred — additive only, no compatibility promise**

Governance token and voting · on-chain settlement · transports 0x05+ · alternate KEMs · marketplace.

---

## 20. Remaining decisions

Everything else is decided. These four are business decisions, not architecture, and none blocks implementation start.

| # | Decision | Default if you do nothing | Deadline |
|---|---|---|---|
| **B-1** | Who operates the initial 5 DirAuths | You + 4 recruited partners in 4 jurisdictions | Before public beta |
| **B-2** | Stake denomination — fiat deposit, token, or none at launch | Refundable fiat deposit; token later | Before operator recruitment |
| ~~B-3~~ | ~~Is L1 shipped as a product~~ | **RESOLVED** — the 1-hop mode is removed entirely; L1 is now 2-hop onion routing (§12.2) | Closed |
| **B-4** | Exit jurisdiction strategy | Start in operator-friendly jurisdictions only; expand after abuse process is proven | Before first exit |

---

## 21. References

**Standards (final):** FIPS 203 ML-KEM · FIPS 204 ML-DSA · FIPS 205 SLH-DSA · SP 800-227 KEM guidance · RFC 7748 X25519 · RFC 8032 Ed25519 · RFC 8439 ChaCha20-Poly1305 · RFC 5869 HKDF · RFC 7693 BLAKE2 · RFC 8785 JCS · RFC 9106 Argon2 · RFC 9000 QUIC · RFC 8446 TLS 1.3 · RFC 9474 RSA Blind Signatures · RFC 9497 VOPRF · RFC 9576/9577/9578 Privacy Pass · RFC 2119/8174.

**Not used, reserved:** HQC (selected March 2025, FIPS in development) · FN-DSA / FIPS 206 (draft).

**Literature:** Dingledine, Mathewson & Syverson, *Tor: The Second-Generation Onion Router* · Danezis & Goldberg, *Sphinx* · Piotrowska et al., *The Loopix Anonymity System* · Crowley & Biggers, *Adiantum* · Øverlier & Syverson, *Locating Hidden Servers* (guard discovery) · Tor Proposals 224 (v3 onion services), 271 (guard selection), 295 (counter-Galois onion).

---

**End of architecture. Status: Design Freeze.**
