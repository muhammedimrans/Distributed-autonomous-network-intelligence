# Zero Protocol — Comprehensive Protocol Audit V2

**Document ID:** ZP-AUDIT-V2-20260727
**Branch audited:** `windows-native` @ `835ee03`
**Audit date:** 2026-07-27
**Status:** Official baseline for Zero Protocol v2 Architecture Design
**Supersedes:** `SECURITY_AUDIT_LOG.md` (2026-07-15), `Zero_Protocol_Adversarial_Audit.md`

> This document is an **analysis artefact only**. No protocol code was modified, no
> patches were produced, and no redesign was begun. Every finding is anchored to a
> file and line range in the audited tree.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Audit Methodology](#2-audit-methodology)
3. [Overall Security Assessment](#3-overall-security-assessment)
4. [Overall Architecture Assessment](#4-overall-architecture-assessment)
5. [Layer-by-Layer Review](#5-layer-by-layer-review)
6. [Threat Model Review](#6-threat-model-review)
7. [Cryptographic Review](#7-cryptographic-review)
8. [Hidden Service (.zero) Review](#8-hidden-service-zero-review)
9. [L1–L4 Privacy Review](#9-l1l4-privacy-review)
10. [Performance Engineering Review](#10-performance-engineering-review)
11. [Maintainability Review](#11-maintainability-review)
12. [Risk Matrix](#12-risk-matrix)
13. [Findings by Priority](#13-findings-by-priority)
14. [Items That Should Not Change](#14-items-that-should-not-change)
15. [Items Requiring Architecture Redesign](#15-items-requiring-architecture-redesign)
16. [Items Requiring Engineering Optimisation](#16-items-requiring-engineering-optimisation)
17. [Proposed Roadmap (No Code)](#17-proposed-roadmap-no-code)
18. [Final Verdict](#18-final-verdict)
19. [Appendix A — Complete Findings Register](#appendix-a--complete-findings-register)

---

## 1. Executive Summary

Zero Protocol is a Rust implementation of a layered anonymity system combining a
VPN data plane, Tor-style onion routing, a Loopix/Sphinx-style mixnet, post-quantum
hybrid key exchange, and a `.zero` hidden-service namespace. The audited tree is
44,796 lines of Rust across 67 source modules with 26,250 lines of test code
(1,648 tests; 1,647 pass, 1 fail — see M-05).

**The cryptographic primitive selection is sound.** X25519, ML-KEM-768, Ed25519,
XChaCha20-Poly1305, BLAKE2b and Argon2id are appropriate, current, and correctly
sourced from maintained RustCrypto/dalek crates. Domain separation labels
(`zero-sphinx-v1-*`, `zero-pq-sphinx-v2-*`, `zero-pq-v1-ck:`) show real
cryptographic-engineering discipline, as does the use of `subtle::ct_eq` at every
MAC comparison and BLAKE2b's native keyed mode in `compute_mac`. The Sphinx
*header* construction — filler computation, per-hop alpha blinding, MAC chaining —
is a faithful and correct implementation of the Sphinx paper's header design.

**The composition of those primitives into a privacy system is where the protocol
fails.** This audit identifies 61 findings, of which two are **Critical** and 23 are
**High** (eleven of those in the Security category, the rest Architecture,
Engineering or Maintainability). The most consequential is that **the return path carries plaintext**: replies from
the exit node travel back to the client as `[0x08][padded IP packet][MAC]`, with
the IP packet in cleartext and relays forwarding the datagram *unchanged*
(`src/node.rs:2164-2172`, `src/node.rs:2293-2348`, `src/daemon.rs:2857-2872`).
Every node on the return path — including the guard, which also knows the client's
real IP — can read the full contents of every packet returning to the user, and the
byte-identical datagram is trivially correlatable end-to-end. Onion routing simply
does not exist in the reverse direction. A second Critical issue compounds this: the
legacy `MSG_SPHINX` (0x05) reply type bypasses MAC verification entirely
(`src/daemon.rs:2745`, `2850-2852`), allowing any party who can reach the client's
UDP port to inject arbitrary IP packets directly into the victim's TUN interface.

Beyond these, three structural problems recur across layers:

1. **Advertised mechanisms that are not in the compiled binary.** `src/mixnet.rs`
   — containing the batching, adaptive-padding and shuffle-on-flush mix engine the
   documentation describes — is declared in *neither* `main.rs` nor `lib.rs` and is
   never compiled. The same is true of `src/types.rs`. What actually runs is a
   per-packet exponential delay with `batch_min = 1`, i.e. no batching at all.
2. **Privacy mechanisms that are self-defeating as implemented.** Cover traffic is
   emitted from a *separate ephemeral UDP socket* with a *plaintext* `RELAY_COVER`
   (0x07) first byte and never enters the mix queue (`src/node.rs:713-753`) — it is
   distinguishable from real traffic by source port, first byte, and length
   simultaneously. The obfs4-lite transport prepends a **session-constant 4-byte
   magic** to every packet (`src/transport.rs:70-113`), which is both a per-flow
   correlation tag and a DPI signature. PQ-Sphinx V2 re-randomises only the CT slot
   it consumed, leaving 3,264 bytes of the header bit-identical across the whole
   path (`src/pq_sphinx.rs:491-496`), which defeats the unlinkability the alpha
   blinding was there to provide.
3. **The `.zero` namespace has no ownership binding.** Any party can publish a
   signed name record mapping any `.zero` domain to a key they control
   (`src/node_ads.rs:519-550`); the record self-verifies against the publisher's own
   embedded key. Descriptor "encryption" uses a key derived from the *public*
   service key and period, so every DHT node storing a descriptor can decrypt its
   introduction points and enumerate services (`src/zero_dns.rs:1318-1339`).

A notable design inversion deserves emphasis: **L4, the "maximum privacy" level, is
the only level with no guard node** (`hop_roles()` returns `[Mix, Mix, Mix, Exit]`,
`src/privacy.rs:73`). Rotating the first hop on every circuit is precisely the
behaviour guard nodes exist to prevent; against a long-lived adversary running a
fraction of the network, L4 is *weaker* than L2 and L3.

**Verdict:** the protocol is a credible research prototype with a genuinely good
cryptographic core and a serious, well-tested engineering effort behind it. It is
**not** currently sound as a deployed anonymity system, and it is **not** ready for
academic publication or independent audit in its present form. The good news is
that the failures are overwhelmingly *compositional* rather than *primitive* —
they are addressable in a v2 architecture without discarding the cryptographic
foundation. Section 17 proposes a sequencing for that work.

---

## 2. Audit Methodology

### 2.1 Scope

| Item | Value |
|---|---|
| Repository | `muhammedimrans/Zero_VPN` |
| Branch | `windows-native` (treated as source of truth) |
| Commit | `835ee03` |
| Source lines | 44,796 (67 modules under `src/`) |
| Test lines | 26,250 (84 integration test files + inline `#[cfg(test)]`) |
| Build verified | `cargo build` — clean |
| Tests executed | `cargo test --all-targets` — 1,647 pass / 1 fail |

### 2.2 Review Posture

The protocol was reviewed as if by a standing committee, with each discipline
applying its own acceptance criteria rather than a shared vulnerability checklist:

- **Protocol architects** — is the layering coherent? Are responsibilities placed
  at the right level? Is there a single source of truth for each decision?
- **Cryptographers** — primitive choice, KDF hygiene, domain separation, nonce
  discipline, constant-time behaviour, key lifecycle, downgrade resistance.
- **Privacy researchers** — what does the *wire image* reveal? What is the
  anonymity set? What is linkable, and by whom?
- **Mixnet researchers** — is this a mix, or a delay queue? Does the delay
  distribution have the claimed properties? Is cover traffic indistinguishable?
- **VPN engineers** — data-plane correctness, MTU behaviour, NAT traversal,
  failure handling, leak paths.
- **Rust performance engineers** — allocation on hot paths, redundant derivation,
  lock contention, async scheduling, logging cost.
- **Distributed systems engineers** — bootstrap, discovery, consensus, replication,
  partition behaviour, trust roots.
- **Security auditors** — memory safety, input validation, panic paths, privilege
  boundaries, key-at-rest, supply chain.

### 2.3 Technique

1. **Bottom-up static read** of every module on the data path, in dependency order:
   `crypto` → `packet` → `sphinx`/`pq_sphinx` → `transport`/`morphing` →
   `privacy` → `node`/`daemon` → `hidden_service`/`zero_dns`/`node_ads`.
2. **Module-tree reconciliation** — enumerating `mod` declarations in `main.rs` and
   `lib.rs` against files present in `src/`, which surfaced the dead-code findings.
3. **Claim-versus-implementation differential** — every doc comment and README
   assertion about a security property was traced to the code that implements it.
   Several material gaps were found this way (A-01, A-02, S-07, S-09).
4. **Wire-image reconstruction** — for each privacy level, deriving what a passive
   observer sees on the first packet and on a steady-state flow.
5. **Adversary walkthroughs** — replaying the threat model in §6 against the
   implementation rather than the design documents.
6. **Dynamic verification** — building the tree and running the full test suite to
   establish the baseline in §2.1 and confirm M-05.

### 2.4 Classification and Severity

Every finding carries exactly one category and one severity.

**Categories:** Critical Security · Security · Architecture · Engineering ·
Performance · Maintainability · Product/UX · Informational

**Severity:**

| Severity | Definition |
|---|---|
| **Critical** | Breaks a core security or privacy guarantee the protocol exists to provide; exploitable now. |
| **High** | Substantially degrades a security or privacy guarantee, or is exploitable under realistic conditions. |
| **Medium** | Meaningful weakening, defence-in-depth loss, or exploitable only with elevated adversary capability. |
| **Low** | Limited practical impact; hygiene, latent hazard, or narrow edge case. |
| **Informational** | No direct impact; correctness, consistency, or future-proofing observation. |

**Phase** assigns each finding to one of: *Before Architecture Redesign*, *During
Architecture Design*, *Engineering Design Document*, *Implementation*, or
*Future Enhancement*.

### 2.5 Limitations

- Review is **static plus unit-level dynamic**. No live multi-node deployment, no
  packet capture against production nodes, no fuzzing campaign, no formal
  verification, and no side-channel measurement were performed.
- Windows-specific paths (`tun_windows.rs`, DPAPI in `ipc.rs`/`key_protect.rs`)
  were read but not executed; the audit host is Linux.
- The directory server is a separate deployment artefact and is **out of scope**;
  its trust implications are assessed from the client's perspective only.
- Third-party crate internals were not audited; `cargo-audit`/`cargo-deny` results
  are taken from CI configuration.

---

## 3. Overall Security Assessment

### 3.1 Rating

| Dimension | Rating | Basis |
|---|---|---|
| Primitive selection | **Strong** | X25519, ML-KEM-768, Ed25519, XChaCha20-Poly1305, BLAKE2b, Argon2id — all current and appropriate |
| KDF & domain separation | **Good** | Labelled per-purpose derivation trees; C04-series fixes are real improvements |
| Constant-time discipline | **Good** | `subtle::ct_eq` at every MAC comparison verified |
| Memory safety | **Good** | 31 `unsafe` blocks, all confined to documented FFI (DPAPI, libc peer-creds, wintun, socket options) |
| Forward direction confidentiality | **Adequate** | Onion layering is correct and MAC-authenticated per hop |
| **Return direction confidentiality** | **Failed** | **Plaintext at every hop (C-01)** |
| Data-plane authentication | **Failed** | **Legacy 0x05 replies unauthenticated (C-02)** |
| Unlinkability | **Weak** | S-01, S-02 defeat Sphinx's core property |
| Downgrade resistance | **Weak** | S-03: four concurrent handshake types, silent server-side fallback |
| Traffic-analysis resistance | **Weak** | S-07, S-08, A-02, A-03 |
| Key lifecycle | **Adequate** | Ratchet + `ZeroizeOnDrop` present; gaps in I-12 |
| Key-at-rest | **Mixed** | IPC token DPAPI-sealed; **HS identity keys written raw (S-09)** |

### 3.2 What Is Genuinely Good

It is worth stating plainly what an independent auditor would *not* need to
re-litigate:

- **`compute_mac` uses BLAKE2b's native keyed mode** (`src/sphinx.rs:193-208`), not
  a `H(k‖m)` prefix construction. This is the correct choice and reflects the C04-3
  remediation.
- **Per-purpose key derivation** (`derive_hop_keys`, `src/sphinx.rs:84-106`) derives
  five independent keys with prefix-free labels rather than splitting one hash
  output. This is textbook-correct.
- **Low-order point rejection** is checked at every X25519 operation in
  `sphinx.rs` and `crypto.rs` (`if dh.as_bytes() == &[0u8; 32] { return … }`).
- **Sphinx filler computation** (`compute_filler_start`, `src/sphinx.rs:243-273`) is
  mathematically correct — the self-test and the 1/2/4-hop tests confirm round-trip
  integrity, and the alpha-unlinkability test confirms per-hop re-randomisation.
- **Fail-closed consensus verification** (`src/directory.rs:255-271`) correctly
  rejects unsigned or wrongly-signed consensus documents rather than falling back.
- **Test coverage is unusually thorough for a project at this stage** — 1,648 tests
  including negative cases (tampered alpha/gamma/beta, wrong-key AEAD, truncated
  inputs, replay windows).

### 3.3 Aggregate Security Posture

The protocol currently provides:

- **Confidentiality against a passive network observer, forward direction only.**
- **Integrity against a non-adjacent tamperer**, forward direction, via per-hop MACs.
- **Post-quantum protection of the circuit key** (not the transport keys — I-03).

The protocol currently **does not** provide:

- Confidentiality of returning traffic against relays (C-01).
- Authentication of returning traffic on the legacy path (C-02).
- Unlinkability across hops for PQ-Sphinx packets (S-01) or against a
  length-observing adversary (S-02).
- Node authentication that cannot be downgraded (S-03).
- Meaningful traffic-analysis resistance at any level (S-07, S-08, A-02, A-03).
- Name-to-key binding in the `.zero` namespace (S-04).

---

## 4. Overall Architecture Assessment

### 4.1 Structural Observations

**Two divergent module trees.** The binary (`src/main.rs`) declares 62 modules; the
library (`src/lib.rs`) declares 40. The intersection is partial: `client`, `daemon`,
`dns`, `forwarder`, `gossip`, `guard`, `ip_pkt`, `ipc`, `morphing`, `nat`, `node`,
`privacy`, `socks5`, `stun`, `tls_transport`, `transport`, `tun`, `tun_stack`,
`tun_windows`, `vpn`, `csr`, `deep_tests`, `level_tests` exist **only** in the
binary. Integration tests can therefore only exercise the library subset — which
excludes the entire client daemon, the node data plane's transport layer, and all
privacy-policy logic.

**Two files are compiled by neither tree.** `src/mixnet.rs` (286 lines) and
`src/types.rs` (101 lines) appear in `src/` but are declared nowhere. This was
verified by grep against both module trees and confirmed by a clean `cargo build`.
Their presence is actively harmful: `mixnet.rs` contains the `MixEngine` with
`BATCH_MIN = 4`, `BATCH_MAX = 16`, adaptive cover padding and shuffle-on-flush —
the mechanism the README and doc comments describe as the mixnet — and a reader
auditing the repository would reasonably conclude it is the implementation. It is
not. (This also explains how these files carry non-rustfmt formatting while CI runs
`cargo fmt --check`: unreferenced files are never formatted or checked.)

**Three divergent copies of the mixing policy** now exist in the tree:

| Parameter | `privacy.rs` (live) | `types.rs` (dead) | `mixnet.rs` (dead) |
|---|---|---|---|
| L3 max delay | 50 ms | 80 ms | — |
| L3 lambda | 1/20 (mean 20 ms) | — | 1/40 (mean 40 ms) |
| L3 cover interval | 40 ms | — | 40 ms |
| Batch minimum | 1 (all levels) | — | 4 |

The live `privacy.rs` is itself internally inconsistent: the doc comment on
`lambda_ms()` states "L3: mean ~40ms (lambda = 1/40)" while the code returns
`1.0 / 20.0` (`src/privacy.rs:108-115`).

**God modules.** `src/daemon.rs` is 4,676 lines and `src/node.rs` is 2,961. Both
interleave socket I/O, handshake state machines, onion construction, privacy policy,
NAT handling, metrics and diagnostics in single functions. `node.rs`'s main receive
loop dispatches on message type across roughly 1,000 lines with `continue`-based
control flow. This is the single largest obstacle to independent audit: no reviewer
can hold the reply path, the mix queue, the session table and the reverse-route
table in view simultaneously.

**Layering is not enforced.** `privacy.rs` (policy) directly returns
`crate::transport::TransportType` (transport mechanism), so a policy change is a
wire-format change. `node.rs` reaches into `crate::morphing`, `crate::sphinx`,
`crate::packet` and `crate::ip_pkt` from the same function body. There is no
interface boundary between L2 (crypto), L3 (routing) and L4 (privacy) — the layer
taxonomy in the documentation is descriptive, not structural.

### 4.2 Positive Architectural Properties

- **`privacy.rs` as a policy centraliser is the right idea**, and mostly succeeds:
  the four levels' behavioural differences are declared in one place as pure
  functions on an enum. The problem is what those functions return, not the pattern.
- **`packet.rs` as a wire-format single source of truth** is correct and well
  documented, with serialisation and deserialisation adjacent and round-trip tested.
- **The `sphinx.rs` / `pq_sphinx.rs` split** — V1 and V2 processing separated by a
  version byte with an explicit `NotV2` fallback result — is a clean versioning
  pattern worth preserving.
- **`pq_kdf.rs` exists specifically so client and server share one canonical KDF
  implementation and tests can assert both sides agree.** That is exactly the right
  instinct and should be generalised.

### 4.3 Architectural Verdict

The architecture is best described as **feature-layered rather than
responsibility-layered**. Features were added as releases (the `docs/archive/`
tree records 20+ release cycles), each landing in whichever module was nearest,
producing modules that are cohesive by *history* rather than by *concern*. The
cryptography survived this well because it was isolated early. The privacy and
routing layers did not.

---

## 5. Layer-by-Layer Review

### Layer 0 — Infrastructure

**Node architecture.** Nodes are single-process Tokio applications binding one UDP
socket, with additional ephemeral sockets spawned for gossip, cover traffic, loop
traffic and DHT. Role (`guard`/`relay`/`mix`/`exit`) is self-declared at
registration (`src/directory.rs:130-187`) and carried as a plain string.

**Configuration.** Split across `config.rs`, `bootstrap.rs`, `bootstrap_registry.rs`
and environment variables, with home-directory resolution using **three different
mechanisms** — `dirs_next::home_dir()` (17 sites), `env::var("HOME")` with a
`USERPROFILE` fallback (3 sites), and bare `env::var("HOME")` (5 sites). The third
form silently returns `None` on Windows. See **S-06**.

**Bootstrap and trust.** Three discovery paths coexist: the HTTP directory
(`directory.rs`), the Kademlia DHT (`dht.rs`, `node_ads.rs`), and gossip
(`gossip.rs`), with hardcoded seed IPs as a final fallback (`src/daemon.rs:1691`).
Directory consensus is signature-verified fail-closed against a TOFU-pinned key
(`src/directory.rs:79-106`, `255-271`) — good — but the pin has no rotation path:
a legitimate key change produces a hard error instructing the user to delete a file
(**A-08**, Medium).

**Trust assumptions, as implemented:**

| Assumption | Enforced? | Note |
|---|---|---|
| Directory is honest about node membership | Yes, by design | Single trust root for path selection |
| Directory key is unchanged since first contact | Yes (TOFU) | No rotation path |
| Node self-declared role is accurate | **No** | Role is an unverified string |
| Node X25519 key matches directory record | Partly | `validate_server_key` on 0x30 path |
| Node holds a valid ZeroCert | **No** | Downgradable to 0x30 (**S-03**) |

**Findings:** S-06 (High), A-08 (Medium), I-10 (Low).

---

### Layer 1 — Transport

**Wire types.** Eleven top-level message types share one UDP socket:
`0x01` handshake, `0x02` cell, `0x03` relay, `0x04` handshake+cid, `0x05` sphinx,
`0x08` sphinx reply, `0x10` punch, `0x11` keepalive, `0x20` gossip, `0x30`/`0x31`
PQ handshakes, `0x50` DHT (`src/packet.rs:77-122`).

**Wire image, by level.** This is the critical transport finding. A passive observer
sees a *different protocol* per privacy level:

| Level | Transport | First bytes on the wire | Observer conclusion |
|---|---|---|---|
| L1 | `Raw` | `0x02`/`0x05` + protocol structure | Unknown UDP protocol |
| L2 | `Obfs4Lite` | **4-byte session-constant magic** + 24 B nonce + 4 B length | Unknown protocol, flow-tagged |
| L3/L4 | `TlsCover` | `0x17 0x03 0x01` + length | "TLS records inside UDP" |

Three consequences:

1. **The privacy level is externally classifiable from the first packet**
   (`src/privacy.rs:154-161`). This partitions the user base into four
   distinguishable anonymity sets before any traffic analysis begins (**A-05**, High).
2. **obfs4-lite's magic is a per-flow correlation tag.** `obfs4_magic()` derives
   4 bytes from the shared key and prepends them to *every* packet, unchanged, for
   the session's lifetime (`src/transport.rs:70-113`). Real obfs4 has no such field
   precisely because a constant prefix is what DPI keys on. The doc comment claims
   the magic "proves authenticity without crypto" — it is an unauthenticated tag,
   and the layer uses bare XChaCha20 with no Poly1305, so obfs4-lite provides **no
   integrity whatsoever** (**S-08**, High).
3. **"TLS cover" is TLS record framing carried over UDP with no handshake state.**
   `morphing::record_wrap` emits `0x17 0x03 0x01 <len>` Application Data records
   (`src/morphing.rs:75-144`). No real TLS connection begins with Application Data;
   `transport.rs`'s `tls_wrap` does not encrypt the body at all. Critically, TLS over
   UDP does not exist — DTLS uses a different record layout with epoch and sequence
   fields. A stateful DPI therefore sees a record structure matching *no real
   protocol*, which is **more** anomalous than unobfuscated traffic, not less
   (**A-06**, High). The claim in `src/privacy.rs:149-151` that this is a "full TLS
   1.3 mimic (RFC 8446); classified as HTTPS by all commodity DPI" is not supported
   by the implementation.

`morphing.rs` does contain a substantially more credible ClientHello mimic with a
realistic SNI pool, TLS 1.3-only `supported_versions`, and record-size jitter
targeting the HTTPS MTU distribution. This is genuinely good work — but it frames
records over a datagram transport, which negates it.

**MTU.** PQ-Sphinx V2's header alone is 4,673 bytes (`PQ_SPHINX_V2_HEADER_LEN`,
`src/pq_sphinx.rs:57`, asserted in test at line 575) carrying a 1,024-byte payload —
a 4.5× overhead that exceeds every practical path MTU and guarantees IP
fragmentation (**E-06**, Medium). By contrast V1's `MAX_HOPS = 4` was explicitly
tuned to fit a single Ethernet frame (`src/sphinx.rs:16`).

**Findings:** S-08 (High), A-05 (High), A-06 (High), E-06 (Medium), I-11 (Low).

---

### Layer 2 — Cryptography

Covered in depth in §7. Layer-specific summary:

- Primitives and KDF structure: **sound**.
- Handshake: **four concurrent types with a silent server-side downgrade** (S-03).
- Forward secrecy: ratchet present and correct in structure; `u16` epoch wraps
  (I-14); key zeroing uses manual loops rather than `zeroize()` in two places (I-12).
- Post-compromise security: the ratchet is a **symmetric KDF chain, not a DH
  ratchet**. `derive_next_key(key, epoch) = BLAKE2b(key ‖ epoch ‖ "zero-fs-ratchet")`
  (`src/crypto.rs:482-497`) provides forward secrecy but **no post-compromise
  security** — an attacker who captures the chain key at any point can derive every
  subsequent key. Rekey handshakes exist (`daemon.rs:3300+`) and do provide PCS at
  rekey boundaries, but the ratchet itself does not (**A-11**, Medium).
- Replay protection: window is a set with FIFO eviction, floodable (S-11).

**Findings:** S-03 (High), S-11 (High), A-11 (Medium), I-01 through I-06, I-12, I-14.

---

### Layer 3 — Routing

**Circuit construction.** Paths are assembled in `daemon.rs` from `hop_roles()`,
with the guard loaded from disk and remaining hops drawn from the directory or DHT.

**Guard selection** (`src/guard.rs:322-389`). Weighted random over
`candidates.iter().filter(|n| n.online)` — with **no filtering by node type**, so an
exit node can be selected as a guard, and **no diversity constraints at all**: no
/16 subnet separation, no AS awareness, no operator-family exclusion (**A-09**,
High). A single operator running many cheap VPS instances in one datacentre is
weighted proportionally to instance count.

Three further guard defects:

- **Persistence is disabled on Windows.** `guard_path()` uses bare
  `env::var("HOME").ok()?` (`src/guard.rs:41`), which returns `None` on Windows,
  making `load()` return `None` and `save()` a silent no-op. On the branch's primary
  target platform, **a fresh guard is chosen every session** — the exact behaviour
  guards exist to prevent. `vanguard_path()` (line 101), `replay_path_for_port()`
  (`src/replay.rs:114`) and `config.rs:256` share the defect, while
  `hidden_service.rs:66` and `daemon.rs:4663` correctly fall back to `USERPROFILE`
  — establishing that this is an oversight, not a platform decision (**S-06**, High).
- **Vanguard TTL can be negative.** `VANGUARD_TTL_MIN_SECS + (rand::random::<u64>()
  as i64 % (MAX - MIN))` (`src/guard.rs:170-171`): the cast produces a negative value
  about half the time, and Rust's `%` preserves the dividend's sign, so the TTL lands
  in `(-86400, 86400]`. Roughly half of all vanguards are therefore pinned for less
  than a day, and a substantial fraction expire before they are first used
  (**S-10**, High).
- **A single unreachable pick aborts connection setup.** `load_or_pick` returns
  `None` rather than trying the next candidate (`src/guard.rs:374-376`)
  (**A-12**, Low).

**Relay selection and diversity.** Same weighted-random, same absence of
constraints. Nothing prevents a circuit whose hops are all in one /24.

**Reverse routing.** Relays maintain `sphinx_routes: HashMap<SocketAddr, Route>`
keyed by **source address** (`src/node.rs:2314`). Any party able to send from a
recorded address has replies routed to that route's upstream. The exit derives a
`synthetic_cid` from `reply_dest.port()` (`src/node.rs:2251`), making the circuit
identifier a directly observable network property (**A-10**, Medium).

**Failure handling.** Circuit health is inferred from any inbound Sphinx packet
updating a liveness timestamp (`src/daemon.rs:2926-2935`) — including packets that
**failed** MAC verification, since the timestamp update sits outside the
`authenticated` block. An attacker sending garbage keeps a dead circuit marked
healthy (**A-13**, Medium).

**Findings:** S-06 (High), S-10 (High), A-09 (High), A-10 (Medium), A-13 (Medium),
A-12 (Low).

---

### Layer 4 — Privacy

**Onion routing, forward direction.** Correct. Layers are peeled per hop, each
authenticated by a per-hop MAC over `(alpha, beta)`.

**Onion routing, return direction.** **Absent.** This is finding **C-01** and the
most severe issue in the audit.

The exit constructs its reply as:

```rust
let send_reply = |reply: Vec<u8>| {
    let body = crate::packet::pad_to_cell(&reply);          // plaintext, padded
    let mac  = crate::sphinx::compute_reply_mac(&exit_k_reply, &body);
    let mut out = vec![crate::packet::MSG_SPHINX_REPLY];
    out.extend_from_slice(&body);                            // ← cleartext IP packet
    out.extend_from_slice(&mac);
    out
};
```
— `src/node.rs:2164-2172`

Relays forward it verbatim — the source comment states the intent explicitly:
*"Relay just checks length and forwards unchanged toward upstream"*
(`src/node.rs:2296`, implementation at `2322-2323`). The client verifies the MAC and
unpads (`src/daemon.rs:2857-2872`). At no point is the reply encrypted for
intermediate hops.

Consequences:

- The **guard**, which by construction knows the client's real IP, also reads the
  full contents of every returning packet: peer addresses, ports, and any
  application data not independently encrypted.
- Every mix node reads the same.
- The datagram is **bit-identical at every hop**, so a passive observer with
  visibility of any two links on the return path can correlate them by byte
  comparison — no timing analysis required.
- The MAC is computed with `exit_k_reply`, known only to client and exit, so it does
  authenticate exit→client. The design is thus **authenticate-only, encrypt-never**
  on the reverse direction.

The same pattern applies to the classical L2 path via
`derive_relay_reply_key(&session.circuit_key)` (`src/node.rs:2653`, `2686-2698`).

**Sphinx unlinkability.** Two independent defects:

- **S-01 (High).** `process_pq_sphinx_v2` replaces **only the consumed CT slot**
  with random bytes (`src/pq_sphinx.rs:491-496`). The remaining `MAX_HOPS - 1` slots
  — 3,264 bytes — pass through unchanged. A packet observed entering hop 0 and
  leaving hop 1 shares 3,264 identical bytes. Alpha re-randomisation and beta
  shifting are rendered irrelevant.
- **S-02 (High).** The Sphinx payload is wrapped in XChaCha20-**Poly1305** once per
  hop, so it *grows by 16 bytes per layer* and shrinks by 16 at each hop
  (`src/sphinx.rs:366-378`, `464-476`; `pq_sphinx.rs:388-401`). `SphinxPacket::
  deserialize` documents this directly: *"Payload is variable size: PAYLOAD_LEN +
  n*16 (AEAD tag per hop)"* (`src/sphinx.rs:60`). **Packet length therefore encodes
  the number of remaining hops**, letting any relay determine its exact position in
  the circuit and any observer determine path length. Sphinx's defining property is
  that packets are bitwise constant-size at every hop; this implementation is not.
  The correct construction is a length-preserving wide-block transformation
  (LIONESS) or a stream cipher with a separately-carried authenticator.

**Cover traffic (S-07, High).** As implemented, cover traffic is distinguishable
from real traffic by three independent signals simultaneously
(`src/node.rs:713-753`):

1. It is sent from a **dedicated ephemeral socket** (`UdpSocket::bind("0.0.0.0:0")`,
   line 715), so its **source port differs** from all real traffic.
2. Its payload is `build_cover_payload(64)` — a **plaintext `RELAY_COVER` (0x07)
   first byte** followed by random bytes (`src/packet.rs:287-293`). It is never
   onion-encrypted and never wrapped in a transport cell. `0x07` is not a valid
   top-level wire type, so receiving nodes cannot process it — the packets are
   inert noise between adjacent nodes and never traverse the mixnet.
3. The in-source comment claims *"Cover packets go through the mix queue like real
   packets, contributing to batch_min"* (line 739-740) — they do not; they bypass
   `forward()` and the mix queue entirely.

Loop traffic shares defects 1 and 3 (`src/node.rs:760-789`).

**Timing resistance (A-02, A-03).** What runs is `forward()` at
`src/node.rs:2804-2838`:

- `policy.batch_min` is **1 for every level** (`src/privacy.rs:204-211`), so
  `if mix_queue.len() >= policy.batch_min` fires on every single enqueue. The
  `ready.shuffle()` in `flush_mix_queue` almost always operates on 0 or 1 elements.
  **There is no batching and no meaningful reordering** (**A-02**, High).
- Delay is exponential but **truncated at 1.5× the mean**
  (`cap_ms = (1.5 / policy.lambda_ms) as u64`, line 2812). Since
  `P(X > 1.5μ) = e^{-1.5} ≈ 22.3%`, **roughly 22% of all packets receive an
  identical delay** — a large probability atom at exactly the cap. This destroys the
  memoryless property the adjacent comment claims provides timing-correlation
  resistance (**A-03**, High).
- `policy.max_delay` (50 ms L3 / 400 ms L4) is only read on the `lambda == 0`
  fallback path, i.e. never for L3/L4 — a dead parameter that nonetheless appears in
  user-facing `describe()` output.
- `flush_mix_queue` is called from only two sites (`node.rs:1210`, `2831`). A packet
  queued during an idle period waits for the *next arrival* to be flushed,
  introducing unbounded latency at low traffic (**A-14**, Medium).

**Adversary models.** See §6.

**Findings:** C-01 (Critical), S-01 (High), S-02 (High), S-07 (High), A-02 (High),
A-03 (High), A-14 (Medium).

---

### Layer 5 — `.zero` Hidden Services

Reviewed in depth in §8. Summary: **S-04** (High, name hijacking), **S-05** (High,
descriptor decryptable by HSDirs), **S-09** (High, raw private keys on disk),
**A-15** (High, 80-bit non-self-authenticating address).

---

### Layer 6 — L1–L4 Privacy Profiles

Reviewed in depth in §9. Summary: the levels are **policy differences that produce
protocol differences**, and the resulting wire images are mutually distinguishable
(**A-05**). L4 is architecturally weaker than L2/L3 against a long-lived adversary
because it has no guard (**A-04**).

---

### Layer 7 — Performance Engineering

Reviewed in §10. All items classified **Engineering** or **Performance**, never
Security.

---

### Layer 8 — Maintainability

Reviewed in §11.

---

## 6. Threat Model Review

The repository carries a threat model at `docs/security/threat-model.md` and
`docs/archive/Security/THREAT_MODEL.md`. This section assesses the *implementation*
against standard anonymity-system adversaries rather than reviewing those documents.

### 6.1 Adversary Classes

| # | Adversary | Capability | Protocol's stated posture | **Actual posture** |
|---|---|---|---|---|
| A1 | Local passive (ISP, Wi-Fi) | Observes client's link | Resisted at L2+ | **Partially failed** — level classifiable from first packet (A-05); obfs4 magic tags the flow (S-08) |
| A2 | Global passive (GPA) | Observes all links | Resisted at L4 via cover + loops | **Failed** — cover is trivially filtered (S-07); replies are bit-identical end-to-end (C-01); PQ headers share 3,264 constant bytes (S-01) |
| A3 | Single malicious relay | Full control of one hop | Blind to client and destination | **Failed on return path** — reads every reply in cleartext (C-01) |
| A4 | Malicious guard | Knows client IP | Must not learn destination | **Failed** — reads reply contents, learns peer IPs (C-01) |
| A5 | Malicious exit | Knows destination | Must not learn client | Holds; exit sees upstream relay only |
| A6 | Colluding guard + exit | Endpoints | Deanonymisation expected | Holds as expected (inherent) |
| A7 | Active MITM on a hop | Inject/drop/modify | Detected by per-hop MAC | **Partially failed** — can force 0x31→0x30 downgrade (S-03); can inject via 0x05 (C-02) |
| A8 | Off-path spoofer | Sends UDP to client | No effect | **Failed** — unauthenticated 0x05 TUN injection (C-02) |
| A9 | Malicious HSDir / DHT node | Stores descriptors | Learns nothing | **Failed** — decrypts intro points, enumerates services (S-05) |
| A10 | Name squatter | Publishes DHT records | Cannot claim others' names | **Failed** — no ownership binding (S-04) |
| A11 | Compromised directory | Controls node list | Single trust root, acknowledged | Holds as designed — but is the *sole* root (A-08) |
| A12 | Long-lived Sybil operator | Runs many cheap nodes | Guards limit exposure | **Weakened** — no diversity constraints (A-09); no guard at L4 (A-04); guards don't persist on Windows (S-06) |
| A13 | Quantum ("harvest now, decrypt later") | Records now, breaks X25519 later | Hybrid PQ | **Partially holds** — circuit key is hybrid; **transport keys are classical-only** (I-03) |

### 6.2 Model Gaps

1. **No stated adversary budget.** The model does not quantify what fraction of the
   network an adversary may control, which makes it impossible to reason about guard
   rotation periods, path length, or Sybil resistance quantitatively.
2. **The return path is not modelled.** Every guarantee is stated in the forward
   direction. C-01 exists because the reverse direction was never subjected to the
   same analysis.
3. **The wire image is not a modelled asset.** The model addresses payload
   confidentiality but not observable protocol metadata, which is where A-05, S-07
   and S-08 live.
4. **Intersection and predecessor attacks are unaddressed**, despite L4's guardless
   design (A-04) making the protocol maximally vulnerable to them.
5. **No epistemic separation between "the exit is untrusted" and "relays are
   untrusted."** C-01's severity follows directly from treating relays as
   forwarding infrastructure rather than adversaries.

**Recommendation:** the v2 architecture specification should open with a formal
adversary definition including a Sybil budget parameter, and every subsequent
mechanism should state which adversary class it defends against and at what cost.

---

## 7. Cryptographic Review

### 7.1 Primitive Inventory

| Primitive | Crate | Use | Assessment |
|---|---|---|---|
| X25519 | `x25519-dalek 2` | Handshake, Sphinx blinding | Appropriate; low-order rejection present |
| ML-KEM-768 | `ml-kem =0.3.0-pre` | PQ KEM | Appropriate algorithm; **pre-release pin** (M-08) |
| Ed25519 | `ed25519-dalek 2` | Node/HS/descriptor signatures | Appropriate |
| XChaCha20-Poly1305 | `chacha20poly1305 0.10` | Onion + cell AEAD | Appropriate; 192-bit nonce suits random nonces |
| ChaCha20 | `chacha20 0.9` | Sphinx beta keystream, obfs4 | Appropriate (C03-1 fix) |
| BLAKE2b | `blake2 0.10` | All KDFs and MACs | Appropriate; keyed mode used in `compute_mac` |
| Argon2id | `argon2 0.5` | Key-at-rest derivation | Appropriate |
| DPAPI | `windows-sys 0.52` | IPC token / key sealing | Appropriate for Windows |

### 7.2 Key Derivation

**Strong points.** `derive_hop_keys` (`src/sphinx.rs:84-106`) derives five keys via
five independent BLAKE2b invocations with prefix-free labels — correct, and a real
improvement over the output-splitting construction it replaced.
`pq_auth_derive_circuit_key` (`src/pq_kdf.rs:17-32`) is domain-separated and shared
verbatim between client and server, with tests asserting agreement.

**Weak points.**

- **I-03 (Medium) — transport keys are not post-quantum protected.**
  `hybrid_derive_keys` (`src/crypto.rs:96-125`) mixes the ML-KEM secret into
  `circuit_key` only:

  ```rust
  SessionKeys {
      transport_send: classical.transport_send,   // ← classical X25519 only
      transport_recv: classical.transport_recv,   // ← classical X25519 only
      circuit_key:    hybrid_circuit_key,         // ← hybrid
  }
  ```

  Transport cells between client and first hop are therefore encrypted under keys
  derived solely from X25519. A harvest-now-decrypt-later adversary who breaks
  X25519 recovers all client↔guard transport-layer traffic, including cell headers
  and framing, regardless of the PQ circuit key.

- **I-04 (Informational) — role-symmetry workaround.** `derive_keys`
  (`src/crypto.rs:275-313`) sorts the two transport keys lexicographically before
  hashing so both roles produce the same `circuit_key`. The comment documents this
  as a fix for a role-asymmetry bug. It is not insecure, but a labelled KDF
  (`"…client→server"` / `"…server→client"`) is the correct construction and removes
  a class of confusion.

- **I-02 (Informational, carried from V1)** — `hybrid_derive_keys` uses the label
  `b"hybrid_key: "` (trailing space), inconsistent with the `zero-*-v1` convention
  used everywhere else. Flagged in the 2026-07-15 log; still open.

- **I-01 (Informational)** — `derive_confirmation_mac` (`src/crypto.rs:48-66`) is a
  prefix-MAC `BLAKE2b(ss ‖ role ‖ transcript)`. Safe for BLAKE2b (not
  length-extendable), and the two roles are equal-length strings, so no ambiguity is
  reachable today. Keyed mode would be the better construction and would remove the
  dependency on that coincidence.

### 7.3 Handshake and Downgrade — **S-03 (High)**

Nodes accept **four** handshake types concurrently (`src/node.rs:1302, 1364, 1409,
1491`):

| Type | Name | Node auth | PQ |
|---|---|---|---|
| `0x01` | `MSG_HANDSHAKE` | None | No |
| `0x04` | `MSG_HANDSHAKE_WITH_CID` | None | No |
| `0x30` | `MSG_HANDSHAKE_PQ` | None (directory key comparison only) | Yes |
| `0x31` | `MSG_HANDSHAKE_PQ_AUTH` | ZeroCert | Yes |

Worse than mere coexistence: **the server unilaterally downgrades**. When a node
cannot complete `0x31`, `send_fallback_0x30!` (`src/node.rs:1526-1560`) emits a
`0x30` response instead of failing. The client accepts it and merely records the
outcome — `daemon.rs:52` documents the field as *"Per-hop cert-verification result:
true if 0x31 succeeded, false for 0x30 fallback."*

An active attacker who can tamper with or drop the `0x31` response therefore forces
every circuit onto an uncertified handshake, reducing node authentication to
"the X25519 key matches what the directory said" — which collapses the entire
node-identity model onto directory integrity (A-08). The `expected_node_id:16`
channel-binding field in the `0x31` request (`src/node.rs:1504`) is a good idea that
the fallback path discards.

Secondary: **I-06** — the `0x31` handler "validates" the client's ML-KEM key by
checking that its first 8 bytes are not all zero (`src/node.rs:1521-1525`). This
proves nothing about a 1,184-byte ML-KEM encapsulation key and provides false
assurance.

### 7.4 Forward Secrecy and Post-Compromise Security

**Ratchet** (`src/crypto.rs:337-540`). Structurally sound: a lookahead cache with
trial-decryption for desync recovery, epochs discarded on commit, keys zeroed on
advance and drop.

- **A-11 (Medium) — no post-compromise security.** The ratchet is a symmetric KDF
  chain: `K_{n+1} = BLAKE2b(K_n ‖ epoch ‖ "zero-fs-ratchet")`. Compromise of any
  chain key yields every future key. Forward secrecy holds (past keys are
  irrecoverable); PCS does not. Rekey handshakes provide PCS at their boundaries,
  but the continuous ratchet does not, and this distinction is not documented.
- **I-14 (Informational)** — `epoch: u16` wraps after 65,536 ratchets
  (≈6.5 M packets at `RATCHET_INTERVAL = 100`). Key material continues advancing
  correctly; only the epoch *label* wraps, and `try_key_for_epoch`'s
  `wrapping_sub` arithmetic handles the boundary. Worth an explicit design decision
  in v2 rather than an accident.
- **I-12 (Low, carried from V1)** — `RatchetState::ratchet()` and `Drop` zero keys
  with `for b in self.key.iter_mut() { *b = 0; }` rather than `zeroize()`
  (`src/crypto.rs:503-506`, `527-539`), leaving the writes eligible for
  dead-store elimination. `PqKeyPair::dk` (2,400-byte ML-KEM decapsulation key,
  `src/crypto.rs:15-18`) still has no `Drop`. `SessionKeys` *has* since gained
  `ZeroizeOnDrop` — the audit log has not been updated to reflect that (M-06).

### 7.5 Replay Protection — **S-11 (High)**

`ReplayWindow` (`src/replay.rs`) is a `HashSet<[u8;24]>` of seen nonces plus a
`VecDeque` for FIFO eviction, capped at 65,536 entries.

- **Floodable.** Eviction is by insertion order, not by time or sequence. An
  attacker who sends 65,536 packets with fresh random nonces evicts any target
  nonce, after which the original packet replays successfully. The module's own
  test `window_evicts_oldest_when_full` demonstrates exactly this
  (`src/replay.rs:163-191`). A proper sliding-window-over-sequence-numbers design
  is not floodable.
- **Not applied to Sphinx.** The window keys on the 24-byte transport-cell nonce.
  Sphinx packets are identified by `alpha`, and `process_sphinx_packet`
  (`src/sphinx.rs:424`) performs **no replay check at all**. Sphinx replay is a
  classic tagging/confirmation attack: replaying a captured packet reproduces the
  same routing decision at every hop, letting an adversary confirm a path.
- **Persistence broken on Windows.** `replay_path_for_port` uses bare
  `env::var("HOME")` (`src/replay.rs:114`), so on Windows the window never loads or
  saves and resets on every restart (S-06).
- **Memory.** ~4 MB resident per node for duplicate storage of the same nonces in
  both structures (**E-07**, Low).

### 7.6 Latent Panic Hazard — **I-05 (Low)**

`pq_encapsulate` and `pq_decapsulate` (`src/crypto.rs:33-42`, `83-92`) use
`clone_from_slice`, which **panics** on length mismatch rather than returning an
error, despite both functions having `Option` return types that suggest otherwise.

All current call sites are guarded — `node.rs:1411` checks the exact expected
length, and `PqHopSpec.mlkem_ek` originates from `zero_dns`'s fixed
`Option<[u8; 1184]>` — so this is **not currently exploitable**. It is a latent
hazard: any future call site that forgets the length check converts a malformed
packet into a node crash. The length check belongs inside the function.

---

## 8. Hidden Service (`.zero`) Review

### 8.1 Architecture as Implemented

Two-step DHT resolution (`src/node_ads.rs:513-600`):

```
Step 1:  dht_key_for_domain("blog.zero")        → ZeroDnsRecord{ value = hex(service_pubkey) }
Step 2:  dht_key_for_domain("hs<spk_hex>.zero") → ZeroDnsRecord{ value = hex(descriptor) }
```

Introduction and rendezvous follow the Tor pattern: the service registers at
introduction points (`intro_point.rs`, `intro_circuit.rs`), the client deposits a
rendezvous cookie (`rendezvous.rs`, `rendezvous_circuit.rs`), and INTRODUCE1/2 and
RENDEZVOUS1/2 messages ride inside existing Sphinx or relay payloads
(`src/packet.rs:317-536`). `hs_vanguard.rs` implements vanguard pinning for
service-side circuits.

### 8.2 Findings

**S-04 (High) — `.zero` names have no ownership binding.**

`publish_hs_name_record` (`src/node_ads.rs:519-550`) constructs a record with
`owner_pubkey = signing_key.verifying_key()` — **the publisher's own key** — and
signs it with that same key. `ZeroDnsRecord::verify()` (`src/zero_dns.rs:209-239`)
checks the signature against `self.owner_pubkey`, i.e. the key embedded in the
record. **Any record self-verifies.**

There is no first-registration registry, no proof of prior ownership, and no
challenge. Anyone can publish a record for `blog.zero` pointing at a service key
they control. `lookup_descriptor` resolves via
`records.into_iter().find(|r| r.record_type == ZeroDnsType::HiddenService)` — the
**first** matching record from whichever DHT nodes answer. Name resolution is a
race, and an adversary who is closer in DHT keyspace or replicates more aggressively
wins it.

This reintroduces exactly the trusted-naming problem that onion addressing was
invented to eliminate.

**A-15 (High) — the `.zero` address is not self-authenticating, and is 80 bits.**

`HsIdentity::onion_address()` (`src/hidden_service.rs:135-144`) returns
`hex(BLAKE2b-80("zero-hs-v1-addr" ‖ verifying_key)) + ".zero"` — a 20-hex-character
address encoding **80 bits**.

Two distinct problems:

1. **80 bits is insufficient.** Tor v2 used 80-bit addresses and was deprecated
   specifically because of it. Birthday collisions are reachable at ≈2⁴⁰ work —
   trivial on commodity hardware.
2. **The address is never used as a binding anyway.** `lookup_descriptor` accepts
   either a 64-hex service pubkey or a human-readable domain. A 25-character
   `onion_address()` string matches the *domain* branch, so it resolves through the
   unauthenticated name-record path (S-04). The digest is generated, displayed to
   the user, and then plays no role in verifying that the returned descriptor
   belongs to the requested service.

Tor v3 makes the address *be* the public key (base32 of Ed25519 key + checksum +
version), so resolution requires no trusted mapping whatsoever. That property is
absent here.

**S-05 (High) — descriptors are decryptable by every HSDir; services are enumerable.**

`seal_with_sequence` (`src/zero_dns.rs:1318-1339`) derives the descriptor
encryption key as:

```
enc_key = BLAKE2b-256("zero-hs-v1-desc-enc" ‖ service_pubkey ‖ period)
```

`service_pubkey` is carried **in the clear** in the same descriptor, and `period` is
`created_at / DESCRIPTOR_ROTATION_SECS` — public. **Anyone holding the descriptor
can reconstruct the key and decrypt the introduction points.** Since every DHT node
storing the descriptor holds it, `encrypted_intro_points` provides no confidentiality
against the parties it most needs to resist.

Compounding this, the storage key is derived from the service pubkey directly —
`publish_descriptor` uses `domain = format!("hs{}.zero", hex::encode(&descriptor.
service_pubkey))` (`src/node_ads.rs:488`) — so **HSDirs can enumerate every hidden
service** they store and correlate descriptors to identities across rotation periods.

Tor v3 solves both with per-period **blinded keys**: the HSDir sees only a blinded
identifier and cannot derive the descriptor key without a client credential. Zero
Protocol has descriptor rotation (`DESCRIPTOR_ROTATION_SECS`) but no blinding, so
rotation changes the ciphertext without changing what the HSDir learns.

**S-09 (High) — hidden service private keys written to disk unprotected.**

```rust
fn generate_and_save(key_path: &std::path::Path) -> Self {
    let identity = Self::generate();
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(identity.signing_key.as_bytes());   // Ed25519 seed
    bytes.extend_from_slice(&identity.dh_secret.to_bytes());    // X25519 secret
    std::fs::write(key_path, &bytes)                            // ← raw, no protection
```
— `src/hidden_service.rs:117-131`

64 bytes of raw private key material, written with default permissions, with **no
`set_permissions(0o600)`** and no encryption. The struct's own doc comment
(line 37) states *"Generated once and saved to disk (DPAPI/Argon2id wrapped)"* —
which is false. `key_protect.rs` implements exactly the required Argon2id and DPAPI
wrapping and is simply not called from this path. Anyone who reads the file
**becomes** the hidden service.

**Positive findings.** The INTRODUCE2 replay window is well-designed — a
`VecDeque` + `HashSet` pair that never clears wholesale, with the reasoning
documented (*"prevents the temporary blind-spot a full clear() creates"*,
`src/hidden_service.rs:157-165`). Descriptor freshness gating for v3+
(`src/zero_dns.rs:1246-1254`) and monotonic sequence enforcement are correct.
`hs_vanguard.rs` shows awareness of service-side guard discovery attacks.

### 8.3 Should `.zero` Remain Independent of L1–L4?

**Architectural coupling exists today, and it is not clean.**

Points of coupling:

1. **Transport.** HS circuits ride the same Sphinx/relay data path, so `.zero`
   inherits the L1–L4 transport selection — and therefore the wire-image
   distinguishability of A-05 and the plaintext return path of C-01.
2. **Return path.** HS traffic returning through a rendezvous point traverses the
   same unencrypted reply mechanism.
3. **Discovery.** `.zero` name records share `ZeroDnsRecord` and the same DHT with
   node advertisements, so an HSDir is also a node-directory participant.
4. **Guard state.** `hs_vanguard.rs` maintains a separate vanguard store from
   `guard.rs`, and both are subject to S-06's Windows persistence failure.

**Recommendation for v2:** `.zero` should be **logically independent but
mechanically shared**. It should define its own security model — self-authenticating
addresses, blinded descriptor storage, its own guard/vanguard discipline — while
reusing the circuit and transport substrate through a *declared interface* rather
than by direct call into `node.rs`/`daemon.rs`. Specifically, the naming layer must
not depend on the L1–L4 privacy profile at all: a hidden service's security must not
change because the user moved from L2 to L4. That is not true today.

---

## 9. L1–L4 Privacy Review

### 9.1 Are They Protocol Differences or Policy Differences?

**They are declared as policy and implemented as protocol.**

`privacy.rs` presents the levels as pure policy functions on an enum — the right
pattern. But two of those functions return values that change the **wire format**:

- `transport_type()` (`src/privacy.rs:154-161`) returns `Raw` / `Obfs4Lite` /
  `TlsCover`. These are three **different framings on the wire**.
- `hop_roles()` (line 68-75) returns paths of length 1, 3, 4, 4.

Everything else — delays, cover intervals, circuit counts, client-side jitter — is
genuine policy that does not alter packet structure.

### 9.2 Do They Expose Distinguishable Wire Images? — **A-05 (High): Yes**

| Level | Framing | Hops | Cover | Delay profile | Observable signature |
|---|---|---|---|---|---|
| L1 | Raw | 1 | No | None | Bare Zero protocol bytes |
| L2 | Obfs4-Lite | 3 | No | None | **Constant 4-byte magic** + 32 B header |
| L3 | TLS-Cover | 4 | 40 ms | exp(μ=20 ms), 22% at 30 ms | TLS records over UDP; 25 pkt/s floor |
| L4 | TLS-Cover | 4 | 200 ms | exp(μ=200 ms), 22% at 300 ms | TLS records over UDP; 5 pkt/s floor + loops |

A passive observer distinguishes L1 from L2 from {L3,L4} on the **first packet**,
and L3 from L4 within one second by cover cadence. The anonymity set is therefore
partitioned four ways before any traffic analysis begins — and the partition is
**inversely correlated with population size**: L4 users, who need anonymity most,
are the smallest and most conspicuous set.

### 9.3 Do They Leak Metadata? — Yes

- Cover interval (40 ms vs 200 ms) directly identifies L3 vs L4 (**S-07**
  additionally makes cover packets individually identifiable).
- Loop traffic is L4-exclusive (`loop_traffic_enabled()`, line 172-174).
- Circuit count is 1 for L1/L2 and 3 for L3/L4 (line 136-143) — observable as
  simultaneous flows to distinct guards.
- Hop count is directly recoverable from Sphinx payload length (**S-02**).

### 9.4 The L4 Guard Inversion — **A-04 (High)**

```rust
Self::L2MultiHop     => &[HopRole::Entry, HopRole::Relay, HopRole::Exit],
Self::L3SelectiveMix => &[HopRole::Entry, HopRole::Relay, HopRole::Mix, HopRole::Exit],
Self::L4FullMix      => &[HopRole::Mix, HopRole::Mix, HopRole::Mix, HopRole::Exit],
```
— `src/privacy.rs:71-73`

L2 and L3 begin with `Entry` (which maps to the persisted guard). **L4 does not.**
Its first hop is a `Mix`, selected fresh per circuit.

Guards exist because an adversary controlling a fraction *f* of the network sees a
user's entry point with probability *f* per circuit; with rotation, the probability
of *ever* being observed converges to 1. Tor's guard design accepts a fixed *f*
chance of a bad guard in exchange for bounding long-term exposure.

By removing the guard at L4, the protocol gives its highest-privacy users the
**worst** long-term exposure profile. Combined with three circuits per level
(tripling the rotation rate) and S-06 (guards not persisting on Windows at all),
the level marketed as "Maximum" is, against a patient Sybil adversary, the weakest.

### 9.5 L1 as a "Privacy Level" — **P-01 (Medium, Product/UX)**

L1's path is `[Exit]` — a single hop. That node sees the client's real IP **and**
the destination simultaneously. L1 provides encryption in transit and nothing else.
`mode_name()` is honest ("Direct Encrypted Tunnel"), but presenting it as level 1 of
a 4-level *privacy* scale implies a spectrum where the bottom rung is "some privacy."
It is zero anonymity, and users choosing "L1 for speed" are likely to misread that.

### 9.6 Claim-vs-Implementation Gaps — **P-02 (Medium, Product/UX)**

`LevelDescription`'s `Display` impl (`src/privacy.rs:330-400`) prints, to users:

- `Batch min: 1 pkts` — batching does not occur (A-02).
- `Max delay: 50ms` for L3 — `max_mix_delay` is never consulted when lambda > 0.
- `Cover traffic: ON` — cover is emitted but is trivially filterable (S-07).
- `Transport: tls-cover` — is TLS record framing over UDP, not TLS (A-06).

### 9.7 Should They Be Unified? — **Recommendation**

**Yes — unify the wire image; keep the policy dial.**

The target property is that **all levels are indistinguishable on the wire**, with
levels differing only in parameters an observer cannot measure without already
having compromised a node. Concretely, for the v2 architecture to consider:

1. **One transport for all levels.** Pick a single framing and use it universally.
   Level must not be inferable from framing.
2. **One path length for all levels** (or padded routing headers that hide the
   actual length — which Sphinx already does correctly in `beta`, and which S-02
   currently undoes in the payload).
3. **Cover traffic at a uniform rate across levels**, emitted from the *same socket*
   and *inside* the same encryption as real traffic, so it is indistinguishable by
   construction rather than by policy.
4. **Levels become latency/bandwidth budgets**, not protocol variants — e.g. a
   single delay parameter λ that the client chooses, invisible to an observer
   because all packets look identical and cover fills the difference.

This is the single highest-leverage architectural change available, because it
simultaneously addresses A-05, A-04, S-07, P-01 and P-02.

---

## 10. Performance Engineering Review

All items here are **Engineering** or **Performance** findings, explicitly *not*
protocol findings, per the audit brief.

### E-01 (Performance, Medium) — PQ-Sphinx trial decapsulation is 4× overhead

`process_pq_sphinx_v2` (`src/pq_sphinx.rs:455-474`) iterates all `MAX_HOPS = 4` CT
slots. ML-KEM's **implicit rejection** means `pq_decapsulate` returns
`Some(pseudorandom_secret)` for *every* slot including random-filled ones — it never
returns `None` for a well-formed-length input. Consequently the relay performs, per
packet: 4 ML-KEM-768 decapsulations, 4 hybrid-secret derivations, 20 BLAKE2b key
derivations, and 4 BLAKE2b MACs over 288 bytes — where 1 of each would suffice if
position were known.

ML-KEM-768 decapsulation is the dominant cost. At even modest packet rates this
becomes the relay's bottleneck. (The prior audit log correctly notes the trial loop
is *constant-time by construction*; that property is preserved by any fix that keeps
the number of decapsulations fixed.)

### E-02 (Engineering, Low) — Redundant hop-key derivation

`derive_hop_keys` is invoked ~19 times when building a 4-hop V1 packet — in the
alpha loop (`sphinx.rs:332`), the filler loop (line 261, O(n²)), the beta loop
(line 350), the payload loop (line 372), and for the exit reply key (line 381).
Four invocations would suffice. Each performs 5 BLAKE2b hashes, so ~95 hashes are
computed where 20 are needed. Same pattern in `pq_sphinx.rs`.

### E-03 (Performance, Low) — `compute_filler_start` is O(n²) with per-iteration allocation

`src/sphinx.rs:243-273`: for each `(j, k)` pair the function re-derives hop keys,
heap-allocates `vec![0u8; ks_needed]` (up to 256 bytes), and re-initialises a
ChaCha20 instance to generate keystream it then discards most of. For `n = 4` this
is 6 allocations and 6 cipher initialisations per packet built.

### E-04 (Performance, High) — Reply MAC verification is a linear scan with per-probe logging

`src/daemon.rs:2803-2824`: for each inbound `MSG_SPHINX_REPLY`, the client iterates
**every key in every circuit's reply-key window**, computing a fresh BLAKE2b MAC
over the full 1,024-byte body for each — and emits **two `eprintln!` calls per key
probed**. With 3 circuits and a window of *N*, that is 3*N* one-kilobyte hashes and
6*N* formatted stderr writes **per received packet**. At L3's 25 pkt/s this is a
dominant cost and will visibly degrade throughput.

The reply carries no circuit identifier, which is why the scan exists. A v2 design
should carry an opaque, unlinkable reply tag so lookup is O(1).

### E-05 (Engineering, Medium) — Hot-path logging density

`src/node.rs` contains 179 `eprintln!`/`println!` calls and `src/daemon.rs` 208,
concentrated on packet-processing paths. Several print key material prefixes:

```rust
"[REPLY_DIAG][client] window[{}] key[{}]={:02x}{:02x}{:02x}{:02x}…"
"[REPLY_DIAG][exit-sphinx] k_reply={:02x}{:02x}{:02x}{:02x}…"
```

Four bytes of a 32-byte key is not immediately exploitable, but key material should
never reach logs. Beyond that, unbuffered stderr writes are synchronous syscalls on
the packet path — an unconditional per-packet cost. Diagnostic scaffolding
(`[L2_ICMP_TRACE]`, `[REPLY_DIAG]`, `[DIAG]`) from debugging sessions has been left
in place.

### E-06 (Performance, Medium) — PQ-Sphinx V2 header exceeds path MTU

`PQ_SPHINX_V2_HEADER_LEN = 4,673` bytes (`src/pq_sphinx.rs:57`) plus a
1,024-byte payload plus per-hop AEAD growth ≈ 5,760 bytes on the wire. Every packet
fragments across ~4 IP datagrams. Fragment loss destroys the whole packet, and
fragmented UDP is dropped outright by many middleboxes — the very networks
obfuscation targets. V1 explicitly tuned `MAX_HOPS = 4` to fit one Ethernet frame
(`src/sphinx.rs:16`); V2 abandons that constraint without acknowledging it.

### E-07 (Performance, Low) — Replay window memory

`ReplayWindow` stores each nonce twice (in `HashSet` and `VecDeque`), ~4 MB per
node at `WINDOW_SIZE = 65,536` as the module documents (`src/replay.rs:13`). A
sequence-number sliding window would use a few hundred bytes.

### E-08 (Engineering, Low) — Ratchet lookahead re-derivation

`ensure_lookahead` (`src/crypto.rs:467-478`) re-derives from
`self.lookahead.back()` on each call, and `commit_epoch` calls it after every
advance. Under normal operation this recomputes keys already present.

### E-09 (Engineering, Low) — Per-call base64 table construction

`base64_decode` (`src/transport.rs:266-294`) builds a 256-byte lookup table on every
invocation. `HttpCover` is not wired into `transport_type()`, so this is currently
unreachable — noted for completeness.

### Performance Summary

| Finding | Layer | Impact | Phase |
|---|---|---|---|
| E-04 | Client inbound | **High** — dominant per-packet cost | Engineering Design Document |
| E-01 | Relay | **Medium** — 4× KEM work | During Architecture Design |
| E-06 | Transport | **Medium** — guaranteed fragmentation | During Architecture Design |
| E-05 | Node + client | **Medium** — syscall per packet | Implementation |
| E-02, E-03, E-07, E-08, E-09 | Various | **Low** | Implementation |

---

## 11. Maintainability Review

### M-01 (Maintainability, High) — Two divergent module trees

`main.rs` declares 62 modules; `lib.rs` declares 40. Twenty-three modules exist only
in the binary, including the **entire client daemon, node data plane transport, and
all privacy-policy logic**. Integration tests under `tests/` link against the
library and therefore **cannot test any of it**. The 84 integration test files
exercise crypto, Sphinx, hidden services and DHT — but not `daemon.rs`, `node.rs`,
`privacy.rs`, `guard.rs`, `morphing.rs` or `transport.rs`.

This directly explains how findings C-01, C-02, S-07 and A-02 survived a 1,648-test
suite: **the code containing them is not reachable from the test harness.**

### M-02 (Maintainability, High) — Dead code presenting as implementation

`src/mixnet.rs` (286 lines) and `src/types.rs` (101 lines) are compiled by neither
tree. `mixnet.rs` contains the batching mix engine the documentation describes.
A reader — including an external auditor — would reasonably take it as the
implementation. Three divergent copies of mixing parameters now exist (§4.1).

**Recommendation:** delete both files before the architecture redesign begins, so
the v2 specification is written against what actually runs.

### M-03 (Maintainability, High) — God modules

| Module | Lines | Concerns interleaved |
|---|---|---|
| `daemon.rs` | 4,676 | IPC, handshakes, circuits, TUN, NAT, health, reply verification |
| `node.rs` | 2,961 | Socket loop, all message types, sessions, mixing, forwarding, exit |
| `zero_dns.rs` | 1,607 | DNS records, HS descriptors, cookies, replay cache |
| `deep_tests.rs` | 1,451 | Test code shipped in the binary |
| `main.rs` | 1,409 | CLI, subcommands, key management |

`node.rs`'s receive loop dispatches on message type over ~1,000 lines with
`continue`-based flow. No reviewer can hold the reply path, mix queue, session table
and reverse-route table in view simultaneously — which is why the return path went
unencrypted without anyone noticing.

### M-04 (Maintainability, Medium) — `#![allow(dead_code)]` masking orphans

Applied at module scope in `packet.rs`, `transport.rs`, `pq_sphinx.rs`,
`hidden_service.rs`, `replay.rs`, `ipc.rs` and others. This is what allowed
`transport.rs`'s `wrap`/`unwrap`/`derive_transport_key` to become `#[cfg(test)]`-only
— the unified transport API exists **only for tests**; production code calls
`morphing.rs` instead. The abstraction the module advertises is not the one in use.

### M-05 (Maintainability, Medium) — Non-hermetic test in the suite

`r18_full_ops_assessment_no_fail_subsystems`
(`tests/release18_operations_tests.rs:314-327`) calls `run_ops_assessment()`, which
calls `collect_deployment_inventory().await` — **probing live production nodes over
the network**. It fails deterministically (3/3 runs) in any environment without
reachability to those hosts.

Measured baseline: **1,647 pass / 1 fail**. CI runs `cargo test --all-targets` on
GitHub runners, so this test's result depends on production node uptime rather than
on the code under test. Network-dependent assertions belong behind a feature flag or
`#[ignore]`.

### M-06 (Maintainability, Low) — Stale audit log

`SECURITY_AUDIT_LOG.md` (2026-07-15) lists five zeroize findings as OPEN and states
*"No `zeroize` crate present in `Cargo.toml`."* `Cargo.toml:29` now declares
`zeroize` with `zeroize_derive`, and `SessionKeys` carries `ZeroizeOnDrop`
(`src/crypto.rs:129`). Two of the five (`PqKeyPair::dk`, `RatchetState` manual
loops) genuinely remain open — but a reader cannot distinguish fixed from open
without re-deriving it. An append-only log needs status updates to stay useful.

### M-07 (Maintainability, Low) — Documentation sprawl

`docs/archive/` holds 245 historical documents across `Security/`, `TLS/`,
`audit-trails/`, `beta-reports/`, `release-history/` and `subsystems/`. `README.md`
and `README1.md` are byte-identical 67 KB duplicates, and `docs/archive/` holds two
further README copies. `CLAUDE.md` is 98 KB. The signal-to-noise ratio makes it
genuinely difficult to determine which document describes current behaviour — a
material obstacle for an external auditor.

### M-08 (Maintainability, Medium) — Pre-release dependency on the PQ critical path

`Cargo.toml:16` pins `ml-kem = "=0.3.0-pre"`. The CI configuration acknowledges this
(*"WATCH: ml-kem is pinned to a pre-release crate version… do not bump this pin
without a coordinated wire-compat check"*). A pre-release crate underpins all
post-quantum security, with no stable upgrade path and a known wire-compatibility
risk on bump.

### M-09 (Maintainability, Low) — Stale constants and comments in `sphinx.rs`

The module header claims *"Fixed header size (576 bytes)"*, and inline comments
state `BETA_LEN // 512`, `HEADER_LEN // 576`, `SPHINX_LEN // 1600`
(`src/sphinx.rs:8, 20, 22, 24`). Actual values with `MAX_HOPS = 4` are 256, 320 and
1,344 — as the tests correctly assert (`sphinx.rs:598-627`). The comments describe
an earlier `MAX_HOPS = 8` design.

### Testability Assessment

| Aspect | Rating | Note |
|---|---|---|
| Unit coverage of primitives | **Strong** | Crypto, Sphinx, packet, replay all well covered incl. negative cases |
| Integration coverage of protocol | **Weak** | Data plane unreachable from `tests/` (M-01) |
| Negative/adversarial testing | **Good** | Tampered alpha/gamma/beta, wrong keys, truncation |
| Hermeticity | **Weak** | M-05 |
| Property-based / fuzz testing | **Absent** | No `proptest`/`quickcheck`/`cargo-fuzz` |
| Cross-implementation KATs | **Partial** | `kx_kat_tests.rs`, `scalarmult_kat_tests.rs` present; no Sphinx test vectors |

---

## 12. Risk Matrix

### 12.1 Severity × Likelihood

| | **Likelihood: High** | **Likelihood: Medium** | **Likelihood: Low** |
|---|---|---|---|
| **Critical** | C-01 (plaintext return path) | C-02 (0x05 TUN injection) | — |
| **High** | S-01, S-02, S-06, S-07, S-08, A-01, A-02, A-03, A-05, E-04 | S-03, S-04, S-05, S-09, S-10, S-11, A-04, A-06, A-09, A-15 | M-01, M-02, M-03 |
| **Medium** | E-05, P-01, P-02 | A-08, A-10, A-11, A-13, A-14, E-01, E-06, I-03, M-04, M-05, M-08 | — |
| **Low** | E-02, E-03, E-07, E-08 | A-12, I-05, I-12, M-06, M-07, M-09 | E-09 |
| **Informational** | — | I-01, I-02, I-04, I-06, I-07, I-08, I-09, I-10, I-11, I-13, I-14 | — |

*Likelihood is the probability the issue is reachable by its relevant adversary
under normal operation, not the probability of exploitation attempt.*

### 12.2 Risk by Layer

| Layer | Critical | High | Medium | Low | Info | Aggregate |
|---|---|---|---|---|---|---|
| L0 Infrastructure | 0 | 1 | 1 | 1 | 1 | **Medium** |
| L1 Transport | 0 | 3 | 1 | 0 | 1 | **High** |
| L2 Cryptography | 0 | 2 | 2 | 2 | 8 | **High** |
| L3 Routing | 0 | 3 | 3 | 1 | 2 | **High** |
| L4 Privacy | **2** | 5 | 1 | 0 | 0 | **Critical** |
| L5 Hidden Services | 0 | 4 | 0 | 0 | 0 | **High** |
| L6 Privacy Profiles | 0 | 2 | 2 | 0 | 0 | **High** |
| L7 Performance | 0 | 0 | 4 | 5 | 0 | **Medium** |
| L8 Maintainability | 0 | 3 | 3 | 3 | 0 | **High** |

*Layer totals exceed the 61 register entries because cross-cutting findings are
counted in every layer they affect (e.g. S-06 appears under both L0 and L3).*

### 12.3 Deployment Risk Statement

**The protocol must not be deployed for users with genuine threat models until
C-01 and C-02 are resolved.** C-01 means every relay reads returning traffic in
cleartext; C-02 means any party reaching the client's UDP port can inject packets
into the user's network stack. Either alone disqualifies production use.

**The protocol is not ready for academic publication or independent audit** in its
current form: S-01 and S-02 mean the Sphinx implementation does not provide Sphinx's
defining property, and A-01/M-01/M-02 mean a reviewer cannot determine from the
repository which code is live.

---

## 13. Findings by Priority

### Priority 1 — Before Architecture Redesign

These must be understood and decided upon before the v2 specification is written,
because the architecture's shape depends on the answers.

| ID | Cat | Sev | Title |
|---|---|---|---|
| **C-01** | Critical Security | Critical | Return path carries plaintext IP packets at every hop |
| **C-02** | Critical Security | Critical | Legacy `MSG_SPHINX` (0x05) replies bypass MAC → remote TUN injection |
| **S-01** | Security | High | PQ-Sphinx leaves 3,264 header bytes constant across hops |
| **S-02** | Security | High | Sphinx payload length encodes remaining hop count |
| **A-01** | Architecture | High | Mix engine (`mixnet.rs`) is dead code; three divergent policy copies |
| **A-02** | Architecture | High | `batch_min = 1` — no batching or reordering occurs |
| **A-04** | Architecture | High | L4 has no guard — worst long-term exposure at highest level |
| **A-05** | Architecture | High | Privacy level is externally classifiable from the wire image |
| **M-01** | Maintainability | High | Two module trees; data plane untestable from `tests/` |
| **M-02** | Maintainability | High | Dead code presents as the implementation |

### Priority 2 — During Architecture Design

| ID | Cat | Sev | Title |
|---|---|---|---|
| **S-03** | Security | High | Handshake downgrade: server-side silent 0x31→0x30 fallback |
| **S-04** | Security | High | `.zero` names have no ownership binding — hijackable |
| **S-05** | Security | High | Descriptors decryptable by every HSDir; services enumerable |
| **S-07** | Security | High | Cover traffic distinguishable by port, first byte and length |
| **S-08** | Security | High | obfs4-lite session-constant magic tags every packet |
| **S-11** | Security | High | Replay window floodable; Sphinx has no replay check |
| **A-03** | Architecture | High | Truncated exponential delay — 22% of packets share one delay |
| **A-06** | Architecture | High | "TLS cover" is TLS framing over UDP — matches no real protocol |
| **A-09** | Architecture | High | No route diversity constraints (subnet/AS/family) |
| **A-15** | Architecture | High | `.zero` address is 80-bit and not self-authenticating |
| **A-08** | Architecture | Medium | Directory is sole trust root; TOFU pin has no rotation path |
| **A-11** | Architecture | Medium | Symmetric ratchet provides FS but no post-compromise security |
| **E-01** | Performance | Medium | PQ-Sphinx trial decapsulation is 4× KEM work per packet |
| **E-06** | Performance | Medium | V2 header 4,673 B — guaranteed IP fragmentation |
| **I-03** | Informational | Medium | Transport keys are classical-only, not hybridised |

### Priority 3 — Engineering Design Document

| ID | Cat | Sev | Title |
|---|---|---|---|
| **S-06** | Security | High | Guard/vanguard/replay persistence broken on Windows |
| **S-09** | Security | High | HS private keys written to disk raw, no permissions |
| **S-10** | Security | High | Vanguard TTL can be negative → pinning defeated ~50% of the time |
| **E-04** | Performance | High | Reply MAC verification: O(N) 1 KiB hashes + 6N stderr writes/packet |
| **A-10** | Architecture | Medium | Reverse routes keyed by source address; port used as circuit ID |
| **A-13** | Architecture | Medium | Liveness updated by MAC-failed packets |
| **A-14** | Architecture | Medium | Mix queue only flushed on arrival — stalls when idle |
| **M-03** | Maintainability | High | God modules (`daemon.rs` 4,676 / `node.rs` 2,961) |
| **M-05** | Maintainability | Medium | Non-hermetic test probes live production nodes |
| **M-08** | Maintainability | Medium | `ml-kem` pinned to a pre-release version |

### Priority 4 — Implementation

| ID | Cat | Sev | Title |
|---|---|---|---|
| **E-05** | Engineering | Medium | 387 hot-path log calls; key prefixes printed |
| **P-01** | Product / UX | Medium | L1 presented as a privacy level but offers zero anonymity |
| **P-02** | Product / UX | Medium | `describe()` reports batching/delays that don't occur |
| **M-04** | Maintainability | Medium | `#![allow(dead_code)]` masking orphaned APIs |
| **E-02, E-03, E-07, E-08, E-09** | Engineering | Low | Redundant derivation, O(n²) filler, window memory, per-call base64 table |
| **A-12** | Architecture | Low | Single unreachable guard pick aborts connection setup |
| **I-05** | Informational | Low | `pq_*` use panicking `clone_from_slice` behind `Option` returns |
| **I-12** | Informational | Low | `PqKeyPair::dk` unzeroized; ratchet uses manual zero loops |
| **M-06, M-07, M-09** | Maintainability | Low | Stale audit log, doc sprawl, stale constants |

### Priority 5 — Future Enhancement

| ID | Cat | Sev | Title |
|---|---|---|---|
| **I-01** | Informational | Info | `derive_confirmation_mac` prefix-MAC → keyed BLAKE2b |
| **I-02** | Informational | Info | `"hybrid_key: "` label inconsistent with `zero-*-v1` convention |
| **I-04** | Informational | Info | Lexicographic key sort → role-labelled KDF |
| **I-06** | Informational | Info | 8-byte ML-KEM "spot check" is meaningless validation |
| **I-07** | Informational | Info | `encode_addr` silently truncates >31 B — IPv6 unsupported |
| **I-08** | Informational | Info | `is_reachable` accepts a datagram from any source |
| **I-09** | Informational | Info | Modulo bias in weighted node selection |
| **I-10** | Informational | Info | `DirectoryClient::new` panics on malformed URL |
| **I-11** | Informational | Info | `http_wrap` hardcodes `Host: cdn.zero-protocol.net` |
| **I-13** | Informational | Info | V2 omits the low-order X25519 check V1 performs |
| **I-14** | Informational | Info | Ratchet epoch is `u16` and wraps |

---

## 14. Items That Should Not Change

These are load-bearing and correct. The v2 architecture should preserve them
explicitly, and the specification should record *why*.

### 14.1 Cryptographic Primitives — Keep All

X25519, ML-KEM-768, Ed25519, XChaCha20-Poly1305, ChaCha20, BLAKE2b and Argon2id are
the right choices for this system. The hybrid X25519 + ML-KEM-768 construction is
the correct approach to post-quantum migration (secure if *either* component holds).
**No primitive needs replacing.**

### 14.2 Sphinx Header Construction

`compute_filler_start`, per-hop alpha blinding, the MAC-chained beta, and the
zero-padded shift-and-append are a faithful, correct implementation of the Sphinx
header. Tests confirm round-trip integrity at 1, 2 and 4 hops and per-hop alpha
re-randomisation. **The header design is sound; only the payload transformation
(S-02) and the PQ CT array (S-01) need rework.**

### 14.3 Key Derivation Discipline

The `derive_hop_keys` pattern — one independent BLAKE2b invocation per purpose with
a prefix-free label — is textbook-correct and should become the project-wide
standard. The `zero-<component>-v<n>-<purpose>` naming convention is good and should
be applied to the remaining stragglers (I-02).

### 14.4 Constant-Time Discipline

Every MAC comparison uses `subtle::ct_eq`. This was verified at
`sphinx.rs:131`, `sphinx.rs:438`, `crypto.rs:79`, `pq_sphinx.rs:465` and the IPC
token path. **Preserve without exception.**

### 14.5 BLAKE2b Native Keyed Mode in `compute_mac`

`src/sphinx.rs:193-208` uses `Blake2bMac<U32>` with the key as a dedicated key
parameter, not a message prefix. Correct; keep.

### 14.6 Low-Order Point Rejection

The `if dh.as_bytes() == &[0u8; 32]` guard at every X25519 operation in `sphinx.rs`
and `crypto.rs`. Keep, and extend to the two V2 sites that omit it (I-13).

### 14.7 Fail-Closed Consensus Verification

`src/directory.rs:255-271` rejects unsigned, wrongly-signed, or unparseable
consensus documents rather than degrading. This is the correct posture and was a
deliberate remediation (F1). **Preserve the fail-closed default** while adding a key
rotation path (A-08).

### 14.8 Version-Byte Protocol Negotiation

The `PqSphinxPacket` version byte with an explicit `NotV2(u8)` result
(`src/pq_sphinx.rs:189`, `442-444`) is a clean, extensible versioning pattern.
Generalise it — but see S-03: version negotiation must be **authenticated** and
must not permit silent server-initiated downgrade.

### 14.9 The `privacy.rs` Policy-Centralisation Pattern

Declaring all level-varying behaviour as pure functions on one enum in one module is
the right structure. The v2 design should keep the pattern and change *what the
functions return* (§9.7) — not abandon centralisation.

### 14.10 `pq_kdf.rs` as a Shared-Implementation Pattern

A module existing solely so both sides of a protocol share one canonical
implementation, with tests asserting agreement, is exactly right. **Generalise this
to every two-sided computation in v2.**

### 14.11 The INTRODUCE2 Replay Window

`VecDeque` + `HashSet` with no wholesale clear, and the reasoning documented in the
source (`src/hidden_service.rs:157-165`). Correct; use it as the template for the
transport replay window rework (S-11).

### 14.12 Negative Test Discipline

Tests for tampered alpha, tampered gamma, tampered beta, wrong-key AEAD failure,
truncated inputs and replay rejection. This culture is a genuine asset — **extend it
to the data plane once M-01 makes that reachable.**

---

## 15. Items Requiring Architecture Redesign

These cannot be fixed by patching; they require the v2 specification to make a
different structural decision.

### 15.1 The Return Path (C-01) — **Highest Priority**

The reverse direction needs a first-class cryptographic design. The current
authenticate-only reply is not a bug in an otherwise-correct design; **the return
path was never designed**. The v2 specification must define:

- A per-hop encryption scheme for replies. Candidates: **SURBs** (single-use reply
  blocks, the Sphinx-native answer), or per-hop symmetric layering using keys
  established during circuit construction (the Tor answer).
- A reply identifier that is unlinkable across hops but allows O(1) lookup at the
  client (which also resolves E-04).
- Length invariance on the return path, matching the forward path.

This single decision determines whether Zero Protocol is an onion-routing system.

### 15.2 Sphinx Payload Transformation (S-02)

Per-hop AEAD is the wrong primitive for the Sphinx payload because it is not
length-preserving. The v2 design must adopt a **length-preserving wide-block
transformation** — LIONESS as in the Sphinx paper, or an AEZ-style construction —
so the packet is bitwise constant-size at every hop. This is a wire-breaking change
and must be specified before implementation.

### 15.3 The PQ-Sphinx Header (S-01, E-01, E-06)

Three interlocking problems — unchanged CT slots, 4× trial decapsulation, and 4,673
bytes of header — share one root cause: **carrying a full ML-KEM ciphertext per hop
in a flat array**. The v2 design should evaluate alternatives:

- A single KEM encapsulation to the first hop with symmetric derivation onward.
- Re-randomising *all* slots at every hop (fixes S-01, worsens E-01).
- A KEM-derived routing secret carried in `beta` rather than as a parallel array.
- Accepting a shorter path length for the PQ profile.

This must be decided at architecture time; it is not an implementation detail.

### 15.4 Unified Wire Image Across Privacy Levels (A-05, A-04, S-07, P-01)

Per §9.7: one transport, one path length (or padded), uniform cover, with levels
becoming invisible latency/bandwidth budgets. This is the highest-leverage single
change in the audit.

### 15.5 The Mixing Design (A-01, A-02, A-03, A-14)

The v2 specification must state explicitly which mix strategy it adopts —
continuous-time (Poisson/stop-and-go) or batch (threshold/timed pool) — and derive
its parameters from a stated adversary model rather than from tuning. If
continuous-time, delays must not be truncated (A-03), and the batching vocabulary
must be removed from the documentation. If batch, a real batching implementation is
required. **The current state — batch vocabulary, continuous-time implementation,
truncated distribution, dead batching code — is the worst of both.**

### 15.6 The `.zero` Naming and Descriptor Model (S-04, S-05, A-15)

Requires a coherent redesign, not three patches:

- **Self-authenticating addresses.** The address should encode the full public key
  (Tor v3 style), removing the need for a trusted name mapping entirely.
- **Blinded descriptor storage.** Per-period key blinding so HSDirs cannot identify
  or enumerate services, nor decrypt intro points.
- **A decision on human-readable names.** If `blog.zero` is a product requirement,
  it needs a real ownership mechanism (first-registration with proof-of-continuity,
  a consensus-anchored registry, or an explicit petname layer that is *local* and
  never trusted). If it is not required, drop it — self-authenticating addresses
  need no naming layer.

### 15.7 Handshake Version Negotiation (S-03)

The v2 design must define **one** handshake with authenticated version negotiation
and **no** silent fallback. A client requesting authentication must fail closed if
authentication is unavailable. Legacy `0x01`/`0x04`/`0x30` acceptance should be
removed at a defined flag day.

### 15.8 Trust Root Plurality (A-08)

Three discovery mechanisms exist but the directory remains the sole authority for
node identity. v2 should specify whether the target is a single signed consensus
with a rotation path (Tor's directory-authority model), a threshold of independent
authorities, or genuinely decentralised discovery with per-node certificates —
and then use one, with the others as availability fallbacks only.

### 15.9 Route Selection Policy (A-09)

Diversity is a protocol property, not a tuning parameter. v2 must specify subnet
(/16), AS, and operator-family constraints, plus a bandwidth-weighting scheme
resistant to self-reported values.

### 15.10 Post-Compromise Security (A-11)

Decide whether PCS is in scope. If yes, the ratchet needs a DH component
(Double-Ratchet style). If no, document the limitation explicitly so users and
reviewers are not misled by the phrase "forward secrecy" doing double duty.

---

## 16. Items Requiring Engineering Optimisation

These are correct-by-design and wrong-by-implementation. They belong in the
Engineering Design Document, not the architecture specification.

| ID | Item | Approach | Expected gain |
|---|---|---|---|
| **E-04** | Reply MAC linear scan + per-probe logging | O(1) lookup via an unlinkable reply tag (falls out of the §15.1 redesign); remove per-probe logging | Largest single client-side win |
| **E-01** | 4× ML-KEM trial decapsulation | Position hint in an authenticated field, or restructure per §15.3 | ~4× relay CPU on PQ path |
| **E-05** | 387 hot-path log calls | Structured levelled logging (`tracing`), compile-time gating, zero key material | Removes a syscall per packet |
| **E-02** | ~19 `derive_hop_keys` calls per build | Compute once per hop, pass by reference | ~75 fewer BLAKE2b per packet |
| **E-03** | O(n²) filler with per-iteration allocation | Hoist key derivation; reuse one keystream buffer | 6 allocations + 6 cipher inits saved per packet |
| **E-06** | 4,673-byte V2 header | Architecture-level (§15.3); interim: reduce `MAX_HOPS` for the PQ profile | Eliminates fragmentation |
| **E-07** | 4 MB replay window | Sequence-number sliding window (also fixes S-11) | ~4 MB → ~1 KB per node |
| **E-08** | Ratchet lookahead re-derivation | Cache derived keys; derive only on advance | Minor |
| **E-09** | Base64 table per call | `const` table | Negligible (unreachable path) |
| **M-03** | God modules | Decompose `daemon.rs`/`node.rs` along the v2 layer boundaries | Prerequisite for external audit |
| **M-01** | Dual module tree | Single library crate; thin binary. Data plane becomes testable | Prerequisite for data-plane testing |
| **M-05** | Non-hermetic test | `#[ignore]` or feature-gate network tests | Deterministic CI |

**Sequencing note:** M-01 should be done **first**. Until the data plane is
reachable from `tests/`, every subsequent fix in this table lands without test
coverage — which is how the current findings accumulated.

---

## 17. Proposed Roadmap (No Code)

Five stages. Each has a defined deliverable and an exit criterion. **No
implementation begins before Stage 3 completes.**

### Stage 0 — Baseline Consolidation (this document)

**Deliverable:** this audit, accepted as the v2 baseline.

**Also required before Stage 1:**
- Delete `src/mixnet.rs` and `src/types.rs` so the specification is written against
  what runs (M-02).
- Update `SECURITY_AUDIT_LOG.md` statuses (M-06).
- Consolidate `README.md` / `README1.md` and archive superseded documents (M-07).

**Exit:** the repository accurately represents its own behaviour.

---

### Stage 1 — Threat Model and Security Goals

**Deliverable:** `ZERO_PROTOCOL_V2_THREAT_MODEL.md`.

Must define:
- Adversary classes with an explicit **Sybil budget parameter** (§6.2).
- For each of confidentiality, integrity, unlinkability, unobservability and
  censorship-resistance: the guarantee, the adversary it holds against, and the cost.
- An explicit statement on post-compromise security (§15.10).
- **The wire image as a first-class protected asset** (§6.2).
- **The return path as an explicitly modelled direction** (§6.2).

**Exit:** every Priority 1 and 2 finding maps to a threat-model statement that
either justifies it or forbids it.

---

### Stage 2 — Architecture Specification

**Deliverable:** `ZERO_PROTOCOL_V2_ARCHITECTURE.md`.

Must resolve every item in §15, in this order (later decisions depend on earlier):

1. Return path construction (§15.1) — **blocks everything else**
2. Sphinx payload transformation (§15.2)
3. PQ-Sphinx header structure (§15.3)
4. Unified wire image and the meaning of L1–L4 (§15.4)
5. Mixing strategy and parameter derivation (§15.5)
6. Handshake and version negotiation (§15.7)
7. Trust root and route selection (§15.8, §15.9)
8. `.zero` naming and descriptor model (§15.6)
9. Post-compromise security decision (§15.10)

Must also define the **layer interfaces** that §4.3 found missing, so L2/L3/L4 can
be reasoned about — and tested — independently.

**Exit:** a reviewer can determine the wire format and security property of every
packet type from the specification alone, without reading code.

---

### Stage 3 — Architecture Validation

**Deliverable:** `ZERO_PROTOCOL_V2_VALIDATION.md`.

- Adversarial review of the specification against the Stage 1 threat model.
- Wire-image analysis: what does a passive observer see, per level, per direction?
- **Explicit re-check of every Priority 1 and 2 finding** against the new design.
- Where feasible, formal or symbolic analysis of the handshake and reply
  constructions (Tamarin/ProVerif) — high value given the return-path redesign.
- External review before implementation. This is the stage at which independent
  cryptographic input is most valuable and least expensive.

**Exit:** no Priority 1 or 2 finding survives in the specified design, and none of
§14's preserved properties has been lost.

---

### Stage 4 — Engineering Design Document

**Deliverable:** `ZERO_PROTOCOL_V2_ENGINEERING.md`.

- Module decomposition replacing the god modules (M-03), aligned to the Stage 2
  layer interfaces.
- **Single-crate structure** with a thin binary (M-01) — first change implemented.
- Every item in §16, with target measurements.
- Test strategy: hermetic by default (M-05), property-based tests for the Sphinx
  transformation, published KATs for cross-implementation verification, and
  data-plane integration tests (unlocked by M-01).
- Migration and flag-day plan for wire-breaking changes.
- Dependency plan for `ml-kem` stabilisation (M-08).

**Exit:** every change has an owner, a test, and a measurable acceptance criterion.

---

### Stage 5 — Implementation and Refactor

Sequenced so the tree is buildable and testable throughout:

1. **M-01** — single crate; data plane becomes testable. *Nothing else lands first.*
2. **C-02** — remove unauthenticated `0x05` reply acceptance. Small, isolated,
   removes a Critical.
3. **M-03** — module decomposition along Stage 2 boundaries.
4. **C-01** — return path per Stage 2. The largest change; requires 1 and 3.
5. **S-02, S-01, E-01, E-06** — Sphinx and PQ-Sphinx rework.
6. **A-05, A-04, S-07, A-02, A-03** — unified wire image and mixing.
7. **S-03, S-11, S-06, S-09, S-10** — handshake, replay, platform, key-at-rest.
8. **S-04, S-05, A-15** — `.zero` redesign.
9. Remaining Engineering, Performance, Maintainability and Informational items.

**Exit:** clean re-audit against this document, with each finding marked resolved,
accepted-with-rationale, or deferred with a stated reason.

---

## 18. Final Verdict

### Assessment

Zero Protocol is a **serious and substantially competent engineering effort** with a
**sound cryptographic foundation** and a **structurally unsound privacy
composition**.

The distinction matters, because it determines how much of the work survives into
v2. The primitive selection is correct. The KDF hygiene is good and in places
exemplary. The Sphinx header is a faithful implementation of a non-trivial
construction. Constant-time discipline is applied consistently. The test suite is
larger and more adversarial than is typical at this stage. Twenty-plus release
cycles of remediation documented in `docs/archive/` show real responsiveness to
prior findings — several fixes referenced in the code (C03-1, C04-1 through C04-4,
F1, F5, F6) are genuine improvements that this audit verified as correctly applied.

**None of that is undone by the findings in this document.** Every Critical and High
finding is a *composition* failure — how correct pieces were assembled — rather than
a *primitive* failure. That is the recoverable kind.

But the composition failures are severe and they are systemic:

- **The return path was never designed.** C-01 is not an oversight in a
  well-specified mechanism; it is the absence of a mechanism. Onion routing exists
  in one direction only.
- **Sphinx does not provide Sphinx's property.** S-01 and S-02 mean packets are
  linkable across hops by direct byte comparison and by length. The header is
  correct; the packet is not.
- **The privacy mechanisms are self-defeating as implemented.** Cover traffic
  identifies itself. The obfuscation layer tags every flow with a constant. The
  "TLS mimic" produces a wire image matching no real protocol.
- **Documentation and implementation have diverged materially.** The mix engine is
  dead code. `describe()` reports batching that does not occur. HS keys are
  documented as wrapped and are written raw. This is the finding that most
  threatens external audit: a reviewer cannot trust the repository's account of
  itself.
- **The highest privacy level is the weakest against a patient adversary** (A-04).

### Readiness

| Question | Answer |
|---|---|
| Ready for production use by at-risk users? | **No** — C-01 and C-02 are disqualifying |
| Ready for general production use? | **No** |
| Ready for academic publication? | **No** — S-01/S-02 mean the Sphinx claim is unsupported |
| Ready for independent external audit? | **No** — M-01/M-02 make the live code indeterminable |
| Ready for a v2 architecture redesign? | **Yes** — this is the correct next step |
| Is the cryptographic foundation salvageable? | **Yes — entirely** |
| Is the codebase salvageable? | **Yes**, with the decomposition in §16 |

### Recommendation

**Proceed to the Zero Protocol v2 Architecture Specification, with §15 as its
mandatory agenda and §14 as its mandatory preservation list.**

Three conditions should govern that work:

1. **Do not implement before Stage 3 completes.** The Priority 1 findings are
   interdependent — the return path determines the reply identifier, which
   determines the client lookup, which determines E-04. Fixing them individually in
   the current architecture will produce a fourth set of divergent mechanisms.

2. **Fix M-01 first, before any protocol change.** Until the data plane is reachable
   from the test harness, fixes land unverified. The reason a 1,648-test suite did
   not catch a plaintext return path is that the code containing it is not linked
   into any test binary. That is the highest-leverage repair in this document,
   and it is not a protocol change at all.

3. **Write the v2 specification so that a reader can derive the wire format and
   security property of every packet from the document alone.** The single largest
   contributor to the findings above is that the protocol exists primarily as code,
   and the code became too large for any reader — including its authors — to hold in
   view. The specification is not documentation of the implementation; it is the
   artefact the implementation must be checked against.

The foundation is worth building on. The composition needs to be designed rather
than accumulated.

---

## Appendix A — Complete Findings Register

**Legend — Category:** CS = Critical Security · S = Security · A = Architecture ·
E = Engineering/Performance · M = Maintainability · P = Product/UX · I = Informational
**Phase:** BAR = Before Architecture Redesign · DAD = During Architecture Design ·
EDD = Engineering Design Document · IMP = Implementation · FE = Future Enhancement

| ID | Cat | Sev | Title | Evidence | Phase |
|---|---|---|---|---|---|
| C-01 | CS | Critical | Return path carries plaintext IP packets; relays forward unchanged | `node.rs:2164-2172, 2293-2348, 2653-2698`; `daemon.rs:2857-2872` | BAR |
| C-02 | CS | Critical | Legacy `MSG_SPHINX` (0x05) bypasses MAC → unauthenticated TUN injection | `daemon.rs:2745, 2850-2852, 2878-2910` | BAR |
| S-01 | S | High | PQ-Sphinx re-randomises only the used CT slot; 3,264 B constant across hops | `pq_sphinx.rs:491-496` | DAD |
| S-02 | S | High | Per-hop AEAD grows payload 16 B/hop → length reveals hop count | `sphinx.rs:60, 366-378, 464-476`; `pq_sphinx.rs:388-401` | BAR |
| S-03 | S | High | Server-side silent 0x31→0x30 downgrade; 4 handshake types accepted | `node.rs:1302, 1364, 1409, 1526-1560`; `daemon.rs:52` | DAD |
| S-04 | S | High | `.zero` name records self-verify → any domain hijackable | `node_ads.rs:519-550`; `zero_dns.rs:209-239` | DAD |
| S-05 | S | High | Descriptor key from public pubkey+period → HSDirs decrypt and enumerate | `zero_dns.rs:1318-1339`; `node_ads.rs:488` | DAD |
| S-06 | S | High | `env::var("HOME")` only → guard/vanguard/replay persistence dead on Windows | `guard.rs:41, 101`; `replay.rs:114`; `config.rs:256` | EDD |
| S-07 | S | High | Cover traffic: separate socket, plaintext 0x07, bypasses mix queue | `node.rs:713-753, 760-789`; `packet.rs:287-311` | DAD |
| S-08 | S | High | obfs4-lite session-constant 4-byte magic on every packet; no integrity | `transport.rs:70-113` | DAD |
| S-09 | S | High | HS private keys written raw; doc claims DPAPI/Argon2id wrapping | `hidden_service.rs:37, 117-131` | EDD |
| S-10 | S | High | Vanguard TTL negative ~50% of the time → pinning defeated | `guard.rs:170-171` | EDD |
| S-11 | S | High | Replay window floodable (FIFO set); Sphinx has no replay check | `replay.rs:87-102, 163-191`; `sphinx.rs:424` | DAD |
| A-01 | A | High | `mixnet.rs`/`types.rs` dead code; 3 divergent mixing policies | `lib.rs`, `main.rs:15-76` vs `src/mixnet.rs`, `src/types.rs` | BAR |
| A-02 | A | High | `batch_min = 1` all levels → no batching or reordering | `privacy.rs:204-211`; `node.rs:2830-2832, 2845-2878` | BAR |
| A-03 | A | High | Exponential delay truncated at 1.5× mean → 22% share one delay | `node.rs:2807-2813` | DAD |
| A-04 | A | High | L4 has no guard — `[Mix,Mix,Mix,Exit]` | `privacy.rs:73` | BAR |
| A-05 | A | High | Level classifiable from wire image (3 transports, 4 hop counts) | `privacy.rs:68-75, 154-161` | BAR |
| A-06 | A | High | "TLS cover" = TLS records over UDP, no handshake state | `transport.rs:147-202`; `morphing.rs:75-144` | DAD |
| A-09 | A | High | No route diversity constraints; guards unfiltered by node type | `guard.rs:354-371` | DAD |
| A-15 | A | High | `.zero` address 80-bit and not used as a binding | `hidden_service.rs:135-144`; `node_ads.rs:554-600` | DAD |
| A-08 | A | Medium | Directory sole trust root; TOFU pin has no rotation path | `directory.rs:79-106` | DAD |
| A-10 | A | Medium | Reverse routes keyed by source addr; port used as circuit ID | `node.rs:2251, 2314` | EDD |
| A-11 | A | Medium | Symmetric ratchet — forward secrecy but no PCS | `crypto.rs:482-497` | DAD |
| A-13 | A | Medium | Liveness timestamp updated by MAC-failed packets | `daemon.rs:2926-2935` | EDD |
| A-14 | A | Medium | Mix queue flushed only on arrival — stalls when idle | `node.rs:1210, 2831` | EDD |
| A-12 | A | Low | Single unreachable guard pick aborts setup | `guard.rs:374-376` | IMP |
| E-04 | E | High | Reply MAC O(N) 1 KiB hashes + 6N stderr writes per packet | `daemon.rs:2803-2824` | EDD |
| E-01 | E | Medium | 4× ML-KEM decapsulation per packet (implicit rejection) | `pq_sphinx.rs:455-474` | DAD |
| E-05 | E | Medium | 387 hot-path log calls; key prefixes printed | `node.rs` (179), `daemon.rs` (208) | IMP |
| E-06 | E | Medium | V2 header 4,673 B → guaranteed IP fragmentation | `pq_sphinx.rs:57, 575` | DAD |
| E-02 | E | Low | ~19 `derive_hop_keys` calls per 4-hop build vs 4 needed | `sphinx.rs:261, 332, 350, 372, 381` | IMP |
| E-03 | E | Low | O(n²) filler with per-iteration alloc + cipher init | `sphinx.rs:243-273` | IMP |
| E-07 | E | Low | Replay window ~4 MB; nonces stored twice | `replay.rs:13, 16-19` | IMP |
| E-08 | E | Low | Ratchet lookahead re-derivation | `crypto.rs:467-478` | IMP |
| E-09 | E | Low | Base64 table rebuilt per call | `transport.rs:266-294` | IMP |
| M-01 | M | High | Two module trees; data plane untestable from `tests/` | `main.rs:15-76` vs `lib.rs:1-40` | BAR |
| M-02 | M | High | Dead code presents as implementation | `src/mixnet.rs`, `src/types.rs` | BAR |
| M-03 | M | High | God modules: `daemon.rs` 4,676 / `node.rs` 2,961 lines | `wc -l src/*.rs` | EDD |
| M-04 | M | Medium | `#![allow(dead_code)]` masks orphaned APIs | `transport.rs:6, 299-332`; 10+ modules | IMP |
| M-05 | M | Medium | Non-hermetic test probes live nodes (1 of 1,648 fails) | `tests/release18_operations_tests.rs:314-327` | EDD |
| M-08 | M | Medium | `ml-kem = "=0.3.0-pre"` on PQ critical path | `Cargo.toml:16`; `.github/workflows/ci.yml` | EDD |
| M-06 | M | Low | Audit log stale — fixed items still marked OPEN | `SECURITY_AUDIT_LOG.md` vs `crypto.rs:129` | IMP |
| M-07 | M | Low | 245 archived docs; `README.md`/`README1.md` identical | `docs/archive/`, repo root | IMP |
| M-09 | M | Low | Stale constants/comments (576/512/1600 vs 320/256/1344) | `sphinx.rs:8, 20, 22, 24` vs `598-627` | IMP |
| P-01 | P | Medium | L1 presented as a privacy level; offers zero anonymity | `privacy.rs:70, 261` | IMP |
| P-02 | P | Medium | `describe()` reports batching/delays that don't occur | `privacy.rs:330-400` | IMP |
| I-03 | I | Medium | Transport keys classical-only; only circuit key hybridised | `crypto.rs:96-125` | DAD |
| I-05 | I | Low | `pq_*` use panicking `clone_from_slice` behind `Option` | `crypto.rs:33-42, 83-92` | IMP |
| I-12 | I | Low | `PqKeyPair::dk` unzeroized; ratchet uses manual zero loops | `crypto.rs:15-18, 503-506, 527-539` | IMP |
| I-01 | I | Info | `derive_confirmation_mac` prefix-MAC, unlabelled lengths | `crypto.rs:48-66` | FE |
| I-02 | I | Info | `"hybrid_key: "` label inconsistent with convention | `crypto.rs:110` | FE |
| I-04 | I | Info | Lexicographic key sort as role-symmetry workaround | `crypto.rs:275-313` | FE |
| I-06 | I | Info | 8-byte ML-KEM "spot check" is meaningless | `node.rs:1521-1525` | FE |
| I-07 | I | Info | `encode_addr` silently truncates >31 B — IPv6 unsupported | `sphinx.rs:212-227` | FE |
| I-08 | I | Info | `is_reachable` accepts a datagram from any source | `guard.rs:298-318` | FE |
| I-09 | I | Info | Modulo bias in weighted selection | `guard.rs:154, 362` | FE |
| I-10 | I | Info | `DirectoryClient::new` panics on malformed URL | `directory.rs:115-117` | FE |
| I-11 | I | Info | `http_wrap` hardcodes `Host: cdn.zero-protocol.net` | `transport.rs:210-225` | FE |
| I-13 | I | Info | V2 omits low-order X25519 check present in V1 | `pq_sphinx.rs:451-453, 487-489` | FE |
| I-14 | I | Info | Ratchet epoch is `u16` and wraps at 65,536 | `crypto.rs:343, 450, 510` | FE |

**Totals:** 2 Critical · 23 High · 14 Medium · 11 Low · 11 Informational — **61 findings**

*Breakdown by category:* 2 Critical Security · 11 Security · 14 Architecture ·
9 Engineering/Performance · 9 Maintainability · 2 Product/UX · 14 Informational.

*Identifiers are stable and are intended to be cited by the v2 architecture
specification. The sequence `A-07` is unused.*

---

*End of ZP-AUDIT-V2-20260727. This document is the official baseline for the*
*Zero Protocol v2 Architecture Specification. No code changes were made in its*
*production.*
