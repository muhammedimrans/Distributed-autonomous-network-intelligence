# Zero Protocol — Verified Findings Register (VFR)

**Document type:** Single source of truth for audit findings
**Phase:** Version 2, Phase 1 — Verified Findings
**Source:** Zero Protocol — Adversarial Security & Architecture Audit (branch `windows-native`, `706d45c`)
**Target of review:** Zero Protocol v0.1.0-alpha.1
**Register version:** 1.0
**Status:** Active — Phase 1 baseline
**Companion documents:** `FINDING_STATUS_GUIDE.md`, `FINDING_TEMPLATE.md`

---

## 1. About this register

The Verified Findings Register is the authoritative, structured record of every finding produced by
the Zero Protocol adversarial audit. It exists to carry each finding through its full lifecycle — from
first report, through verification, to a decision and finally to proof of resolution — without loss
and with a complete audit trail.

The register is **structured tracking**, not narrative analysis. The source audit remains the
narrative document of record; each finding here cites the audit section that contains its full
argument. Where this register summarises, it summarises faithfully; it does not overturn or soften the
audit, and it introduces no new findings.

### 1.1 Provenance and status conventions

Every finding retains its original audit identifier (`ZP-C-01`, `ZP-H-03`, …). Identifiers are
permanent and are never reused or renumbered, per `FINDING_TEMPLATE.md` §1.

At this Phase 1 baseline, each finding carries exactly one of three statuses, per
`FINDING_STATUS_GUIDE.md` §5:

- **Confirmed** — the specification asserts the behaviour directly and is authoritative for it (the
  audit's `SPEC` findings, where the impact is not contingent).
- **Needs Testing** — resolution of the concern depends on code inspection or measurement (the audit's
  `INFER` and `CHECK` findings, and any `SPEC` finding whose precise impact is conditional).
- **Deferred** — the finding is real and accepted but resolves through governance, deployment, or
  later research rather than through V2 protocol/implementation work.

No finding is `Accepted`, `Rejected`, `Implemented`, `Verified`, `False Positive`, or `Design Choice`
at Phase 1; those states become available only as the register is worked in Phases 2–6.

### 1.2 Priority tiers

Priorities follow the audit roadmap:

- **P0 — Stop the bleeding.** Must be resolved before any other V2 work. Small, certain, high-impact.
- **P1 — Make the security properties real.** The core V2 redesign.
- **P2 — Make it deployable and unblockable.** Censorship resistance, hidden services, operations.
- **P3 — Research and long-term.** Formal analysis, network-scale evaluation, advanced defences.

### 1.3 Completeness

This register contains **86 findings**, `ZP-C-01` through `ZP-M-86`, corresponding one-to-one with the
findings in the source audit. Section 11 provides a completeness attestation and the full ID
manifest. No audit finding has been omitted, merged, or split.

---

## 2. Summary statistics

| Severity | Count | Finding IDs (numeric suffix) |
|---|---:|---|
| Critical | 20 | 01, 07, 12, 14, 15, 18, 22, 28, 35, 36, 37, 42, 43, 44, 54, 55, 61, 67, 68, 69 |
| High | 28 | 02, 03, 08, 09, 11, 13, 16, 17, 25, 26, 29, 30, 31, 32, 34, 38, 45, 46, 49, 50, 56, 57, 64, 65, 77, 78, 83, 85 |
| Medium | 32 | 04, 05, 10, 19, 20, 21, 23, 24, 33, 39, 40, 41, 47, 48, 51, 52, 58, 59, 60, 62, 63, 66, 70, 71, 72, 73, 75, 79, 80, 81, 82, 86 |
| Low | 6 | 06, 27, 53, 74, 76, 84 |

**Total: 86 findings.** Severity is counted at its primary level; 7 findings carry a
conditional escalation, preserved in §21.3.

| Status (Phase 1 baseline) | Count | Meaning |
|---|---:|---|
| Confirmed | 68 | Specification asserts the behaviour and is authoritative for it |
| Needs Testing | 17 | Depends on code inspection or measurement to settle |
| Deferred | 1 | Real and accepted; resolves outside V2 protocol work |

| Priority | Count | Scope |
|---|---:|---|
| P0 | 14 | Stop the bleeding — resolve before other V2 work |
| P1 | 47 | Make the security properties real — core redesign |
| P2 | 25 | Deployability, censorship resistance, hidden services, operations |
| P3 | 0 | Research and long-term (reached by escalation from P2 findings) |

| Evidentiary class | Count |
|---|---:|
| SPEC — visible in the specification | 69 |
| INFER — follows from stated behaviour | 6 |
| CHECK — hypothesis requiring inspection | 10 |
| SPEC/INFER — mixed | 1 |

---

## 3. Master index

| ID | Title (abbreviated) | Cat. | Sev. | Class | Status | Pri. |
|---|---|---|---|---|---|---|
| ZP-C-01 | Payload grows one AEAD tag per hop → size leaks position | Packet | C | SPEC | Confirmed | P0 |
| ZP-H-02 | Per-hop AEAD is a tagging/confirmation oracle | Packet | H | SPEC | Confirmed | P1 |
| ZP-H-03 | No sender-chosen delay in routing header | Mixing | H | SPEC | Confirmed | P1 |
| ZP-M-04 | `beta` filler determinism / MAC coverage unverified | Packet | M/C | CHECK | Needs Testing | P0 |
| ZP-M-05 | `MAX_HOPS=4` leaves no header slack | Packet | M | SPEC | Confirmed | P1 |
| ZP-L-06 | Deterministic nonce=key is correct but fragile | Packet | L | SPEC | Confirmed | P1 |
| ZP-C-07 | Reply path may be bitwise-identical end-to-end | Return | C | INFER | Needs Testing | P0 |
| ZP-H-08 | Reply-key window search is CPU-DoS + timing oracle | Return | H | SPEC | Confirmed | P1 |
| ZP-H-09 | Per-hop circuit state nullifies stateless unlinkability | Return | H | SPEC | Confirmed | P1 |
| ZP-M-10 | Circuit IDs may be a cross-link linkability tag | Return | M | CHECK | Needs Testing | P1 |
| ZP-H-11 | HS circuit-ID flag partitions the anonymity set | Return | H | SPEC | Confirmed | P1 |
| ZP-C-12 | TCP traffic appears to bypass the mixnet | Datapath | C | SPEC/INFER | Needs Testing | P0 |
| ZP-H-13 | Hand-rolled userspace TCP stack | Datapath | H | SPEC | Confirmed | P2 |
| ZP-C-14 | Default hop handshake `0x30` is unauthenticated | Handshake | C | SPEC | Confirmed | P0 |
| ZP-C-15 | Probable `0x31→0x30` downgrade | Handshake | C | CHECK | Needs Testing | P0 |
| ZP-H-16 | Hybrid KEM combiner lacks transcript binding | Handshake | H | SPEC | Confirmed | P1 |
| ZP-H-17 | Unauthenticated handshakes → CPU-exhaustion DoS | Handshake | H | SPEC | Confirmed | P1 |
| ZP-C-18 | `assert_ne!` on low-order point → remote panic | Handshake | C | SPEC | Confirmed | P0 |
| ZP-M-19 | `0x31` transcript appears to exclude ~2 bytes | Handshake | M | INFER | Needs Testing | P1 |
| ZP-M-20 | `ml-kem 0.3.0-pre` carries the entire PQ claim | Crypto | M/H | SPEC | Confirmed | P1 |
| ZP-M-21 | ML-KEM decapsulation-key ephemerality unverified | Crypto | M | CHECK | Needs Testing | P1 |
| ZP-C-22 | No mix-key rotation; default onion layer classical-only | Keys | C | SPEC | Confirmed | P1 |
| ZP-M-23 | Forward-secrecy ratchet is dead code on real datapath | Keys | M | SPEC | Confirmed | P1 |
| ZP-M-24 | HS identity + vanguard set stored in plaintext | Keys | M/H | SPEC | Confirmed | P1 |
| ZP-H-25 | Replay window flushable; coverage mis-computed | Replay | H | SPEC | Confirmed | P1 |
| ZP-H-26 | Per-circuit replay windows are a memory-exhaustion DoS | Replay | H | INFER | Needs Testing | P1 |
| ZP-L-27 | Replay-window persistence durability unverified | Replay | L | CHECK | Needs Testing | P1 |
| ZP-C-28 | Cover traffic appears additive, not slot-substituting | Mixing | C | INFER | Needs Testing | P0 |
| ZP-H-29 | Fixed-clock cover emission is a fingerprint | Mixing | H | SPEC | Confirmed | P1 |
| ZP-H-30 | Default level L3 has no client cover or loop traffic | Mixing | H | SPEC | Confirmed | P1 |
| ZP-H-31 | Cover cells dropped at exit; no active-attack detection | Mixing | H | SPEC | Confirmed | P1 |
| ZP-H-32 | Mix delay far too small; §12.2 measures wrong quantity | Mixing | H | SPEC | Confirmed | P1 |
| ZP-M-33 | Multipath gives negligible WF benefit as designed | Mixing | M | SPEC | Confirmed | P2 |
| ZP-H-34 | Website fingerprinting entirely unaddressed | Mixing | H | SPEC | Confirmed | P2 |
| ZP-C-35 | TLS record version `0x0301` violates RFC 8446 | Transport | C | SPEC | Confirmed | P0 |
| ZP-C-36 | TLS morphing over UDP is a stronger fingerprint | Transport | C | INFER | Needs Testing | P0 |
| ZP-C-37 | No active-probing resistance | Transport | C | SPEC | Confirmed | P2 |
| ZP-H-38 | Real TLS: self-signed cert, TOFU, distinctive JA3/JA4 | Transport | H | SPEC | Confirmed | P2 |
| ZP-M-39 | Size-jitter distribution is a fingerprint | Transport | M | SPEC | Confirmed | P2 |
| ZP-M-40 | Google STUN leaks the network to Google and censors | Transport | M | SPEC | Confirmed | P2 |
| ZP-M-41 | "Obfs4-Lite" has a plaintext magic; not obfs4 | Transport | M | SPEC | Confirmed | P2 |
| ZP-C-42 | Unsigned consensus fallback = total compromise | Directory | C | SPEC | Confirmed | P0 |
| ZP-C-43 | Single TOFU'd directory key is the wrong trust model | Directory | C | SPEC | Confirmed | P1 |
| ZP-C-44 | Kademlia FIFO eviction + grindable IDs = cheap eclipse | DHT | C | SPEC | Confirmed | P1 |
| ZP-H-45 | DHT over UDP is a reflection/amplification vector | DHT | H | INFER | Needs Testing | P1 |
| ZP-H-46 | Unauthenticated gossip enables key poisoning | Gossip | H | SPEC | Confirmed | P1 |
| ZP-M-47 | DHT record replay; no revocation | DHT | M | SPEC | Confirmed | P1 |
| ZP-M-48 | Bootstrap is four IPs | Directory | M/C | SPEC | Confirmed | P2 |
| ZP-H-49 | DHT lookups likely leak client IP and interest | Naming | H | CHECK | Needs Testing | P1 |
| ZP-H-50 | No descriptor blinding; services enumerable | Naming | H | SPEC | Confirmed | P2 |
| ZP-M-51 | First-come names; no cost, revocation, or recovery | Naming | M | SPEC | Confirmed | P2 |
| ZP-M-52 | DoH design leaks to resolvers and correlates via cache | Naming | M | SPEC | Confirmed | P1 |
| ZP-L-53 | Endianness split between signed and wire forms | Naming | L | SPEC | Confirmed | P2 |
| ZP-C-54 | 80-bit hidden-service addresses | HS | C | SPEC | Confirmed | P2 |
| ZP-C-55 | HS descriptor key derived from public data | HS | C | SPEC | Confirmed | P2 |
| ZP-H-56 | HS circuits use unauthenticated `0x30` | HS | H | SPEC | Confirmed | P2 |
| ZP-H-57 | No real introduction-point DoS defence | HS | H | SPEC | Confirmed | P2 |
| ZP-M-58 | Bespoke rendezvous AKE without formal analysis | HS | M | SPEC | Confirmed | P2 |
| ZP-M-59 | Per-service monotonic sequence leaks activity | HS | M | SPEC | Confirmed | P2 |
| ZP-M-60 | Vanguard sets in plaintext; meaningless at n=4 | HS | M | SPEC | Confirmed | P2 |
| ZP-C-61 | Per-client reputation drives path selection | Selection | C | SPEC | Confirmed | P1 |
| ZP-M-62 | Accounting counters self-reported and inflatable | Accounting | M/H | SPEC | Confirmed | P2 |
| ZP-M-63 | `accounting.db` on relays is a forensic liability | Accounting | M | SPEC | Confirmed | P2 |
| ZP-H-64 | Raw-IP exit path skips the port policy | Exit | H | SPEC | Confirmed | P1 |
| ZP-H-65 | Global 4,096-flow NAT table is a one-client DoS | Exit | H | SPEC | Confirmed | P1 |
| ZP-M-66 | Exit source-port allocation may correlate flows | Exit | M | CHECK | Needs Testing | P1 |
| ZP-C-67 | No stream isolation anywhere | Exit | C | SPEC | Confirmed | P1 |
| ZP-C-68 | Kill switch is a no-op on Linux/macOS | Leak | C | SPEC | Confirmed | P0 |
| ZP-C-69 | IPv6 leak risk | Leak | C | CHECK | Needs Testing | P0 |
| ZP-M-70 | 30-second route watchdog = 30-second leak window | Leak | M | SPEC | Confirmed | P1 |
| ZP-M-71 | MTU 1420 vs 1024-byte payload mismatch | Datapath | M | SPEC | Confirmed | P1 |
| ZP-M-72 | Pad-to-1024 wastes capacity, pins throughput low | Datapath | M | SPEC | Confirmed | P2 |
| ZP-M-73 | Windows IPC token is same-user-only protection | IPC | M | SPEC | Confirmed | P1 |
| ZP-L-74 | SOCKS5 auth optional; local proxy attribution | IPC | L/M | SPEC | Confirmed | P1 |
| ZP-M-75 | 4-second keepalives are a fingerprint and battery cost | NAT | M | SPEC | Confirmed | P2 |
| ZP-L-76 | Hole punching without ICE is fragile | NAT | L | SPEC | Confirmed | P2 |
| ZP-H-77 | Panic-freedom on network paths not enforced | Rust | H | SPEC | Confirmed | P0 |
| ZP-H-78 | No fuzzing of wire parsers | Testing | H | SPEC | Confirmed | P1 |
| ZP-M-79 | Zeroization coverage unverified | Rust | M | CHECK | Needs Testing | P1 |
| ZP-M-80 | Constant-time coverage unverified | Rust | M | CHECK | Needs Testing | P1 |
| ZP-M-81 | `daemon.rs`/`node.rs` too large to audit | Rust | M | SPEC | Confirmed | P1 |
| ZP-M-82 | Committed `wintun.dll` unpinned (supply chain) | Ops | M/H | SPEC | Confirmed | P1 |
| ZP-H-83 | No adversarial or property-based testing | Testing | H | SPEC | Confirmed | P1 |
| ZP-L-84 | Reported test count exceeds in-tree count | Testing | L | SPEC | Confirmed | P1 |
| ZP-H-85 | Release trust key is all zeros; URLs placeholder | Ops | H | SPEC | Confirmed | P1 |
| ZP-M-86 | Four VPSes, one operator, one jurisdiction | Deployment | M | SPEC | Deferred | P2 |

---

## 4. Cross-cutting themes

Several findings share a root cause. Resolving the root resolves the cluster; these groupings inform
the Phase 2 architecture.

- **T1 — Statefulness defeats stateless unlinkability.** ZP-H-09, ZP-C-07, ZP-H-08, ZP-M-10, ZP-H-11.
  The system keeps per-circuit state where Sphinx assumes none. Root fix: SURBs + stateless
  forwarding, or an honest circuit-mode framing.
- **T2 — Wire-image partitioning.** ZP-C-01, ZP-H-11, ZP-H-29, ZP-H-30, ZP-M-20 (PQ-capable split),
  ZP-C-36, ZP-M-39. Per-level and per-feature differences that observers exploit. Root fix: one wire
  image (see the L1–L4 architecture note).
- **T3 — Unauthenticated network entry points.** ZP-C-14, ZP-C-42, ZP-H-46, ZP-C-44, ZP-H-45,
  ZP-C-18, ZP-H-17. The realistic full-compromise path. Root fix: mandatory authentication + cookie
  anti-DoS on every entry point; hard-fail all fallbacks.
- **T4 — Cover traffic that does not cover.** ZP-C-28, ZP-H-29, ZP-H-30, ZP-H-31, ZP-H-32. The
  flagship traffic-analysis claim is unmet by the deployed parameters. Root fix: a proper Loopix
  sending process at parameters that mix.
- **T5 — Path-selection integrity.** ZP-C-61, ZP-C-42, ZP-C-43, ZP-C-44, ZP-H-46. The soft underbelly:
  make the client choose the adversary rather than break cryptography. Root fix: consensus bandwidth
  weights + diversity constraints; reputation demoted to a hard blocklist.
- **T6 — Leak prevention is not fail-closed.** ZP-C-68, ZP-C-69, ZP-M-70. The most likely real-world
  user harm. Root fix: fail-closed firewall enforcement on all platforms.
- **T7 — Hidden services are the weakest component for the highest-risk users.** ZP-C-54, ZP-C-55,
  ZP-H-56, ZP-H-57, ZP-M-58, ZP-M-59, ZP-M-60, ZP-H-49. Root fix: full-key addresses, v3-style
  blinding, authenticated HS handshakes, PoW DoS defence.

---

## 5. Findings — Cryptography & Packet Format (`sphinx.rs`, `pq_sphinx.rs`)

#### ZP-C-01 · Sphinx payload grows one AEAD tag per hop, so on-wire size discloses circuit position

- **Category:** Cryptography / Packet Format · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-H-02, ZP-C-07, ZP-C-28, ZP-M-05

**Evidence.** Spec §5.3, §12.1; `sphinx.rs`; audit §3.1.
**Current implementation summary.** Payload carries one XChaCha20-Poly1305 layer per hop; each adds a
16-byte tag, so wire size is 1408→1392→1376→1360 across a four-hop path.
**Reasoning.** Sphinx unlinkability assumes fixed length. Monotonic size-by-hop discloses position and
enables cross-link size correlation independent of timing; voids §12.1.
**Recommended verification method.** Emit cell lengths at each hop; assert byte-length equality across
hops and path lengths for real/cover/loop cells.
**Architecture impact.** High — length-preserving payload (stream-cipher layers + one end-to-end tag).
**Engineering impact.** Low/moderate; contained to `sphinx.rs` and reply path; add invariant test.
**Recommended architectural direction.** Audit option A: per-hop ChaCha20 over payload with derived
nonce; single end-to-end MAC verified at the exit.
**Verification checklist.**
- [ ] Length byte-identical at every hop for every path length.
- [ ] Cover/loop cells byte-identical to data cells at every hop.
- [ ] Regression test fails against pre-fix build.
**Final decision.** Pending (Phase 2 design; Phase-0 remediation).
**Notes.** 2026-07-27 · PSA · Entered Confirmed; spec asserts per-layer expansion directly.

#### ZP-H-02 · Per-hop payload AEAD creates a tagging/confirmation oracle

- **Category:** Cryptography / Packet Format · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-C-01 · **Related:** ZP-C-01

**Evidence.** Spec §5.3; `sphinx.rs`; audit §3.1.
**Current implementation summary.** Each hop authenticates its own payload layer; a flipped bit is
detected at the next hop rather than end-to-end.
**Reasoning.** A malicious hop plus an observer gains a one-bit-per-packet confirmation channel with
no false positives at zero cost, because rejection localises to the tampered hop.
**Recommended verification method.** Confirm where payload integrity is checked (per-hop vs end-to-end)
by inspecting the payload-decrypt path.
**Architecture impact.** Resolved as a side effect of ZP-C-01 option A (end-to-end integrity only).
**Engineering impact.** Low; folded into the ZP-C-01 change.
**Recommended architectural direction.** Move payload integrity to a single end-to-end MAC; per-hop
transform becomes confidentiality-only.
**Verification checklist.**
- [ ] Payload integrity verified only at the exit.
- [ ] A mid-path bit flip is undetectable until the exit and is then rejected.
**Final decision.** Pending (Phase 2, with ZP-C-01).
**Notes.** 2026-07-27 · PSA · Bundled with ZP-C-01.

#### ZP-H-03 · Routing header carries no sender-chosen per-hop delay; mixes choose their own delay

- **Category:** Mixing / Packet Format · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-32, ZP-M-05, ZP-C-28

**Evidence.** Spec §5.3 (64-byte slot `addr‖next-gamma`), §6.1; `sphinx.rs`, `mixnet.rs`; audit §3.1.
**Current implementation summary.** The routing slot has no delay field; each mix samples its own
Exp(λ) hold time locally.
**Reasoning.** A malicious mix sets delay to zero undetectably; at L3 (one mix hop) a single
adversarial mix removes mixing entirely. The client cannot control or reason about its end-to-end
delay distribution, and SURBs/sender-scheduled loops are blocked.
**Recommended verification method.** Inspect the routing-slot layout and the mix hold-time source.
**Architecture impact.** High and enabling — moving delay into the encrypted slot also unifies the
L1–L4 wire image (delay becomes invisible to link observers). Foundational for the V2 level model.
**Engineering impact.** Moderate; widen the routing slot, extend `gamma` coverage (already covers
`beta`), enforce a server-side max delay.
**Recommended architectural direction.** Slot = `addr ‖ delay ‖ flags ‖ next-gamma`, authenticated by
`gamma`; consider 96-byte slots. Sender samples per-hop Exp(λ_level).
**Verification checklist.**
- [ ] Delay field present, authenticated, and honoured per hop.
- [ ] Malicious zero-delay is detectable or irrelevant (delay enforced client-side end-to-end).
- [ ] Slot length uniform across levels.
**Final decision.** Pending (Phase 2 — central to the level architecture).
**Notes.** 2026-07-27 · PSA · Highest-leverage single change per the L1–L4 architecture note.

#### ZP-M-04 · `beta` filler determinism and MAC coverage require verification

- **Category:** Cryptography / Packet Format · **Severity:** Medium; Critical if MAC excludes filler · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-C-01

**Evidence.** Spec §5.3 (shift-and-filler-pad); `sphinx.rs`; audit §3.1.
**Current implementation summary.** On processing, `beta` shifts left one slot and the tail is
filler-padded; correctness requires the filler to be the keystream continuation and to be inside
`gamma` at every hop.
**Reasoning.** If `gamma` excludes the filler region, an adversary rewrites the `beta` tail without
invalidating the MAC — a header-truncation / route-manipulation vector (n-1 class).
**Recommended verification method.** Confirm `gamma` covers all 256 bytes of `beta` including filler,
at every hop, and that filler is deterministically keystream-derived (sender-precomputable).
**Architecture impact.** None if correct; high if not (header-integrity redesign).
**Engineering impact.** Low to inspect; potentially high to fix.
**Recommended architectural direction.** If deficient, ensure MAC covers the full `beta`; derive filler
from the per-hop keystream.
**Verification checklist.**
- [ ] `gamma` covers full `beta` incl. filler at every hop.
- [ ] Filler is keystream-derived and sender-precomputable.
- [ ] Tail-rewrite test is rejected.
**Final decision.** Pending verification (Phase 0 inspection).
**Notes.** 2026-07-27 · PSA · Escalate to Critical immediately if MAC coverage is deficient.

#### ZP-M-05 · `MAX_HOPS = 4` with 4-hop paths leaves no header slack

- **Category:** Packet Format · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-03, ZP-C-01

**Evidence.** Spec §5.3; `sphinx.rs`; audit §3.1.
**Current implementation summary.** Operating paths at L3/L4 equal `MAX_HOPS`, so path length is fixed
at the maximum and there is no room for routing commands.
**Reasoning.** Sphinx's value is a header independent of actual path length; padding shorter paths to a
larger `MAX_HOPS` hides length and reserves space for delay/drop/SURB commands.
**Recommended verification method.** Inspect `MAX_HOPS` and path-construction padding.
**Architecture impact.** Moderate; interacts with ZP-H-03 slot widening.
**Engineering impact.** Moderate; changes header size and constants.
**Recommended architectural direction.** `MAX_HOPS = 6–8`; always pad to it; reserve slot flags.
**Verification checklist.**
- [ ] Path length not observable (all paths padded to `MAX_HOPS`).
- [ ] Header has reserved capacity for routing commands.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Sequence with ZP-H-03 to avoid two format breaks.

#### ZP-L-06 · Deterministic payload nonce (nonce = f(key)) is correct but fragile

- **Category:** Cryptography / Packet Format · **Severity:** Low · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-01

**Evidence.** Spec §5.3 (C04-1 fix); `sphinx.rs`; audit §3.1.
**Current implementation summary.** Payload nonce = `BLAKE2b-24(k_pay ‖ label)`; safe while `k_pay` is
per-packet unique.
**Reasoning.** Nonce-reuse becomes key-reuse, catastrophic, if any future change reuses a Sphinx
header (e.g. a retransmit optimisation).
**Recommended verification method.** Confirm `k_pay` uniqueness invariant and add a guard comment/test.
**Architecture impact.** None.
**Engineering impact.** Trivial; mix a counter or `gamma` into nonce derivation.
**Recommended architectural direction.** Derive nonce from `k_pay` plus a per-packet unique value so
reuse requires two independent mistakes.
**Verification checklist.**
- [ ] Nonce derivation includes a per-packet unique input.
- [ ] Test asserts no two cells share (key, nonce).
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Defensive hardening.

---

## 6. Findings — Return Path & Circuit State

#### ZP-C-07 · Reply path may be bitwise-identical end-to-end

- **Category:** Return Path / Anonymity · **Severity:** Critical if confirmed · **Class:** INFER
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-C-01, ZP-H-08, ZP-H-09

**Evidence.** Spec §5.3 (`0x08` = `[0x08][payload 1024][MAC 32]`, no header); audit §3.2.
**Current implementation summary.** The reply carries no per-hop header; the client verifies the
*exit's* MAC, implying the exit MAC survives to the client — i.e. possibly no per-hop re-encryption.
**Reasoning.** If replies are not re-onioned per hop, identical bytes traverse every return link and a
passive observer on any two return links (or client+exit) links them with certainty — a total break,
higher severity than ZP-C-01.
**Recommended verification method.** Inspect the `0x08` handler in `node.rs`: does each hop re-encrypt
and re-MAC, or forward verbatim?
**Architecture impact.** Potentially high — SURBs / per-hop length-preserving return onion.
**Engineering impact.** High if deficient; touches reply construction and forwarding.
**Recommended architectural direction.** Implement single-use reply blocks (SURBs) giving the return
path stateless per-hop unlinkability; eliminates per-hop return state.
**Verification checklist.**
- [ ] Return cells differ byte-for-byte on each link.
- [ ] No observer links two return links by content.
**Final decision.** Pending verification (Phase 0 — resolve before other work).
**Notes.** 2026-07-27 · PSA · If reading (i) holds, this is the top finding overall.

#### ZP-H-08 · Reply-key window search is a CPU-DoS amplifier and a timing oracle

- **Category:** Return Path / DoS · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-07, ZP-H-17

**Evidence.** Spec §5.3, §11.1 (256-key window × circuits, verify all); audit §3.2.
**Current implementation summary.** Each inbound packet is MAC-checked against every circuit's 256-key
window (3×256 = 768 MACs over ~1 KB) to accommodate CGNAT port sharing.
**Reasoning.** ~770 µs CPU per packet; an attacker flooding junk to the client's external port
saturates a core at ~1.3 kpps. The number of MACs before a match is a timing side channel leaking
circuit identity and key age.
**Recommended verification method.** Benchmark inbound-verify cost; inspect the window-search loop.
**Architecture impact.** Moderate; add a key identifier to the reply.
**Engineering impact.** Low/moderate; O(1) lookup + token bucket.
**Recommended architectural direction.** `[0x08][key_id 8][payload][MAC]` with rotating `key_id`
(QUIC/WireGuard-style); hash-map lookup, one MAC per packet; rate-limit failures per source.
**Verification checklist.**
- [ ] One MAC computed per inbound packet.
- [ ] Match is via constant-lookup, not linear search.
- [ ] Failed-verify rate limit present.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Also mitigates the CGNAT rationale that motivated the window.

#### ZP-H-09 · Per-hop circuit state nullifies the stateless-unlinkability claim

- **Category:** Return Path / Anonymity (design) · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** T1, ZP-C-07, ZP-M-10

**Evidence.** Spec §5.2 (`0x04`/`0x03`), §11.1 (rotation, health); audit §3.2.
**Current implementation summary.** Relays hold per-circuit `(prev,next)` session state for the circuit
lifetime (health pings, 10-min rotation).
**Reasoning.** A relay with circuit state is a linking oracle for that flow regardless of Sphinx; the
`c ≤ k-2` argument is per-packet, but state hands the adversary the whole flow.
**Recommended verification method.** Inspect relay session tables and forwarding.
**Architecture impact.** High — this is the core mixnet-vs-onion-router tension (audit §2.1).
**Engineering impact.** High; stateless forwarding + SURBs for the mixnet mode.
**Recommended architectural direction.** Resolve via the Mode decision: circuit mode accepts this
honestly; mixnet mode eliminates it with stateless forwarding + SURBs.
**Verification checklist.**
- [ ] Mixnet-mode relays hold no per-circuit linking state.
- [ ] Return routing is stateless (SURBs).
**Final decision.** Pending (Phase 2 architecture).
**Notes.** 2026-07-27 · PSA · Anchor finding for theme T1.

#### ZP-M-10 · Circuit IDs may be a cross-link linkability tag

- **Category:** Return Path / Anonymity · **Severity:** Medium · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-09, ZP-H-11

**Evidence.** Spec §5.2, §9.3 (`HS_CIRCUIT_ID_FLAG`); audit §3.2.
**Current implementation summary.** Circuit IDs exist in outer framing; unknown whether they are
per-hop-distinct or stable across a hop boundary.
**Reasoning.** A single circuit ID visible on both sides of a relay links the circuit for a passive
observer; QUIC/Tor avoid this with per-hop-distinct or rotating IDs.
**Recommended verification method.** Inspect circuit-ID assignment and outer-frame visibility per hop.
**Architecture impact.** Moderate if deficient.
**Engineering impact.** Moderate; per-hop-distinct IDs.
**Recommended architectural direction.** Per-hop-distinct circuit IDs; never carry one ID unencrypted
across a hop.
**Verification checklist.**
- [ ] Circuit IDs differ on each side of every relay.
- [ ] No single ID is observable across a hop boundary.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Feeds theme T1/T2.

#### ZP-H-11 · Hidden-service circuit-ID flag partitions the anonymity set by design

- **Category:** Return Path / Anonymity · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-M-10 · **Related:** T2, ZP-C-54

**Evidence.** Spec §9.3 (`HS_CIRCUIT_ID_FLAG = 0x8000_0000`); audit §3.2.
**Current implementation summary.** HS circuits set the high bit of the circuit ID, distinguishing HS
from VPN-exit traffic to any relay or observer seeing circuit IDs.
**Reasoning.** HS users are a small minority; separating them is a large anonymity loss for the
highest-risk population. Tor deliberately makes onion-service circuits indistinguishable at relays.
**Recommended verification method.** Confirm the flag bit and its visibility.
**Architecture impact.** Moderate; unify circuit-ID space.
**Engineering impact.** Low; namespace internally, not on the wire.
**Recommended architectural direction.** One uniform random circuit-ID space; type tags kept in local
state only.
**Verification checklist.**
- [ ] HS and exit circuits share one ID space.
- [ ] No wire bit distinguishes HS circuits.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Theme T2/T7.

---

## 7. Findings — Client Datapath & TCP Split

#### ZP-C-12 · TCP traffic appears to bypass the mixnet entirely

- **Category:** Client Datapath / Anonymity · **Severity:** Critical · **Class:** SPEC/INFER
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-H-13, ZP-C-07

**Evidence.** Spec §11.1 ("splitter routes TCP to the userspace stack and ICMP/UDP/other to the Sphinx
path") vs §4.1 diagram; audit §3.3.
**Current implementation summary.** The packet splitter sends TCP to the userspace TCP stack and only
ICMP/UDP to Sphinx; §12's anonymity analysis assumes Sphinx carries user traffic.
**Reasoning.** If literal, HTTP/HTTPS/SSH — essentially all VPN traffic — is not onion-routed, and the
security analysis applies only to ping/DNS. Depending on where the re-originated stream egresses, this
is proxy-grade or no anonymity.
**Recommended verification method.** Run L3, `curl https://…` through the tunnel, capture on all four
relays; confirm whether the exit receives Sphinx cells for that flow.
**Architecture impact.** Decisive — either invalidates the threat model or the documentation.
**Engineering impact.** Potentially high; datapath routing.
**Recommended architectural direction.** Re-originated TCP must traverse the mixnet (split-TCP is fine;
bypassing the mixnet is not). If it currently bypasses, correct documentation the same day and
re-route.
**Verification checklist.**
- [ ] Exit receives `0x05` cells for a TCP flow.
- [ ] Documentation matches measured behaviour.
**Final decision.** Pending verification (Phase 0 — resolve first).
**Notes.** 2026-07-27 · PSA · Blocks all downstream anonymity claims until resolved.

#### ZP-H-13 · Hand-rolled userspace TCP stack

- **Category:** Client Datapath / Attack Surface · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-C-12, ZP-H-78

**Evidence.** Spec §11.2 (`tun_stack.rs`); audit §3.3.
**Current implementation summary.** A bespoke TCP stack answers SYNs with synthetic SYN-ACKs and tracks
sequence/ack state.
**Reasoning.** Large state-machine attack surface (Rust prevents UAF, not state confusion, sequence
wraparound, or reassembly exhaustion); ISN/window/MSS/option behaviour is a client fingerprint that can
propagate to the exit; classic DoS targets (half-open, reassembly, zero-window).
**Recommended verification method.** Review for resource bounds and fingerprint-relevant parameters;
fuzz the state machine (see ZP-H-78).
**Architecture impact.** Moderate; adopt a vetted stack.
**Engineering impact.** High; replacement.
**Recommended architectural direction.** Replace with `smoltcp`; if kept, add a fuzzing corpus and
explicit resource bounds (max half-open, reassembly cap per flow, global cap).
**Verification checklist.**
- [ ] TCP stack fuzzed in CI.
- [ ] Explicit half-open/reassembly caps enforced.
- [ ] No client-side TCP parameter leaks distinctive fingerprint.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Highest-priority fuzz target under ZP-H-78.

---

## 8. Findings — Hop Handshakes & Hybrid PQ

#### ZP-C-14 · Default hop handshake `0x30` is unauthenticated

- **Category:** Handshake / Authentication · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** T3, ZP-C-42, ZP-C-15, ZP-H-56

**Evidence.** Spec §5.2 (`0x30`), §5.8 (PKI dormant), §9.6 (HS uses `0x30`); audit §3.4.
**Current implementation summary.** The deployed hop handshake is anonymous/unauthenticated; identity
binding relies on directory/DHT data that is itself unauthenticated in fallback paths.
**Reasoning.** Unsigned consensus (ZP-C-42) → attacker node list → attacker keys → `0x30` completes →
full MITM of every hop, no cryptography broken. This is the realistic attack today.
**Recommended verification method.** Inspect handshake selection and whether identity keys bind into
the transcript.
**Architecture impact.** High — mandatory authenticated handshake.
**Engineering impact.** Moderate; ntor-style identity binding or universal `0x31`.
**Recommended architectural direction.** Bind the node's long-term identity into the transcript
(ntor-style) so only the identity holder completes; retire `0x01`/`0x04`; retire `0x30` once `0x31`
(or binding) is universal.
**Verification checklist.**
- [ ] No hop handshake completes without identity authentication.
- [ ] `0x01`/`0x04`/unauthenticated `0x30` retired.
**Final decision.** Pending (Phase 0/1).
**Notes.** 2026-07-27 · PSA · Anchor of theme T3.

#### ZP-C-15 · Probable `0x31 → 0x30` downgrade

- **Category:** Handshake / Authentication · **Severity:** Critical if present · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-C-14

**Evidence.** Spec §5.2; audit §3.4.
**Current implementation summary.** Unknown whether the client falls back to `0x30` when `0x31` fails
(cert missing/expired/absent).
**Reasoning.** If a fallback exists, an active attacker forces downgrade by dropping/corrupting `0x31`
responses, negating all authentication work.
**Recommended verification method.** Grep `daemon.rs` for a `0x30` retry after `0x31` failure.
**Architecture impact.** High if present.
**Engineering impact.** Low; remove fallback, hard-fail.
**Recommended architectural direction.** No downgrade; hard-fail the circuit. Bind handshake type into
the key schedule so downgrade is cryptographically detectable (see ZP-H-16).
**Verification checklist.**
- [ ] No `0x31→0x30` fallback path exists.
- [ ] Handshake type is bound into derived keys.
**Final decision.** Pending verification (Phase 0).
**Notes.** 2026-07-27 · PSA · Most common way authenticated handshakes are defeated in practice.

#### ZP-H-16 · Hybrid KEM combiner lacks transcript binding

- **Category:** Cryptography / Handshake · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-15, ZP-M-19

**Evidence.** Spec §5.2 (`hybrid_derive_keys`, `pq_auth_derive_circuit_key`); audit §3.4.
**Current implementation summary.** Combiner ingests only the two shared secrets, not the ML-KEM
ciphertext/EK or the X25519 public keys; a separate confirmation transcript does not feed the key
schedule.
**Reasoning.** Modern hybrid analysis requires binding the transcript into the combiner to preserve
IND-CCA of the composite; ML-KEM's internal ciphertext hash mitigates but does not bind the classical
half or the association.
**Recommended verification method.** Inspect the combiner inputs and confirm no length-ambiguity.
**Architecture impact.** Low; ~30-line combiner change.
**Engineering impact.** Low.
**Recommended architectural direction.** Adopt X-Wing, or a BLAKE2b combiner over length-prefixed
`{ss_pq, ss_x, ct_mlkem, ek_mlkem, pk_c, pk_s, handshake_type}`.
**Verification checklist.**
- [ ] Combiner binds full transcript, length-prefixed.
- [ ] `0x30` and `0x31` derive provably distinct keys.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Cheap, high-value correctness fix.

#### ZP-H-17 · Unauthenticated handshakes are a CPU-exhaustion DoS with no cookie defence

- **Category:** Handshake / DoS · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** T3, ZP-C-14, ZP-H-26

**Evidence.** Spec §5.2; audit §3.4, §3.18.
**Current implementation summary.** A `0x30` request forces ~150–300 µs of asymmetric crypto
(X25519 + ML-KEM decap) per 1,217-byte spoofable UDP packet; possible pre-auth state allocation.
**Reasoning.** ~10 kpps saturates a single-core reference node; spoofed sources defeat blocklisting;
pre-auth state is a SYN-flood analogue.
**Recommended verification method.** Load-test handshake throughput; inspect for pre-auth allocation.
**Architecture impact.** Moderate; add cookie mechanism.
**Engineering impact.** Moderate; WireGuard MAC1/MAC2.
**Recommended architectural direction.** MAC1 (proves knowledge of responder pubkey; cheap pre-check),
MAC2 (source-IP cookie under load), silence on failure, no state until handshake completes.
**Verification checklist.**
- [ ] Junk dropped in ~ns, not ~µs.
- [ ] No state allocated before authentication.
- [ ] Spoofed floods defeated by address validation.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · MAC1 doubles as anti-probing (ZP-C-37).

#### ZP-C-18 · `assert_ne!` on the all-zero shared secret is a remote unauthenticated panic

- **Category:** Handshake / DoS · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-H-77

**Evidence.** Spec §5.2, §12.6 ("low-order key handling"); audit §3.4.
**Current implementation summary.** Low-order X25519 outputs are rejected via `assert_ne!` — a panic
path — on the transport handshake.
**Reasoning.** Any peer sending one of 8 known low-order points triggers a panic: with `panic=abort`,
a single-packet remote process kill of every node/client; with unwind, task death with possible state
inconsistency. Enables the kill-switch leak (ZP-C-68).
**Recommended verification method.** Inspect the reject path; check `panic` setting in release profile.
**Architecture impact.** None.
**Engineering impact.** Trivial for this instance; repo-wide panic sweep is moderate.
**Recommended architectural direction.** Return `Err`, drop silently, increment a metric. Sweep all
`assert*`/`unwrap`/`expect`/`panic`/`unreachable`/`todo`/raw indexing on network-reachable paths.
**Verification checklist.**
- [ ] Low-order point → graceful drop, no panic.
- [ ] No panic-capable construct on any network-input path.
**Final decision.** Pending (Phase 0).
**Notes.** 2026-07-27 · PSA · Reclassified from a hygiene item to a one-packet remote DoS.

#### ZP-M-19 · `0x31` transcript appears to exclude ~2 bytes

- **Category:** Handshake / Authentication · **Severity:** Medium · **Class:** INFER
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-16

**Evidence.** Spec §5.2 (1249+1449−64 = 2634 vs stated 2632); audit §3.4.
**Current implementation summary.** The 2,632-byte confirmation transcript is two bytes short of the
full message pair minus MAC — plausibly the two `0x31` type prefixes.
**Reasoning.** Excluding message-type bytes enables cross-protocol/downgrade confusion; TLS 1.3 covers
every handshake byte for this reason.
**Recommended verification method.** Inspect the transcript byte range; enumerate included fields.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Include every byte — type prefixes and any version field — in
the transcript.
**Verification checklist.**
- [ ] Transcript covers all bytes incl. type/version.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Fold into the ZP-H-16 combiner work.

#### ZP-M-20 · `ml-kem 0.3.0-pre` carries the entire post-quantum claim

- **Category:** Cryptography / Supply Chain · **Severity:** Medium/High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-21, ZP-M-80

**Evidence.** Spec §5.1; audit §3.4.
**Current implementation summary.** A pre-release KEM crate provides all PQ security; relays decapsulate
attacker-chosen ciphertexts on every handshake.
**Reasoning.** Pre-1.0 maturity; KyberSlash-class secret-dependent timing risk under a natural
chosen-ciphertext oracle; no evidence of FIPS 203 KAT/ACVP validation.
**Recommended verification method.** `cargo tree -p ml-kem`; run ACVP vectors; constant-time test of
decapsulation.
**Architecture impact.** Low; dependency swap.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Move to `libcrux-ml-kem` (formally verified) or a vetted
binding; add ACVP vectors as a CI gate; add a `dudect`/`ctgrind` job for decap.
**Verification checklist.**
- [ ] KEM crate post-dates KyberSlash fixes / is formally verified.
- [ ] ACVP KATs pass in CI.
- [ ] Decap constant-time under structured ciphertexts.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Ties to ZP-M-80 constant-time coverage.

#### ZP-M-21 · ML-KEM decapsulation-key ephemerality and zeroization unverified

- **Category:** Cryptography / Forward Secrecy · **Severity:** Medium · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** ZP-M-20 · **Related:** ZP-M-79

**Evidence.** Spec §5.2; audit §3.4.
**Current implementation summary.** FS of `0x30`/`0x31` requires the client ML-KEM decapsulation key to
be ephemeral, single-use, and zeroized; unverified.
**Reasoning.** Cached or non-zeroized decapsulation keys break forward secrecy; many RustCrypto
pre-release types do not zeroize on drop.
**Recommended verification method.** Inspect key lifetime and `Zeroize`/`Drop` behaviour.
**Architecture impact.** None.
**Engineering impact.** Low.
**Recommended architectural direction.** Ephemeral per circuit build, `Zeroizing`, verified drop.
**Verification checklist.**
- [ ] Decap key not cached across builds.
- [ ] Decap key zeroized on drop.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Bundle with ZP-M-79.

---

## 9. Findings — Key Management, Rotation, Forward Secrecy

#### ZP-C-22 · No mix-key rotation epoch; the default onion layer is classical-only

- **Category:** Key Management / Forward Secrecy / PQ · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-25, ZP-M-23, ZP-C-01

**Evidence.** Spec §5.4 (`pq_routing_supported`, PQ Sphinx v2 optional), §4.3 (hardcoded pinned seed
keys); audit §3.5.
**Current implementation summary.** Sphinx per-hop ECDH uses the node's long-term X25519 key with no
documented rotation; the four seeds' keys are hardcoded and permanent; PQ Sphinx v2 is negotiated, not
default, so the default onion layer is X25519-only.
**Reasoning.** No forward secrecy on the primary datapath: key compromise retroactively decrypts all
recorded routing and payload layers. Harvest-now-decrypt-later recovers full routing of every packet.
"Post-quantum" applies to the hop transport handshake, not the routing layer.
**Recommended verification method.** Inspect for a mix-key epoch; confirm PQ Sphinx v2 default state.
**Architecture impact.** High — introduce epoch-scoped mix keys; make PQ Sphinx v2 the sole format.
**Engineering impact.** Moderate; PKI epoch fields, header epoch, grace-period retention.
**Recommended architectural direction.** `NodeDescriptor` carries `{epoch, x25519_pk, mlkem_ek}` for
current+next; clients select by epoch; relays retain previous epoch one grace period then zeroize;
epoch in the Sphinx header; pin identity keys only, not ephemeral-ish material.
**Verification checklist.**
- [ ] Mix keys rotate on an epoch schedule.
- [ ] Epoch carried in the header.
- [ ] Default datapath is PQ (no classical-only fallback).
- [ ] No hardcoded non-identity key pinning.
**Final decision.** Pending (Phase 1/2).
**Notes.** 2026-07-27 · PSA · Also correct §12.4/abstract PQ claim in documentation (Phase 0).

#### ZP-M-23 · The forward-secrecy ratchet is dead code on the real datapath

- **Category:** Key Management / Forward Secrecy · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-C-22 · **Related:** ZP-C-22

**Evidence.** Spec §5.5 ("classical fallback cells sent with epoch 0…full ratchet on `vpn.rs`");
audit §3.5.
**Current implementation summary.** `RATCHET_INTERVAL`/lookahead/epoch contribute no security to the
shipping daemon; the ratchet runs only on a standalone path. Symmetric-only (no DH re-keying → no PCS).
**Reasoning.** Security machinery not on the datapath adds complexity and a false impression of FS.
**Recommended verification method.** Confirm the live datapath does not exercise the ratchet.
**Architecture impact.** Low.
**Engineering impact.** Low; wire in or delete.
**Recommended architectural direction.** Either wire the ratchet into the live path or delete it;
document that FS is within-circuit and PCS comes from circuit rotation.
**Verification checklist.**
- [ ] No dead security code on the datapath.
- [ ] FS/PCS behaviour documented accurately.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Resolve alongside ZP-C-22 epochs.

#### ZP-M-24 · Hidden-service identity key and vanguard set stored in plaintext

- **Category:** Key Management / At-Rest · **Severity:** Medium/High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-60, ZP-C-54

**Evidence.** Spec §9.1 (plaintext HS key; comment claims DPAPI/Argon2id), §9.4 (`hs_vanguards.json`);
audit §3.5.
**Current implementation summary.** HS identity key is on disk in plaintext despite a comment claiming
wrapping; the vanguard set is plaintext JSON; no HS key revocation.
**Reasoning.** Seizure yields the identity key and the exact relay set for guard-discovery. A false
"wrapped" comment defeats review — a comment/behaviour divergence bug class. Address is key-derived, so
no rotation without changing the address.
**Recommended verification method.** Inspect on-disk formats; grep for comment/behaviour divergences.
**Architecture impact.** Low/moderate.
**Engineering impact.** Low; reuse the key wrapper; derive vanguards from identity+epoch.
**Recommended architectural direction.** Wrap HS identity with the existing Argon2id/DPAPI format;
encrypt or deterministically derive the vanguard set; add a signed successor-address record.
**Verification checklist.**
- [ ] HS identity wrapped at rest.
- [ ] Vanguard set not stored in plaintext.
- [ ] No comment/behaviour divergence in key handling.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Treat comment/behaviour divergence as its own class; grep repo-wide.

---

## 10. Findings — Replay Protection (`replay.rs`)

#### ZP-H-25 · Replay window is flushable, and its stated coverage is computed against the wrong rate

- **Category:** Replay / Mixing · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-C-22 · **Related:** ZP-H-26

**Evidence.** Spec §5.6 (65,536-entry window; ~44 min claim at 25 pps); audit §3.6.
**Current implementation summary.** Coverage is computed against the 25 pps cover rate; real throughput
(~409 pps at L3) gives ~2.6 min, and an attacker flooding valid-looking cells evicts the window and
replays.
**Reasoning.** Volume-defeats-replay enables an n-1/flushing attack at a mix — the canonical mixnet
attack replay protection exists to stop.
**Recommended verification method.** Compute real coverage at measured throughput; test window eviction
under flood.
**Architecture impact.** Moderate; epoch-scoped replay detection.
**Engineering impact.** Low/moderate; header epoch + per-epoch set.
**Recommended architectural direction.** Epoch ID in header (with ZP-C-22); reject outside current/prev
epoch; rotating Bloom filter or per-epoch set dropped at rollover.
**Verification checklist.**
- [ ] Replay bounded in time, not count.
- [ ] Flood cannot evict a target before its epoch expires.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Co-designed with ZP-C-22 epochs.

#### ZP-H-26 · Per-circuit replay windows are a memory-exhaustion DoS

- **Category:** Replay / DoS · **Severity:** High · **Class:** INFER
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-25, ZP-H-17

**Evidence.** Spec §5.6 ("both per-circuit and global"), §11.6 (`MemoryMax=512M`); audit §3.6.
**Current implementation summary.** A ~3–4 MB window per circuit; circuits are cheap and unauthenticated
(ZP-H-17).
**Reasoning.** ~130 circuits OOM-kill the relay.
**Recommended verification method.** Measure per-circuit window memory; multiply by max circuits vs the
memory cap.
**Architecture impact.** Moderate; single global epoch filter + per-circuit bitmap.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** One global epoch-scoped filter; per-circuit anti-replay via a
WireGuard-style sliding-window bitmap (O(1) memory).
**Verification checklist.**
- [ ] Replay memory independent of circuit count (bounded).
- [ ] Circuit-creation flood cannot OOM the relay.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Depends on ZP-H-17 for full mitigation.

#### ZP-L-27 · Replay-window persistence durability unverified

- **Category:** Replay / Durability · **Severity:** Low · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-18, ZP-H-25

**Evidence.** Spec §5.6 (`replay_window_<port>.bin`, 60 s); audit §3.6.
**Current implementation summary.** Window persisted every 60 s; atomicity unverified; a crash loses up
to 60 s.
**Reasoning.** With ZP-C-18/ZP-H-25, an attacker who induces a crash then replays within the lost
window.
**Recommended verification method.** Inspect write path for temp+rename atomicity.
**Architecture impact.** None.
**Engineering impact.** Trivial.
**Recommended architectural direction.** Atomic write; accept residual with epoch-scoped detection.
**Verification checklist.**
- [ ] Persistence is atomic (temp + rename).
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Minor; grouped with epoch work.

#### ZP-C-28 · Cover traffic appears additive, not slot-substituting

- **Category:** Mixing / Traffic Analysis · **Severity:** Critical · **Class:** INFER
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** T4, ZP-H-29, ZP-H-30

**Evidence.** Spec §14 ("Cover traffic *adds* ~75 KB/s"), §12.3; audit §3.7.
**Current implementation summary.** Cover appears to be a constant background stream layered on top of
real traffic (total = cover + real), rather than a fixed-rate schedule where each slot is a real packet
or a dummy.
**Reasoning.** Additive padding lets an observer recover the real rate by subtracting a known constant;
it hides absolute silence only. §12.3 proves the weak (silence) property, not the strong (rate) one.
**Recommended verification method.** Inspect the cover-emission task: does it check for pending real
packets before emitting, or emit unconditionally?
**Architecture impact.** High — Loopix sending process.
**Engineering impact.** Moderate; FIFO + Poisson timer + slot substitution.
**Recommended architectural direction.** Client FIFO of real packets; timer at `Exp(λ_send)`; on fire
dequeue a real packet or emit a dummy; never send off-schedule.
**Verification checklist.**
- [ ] Send rate independent of real traffic rate (statistical test).
- [ ] No off-schedule sends.
**Final decision.** Pending verification (Phase 0/1).
**Notes.** 2026-07-27 · PSA · If additive, the abstract's "constant-rate cover traffic" is inaccurate.

#### ZP-H-29 · Fixed-clock cover emission is itself a fingerprint

- **Category:** Mixing / Traffic Analysis · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-28, ZP-M-75

**Evidence.** Spec §6.2 (L3 = 40 ms, L4 = 200 ms fixed); audit §3.7.
**Current implementation summary.** Cover cells emit on a deterministic period.
**Reasoning.** A fixed 40 ms period is trivially detectable by autocorrelation through TLS morphing and
identifies the privacy level, partitioning the set.
**Recommended verification method.** Autocorrelate captured traffic; confirm periodicity.
**Architecture impact.** Moderate; Poisson emission.
**Engineering impact.** Low.
**Recommended architectural direction.** Draw inter-send intervals from `Exp(λ)`; identical λ across
levels; precompute schedule to avoid scheduler-drift leaks.
**Verification checklist.**
- [ ] No detectable emission periodicity.
- [ ] Emission rate not a level identifier.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Superposition of Poisson flows stays Poisson (analysis benefit).

#### ZP-H-30 · The default level L3 has no client cover and no loop traffic

- **Category:** Mixing / Traffic Analysis · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** T4, ZP-H-32

**Evidence.** Spec §4.2 (L3 client cover/loop = "—"); audit §3.7.
**Current implementation summary.** L3 has node cover only; the client→guard link carries unpadded
client send patterns.
**Reasoning.** Node link padding does not protect the client; the client's own send pattern (which
correlates with the destination) is exposed. With 20 ms delay at one mix hop, L3 offers no meaningful
correlation resistance — yet it is the recommended default.
**Recommended verification method.** Inspect client cover/loop emission per level.
**Architecture impact.** Moderate; mandatory client cover at any level claiming TA resistance.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** Client cover mandatory at protective levels; resolve the
throughput tension via the level architecture (Mode decision).
**Verification checklist.**
- [ ] Client cover present at every protective level.
- [ ] Client send pattern not recoverable at the guard.
**Final decision.** Pending (Phase 2 — level architecture).
**Notes.** 2026-07-27 · PSA · Central to the L1–L4 redesign.

#### ZP-H-31 · Cover cells dropped at the exit; no active-attack detection

- **Category:** Mixing / Traffic Analysis · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-28

**Evidence.** Spec §6.2 (cover dropped at exit); audit §3.7.
**Current implementation summary.** Cover cells terminate at the exit and do not loop back; if the
`0x06`/`0x07` tags are visible to intermediate hops, a mix can identify and drop cover.
**Reasoning.** Without loop-back, there is no active-attack (n-1) alarm; a mix that can identify cover
strips padding and restores correlation at zero cost.
**Recommended verification method.** Confirm whether `0x06`/`0x07` are visible to intermediate relays
or only inside the innermost layer.
**Architecture impact.** Moderate; indistinguishable loops.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Cover indistinguishable from real at every hop (dummy-ness
only in the innermost layer); client loops at all levels; alarm on loop loss.
**Verification checklist.**
- [ ] Cover/loop indistinguishable from real at every hop.
- [ ] Loop-loss detector present.
**Final decision.** Pending (Phase 1). **Escalate to Critical** if tags are hop-visible.
**Notes.** 2026-07-27 · PSA · Verification result may raise severity.

#### ZP-H-32 · Mix delay is far too small; the §12.2 analysis measures the wrong quantity

- **Category:** Mixing / Traffic Analysis · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-H-03 · **Related:** T4, ZP-H-30

**Evidence.** Spec §6.1 (L3 20 ms cap 50 ms; L4 200 ms cap 400 ms), §12.2; audit §3.7.
**Current implementation summary.** Small per-hop delays with tight caps; §12.2 bounds per-packet
likelihood ratio.
**Reasoning.** Real correlators accumulate log-likelihood over N packets; advantage → `1−exp(−N·D_KL)`
saturates for N in the thousands (one page load). Caps truncate the exponential (no longer memoryless)
and bound adversary uncertainty. 20 ms at 4 hops with observable sizes is a rounding error.
**Recommended verification method.** Simulate a likelihood-ratio correlator at the actual parameters;
report N at which advantage exceeds 0.9.
**Architecture impact.** High — meaningful mixing needs hundreds of ms/hop (message-latency regime).
**Engineering impact.** Low to change parameters; high product impact (latency).
**Recommended architectural direction.** Remove/raise caps to ≥10λ⁻¹; restate §12.2 over accumulated
KL; set λ honestly per the Mode decision.
**Verification checklist.**
- [ ] §12.2 restated over N-packet accumulation.
- [ ] Published N-to-deanonymise per level.
- [ ] Cap does not break memorylessness.
**Final decision.** Pending (Phase 2/3).
**Notes.** 2026-07-27 · PSA · The security-analysis framing error, not just a parameter.

#### ZP-M-33 · Multipath as designed gives negligible website-fingerprinting benefit

- **Category:** Mixing / Website Fingerprinting · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-H-13 · **Related:** ZP-H-34

**Evidence.** Spec §4.2 (3 circuits, per-flow round-robin); audit §3.7.
**Current implementation summary.** Each flow is assigned to one circuit; packets within a flow stay on
that circuit to avoid TCP reordering.
**Reasoning.** WF benefit requires splitting *within* a flow so no single observer sees the complete
burst pattern; per-flow affinity leaves a page load's dominant connection on one path.
**Recommended verification method.** Inspect the flow→circuit assignment; measure WF classifier accuracy
with and without per-packet splitting.
**Architecture impact.** Moderate — per-packet splitting is uniquely feasible here because the userspace
TCP stack controls reassembly.
**Engineering impact.** Moderate; splitting policy plus reordering tolerance.
**Recommended architectural direction.** Per-packet (or weighted-random) splitting across 3+ circuits as
the default, retaining flow affinity as a fallback for latency-sensitive flows.
**Verification checklist.**
- [ ] Single-flow packets distributed across multiple circuits.
- [ ] WF classifier accuracy measurably reduced versus per-flow affinity.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · A genuine differentiator versus Tor if implemented properly.

#### ZP-H-34 · Website fingerprinting is entirely unaddressed

- **Category:** Traffic Analysis / Website Fingerprinting · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-C-28 · **Related:** ZP-M-33

**Evidence.** Spec §15 (no WF defence listed); audit §3.7.
**Current implementation summary.** Fixed 1024-byte cells only; no adaptive padding, burst shaping, or
defended-mode machines.
**Reasoning.** Deep-learning WF attacks exceed 95% closed-world accuracy against undefended onion
routing and remain effective against constant-rate padding wherever burst structure survives.
**Recommended verification method.** Evaluate against a public WF dataset before making any claim.
**Architecture impact.** High — requires a negotiated circuit-padding framework.
**Engineering impact.** High.
**Recommended architectural direction.** Circuit-padding framework (negotiated client↔relay state
machines driven by histograms); ship a WTF-PAD/APE-class machine plus FRONT; evaluate before claiming.
**Verification checklist.**
- [ ] Padding framework negotiable without protocol change.
- [ ] Measured WF accuracy reduction published.
**Final decision.** Pending (Phase 2/3).
**Notes.** 2026-07-27 · PSA · No WF claim may be made until measured.

---

## 11. Findings — Transports, Obfuscation, Censorship Resistance

#### ZP-C-35 · TLS record version `0x0301` on application data violates RFC 8446

- **Category:** Transport / Censorship · **Severity:** Critical (censorship resistance) · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-C-36, ZP-M-39

**Evidence.** Spec §6.3 (`record_wrap` emits `[0x17 0x03 0x01]`); `morphing.rs`; audit §3.8.
**Current implementation summary.** Application-data records carry `legacy_record_version = 0x0301`.
**Reasoning.** RFC 8446 §5.1 requires `0x0303` for all records except an initial ClientHello. No real
TLS 1.3 stack emits `0x17 0x03 0x01`; this is a one-byte, zero-false-positive DPI signature.
**Recommended verification method.** Capture output and byte-compare against a real rustls transcript.
**Architecture impact.** None.
**Engineering impact.** Trivial (one constant) plus a conformance test.
**Recommended architectural direction.** Emit `0x17 0x03 0x03`; add a byte-equality test against a real
TLS 1.3 transcript.
**Verification checklist.**
- [ ] Record version is `0x0303` on application data.
- [ ] Byte-comparison test against real rustls output passes.
**Final decision.** Pending (Phase 0).
**Notes.** 2026-07-27 · PSA · Smallest fix in the register with a Critical censorship impact.

#### ZP-C-36 · TLS morphing over UDP is a stronger fingerprint than random bytes

- **Category:** Transport / Censorship · **Severity:** Critical (censorship resistance) · **Class:** INFER
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-C-35, ZP-M-41

**Evidence.** Spec §6.3, §4.1 (UDP datapath); audit §3.8.
**Current implementation summary.** Unclear whether the morphing framing is applied to the UDP datapath,
the TCP/TLS channel, or both.
**Reasoning.** TLS does not run over UDP; DTLS records have a different structure (epoch + 48-bit
sequence). TLS record headers inside UDP are definitionally illegitimate and blend with nothing —
strictly worse than random-looking bytes.
**Recommended verification method.** Determine whether `morphing::record_wrap` is applied to UDP
datagrams, TCP streams, or both.
**Architecture impact.** High if applied to UDP — the transport strategy must change.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Remove morphing from UDP. For UDP obfuscation target QUIC
(large population, real connection IDs) or WebRTC/DTLS-SRTP.
**Verification checklist.**
- [ ] No TLS record framing appears in any UDP payload.
- [ ] UDP obfuscation, if any, targets a protocol that legitimately runs over UDP.
**Final decision.** Pending verification (Phase 0).
**Notes.** 2026-07-27 · PSA · Resolve jointly with ZP-C-35.

#### ZP-C-37 · No active-probing resistance

- **Category:** Transport / Censorship · **Severity:** Critical (censorship resistance) · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-H-17 · **Related:** ZP-H-38, ZP-M-48

**Evidence.** Spec §5.2 (`0x30` responds to anyone), §6.3 (ServerHello mimic), §6.3 (self-signed cert),
§4.3 (fixed IPs/ports); audit §3.8.
**Current implementation summary.** Nodes respond to unauthenticated handshakes, emit a ServerHello
mimic to any TLS-shaped opener, and present a self-signed certificate on fixed ports at fixed IPs.
**Reasoning.** Standard censor methodology is to probe a suspicious server directly. Any of these
identifies a Zero Protocol node in a single probe; the network is enumerable and blockable rapidly.
**Recommended verification method.** Probe a reference node as a censor would; confirm distinguishability.
**Architecture impact.** High — obfs4-class authenticated handshake plus bridges.
**Engineering impact.** High.
**Recommended architectural direction.** Elligator2-encoded ephemeral key plus HMAC keyed by the node's
public identity and an epoch; no response at all on MAC failure (read-and-discard for a randomised
duration); random-length padding. Composes with ZP-H-17's MAC1.
**Verification checklist.**
- [ ] Unauthenticated probes receive no distinguishable response.
- [ ] No fixed plaintext bytes at fixed offsets.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · MAC1 (ZP-H-17) and anti-probing are the same mechanism.

#### ZP-H-38 · Real TLS uses a self-signed certificate, TOFU pinning, and a distinctive JA3/JA4

- **Category:** Transport / Censorship & Authentication · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-C-43 · **Related:** ZP-C-37, ZP-C-14

**Evidence.** Spec §6.3 (`tls_transport.rs`, self-signed `zero-guard` cert, TOFU pins), §14 (JA3/JA4
mismatch); audit §3.8.
**Current implementation summary.** TLS 1.3-only channel with a self-signed certificate, TOFU-pinned by
SHA-256 fingerprint; first connection unauthenticated. rustls ClientHello does not match any browser.
**Reasoning.** A self-signed certificate on a non-standard port is a censor heuristic; TOFU means an
adversary present at first contact wins permanently; JA3/JA4 is the primary distinguisher and is
acknowledged in the specification.
**Recommended verification method.** Compute JA3/JA4 for the client and compare against browser
baselines; test first-contact MITM.
**Architecture impact.** Moderate/high.
**Engineering impact.** High (ClientHello templating has no mature Rust equivalent of uTLS).
**Recommended architectural direction.** Real certificates via ACME where possible; bind guard TLS
identity to the signed-consensus Ed25519 identity to remove TOFU; implement a ClientHello template
system; plan for ECH.
**Verification checklist.**
- [ ] No TOFU on the guard TLS channel.
- [ ] ClientHello matches a real browser fingerprint.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Depends on signed consensus (ZP-C-43) to remove TOFU.

#### ZP-M-39 · The size-jitter distribution is its own fingerprint

- **Category:** Transport / Censorship · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-C-35 · **Related:** ZP-C-36

**Evidence.** Spec §6.3 (~60% near-MTU, ~30% mid, ~10% small; 1–3 records/packet); audit §3.8.
**Current implementation summary.** A hand-chosen trimodal record-size mixture with record-split jitter.
**Reasoning.** Real HTTPS size distributions are content-dependent and non-stationary; a fixed 60/30/10
mixture is separable by statistical classifiers.
**Recommended verification method.** Compare emitted size histograms against real HTTPS captures.
**Architecture impact.** Low.
**Engineering impact.** Moderate (requires empirical capture work).
**Recommended architectural direction.** If morphing is retained, derive the distribution empirically and
make it conditional on flow state (handshake / bulk / idle).
**Verification checklist.**
- [ ] Size distribution statistically indistinguishable from the mimicked target.
- [ ] Distribution is non-stationary across flow phases.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Moot if morphing is removed per ZP-C-36.

#### ZP-M-40 · STUN against a Google endpoint leaks the network to Google and to censors

- **Category:** NAT / Metadata & Censorship · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-M-48, ZP-M-75

**Evidence.** Spec §6.4 (`stun.l.google.com:19302`); audit §3.8.
**Current implementation summary.** Every node and client performs STUN against a single Google endpoint
at startup.
**Reasoning.** Google can enumerate the population including client IPs; a censor blocks one hostname to
disable NAT traversal network-wide; the request is a startup signature.
**Recommended verification method.** Inspect STUN configuration and fallback behaviour.
**Architecture impact.** Low/moderate.
**Engineering impact.** Low (an RFC 5389 responder is small).
**Recommended architectural direction.** Run STUN over the network's own nodes via the DHT; fall back to
a rotating third-party set only if self-hosted discovery fails, never to a single endpoint.
**Verification checklist.**
- [ ] No mandatory third-party STUN dependency.
- [ ] Discovery survives blocking of any single endpoint.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Cheap fix; large metadata benefit.

#### ZP-M-41 · "Obfs4-Lite" carries a plaintext magic and is not obfs4

- **Category:** Transport / Censorship · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-C-37, ZP-C-36

**Evidence.** Spec §6.3 (`[magic 4 ‖ nonce 24 ‖ len 4 ‖ scrambled]`); audit §3.8.
**Current implementation summary.** A 4-byte key-derived magic at a fixed offset in every packet, plus a
cleartext length field; the C03-2 per-packet nonce fix is correct.
**Reasoning.** A constant magic at a fixed offset is a perfect DPI signature, and it is derived from the
node's shared key, so a censor running one node identifies every connection to it. obfs4 has no
plaintext framing at all. No length obfuscation, padding, or timing obfuscation.
**Recommended verification method.** Inspect framing for any fixed plaintext bytes.
**Architecture impact.** Moderate.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Remove the magic; encrypt the length field; adopt a real obfs4
implementation or route this need through the QUIC/WebRTC transport.
**Verification checklist.**
- [ ] No fixed plaintext bytes at any offset.
- [ ] Length field encrypted.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Naming should also change; "Obfs4-Lite" implies properties it lacks.

---

## 12. Findings — Directory, DHT, Gossip, Bootstrap

#### ZP-C-42 · Unsigned consensus fallback permits total compromise

- **Category:** Directory / Trust · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** T3, T5, ZP-C-14, ZP-C-43

**Evidence.** Spec §7.5 (unsigned `/consensus` accepted with a warning; unsigned `/api/v1/nodes`
fallback); audit §3.9. Project-tracked as CRIT-03.
**Current implementation summary.** When signature headers are absent the client logs a warning and
proceeds with the unsigned node list.
**Reasoning.** An attacker who answers the directory request supplies an attacker-controlled node list
and keys; with unauthenticated `0x30` the client builds a fully adversarial circuit. Full
deanonymization from one HTTP response, no cryptography broken.
**Recommended verification method.** Serve an unsigned consensus to a client and observe acceptance.
**Architecture impact.** Low to fix; high in consequence.
**Engineering impact.** Trivial (remove fallback paths).
**Recommended architectural direction.** Hard-fail on missing or invalid signature; delete the
`/api/v1/nodes` fallback. No warn-and-continue under any circumstance.
**Verification checklist.**
- [ ] Unsigned consensus is rejected.
- [ ] No unsigned node-list path exists.
**Final decision.** Pending (Phase 0).
**Notes.** 2026-07-27 · PSA · Escalated from "downgrade path" to the principal realistic break.

#### ZP-C-43 · A single TOFU-pinned directory key is the wrong trust model

- **Category:** Directory / Trust (design) · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-C-42 · **Related:** T5, ZP-H-38, ZP-M-48

**Evidence.** Spec §3.4, §7.5 (single Ed25519 key, TOFU-pinned; `directory_mode` default "legacy");
audit §3.9.
**Current implementation summary.** One directory key, pinned on first contact; no rotation or
revocation story; no documented consensus freshness or rollback protection. The effective default root
of trust is four hardcoded seeds.
**Reasoning.** Single point of total compromise; TOFU loses to an adversary present at first launch —
precisely when a user in a hostile network is most observed; a validly-signed but stale consensus can
reinstate withdrawn or malicious relays.
**Recommended verification method.** Inspect for validity windows and monotonic versioning; test
stale-consensus replay.
**Architecture impact.** High — threshold-signed authority model.
**Engineering impact.** High (includes governance, not only code).
**Recommended architectural direction.** Ship *n* authority public keys in the binary; require *m*-of-*n*
signatures; no TOFU. Every consensus carries a monotonic version and `valid-after`/`fresh-until`/
`valid-until`; clients reject stale, future-dated, or downgraded versions. Authorities operated by
distinct parties in distinct jurisdictions. Long term, evaluate Walking Onions.
**Verification checklist.**
- [ ] m-of-n signature verification enforced.
- [ ] Stale or rolled-back consensus rejected.
- [ ] No TOFU on the directory key.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · The governance half cannot be solved in code.

#### ZP-C-44 · Kademlia FIFO eviction with grindable node IDs enables cheap eclipse

- **Category:** DHT / Trust · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** T5, ZP-H-45, ZP-H-49, ZP-H-50

**Evidence.** Spec §7.2 (FIFO eviction; `NodeId = BLAKE2b-256(signing_pk ‖ …)`; unauthenticated
`sender_id`); audit §3.9.
**Current implementation summary.** Buckets evict FIFO; node IDs are a plain hash of a freely-generated
key; RPC sender identity is unauthenticated.
**Reasoning.** FIFO eviction lets an attacker flood fresh IDs and evict all honest contacts in minutes.
IDs are grindable, so targeted eclipse of any `.zero` name or HS descriptor is cheap. Combined, an
adversary controls a client's discovered peers, hence its circuit hops, and can censor or hijack names.
**Recommended verification method.** Inspect eviction policy and ID derivation; simulate a flood.
**Architecture impact.** High — S/Kademlia hardening.
**Engineering impact.** High.
**Recommended architectural direction.** Ping-the-oldest eviction; crypto-puzzle node IDs (leading-zero
constraint, ~20–24 bits initially); authenticated `sender_id`; sibling lists and node-disjoint lookup
paths with agreement; bucket diversity constraints by /16 and AS.
**Verification checklist.**
- [ ] Eviction pings the oldest contact and keeps it if alive.
- [ ] Node IDs carry a proof-of-work constraint.
- [ ] Lookups traverse disjoint paths and require agreement.
- [ ] Flood cannot evict honest contacts.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Gates hidden-service reachability and path-selection integrity.

#### ZP-H-45 · The DHT over UDP is a reflection/amplification vector

- **Category:** DHT / DoS · **Severity:** High · **Class:** INFER
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** ZP-C-44 · **Related:** ZP-H-17

**Evidence.** Spec §7.2 (`K=8`, `REPLICATION_K=16`, unauthenticated `sender_id`); audit §3.9.
**Current implementation summary.** A ~40-byte `FIND_NODE` elicits a response containing up to K or
REPLICATION_K signed node descriptors (~160 B each), giving roughly 30× amplification over spoofable UDP.
**Reasoning.** Relays become a DDoS reflector pool. Beyond third-party harm, this risks operator VPS
termination and legal exposure — an existential problem for a volunteer network.
**Recommended verification method.** Measure request/response byte ratios for each RPC.
**Architecture impact.** Moderate.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Enforce response size ≤ request size until address ownership is
proven (pad requests), or require a QUIC-Retry-style address-validation token
(`MAC(k_server, src_ip ‖ timestamp)`); per-source rate limits; consider carrying the DHT over the
authenticated transport.
**Verification checklist.**
- [ ] No RPC amplifies beyond 1× pre-validation.
- [ ] Address-validation token required for large responses.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Operator-facing risk, not only a network risk.

#### ZP-H-46 · Unauthenticated gossip enables key poisoning and partitioning

- **Category:** Gossip / Trust · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** T3, T5, ZP-C-44

**Evidence.** Spec §7.3 (no signature or MAC; rate caps only); audit §3.9.
**Current implementation summary.** Peer-exchange messages carry no authentication; mitigation is per-
source rate caps and address validation.
**Reasoning.** Rate caps slow but do not prevent an authentication failure; an attacker operating within
the caps steadily injects peers until they dominate a victim's peer set.
**Recommended verification method.** Inspect gossip message format for signatures.
**Architecture impact.** Moderate.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** Sign gossip payloads with the sender's Ed25519 identity and
verify before acceptance; apply per-identity (not per-IP) caps; add /16 and AS diversity constraints on
the peer set. Consider retiring gossip in favour of a hardened DHT to remove a subsystem.
**Verification checklist.**
- [ ] All gossip records verified before acceptance.
- [ ] Caps applied per identity.
- [ ] Peer-set diversity constraints enforced.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Subsystem removal is a legitimate option worth costing.

#### ZP-M-47 · DHT records are replayable and there is no revocation

- **Category:** DHT / Integrity · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-44, ZP-M-51

**Evidence.** Spec §7.2 (no per-record nonce; 2-hour freshness window); audit §3.9.
**Current implementation summary.** A captured signed record replays within its freshness window; no
tombstone or revocation mechanism exists.
**Reasoning.** Without revocation, a compromised key publishes records that cannot be retracted.
**Recommended verification method.** Inspect record format for nonce and revocation support.
**Architecture impact.** Low/moderate.
**Engineering impact.** Low.
**Recommended architectural direction.** Add a per-record nonce; add a signed tombstone with a version
greater than any live record, honoured for a long TTL.
**Verification checklist.**
- [ ] Replayed records rejected.
- [ ] Revocation tombstones honoured and long-lived.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Revocation matters more than the replay nonce.

#### ZP-M-48 · Bootstrap reduces to four IP addresses

- **Category:** Directory / Censorship · **Severity:** Medium; Critical for censorship · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-C-37, ZP-C-43, ZP-M-86

**Evidence.** Spec §7.1 (three-tier bootstrap terminating in four hardcoded seeds), §4.3; audit §3.9.
**Current implementation summary.** Registry and cache assist operators; new users behind a censor fall
back to four fixed IPs. The bootstrap cache is written to disk unencrypted.
**Reasoning.** The network is blockable by four IP entries. The cache is also a forensic artefact naming
the user as a Zero Protocol user and listing their peers.
**Recommended verification method.** Inspect fallback ordering and cache storage.
**Architecture impact.** High — requires bridges and a distribution mechanism.
**Engineering impact.** High.
**Recommended architectural direction.** Unlisted bridges plus a distributor (rdsys/BridgeDB model, or
PoW/CAPTCHA-gated, or trust-based à la Salmon); encrypt the bootstrap cache at rest.
**Verification checklist.**
- [ ] Bootstrap survives blocking of all published addresses.
- [ ] Bootstrap cache encrypted at rest.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Prerequisite for any censorship-resistance claim.

---

## 13. Findings — Naming (`.zero`) and DNS

#### ZP-H-49 · DHT lookups likely leak the client's IP and interest

- **Category:** Naming / Anonymity · **Severity:** High · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** T7, ZP-H-50, ZP-C-44

**Evidence.** Spec §8 (`dht_key_for_domain`), §11.1 (DHT client as a daemon background task); audit §3.10.
**Current implementation summary.** It is unclear whether user-triggered DHT queries are issued directly
from the client IP or over a circuit.
**Reasoning.** If direct, every queried DHT node learns `(client IP, domain)`. For hidden services this
directly deanonymizes the client↔service relationship — defeating the rendezvous protocol before it
starts.
**Recommended verification method.** Determine whether user-triggered lookups traverse a circuit.
**Architecture impact.** Moderate.
**Engineering impact.** Moderate.
**Recommended architectural direction.** All user-activity DHT queries over a circuit; node-to-node DHT
maintenance may remain direct.
**Verification checklist.**
- [ ] User-triggered lookups never originate from the client IP.
- [ ] Maintenance traffic separated from user-triggered traffic.
**Final decision.** Pending verification (Phase 1 — urgent).
**Notes.** 2026-07-27 · PSA · Tor fetches HS descriptors over circuits for exactly this reason.

#### ZP-H-50 · No descriptor blinding: services are enumerable and hosting nodes know what they host

- **Category:** Naming / Hidden Services · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-C-44 · **Related:** T7, ZP-C-55, ZP-C-54

**Evidence.** Spec §8 (static `SHA-256("zero-dns-v1:" ‖ domain)` key), §9.2; audit §3.10.
**Current implementation summary.** The DHT key is a static function of the domain/pubkey and the
descriptor encryption key derives from public data (ZP-C-55).
**Reasoning.** A hosting node knows which service it hosts and can censor, DoS, or report it; anyone can
enumerate all `.zero` services by crawling the keyspace; no client authorization is possible. Tor v2 was
deprecated in part for this.
**Recommended verification method.** Inspect the DHT key derivation and descriptor storage layout.
**Architecture impact.** High — v3-style blinding.
**Engineering impact.** High.
**Recommended architectural direction.** Publish under `blinded_pk = Ed25519-blind(service_pk, period ‖ secret)`,
rotating per period and computable only from the address; add optional client authorization.
**Verification checklist.**
- [ ] Hosting node cannot derive the service identity from what it stores.
- [ ] Keyspace crawl cannot enumerate services.
- [ ] Blinded key rotates per period.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Resolve jointly with ZP-C-54 and ZP-C-55 as one HS-v2 work item.

#### ZP-M-51 · First-come name ownership with no cost, revocation, or recovery

- **Category:** Naming / Governance · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-M-47 · **Related:** ZP-M-47

**Evidence.** Spec §8 (ownership locks to first pubkey); audit §3.10.
**Current implementation summary.** Names are free, permanent, and unrecoverable; ownership locks to the
first storing key.
**Reasoning.** Free permanent names invite mass squatting once the network has value; key loss is
unrecoverable.
**Recommended verification method.** Design review; no code test required.
**Architecture impact.** Moderate — a deliberate naming-model decision.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Either follow GNS (no global namespace; petnames plus zone
delegation, sidestepping squatting entirely) or require proof-of-work per registration scaled to
desirability, mandatory renewal so abandoned names expire, and a signed successor-key recovery path.
**Verification checklist.**
- [ ] Naming model decision recorded with rationale.
- [ ] Abandoned names expire.
- [ ] A recovery path exists for key loss.
**Final decision.** Pending (Phase 2 — model decision required).
**Notes.** 2026-07-27 · PSA · This is a product/governance choice as much as a technical one.

#### ZP-M-52 · DoH design leaks to resolvers and correlates via a shared cache

- **Category:** Naming / DNS Privacy · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-67

**Evidence.** Spec §8 (three pinned resolvers raced; cache with `[30,300]` s TTL clamp); audit §3.10.
**Current implementation summary.** Queries are raced to three pinned resolvers, so all three see every
query; the cache is shared across circuits.
**Reasoning.** ISP visibility is replaced by three-provider visibility, aggregated across users. A shared
cache is a cross-circuit correlation channel: an adversary who triggers lookups and measures latency
probes cache state, linking activity across circuits and defeating rotation.
**Recommended verification method.** Inspect cache scoping and resolver selection.
**Architecture impact.** Moderate.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** Per-circuit cache isolation (or no cache); resolve at the exit
so the resolver sees the exit IP; diversify the resolver set and select randomly per circuit rather than
racing all three.
**Verification checklist.**
- [ ] No cache entry shared across circuits.
- [ ] Resolution occurs at the exit.
- [ ] Resolver selection randomised per circuit.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Cache isolation is part of the stream-isolation work (ZP-C-67).

#### ZP-L-53 · Endianness split between signed canonical form and wire form

- **Category:** Naming / Interoperability · **Severity:** Low · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** —

**Evidence.** Spec §8 note (canonical little-endian `value_len`/`ttl`; wire big-endian); audit §3.10.
**Current implementation summary.** Sign and verify both use the canonical form, so the split is
internally consistent.
**Reasoning.** A re-implementation hazard, and precisely the kind of asymmetry that becomes a
signature-bypass when one side is later "corrected".
**Recommended verification method.** Cross-implementation test vectors.
**Architecture impact.** None.
**Engineering impact.** Low.
**Recommended architectural direction.** Unify on one encoding; publish a cross-implementation test
vector file.
**Verification checklist.**
- [ ] One encoding used for both sign and wire.
- [ ] Published test vectors validate a second implementation.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Ties to the published-specification item (missing feature 15).

---

## 14. Findings — Hidden Services

#### ZP-C-54 · Hidden-service addresses are 80-bit

- **Category:** Hidden Services / Cryptography · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** T7, ZP-C-55, ZP-H-50

**Evidence.** Spec §9.1 (`hex(BLAKE2b-80(…))` = 20 hex chars); audit §3.11.
**Current implementation summary.** The onion address is a 10-byte truncated hash of the verifying key.
**Reasoning.** Collision resistance is 2⁴⁰ — minutes on a GPU — so an address no longer identifies a key.
Second-preimage is 2⁸⁰, within reach of a determined state adversary over time. Tor v2 used 80-bit
addresses and was deprecated for this reason.
**Recommended verification method.** Design review; no test required.
**Architecture impact.** High — breaking address-format change.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Use the full 32-byte Ed25519 public key, base32-encoded with a
checksum and version byte, as Tor v3 does.
**Verification checklist.**
- [ ] Address encodes the full public key.
- [ ] No truncation in the address derivation.
**Final decision.** Pending (Phase 2). **Sequencing note: breaking change — execute before any user holds
an address they value.**
**Notes.** 2026-07-27 · PSA · Longer addresses are the correct trade-off; every serious system made it.

#### ZP-C-55 · Descriptor encryption key is derived entirely from public data

- **Category:** Hidden Services / Cryptography · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** T7, ZP-H-50, ZP-C-54

**Evidence.** Spec §9.2 (`BLAKE2b("zero-hs-v1-desc-enc" ‖ service_pubkey ‖ period)`); audit §3.11.
**Current implementation summary.** The descriptor encryption key derives solely from the service public
key (published in the address) and the period.
**Reasoning.** Anyone knowing the address can decrypt the intro-point list; because the DHT key is also
public-derived, the hosting node can decrypt it too. This is obfuscation presented as a security control,
and it exposes intro points to attack.
**Recommended verification method.** Inspect the key derivation inputs.
**Architecture impact.** High.
**Engineering impact.** High.
**Recommended architectural direction.** Tor v3's two-layer scheme: outer layer decryptable by anyone
with the address (by design — the address is the credential); inner layer encrypted to authorized client
x25519 keys. Combine with blinding (ZP-H-50) so the hosting node cannot derive the address.
**Verification checklist.**
- [ ] Hosting node cannot recover intro points.
- [ ] Client authorization supported.
**Final decision.** Pending (Phase 2, with ZP-C-54 and ZP-H-50).
**Notes.** 2026-07-27 · PSA · Specification wording should not describe this as encryption until fixed.

#### ZP-H-56 · Hidden-service circuits use the unauthenticated `0x30` handshake

- **Category:** Hidden Services / Authentication · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-C-14 · **Related:** T7

**Evidence.** Spec §9.6 (HS hops use `0x30`; cert-verified path is future work); audit §3.11.
**Current implementation summary.** Intro and rendezvous circuits are built with the unauthenticated
handshake.
**Reasoning.** MITM of intro and rendezvous circuits. Combined with ZP-C-54 and ZP-C-55, hidden services
are the weakest component of the system — the inverse of what the user population requires.
**Recommended verification method.** Inspect HS circuit construction handshake selection.
**Architecture impact.** Resolved by ZP-C-14.
**Engineering impact.** Low once ZP-C-14 lands.
**Recommended architectural direction.** Apply the mandatory authenticated handshake to all HS hops.
**Verification checklist.**
- [ ] HS hops use the authenticated handshake exclusively.
**Final decision.** Pending (Phase 2, follows ZP-C-14).
**Notes.** 2026-07-27 · PSA · Dependent finding; no independent design work needed.

#### ZP-H-57 · No effective introduction-point DoS defence

- **Category:** Hidden Services / DoS · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-H-17 · **Related:** T7

**Evidence.** Spec §9.5 (5 INTRODUCE/min per source circuit); audit §3.11.
**Current implementation summary.** Rate limiting is per source circuit; circuits are cheap and
unauthenticated.
**Reasoning.** An attacker opens many circuits, so a per-circuit limit is not a limit. Tor was crippled
by onion-service DoS for years and ultimately shipped a client proof-of-work.
**Recommended verification method.** Load-test intro-point capacity against many-circuit attackers.
**Architecture impact.** Moderate/high.
**Engineering impact.** High.
**Recommended architectural direction.** Client PoW in INTRODUCE1 with difficulty advertised in the
descriptor, adjusted dynamically by the service, and a priority queue at the intro point ordered by
effort. Avoid memory-hard functions that penalise mobile clients.
**Verification checklist.**
- [ ] Attack cost scales with attacker effort, not circuit count.
- [ ] Difficulty adjusts dynamically.
- [ ] Mobile clients remain viable.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Tor's PoW (prop 327) is the reference design.

#### ZP-M-58 · Bespoke rendezvous AKE with no formal analysis

- **Category:** Hidden Services / Cryptography · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-H-83, ZP-H-56

**Evidence.** Spec §9.3 (`master = BLAKE2b("zero-hs-v1-handshake" ‖ dh1 ‖ dh2 ‖ cookie)`; INTRODUCE2
payload key from `X25519(client_eph, service_dh)`); audit §3.11.
**Current implementation summary.** A hand-rolled AKE with directional key derivation; the INTRODUCE2
payload key is a one-sided ephemeral-static DH with no service-side ephemeral contribution.
**Reasoning.** "Probably fine" is not the standard for the component protecting the highest-risk users.
The one-sided DH means INTRODUCE2 confidentiality is only as forward-secret as the service's long-term
DH key.
**Recommended verification method.** Model in Verifpal/ProVerif; confirm whether `dh1`/`dh2` already
include a service ephemeral.
**Architecture impact.** Moderate.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Re-express as a Noise pattern (`Noise_NK` or `Noise_XK` fit the
shape) with a PQ extension along Rosenpass/PQXDH lines, inheriting existing analysis. Add a service-side
ephemeral to the rendezvous leg.
**Verification checklist.**
- [ ] AKE expressed as a standard analysed pattern.
- [ ] Service-side ephemeral present.
- [ ] Formal model published.
**Final decision.** Pending (Phase 2/3).
**Notes.** 2026-07-27 · PSA · Verify the `dh1`/`dh2` composition before assuming the FS gap is real.

#### ZP-M-59 · Per-service monotonic sequence leaks activity to the introduction point

- **Category:** Hidden Services / Metadata · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-M-63

**Evidence.** Spec §9.5 (per-service monotonic sequence bound into a keyed auth tag); audit §3.11.
**Current implementation summary.** A monotonically increasing counter is visible to the intro point.
**Reasoning.** The intro point measures the service's introduction rate over time — a strong side channel
for confirming "is this service the one that had a traffic spike at time T".
**Recommended verification method.** Inspect whether the counter is visible or encrypted to the service.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Replace with a random nonce plus a bounded replay cache, or
encrypt the counter to the service.
**Verification checklist.**
- [ ] Intro point cannot infer service activity rate.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Small change; meaningful metadata reduction.

#### ZP-M-60 · Vanguard sets stored in plaintext and meaningless at n=4

- **Category:** Hidden Services / Key Management · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-M-24 · **Related:** ZP-M-86, ZP-M-24

**Evidence.** Spec §9.4 (`hs_vanguards.json`; L2=4, L3=8); audit §3.11.
**Current implementation summary.** The vanguard mechanism is correctly designed but persisted in
plaintext, and with four network nodes it selects from a pool of roughly two eligible relays.
**Reasoning.** Seizure reveals the service's dependency set; and the mechanism provides no protection at
current network size, which the documentation should not imply.
**Recommended verification method.** Inspect storage; assess eligible pool size at current network size.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Encrypt or deterministically derive the vanguard set (see
ZP-M-24); state the network-size precondition in documentation.
**Verification checklist.**
- [ ] Vanguard set not readable from disk.
- [ ] Documentation states the network-size precondition.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Keep the mechanism; it becomes valuable as the network grows.

---

## 15. Findings — Reputation, Path Selection, Accounting

#### ZP-C-61 · Per-client reputation drives path selection

- **Category:** Path Selection / Anonymity (design) · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-C-43 · **Related:** T5, ZP-C-44, ZP-M-62

**Evidence.** Spec §10.1 (`apply_rep_filter` overwrites selection weight with `rep_weight(score)`;
initial 25, blacklist 10, decay toward 50); audit §3.12.
**Current implementation summary.** Selection probability is a direct function of a score derived from
the client's own observations (handshake success, circuit success, measured latency).
**Reasoning.** Four compounding problems: (1) route capture via selective denial — an adversary degrades
honest relays to steer clients onto its own; (2) the per-client score vector is a persistent client
fingerprint that links sessions across IP changes and rotations; (3) bandwidth is ignored entirely,
destroying load balancing and the main Sybil economic barrier; (4) the claimed Sybil deterrent is
illusory because a new identity starts at 25, above the blacklist threshold of 10, and hourly decay
toward 50 automatically un-blacklists attackers. Dynamics are additionally poor: two transient failures
blacklist an honest new relay.
**Recommended verification method.** Inspect `apply_rep_filter` weighting; simulate selective-denial
steering.
**Architecture impact.** High — subsystem redesign.
**Engineering impact.** High (requires bandwidth-measurement infrastructure).
**Recommended architectural direction.** Selection weight = f(consensus-measured bandwidth), computed
network-wide so every client sees the same weights. Local reputation demoted to a hard blocklist for
unambiguous protocol violations only. Add path diversity constraints (/16, AS, operator family) and
AS-aware selection. Lengthen guard pinning and adopt a sampled-guard-set state machine — 24-hour
rotation gives an adversary far more selection opportunities than months-long rotation.
**Verification checklist.**
- [ ] Selection weights identical across clients.
- [ ] Reputation cannot influence weighting, only exclusion.
- [ ] Diversity constraints enforced on every path.
- [ ] Guard rotation period lengthened; sampled set implemented.
**Final decision.** Pending (Phase 2 — redesign).
**Notes.** 2026-07-27 · PSA · Anchor of theme T5; the audit recommends redesign, not repair.

#### ZP-M-62 · Accounting counters are self-reported, unverifiable, and inflatable

- **Category:** Accounting / Incentives · **Severity:** Medium; High if it settles value · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-C-61, ZP-M-63

**Evidence.** Spec §10.2 (local `AtomicU64` counters; `MB×1 + circuits×10 + hours×100 + hs_conns×50`);
audit §3.13.
**Current implementation summary.** Nothing verifies any counter. The uptime term (100 units/hour)
dominates the bandwidth term (1 unit/MB).
**Reasoning.** The dominant incentive is to exist rather than to relay, which directly subsidises Sybils
(cheap identities under ZP-C-61 plus uptime-dominated rewards make a Sybil farm the optimal strategy).
Guard-byte exclusion, though well-motivated, creates a perverse incentive to avoid the guard role that
clients most need.
**Recommended verification method.** Design review; model the reward function against a Sybil strategy.
**Architecture impact.** High if the layer is retained.
**Engineering impact.** High if credentials are adopted.
**Recommended architectural direction.** Either adopt verifiable bandwidth credentials (blinded,
unlinkable client-issued receipts for service received) or remove the incentive layer entirely and rely
on altruism plus organisational funding. Removal is defensible and is the recommended default absent a
strong reason. Regardless, rebalance so reward tracks verified relayed bytes, not uptime.
**Verification checklist.**
- [ ] Reward is not inflatable by a node acting alone.
- [ ] Reward tracks verified service, not uptime.
- [ ] Decision to retain or remove the layer recorded with rationale.
**Final decision.** Pending (Phase 2 — retain/remove decision required).
**Notes.** 2026-07-27 · PSA · Audit recommends considering deletion; see missing-feature discussion.

#### ZP-M-63 · `accounting.db` on relays is a forensic liability

- **Category:** Accounting / Metadata · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-M-62 · **Related:** ZP-M-59

**Evidence.** Spec §10.2 (per-relay counters incl. HS connections; flushed every 300 s); audit §3.13.
**Current implementation summary.** Relays persist circuits-served and HS-connection counters.
**Reasoning.** A seized relay yields a timeline of hidden-service activity; even aggregate counts assist
confirmation attacks against a target's activity window.
**Recommended verification method.** Inspect stored granularity.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Coarse-grain to hourly buckets at most; add noise
(differentially-private counting); never store per-circuit or per-HS granularity; make the layer opt-in
and off by default.
**Verification checklist.**
- [ ] No per-circuit or per-HS records persisted.
- [ ] Counters noised and coarse-grained.
- [ ] Layer off by default.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Moot if ZP-M-62 resolves toward removal.

---

## 16. Findings — Exit Forwarder and Policy

#### ZP-H-64 · The raw-IP exit path skips the port policy

- **Category:** Exit / Policy & Operator Risk · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-86

**Evidence.** Spec §11.3 (SSRF IP check applied; port/BitTorrent rules skipped on the Sphinx raw-IP
path); audit §3.14.
**Current implementation summary.** The SOCKS5/proxy path enforces the full policy; the primary Sphinx
datapath does not.
**Reasoning.** Operators believe BitTorrent and SMTP are blocked when they are not on the primary path.
Abuse complaints are the most common reason exit operators shut down, so this is an operator-retention
and legal-exposure problem, not only a policy bug.
**Recommended verification method.** Send traffic to a blocked port over the Sphinx exit path; confirm
whether it is forwarded.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** A single `check_egress(dst_ip, dst_port, proto)` called by
every datapath, rather than per-path duplication — the duplication is the root cause.
**Verification checklist.**
- [ ] One enforcement point for all egress paths.
- [ ] Blocked ports rejected on the Sphinx raw-IP path.
**Final decision.** Pending (Phase 1). **Sequencing note: fix before recruiting operators.**
**Notes.** 2026-07-27 · PSA · Operator-facing; prioritise ahead of comparable-severity items.

#### ZP-H-65 · The global 4,096-flow NAT table is a one-client denial of service

- **Category:** Exit / DoS · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-17

**Evidence.** Spec §11.3 (ephemeral ports 40000–60000; 4,096-flow cap); audit §3.14.
**Current implementation summary.** A single global flow cap with no per-circuit quota.
**Reasoning.** One client fills the table and the exit stops serving everyone; trivial and
unauthenticated.
**Recommended verification method.** Open 4,096 flows from one client and observe exit availability.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Per-circuit quota (e.g. 128 flows) with fair-share eviction
under pressure, LRU eviction of idle flows, and a global cap sized to available memory.
**Verification checklist.**
- [ ] One client cannot exhaust the table.
- [ ] Fair-share eviction under pressure.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Straightforward resource-quota fix.

#### ZP-M-66 · Exit source-port allocation may correlate flows to circuits

- **Category:** Exit / Metadata · **Severity:** Medium · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-67

**Evidence.** Spec §11.3 (ports 40000–60000); audit §3.14.
**Current implementation summary.** Allocation strategy across the range is unspecified.
**Reasoning.** Sequential or per-circuit sub-range allocation lets an observer at the exit uplink group
flows by circuit, reconstructing which destinations belong to the same user. Establishment timing is a
further correlation signal that random allocation alone does not remove.
**Recommended verification method.** Inspect allocation; confirm uniform randomness over the full range
and a pool shared across circuits.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Uniform random allocation over the full range from a shared
pool; consider jitter on exit-side connection establishment.
**Verification checklist.**
- [ ] Allocation uniformly random over the full range.
- [ ] Pool shared across circuits.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Complements stream isolation (ZP-C-67).

#### ZP-C-67 · No stream isolation anywhere

- **Category:** Exit / Anonymity (design gap) · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-52, ZP-M-66, ZP-L-74

**Evidence.** Spec §11.1 (all traffic shares 3 round-robin circuits); audit §3.14.
**Current implementation summary.** All of a user's traffic shares the circuit pool with per-flow
round-robin assignment.
**Reasoning.** The exit sees every destination the user contacts, linked, within one rotation window.
Tor isolates by SOCKS credentials and destination, and Tor Browser by first-party domain, specifically
to prevent this. For an ordinary user this is arguably a larger practical privacy loss than any
cryptographic finding in the register.
**Recommended verification method.** Observe exit-side attribution of multiple destinations to one
circuit set.
**Architecture impact.** Moderate/high.
**Engineering impact.** Moderate (more circuits, more setup latency).
**Recommended architectural direction.** Isolate circuits by destination domain (or first-party context
where the SOCKS5 path exposes it); maintain a circuit pool with a deterministic `destination → circuit`
map and periodic re-mapping. Reuse the SOCKS5 credential mechanism (see ZP-L-74) so one change serves
both purposes.
**Verification checklist.**
- [ ] Distinct destinations do not share a circuit within a rotation window.
- [ ] Isolation key derived from destination/first-party context.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Solve jointly with ZP-L-74 and ZP-M-52.

---

## 17. Findings — Client Leak Prevention and Datapath

#### ZP-C-68 · The kill switch is a no-op on Linux and macOS

- **Category:** Leak Prevention / User Safety · **Severity:** Critical · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** T6, ZP-C-18, ZP-C-69

**Evidence.** Spec §11.2, §12.6 ("only backs up/restores the default route"); audit §3.15.
**Current implementation summary.** Route backup and restore only; no fail-closed enforcement.
**Reasoning.** If the daemon crashes — and ZP-C-18 shows one packet can crash it — or a circuit fails, or
the route is restored for any reason, traffic exits in the clear from the user's real IP with no warning.
For a privacy VPN this is the failure mode that causes concrete harm.
**Recommended verification method.** `kill -9` the daemon mid-transfer and capture on the physical
interface; assert zero egress.
**Architecture impact.** Moderate.
**Engineering impact.** Moderate (three platform implementations).
**Recommended architectural direction.** Fail-closed firewall rules installed before the tunnel comes up
and removed only on clean shutdown: nftables default-drop on the physical interface with explicit allows
(Linux), a pf anchor (macOS), WFP filters (Windows). The rules must survive daemon death — that is the
entire mechanism.
**Verification checklist.**
- [ ] Zero egress after `kill -9` mid-transfer, on all three platforms.
- [ ] Rules installed before tunnel establishment.
- [ ] Rules persist across daemon crash.
**Final decision.** Pending (Phase 0/1).
**Notes.** 2026-07-27 · PSA · Highest user-harm finding in the register.

#### ZP-C-69 · IPv6 leak risk

- **Category:** Leak Prevention / User Safety · **Severity:** Critical if present · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P0 · **Dependencies:** — · **Related:** T6, ZP-C-68

**Evidence.** Spec §11.2 (TUN at `fd00::2`; DNS redirection described for Windows only); audit §3.15.
**Current implementation summary.** The TUN carries a ULA address; whether the host's IPv6 default route
is captured is unverified. Linux/macOS DNS handling is not described.
**Reasoning.** On a dual-stack network, if `::/0` is not routed into the tunnel, every IPv6-reachable
destination — most large sites — is contacted directly from the user's real IPv6 address. This is the
most common real-world VPN leak and constitutes complete deanonymization.
**Recommended verification method.** Dual-stack test with capture on the physical interface; verify
`::/0` capture; test DNS leakage under `systemd-resolved` and macOS per-interface resolvers.
**Architecture impact.** Low.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** Capture `::/0` and `0.0.0.0/0` with high-priority routes plus
firewall enforcement, or disable IPv6 for the tunnel's lifetime and block it at the firewall. Add
automated leak tests to CI.
**Verification checklist.**
- [ ] No IPv6 egress on the physical interface while connected.
- [ ] No DNS egress outside the tunnel on any platform.
- [ ] Automated leak tests in CI.
**Final decision.** Pending verification (Phase 0).
**Notes.** 2026-07-27 · PSA · Verify before any further anonymity work.

#### ZP-M-70 · The 30-second route watchdog leaves a 30-second leak window

- **Category:** Leak Prevention · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-C-68 · **Related:** T6

**Evidence.** Spec §11.1 (Windows route watchdog, 30 s); audit §3.15.
**Current implementation summary.** Route integrity is enforced by polling.
**Reasoning.** Polling is the wrong mechanism for a security-critical invariant; a route change leaks
until the next poll.
**Recommended verification method.** Change the route mid-session; measure time to correction and bytes
egressed.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Event-driven reaction via `NotifyRouteChange2` /
`NotifyIpInterfaceChange`, backed by WFP fail-closed rules so a route change cannot leak at all.
**Verification checklist.**
- [ ] Route changes handled on notification, not poll.
- [ ] Zero egress during a forced route change.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Subsumed largely by ZP-C-68's fail-closed rules.

#### ZP-M-71 · MTU 1420 versus 1024-byte Sphinx payload

- **Category:** Client Datapath / Correctness · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-72, ZP-C-01

**Evidence.** Spec §11.2 (TUN MTU 1420), §5.3 (1024-byte payload); audit §3.15.
**Current implementation summary.** A 1420-byte IP packet does not fit a 1024-byte payload; either
fragmentation occurs (with an undocumented reassembly path) or packets are dropped or truncated.
**Reasoning.** Reassembly buffers are a classic DoS and correctness hazard; truncation is a data-loss
bug.
**Recommended verification method.** Send a full-MTU packet and observe handling end to end.
**Architecture impact.** Low.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** Set TUN MTU to the largest value fitting one payload after all
headers (≈1000) and assert no packet exceeds payload capacity. If fragmentation is retained, bound
reassembly memory per circuit and per client and test fragment-overlap handling.
**Verification checklist.**
- [ ] No packet exceeds payload capacity.
- [ ] Reassembly memory bounded (if fragmentation retained).
- [ ] Fragment-overlap cases handled safely.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Related to the previously-fixed MTU truncation work on the TCP-proxy path.

#### ZP-M-72 · Padding to 1024 wastes capacity and pins throughput low

- **Category:** Client Datapath / Performance · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** ZP-M-71 · **Related:** ZP-H-09

**Evidence.** Spec §5.3, §14 (195–576 KB/s); audit §3.15.
**Current implementation summary.** Every packet costs a full cell regardless of size, with four
public-key operations per packet network-wide.
**Reasoning.** This is the principal cause of the measured throughput. Larger cells amortise the
per-packet asymmetric cost.
**Recommended verification method.** Benchmark throughput against cell size.
**Architecture impact.** Moderate (geometry change).
**Engineering impact.** Moderate.
**Recommended architectural direction.** Evaluate a larger, configurable cell geometry. Trade-off: larger
cells worsen small-packet latency and coarsen padding granularity. Resolve alongside the Mode decision,
since the underlying cost is inherent to per-packet public-key onioning.
**Verification checklist.**
- [ ] Cell geometry decision recorded with measured justification.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Symptom of the architectural tension in audit §2.1.

---

## 18. Findings — IPC and Local Attack Surface

#### ZP-M-73 · Windows loopback IPC with a DPAPI token is same-user-only protection

- **Category:** IPC / Local Security · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-L-74

**Evidence.** Spec §11.4 (Windows TCP `127.0.0.1:7891` gated by a DPAPI-sealed token); audit §3.16.
**Current implementation summary.** Any local process may connect; the token is the only barrier, and
DPAPI-protected data is decryptable by any process running as the same user.
**Reasoning.** Any user-level process can read the token and then change the privacy level, disconnect
the tunnel, publish DNS records, or start and stop hidden services — a silent downgrade to no privacy.
**Recommended verification method.** Attempt token retrieval and IPC control from a second same-user
process.
**Architecture impact.** Low/moderate.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Named pipe with an explicit DACL restricted to the intended
client, plus `GetNamedPipeClientProcessId` and image-path verification. Security-relevant commands
(privacy level, disconnect) should require UI confirmation rather than token authentication alone. The
same reasoning applies to the UID-granular Unix path.
**Verification checklist.**
- [ ] A second same-user process cannot drive the IPC.
- [ ] Privacy-level changes require human confirmation.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Ties to the level-switching control requirement in the L1–L4 architecture.

#### ZP-L-74 · SOCKS5 authentication is optional, permitting local proxy attribution

- **Category:** IPC / Local Security · **Severity:** Low/Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-C-67, ZP-M-73

**Evidence.** Spec §11.4 (`127.0.0.1:1080`, optional RFC-1929 auth); audit §3.16.
**Current implementation summary.** Authentication is off by default, so any local process can proxy
through the user's circuits.
**Reasoning.** Traffic from arbitrary local software is attributed to the user's circuits.
**Recommended verification method.** Connect from an unauthenticated local process.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Mandatory authentication with a per-session random credential
handed to the UI; use the same credential as the **stream-isolation key** (ZP-C-67), solving two
problems with one mechanism, as Tor does.
**Verification checklist.**
- [ ] SOCKS5 requires authentication by default.
- [ ] Credential doubles as the isolation key.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Deliberately bundled with ZP-C-67.

---

## 19. Findings — NAT Traversal

#### ZP-M-75 · Four-second keepalives are a fingerprint and a battery cost

- **Category:** NAT / Metadata · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-H-29, ZP-M-40

**Evidence.** Spec §6.4 (4 s keepalive, tuned down for CGNAT); audit §3.17.
**Current implementation summary.** A perfectly periodic 4-second keepalive.
**Reasoning.** A second deterministic periodicity alongside the 40 ms cover clock gives an observer two
independent signals to lock onto. On mobile, a 4-second keepalive prevents radio sleep and severely
affects battery life.
**Recommended verification method.** Autocorrelate captured traffic; measure mobile power draw.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Jitter the interval (at minimum uniform in [3.5, 4.5] s);
preferably fold keepalives into the Poisson cover schedule so they are not separately observable. Prefer
a TCP/TLS transport on mobile where NAT timeouts are longer.
**Verification checklist.**
- [ ] No detectable keepalive periodicity.
- [ ] Keepalives indistinguishable from cover traffic.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Resolve with ZP-H-29 as one scheduling change.

#### ZP-L-76 · Hole punching without ICE is fragile

- **Category:** NAT / Reliability · **Severity:** Low · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-C-36, ZP-M-40

**Evidence.** Spec §6.4 (5-packet punch at 50 ms spacing); audit §3.17.
**Current implementation summary.** A fixed hole-punch sequence without ICE candidate gathering or
connectivity checks.
**Reasoning.** Fragile across NAT types; the documented CGNAT blocker is consistent with this.
**Recommended verification method.** Test across symmetric, restricted-cone, and CGNAT topologies.
**Architecture impact.** Low/moderate.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Adopt a real ICE implementation if the WebRTC transport is
pursued for censorship resistance (ZP-C-36) — one investment serves both NAT traversal and blocking
resistance.
**Verification checklist.**
- [ ] Connectivity established across all tested NAT classes.
**Final decision.** Pending (Phase 2).
**Notes.** 2026-07-27 · PSA · Bundle with the transport strategy decision.

---

## 20. Findings — Implementation Quality, Testing, Operations

#### ZP-H-77 · Panic-freedom on network paths is not enforced

- **Category:** Rust Implementation / DoS · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P0 · **Dependencies:** — · **Related:** ZP-C-18, ZP-H-78

**Evidence.** Existence of `assert_ne!` on parsed input (ZP-C-18); audit §3.19.
**Current implementation summary.** No lint-level enforcement prevents panicking constructs on
network-reachable code paths.
**Reasoning.** The presence of one such construct demonstrates the discipline is not mechanically
enforced; more will exist. Memory safety does not prevent panics, resource exhaustion, or state-machine
confusion.
**Recommended verification method.** Repo-wide grep on parse paths; enable the lints and observe
failures.
**Architecture impact.** None.
**Engineering impact.** Moderate (mechanical but wide).
**Recommended architectural direction.** In every module parsing untrusted bytes, deny
`clippy::unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`,
`integer_division`, `unreachable`, `todo`. Enable `overflow-checks` in release for parsing crates; use
`panic = "unwind"` with `catch_unwind` at task boundaries so a bug degrades one circuit rather than the
daemon.
**Verification checklist.**
- [ ] Lints enabled and CI-enforced on all parsing modules.
- [ ] Task boundaries isolate panics.
- [ ] No panic reachable from network input.
**Final decision.** Pending (Phase 0).
**Notes.** 2026-07-27 · PSA · Prerequisite for closing ZP-C-18 as a class rather than an instance.

#### ZP-H-78 · No fuzzing of wire parsers

- **Category:** Testing / Implementation Quality · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-H-77 · **Related:** ZP-H-83, ZP-H-13

**Evidence.** Absence in spec §13; audit §3.19.
**Current implementation summary.** No fuzz targets exist for any parser handling untrusted input.
**Reasoning.** A daemon parsing bytes from the open internet without fuzzing is not production-ready;
Rust does not mitigate the relevant bug classes (panics, resource exhaustion, state confusion), and unit
tests structurally cannot find them.
**Recommended verification method.** Stand up `cargo-fuzz` targets and run against a persistent corpus.
**Architecture impact.** None.
**Engineering impact.** Moderate.
**Recommended architectural direction.** Fuzz `sphinx::process`, `pq_sphinx::process`, all handshake
parsers, DHT RPC decode, gossip decode, `ZeroDnsRecord::parse/verify`, `HiddenServiceDescriptor::open`,
`morphing::record_unwrap`, obfs4-lite decode, `socks5`, `ip_pkt`, `tun_stack` (highest priority), and
`cert`/`csr` parse. Structure-aware inputs via `arbitrary`; CI-integrated with a persistent corpus; every
crash becomes a regression test.
**Verification checklist.**
- [ ] All listed parsers have fuzz targets.
- [ ] Fuzzing runs in CI with a persistent corpus.
- [ ] Crashes converted to regression tests.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · `tun_stack` is the priority target per ZP-H-13.

#### ZP-M-79 · Zeroization coverage unverified

- **Category:** Rust Implementation / Key Hygiene · **Severity:** Medium · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-21, ZP-H-08

**Evidence.** Spec §5.1; audit §3.19.
**Current implementation summary.** `x25519-dalek::StaticSecret` zeroizes; bare `[u8; 32]` derived keys
do not. Coverage across derived material is unverified.
**Reasoning.** Reply-key windows (256 keys × circuits), ratchet epoch caches, and transient plaintext
buffers are the exposure. `Vec` reallocation leaves copies behind.
**Recommended verification method.** Grep for `Zeroizing` / `ZeroizeOnDrop` coverage across key material.
**Architecture impact.** None.
**Engineering impact.** Low/moderate.
**Recommended architectural direction.** Wrap every derived key in `Zeroizing<[u8;32]>` or a
`ZeroizeOnDrop` newtype; use fixed arrays or pre-allocated `Zeroizing<Vec<u8>>` for plaintext buffers.
**Verification checklist.**
- [ ] All derived keys zeroize on drop.
- [ ] Plaintext buffers do not leave reallocated copies.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Bundle with ZP-M-21.

#### ZP-M-80 · Constant-time coverage unverified

- **Category:** Rust Implementation / Side Channels · **Severity:** Medium · **Class:** CHECK
- **Status:** Needs Testing · **Priority:** P1 · **Dependencies:** ZP-M-20 · **Related:** ZP-H-08

**Evidence.** Spec §5.1 (`subtle` used for IPC token, reply MAC, passwords); audit §3.19.
**Current implementation summary.** Constant-time comparison is confirmed for three call sites; coverage
of `gamma`, confirmation MACs, descriptor MACs, and cookie comparison is unverified.
**Reasoning.** Free to fix, and the ML-KEM decapsulation path in particular faces a natural
chosen-ciphertext timing oracle (ZP-M-20).
**Recommended verification method.** Grep `subtle::ConstantTimeEq` coverage; add a `dudect`/`ctgrind`
job for decapsulation.
**Architecture impact.** None.
**Engineering impact.** Low.
**Recommended architectural direction.** Constant-time comparison for every MAC and secret comparison;
CI job for decapsulation timing.
**Verification checklist.**
- [ ] All MAC/secret comparisons constant-time.
- [ ] Decapsulation timing test in CI.
**Final decision.** Pending verification (Phase 1).
**Notes.** 2026-07-27 · PSA · Bundle with ZP-M-20.

#### ZP-M-81 · `daemon.rs` and `node.rs` are too large to audit

- **Category:** Rust Implementation / Maintainability · **Severity:** Medium · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-83

**Evidence.** Spec §4.1 (≈4.6k and ≈2.9k LoC), §15 (project-acknowledged); audit §3.19.
**Current implementation summary.** Single files contain the client state machine, circuit management,
cover traffic, the packet splitter, and background tasks.
**Reasoning.** A file of this size cannot be security-reviewed, which raises the cost and lowers the yield
of the planned external audit. Refactoring must precede the audit, not follow it.
**Recommended verification method.** Line counts and cyclomatic complexity per module.
**Architecture impact.** None.
**Engineering impact.** High.
**Recommended architectural direction.** No file over ~800 lines; extract the datapath into a state
machine with explicit, testable transitions.
**Verification checklist.**
- [ ] No source file exceeds the agreed line budget.
- [ ] Datapath expressed as an explicit state machine.
**Final decision.** Pending (Phase 2). **Sequencing note: complete before commissioning the external audit.**
**Notes.** 2026-07-27 · PSA · Multiplies the value of every subsequent review.

#### ZP-M-82 · The committed `wintun.dll` is unpinned (supply chain)

- **Category:** Operations / Supply Chain · **Severity:** Medium/High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-85

**Evidence.** Spec §12.6 (committed, unpinned); audit §3.19.
**Current implementation summary.** A binary DLL is committed with no hash pinning and no signature
verification.
**Reasoning.** A supply-chain backdoor vector and a code-signing problem that will fail enterprise review.
**Recommended verification method.** Inspect build inputs and load-time verification.
**Architecture impact.** None.
**Engineering impact.** Low.
**Recommended architectural direction.** Do not commit the binary; download at build time against a
pinned SHA-256 and verify the Authenticode signature at load time. Apply the same rule to any vendored
binary. Extend `cargo-deny` with a license allowlist and a `bans` section forbidding duplicate versions
of cryptographic crates.
**Verification checklist.**
- [ ] No unpinned binaries in the repository.
- [ ] Authenticode verified at load.
- [ ] `cargo-deny` bans duplicate crypto crate versions.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Duplicate `curve25519-dalek` versions are a real and common hazard.

#### ZP-H-83 · No adversarial or property-based testing

- **Category:** Testing Strategy · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** ZP-H-78 · **Related:** ZP-C-01, ZP-C-28, ZP-C-42

**Evidence.** Spec §13 (2,294 cases); audit §3.20.
**Current implementation summary.** A large suite that structurally cannot catch ZP-C-01 (no wire-length
invariant test), ZP-C-28 (no statistical traffic test), or ZP-C-42 (no negative/adversarial test).
**Reasoning.** Test count is a weak signal; what matters is which bug classes the suite can catch. The
three most severe findings in the register all survived it.
**Recommended verification method.** Map existing tests to finding classes; identify uncovered classes.
**Architecture impact.** None.
**Engineering impact.** High.
**Recommended architectural direction.** Add, in priority order: (1) wire-invariant tests (byte-exact
length at every hop, for every path length, for all cell types; cover/real indistinguishability);
(2) a malicious-peer harness (drops, selective delay, replay, payload tagging, unsigned consensus, forged
NodeAd, low-order points, DHT flood) with **every finding in this register becoming a regression test**;
(3) property-based tests (Sphinx round-trips, `beta` filler determinism, replay-window semantics, record
canonicalisation); (4) KAT vectors (ACVP for ML-KEM; RFC 8439, 7748, 8032; BLAKE2) plus published Sphinx
test vectors so a second implementation can be validated; (5) differential testing against an existing
Sphinx implementation; (6) formal models of `0x30`, `0x31`, and the HS rendezvous AKE in Verifpal, and
ProVerif/Tamarin for the critical ones; (7) an anonymity simulator running statistical-disclosure and
timing-correlation attacks at n = 4, 20, 50, 200, with published curves; (8) automated leak tests.
**Verification checklist.**
- [ ] Wire-invariant tests present and failing pre-fix.
- [ ] Malicious-peer harness covers every register finding.
- [ ] KAT vectors gate CI.
- [ ] Formal models published for all three handshakes.
- [ ] Anonymity simulation results published.
**Final decision.** Pending (Phase 1, extending through Phase 3).
**Notes.** 2026-07-27 · PSA · The register's findings are the specification for this work.

#### ZP-L-84 · Reported test count exceeds the in-tree count

- **Category:** Testing / Documentation Integrity · **Severity:** Low · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-H-83

**Evidence.** Spec §13 (2,294 reported vs ~1,990 in-tree functions); audit §3.20.
**Current implementation summary.** A ~15% unexplained discrepancy in the headline test figure.
**Reasoning.** In a document whose premise is that the code is the source of truth, an unreconciled
headline number undermines the premise.
**Recommended verification method.** Reconcile the counting methodology.
**Architecture impact.** None.
**Engineering impact.** Trivial.
**Recommended architectural direction.** Reconcile or drop the larger figure; state the counting method.
**Verification checklist.**
- [ ] Test count reconciled and methodology documented.
**Final decision.** Pending (Phase 1).
**Notes.** 2026-07-27 · PSA · Documentation-integrity item.

#### ZP-H-85 · Release trust key is all zeros and release URLs are placeholders

- **Category:** Operations / Release Integrity · **Severity:** High · **Class:** SPEC
- **Status:** Confirmed · **Priority:** P1 · **Dependencies:** — · **Related:** ZP-M-82

**Evidence.** Spec §11.6, §12.6 (placeholder trust key and URLs); audit §3.21.
**Current implementation summary.** The trusted release key is all zeros; release and directory URLs are
not deployed.
**Reasoning.** An all-zero trusted key is worse than no key if any code path treats "signature verifies
against the configured key" as success without checking the key is real — the classic empty-key-accepts-
everything bug. An attacker who also knows the zero private key produces valid signatures.
**Recommended verification method.** Attempt an update signed under the zero key and observe acceptance.
**Architecture impact.** Low.
**Engineering impact.** Low.
**Recommended architectural direction.** Hard-fail when the trust key is unset or the zero key; establish
a real release trust root; pursue reproducible builds and a transparency log so binary-to-source
correspondence is verifiable.
**Verification checklist.**
- [ ] Update path rejects the zero key.
- [ ] Real trust root established.
- [ ] Reproducible builds published.
**Final decision.** Pending (Phase 1/2).
**Notes.** 2026-07-27 · PSA · Verify the empty-key acceptance behaviour specifically.

#### ZP-M-86 · Four hosts, one provider, one city, one jurisdiction, one operator

- **Category:** Deployment / Anonymity (fundamental) · **Severity:** Medium (fundamental) · **Class:** SPEC
- **Status:** **Deferred** · **Priority:** P2 · **Dependencies:** — · **Related:** ZP-M-60, ZP-C-43, ZP-M-48

**Evidence.** Spec §14 (four Hetzner VPS in Helsinki), §15; audit §3.21, §11.
**Current implementation summary.** The reference deployment is four hosts at one provider, in one city,
under one operator.
**Reasoning.** Anonymity is bounded by the number of *independent operators*, not nodes. Four hosts under
one entity is an anonymity set of one: a single legal request to a single company in a single
jurisdiction yields the entire network. Every claim in specification §12 that depends on non-collusion is
presently false by construction.
**Recommended verification method.** Not applicable — this is a deployment and governance fact.
**Architecture impact.** None directly; it bounds the value of all other work.
**Engineering impact.** None; this is community and governance work.
**Recommended architectural direction.** Recruit independent operators in distinct jurisdictions; target
30+ operators before making any anonymity claim. Publish network size and operator diversity in the
client UI so users can assess their actual risk. Build the governance that makes independent directory
authorities possible (ZP-C-43).
**Verification checklist.**
- [ ] Operator count and jurisdictional diversity published.
- [ ] Anonymity claims gated on a stated minimum network size.
**Final decision.** **Deferred** — resolves through governance and community growth, not through V2
protocol or implementation work. Tracked here so it is not lost.
**Notes.** 2026-07-27 · PSA · Status `Deferred` per Status Guide §3.5; the audit identifies this as the
binding constraint on the entire system. No code change substitutes for it.

---

## 21. Completeness attestation

### 21.1 Manifest

The register contains the following 86 finding identifiers, in numerical order. Each corresponds
one-to-one with a finding in the source audit. None has been omitted, merged, split, or renumbered.

```
ZP-C-01  ZP-H-02  ZP-H-03  ZP-M-04  ZP-M-05  ZP-L-06  ZP-C-07  ZP-H-08
ZP-H-09  ZP-M-10  ZP-H-11  ZP-C-12  ZP-H-13  ZP-C-14  ZP-C-15  ZP-H-16
ZP-H-17  ZP-C-18  ZP-M-19  ZP-M-20  ZP-M-21  ZP-C-22  ZP-M-23  ZP-M-24
ZP-H-25  ZP-H-26  ZP-L-27  ZP-C-28  ZP-H-29  ZP-H-30  ZP-H-31  ZP-H-32
ZP-M-33  ZP-H-34  ZP-C-35  ZP-C-36  ZP-C-37  ZP-H-38  ZP-M-39  ZP-M-40
ZP-M-41  ZP-C-42  ZP-C-43  ZP-C-44  ZP-H-45  ZP-H-46  ZP-M-47  ZP-M-48
ZP-H-49  ZP-H-50  ZP-M-51  ZP-M-52  ZP-L-53  ZP-C-54  ZP-C-55  ZP-H-56
ZP-H-57  ZP-M-58  ZP-M-59  ZP-M-60  ZP-C-61  ZP-M-62  ZP-M-63  ZP-H-64
ZP-H-65  ZP-M-66  ZP-C-67  ZP-C-68  ZP-C-69  ZP-M-70  ZP-M-71  ZP-M-72
ZP-M-73  ZP-L-74  ZP-M-75  ZP-L-76  ZP-H-77  ZP-H-78  ZP-M-79  ZP-M-80
ZP-M-81  ZP-M-82  ZP-H-83  ZP-L-84  ZP-H-85  ZP-M-86
```

**Count: 86.** Numbering is contiguous from 01 to 86 with no gaps.

### 21.2 Reconciliation against the source audit

| Source audit artefact | Coverage in this register |
|---|---|
| §3.1–§3.21 subsystem findings | All findings transcribed with original IDs. |
| §6 Top 20 Critical Issues | All 20 present; see §2 severity table. |
| §7 Top 20 Improvements | Captured within the `Recommended architectural direction` field of the corresponding findings. Improvements are not separate records because each maps to one or more findings; §22.2 gives the mapping. |
| §8 Missing Features | Captured in §22.1 below. Missing features are capability gaps rather than defects and are therefore recorded separately, not as findings. |
| §9 Roadmap Phases 0–3 | Encoded in the `Implementation Priority` field (P0–P3) of every finding. |
| §10 Verification Checklist | Encoded in the `Recommended verification method` field of every `Needs Testing` finding. |
| §2 Architectural critique (Mode A/B; four-level partitioning) | Recorded as cross-cutting themes T1 and T2 in §4, and carried into Phase 2 by ZP-H-09, ZP-M-72, ZP-H-30. Superseded in part by the L1–L4 architecture note; see §22.3. |
| §11 Closing assessment | Non-finding narrative; retained in the source audit. |

### 21.3 Severity conditionality

Nine findings carry conditional severity, which the register preserves rather than flattening. Seven
are marked in the master index with a compound severity (e.g. `M/C`); two carry the conditionality in
their detail record only, because the condition determines whether the finding exists at all rather
than how severe it is.

| ID | Recorded severity | Escalates to | On condition |
|---|---|---|---|
| ZP-M-04 | Medium | **Critical** | `gamma` excludes the `beta` filler region |
| ZP-M-20 | Medium | **High** | KEM crate predates KyberSlash mitigations |
| ZP-M-24 | Medium | **High** | Assessed against key-compromise impact for hidden services |
| ZP-M-48 | Medium | **Critical** | Assessed against censorship-resistance goals |
| ZP-M-62 | Medium | **High** | The accounting layer is connected to settled value |
| ZP-L-74 | Low | **Medium** | Assessed jointly with the absence of stream isolation (ZP-C-67) |
| ZP-M-82 | Medium | **High** | Assessed against supply-chain and enterprise-review criteria |
| ZP-C-07 | Critical | — | Exists only if replies are **not** re-onioned per hop; verification decides |
| ZP-H-31 | High | **Critical** | `0x06`/`0x07` cover tags are visible to intermediate hops |

Severity may be revised in later phases. The finding **identifier never changes**, per
`FINDING_TEMPLATE.md` §1; the severity letter in the ID reflects severity at first issue only.

---

## 22. Companion records

### 22.1 Missing features (capability gaps, not defects)

The source audit §8 identifies capabilities whose absence weakens the protocol but which are not
defects in existing behaviour. They are recorded here for Phase 2 scoping and are **not** assigned
finding IDs.

| # | Capability | Rationale | Phase |
|---|---|---|---|
| MF-01 | SURBs (single-use reply blocks) | Keystone primitive; eliminates return-path state and restores bidirectional unlinkability | P1/P2 |
| MF-02 | Bridges and a bridge-distribution system | Without it there is no censorship resistance | P2 |
| MF-03 | A Snowflake-equivalent transport | The only effective option when all known infrastructure is blocked | P2 |
| MF-04 | Circuit-padding framework | Enables WF defences to be deployed and tuned without protocol changes | P2 |
| MF-05 | Client proof-of-work for hidden services | Tor's hard-won lesson on onion-service DoS | P2 |
| MF-06 | AS/topology-aware path selection | The realistic global adversary is a handful of ASes and IXPs | P2 |
| MF-07 | Guard-set management state machine | Replaces the single 24-hour pin | P2 |
| MF-08 | Unidirectional circuits | Raises the correlation bar; enabled by MF-01 | P3 |
| MF-09 | Per-epoch published mix keys in the PKI | Prerequisite for forward secrecy (ZP-C-22) | P1 |
| MF-10 | Reproducible builds, real trust root, transparency log | Binary-to-source correspondence is a first-class property for a privacy tool | P2 |
| MF-11 | Mobile clients | The anonymity set is dominated by where users actually are | P2 |
| MF-12 | Bandwidth-measurement authorities | Prerequisite for consensus weighting (ZP-C-61) | P2 |
| MF-13 | Public metrics/health portal | Makes network size and diversity auditable; disciplines claims | P2 |
| MF-14 | Sybil-detection tooling | Cluster relays by fingerprint, uptime, /16, AS, TLS characteristics | P2 |
| MF-15 | Published versioned specification with test vectors | Currently the code is the specification, so only one implementation can exist | P2 |
| MF-16 | Vulnerability disclosure policy and security contact | Required before there are users, not after | P0 |

### 22.2 Improvement-to-finding mapping

The source audit's Top 20 Improvements map to findings as follows. Improvements are realised through
the `Recommended architectural direction` of their constituent findings.

| Improvement | Findings |
|---|---|
| Length-invariant Sphinx packets | ZP-C-01, ZP-H-02 |
| Remove all unsigned/unauthenticated fallbacks | ZP-C-42, ZP-C-14, ZP-C-15, ZP-H-46 |
| Never panic on network input | ZP-C-18, ZP-H-77 |
| Cookie-based DoS defence on all entry points | ZP-H-17, ZP-H-45, ZP-H-26, ZP-C-37 |
| Fail-closed kill switch, IPv6 capture, leak tests | ZP-C-68, ZP-C-69, ZP-M-70 |
| Threshold-signed consensus with validity windows | ZP-C-43, ZP-C-42 |
| Epoch-scoped mix keys + header epoch | ZP-C-22, ZP-H-25, ZP-M-23, MF-09 |
| Transcript-binding hybrid combiner | ZP-H-16, ZP-M-19 |
| Sender-chosen per-hop delays | ZP-H-03, ZP-M-05, ZP-H-32 |
| Loopix sending process | ZP-C-28, ZP-H-29, ZP-H-30, ZP-H-31 |
| Consensus bandwidth weights replace reputation | ZP-C-61, MF-12 |
| Path diversity constraints | ZP-C-61, MF-06 |
| Full-key onion addresses + blinded descriptors | ZP-C-54, ZP-C-55, ZP-H-50 |
| Stream isolation | ZP-C-67, ZP-L-74, ZP-M-52, ZP-M-66 |
| Fuzz all wire parsers | ZP-H-78, ZP-H-13 |
| S/Kademlia hardening | ZP-C-44, ZP-H-45, ZP-M-47 |
| Authenticated obfuscation; drop the TLS mimic | ZP-C-37, ZP-C-35, ZP-C-36, ZP-M-41, ZP-M-39 |
| One wire-visible profile | ZP-H-11, ZP-H-29, ZP-H-30, ZP-C-22 (theme T2) |
| Formal models of the handshakes | ZP-H-83, ZP-M-58 |
| Refactor before external audit | ZP-M-81 |

### 22.3 Relationship to the L1–L4 architecture note

The source audit recommended collapsing the L1–L4 privacy levels into two protocol modes. That
recommendation was subsequently revised: the defect is four *wire images*, not four *user-facing
labels*, and a two-protocol split was assessed as worse for maintainability and usability.

The revised position — one protocol, one wire image, four levels differing only in an encrypted
delay parameter, post-guard path, exit permission, and local policy — is recorded in the L1–L4
architecture note and supersedes audit §2.2. It does **not** alter any finding in this register.
Findings ZP-H-03, ZP-H-11, ZP-H-29, ZP-H-30, ZP-C-22, and ZP-M-72 are the technical prerequisites for
that architecture, and ZP-M-73 gains an additional requirement (level changes must be human-confirmed,
not programmatic).

---

## 23. Change control

### 23.1 Amending this register

- Findings are **never deleted**. A finding disproved by verification becomes `False Positive` and
  remains in the register with its disproving evidence.
- Finding identifiers are **never reused or renumbered**, including the severity letter.
- Every status change records date, author, and justification in the finding's `Notes` field.
- New findings from future reviews are appended using `FINDING_TEMPLATE.md` and continue the numbering
  sequence from 87.
- The register version increments on any structural change; finding-level edits increment the minor
  version.

### 23.2 Review cadence

The register is reviewed at each phase gate. A phase may not be declared complete while any finding
assigned to it remains `Needs Testing`.

### 23.3 Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-27 | Principal Security Architect | Initial Phase 1 baseline. 86 findings transcribed from the adversarial audit with full lifecycle metadata. |

---

*End of Verified Findings Register.*
