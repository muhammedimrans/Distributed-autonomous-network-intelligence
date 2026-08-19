# Zero Protocol V3 Complete Independent Validation Audit

**Date:** 2026-08-17
**Branch audited:** `claude/zero-protocol-v3-audit-8kxac9` (identical to `origin/main` at audit time — 6 commits total)
**Method:** Independent, read-only, evidence-first re-derivation. No claim from any ADR, migration doc, or
`ENGINEERING_LOG.md` was accepted without an independently-traced file:line citation and an explicit
reachability check (does a real entrypoint — `main.rs` → `daemon.rs`/`client.rs`/`node_loop.rs` — actually
call this code, or does only a test?). Nine parallel evidence-gathering passes were run over disjoint areas
of the repository (wire/crypto core, runtime call-graph, ZDIL, dirauth/path-selection/transport, privacy/
credentials/hidden-services/economics, legacy-code census, test/config wiring, telemetry/adversarial
security, plus a manual git-history and build-health pass); this document is the cross-checked synthesis.
No source code, ADRs, or architecture documents were modified. No files were deleted. Two build artifacts
(`Cargo.lock`, `fuzz/target/`) generated incidentally by diagnostic `cargo` commands during this audit were
removed before finishing; they are not part of the deliverable.

---

## 1. Executive Summary

Zero Protocol's V3 core cryptography and wire format (ML-KEM-768/X25519 hybrid handshake, HKDF domain
separation, Adiantum/ChaCha20 onion layering, the 1320-byte `WireCell`) are **real, spec-faithful, and
individually well-engineered** — this is not a paper protocol. But the repository as committed **does not
compile**, for two independent reasons unrelated to protocol design (§14, §21), and even reading the source
as intended, the V3 runtime is not what a user of `zero vpn`/`zero daemon` actually gets:

- The two "maximum privacy" levels, **L3 and L4, are hardcoded to route their primary circuit through the
  legacy pre-V3 TLS/Sphinx path**, never V3 (§12, §16).
- **Every persisted guard hop — the single most sensitive hop in the whole topology — silently loses its
  V3 capability and falls back to the legacy handshake** the moment it's saved to disk, which is the normal
  steady state for any returning user (§5, §16).
- **ZDIL, the "Distributed Intelligence Layer," has zero production callers anywhere.** It is a well-built,
  inert library that never receives real telemetry and never influences a running node (§13).
- Of the eight ADR-mandated architecture phases (Phase 2 through Phase 9 in the repo's own numbering), the
  clear majority follow one repeating pattern: **a new module is written and unit-tested in isolation, a
  migration document declares the "legacy" path superseded, and the new module is never wired into
  production while the legacy path — or a third, undocumented mechanism — is what actually runs** (§5–§11).
- The project's own regression-anchor test suite already documents a **live, silent authentication downgrade**
  (anchor EDS-002-T03) that this audit independently reconfirmed still present in `daemon.rs`/`node_loop.rs`
  (§18, §24).
- **CLAUDE.md's claim that "CI greps for [forbidden telemetry fields]" is false** — no such check exists in
  `.github/workflows/ci.yml`, and peer IPs, circuit IDs, destination addresses, and per-circuit byte counts
  are logged together on 25+ live call sites in the hot path (§19, §24).
- The repository's own internal documentation is **not a reliable source of truth**: three migration
  documents in the same directory, dated the same week, give three different classifications for the same
  32-line file (`pq_kdf.rs`); one catalog document recommends deleting live V3 core code (`replay.rs`'s
  `SlidingReplayWindow`) as "dead V2"; CLAUDE.md's own "Source of truth" table points at `docs/` paths that
  don't exist (the real files live under `document/`) (§20, §22).

Where the audit found genuinely solid, wired, verified work, it says so explicitly: DirAuth consensus
verification and quorum enforcement (§5), path-selection diversity/reputation weighting (§6), the hidden-service
intro→rendezvous→HS flow (§10), and the core Adiantum/ChaCha20/HKDF onion-layer cryptography (§14) are all real
and reachable from production entrypoints. The defect pattern here is specific and diagnosable, not a
blanket "nothing works" — see §30 for the full, evidence-scoped verdict.

---

## 2. Repository Baseline

- **Git history is not evidence of a phased migration.** The entire repository has exactly **6 commits**.
  470 files / 158,595 lines — effectively the whole tree, including the historical `version2/` design corpus
  and most `docs/`/`document/` audit prose — landed in a single `chore: initialize project infrastructure`
  commit. Only the last three commits are incremental, real engineering: `feat: implement Zero Distributed
  Intelligence Layer (ZDIL)` (34 files, +10,159 lines), `feat(v3): integrate V3 protocol handshake runtime`
  (9 files, +1,491 lines), `feat: implement Zero Protocol V3 return data plane` (6 files, +1,125 lines,
  commit `4315007`). The elaborate "Phase 1A through 1I", "Runtime Cutover Step 0/Phase2/Phase3" narrative
  told across dozens of migration documents is **not corroborated by version-control history** — those
  documents were authored essentially all at once, not produced incrementally alongside phased engineering
  work as their prose implies (§22).
- **CLAUDE.md's own "Source of truth" table is stale.** It names `docs/architecture/...`, `docs/decisions/`,
  and `docs/migration/INVENTORY.md`. None of these paths hold the canonical files. The real architecture
  doc, 26 ADRs, and generated inventory live under **`document/`** (`document/architecture/`,
  `document/decisions/0001…0026-*.md`, `document/migration/INVENTORY.md`). `spec/wire.md` and
  `spec/handshake.md` themselves correctly cite the `document/` paths — only CLAUDE.md is wrong.
  `document/migration/INVENTORY.md` is additionally dated 2026-08-02, **two weeks stale** relative to the
  V3 runtime-cutover doc series that only exists under `docs/migration/` (dated 2026-08-16/17) — the two
  documentation trees were never reconciled with each other.
- **`docs/migration/` and `document/migration/` are two different, partially-overlapping trees**, not one
  canonical + one mirror. `docs/migration/` uniquely holds the entire runtime-cutover narrative
  (`V3_RUNTIME_CUTOVER_STEP0.md`, `_PHASE2_AUDIT.md`, `_PHASE3_PLAN.md`, `V3_LEGACY_RUNTIME_RETIREMENT_AUDIT.md`,
  `V3_LEGACY_CODE_RETIREMENT_AUDIT.md`). `document/migration/` uniquely holds `INVENTORY.md`,
  `PHASE_4_MIGRATION_AND_DEAD_CODE.md`, `PHASE_5_MIGRATION_AND_DEAD_CODE.md` (about path selection, not a
  "5th" architecture phase — see the phase-numbering note below), `PROPOSED-DISPOSITIONS.md`,
  `phase-0-node-decomposition.md`. The four files present in both trees are not always identical: the two
  `PHASE_5_MIGRATION_AND_DEAD_CODE.md` copies have substantively different prose and framing for the same
  subsystem (one candid about "Deprecate & Replace," the other reads as "Completed & Verified" marketing
  copy for the same underlying facts).
- **Root-level `PHASE_6/7/8/9_MIGRATION_AND_DEAD_CODE.md` files exist only at repo root**, outside the
  directory (`document/migration/`) CLAUDE.md designates as the generated/authoritative migration record.
  `document/migration/` has no equivalents for phases 6–9 at all.
- **Phase numbering is internally inconsistent across the repo.** ADR filenames, ADR titles, test filenames,
  and this task's sequential phase numbers all disagree with each other in a consistent off-by-one/off-by-two
  pattern (e.g., this document's "Phase 3" = ADR `0013`, which titles *itself* "Phase 5," tested by
  `tests/phase5_path_selection_tests.rs`; this document's "Phase 5" = the ADR/file series titled "Phase 6";
  and so on through "Phase 8" = file series "Phase 9"). This audit follows the task brief's sequential
  numbering (§3–§11 below) and calls out the corresponding repo-internal filename at the top of each section.
- **The crate does not currently compile** (detailed in §14, §21) — `cargo build`/`cargo check`/`cargo test
  --list` all fail before reaching any protocol logic, due to a dependency-version conflict, and
  independently, `node_loop.rs` calls a method that does not exist anywhere in the crate. No `Cargo.lock` is
  committed, so this is not a one-off local artifact — CI's `build` job (`.github/workflows/ci.yml`) resolves
  dependencies fresh on every run and would hit the identical failure.
- Binary: `zero` (from `src/main.rs`), library: `zero_protocol` (`Cargo.toml:2`). 109 files under `src/`,
  ~100,000 total lines of Rust across `src/`+`tests/`. 107 files under `tests/`, 1,517 `#[test]` functions in
  `tests/*.rs` plus 757 more inline in `src/**/*.rs`.

---

## 3. Phase 0 Validation — Specification Lockdown

- `spec/wire.md` (306 lines) and `spec/handshake.md` (270 lines) exist, are internally consistent with each
  other, and are the actual normative source consulted by the live V3 code (`wire_cell.rs`, `handshake_codec.rs`,
  `handshake_engine.rs` all cross-reference and match them field-for-field — §14, §15).
- `spec/vectors/` holds 22 JSON vector files covering cell headers, handshake codec/full flow, KDF, transcript,
  onion forward/backward, redundancy check, consensus fetch/verify/aggregate/observation/keepalive, shared
  randomness, session keys, ratchet, cookie, descriptor, network-attribution aggregation, and an ACVP-style
  ML-DSA-65 keygen test case. These vectors are genuinely exercised by inline `#[cfg(test)]` modules
  co-located in the `src/` files they validate (§21.1.2) — this is real, not decorative.
- **Gap:** `spec/vectors/` has **zero coverage** for traffic shaping, privacy profiles, anonymous credentials,
  MTU/exit policy, hidden services, or economics (this document's Phases 5–8, §7–§11) — CLAUDE.md Rule 3
  ("Test vectors before implementation") was not followed for those four phases; all "vectors" for them live
  only under `tests/*.json`, outside the normative `spec/vectors/` directory.
- **Gap:** `spec/handshake.md` itself states the credential-bearing link-handshake wire format was
  *deliberately left unspecified*, pending a freeze "before Phase 6 [sic] starts" — yet `src/credentials.rs`
  and `src/link_handshake.rs` already implement and byte-serialize a concrete scheme (Blind RSA-2048/RFC 9474)
  against that unfrozen format, a process violation of CLAUDE.md Rule 1 even though (per §8) that code turns
  out not to be reachable at runtime.
- `spec/wire.md`'s frozen packet-type registry (§5) and the implemented inner relay-command bytes in
  `src/packet.rs` **use the same numeric values (0x06/0x07) for inverted meanings** with no ADR reconciling
  the two namespaces — see §7 Finding 1 and §15.
- **Verdict: 🟢 IMPLEMENTED + TESTED, NOT FULLY RUNTIME-VERIFIED.** The spec itself is sound and the vector
  discipline that exists is real, but coverage is incomplete for four of eight later phases and one
  concrete wire-byte contradiction between spec and implementation was found.

---

## 4. Phase 1 Validation — Cell + Cryptographic Core

Full detail in §14 (Cryptographic Audit) and §15 (Wire Protocol Audit). Summary:

| Claim | Status | Basis |
|---|:---:|---|
| 1320/1280/16/24-byte frozen cell geometry | 🟡 | Single source of truth in code, spec-matching — but a re-exported `CELL_SIZE` symbol used by 3 transport wrapper files doesn't exist, so those files don't compile (§15 A.1). |
| Protocol version 0x30 hard-gate on receive | 🟡 | The one spec-correct, ordered `validate_cell()` pipeline exists but is **never called from any runtime module** — live inline checks are inconsistent; one accepts `0x03` in addition to `0x30` (§15 A.2). |
| ML-KEM-768 + X25519 hybrid handshake | 🟡 | Correctly implemented, vector-verified, reachable via a real call chain — but currently unbuildable (§14 B.1, §21). |
| Adiantum forward-onion / ChaCha20 backward-onion | ✅ | Genuinely wired to `daemon.rs`/`node_loop.rs`, vector-verified against reference implementation (§14 B.7, §15 A.5). |
| HKDF domain separation (10 spec labels, hop/epoch/TH-bound) | ✅ | All present, vector-verified, cross-hop distinctness proven (§14 B.5). |
| Transcript hash (`TH`) / `network_id` / `consensus_hash` binding | ⚠️ | `TH` construction itself is correct, but **both client and relay hardcode `network_id = 1`**, and the **client additionally hardcodes `consensus_hash = [0u8;32]`** at the only two real call sites — ADR-0001's entire purpose is a no-op in practice (§14 B.5b). |
| Legacy Sphinx (1344B) coexistence | ⏳/❌ | Not dead code — the live default/fallback onion-routing implementation, a permanent dual path with V3 (§14 A.3, A.6). |
| Nonce/(key,nonce) reuse prevention on V3 relay ingress | ❌ | The replay-window call this depends on does not compile (§14 B.8, §21). |
| Relay key sourcing (verified-consensus only) | ✅ | Confirmed end-to-end for the handshake call chain (§14 B.12). |
| Build/compile health | ❌ | Two independent compile breaks (§14 §0, §21). |

**Verdict: 🟡 PARTIAL — IMPLEMENTED IN LIBRARY, SPEC-FAITHFUL WHERE READABLE, BUT NOT CURRENTLY BUILDABLE
OR FULLY RUNTIME-VERIFIED.**

---

## 5. Phase 2 Validation — Directory Authorities + Consensus

*(Repo files use no distinct "Phase 2" label; corresponds to ADRs 0005–0011.)*

| Claim | Implementation | Runtime caller | Status |
|---|---|---|:---:|
| k-of-n dual (ML-DSA-65+Ed25519) threshold signature verify, keys from trust set only | `src/dirauth/verify.rs:74,136` | `src/directory.rs:435 fetch_nodes()` → `verify_consensus_raw` | ✅ |
| Trust roots fail-closed, no silent dev-key fallback | `src/dirauth/trust.rs`, `src/directory.rs:142-160` | `DirectoryClient::new` | ✅ |
| Period rollback/jump, prev_hash chain, validity window | `src/dirauth/verify.rs:95-130` | same call site | ✅ |
| CONSENSUS_REQ/RESP accept-rule | `src/consensus_fetch.rs:65` | **NOT FOUND** — module's own doc comment: *"Not wired into bootstrap.rs yet"* | ⏳ |
| Relay static keys sourced from verified consensus, never off-wire | `src/directory.rs:531-602` | `handshake_runtime.rs:53 extract_hop_v3_keys` | ✅ |
| `consensus_hash` transcript binding | `handshake_engine.rs:187` | **Client side broken**: `daemon.rs:3790,4148` hardcode `[0u8;32]`. Relay side correct: `node_loop.rs:1382-1387` reads its real tip. | ⚠️ |
| Guard-hop V3 keys survive persistence | `src/guard.rs:95-155 GuardSetMember` | `GuardSetMember` **has no `ml_kem_768` field at all** — persisted guards always downgrade to legacy handshake | ⚠️ |
| Shared randomness commit-reveal (ADR 0007) | `src/dirauth/sr.rs` (336 lines, real crypto) | Wired into consensus **construction** (`dirauth/consensus.rs:510-524`) — **never consumed** by `path_selection.rs`/`guard.rs` once published | 🟡 |

**Most consequential finding:** the guard-hop `ml_kem_768` loss on persistence (`guard.rs:142-145`) is not
theoretical — it is the *normal steady state* for any user beyond their first circuit, since guard sets are
deliberately persisted for stability. Combined with `daemon.rs:3784`'s `let use_v3 =
!hop.ml_kem_768.is_empty();`, this means **the guard hop — the one relay that learns the client's real IP —
routinely and silently uses the legacy pre-V3 handshake**, in direct contradiction of CLAUDE.md's "never
downgrade silently" invariant. See §16 and §24.

**Verdict: 🟡 PARTIAL.** Consensus fetch/verify/trust are solid (✅). The two mechanisms meant to bind V3
security to that verified consensus (`consensus_hash` transcript binding, guard-hop PQ-key persistence) are
both broken in the ordinary runtime path.

---

## 6. Phase 3 Validation — Path Selection + Diversity

*(Repo files call this "Phase 5" — ADR 0013, `tests/phase5_path_selection_tests.rs`.)*

| Claim | Implementation | Runtime caller | Status |
|---|---|---|:---:|
| 5-point diversity (fingerprint/family/subnet/ASN/hosting-provider) | `path_selection.rs:131-221 DiversityValidator` | `PathSelector::select_path` (`:378-497`, called at every hop filter) | ✅ |
| Guard–Exit country/AS collusion isolation | `path_selection.rs:224-266` | same | ✅ |
| Sublinear stake/bandwidth/reputation weighting | `path_selection.rs:268-321` | `pick_candidate_from_pool` (`:518-548`) | ✅ |
| L1/L2/L3(+L4) hop-count profiles (2/3/4 hop) | `path_selection.rs:33-58 PathProfile` | match arms `:404-478` | ✅ |
| Path selection actually consulted for real circuits (not bypassed) | `directory.rs:607-646 select_path()` | `client.rs:326,506`; `daemon.rs:652,673,1910,1923,1960,3208,3222`; `vpn.rs:352` | ✅ |
| Persistent guard set maintains diversity across restarts | `path_selection.rs:324-371 GuardManager` | `directory.rs:617-627` | 🟡 (diversity logic correct; loses `ml_kem_768` on the handshake boundary — see §5) |

`src/circuit.rs` is confirmed structurally incapable of bypassing path selection — it is 41 lines of
per-circuit key/session state with no hop-selection logic of its own; all hop selection happens exclusively
upstream in `directory::select_path`.

**Verdict: ✅ IMPLEMENTED + WIRED + VERIFIED**, with the one caveat carried over from §5 (guard persistence
losing V3 eligibility, which is a handshake-layer defect, not a diversity-logic defect).

---

## 7. Phase 4 Validation — Transport Adaptation + Bridges

*(ADR 0012, correctly labeled "Phase 4" in its own filename — the one phase where task numbering and repo
numbering agree. ADR's own status is honestly self-labeled "Proposed — Blueprint," not "Complete.")*

| Claim | Implementation | Runtime caller | Status |
|---|---|---|:---:|
| `ZeroTransport` trait / `RawUdpTransport`/`ObfsTransport` | `src/transport.rs` (857 LOC) | only via `transport_selector.rs` (itself unwired) | 🟢 |
| `TlsTransport` (real `rustls` TLS 1.3) | `src/tls_transport.rs` | **Bypasses the abstraction**: `daemon.rs:4208 build_one_circuit_tls()` calls it directly for the guard hop only, gated by `daemon.rs:1970` (`use_real_tls || level_u8 >= 3) && idx==0`) | 🟡 |
| `QuicTransport` | `src/quic_transport.rs` (`#![allow(dead_code)]`) | **NOT FOUND** outside its own tests and the unwired selector | ⏳ |
| `TransportSelector` (fallback ordering + persisted cache) | `src/transport_selector.rs` (`#![allow(dead_code)]`) | **NOT FOUND** — zero callers in `daemon.rs`/`client.rs`/`main.rs` | ⏳ |
| Bridge descriptors (dual-signed, offline DirAuth-issued) | `src/bridge.rs` (`#![allow(dead_code)]`) | **NOT FOUND** — no config field, no call site anywhere; its one intended consumer (`TransportSelector::with_bridges`) is itself unwired | ⏳ |
| Legacy `PrivacyLevel`-driven transport wrapping | `privacy.rs:185-190`, `transport.rs` obfs4 fns (flagged for deletion by the migration doc) | **Split by entry point**: wired in `client.rs:38-41` (the `zero client` CLI path), **absent** in `daemon.rs` (the persistent `zero daemon`/`zero vpn` path most users run) | ⚠️/🔴 |

The migration-tracking doc's own unchecked box (`document/migration/PHASE_4_MIGRATION_AND_DEAD_CODE.md:57`)
already admits this: *"Update `client.rs`/`node_loop.rs`/`privacy.rs`/`daemon.rs` to consume `ZeroTransport`
traits"* — confirmed still true by direct grep.

**Verdict: ⏳ LIBRARY NOT WIRED**, for the new Phase-4 abstraction as a whole. `daemon.rs::build_one_circuit`
unconditionally binds raw UDP with one hand-rolled TLS carve-out; nothing dispatches through
`TransportId`/`ZeroTransport`/`TransportSelector`.

---

## 8. Phase 5 Validation — Privacy Profiles + Traffic Shaping

*(Repo files call this "Phase 6" — ADR 0014, `tests/phase6_traffic_shaping_tests.rs`.)*

- **Wire-format contradiction**: `spec/wire.md` §5 freezes `0x06=PADDING`/`0x07=LOOP`; `src/packet.rs:106-107`
  defines the inner relay-command bytes `RELAY_LOOP=0x06`/`RELAY_COVER=0x07` — **exactly swapped**, in two
  different framing layers, undocumented by any ADR (§3, §15).
- **The rejected legacy 4-tier/1-hop enum is still the live `PrivacyLevel` type.** `privacy.rs:28-38` still
  defines `L1Direct` (`hop_roles()` → 1 hop, Exit only) and `L4FullMix`, contradicting the migration doc's
  claim of "total elimination." Mitigating fact: `hop_roles()`/`to_path_profile()` have **zero callers**
  outside `privacy.rs`'s own tests — the live circuit-builder path uses the correct, wired
  `path_selection::PathProfile` (§6) instead, so no 1-hop circuit is ever actually built — but the buggy,
  ADR-contradicting accessor remains present as a landmine, and `deep_tests.rs:517` still asserts its 1-hop
  behavior as *correct*.
- **The ADR-mandated engine (`RateLadder`/`LinkShaper`/`LoopScheduler`/`ChaffGenerator` in
  `src/traffic_shaping.rs`) is 100% unwired** — zero non-test callers anywhere. What actually runs instead is
  three separate, older, ADR-undocumented mechanisms: mix delay via `reply.rs`/`rand_distr::Exp` (✅ wired),
  cover traffic via a fixed 1-pkt/sec `tokio::time::interval` in `daemon.rs`/`node_loop.rs` (✅ wired, but not
  the claimed rate-ladder), and loop traffic via `node_loop.rs:809-903` using ephemeral, non-consensus,
  locally-generated session keys rather than the ADR's client-dispatched, cryptographically-tagged loop cells
  with return-tag verification (🟡 partial — traffic exists, the claimed tampering-detection property does
  not).
- `src/morphing.rs` (TLS camouflage) **is** genuinely wired (`client.rs`, `daemon.rs:2847-2862`, `node_loop.rs`).

**Verdict: 🟡 PARTIAL.** Real mix-delay and cover/loop traffic run live, but through mechanisms the ADR does
not describe; the ADR's own named engine is inert; one wire-byte contradiction with `spec/wire.md` is
unresolved.

---

## 9. Phase 6 Validation — Anonymous Credentials

*(Repo files call this "Phase 7" — ADR 0015, `tests/phase7_anonymous_credentials_tests.rs`.)*

- **Blind RSA-2048 (RFC 9474)** is genuinely implemented (`src/credentials.rs`, custom big-integer modular
  arithmetic, real blind/unblind/sign) — 🟢 tested, not runtime-verified.
- **`src/link_handshake.rs`, the module meant to carry the credential over the wire, has zero callers outside
  itself and its own test file.** The real guard-link handshake path (`handshake_engine.rs`/
  `handshake_runtime.rs`/`handshake_codec.rs`) never references `credentials::` or `link_handshake::` at all.
  `src/double_spend.rs` inherits the same isolation (only reachable through the unwired `link_handshake.rs`).
- **Inverted reality vs. the migration doc**: `PHASE_7_MIGRATION_AND_DEAD_CODE.md` frames `src/admission.rs`'s
  static hex-token allowlist as "the problem" that anonymous credentials replace. In fact `admission.rs` is
  the **only one of the two systems enforced at any real admission point**
  (`node_ads.rs:332 validate_admission`, `main.rs:438-466`, `node_install.rs:523`, `node_ops.rs:304`) — and
  it's disabled by default (`AdmissionConfig::enabled = false`). The claimed replacement was never wired in.

**Verdict: ⏳ LIBRARY NOT WIRED**, plus 🔴 LEGACY ACTIVE for the admission gate the ADR claims was superseded —
a direct instance of the cross-cutting "new module built, legacy module kept live, migration doc says the
opposite happened" pattern documented in §11.

---

## 10. Phase 7 Validation — MTU + Exit Hardening + Hidden Services

*(Repo files call this "Phase 8" — ADR 0016, `tests/phase8_mtu_exit_hs_tests.rs`.)*

- **1220-byte inner MTU is enforced, but not by the module built for it.** `src/mtu.rs`'s
  `MtuManager`/segmentation-reassembly/ICMP-"packet too big" generator has zero callers anywhere (⏳). The
  limit is actually enforced by a separate, older mechanism — `onion_bwd.rs:56 MAX_BWD_IP_LEN=1220`, checked
  live at `node_loop.rs:1509-1532` — but by outright **drop**, not the ADR's claimed segmentation/reassembly.
  A second, independent number, `tun.rs:32 TUN_MTU=1420`, is what the OS-level TUN device is actually told,
  leaving an unwired 1221–1420-byte gap that is silently dropped rather than segmented or ICMP-signaled.
- **`exit_policy.rs` (331 lines, real `ExitPolicy`/`ExitAbuseFilter`/`hardened_default()`) has zero runtime
  callers.** The live exit path, `forwarder.rs:631 ExitForwarder::forward_packet` (called from
  `node_loop.rs:1096,2502`), performs NAT rewrite and sends to the internet **with no policy check anywhere
  in the function** — traffic is forwarded unconditionally. A *second*, different `ExitPolicy` struct
  (`forwarder.rs:146-272`) *is* consulted, but only on the SOCKS5 path (`socks5.rs:652`), not the primary
  TUN/onion exit path used by ordinary circuits and hidden services. The migration doc's specific claim that
  `node_ops.rs` auto-loads `hardened_default()` is **directly false** — grep confirms no such reference exists.
- **Hidden services are the clear exception in this phase: genuinely wired end-to-end.** Client → intro point →
  rendezvous → HS is traced through real, non-test-only entrypoints
  (`daemon.rs:1218-1505 DaemonCommand::ServiceStart`, `socks5.rs:423-559`, `hs_listener.rs`, `hs_circuit.rs`,
  `intro_circuit.rs`, `rendezvous_circuit.rs`) — ✅ IMPLEMENTED + WIRED.
- **`src/hs_v3.rs` is a dead, duplicate module** — its own self-authenticating address format, its own
  (second, unused) Vanguard manager, and its Introduction-Point PoW puzzle solver/verifier have zero callers
  outside `hs_v3.rs` and its own tests. **No proof-of-work / DoS-mitigation code runs anywhere in the live
  introduction-point path**, despite the migration doc listing PoW as a checked/verified item.

**Verdict: 🟡 PARTIAL, phase-internally split.** Hidden services: ✅. MTU and exit policy: real underlying
enforcement exists (drop-based, SOCKS5-only), but not through the modules the ADR names, and the primary
onion/TUN exit path has no policy gate at all.

---

## 11. Phase 8 Validation — Economics + Accounting

*(Repo files call this "Phase 9" — ADR 0017, `tests/phase9_economics_accounting_tests.rs`.)*

- **`src/economics.rs`** (50/50 payout engine, contribution scoring, sublinear scaling) and
  **`src/proof_of_relay.rs`** (bilateral receipts, self-report inflation prevention) are **entirely
  test-harness-only** — zero references anywhere in `src/` outside their own module and `tests/`. No payout
  is ever computed against real relay activity; no receipt is ever submitted or audited outside a test.
- **Inverted reality vs. the migration doc, again**: `PHASE_9_MIGRATION_AND_DEAD_CODE.md` claims the "legacy
  unilateral self-reported bandwidth counters" in `src/accounting.rs` were "formally superseded" by
  `BilateralReceipt`. In fact `accounting.rs` — with real, schema-versioned, disk-persisted
  `AccountingStore::save/load` — is the **only** accounting path exercised by real traffic
  (`forwarder.rs`, `node_loop.rs`, `daemon.rs`). `BilateralReceipt` never runs.
- **`reputation.rs` is the clear exception: genuinely, verifiably wired into real circuit building.**
  `path_selection.rs:298-320 SublinearWeightCalculator::reputation_factor` → `pick_candidate_from_pool` →
  live call sites in `daemon.rs`, `client.rs`, `vpn.rs`. ✅.
- **`observability.rs`'s `TelemetryFilter`/`validate_telemetry_payload`**, which the migration doc names
  explicitly as governing `metrics.rs`/`operational_monitor.rs`, has **zero callers** in either of those
  files — the claim is falsified by direct grep (see also §19).

**Verdict: 🟡 PARTIAL.** Reputation feedback into path selection: ✅. Payout/receipt engine: ⏳ (pure
test-harness). Legacy accounting: 🔴 (claimed superseded, actually the sole live implementation).

**Cross-cutting pattern, Phases 5–8 (§8–§11):** every phase in this batch shows the identical shape — a new,
well-documented, well-tested module satisfying the ADR's letter; a migration document filed claiming the
legacy path was deleted/superseded; and, independently confirmed by grep in every single case, **the new
module is never called from production code** while the "legacy" path it was supposed to replace (or a
third, older, ADR-undocumented mechanism) is what actually runs. Concretely zero-caller-outside-tests:
`traffic_shaping.rs`, `link_handshake.rs`+`double_spend.rs`, `mtu.rs`, `exit_policy.rs`, `hs_v3.rs`,
`economics.rs`, `proof_of_relay.rs`, `observability.rs`'s `TelemetryFilter`. Two clear exceptions where the
new code *is* genuinely wired end-to-end: reputation→path-selection (§11) and the hidden-service flow (§10).

---

## 12. V3 Runtime Cutover Validation

### Handshake

The first real V3 wire message (`WirePacketType::Create = 0x01`) is built by
`handshake_runtime::client_handshake_v3` (`handshake_runtime.rs:112-160`), serialized via
`handshake_codec::serialize` into a 1280-byte payload wrapped in a 1320-byte `WireCell` — confirmed
spec-conformant against `spec/wire.md` §1/§5. It **is** reachable from the real entrypoint
(`daemon.rs:3799`, inside `build_one_circuit`) — but only when the circuit was not already forced onto the
TLS path (see L3/L4 below) and the target hop's descriptor carries a non-empty `ml_kem_768` field.

### Forward Data Plane

`onion_fwd::build_client_forward_cell` (`daemon.rs:2504`, gated by `circ.is_v3_ready()`), peeled/forwarded at
each relay by `onion_fwd::peel_forward_layer`/`recover_exit_payload` (`node_loop.rs:1478-1557`). Genuinely
wired, spec-faithful, Adiantum-based, vector-verified. Present since commit `5c1e873`.

### Backward Data Plane

Added by commit `4315007` (`onion_bwd::apply_relay_backward_layer`, `build_exit_return_cell`,
`client_peel_and_open_return_cell`). Wired into the live loop (`node_loop.rs` `is_backward` branch,
`daemon.rs:2903-2963`). **Critical limitation: the exit's return-cell builder is only invoked for ICMP echo**
(`node_loop.rs:1503-1533`); the general-IP branch immediately below it (`:1535-1540`) only `println!`s — it
never calls `forwarder::forward_packet` or builds a return cell. **The only production call site of
`forwarder::forward_packet` in the entire relay loop is inside the legacy "Sphinx EXIT" block**
(`node_loop.rs:2501-2509`). Net effect: a fully V3-ready circuit can ping but cannot browse — general
TCP/UDP internet traffic on V3 has no exit-side implementation, and all real internet use today is served by
the legacy exit path regardless of how the circuit's forward hops were built.

### Transport

Raw UDP is the unconditional default (`daemon.rs:3743-3747`). See §7 — `ZeroTransport`/`TransportSelector`
is not wired; the only real deviation from raw UDP is the L3/L4-forced TLS guard-hop branch below.

### L1 / L2 / L3 (privacy levels)

Two disagreeing, competing definitions of privacy-level topology coexist in the codebase:

- `privacy.rs::hop_roles()`/`to_path_profile()` — documented (L1=1 hop Exit-only, L2=3 hops, L3=4 hops,
  L4=all-Mix-no-Guard) — but **dead code**, zero callers outside its own tests.
- `path_selection.rs::PathProfile::from_level()` — the one actually consumed by `directory::select_path()` —
  defines **L1 = 2 hops (Guard-first, always)** and **collapses L3 and L4 into the identical profile**, so L4
  has no distinct topology in the live path builder at all.

The runtime genuinely branches on level and produces different behavior (real, not decorative — mix policy,
circuit count, transport type, and hop count are all live-consumed, §16 §3), but *what that behavior should
be* is defined two different, disagreeing ways in the same codebase, and only one definition is ever
consulted.

**The most severe cutover finding overall:** `daemon.rs:1970`: `let use_tls = (zero_cfg.use_real_tls ||
level_u8 >= 3) && idx == 0;` — **L3 and L4, the levels the documentation most emphasizes as "maximum
privacy" and fully cut over to V3, unconditionally route their primary circuit through
`build_one_circuit_tls`** (`daemon.rs:4208-4702`), a function with **zero references** to
`handshake_runtime`, `client_handshake_v3`, `ml_kem_768`, or `WirePacketType`, which explicitly constructs
`CircuitCore { v3_sessions: None, v3_ready: false }`. Compounding this: DHT-mode node discovery — which
L3/L4 bootstrap into (`daemon.rs:1668 if level_u8 >= 3`) — **can never produce a V3-capable hop at all**,
because `NodeAd` (`node_ads.rs:45-55`), the struct advertised over the DHT, has no `ml_kem_768` field; its
`to_remote_node()` hardcodes it empty (`node_ads.rs:284-306`).

**Verdict: 🟡 PARTIAL, structurally inverted from the documented intent.** The full V3 pipeline exists and is
genuinely wired end-to-end for the narrow case of an ICMP-only, non-TLS, consensus-directory (not DHT),
`ml_kem_768`-populated circuit. That case is the *exception*, not the rule, for the two levels the project's
own documentation treats as the primary V3 showcase.

---

## 13. ZDIL Phase 1A–1I Validation

*(ADR-0019 through ADR-0026, `src/zdil/`, `src/dirauth/`, `tests/phase1a`–`phase1i_zdil_*`.)*

| Phase | Component | Implementation quality | Production wiring |
|---|---|---|:---:|
| 1A | Data model & schemas (JCS-canonical, no IP/circuit-ID fields by construction) | Real, clean | N/A (pure types) — **test file itself doesn't compile** (imports nonexistent crate `zero_protocol_web`) |
| 1B | 3-tier memory (RAM ring buffer + persisted KV + constants) | Real disk I/O, atomic write-then-rename, corrupt-recovery | ❌ zero callers outside `src/zdil/` |
| 1C | Privacy filter (15-min bucketing, IP→ASN, Laplace DP, k≥50 anonymity) | Real, correct, zeroizes raw fields before storage | ❌ zero callers — `obs.rs`/`observability.rs` (the real telemetry sources) never mention `zdil` |
| 1D | Knowledge delta generation & ML-DSA-65 signing | Real cryptographic authentication, not a presence check | ❌ zero callers |
| 1E | Merkle knowledge state (2-leaf Blake2b-256 commitment, domain-separated) | Real, deterministic, permutation-tested | ❌ only self-referenced within `zdil/` |
| 1F | DirAuth consensus integration | Aggregator logic real | ❌ `dirauth::consensus::aggregate()`'s real struct-literal construction of `ConsensusDocument` (`consensus.rs:527-544`) **never sets `merkle_knowledge_root`**; the aggregator that would compute it has no caller |
| 1G | Bounded parameter clamping (Poisson λ⁻¹ ∈ [25,75]ms) | Real, enforced at construction via a private-field newtype | ❌ the two functions that would consume it (`traffic_shaping.rs`, `transport_selector.rs`) are themselves dead code, and even the one plausible entry point (`TransportSelector::connect`) hardcodes `None` for ZDIL params |
| 1H | Canary rollout & auto-rollback | Real 4-branch decision machine, real atomic parameter swap, real anti-flapping and crash recovery | ❌ zero callers — nothing in a running node ever triggers evaluation |
| 1I | Adversarial simulation & integration testing | Test **design** is meaningful (specific numeric assertions, not just no-panic checks) | **The test file does not compile against the real `src/zdil/` API** — calls methods/types that don't exist anywhere in the source (`InMemoryNodeRegistry::admit_node`, `KnowledgeDeltaVerifier::new`/`.verify_delta`, `DirAuthKnowledgeAggregator::new(24)`, `VerifiedKnowledgeDelta`, wrong `DeltaError` variant names) |

**Headline finding:** `grep -rn "zdil" src/node_loop.rs src/daemon.rs src/node_monitor.rs src/node_ops.rs`
returns **zero hits**. Every major ZDIL type (`MultiTierMemoryStore`, `TelemetryPrivacyPipeline`,
`KnowledgeDeltaSigner`/`Verifier`, `DirAuthKnowledgeAggregator`, `CanaryRolloutController`,
`KnowledgeStateSynchronizer`) has zero callers outside `src/zdil/` and `tests/`.

**Hard-constraint verification (ZDIL must not store IPs/destinations/circuit-IDs/raw payloads):** every
prohibited-shaped field found (`RawHandshakeObservation.raw_ip`, `.circuit_id`, `.raw_payload`;
`RawQueueLatencyObservation.circuit_id`) is correctly stripped and zeroized inside `privacy_filter.rs` before
any persistence — but **none of these structs is ever constructed with real data outside tests**, because
nothing upstream ever feeds them. The privacy boundary is technically unfalsifiable today: it cannot leak
what it never receives, but it also protects nothing real yet.

**"Autonomous Network Intelligence" assessment** (per the task's explicit framing — not evaluated as
"consciousness"):

| Capability | Status |
|---|---|
| Persistent memory | Implemented (real disk I/O), never invoked in production |
| Learning (behavior changes from accumulated history) | **Architectural-claim-only** — fixed-function robust statistics (20% trimmed mean, median) over a single epoch, no model weights, no gradient update |
| Anomaly detection | Partial — real static-threshold logic, unwired to any live metrics source |
| Self-monitoring | Partial — real counters exist, nothing populates them in production |
| Distributed knowledge sharing | Architectural-claim-only — real verify-and-commit sync pipeline exists, zero production callers |
| Bounded adaptation | Implemented, never invoked in production |
| Autonomous decision proposals | Architectural-claim-only — the signing pipeline is real, but nothing generates a delta from real observations |
| Deterministic safety controls | Implemented, never invoked in production |
| Rollback | Implemented (real atomic swap + anti-flapping), never invoked in production |
| Collective network learning | Not implemented — no cross-node feedback loop exists; "collective" = DirAuth trimmed-mean aggregation, itself unwired |

**Overall ZDIL verdict: ⏳ IMPLEMENTED IN LIBRARY, NOT WIRED, PARTIALLY UNTESTABLE AS COMMITTED.** This is a
well-engineered, deterministic, fixed-function statistics/clamping/canary pipeline — not a stub, and not
"autonomous" or "learning" by any reasonable reading of the executing code — that is currently **completely
inert**: zero production entry points feed it real data, its one output path back into the live node is
itself dead code, and the specific test file meant to validate its threat model (ADR-0026) cannot compile
against the real API.

---

## 14. Cryptographic Audit

### 14.0 Build status gates every claim below

Two independent, reproducible-today compile failures exist. Neither is a protocol-design defect, but both
mean **no "PASS"/"COMPLETE" claim anywhere in this repository's documentation is currently backed by a
passing `cargo test` in this checkout**:

1. **No `Cargo.lock` is committed.** `ml-kem = "=0.3.0-pre"` (`Cargo.toml:31`) pulls a `kem`/`crypto-common`
   dependency graph that, on a fresh resolve, contains two incompatible `crypto-common` major versions
   (0.1.7 vs 0.2.2). `ml-kem 0.3.0-pre`'s `KemCore` implementation does not satisfy the resolved `kem 0.3.0`
   trait shape: 21 compiler errors (`E0046`, `E0053`, `E0107`×4, `E0220`, `E0277`×8, `E0407`, `E0437`×2), all
   inside the `ml-kem` crate itself. `.github/workflows/ci.yml`'s `build`/`test-linux`/`test-windows` jobs run
   unlocked `cargo build`/`cargo test --all-targets` (lines 47-50, 62, 74), so CI resolves fresh every run and
   would hit this identically — independently reproduced by three of the nine research passes in this audit
   plus a manual check.
2. **`node_loop.rs:1465`** calls `sess.replay.check_and_update(cell.routing.sequence)` on a
   `SlidingReplayWindow` (`circuit.rs:28`). That type defines only `new()`, `highest()`, and
   `check_and_insert(&mut self, seq: u64) -> bool` (`replay.rs:174`) — **`check_and_update` does not exist
   anywhere in the crate.** `.is_err()` is also called on the result, but even the real method returns
   `bool`, not `Result`. This is the relay-side V3 DATA-cell replay check — the exact mechanism CLAUDE.md
   invariant #3 ("never reuse a Circuit ID / replay window") depends on. It is a broken call, not merely
   unwired.
3. **A second, separate symbol break**: `tls_transport.rs`, `quic_transport.rs`, and `transport.rs` all
   `use crate::wire_cell::CELL_SIZE`, which `wire_cell.rs` does not export or define (only `CELL_TOTAL_LEN`
   exists) — three more transport-layer files that don't compile as committed (§15 A.1).

### 14.1 Primitive-by-primitive

| Primitive | Where / what for | Domain separation | Nonce/key reuse | Vectors | Reachable | Status |
|---|---|---|---|---|---|:---:|
| **ML-KEM-768** | `crypto.rs:21-46`; V3 usage `handshake_engine.rs:134-359` | N/A (feeds `IKM`, labeled downstream) | Fresh ephemeral per handshake attempt | `handshake_full.json`, `session_keys.json` | Yes, structurally — unbuildable today | 🟡 |
| **ML-DSA-65** | `crypto.rs:149-244 dual_sign/verify`; consensus verification `dirauth/verify.rs` | N/A | N/A (signatures) | `ml_dsa65_keygen_acvp_tc26.json` (ACVP-style) | Yes — directory-fetch path | ✅ |
| **X25519** | Ubiquitous; V3 double-DH `handshake_engine.rs:218-413` | Two DH terms concatenated before single `HKDF-Extract`, matches spec §6 | Low-order-point check on **every** DH term, 4 independent sites | `handshake_full.json` | Yes | ✅ |
| **Ed25519** | `crypto.rs:203-217`, `identity.rs`, `cert.rs` | N/A | N/A | — | Yes | ✅ |
| **HKDF (HMAC-SHA-512)** | `kdf.rs:12-119` | All 10 spec labels present (`auth`,`fwd`,`bwd`,`hdr`,`replay`,`keepalive`,`e2e`,`pad`,`loop`,`ratchet`), bound to `hop_index`/`epoch`/`TH`, cross-hop distinctness proven | Reduces to sequence non-repeat per hop/direction/epoch — see nonce-reuse row below | `kdf.json` | Yes | ✅ |
| **Transcript `TH` / `network_id` / `consensus_hash`** | `transcript.rs:29-64` | `TH` construction correct, vector-verified | — | `transcript.json` | Yes, but **hardcoded, not consensus-sourced, at both real call sites** — ADR-0001's binding is currently a no-op (§5, §12) | ⚠️ |
| **BLAKE2b (keyed MACs)** | `wire_cell.rs:280`, `onion_fwd.rs:187,229` (keyed, correct) | — | — | — | Yes | ✅ |
| BLAKE2b (one un-keyed H(k‖m) construction) | `sphinx.rs:110-124 compute_reply_mac` — a neighboring function in the same file (`sphinx.rs:202`) already fixed this exact pattern per its own comment ("RFC 7693 §2.9 — replaces H(k‖m) key-prepend") | — | — | — | Yes (legacy path) | 🟡 (weaker, not broken) |
| **Adiantum (forward onion)** | `onion_fwd.rs:116-135`, keyed via `Cipher<XChaCha12,Aes256>` | Tweak = `direction‖hop_index‖epoch‖sequence`, 12B, matches spec §9.2 | See below | `adiantum_onion_fwd.json`, `adiantum_reference.json` | Yes | ✅ |
| **ChaCha20 (backward onion)** / **XChaCha20-Poly1305 (exit seal)** | `onion_bwd.rs:33-215` | Same tweak scheme, spec §9.3 | See below | `onion_bwd.json` | Yes | ✅ |
| **Nonce/(key,nonce) reuse prevention** | Depends on `SlidingReplayWindow.check_and_insert` enforcing sequence non-repeat | — | — | — | **No** — the one call site (`node_loop.rs:1465`) calls a nonexistent method (§14.0.2) | ❌ |
| **Ratchet (`RatchetState`)** | `crypto.rs:487-600` | Epoch-keyed via `TH ‖ epoch`; old `ms` bytes explicitly zeroed in-place before overwrite; bounded lookahead | — | — | Yes | ✅ |
| **Zeroization** | RAII-first: `Zeroizing<T>`/`#[derive(Zeroize, ZeroizeOnDrop)]` throughout; exactly one manual `.zeroize()` call in production code | — | — | Runtime drop-check test (`key_protect.rs:514-525`) | Yes | 🟡 (correctness now depends on ordinary Rust drop timing across several `Arc`-held session-key maps; client-side `daemon.rs` V3-session map has no observed eviction logic, relay-side does — not exhaustively traced) |
| **Constant-time comparisons** | `subtle::`-backed on header_mac, redundancy tag, padding, auth-tag, Sphinx reply-MAC — thorough | — | — | — | Yes | ✅, with one exception: |
| — exception | `rendezvous_circuit.rs:351`: raw `==` on a rendezvous cookie via `.find()` — CLAUDE.md's hot-path rule explicitly lists cookies as requiring constant-time comparison | — | — | — | Yes | 🟡 |
| **`.unwrap()`/`.expect()` in packet-handling hot path** | `wire_cell.rs`, `onion_bwd.rs`, `handshake_codec.rs`, `mix_local.rs`: clean (zero in production code, or only on compile-time-fixed-length arrays). `onion_fwd.rs`: same. `forwarder.rs`: only mutex-poison unwraps. `daemon.rs`/`node_loop.rs`: mostly mutex-poison or structurally (not type-)guarded `Option::unwrap()` — not exhaustively triaged line-by-line at full effort | — | — | — | — | ✅/🟡 |
| **Relay key sourcing (verified-consensus only)** | `directory.rs:408-437` gates `nodelist_from_consensus` behind `verify_consensus_raw` before any key extraction; identity material (`relay_static_*`) correctly distinguished from wire-supplied ephemeral material | — | — | — | Yes, for the call chain that matters | ✅ (bootstrap/dev-fixture alternate paths not exhaustively checked) |

**Verdict: 🟡 PARTIAL.** Individual primitive implementations are consistently strong — correct algorithms,
correct domain separation, real vector coverage, low-order-point checks, constant-time discipline nearly
everywhere. The failures are at the *integration* seams: a hardcoded transcript-binding value that defeats
ADR-0001's purpose, a broken (not just unwired) replay-check call, and a build that does not compile.

---

## 15. Wire Protocol Audit

- **1320/1280/16/24-byte geometry**: single source of truth (`wire_cell.rs`/`handshake_codec.rs`), matches
  `spec/wire.md` exactly, structurally enforced via fixed-size `[u8;N]` serialization — 🟡 only because
  `CELL_SIZE` (used by 3 transport files) doesn't exist as an exported symbol (§14.0.3).
- **Version byte 0x30**: the one correct, ordered, spec-faithful pipeline (`wire_cell.rs::validate_cell()`,
  implementing size→version→type→circuit-lookup→header_mac→replay in the documented order) is **never called
  from any runtime module** — only from its own tests. Two independent, hand-rolled inline checks run
  instead: `node_loop.rs:1378-1379` (correct, checks only `0x30`) and `daemon.rs:2908` (**also accepts
  `0x03`**, contradicting spec/wire.md's "any other value → discard, do not parse further"). In practice a
  `0x03`-tagged cell would likely fail the downstream MAC check anyway, but that's an accidental consequence
  of MAC keying, not the spec-mandated hard gate.
- **No error cell / ICMP / observable-failure response** was found anywhere in the wire_cell/onion_fwd/
  onion_bwd validation code — every `Err(...)` path is consumed by silent `continue`/drop at the call sites
  in `daemon.rs`/`node_loop.rs`. This one invariant (CLAUDE.md rule 7) holds even where the *check* itself is
  looser than spec.
- **Legacy Sphinx (1344B: 320B header + 1024B payload) is live, not dead**: `sphinx::build_sphinx_packet`/
  `process_sphinx_packet` called from `daemon.rs:554,2550,2706`, `client.rs`, `forwarder.rs`, `hs_relay.rs`,
  `node_loop.rs` — 9 non-test-only files. This is the **default onion-routing implementation for L3/L4
  circuits and any hop that hasn't negotiated V3** (see §12).
- **`ENGINEERING_LOG.md` self-contradicts.** Early entries (lines 22, 673: MAX_HOPS=4, header=320B,
  payload=1024B, wire=1344B) match the live `sphinx.rs` code exactly. Later entries (lines 372, 404:
  header=576B, wire=1600B) **match nothing in the current tree** — no such constants exist anywhere in
  `sphinx.rs`. A third figure, `sphinx.rs`'s own module-level constant `SPHINX_LEN=1600`
  (`HEADER_LEN(576)+PAYLOAD_LEN(1024)`, per the legacy-code census, §20) appears to be a genuinely *different*
  historical revision than either log entry. Three different numbers (1320 spec/CLAUDE.md, 1344 vs 1600
  ENGINEERING_LOG.md self-contradiction) describe, in total, at least two and possibly three distinct wire
  formats that have existed in this codebase, only one of which (1320) is current CLAUDE.md-frozen truth.
- **Wire-byte namespace collision (2 instances)**:
  - `wire_cell.rs`'s `PROTOCOL_VERSION = 0x30` (V3 WireCell version marker) and `packet.rs`'s
    `MSG_HANDSHAKE_PQ = 0x30` (legacy PQ handshake message type) are the **same leading byte value with two
    different meanings** in two different framing layers on the same UDP port, disambiguated only by total
    datagram length (`raw.len() == 1320`), not an explicit framing tag.
  - `spec/wire.md`'s outer packet-type registry (`0x06=PADDING`,`0x07=LOOP`) and `packet.rs`'s inner
    relay-command bytes (`RELAY_LOOP=0x06`, `RELAY_COVER=0x07`) are exactly inverted (§8), with a defensive
    comment in `packet.rs` showing the author was aware of collision risk but resolved it locally without an
    ADR.
  - `MSG_PUNCH`(0x10)/`MSG_KEEPALIVE`(0x11) are independently, redundantly defined with identical values in
    both `packet.rs` and `nat.rs` — not a divergence bug today, but a maintenance hazard.
- **Adiantum/onion-layer wiring**: genuinely reachable from real entrypoints on both client
  (`daemon.rs:2504,2909-2931`) and relay (`node_loop.rs:1475-1560`) sides — see §14.

**Verdict: 🟡 PARTIAL.** The frozen geometry is real and correctly implemented where it's used; the version
check and namespace-collision issues are integration bugs (loose gate, undocumented dual-namespace bytes),
not fundamental design flaws; the permanent coexistence of a second, materially different, self-contradicted
legacy wire format is the largest concrete finding.

---

## 16. Runtime Call-Graph Audit

Full pipeline, stage by stage, TUN → circuit → handshake → WireCell → transport → hops → Internet → return → TUN:

| Stage | Function | Reachability |
|---|---|---|
| TUN create/read | `tun::create_tun` (`daemon.rs:1632`), consumed in `start_vpn`'s outbound loop (`:2390+`) | real entrypoint |
| Path/circuit selection | `directory::select_path` → `path_selection::PathSelector::select_path` | real entrypoint |
| Circuit build (UDP) | `daemon::build_one_circuit` (`daemon.rs:3737`) — mixed V2/V3 per hop | real entrypoint |
| Circuit build (TLS, forced L3/L4 idx 0) | `daemon::build_one_circuit_tls` (`daemon.rs:4208`) | real entrypoint, **legacy-only, never V3** |
| V3 CREATE message | `handshake_runtime::client_handshake_v3` | real entrypoint, conditional |
| Relay processes CREATE | `handshake_runtime::relay_handle_v3_create` (`node_loop.rs:1390`) | real entrypoint |
| Forward onion (V3) | `onion_fwd::build_client_forward_cell` (`daemon.rs:2504`, iff `is_v3_ready()`) | real entrypoint, conditional |
| Forward onion (legacy fallback) | `sphinx::build_sphinx_packet_with_exit_key` (`daemon.rs:2550`) | real entrypoint — **the code path circuit[0] at L3/L4 always uses** |
| Guard/Mix peel | `onion_fwd::peel_forward_layer` (`node_loop.rs:~1478`) | real entrypoint |
| Exit: ICMP return | `onion_bwd::build_exit_return_cell` (`node_loop.rs:1510-1531`) | real entrypoint |
| Exit: general IP (V3) | — | **not found** — `println!` only (`node_loop.rs:1535-1540`) |
| Exit: legacy internet forward | `forwarder::forward_packet` (`node_loop.rs:2501-2509`) | real entrypoint, **the only production internet forwarder for non-ICMP traffic, V3 or not** |
| Backward onion (relays) | `onion_bwd::apply_relay_backward_layer` (`node_loop.rs:~1476`) | real entrypoint |
| Client peel + open return | `onion_bwd::client_peel_and_open_return_cell` (`daemon.rs:2903-2963`) | real entrypoint |
| TUN inject | `daemon.rs:2940` | real entrypoint |

**Net conclusion:** the full V3 pipeline exists and is wired end-to-end for the ICMP-only, non-TLS,
consensus-directory, `ml_kem_768`-populated case — but three independent, structural gates (TLS-forced
circuit at L3/L4, DHT-mode's missing `ml_kem_768` field, and the exit's ICMP-only return-cell builder) make
that case the exception for the two levels the documentation most emphasizes.

**Entry-point census** (`main.rs`): `zero node` → `node_loop::run_node_*`; `zero client` →
`client::run_client_with_directory`; `zero vpn` → `daemon::run_daemon` → `daemon::start_vpn`; `zero daemon`
(persistent, the mode most real users run) → same; `zero demo` → local nodes + client; **`zero sphinx`** →
`sphinx::self_test()` — an explicit, real-binary-reachable legacy self-test subcommand, not just internal
dead code.

**`dev-fixtures` feature gate: correctly enforced.** `Cargo.toml:24` (`default = []`) plus a double
compile-time (`#[cfg(feature = "dev-fixtures")]`) + runtime-env-var (`ZERO_DEV_DIRAUTH=1`) gate at
`directory.rs:142-159`; absent the feature flag, the dev-fixture trust-root bypass doesn't compile into the
binary at all, and the fallback is `panic!` — fail-closed. No bypass found (§17 corroborates independently).

**Verdict: 🟡 PARTIAL — pipeline genuinely wired, gated to a narrow, non-default case.**

---

## 17. Configuration Audit

`src/config.rs` (294 lines, read in full) is much narrower than a naive reading of the architecture would
suggest: exactly one struct tree (`ZeroConfig`/`NodeConfig`), 12 fields, TOML-loaded from
`~/.zero_protocol/config.toml`. **There is no ZDIL enable/disable flag, no path-selection-weight parameter,
no MTU parameter, no anonymous-credential setting, and no economics parameter in `config.rs` at all** — by
design, these are either hardcoded constants elsewhere or consensus-voted values (architecturally correct
per CLAUDE.md's "relay keys come from verified consensus" principle, not itself a defect).

| Field | Status |
|---|---|
| `nodes` (seed addresses) | Live |
| `default_level` | **Dead config** — only reference outside `config.rs` is a test asserting the struct default; the real level in `main.rs` comes from CLI args/hardcoded fallback strings, never from this field |
| `kill_switch` | **Dead config** — `enable_kill_switch`/`disable_kill_switch` are called unconditionally in `daemon.rs:2148,4749` (gated only by `#[cfg(target_os="windows")]`), not by this flag |
| `doh_servers` | Live |
| `traffic_morphing` / `morph_port` | Live |
| `use_real_tls` | **Partial, one-directional override** — `daemon.rs:1970`: `(use_real_tls \|\| level_u8 >= 3) && idx==0` — the config can force TLS *on*, never force it *off* above level 3 |
| `tls_guard_cert_hex` | **Silent-degrade on malformed input** — invalid hex → `.unwrap_or_default()` → empty cert bytes, not TOFU fallback, not a startup error |
| `directory_mode` | Live |
| `admission_token` | Live |
| `startup_validation` | Live |

`dev-fixtures`/`ZERO_DEV_DIRAUTH` gating: **correctly implemented**, double-gated at compile time and runtime,
consistent across all 4 call sites (`directory.rs`, `client.rs`, `vpn.rs`) — no bypass found.

README.md's own description of `config.rs`'s field list matches the actual struct exactly — the gap here is
between the audit brief's assumption of where these parameters *should* live and the actual (by-design, mostly
defensible) architecture, not a broken promise in the README itself.

**Verdict: 🟡 PARTIAL.** Config surface is small and mostly does what it says; two dead fields, one
one-directional override, one silent-degrade-on-malformed-input pattern.

---

## 18. Security Audit

Adversarial review, each item independently checked against real call sites (not assumed from comments):

| Threat | Finding | Severity |
|---|---|:---:|
| **Replay** | Both replay windows (`ReplayWindow` legacy, `SlidingReplayWindow` V3) are genuinely consulted before trusting a cell on their respective live paths — *except* the one V3 relay-ingress call site, which calls a nonexistent method (§14.0.2) | Critical (build-breaking) |
| **Downgrade at wire/version-byte level** | No fallback found — `wire_cell.rs`/`handshake_codec.rs` reject-only on version mismatch | None found |
| **Downgrade at handshake-message-type level** | **Confirmed, live, exploitable today.** `node_loop.rs` dispatches purely on the first byte of an incoming UDP datagram with no minimum-version/consensus policy gate. A peer can simply always send `MSG_HANDSHAKE`(0x01, no PQ, no auth) or `MSG_HANDSHAKE_PQ`(0x30, PQ but unauthenticated) instead of the authenticated `MSG_HANDSHAKE_PQ_AUTH`(0x31), and the relay accepts it unconditionally. Worse: the 0x31 handler **itself silently falls back to an unauthenticated 0x30-shaped response** (`send_fallback_0x30!` macro, `node_loop.rs:1791-1837`) whenever the server's own cert is missing or expired — no teardown, a log line literally named `"0x31 → 0x30 fallback"`. Directly violates CLAUDE.md invariant #6. **Independently confirmed by the codebase's own regression-anchor test** `EDS-002-T03` (`tests/regression_anchors.rs:112-123`), which asserts `daemon.rs` does not contain the string `use_auth` — it appears 17 times. | **Critical** |
| **MITM / transcript manipulation** | Checked, not just computed: `expected_auth` is derived from `TH` and compared against the relay-supplied `created.auth_tag` via constant-time `ct_eq` (`handshake_engine.rs:282`) — tampering with any field folded into `TH` produces a different derived key and a failed, closed comparison | None found (sound) |
| **Malicious relay / Sybil / Byzantine authorities** | `k`-of-`n` dual-signature quorum enforced from a config-loaded, fail-closed `TrustedAuthoritySet`; a single compromised authority cannot push a consensus | None found (sound) |
| **ZDIL telemetry/model poisoning** | Real 20%-trimmed-mean/median robust aggregation, quorum floor (`ZDIL_MIN_DELTAS_FOR_AGGREGATION=5`), signature-gated admission — but the whole pipeline has zero production callers (§13), so this protects nothing live today. One real caveat: at the N=5 quorum floor, 2 colluding reporters (40%) can place one extreme-low/one extreme-high value with only one trimmed — a normal, bounded small-N trimmed-mean property, not a design defect, but worth noting for future low-DirAuth-count deployments | Medium |
| **Malformed cells / parser DoS / unbounded allocation** | Hot-path parsing (`wire_cell.rs::parse`/`validate_cell`) is fixed-size throughout — clean. **One confirmed bug**: `reassemble_message()`'s `total_len` (a raw network-supplied `u32`) drives `Vec::with_capacity(total_len)` **before** validating it against the actual accumulated fragment content — a single ~1.3KB cell with `total_len=0xFFFFFFFF` triggers an attempted ~4GB allocation. **Currently unreachable** — the only caller chain (`reassemble_consensus_resp` → `consensus_fetch.rs`) is not wired into `bootstrap.rs` yet, by the module's own admission — but will become live the moment that wiring lands, unless fixed first | High (latent) |
| **Resource / session exhaustion** | `pending` and `v3_relay_sessions`/`v3_sessions` tables are properly bounded (caps, TTL sweep, LRU eviction). **The legacy classical `circuits: HashMap<u32,CircuitState>` has no cap, TTL, or eviction anywhere** — every completed classical/PQ handshake permanently grows this table until process restart | Medium/High |
| **Downgrade-to-legacy / dual-path abuse** | Same finding as the handshake-message-type row above — this is the general form of it. Both legacy (Sphinx, classical) and V3 onion-routing implementations are live in the same dispatch loop with no policy gate selecting between them | **Critical** |
| **Timing leakage** | Constant-time comparisons used correctly nearly everywhere; one exception, a rendezvous cookie compared with raw `==` (§14.1) | Low |
| **Forbidden telemetry in logs** | See §19 — Critical | Critical |

**Regression-anchor suite health caveat**: 3 of the suite's 11 anchors (including `EDS-003-T01`, described
by the suite's own comments as *"the most severe confirmed defect in the system"* and directly relevant to
CLAUDE.md's mandated ">99% payload bytes must differ" test) call `read_src("node.rs")`. **`src/node.rs` does
not exist** in this repository (the current file is `node_loop.rs`) — `read_src()` `panic!`s rather than
returning an assertable failure, so those anchors, plus the suite's own meta-test, **cannot currently execute
their intended check at all**. The project's own defect-tracking safety net is itself partly broken,
independent of whether the build compiles.

**Verdict: Multiple Critical findings, one High (latent), rest Medium/Low/None.** See §24–§27 for full ranked
listing.

---

## 19. Privacy Audit

- **CLAUDE.md's claim "CI greps for [forbidden telemetry fields]. Adding one is a build failure" is false as
  committed.** `.github/workflows/ci.yml`'s 6 jobs (`fmt`, `clippy`, `build`, `test-linux`, `test-windows`,
  `audit`, `deny`) include no such check. A draft exists at
  `version2/phase-08-wave0/CI_ADDITIONS.yml` (job `log-field-scan`) with a header explicitly stating it
  **"could not be committed... APPLY MANUALLY"** due to a token-permission gap — it was never merged. Even in
  its drafted, unmerged form, its regex is materially narrower than CLAUDE.md's forbidden list (only fires
  when two of `from=`/`upstream=`/`cid=` co-occur on the *same* `println!`/`eprintln!` line; misses a bare
  `from={}`, `dest={}`, or byte counts).
- **Live, reachable violations, confirmed by direct grep of the real hot path** (`node_loop.rs`, `daemon.rs`
  — not the documented-but-unused filter modules): peer IP address (`from`) is printed at **25+ call sites**
  across classical/PQ/PQ-AUTH/V3/Sphinx/DHT handling. Representative:
  - `node_loop.rs:1466` — peer IP + per-packet sequence number on every V3 replay-rejected packet.
  - `node_loop.rs:1981-1984` — circuit ID **and** peer IP together, on `MSG_CELL` session-miss.
  - `node_loop.rs:2152,2318` — **destination address and source peer address on the same log line**, on
    every Sphinx route insertion — the literal predecessor→successor linkage onion routing exists to hide.
  - `daemon.rs:2803-2804` — per-circuit byte count **and** peer address together, on every inbound poll that
    receives data.
  - `node_loop.rs:1749` — peer address used as a literal hash-map key in a log line.
- **`observability.rs`'s `TelemetryFilter`/`validate_telemetry_payload`** (a `PROHIBITED_KEYS` allowlist
  matching exactly CLAUDE.md's forbidden categories) — **zero callers anywhere outside its own test module.**
  It filters nothing in production, because nothing feeds it. This creates false assurance for a reviewer:
  the module reads as "telemetry is sanitized" while providing zero actual protection.
- **`src/zdil/privacy_filter.rs`** — design-correct (strips/zeroizes IP, port, circuit ID, stream ID,
  SNI/domain, raw payload, coarsens timestamps to 15-min buckets, enforces k≥50 anonymity, adds calibrated
  Laplace DP noise) — but, per §13, has zero real callers. It protects nothing today because nothing feeds
  it real observations, and — because the raw observation types (`IpAddr`, circuit ID, etc.) are trivially at
  hand in the same hot-path files that already violate the rule via plain `println!`/`eprintln!` (§19 above)
  — the same "well-designed filter nobody calls" failure mode that already happened once (§19 above) is
  positioned to happen again the moment someone wires a real observation source in without routing it through
  this pipeline first.
- **`src/obs.rs` is the one genuinely clean, remediated module**, confirmed by both its own argument-free
  counter design and by the codebase's own regression anchor `OBS-T01`
  (`anchor_obs_t01_no_log_record_pairs_two_peers`), the single anchor of eleven the suite expects to
  **pass** (already fixed). Its doc comment references the historical defect it fixed (D-09: formerly logged
  `cid`/`from`/`stored_downstream`/`upstream` together). The gap is that this remediation pattern was never
  propagated to `node_loop.rs`/`daemon.rs`'s dozens of other raw `println!`/`eprintln!` call sites.

**Failure scenario**: any operator, hosting provider, compromised log-aggregation pipeline, or party with
legal access to a node's stdout/stderr can directly recover peer-IP-to-circuit-ID and peer-IP-to-destination
pairs from ordinary operational logs — for a Tor-like design this is a deanonymization primitive
reconstructing exactly the correlation the protocol exists to make structurally impossible, not a cosmetic
logging-hygiene issue.

**Verdict: Critical.** The stated privacy-log-hygiene control does not exist in CI, and the violations it
would have caught are live and numerous.

---

## 20. Legacy Code Audit

**None of the four explicitly-named "legacy" files were removed.** `src/packet.rs`, `src/sphinx.rs`,
`src/reply.rs`, `src/pq_kdf.rs` all exist, are declared as ordinary, unconditional `mod` in `src/main.rs`
(no `#[cfg(...)]` guard), compile into the `zero` binary, and all have active, non-test call sites reachable
from `main()`.

| File | Compiled? | Classification | Reachable from `main()`? |
|---|---|---|---|
| `src/packet.rs` (838 lines) | Yes, unconditional | ACTIVE — core framing (`RelayCell`, `RelayPayload`, `MSG_CELL`/`MSG_RELAY`, `HsMessage`) **and** legacy-fallback branches (`MSG_SPHINX`, `MSG_HANDSHAKE_PQ*`) | Yes |
| `src/sphinx.rs` (909 lines) | Yes, unconditional | ACTIVE — legacy-fallback forward-onion path, live any time a circuit doesn't go full-V3 | Yes |
| `src/reply.rs` (111 lines) | Yes, unconditional (binary-only, not re-exported from `lib.rs`) | ACTIVE — legacy-fallback reply/forward helpers | Yes |
| `src/pq_kdf.rs` (32 lines) | Yes, unconditional | ACTIVE — live crypto KDF for the 0x31 handshake, processing untrusted network input | Yes |

**The legacy fallback is not a theoretical edge case.** `daemon.rs:3784`: `let use_v3 =
!hop.ml_kem_768.is_empty();` — and `directory.rs` has 4 separate construction sites (lines 1048, 1155, 1362,
1632) that produce a relay record with `ml_kem_768: String::new()`, with a dedicated regression test
(`no_ml_kem_768_in_consensus_yields_empty_not_garbage`) confirming this is treated as a normal, not-an-error
state. A second, pure-V3-only circuit builder, **`build_one_circuit_v3` (`daemon.rs:4111`), fails closed on
any V3 handshake error and would make the "V3 isolation" claim actually true — but it has zero callers
anywhere in the repository.** It is dead code, and it is precisely the fix that's needed.

**The project's own retirement/dead-code documents actively contradict each other and the source tree**:

- `docs/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` mislabels genuinely-active V3 core code as
  `[DEAD V2] DELETE` — most seriously **`src/replay.rs`'s `SlidingReplayWindow`**, the live V3
  replay-protection primitive (used by `wire_cell.rs`, `circuit.rs`, `node_loop.rs:1415`), plus `cert.rs`,
  `dht.rs`. **Executing that catalog's deletion plan would break the build and remove live replay defense.**
- The same catalog separately classifies `pq_kdf.rs` as `[V3 CORE] KEEP`, while
  `V3_LEGACY_CODE_RETIREMENT_AUDIT.md` calls it "TRANSITION (superseded by `kdf.rs`)" and
  `V3_LEGACY_RUNTIME_RETIREMENT_AUDIT.md` calls it "DEAD / TEST ONLY, its sole reference is dead code" — **three
  documents in the same directory, dated the same week, give three different classifications for the same
  32-line file**, none of them accurate: it is a real, active, narrow helper called live from
  `node_loop.rs:1899` (a relay-side, remote-network-triggered path) and three sites in `daemon.rs`.
- `SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` also claims `src/packet.rs` contains a hardcoded, spec-violating
  `FIXED_CELL_PAYLOAD = 1024` constant — false; it's a re-export of the same `CELL_PAYLOAD_LEN = 1280` the V3
  code uses (`packet.rs:40`).
- `V3_LEGACY_CODE_RETIREMENT_AUDIT.md`'s executive summary claims "Category E (Dead/Unused/Safe to Delete):
  0 files" — technically true at file granularity, but `build_one_circuit_v3` is exactly this kind of dead
  code one level below file granularity, and it's the piece that would have made the "isolation proof" real.
- `V3_LEGACY_RUNTIME_RETIREMENT_AUDIT.md`'s conclusion, "STATUS: SAFE TO BEGIN CLEANUP... No V3 runtime flow
  touches sphinx.rs/reply.rs/mix_local.rs/pq_kdf.rs," is technically true only for an *already-fully-V3-ready*
  circuit — it omits `build_one_circuit_tls` and the DHT/`NodeAd` gap entirely, both of which guarantee a
  non-V3 circuit under ordinary L3/L4 operation, and reads as ready-to-execute today when it is not.

`docs/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` and `document/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md`
are byte-for-byte identical — no divergence there specifically.

`version2/` (~1.9MB) is confirmed to be historical design-phase markdown only, no `.rs` files, not referenced
by `Cargo.toml` or any `mod` path — correctly out of the compiled tree, treated as historical documentation.

**Verdict: 🔴 LEGACY ACTIVE, across the board**, and the documentation meant to track this state is itself
unreliable enough that it would actively cause data loss (breaking replay protection) if followed literally.

---

## 21. Test & Verification Audit

- **The crate does not build.** `cargo build`/`cargo check`/`cargo test --list` all fail identically
  (§14.0.1). Consequence: **every one of the 1,517 `#[test]` functions in `tests/*.rs` and 757 more inline in
  `src/**/*.rs` is unverified on this checkout** — static presence of a test is not evidence it currently
  passes, because nothing currently compiles.
- **Fuzzing has never actually run, and could not have.** `fuzz/Cargo.toml` declares 5 targets
  (`sphinx_process`, `packet_parse`, `ip_packet_parse`, `morphing_unwrap`, `replay_window`). Independent of
  the build-graph issue (which also breaks the fuzz crate), **every single fuzz target calls a function that
  does not exist anywhere in `src/`** (`process_fuzz_entry`, `parse_fuzz_entry`, `unwrap_fuzz_entry`,
  `window_fuzz_entry` — confirmed absent via `grep -rn "fn <name>" src/` for all five). `fuzz/Cargo.toml`'s
  own doc comments cite specific numbers ("318 `unwrap()` calls," "`sphinx.rs` alone has 30 asserts, 9
  `panic!` and 16 `expect` on a network-reachable path... fuzzing has never been run") that remain true today,
  because the harness was never actually connected to the code it claims to fuzz. CI has no fuzz job at all.
- **No test drives the real daemon entrypoint.** `daemon.rs:745 run_daemon` has zero references anywhere in
  `tests/*.rs`. The closest things to end-to-end tests stand up ad-hoc sockets/threads exercising a protocol
  slice, not the actual `main.rs`/`daemon.rs` process.
- **No genuine multi-node or long-horizon test exists.** `testnet/` (8-container docker-compose topology) is
  entirely manual, never referenced from any test file or any of the 3 GitHub Actions workflows.
  `phase1i_zdil_adversarial_simulation_tests.rs`, the file with the most explicit "long-horizon" framing, is
  a single-process, seeded-RNG (`0xDEADBEEF`), synthetic-data simulation with no real wall-clock passage and
  no real network boundary — and it doesn't compile against the real API anyway (§13).
- **`tests/regression_anchors.rs` is unusually candid about this gap**, stating in its own comments that
  several defects "are properties of the source, not of a runtime observation reachable from a unit test
  without a live multi-node topology" and that CLAUDE.md's mandated ">99% payload differential" test is not
  yet implemented as a behavioral test, pending "the local test network (backlog S-C1)." **CLAUDE.md's own
  mandated onion-routing proof test does not exist anywhere in the repository** — confirmed by direct search.
- **Vector coverage**: real, but almost entirely as inline `#[cfg(test)]` modules in `src/`, not `tests/`
  integration tests — only `phase4_transport_bridge_tests.rs` loads a `spec/vectors/*.json` file directly
  from `tests/`. 5 vector files (1 in `spec/vectors/`: `cookie.json`; 4 in `tests/`:
  `phase1a_zdil_vectors.json`, `phase7_anonymous_credentials_vectors.json`, `phase8_mtu_exit_hs_vectors.json`,
  `phase9_economics_accounting_vectors.json`) are present but **referenced by no Rust file anywhere** — dead
  fixtures.
- **The `tests/conformance/` harness is well-designed and honest**: a 125-item compliance registry that never
  silently counts an unwritten test as a pass (`Verdict::NotImplemented` is the explicit, non-passing default),
  and tracks 11 "must-fail-until-remediated" regression anchors distinctly. By its own honesty rule, most of
  its 125 registered items are `NotImplemented` today.
- **Negative-test coverage is uneven**: crypto/handshake/replay-focused suites (`replay_hardening_tests.rs`,
  `handshake_auth_fixes.rs`, `return_tag_tests.rs`, ZDIL phases 1D/1E/1F/1H) contain genuine adversarial cases
  on manual spot-check. Several large suites (`release6_reputation_tests.rs`, 69 tests;
  `release8a_runtime_tests.rs`, 44 tests; `release12_vanguard_tests.rs`, 20 tests) score zero on a
  keyword-based negative-test proxy and were flagged, not confirmed, as happy-path-only — a manual read is
  recommended before relying on this signal further.

**Verdict: ❌ BUILD/TEST HEALTH FAILING.** Independent of any protocol-design question, the repository is not
currently in a state where its own test suite can be executed to confirm anything.

---

## 22. Git/Migration Audit

- **6 total commits.** `74d4150` "Initial commit" (1 file, 11 lines) → `5c5ee6e` "chore: initialize project
  infrastructure" (470 files, +158,595 lines — essentially the entire repository as it exists today,
  including `version2/`, most of `docs/`+`document/`, and the initial `src/` tree) → `fa80ef9` "feat:
  implement Zero Distributed Intelligence Layer (ZDIL)" (34 files, +10,159 lines) → `5c1e873` "feat(v3):
  integrate V3 protocol handshake runtime" (9 files, +1,491 lines) → `4021f92` "docs: add V3 runtime cutover
  phase 2 audit documentation" (1 file, +177 lines) → `4315007` "feat: implement Zero Protocol V3 return data
  plane" (6 files, +1,125 lines).
- **This history does not corroborate a phased, incremental V2→V3 migration.** The historical `version2/`
  design corpus and the bulk of the migration/audit documentation describing a multi-stage engineering
  process both arrived in the single bulk `5c5ee6e` commit alongside the initial `src/` tree — they were not
  produced by, or interleaved with, incremental commits reflecting the phased work they narrate. Only the
  final three commits represent genuinely incremental, feature-by-feature work, and even those are single
  large commits (10K/1.5K/1.1K lines) rather than a finer-grained sequence.
- **Doc-tree divergence, confirmed**: see §2 for the full `docs/migration/` vs `document/migration/` split.
  One concrete content divergence beyond framing: `docs/migration/V3_COMPLETE_MIGRATION_AUDIT.md` and
  `document/migration/V3_COMPLETE_MIGRATION_AUDIT.md` disagree on wording for the ADR-0014 row, though not on
  its substance (both ultimately note traffic shaping is "NOT WIRED to TUN send/receive queue" — a rare case
  of the project's own documentation being self-aware and consistent with this audit's independent finding, §8).
- **`document/migration/INVENTORY.md`** (the file CLAUDE.md names as the canonical, generated module-state
  record) is dated 2026-08-02 — before ZDIL, before V3 handshake integration, before the V3 return data
  plane. It does not reflect any of the work discussed in commits `fa80ef9`/`5c1e873`/`4315007`, i.e. **the
  one document CLAUDE.md tells an operator or agent to trust for "current module state" is stale relative to
  roughly a third of the repository's actual commit history.**

**Verdict: The documentation record substantially outpaces and, in places, contradicts what version control
shows actually happened.** Treat any "Phase N: COMPLETE" or "STATUS: Completed & Verified" language in this
repository's `.md` files as narrative, not as evidence — this audit's central methodological finding.

---

## 23. Claim vs. Evidence Matrix

| Claim | Evidence | Runtime Caller | Tests | Status |
|---|---|---|---|:---:|
| "1320-byte cells, frozen geometry" | `wire_cell.rs:16-23`, matches `spec/wire.md` exactly | `daemon.rs:2504,2909`; `node_loop.rs` relay loop | `cell_header.json` vector | 🟡 (CELL_SIZE re-export used by 3 transport files doesn't exist) |
| "Adiantum onion (forward)" | `onion_fwd.rs:116-135`, real cipher, real tweak scheme | `daemon.rs:2504`; relay peel `node_loop.rs:1493` | `adiantum_onion_fwd.json`, `adiantum_reference.json` | ✅ |
| "PQ (ML-KEM-768+X25519) handshake" | `handshake_engine.rs`, correct, low-order-point-checked | `daemon.rs:3799`; `node_loop.rs:1390` | `handshake_full.json`, `session_keys.json` | 🟡 (unbuildable; excluded whenever TLS-forced or guard is persisted) |
| "L3 = 4-hop, maximum privacy" | `path_selection.rs:43-58` (correct hop count) | `directory.rs:607` | `phase5_path_selection_tests.rs` | ⚠️ (primary circuit at L3/L4 is forced onto the legacy TLS path regardless of hop-count correctness — §12) |
| "Poisson mixing / cover traffic" | Real, but via `reply.rs`/`rand_distr::Exp` and fixed-interval timers, **not** `traffic_shaping.rs`'s `RateLadder`/`PoissonDelay` (zero callers) | `node_loop.rs:1234,1269`; `daemon.rs:2655-2714` | `phase6_traffic_shaping_tests.rs` (tests the unwired module) | ⚠️ |
| "DirAuth consensus (k-of-n quorum)" | `dirauth/verify.rs:74-136`, sound | `directory.rs:435` | `consensus_verify.json` + inline tests | ✅ |
| "Anonymous credentials (Blind RSA-2048)" | `credentials.rs`, real crypto | **NOT FOUND** — `link_handshake.rs` unwired | `phase7_anonymous_credentials_tests.rs` | ⏳ |
| "Hidden services" | `hidden_service.rs`, `hs_client.rs`, `hs_listener.rs`, `hs_circuit.rs`, real | `daemon.rs:1218-1505`; `socks5.rs:423-559` | `release10*`/`release11*` (30+ files) | ✅ |
| "Proof-of-Relay / economics payout" | `economics.rs`, `proof_of_relay.rs`, real formulas | **NOT FOUND** anywhere outside tests | `phase9_economics_accounting_tests.rs` | ⏳ |
| "ZDIL learning / autonomous intelligence" | 9 phases of real, non-trivial statistics/crypto/canary logic | **NOT FOUND** — zero production callers for any ZDIL type | 9 phase test files (2 of 9 don't compile against the real API) | ⏳ (and not "learning" in any ML sense even where wired — §13) |
| "Automatic rollback (ZDIL canary)" | `canary.rs:441-603`, real 4-branch decision + atomic swap | **NOT FOUND** — nothing in a running node ever triggers evaluation | `phase1h_zdil_canary_tests.rs` | ⏳ |
| "CI enforces telemetry-privacy hygiene" | Draft exists (`version2/phase-08-wave0/CI_ADDITIONS.yml`), explicitly never merged | N/A | N/A | ❌ (claim in CLAUDE.md is false as committed) |
| "No long-lived dual paths" (CLAUDE.md rule 5) | Contradicted by §12, §20: V3, Sphinx, and classical onion routing all permanently coexist, selected automatically per-hop at runtime | — | — | ❌ (violated) |
| "Never downgrade silently" (CLAUDE.md rule 6) | Contradicted by §5 (guard persistence), §12 (L3/L4 TLS-force), §18 (0x31→0x30 fallback) | — | — | ❌ (violated, 3 independent mechanisms) |

---

## 24. Critical Findings

1. **The repository does not compile.** No committed `Cargo.lock`; `ml-kem = "=0.3.0-pre"` resolves to an
   incompatible `kem`/`crypto-common` graph on a fresh build (21 errors). CI's `build` job would hit this
   identically on every run. (§14.0.1, §21)
2. **A second, independent compile break sits on the live V3 relay replay-check path**:
   `node_loop.rs:1465` calls `sess.replay.check_and_update(...)`, a method that does not exist anywhere in
   the crate. This is not merely unwired code — it is broken code guarding CLAUDE.md invariant #3.
   (§14.0.2, §18)
3. **A third compile break**: `tls_transport.rs`, `quic_transport.rs`, `transport.rs` all reference
   `wire_cell::CELL_SIZE`, which is not defined or exported anywhere. (§14.0.3, §15)
4. **L3 and L4 — the levels the project's documentation treats as "maximum privacy" — hardcode their primary
   circuit onto the legacy TLS/pre-V3 path**, never V3 (`daemon.rs:1970`, `build_one_circuit_tls`). (§12, §16)
5. **DHT-mode node discovery can never produce a V3-capable hop** — the struct advertised over the DHT has no
   `ml_kem_768` field at all (`node_ads.rs:45-55,284-306`). (§12)
6. **Every persisted guard hop — the single most sensitive hop, the one that learns the client's real IP —
   silently and automatically downgrades to the legacy pre-V3 handshake**, because `GuardSetMember` has no
   `ml_kem_768` field (`guard.rs:95-155`), and this is the *normal steady state* for any returning user.
   Direct violation of CLAUDE.md rule 6. (§5, §16)
7. **The legacy Sphinx (1344B) and classical onion-routing implementations are fully live, unconditionally
   compiled, and are the automatic fallback** whenever any hop lacks a PQ key — not dead code, not a
   theoretical edge case. A strict V3-only circuit builder that would fix this (`build_one_circuit_v3`,
   `daemon.rs:4111`) exists but has zero callers. Direct violation of CLAUDE.md rule 5. (§16, §20)
8. **A live, silent authentication downgrade**: the certificate-authenticated handshake (0x31) falls back to
   an unauthenticated response (0x30-shaped) on cert-expiry/missing-cert with no teardown — independently
   confirmed present by this audit and already tracked-but-open in the codebase's own regression anchor
   `EDS-002-T03`. Combined with the fact that any peer can simply always request the weaker, unauthenticated
   0x01/0x30 handshake types with no server-side minimum-version policy anywhere. (§18, §24)
9. **CLAUDE.md's claim that CI greps for forbidden telemetry fields is false.** No such check exists in
   `.github/workflows/ci.yml`; a draft was explicitly never merged. Peer IPs, circuit IDs, destination
   addresses, and per-circuit byte counts are logged together on 25+ live call sites in `node_loop.rs`/
   `daemon.rs` — including destination and source address on the same line on every Sphinx route insertion,
   the exact correlation onion routing exists to prevent. (§19)
10. **ADR-0001's transcript-hash consensus-epoch binding is a no-op in practice.** Both client and relay
    hardcode `network_id = 1`; the client additionally hardcodes `consensus_hash = [0u8;32]` — plausibly
    explaining `ENGINEERING_LOG.md`'s own "0 active circuits" note on the V3 path. (§5, §14)
11. **ZDIL has zero production callers anywhere.** Every major type across all 9 implementation phases is
    reachable only from `src/zdil/` itself and `tests/`. (§13)
12. **The test file meant to validate ZDIL's adversarial threat model (ADR-0026) does not compile against
    the real source** — it calls types and methods that don't exist anywhere in `src/zdil/`. Any claim that
    ADR-0026's defenses have been "validated" is unsubstantiated. (§13, §21)
13. **V3's exit hop cannot forward general internet traffic (TCP/UDP)** — only ICMP echo has a return-cell
    implementation; all real browsing traffic today, on V3 circuits or not, is served exclusively by the
    legacy Sphinx exit path. (§12, §16)
14. **The project's own dead-code catalog recommends deleting live V3 core code.**
    `docs/migration/SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md` labels `replay.rs::SlidingReplayWindow` (the live
    V3 replay-protection primitive), `cert.rs`, and `dht.rs` as `[DEAD V2] DELETE`. Executing that plan would
    break the build and remove live security-critical code. (§20)
15. **Fuzzing infrastructure has never actually run and could not have** — all 5 fuzz targets call functions
    that don't exist anywhere in `src/`, independent of the crate's separate build failure. (§21)

---

## 25. High Findings

1. **Unbounded allocation from an unvalidated network-supplied length field** in `wire_cell.rs`'s
   `reassemble_message()` — a single ~1.3KB cell can trigger an attempted ~4GB allocation. Currently
   unreachable (the caller chain isn't wired into `bootstrap.rs` yet) but exploitable-as-written the moment
   it is. (§18)
2. **The legacy classical `circuits: HashMap<u32,CircuitState>` has no cap, TTL, or eviction** — unlike the
   properly-bounded `pending` and V3-session tables, this grows without limit for the life of the process.
   (§18)
3. **`observability.rs`'s `TelemetryFilter` and `src/zdil/privacy_filter.rs` are both well-designed and both
   have zero production callers** — they create false assurance in review (a reader sees a correct-looking
   prohibited-keys allowlist and reasonably assumes telemetry is sanitized; it is not, because nothing
   routes through it). (§19)
4. **`exit_policy.rs` is entirely unused on the primary TUN/onion exit path** — `forwarder::forward_packet`,
   the actual production internet-forwarder, performs no policy check at all; a *different* `ExitPolicy`
   struct is consulted, but only on the SOCKS5 path. A specific migration-doc claim that `node_ops.rs`
   auto-loads a hardened default policy is directly false. (§10)
5. **`admission.rs` (Phase 6) and `accounting.rs` (Phase 8), both described by their respective migration
   docs as "legacy, superseded," are in fact the only systems actually enforced/persisted on real traffic** —
   their claimed replacements (anonymous credentials, bilateral proof-of-relay receipts) are pure
   test-harness code with zero production callers. (§9, §11)
6. **The regression-anchor test suite is itself partly broken**: 3 of 11 anchors (including the one tracking
   the most severe confirmed defect in the system) call `read_src("node.rs")`, a file that no longer exists
   in this tree (renamed to `node_loop.rs`) — those anchors panic instead of asserting, so their pass/fail
   status is currently unknowable from the test suite itself. (§18)
7. **`daemon.rs:2908`'s inline version-byte check accepts `0x03` in addition to the spec-mandated `0x30`**,
   and the one function that implements the correct, ordered, spec-faithful validation pipeline
   (`wire_cell::validate_cell()`) is never called from any runtime module. (§15)
8. **The wire-format sizes in `ENGINEERING_LOG.md` self-contradict** across different entries (1344B matching
   live code vs. 1600B matching nothing in the current tree), on top of the pre-existing three-way mismatch
   with the CLAUDE.md/spec-frozen 1320B V3 format. (§15)

---

## 26. Medium Findings

1. Shared randomness (`dirauth/sr.rs`) is computed correctly via real commit-reveal but never consumed by
   `path_selection.rs`/`guard.rs` once published — dead once it leaves the DirAuth pipeline. (§5)
2. `consensus_fetch.rs`'s CONSENSUS_REQ/RESP accept-rule is not wired into `bootstrap.rs`, by its own
   module-doc admission. (§5)
3. ZDIL's 20%-trimmed-mean aggregation has a bounded-but-real bias at the N=5 quorum floor against 2
   colluding reporters (40%) — a normal small-N estimator property, not a design defect, but worth noting for
   low-DirAuth-count deployments. (§13, §18)
4. `use_real_tls` config can only force TLS on, never off, at privacy level ≥3 — a one-directional override
   of an otherwise user-controllable setting. (§17)
5. Malformed `tls_guard_cert_hex` silently becomes an empty cert via `.unwrap_or_default()` rather than
   falling back to TOFU or failing startup. (§17)
6. `default_level` and `kill_switch` config fields are parsed but never consumed by real code. (§17)
7. Two disagreeing, uncoordinated definitions of privacy-level topology exist in the same codebase
   (`privacy.rs::hop_roles()` vs. `path_selection.rs::PathProfile`) — the dead one is decorative and matches
   the documented architecture; the live one disagrees with it on L1 hop count and gives L3/L4 identical
   topology. (§8, §12)
8. Zeroization correctness for `V3SessionKeys` depends on ordinary Rust `Arc`-drop timing across several
   long-lived session-key maps; client-side eviction logic for the relevant map was not confirmed to exist in
   this pass (relay-side eviction is confirmed). Not proven to leak, but not proven not to. (§14)
9. CLAUDE.md's own "Source of truth" table names paths (`docs/architecture/`, `docs/decisions/`,
   `docs/migration/INVENTORY.md`) that do not hold the canonical files — the real ADRs, architecture doc, and
   generated inventory live under `document/`, and the real inventory is two weeks stale relative to the
   latest three commits. (§2, §22)
10. `docs/migration/` and `document/migration/` are two divergent, non-reconciled trees with overlapping but
    not identical file sets and, in at least one case (`PHASE_5_MIGRATION_AND_DEAD_CODE.md`), materially
    different framing of the same underlying facts. (§2)
11. `spec/vectors/` has zero coverage for four of the eight architecture phases (traffic shaping, credentials,
    MTU/exit, economics) — a violation of CLAUDE.md Rule 3 for that portion of the codebase. (§3)
12. Five vector JSON files (`spec/vectors/cookie.json` plus four `tests/phase{1a,7,8,9}_*_vectors.json` files)
    are present but referenced by no Rust file anywhere — dead fixtures. (§21)
13. `MSG_PUNCH`/`MSG_KEEPALIVE` are independently, redundantly defined with identical values in both
    `packet.rs` and `nat.rs` — a maintenance hazard, not a current bug. (§15)
14. `PROTOCOL_VERSION=0x30` (V3 WireCell marker) and `MSG_HANDSHAKE_PQ=0x30` (legacy handshake message type)
    collide on the same leading byte value in two different framing layers on the same UDP port, disambiguated
    only by total datagram length rather than an explicit tag. (§15)
15. `spec/wire.md`'s frozen outer packet-type registry (`0x06=PADDING`/`0x07=LOOP`) and `packet.rs`'s inner
    relay-command bytes (`RELAY_LOOP=0x06`/`RELAY_COVER=0x07`) are exactly inverted, undocumented by any ADR.
    (§8, §15)

---

## 27. Low Findings

1. One raw `==` comparison on a rendezvous cookie (`rendezvous_circuit.rs:351`) where CLAUDE.md's hot-path
   rule calls for constant-time comparison — mitigated somewhat by being a collection lookup rather than a
   pure authentication gate, but still the exact pattern the rule forbids. (§14)
2. One un-keyed `H(k‖m)`-style MAC construction survives in `sphinx.rs:110-124`, in the same file where a
   neighboring function was already fixed to use native keyed BLAKE2b for the identical pattern. (§14)
3. Several stale/misleading code comments actively understate real wiring: `wire_cell.rs`'s module doc
   ("Isolated from the legacy packet.rs... No daemon wiring yet") and `replay.rs`'s module doc ("Do not wire
   this into the daemon yet") are both false — both modules are genuinely wired into `daemon.rs`/
   `node_loop.rs`. A reader trusting either comment over the actual call graph would misjudge reachability in
   the *conservative* direction, unlike most findings in this audit. (§15, §18)
4. `version2/` (historical V2 design corpus) is confirmed out-of-scope, not part of the compiled tree — noted
   only for completeness, not a defect.

---

## 28. Safe-to-Delete Code

Per task instruction, nothing was deleted during this audit; this section lists candidates for a follow-up
cleanup pass, evaluated conservatively (most "unwired library" modules found in §5–§11 represent real,
non-trivial engineering work and should be *wired in*, not deleted — see §29):

- **`tests/w2_crypto_fix_tests.rs`'s parallel, non-imported copy of `SphinxPacket`/`process_sphinx_packet`**
  (lines 49-356) — a test-maintenance risk (silent drift from the real implementation) with no offsetting
  value; should import `crate::sphinx` instead or be deleted. (§20)
- **Five orphaned vector JSON files** referenced by no Rust file anywhere: `spec/vectors/cookie.json`,
  `tests/phase1a_zdil_vectors.json`, `tests/phase7_anonymous_credentials_vectors.json`,
  `tests/phase8_mtu_exit_hs_vectors.json`, `tests/phase9_economics_accounting_vectors.json` — either wire
  them into their corresponding test files or remove them. (§21)
- **`src/hs_v3.rs`** — a fully duplicate, unused module (its own self-authenticating address parser, its own
  second `VanguardManager`, its own PoW puzzle solver) shadowing the real, live `hidden_service.rs`/
  `hs_vanguard.rs` implementations, with no live security property depending on it (its claimed
  Introduction-Point PoW DoS-mitigation does not run anywhere). A reasonable deletion candidate *after*
  confirming no near-term plan exists to actually wire its self-auth address format in instead of
  `hidden_service.rs`'s. (§10)
- **NOT safe to delete, despite one internal document's recommendation**: `src/replay.rs`'s
  `SlidingReplayWindow`, `src/cert.rs`, `src/dht.rs` — all live V3/consensus-critical code mislabeled
  `[DEAD V2] DELETE` by `SRC_DEAD_CODE_AND_REMOVAL_CATALOG.md`. Flagging explicitly here because that
  document may otherwise be used as a work order. (§20)
- **NOT safe to delete**: `src/pq_kdf.rs`, `src/sphinx.rs`, `src/reply.rs`, `src/packet.rs` — all live,
  reachable from `main()`, and load-bearing for the legacy fallback path that (per §16, §20) is still the
  *majority* real-traffic path today. Deleting these before fixing the downgrade conditions in §5/§12 would
  break the product, not clean it up.

---

## 29. Missing Runtime Integration

The following modules are real, non-trivial, individually well-tested implementations with **zero production
callers** — the single most common defect class found in this audit. Each is a wiring task, not a rewrite:

| Module | What it implements | Where it should be wired |
|---|---|---|
| `src/zdil/*` (all 9 phases) | Full telemetry→privacy-filter→memory→delta→aggregation→canary pipeline | `src/obs.rs`/`src/observability.rs` (as the real observation source) and `src/node_loop.rs`/`src/node_monitor.rs` (as the real consumer) — §13 |
| `src/dirauth/consensus.rs::aggregate()` merkle-root wiring | ZDIL's Merkle knowledge root into the signed `ConsensusDocument` | The struct literal at `consensus.rs:527-544` needs a `merkle_knowledge_root: Some(computed_root)` — §13 |
| `src/consensus_fetch.rs` | CONSENSUS_REQ/RESP client accept-rule | `src/bootstrap.rs` — §5 (note: wire `reassemble_message`'s length-validation fix, §25.1, *before* this lands) |
| `src/traffic_shaping.rs` | `RateLadder`/`LinkShaper`/`LoopScheduler`/`ChaffGenerator` | `daemon.rs`'s outbound loop and cover/loop-traffic timers (currently served by an older, parallel mechanism) — §8 |
| `src/transport_selector.rs`, `src/quic_transport.rs`, `src/bridge.rs` | Fallback-ordered transport abstraction, QUIC carrier, bridge descriptors | `daemon.rs::build_one_circuit`/`build_one_circuit_tls` (currently hardcode raw UDP + one bespoke TLS branch) — §7 |
| `src/link_handshake.rs`, `src/double_spend.rs` | Anonymous-credential-bearing link handshake, double-spend detection | `handshake_engine.rs`/`handshake_runtime.rs` (the real handshake path never references either) — §9 |
| `src/mtu.rs` | Segmentation/reassembly + ICMP "packet too big" | Wherever `onion_bwd.rs::MAX_BWD_IP_LEN`-gated drop currently occurs (`node_loop.rs:1509-1532`) — §10 |
| `src/exit_policy.rs` | `ExitAbuseFilter`, `hardened_default()` | `forwarder::forward_packet` (the primary TUN/onion exit path, currently unconditional) — §10 |
| `src/economics.rs`, `src/proof_of_relay.rs` | Payout engine, bilateral receipts | Wherever `accounting.rs`'s unilateral counters are currently recorded (`forwarder.rs`, `node_loop.rs`) — §11 |
| `src/observability.rs`'s `TelemetryFilter` | Prohibited-key allowlist filter | Any future real telemetry emission point — should gate every log/metrics call site identified in §19 |
| `build_one_circuit_v3` (`daemon.rs:4111`) | Fail-closed, V3-only circuit builder | Should **replace** (not merely supplement) `build_one_circuit`'s silent per-hop legacy fallback — the single highest-leverage fix identified in this audit (§20) |
| `wire_cell::validate_cell()` | The one correct, ordered, spec-faithful cell-validation pipeline | Should **replace** the two inconsistent inline checks currently in `node_loop.rs`/`daemon.rs` (§15) |

---

## 30. Final V3 Readiness Verdict

Per instructions, no aggregate percentage is given. Each readiness tier below is stated with its own
independent evidence, not inferred from the others.

- **ARCHITECTURE READY: Partially, with caveats.** The core cryptographic and wire-format design (§14, §15)
  is coherent and well-reasoned where it stands alone. But the architecture as documented is internally
  inconsistent: two disagreeing privacy-level topology definitions coexist (§12), one wire-byte pair is
  defined with inverted meaning between the outer spec and the inner implementation with no reconciling ADR
  (§8, §15), and phase numbering itself is inconsistent across ADR filenames, test filenames, and the
  project's own migration documents (§2). Not a clean architectural picture, though not incoherent either.
- **IMPLEMENTATION READY: No.** The code as committed does not compile — two independent, reproducible
  failures (§14.0, §21), one of which sits directly on a security-critical code path (the V3 replay check).
  No claim of "implemented" anywhere in this repository's documentation is currently backed by a build that
  succeeds.
- **RUNTIME READY: No.** Even setting the build failure aside and reading the source as intended: the two
  privacy levels most emphasized as "maximum privacy" (L3, L4) are hardcoded to bypass V3 for their primary
  circuit (§12); the single most sensitive hop (the persisted guard) silently downgrades to the legacy
  handshake in the normal steady state (§5); ZDIL — an entire architectural subsystem — has zero production
  callers (§13); a live, silent authentication downgrade exists and is already tracked-but-unfixed in the
  project's own regression tests (§18); and the majority of the ADR-mandated Phase 4–9 modules follow the
  same "built, tested, never wired, legacy path never removed" pattern (§7–§11).
- **TESTNET READY: No.** No test drives the real daemon/node entrypoints (§21); no genuine multi-node or
  long-horizon test exists despite a manual 8-container `testnet/` setup that is never invoked by CI or
  `cargo test` (§21); fuzzing has never actually run because the fuzz harness was never connected to real
  code (§21); CLAUDE.md's own mandated proof-of-onion-routing test (">99% payload differential across two
  links") does not exist anywhere in the repository, a gap the project's own test authors already
  acknowledge (§21).
- **PRODUCTION READY: No, unambiguously.** In addition to every gap above: peer IPs, circuit IDs, destination
  addresses, and per-circuit byte counts are logged together on 25+ live call sites in ordinary operational
  logs, and the CI check CLAUDE.md claims exists to catch exactly this does not exist (§19); a project-internal
  dead-code catalog, if followed, would delete live replay-protection code and break the build (§20).

### The explicit final question

**"If an independent security auditor received this repository today, what would they conclude is actually
implemented, what is runtime-active, what is verified, what remains transitional, and what is still only an
architectural claim?"**

They would conclude:

- **Actually implemented, correctly, as a standalone library:** the ML-KEM-768/X25519 hybrid handshake, HKDF
  domain separation, Adiantum/ChaCha20 onion layering, the frozen 1320-byte `WireCell` format, DirAuth
  consensus verification and quorum enforcement, path-selection diversity and reputation weighting, the
  hidden-service intro/rendezvous flow, and the entire ZDIL statistics/canary/rollback pipeline. This is
  substantial, non-trivial, mostly correct engineering — not a facade.
- **Runtime-active, for real users, today:** the legacy pre-V3 handshake and Sphinx/classical onion routing
  (still the majority-traffic path, including for the two "maximum privacy" levels' primary circuit), the
  legacy unilateral accounting ledger, the legacy static-token admission gate, DirAuth consensus fetch/verify,
  path selection with reputation weighting, and the hidden-service flow.
- **Verified (build-passing + test-passing), as of this audit:** nothing — the repository does not currently
  compile, so no automated verification claim in any document can be confirmed by execution today; all
  findings in this audit are from static source inspection, cross-checked across nine independent evidence
  passes plus manual git-history and dependency-resolution checks.
- **Genuinely transitional (both paths live, migration incomplete by design, not by neglect):** the V3
  forward/backward onion data plane for a narrow, non-default circuit shape (ICMP-only, non-TLS,
  consensus-directory, PQ-key-populated) — this part of the cutover is real and does work as designed, it's
  simply not yet the default or majority path.
- **Still only an architectural claim, with no runtime path today:** ZDIL as "distributed network
  intelligence" (real code, zero live data, zero live influence on the network); anonymous credentials;
  bilateral proof-of-relay economics; ADR-mandated traffic shaping, MTU segmentation, and exit-policy
  enforcement (all superseded in practice by older, ADR-undocumented mechanisms or by nothing at all);
  bridges and QUIC transport; CI-enforced telemetry-privacy hygiene; and the ">99% payload differential"
  proof that this project's own CLAUDE.md treats as the definitive test that onion routing is implemented at
  all.
