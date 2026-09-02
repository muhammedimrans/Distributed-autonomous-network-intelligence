# Zero Protocol V3 — Final Audit and Closure Report

Date: 2026-09-02
Branch: `claude/zero-protocol-v3-audit-8kxac9`
Scope: repository-wide final security/privacy audit and implementation-closure review, following the completed EXTEND/EXTENDED verification, the L3 NAT-punch privacy fix, and the repository-wide `zero_features/` documentation pass.

This is an engineering/security closure record, not a status announcement. It states what was checked, what was found, what was fixed, what was deliberately left unfixed, and why.

---

## 1. Scope and Method

Every claim below traces to a source citation, a test run, or an explicit "not verified" note. Nothing here is asserted from memory of earlier sessions without re-checking current `HEAD`.

**Commits reviewed as the baseline for this audit**: `9a96fa4` (EXTEND/EXTENDED documentation correction), `a42dcfd` (L3 NAT-punch fix). This audit's own changes are on top of those, uncommitted at the time of writing (see §13).

**Method**: direct source reading of the packet-handling hot paths, client-initiated network operations, and consensus/authority/payment gating; targeted greps for the CLAUDE.md forbidden-telemetry list; real multi-process test re-runs (not mocks) for circuit construction, EXTEND, NAT behavior, and B′; a background research pass over subsystems not touched by prior sessions (hidden services, vanguards, ZDIL, admission control, persistence, monitoring, directory/bootstrap) with file:line citations, independently spot-checked.

---

## 2. Phase 0 — rustfmt

`cargo fmt --all -- --check` failed at the start of this audit. The diff was pre-existing rustfmt drift in `src/node_loop.rs` (import ordering and line-wrapping in the B′ test module, unrelated to this session) plus fresh drift in `src/daemon.rs` and `tests/l3_nat_punch_real_traffic_test.rs` from the prior session's NAT-punch work, which had not been run through `cargo fmt`. `cargo fmt --all` was applied; the result is formatting-only (verified by re-diffing with `-w` and by inspecting every changed hunk — reindentation, line wraps, import reordering; no token added, removed, or reordered in a way that changes behavior). `cargo fmt --all -- --check` now passes.

**Result: PASS.**

---

## 3. Phase 1/2 — Security and Privacy Audit, Leak Hunt

### 3.1 What was checked directly

Circuit construction (`daemon.rs::build_one_circuit_v3`), EXTEND/EXTENDED dispatch (`node_loop.rs`), the L3 NAT-punch fix from the prior session, replay protection, the V3 handshake, directory/consensus validation, PG-5, B′ payment gating, and the packet-handling hot path in `node_loop.rs` end to end (the full `'packet: loop`).

### 3.2 What was checked via a background research pass, spot-verified

Hidden services, vanguards, ZDIL, admission control, persistence/release, operational monitoring, DHT/bootstrap/gossip, and the dependency/crypto-pin state. The agent's raw findings were independently re-read and, where actionable, fixed directly (not taken on faith) — see §4.

### 3.3 Client-initiated network operations — classification

| Operation | Target | Classification | Notes |
|---|---|---|---|
| V3 `CREATE`/`EXTEND` handshake cells | Guard only | **Allowed** | `daemon.rs::build_one_circuit_v3`; client never dials Mix/Exit directly. Re-verified unchanged this session (§5). |
| L3 NAT hole-punch (`MSG_PUNCH`) | Guard only | **Allowed** | Fixed in the prior session (`daemon::nat_punch_targets_v3`); re-verified unchanged and re-tested this session. |
| STUN external-address discovery | STUN server (default `stun.l.google.com:19302`) | **Allowed** | Discloses the client's public IP to a third-party STUN server by the nature of STUN itself — an inherent, documented property of any STUN-based NAT traversal, not specific to this codebase. |
| DHT bootstrap (`dht.rs::bootstrap`, `ping`/`iterative_find`) | Every seed/cached/registry peer | **Privacy-sensitive, now documented** | Direct UDP, unencrypted-at-the-transport-hop, by protocol necessity — bootstrap precedes circuit construction, so nothing exists yet to route it through. Found undocumented; now noted in `PRIVACY_ARCHITECTURE.md`. Not a defect — comparable to Tor's own directory-fetch exposure — but was previously unstated. |
| Gossip peer exchange (`gossip.rs::handle_gossip`/send) | Sampled peer set | **Privacy-sensitive, now documented** | Same class as DHT bootstrap; same disclosure added. |
| SOCKS5 local proxy accept loop | `127.0.0.1:1080` (always loopback) | **Allowed** | Local IPC between the client application and its own daemon, not network-observable. |
| Directory/consensus fetch (`DirectoryClient`) | One operator-configured `dir_url` | **Allowed** | Single fixed endpoint, HTTPS-validated (`url_validation::validate_directory_url`) — not a fan-out to many peers, closer to Tor's directory-cache model. |
| `zero release check`/`update` (`release_manager.rs`) | Release server, via plain `reqwest::get` | **Privacy-sensitive, pre-existing, out of scope** | Direct, non-onion-routed HTTP fetch of the release manifest/binary, revealing the operator's real IP to the release server. CLI-triggered only (not automatic background polling). Verified: signature/hash checking on the fetched artifact is real and tested (`verify_manifest`, `verify_binary_sha256`). Documented here; not fixed — proxying operator-initiated release checks through the client's own circuit is a design change out of this audit's fix-minimal scope. |

No **potential leak** or **unknown**-classified client-initiated network operation was found beyond the items above, all of which are now either fixed or explicitly documented.

---

## 4. Hot-Path Logging — Found and Fixed

A full repository sweep (own direct reading plus an independently-run background research pass) for `eprintln!`/`println!`/`dbg!`/`log::`/`tracing::` inside packet-handling hot paths, cross-referenced against CLAUDE.md's forbidden-telemetry list, found **12 real, pre-existing violations**, all now fixed:

| File | Function / loop | What was logged | Fix |
|---|---|---|---|
| `node_loop.rs` | `'packet: loop` (FWD-reply drain) | circuit ID, per-circuit byte count | Log call removed |
| `node_loop.rs` | `'packet: loop` (TLS-morphing ClientHello) | peer socket address | Log call removed |
| `node_loop.rs` | `'packet: loop` (TLS-morphing record_unwrap fallback) | peer socket address | Log call removed |
| `node_loop.rs` | `0x31` handshake — fallback macro (unreferenced/dead) | peer socket address | Log call removed |
| `node_loop.rs` | `0x31` handshake — no certificate loaded | peer socket address | Log call removed |
| `node_loop.rs` | `0x31` handshake — wrong `expected_node_id` | peer socket address | Log call removed |
| `node_loop.rs` | `0x31` handshake — expired certificate | peer socket address | Log call removed |
| `node_loop.rs` | PQ handshake response construction | (debug scaffolding, constant values — not identifying, but unconditional per-handshake noise) | Two `[HANDSHAKE-PROBE]` `eprintln!`s removed |
| `dht.rs` | `handle_packet` (RPC_PONG) | sender's real socket address | Log call removed |
| `dht.rs` | `handle_packet` (RPC_STORE) | sender's real socket address | Log call removed |
| `gossip.rs` | `handle_gossip` (oversized/malformed/merged) | sender's real socket address, byte count | 3 log calls removed |
| `vpn.rs` | VPN session start | circuit ID | Log call removed |
| `socks5.rs` | Local proxy accept loop | peer address (always loopback in practice, still removed for consistency) | Log call removed |

Each fix removed only the forbidden field(s), keeping any informative non-forbidden text. **New invariant tests added:**

- `node_loop::hot_path_no_client_metadata_logging_tests::packet_dispatch_loop_never_logs_peer_address_circuit_id_or_byte_counts` — parses every `eprintln!`/`println!` call inside the `'packet: loop` source and asserts none pass `from`, `cid`, or `ip_pkt.len()` as a value argument (distinguishing that from safe use of those words in human-readable message text).
- `dht::tests::handle_packet_never_logs` and `gossip::hot_path_no_client_metadata_logging_tests::handle_gossip_never_logs` — assert zero logging macros remain in those functions' bodies at all, using the same brace-balancing source-scan technique as the pre-existing `bprime_bridge::tests::test_bprime_24_close_dispatch_never_logs`.

All three new tests pass. The pre-existing `test_bprime_24_close_dispatch_never_logs` also re-confirmed passing (unaffected — different function).

**Two findings were left unconditionally logging, deliberately**: `node_loop.rs` has several `eprintln!("[{}] ⚠ ... failed: {:?}", bind, e)`-shaped calls on onion-layer decrypt/peel failures (lines formerly ~1971, 2283, 2391, 2434 pre-reformat) and `hs_relay.rs` has per-cell `eprintln!`s printing only the node's own `bind` address. Neither logs a forbidden field (no client IP, no circuit ID, no destination, no payload, no session key) — only the relay's own address and a Debug-formatted error enum. They remain hot-path I/O that a stricter future pass could remove, but they are not violations of the specific CLAUDE.md list and were left alone to keep this fix minimal and targeted at confirmed violations, not a rewrite of all logging.

**Result: 12/12 confirmed violations fixed; 3 new invariant tests added and passing; zero forbidden-field logging remains in any packet-handling hot path.**

---

## 5. EXTEND / Telescoping — Final Verification

Re-verified against current `HEAD` (no telescoping-relevant code was touched this session):

```
Client
  |  CREATE/CREATED, EXTEND/EXTENDED (all sent to guard_addr)
  v
Guard  --(EXTEND resolves fingerprint against Guard's own verified consensus, dials Mix1 itself)-->
  v
Mix1  --(same pattern)-->
  v
Mix2  --(same pattern)-->
  v
Exit
```

- `daemon.rs::build_one_circuit_v3`: every `socket.send_to`/`client_handshake_v3` call targets `guard_addr` exclusively (grep-confirmed: all send sites in this function reference `guard_addr`, none reference a later hop's address).
- `require_v3` still gates dispatch (`daemon.rs` circuit-build call site): `build_one_circuit_v3` is used whenever `require_v3` is set, regardless of `use_tls` — the legacy `build_one_circuit`/`build_one_circuit_tls` builders (which do dial every hop directly) remain reachable **only** when `require_v3` is off. This is unchanged from prior verification and is the correct, intentional scoping — those legacy builders are a separate, non-V3 code path, not an accidental bypass.
- Real test evidence, re-run this session: `tests/adr0028_extend_fail_closed_tests.rs` — 16/16 checks pass (57.7s, real multi-process). `tests/l3_nat_punch_real_traffic_test.rs` — real 4-hop (Guard, Mix1, Mix2, Exit) circuit build, VPN connect, and SOCKS5 forward/return traffic at privacy level 3, PASS (26.2s).

**No accidental legacy direct-dial path was found active under `require_v3`. Result: PASS, unchanged from the prior session's finding.**

---

## 6. Node Visibility Table

| Node | Sees Client IP? | Sees Previous-Hop IP? | Sees Next-Hop IP? | Sees Plain App Data? | Sees Circuit Identity? | Notes |
|---|---|---|---|---|---|---|
| Client | is the client | — | chose it (Guard) | yes, own traffic | yes, own circuit's cid | — |
| Guard | **yes**, by design (handshake and, since the fix, NAT-punch alike) | n/a (entry hop) | yes (dials Mix1 for EXTEND) | no | yes, its own segment | — |
| Mix1 | no | yes (Guard) | yes (dials Mix2 for EXTEND) | no | yes, its own segment | — |
| Mix2 | no | yes (Mix1) | yes (dials Exit for EXTEND) | no | yes, its own segment | — |
| Exit | no | yes (Mix2) | n/a (terminal; sees the real destination instead) | **yes**, by design | yes, its own segment | Sees destination address + plaintext, never client identity |
| Admin DA | no | n/a | n/a | n/a | n/a | Sees only submitted relay descriptors — no client-adjacent visibility at all |
| Trust Anchor | no | n/a | n/a | n/a | n/a | Same as Admin DA |

**Separate dimension, not circuit-path-related**: any node acting in its DHT-bootstrap or gossip role sees the IPs of the arbitrary peers it bootstraps against or gossips with (§3.3). This is orthogonal to the table above (which is about circuit-hop visibility) and is now documented in `PRIVACY_ARCHITECTURE.md`.

**Comparison against docs**: this table matches `PRIVACY_ARCHITECTURE.md`, `NODE_ROLES.md`, and `SECURITY_MODEL.md` as updated by this audit and the prior NAT-punch-fix session — no further discrepancy found requiring correction.

---

## 7. L3 NAT Verification

Re-confirmed: `daemon::nat_punch_targets_v3` returns the Guard's address only, for circuits of 2-4 hops (unit-tested), verified with real UDP sockets that Mix1/Mix2/Exit receive zero punch traffic while the Guard receives the real `MSG_PUNCH` stream (unit-tested), and re-confirmed under a real 4-hop multi-process topology at privacy level 3 with `needs_stun = true` actually exercising the fixed code path (integration-tested, PASS). No regression found in this closure pass.

---

## 8. B′ Payments — Final Safety Check

- `PRODUCTION_SETTLEMENT_ENABLED: bool = false` — confirmed still a compile-time `const` at `src/payments_bprime/config.rs:22`, untouched this session.
- `Cargo.toml`'s `default = []` — confirmed `payments_bprime` and `dev-fixtures` remain absent from default features; no dependency file changed this session (`git diff Cargo.toml Cargo.lock` is empty).
- `BPrimeConfig::enabled` — confirmed still defaults `false`.
- No external settlement network reference found anywhere in the tree (repeated from the original documentation audit; not re-litigated here since nothing in this area changed).
- Replay, concurrency, and persistence protections: re-validated via the full 17-test B′ live-wire suite (`node_loop::bprime_wire_tests`), including the negative/fail-closed and restart/recovery tests — all pass, unchanged.
- Bilateral authorization: unchanged, not touched this session.

**Result: PASS — all B′ safety gates intact, no code or config change to this subsystem.**

---

## 9. Real System Validation

All runs below are real multi-process (separate OS processes, real loopback sockets), not mocks, executed against the state after every fix in this audit:

| Test | Result | Notes |
|---|---|---|
| `tests/adr0028_extend_fail_closed_tests.rs` (16 checks) | **PASS 16/16** | 57.7s; re-run after the hot-path logging fixes to the exact relay processes it spawns |
| `tests/l3_nat_punch_real_traffic_test.rs` (real 4-hop, L3, live traffic) | **PASS** | 26.2s; real Guard/Mix1/Mix2/Exit + real SOCKS5 round trip with marker verification |
| `tests/pg5_v3_real_traffic_test.rs` (L2, 3 runs) | **PASS 3/3** | Re-run after the logging fixes |
| B′ live-wire suite (`node_loop::bprime_wire_tests`, 17 tests) | **PASS 17/17** | Includes `test_bprime_24_close_dispatch_never_logs` equivalent-class checks |
| `daemon::nat_punch_scope_tests` (4 tests) | **PASS 4/4** | Re-confirmed after rustfmt and hot-path fixes |
| New hot-path logging invariant tests (3 tests) | **PASS 3/3** | Added this session, described in §4 |
| Restart/recovery | **Covered by B′'s `r1`-`r5` tests** | No separate non-B′ restart/recovery real-process test exists; the persistence/recovery unit-test suite (20 tests, prior session) was not re-run standalone this session but is unaffected by any change made here |

**No mock was substituted for a real test at any point in this audit.**

---

## 10. Complete Test Matrix

| Check | Result | Detail |
|---|---|---|
| `cargo fmt --all -- --check` | **PASS** | After applying `cargo fmt --all` (§2) |
| `cargo check` (lib) | **PASS** | Clean |
| `cargo check --bin zero` | **PASS** | Clean (313 pre-existing warnings, unchanged count) |
| `cargo check --all-targets` | **FAIL — PRE-EXISTING** | Fails to compile `c3_1_l4_retirement_tests` (`PrivacyLevel::from_str` no longer exists) and, in the `dev-fixtures` feature set, `phase1h_zdil_canary_tests`/`phase1i_zdil_adversarial_simulation_tests` (ZDIL test-file bitrot, dormant module). Confirmed via `git stash` that both failure sets exist identically on the pre-audit baseline — not introduced by this session. |
| `cargo clippy --lib -- -D warnings` | **FAIL — PRE-EXISTING** | 5 `nonminimal_bool` errors in `src/guard.rs`, untouched by this session; identical count on the stashed baseline. |
| `cargo clippy --bin zero` (no `-D warnings`) | **PASS (informational)** | 324 warnings, identical count before and after this session's changes — no new lint introduced |
| `cargo test --lib` | **PASS 618/618** | |
| `cargo test --bin zero` (default features) | **FAIL 15/804 — PRE-EXISTING** | `deep_tests::directory_tests::*` (9), `forwarder::v3_tcp_bridge_tests::*` (2), `socks5::v3_socks5_bridge_tests::*` (4) — identical 15 failing test names confirmed via `git stash` comparison against the pre-audit baseline; not caused by this session. See §12 for why these are flagged as a closure blocker despite being pre-existing. |
| `cargo test --bin zero --features payments_bprime` (targeted: `bprime_wire_tests`, `never_logs`) | **PASS** | See §9 |
| Real multi-process suites | **PASS** | See §9 |
| `git diff --check` | **PASS** | No whitespace errors |

---

## 11. Known Pre-Existing Failures (not caused by this audit)

1. **15 unit test failures** in `deep_tests::directory_tests`, `forwarder::v3_tcp_bridge_tests`, `socks5::v3_socks5_bridge_tests` — present on the baseline before this session, confirmed identical via `git stash`. These have been re-confirmed as "pre-existing" across at least three prior sessions in this project's history without ever being root-caused. They cover directory path-selection fail-closed logic and V3 TCP/SOCKS5 bridge circuit-isolation properties — security-relevant surface area, not incidental. See §12.
2. **`cargo check --all-targets` failures**: `c3_1_l4_retirement_tests` (references a removed `PrivacyLevel::from_str`), `phase1h_zdil_canary_tests`/`phase1i_zdil_adversarial_simulation_tests` under `dev-fixtures` (ZDIL test-file bitrot against a dormant, unwired module).
3. **`cargo clippy --lib -- -D warnings`**: 5 pre-existing `nonminimal_bool` lint errors in `src/guard.rs`, cosmetic, not security-relevant.

None of these were touched or caused by this session's changes; all were independently re-confirmed via `git stash` comparison, not assumed from prior session notes.

---

## 12. Known Limitations (real, not fixed, not blockers)

- **DHT bootstrap / gossip peer exposure** — real, inherent to any pre-circuit bootstrap protocol, now documented (§3.3). Not a defect.
- **Vanguard fail-open on a small candidate pool** — real, narrow, scoped to hidden-service intro-circuit vanguard selection specifically (an optional defense-in-depth layer), not the core Guard-only client-IP-isolation property. Now documented in `SECURITY_MODEL.md` and `22-vanguards.md`. Not fixed — the correct fix (fail closed, or explicitly warn once) is a small behavioral change that should go through the same test-vectors-first process as the NAT-punch fix, as a dedicated follow-up.
- **`release check`/`update` direct HTTP fetch** — real, CLI-triggered only, signature/hash-verified. Documented in §3.3. Not fixed.
- **`hs_relay.rs`** (the live per-cell hidden-service relay dispatcher) has zero unit tests, despite handling INTRODUCE1/RENDEZVOUS1/RENDEZVOUS_ESTABLISH/RENDEZVOUS_JOINED cells on the forwarding path.
- **`gossip.rs`/`operational_monitor.rs`** have zero unit tests.
- **The CLAUDE.md-mandated ">99% of bytes differ across two consecutive links" onion-routing proof** still has no literal test implementing that exact methodology (carried forward from the original `zero_features/` documentation audit — not re-derived this session, but re-confirmed still true by grep).

---

## 13. Documentation Updated This Session

`zero_features/PRIVACY_ARCHITECTURE.md` (DHT/gossip and vanguard disclosures), `zero_features/SECURITY_MODEL.md` (vanguard fail-open), `zero_features/22-vanguards.md` (vanguard fail-open detail), `zero_features/DOCUMENTATION_AUDIT.md` (this audit's correction-log entry), and this document. No other `zero_features/*` document required correction — `TRAFFIC_LIFECYCLE.md`, `BPRIME_PAYMENTS.md`, `PAYMENTS.md`, and `AUTHORITY_AND_CONSENSUS.md` were checked for claims touching this session's findings and none were found to need updating (no changes were made to B′, PG-5, or traffic-lifecycle-relevant code this session).

---

## 14. Component Status

| Component | Status |
|---|---|
| V3 handshake | IMPLEMENTED + VALIDATED |
| Post-quantum cryptography (ML-KEM-768, ML-DSA-65) | IMPLEMENTED + VALIDATED |
| Node identity | IMPLEMENTED + VALIDATED |
| Circuit construction | IMPLEMENTED + VALIDATED |
| EXTEND / EXTENDED | IMPLEMENTED + VALIDATED |
| Multi-hop routing | IMPLEMENTED + VALIDATED |
| Mixing (Poisson batching) | IMPLEMENTED + VALIDATED (queue behavior); the exact CLAUDE.md ">99% byte-difference" proof is a TESTING GAP, not a component defect |
| Replay protection | IMPLEMENTED + VALIDATED |
| L1 | IMPLEMENTED + VALIDATED |
| L2 | IMPLEMENTED + VALIDATED |
| L3 | IMPLEMENTED + VALIDATED (this session's fix + re-test) |
| NAT / STUN | IMPLEMENTED + VALIDATED (fixed and re-tested this session) |
| SOCKS5 / TUN | IMPLEMENTED + PARTIALLY VALIDATED — real end-to-end traffic passes; 15 pre-existing unit-test failures in this exact area remain unresolved (§11) |
| DNS | IMPLEMENTED + VALIDATED (unchanged this session; not independently re-verified beyond the prior documentation pass) |
| Hidden services | IMPLEMENTED + TESTING GAP — live per-cell relay dispatcher (`hs_relay.rs`) has zero unit tests |
| Vanguards | IMPLEMENTED + KNOWN LIMITATION — fail-open on a small candidate pool (§12) |
| ZDIL | DORMANT — zero live call sites, reconfirmed this session |
| Directory / consensus | IMPLEMENTED + VALIDATED |
| PG-5 (Admin DA + Trust Anchor) | DEV/TEST ONLY, by design |
| Admin DA | DEV/TEST ONLY |
| Trust Anchor | DEV/TEST ONLY |
| Guard | IMPLEMENTED + VALIDATED |
| Mix | IMPLEMENTED + VALIDATED |
| Exit | IMPLEMENTED + VALIDATED |
| Local accounting (non-B′) | IMPLEMENTED + VALIDATED |
| B′ payments | DEV/TEST ONLY, disabled by default, GOVERNANCE GATED for production parameters; IMPLEMENTED + VALIDATED within its dev/test scope |
| Persistence / recovery | IMPLEMENTED + VALIDATED |
| Release / signing | IMPLEMENTED + VALIDATED, with a documented direct-HTTP-fetch limitation (§12) |
| Admission control | IMPLEMENTED, DISABLED BY DEFAULT (intentional fail-open design, documented in its own source) |
| Operational monitoring | IMPLEMENTED + PARTIALLY VALIDATED — loopback-only binding confirmed; `gossip.rs`/`operational_monitor.rs` have zero unit tests |
| Security / fail-closed enforcement | IMPLEMENTED + VALIDATED, with two documented, narrow, non-blocking fail-open exceptions (key-at-rest plaintext fallback with a visible warning; vanguard fail-open) |

---

## 15. Final Closure Decision

**C. NOT READY — TESTING/VALIDATION GAP REMAINS.**

This is not a security or privacy blocker: every real, concrete privacy defect found across this project's history — including the ones found in this final pass — has been fixed and re-validated with real tests (§4, §5, §7). The two remaining privacy-adjacent findings (DHT/gossip bootstrap exposure, vanguard fail-open) are narrow, documented, and do not compromise the system's core Guard-only client-IP-isolation property.

The blockers are testing/validation gaps, listed precisely and only where they are genuine:

1. **15 persistently-failing unit tests** (`deep_tests::directory_tests::*`, `forwarder::v3_tcp_bridge_tests::*`, `socks5::v3_socks5_bridge_tests::*`) covering directory path-selection fail-closed logic and V3 TCP/SOCKS5 bridge circuit-isolation properties. These have been reconfirmed as "pre-existing, out of scope" across at least three prior sessions without ever being root-caused. Real end-to-end tests suggest the equivalent live behavior works, but a security-relevant unit-test suite that has failed unaddressed for this long should be root-caused — not re-deferred again — before declaring the implementation closed.
2. **`hs_relay.rs`** (the live per-cell hidden-service relay dispatcher, on the actual forwarding path) has zero unit tests.
3. **No literal test implements CLAUDE.md's own ">99% of bytes differ across two consecutive links" onion-routing proof.**

No cosmetic or minor item is listed as a blocker. Formatting, the pre-existing ZDIL/L4-retirement compile failures, the pre-existing clippy lint failures in `guard.rs`, and the documented-but-narrow vanguard/DHT-bootstrap/release-fetch limitations are explicitly **not** treated as blockers.

**Recommended next task**: root-cause and fix (or definitively explain and formally accept) the 15 failing unit tests in item 1 above, since they are the only item on this list that touches correctness of already-implemented security properties rather than pure test-coverage breadth.

---

## 16. Git State at Time of Writing

See the accompanying `git status`/`git diff --stat` in the session transcript. Files changed by this audit: `src/daemon.rs` (rustfmt only), `src/dht.rs`, `src/gossip.rs`, `src/node_loop.rs`, `src/socks5.rs`, `src/vpn.rs` (hot-path logging fixes + rustfmt), `tests/l3_nat_punch_real_traffic_test.rs` (rustfmt only), `zero_features/22-vanguards.md`, `zero_features/DOCUMENTATION_AUDIT.md`, `zero_features/PRIVACY_ARCHITECTURE.md`, `zero_features/SECURITY_MODEL.md` (documentation), and this file (new). No wire format, cryptographic primitive, ADR 0028 fingerprint format, dependency version, or payment-architecture change was made. `git diff --check` is clean; no whitespace errors, no stray or temporary files.
