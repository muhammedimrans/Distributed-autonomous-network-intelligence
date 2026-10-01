# Zero Protocol V3 — Progress Tracker

Working tracker for everything the V3 state audit (2026-09-26, baseline `d32e17e`) found pending.
Each item has an ID, a checkbox, the evidence that motivated it, what "done" means, and what it depends on.

Full audit report (shareable page): https://claude.ai/artifact/AsUsT4fik4TnwjQYcuQvW4

---

## How to use this file

1. Pick an item whose **Depends on** items are all done. CLAUDE.md rule 4 applies: one phase task per session, citing the spec section and vector file.
2. For anything that touches the wire format, write or verify the vector in `spec/vectors/` first (CLAUDE.md rule 3), and add an ADR in `document/decisions/` for any `spec/` change (rule 2).
3. When an item is finished:
   - change `[ ]` to `[x]`;
   - fill in **Completed:** with the date, commit SHA and PR link;
   - add one line to the [Completion log](#completion-log) at the bottom.
4. If an item turns out to be wrong or unnecessary, mark it `[~]` and write why under **Notes**. Do not delete it.
5. Line numbers below are as of `d32e17e` and will drift; search for the named function if a line no longer matches.

**Status markers:** `[ ]` pending · `[x]` done · `[~]` dropped / superseded (reason recorded) · `[?]` needs a decision before work can start

---

## Dashboard

*Re-counted and re-verified against the code on 2026-09-27 (audit, HEAD `9991036`); P2-13 and P2-14 ticked 2026-09-28, which empties the regression-anchor `OPEN_DEFECTS` register.*

| Workstream | Items | Done | Open |
|---|---:|---:|---|
| [P0 — Fix defects in the current V3 runtime](#p0--fix-defects-in-the-current-v3-runtime) | 6 | 6 | — |
| [P1 — Tests and CI](#p1--tests-and-ci) | 10 | 9 | P1-8 partial: wire capture + SOCKS HTTPS automated; TUN HTTPS and the live re-witness still open |
| [P2 — Missing V3 protocol features](#p2--missing-v3-protocol-features) | 14 | 11 | P2-9 (unblocked, sequenced by ADR 0049), P2-11, P2-12 (decision) |
| [P3 — require_v3 flip and legacy retirement](#p3--require_v3-flip-and-legacy-retirement) | 13 | 13 | — (P3-11 closed by audit; TLS-LEG and GUARD-REP added) |
| [P4 — Hidden services onto V3](#p4--hidden-services-onto-v3) | 8 | 7 | P4-5 partial (PoW, vanguards, `.zero` resolution) |
| [P5 — Unwired modules: wire or remove](#p5--unwired-modules-wire-or-remove) | 7 | 5 | P5-4 and P5-6 partial (ADRs 0044, 0043) |
| [P6 — Documentation corrections](#p6--documentation-corrections) | 8 | 8 | — |
| [D — Decisions needed](#d--decisions-needed) | 13 | 11 | D-P5, D-A7 |
| **Total** | **79** | **69** | **10** |

Update the **Done** column when you tick items.

### What the 2026-09-27 audit changed

Every `[x]` was re-checked against the code, not taken on trust. The work itself held up — no item claimed done turned out to be undone — but six status markers were stale and the counts were wrong:

- **P3-11 and P4-6** were `[~]` (partial) waiting on removals that have since happened. Both verified closed.
- **P5-1, P5-2, P5-5, P5-7** were `[ ]` but had already been resolved by P3-7, P2-7, P0-3 and P2-4/P2-5 respectively — the P5 section was never re-marked when the items that fixed it landed. P5 went 0/7 → 4/7.
- **P0-1's evidence is historical**: the classical rotation it gated no longer exists at all (deleted in P3-6), so it is closed by something stronger than the original fix.
- **P0-6 has a residual**: five `.expect()` calls remain on the V3 crypto path (`onion_fwd.rs`, `wire_cell.rs`), all on fixed-size 32-byte keys and unreachable by construction, but still literal violations of CLAUDE.md's categorical rule. Recorded under P0-6, not silently accepted.
- **P6-8** was `[ ]` but half-resolved already (`vpn::localhost_fallback` gone with P3-8); the remaining half — L1 described as 1 hop when V3 builds 2 — was fixed in this audit after checking it was display-only, not a routing bug.
- `document/migration/INVENTORY.md` was 1 day stale and still listed six deleted modules; regenerated (149 → 138 files, 80,782 → 70,452 LoC).

---

## Current state (2026-09-27 audit, HEAD `9991036`)

Measured, not estimated. Every figure below was produced by running the command named.

- **Branch / PR:** `claude/quirky-shannon-4y25ws`, PR #24 — all 11 CI checks green.
- **Source size:** 138 `.rs` files, 70,452 LoC in `src/` (`scripts/v3_inventory.py`). Down from the 2026-09-26 baseline's 149 files / 80,782 LoC — the classical plane removal (P3) accounts for the difference.
- **Default runtime:** `require_v3` is forced `true` in `ZeroConfig::load()`. `ZERO_REQUIRE_V3=0` and `require_v3 = false` still parse and are then ignored; there is no second plane to fall back to.
- **Relays:** V3-only. The classical dispatch, the ZERO_PROXY exit listener and the `relay_accept_classical` switch are all deleted, not disabled.
- **Tests, default features:** lib 661 + bin 839, all passing.
- **Tests, `dev-fixtures,payments_bprime`:** lib 983 + bin 1178, all passing.
- **Integration suite** (`scripts/run_integration_tests.sh unprivileged`): 1,316 tests, green on a clean `HOME`. Note the clean-`HOME` caveat below.
- **Multiprocess suite** (`… multiprocess`): green, 11/11 in `pg5_v3_real_traffic_test`, including link padding, loop cells, epoch rekey, circuit rotation, DESTROY and the live hidden-service round trip.
- **Gate:** `cargo fmt --check`, `cargo clippy --lib -D warnings` and `scripts/check_privacy_log_fields.sh` all clean.
- **Wire constants** match CLAUDE.md's frozen table exactly: version `0x30`, transport header 16 B, routing header 24 B, cell total 1320 B, inner MTU 1220 B.
- **CLAUDE.md's proof test** (two consecutive links differ in >99 % of payload bytes) passes twice over: in-process as `onion_fwd::two_consecutive_links_differ_in_over_99_percent_of_payload_bytes`, and **off the wire** as `pg5_v3_real_traffic_test::test_real_wire_capture_two_consecutive_links_differ`, which reads client→Guard and Guard→Mix1 off `lo` with an `AF_PACKET` socket while real traffic flows (first run: aggregate 99.6441 % of payload positions differing, no identical cell pairs).
- **Known test-environment trap:** several tests depend on `~/.zero_protocol` state and pass on a developer machine while failing on a clean checkout. This masked the guard-pinning defect (GUARD-REP) for the life of the branch. **Run the suites with a fresh `HOME` before believing them.**
- **Live evidence:** the Hetzner 4-hop L3 run is unchanged since the baseline (ping and TUN plain HTTP), and cannot be re-witnessed from a sandboxed container — outbound goes through an allowlisting egress proxy that cannot reach the testnet relays. Two of its "re-verify live" rows no longer depend on it: SOCKS HTTP and SOCKS HTTPS now have automated real-process evidence. TUN HTTPS is the one row still resting on recollection (P1-8).

---

## Baseline snapshot (2026-09-26)

- **Branch / HEAD:** `main` = `d32e17e` (PR #22 merged 2026-09-21). Open PR #23 would flip the `require_v3` default (unmerged, no CI run).
- **Git history:** 117 commits, starting 2026-08-16. Commit `5c5ee6e` imported 470 files / 158,595 lines at once, so V2-era history is not in git.
- **Source size:** 137 `.rs` files, 98,522 LoC in `src/`; 122 integration-test files (~44.7k LoC). `document/migration/INVENTORY.md` (2026-08-02, stale) listed 82 files / 35,618 LoC.
- **Default runtime:** `require_v3 = false` (`src/config.rs:91,122`). V3 runs only with `ZERO_REQUIRE_V3=1` or `require_v3 = true`.
- **Relays:** accept V3 cells and every classical message type unconditionally; there is no switch to turn classical off.
- **CI:** `cargo test --lib` only, only on pushes to `main`. Bin unit tests and all `tests/*.rs` are not run.
- **Full test run** (`cargo test --no-fail-fast --features dev-fixtures,payments_bprime`): lib 972/972, bin 1206/1206, 127 targets, **3901 passed / 43 failed**. Plain `cargo test` (default features) does not compile.
- **Live evidence:** Hetzner testnet (Guard `89.167.84.13`, Mix1 `204.168.177.167`, Mix2 `204.168.174.147`, Exit `204.168.195.49`): 4-hop L3 V3 circuits, ping 8/8, TUN plain HTTP 200. Required `ZERO_REQUIRE_V3=1` and `ZERO_V3_TEST_ALLOW_SAME_SUBNET=1`. HTTPS and SOCKS are recorded as "re-verify live" (`testing.readme.md` §31).

---

## P0 — Fix defects in the current V3 runtime

These affect V3 as it runs today and should come first.

### [x] P0-1 — Stop classical session rotation from running on V3 circuits
- **Evidence:** `spawn_session_key_rotation` (`src/daemon.rs:4146`, body at `:4345`) is not gated on `require_v3`. Every 10–20 min it calls `rekey_circuit_sessions` (`:4228`), which sends a classical `MSG_HANDSHAKE_PQ` to every hop's address from the circuit's own socket (`:4250-4258`). On a V3 circuit that puts legacy handshakes on the wire and makes the client contact Mix and Exit directly, breaking ADR 0028's guard-only property (the same property `a42dcfd` enforced for NAT punching). V3 data keys are not replaced. Found by code tracing, not observed live.
- **Done when:** V3 circuits never trigger a classical rekey; a test shows no classical handshake is sent to any hop of a `v3_ready` circuit.
- **Depends on:** none. Long-term replacement is P2-2 (V3 KEY_UPDATE).
- **Completed:** 2026-09-26 — commit e2738b3. Rotation not spawned under require_v3; classical_rekey_targets() skips v3_ready circuits. Tests: daemon::classical_rekey_scope_tests (3).
- **Audit 2026-09-27 — still closed, and by something stronger than the original fix.** The evidence above is now historical: `spawn_session_key_rotation`, `rekey_circuit_sessions` and `classical_rekey_targets` no longer exist at all (deleted with the classical client plane in P3-6, 2407613), so there is no classical rekey left to gate. The gating tests went with them. V3 rekey is P2-2's epoch ratchet.

### [x] P0-2 — Remove destination host/port from SOCKS5 logs and extend the privacy scan
- **Evidence:** `src/socks5.rs:357` `println!("[socks5] CONNECT {}:{}", host, port)` runs before the V3 branch, so it logs every destination, V3 included. Same at `:411`, `:418`; also `:662` (`.zero` intro point and domain), `:1045`, `:1053` (`[proxy] connected -> {}`). CLAUDE.md forbids destination addresses/ports in logs. `scripts/check_privacy_log_fields.sh` passes anyway.
- **Done when:** these lines no longer log destination or domain; the privacy scan fails if they come back.
- **Depends on:** none.
- **Completed:** 2026-09-26 — commit f44970e. Destination host/port/IP/.zero domain/peer removed from socks5, tun_stack, node_ads, hs_listener logs; privacy scan gains a positional-argument rule with `// privacy-ok:` exemptions. Tests: 4 new in tests/sec_downgrade_02_privacy_log_tests.rs.

### [x] P0-3 — Fix the forward MTU mismatch (TUN 1420 vs V3 cap 1264)
- **Evidence:** `TUN_MTU = 1420` (`src/tun.rs:32`, `src/tun_windows.rs:63`). A V3 forward cell carries at most `MAX_IP_PACKET_LEN = 1264` (`src/onion_fwd.rs:31`); larger packets fail `build_client_forward_cell` and are silently dropped (`daemon.rs` "FAIL CLOSED" arm). `src/mtu.rs` (MSS clamping) is not called anywhere. Architecture §10 and CLAUDE.md say inner MTU is 1220.
- **Done when:** TUN MTU and/or MSS clamping keep forward packets within the V3 cap; a test sends a full-size TCP segment through a V3 circuit without loss.
- **Depends on:** D-A8 (1220 vs 1420 decision).
- **Notes:** Possibly related to earlier live TCP delivery failures; not established.
- **Completed:** 2026-09-26 — commit 9c5dbbd. TUN_MTU=1220 (both platforms); mtu::enforce_outbound_inner_mtu() clamps SYN MSS and answers oversize packets with ICMP Packet Too Big; wired into the daemon splitter. Tests: 4 in mtu::tests, 1 in daemon::tun_mtu_tests.

### [x] P0-4 — Source V3 hop keys only from the verified consensus
- **Evidence:** In `start_vpn` the node list can come from DHT NodeAds, `DirectoryClient::fetch_nodes`, hard-coded seed nodes or gossip (`daemon.rs` ~2100–2270). `extract_hop_v3_keys` (`src/handshake_runtime.rs:55-131`) silently falls back to `public_key` when `x25519_pk` is empty and derives a non-spec fingerprint from ed25519+x25519 when `fingerprint` is empty. No client-side cross-check against the consensus relay list was found. CLAUDE.md: "Relay public keys come from the verified consensus." Status G (needs confirmation).
- **Done when:** under `require_v3`, every hop's static keys and fingerprint are taken from, or checked against, the verified consensus; missing or mismatched keys fail the path, not fall back.
- **Depends on:** D-A2.
- **Completed:** 2026-09-26 — commit 8390f11. require_v3 path selection uses only the verified consensus node list (start_vpn fails closed without it); pools require has_consensus_identity(); hops re-bound to consensus records; build_one_circuit_v3 uses extract_hop_v3_keys_strict. Tests: directory::p0_4_p0_5_consensus_binding_tests (7), handshake_runtime::strict_hop_key_tests (4), c3_5_6_7 + dht_v3 integration tests updated.

### [x] P0-5 — Guard persistence under require_v3
- **Evidence:** `select_path_require_v3` passes `None` for the persisted GuardSet (`src/directory.rs:980`), so V3 clients pick a fresh guard on every build (architecture §4.3 wants a pinned guard set). The doc comment at `directory.rs:908-915` justifies this by saying `GuardSetMember` has no `ml_kem_768`, but it does now (`src/guard.rs:118`, commit `9c6956d`).
- **Done when:** V3 path selection uses the persisted guard set, filtered for V3 capability and re-validated for diversity; a test shows the same guard across rebuilds.
- **Depends on:** D-A3.
- **Completed:** 2026-09-26 — commit 8390f11. select_path_require_v3 reuses the persisted guard set via v3_guard_set_from() (V3 consensus guards only, keys refreshed) or builds and saves a new one; falls back to a fresh pick only when no diverse set can be built.

### [x] P0-6 — Remove hot-path `.unwrap()` calls found during the audit
- **Evidence:** `src/reply.rs` `forward()` calls `Exp::new(policy.lambda_ms).unwrap()` on the relay forward path, which now carries V3 cells. `daemon.rs` classical Sphinx branch uses `circ.sphinx_reply_keys.lock().unwrap()`. CLAUDE.md forbids `.unwrap()` in forwarding.
- **Done when:** no `.unwrap()`/`.expect()` remain in `reply.rs`, `mix_local.rs`, the V3 arms of `node_loop.rs`, or the daemon outbound task.
- **Depends on:** none.
- **Completed:** 2026-09-26 — commit 5bb57aa. reply::forward and daemon outbound no longer unwrap. Test: reply::tests::p0_6_forward_does_not_panic_on_non_finite_lambda.
- **Audit 2026-09-27 — closed for the named files, with a residual worth stating.** `reply.rs`, `mix_local.rs` and `onion_bwd.rs` have zero `.unwrap()`/`.expect()` in non-test code. Five remain on the V3 crypto path: `onion_fwd.rs` lines 131, 146, 210, 252 and `wire_cell.rs` line 291, all of the form `.expect("32-byte key is …")` on a `&[u8; 32]` sliced to a fixed-size array or a compile-time-known BLAKE2b key length. They are unreachable by construction — no network input can make a 32-byte key not be 32 bytes — so they are not the remote-DoS hazard the rule exists to prevent. They are nonetheless literal violations of CLAUDE.md's categorical "no `.unwrap()` or `.expect()` in packet handling, parsing, or forwarding", left in place rather than churned in crypto hot-path code during an audit. Fixing them means constructing the arrays without a fallible step, not adding `Result` arms that can never fire.

---

## P1 — Tests and CI

### [x] P1-1 — Make plain `cargo test` compile
- **Evidence:** `tests/pg5_multiprocess_dev_test.rs` uses `dirauth::dev_*` modules that only exist under `dev-fixtures`/`authority-live`, without a `#![cfg(feature = ...)]` gate, so default-feature `cargo test` fails with 42 errors.
- **Done when:** `cargo test` with default features compiles all targets.
- **Depends on:** none.
- **Completed:** 2026-09-26 — commit fe7cd1c. 8 test files gated on dev-fixtures; `cargo test --no-run` compiles all targets with default and dev features.

### [x] P1-2 — Run bin unit tests in CI
- **Evidence:** `.github/workflows/ci.yml` runs only `cargo test --lib` (three feature sets). Bin-only modules (`daemon`, `node_loop`, `forwarder`, `socks5`, `hs_relay`, `tun_stack`, `vpn`, `client`, `reply`, `mix_local`, `deep_tests`, `level_tests`) have 1206 tests that CI never runs.
- **Done when:** CI runs `cargo test --bin zero` (default and dev-fixtures) and it is green.
- **Depends on:** none.
- **Completed:** 2026-09-26 — commit 87aa283. CI test-linux runs cargo test --bin zero (default + dev-fixtures,payments_bprime).

### [x] P1-3 — Run integration tests in CI
- **Evidence:** none of the 122 `tests/*.rs` files run in CI.
- **Done when:** CI runs `cargo test --tests` for the relevant feature sets; known failures are fixed or tracked here, not ignored silently.
- **Depends on:** P1-1, P1-5.
- **Completed:** 2026-09-26 — commit 87aa283. CI jobs test-integration (unprivileged) and test-multiprocess (root + IP aliases) via scripts/run_integration_tests.sh; pull_request trigger added. Red on regression_anchors until P1-7.

### [x] P1-4 — Make multi-process tests runnable (IP aliases)
- **Evidence:** six tests spawn real relays on RFC 5737/2544 addresses (`198.51.100.2`, `203.0.113.2`, `198.18.0.2`); the sandbox only had `192.0.2.2`, so all six failed with "mix1 did not register": `adr0028_extend_fail_closed_tests`, `authority_outage_valid_cache_test`, `guard_pinning_v3_capability_test`, `l3_nat_punch_real_traffic_test`, `pg5_v3_node_environment_test`, `pg5_v3_real_traffic_test`.
- **Done when:** a CI job (or documented script) adds the aliases and these six pass.
- **Depends on:** P1-1.
- **Completed:** 2026-09-26 — commit 6b610cc. scripts/setup_test_ip_aliases.sh; all six multi-process tests pass (pg5_v3_real_traffic 3/3 forward+return PASS, l3_nat_punch 4-hop HTTP 200). Found and fixed same-period consensus refetch rejection (cached verified NodeList).

### [x] P1-5 — Fix or replace stale source-text tests
- **Evidence:** these assert on source text that has since been refactored, so they fail without a behaviour change:
  - `runtime2_transcript_binding_tests` (3): expects `live_consensus_tip()` reads; code now uses `fresh_consensus_hash`.
  - `runtime5_relay_mixing_and_backward_replay_tests` (2).
  - `sec_downgrade_01_handshake_tests` (2).
  - `tcp_v3_bypass_remediation_tests` (2).
  - `handshake_reputation_policy_tests` (1).
- **Done when:** each is rewritten as a behavioural test (preferred) or updated to the current code.
- **Depends on:** none.
- **Completed:** 2026-09-26 — commit dae89db. runtime2/runtime5/sec_downgrade_01/tcp_v3_bypass/handshake_reputation tests updated; exposed and fixed an all-zero MAC key fallback in relay EXTENDED.

### [x] P1-6 — Triage the remaining failing tests
- **Evidence (from the full run):**
  - [x] `release6_reputation_tests` (3): legacy `select_path` L1 and reputation weighting expectations.
  - [x] `release19_remediation_tests` (1): "path must be selectable without rep".
  - [x] `phase5_path_selection_tests` (2): `test_sublinear_stake_curve`, `test_guard_manager_mutual_diversity_generation`.
  - [x] `release13_nodead_tests` (3): NodeAd canonical encoding changed (`zero-node-ad-v2` prefix, pq byte).
  - [x] `c3_2_mlkem_relay_capability_tests` (1): "x25519 sk decode".
  - [x] `release18_operations_tests` (1): "Real Circuit Traffic" subsystem FAIL.
  - [x] `phase4_transport_bridge_tests` (2): obfs entropy threshold (flaky) and a `None` unwrap.
  - [x] ZDIL tests (4): `phase1b` (1), `phase1c` (2), `phase1g` (1). Tied to P5-6.
- **Done when:** each is fixed, or recorded here as intentionally failing with a reason.
- **Depends on:** none.
- **Completed:** 2026-09-26 — commit fee4466. All listed failures resolved (ZDIL staleness bound fixed to 24 epochs; HOME isolation in c3_2/phase5; stale expectations corrected; two live-network release18 tests #[ignore]d with run command). Only regression_anchors remain (P1-7).

### [x] P1-7 — Resolve the regression anchors
- **Evidence:** `tests/regression_anchors.rs` (10 failing, including `anchor_suite_is_currently_failing`) records open defects:
  - EDS-001-T01: Sphinx per-hop AEAD makes wire length vary with hop count (classical plane).
  - EDS-002-T03: authentication gated on a `use_auth` condition derived from directory contents.
  - EDS-003-T01: return traffic differs per link.
  - EDS-006-T02: no emission scheduler (links to P2-4).
  - EDS-007-T01: no containment that survives process termination.
  - EDS-008-T01 / T03: relay linkage state, replay memory independence.
  - EDS-009-T01: no single egress enforcement point.
  - EDS-009-T06: exit allocates flow ports sequentially (`forwarder.rs` `next_port`).
  - The suite also reads `src/node.rs`, which no longer exists.
- **Done when:** each anchor passes because the defect is fixed, or is explicitly retired with a reason; the missing `src/node.rs` read is removed.
- **Depends on:** P2-4, P3 items for the classical ones.
- **Completed:** 2026-09-26 — Anchors re-pointed to current files and rescoped; guard is now `anchor_open_defects_match_register` (explicit OPEN_DEFECTS register, each with its closing item). Closed EDS-009-T01 (single `check_egress`, which also fixed the classical exit path having no exit policy) and EDS-009-T06 (random exit ports). 7 open, owned by P3 / P2-13 / P2-14. CI runs the guard + closed anchors. Commit e97f4e9.

### [~] P1-8 — Re-verify V3 end-to-end on the live testnet
- **Evidence:** `testing.readme.md` §31 records ping and TUN HTTP only; TUN HTTPS, SOCKS HTTP and SOCKS HTTPS are marked "re-verify live". CLAUDE.md's proof test (capture two consecutive links, payload must differ in >99% of positions) exists only in-process (`onion_fwd.rs:821`).
- **Done when:** a recorded live run shows TUN HTTPS, SOCKS HTTP and SOCKS HTTPS passing, plus a real packet capture of two consecutive links meeting the >99% rule.
- **Depends on:** P0-1, P0-3.
- **2026-09-30 — two of the four items closed, with automated evidence that runs on every multiprocess suite instead of resting on one recollected session.** Both new tests live in `tests/pg5_v3_real_traffic_test.rs`, against the same real Guard/Mix1/Mix2/Exit OS processes as the rest of that file.
  - **The packet capture** — `test_real_wire_capture_two_consecutive_links_differ`, backed by `tests/common/link_capture.rs` (an `AF_PACKET`/`SOCK_DGRAM` reader on `lo`, no pcap dependency). It captures client→Guard (`192.0.2.2:19001`) and Guard→Mix1 (`198.51.100.2:19002`) while real traffic flows and compares the 1280-byte payload regions. This is the thing the in-process twin cannot be: `onion_fwd`'s version proves the cell *builder* onion-encrypts, and would still pass if a running guard forwarded the bytes it received unchanged. First recorded run: 6 cells per link, **aggregate 99.6441 %** of positions differing, worst single pair 99.4531 %, no identical pairs.
  - **SOCKS HTTPS** — `test_real_https_roundtrip_through_the_circuit`. A real TLS 1.3 handshake and HTTP exchange to a real HTTPS origin, with the SOCKS5 tunnel as the TLS session's transport, asserting the negotiated version rather than assuming it. Worth more than another GET: a single plain-HTTP request fits in one cell each way, whereas a TLS handshake is several bidirectional flights with records larger than one payload, so a data plane that mis-orders, drops a fragment or loses return bytes cannot complete it at all.
  - **SOCKS HTTP** was already covered by `test_real_forward_and_return_traffic_three_runs`; §31's row now says so.
- **On the two thresholds in the capture test.** Aggregate > 99 % is CLAUDE.md's rule. The per-cell-pair floor is deliberately 97 %, not 99 %, and the reason is arithmetic rather than convenience: independent ciphertext coincides at 1/256, so for one 1280-byte payload the expected number of coinciding positions is 5 with sigma 2.2, and a 99 % gate allows only 12 — about 3 sigma, i.e. a few failures per thousand runs **while the protocol is correct**. That is the same class of mistake as P1-10. At 97 % (38 coincidences, ~15 sigma) chance cannot reach the threshold, while a pass-through cell scores 0 % and is caught outright.
- **Still open, and why — neither is a matter of writing another assertion:**
  - **TUN HTTPS** has no automated backing. The daemon does bring up a real `zp0` TUN with full-tunnel routes, but in a single network namespace the test target has to be a local `/32` alias, and a local route always beats the tunnel route — a client-side connect reaches it directly and never enters `zp0`. Proving the TUN data path needs separate netns for client and exit; that is its own infrastructure task, not a variation on this one.
  - **The live Hetzner run** cannot be re-witnessed from this container: outbound access goes through an allowlisting egress proxy and the testnet relay addresses are not reachable from it (measured — TCP to `89.167.84.13:19001` and `204.168.177.167:19001` both refused, and a plain HTTPS fetch returns `connect_rejected`). That row needs an operator on a machine with real egress.
- **Completed:** partial. Capture proof and SOCKS HTTPS done and automated; TUN HTTPS and the live-testnet re-witness remain.

### [x] P1-9 — Intermittent multiprocess failure (filed as first-handshake `AuthTagMismatch`)
- **Evidence:** 2026-09-26, one full `scripts/run_integration_tests.sh multiprocess` run: `test_real_forward_and_return_traffic_three_runs` run 3 failed its first CREATE to the guard with `AuthTagMismatch` three times in a row (runs 1–2 passed; 6/6 passed on immediate re-runs; every other run of the suite that day was green). Not in code touched by P2 work.
- **Hypothesis:** the transcript binds the *client's* consensus hash (`spec/handshake.md` §5) and each relay uses its own `fresh_consensus_hash()`. Relays refetch every 60 s (`node_loop.rs` consensus-index task), and the test's merger republishes every 2 s, so a relay can briefly hold a different document than a client that fetched later. Mismatch → fail closed, by design.
- **Done when:** the root cause is confirmed (log both hashes' first bytes on mismatch in a debug build, or reproduce by pausing a relay's refresh), and either the test waits for all relays to hold the published hash, or — if production can hit it at every consensus rollover — an ADR decides the fix (e.g. client refetch + retry, or relay refresh on new-period announcement).
- **2026-09-28 — reproducible handle found, and the hypothesis above is WRONG for it.** `test_real_in_network_consensus_refresh_via_guard` fails ~50% of the time, measured rather than guessed: six isolated runs at `c86a926` gave 3 pass / 3 fail, and six at `d5774b5` gave 3 pass / 3 fail. Identical rate on both trees, so P2-14 does not cause it and neither does anything else on this branch — it is pre-existing. (A single-run bisect said otherwise and was wrong: one run of each side is worthless against a coin-flip, and the two clean baseline runs simply landed early, on a quiet machine.)
- **What the captured failure actually shows** (`ZERO_KEEP_EVIDENCE=1`, added here so a failing run stops deleting its own logs): the circuit is *healthy* throughout — the health monitor keeps updating circuit[0]'s V3 return liveness past the end of the run. There is no `AuthTagMismatch`, no rebuild, no DESTROY, no consensus error; the in-network refresh itself succeeds (`refreshed=true`). The first SOCKS5 round trip opens and closes cleanly on synthetic port 55000. The second logs `[socks5] CONNECT request received` and then **nothing at all** — no tunnel-open line, no refusal, no timeout. The daemon is still inside `handle_connect_v3`'s 15 s SYN-ACK wait when the test gives up, which is why failing runs are ~1.5 s longer than passing ones.
- **So the defect is:** the second SOCKS5-synthesized TCP flow's SYN gets no SYN-ACK back, about half the time, on a circuit that is demonstrably alive. Ruled out so far: multipath round-robin onto a dead circuit (the client builds exactly 1 circuit at L2); synthetic-port collision (`V3SocksFlowTable::register` hands out 55000 then 55001, and the backward demux keys on that port); the test target (it accepts in a loop and handles each connection in its own task).
- **Not yet established:** whether the second SYN leaves the client, whether the exit answers it, or whether the SYN-ACK is lost on the return path. The exit's log is too sparse to tell (19 lines, nothing per-connection), so the next step is exit-side flow logging — written to respect CLAUDE.md's forbidden-fields list, i.e. counts and synthetic ports only, never destination addresses.
- **Whether this and the original `AuthTagMismatch` sighting are one defect is open.** They share a symptom class (intermittent, multiprocess-only) but the captured evidence here is not a handshake failure at all. Kept under one item because the reproducible one is the way in; split them if the exit-side logging shows two mechanisms.
- **Completed:** 2026-09-29 — root cause found and fixed: **the exit ran out of file descriptors**. The new exit-side diagnostic printed `errno=Some(24)` — `EMFILE`, "too many open files" — ~300 times in a single failing run, alongside 164 `ECONNREFUSED`. Once the descriptor table is full the exit cannot open *any* outbound connection, so it RSTs, and the client reports SOCKS5 `REP=0x05`. The flake rate was simply how often the run crossed the limit.
- **The mechanism is a remote DoS, not just a test bug.** A flow enters `v3_tcp_conns` only *after* its outbound `TcpStream::connect` succeeds. So for as long as that connect is in flight — up to the 10 s timeout — a retransmitted SYN for the same flow still looks new, and spawns *another* connect holding *another* descriptor. A client's ordinary SYN retransmissions already multiply one connection into several (4 connects observed for 1 expected); a deliberate retransmit loop exhausts an exit's descriptors outright, taking down every circuit that exit carries. That is CLAUDE.md's "no unbounded allocation from network input" violated on a process-wide resource.
- **Fix:** `V3PendingConnects`, a set of `(FlowKey, cid)` reserved *before* the connect is spawned. A retransmit arriving while a connect is in flight finds the key taken and is dropped — the same thing a real TCP stack does with a SYN for a connection already in `SYN_RECV`. An RAII `PendingGuard` releases the key on every exit path, so a failed connect cannot blackhole that flow for the life of the process. The reservation is per `(flow, circuit)`, never global, so a second SOCKS5 connection and the same 5-tuple on a different circuit both still connect.
- **Evidence:** the flake went from **3 pass / 6** to **8 pass / 8** on the same machine and command. Three unit tests in `forwarder::v3_pending_connect_tests` cover the retransmit no-op, the per-(flow, circuit) scoping, and the release-and-reconnect path.
- **Two defects found on the way, fixed in the same work:** (a) two SOCKS5-V3 error strings interpolated the destination `{host}:{port}` into a log line the daemon prints — a direct violation of CLAUDE.md's forbidden-fields list, invisible to `check_privacy_log_fields.sh` because that scan greps for identifier *fields* (`cid=`, `client_ip=`), not a bare `{}:{}`; both now name the synthetic port instead. (b) The exit collapsed connect-error and connect-timeout into one `_` arm and discarded the error, so from the client a refused connection, a timeout and a lost SYN-ACK were indistinguishable — which is most of why this stayed unresolved. It now logs the `io::ErrorKind` and raw errno, and deliberately never the address, since `io::Error`'s `Display` carries it.
- **The original `AuthTagMismatch` sighting is NOT confirmed as the same defect.** It was seen once, in 2026-09-26, and has not reproduced since; the consensus-hash hypothesis above was never tested because the reproducible failure turned out to be something else entirely. If it returns, it needs its own item — do not assume this fix covered it.

### [x] P1-10 — Intermittent link-padding stall in the multi-process suite (REOPENED 2026-09-29, resolved 2026-09-30)
- **Evidence:** 2026-09-26, 1 of ~7 full `scripts/run_integration_tests.sh multiprocess` runs: `test_real_link_padding_on` saw the guard's `zero_link_padding_cells_total` stay at 11 for 2 s (0/s) while the circuit was healthy (traffic had just worked, no rebuild, no DESTROY in the client log). Six other runs of the suite or file (parallel and serial, with per-second scheduler counters) measured 45–49/s.
- **Ruled out:** a second forward-sequence counter (all V3 forward cells, SOCKS5 included, allocate from `ClientEpochs`); load-induced slot loss (fixed in P2-8's scheduler change: elapsed-slot accounting with rounding).
- **Root cause & fix (2026-09-26):** not a functional break — padding kept flowing (~18/s) but the 20 ms scheduler was CPU-starved under the full 11-way parallel multi-process suite, below the test's 25/s floor, and the catch-up burst cap (5) could not restore the average after long scheduler gaps. Raised `circuit_control::MAX_PADDING_BURST` 5→10 (equal to the backlog window, so a delayed wake catches missed slots back up to the average rate), widened the padding test to a 4 s window with a 12/s floor (off stays strictly 0). Green across subsequent full-suite runs.
- **Completed:** 2026-09-26 — Fixed: padding was CPU-starved under 11-way parallel load, not broken. MAX_PADDING_BURST 5→10 restores average rate after delayed wakes; padding test widened to a 4 s / 12-per-second-floor window (off strictly 0). Commit 4200bcd.
- **REOPENED 2026-09-29.** `test_real_link_padding_on` failed the **full** `multiprocess` suite twice in a row while passing **3/3 in isolation**, on the same tree and command. That is the original signature, so the 2026-09-26 marker was optimistic rather than wrong: `MAX_PADDING_BURST` 5→10 raised the bar without removing the starvation, and the suite has since grown (12 tests in `pg5_v3_real_traffic_test`, up from 11, after P2-14's slot-scheduled emission test).
- **Measured, not assumed:** isolated 3/3 pass; full-suite 0/2. Found while verifying P5-4, which cannot be the cause — it touches only unwired modules, a deleted file, two test files and a spec vector, and the daemon never constructs a `TransportSelector`.
- **What this means for the marker:** a `[x]` that the evidence contradicts is worse than an open item, because the next person trusts it. The honest state is that the failure mode is understood (a 20 ms scheduler starved of CPU under the full serial suite, measured below the test's floor) and the mitigation is partial.
- **Done when:** the padding scheduler holds its rate under full-suite load without widening the test further — widening the window again would be moving the goalposts, not fixing the starvation.
- **The starvation hypothesis above is DISPROVEN (2026-09-30).** Instrumenting the client's emission scheduler with aggregate wake/slot counters and running the failing case to capture the numbers gave, on a failing run: `wakes=704` over the measurement window — the 20 ms timer firing at almost exactly its nominal 50/s — with `not_ready=0` and every idle slot reporting `reason=0`, i.e. the scheduler owed nothing. The scheduler was never starved. My recorded "CPU-starved" diagnosis of 2026-09-26 was wrong, and so was the follow-on guess that it needed its own runtime.
- **Actual root cause: the test asserted something §12.3 never promises.** The rule is a constant *cell* rate on the client↔guard link, in which PADDING fills only the slots a real cell did not occupy. Padding is therefore the *residual*, and on a link that is not perfectly idle it legitimately falls to zero while the link behaves exactly as specified. The failing runs showed precisely that: `already_sent=1–4` cells per slot of real TUN traffic left `owed=0`, so no padding was emitted, and the test called correct behaviour a stall. It passed in isolation only because an isolated run leaves the link idle. That also explains why it got worse as the suite grew: more concurrent traffic, less idle time, less padding.
- **Fix:** measure the quantity the rule is actually about. New guard-side counter `zero_v3_forward_cells` (`ops/node_monitor.rs`, incremented in `relay/node_loop.rs` for every forward cell received at `hop_index == 0`, padding and data alike). `test_real_link_padding_on` now asserts the total forward cell rate against that counter, plus a cross-check that the padding total never exceeds the forward total. The OFF case is unchanged and still strict: with the scheduler off, `zero_link_padding_cells_total` must be exactly zero. Two metrics because they are two different claims.
- **Not done:** the test window was not widened again and `MAX_PADDING_BURST` was not touched. No production behaviour changed — this commit adds one counter and rewrites an assertion.
- **Completed:** 2026-09-30 — Root cause was the assertion, not the scheduler; the 2026-09-26 starvation diagnosis is disproven by `wakes=704` (nominal rate) with `owed=0`. ON now asserts total forward cell rate via the new `zero_v3_forward_cells` guard counter; OFF still asserts padding strictly zero.

---

## P2 — Missing V3 protocol features

Spec-first: vector before implementation, ADR for any `spec/` change.

### [x] P2-1 — DESTROY (0x05) teardown
- **Evidence:** `WirePacketType::Destroy` has no references outside `wire_cell.rs`. Circuits are never torn down on the wire.
- **Spec:** architecture §8.4, `spec/wire.md` §5. **Vector:** none yet (write first).
- **Done when:** client and relays send/handle DESTROY, free state and zeroize keys; tested.
- **Completed:** 2026-09-26 — Link-level DESTROY per ADR 0038 §1 / spec/wire.md §5.7 (vector-pinned `circuit_control::build_destroy_cell`). Relay verify/propagate/zeroize + eviction DESTROY; client send on replace/disconnect, receive → rebuild. 10 unit tests + multi-process `test_real_disconnect_destroys_every_relay_session`. Commit 2ab9e46.

### [x] P2-2 — KEY_UPDATE / KEY_UPDATE_ACK and the epoch ratchet
- **Evidence:** no references to `KeyUpdate`/`KeyUpdateAck`; `v3_epoch` is always 0; the `ratchet` key is derived in `handshake_engine.rs` but unused. `crypto::RatchetState` is used only by legacy `vpn.rs`. Spec requires rekey before sequence reaches 2^32.
- **Spec:** architecture §9.6. **Vector:** `spec/vectors/ratchet.json`.
- **Done when:** V3 circuits rekey on interval / packet count, old-epoch keys are zeroized, and a circuit that cannot rekey is destroyed.
- **Depends on:** P2-1.
- **Completed:** 2026-09-26 — Epoch rollover signalled by the routing-header epoch (ADR 0038 §2; KEY_UPDATE/ACK not sent). Client `v3_epoch::ClientEpochs` + relay `V3RelaySession::choose_epoch/commit_next_epoch`; 10 s previous-epoch grace; `ZERO_V3_REKEY_INTERVAL_S` test switch. 20 unit tests + multi-process `test_real_traffic_survives_epoch_rekey`. Commits fe2eee8, cb77538.

### [x] P2-3 — V3 circuit rotation by lifetime
- **Evidence:** V3 circuits are only rebuilt on failure (`daemon.rs:3856-3874`); no `circuit_max_lifetime_s` rotation.
- **Spec:** architecture §9.6 (circuit rotation for PQ forward secrecy).
- **Done when:** V3 circuits are rebuilt at the consensus lifetime with a soft handover.
- **Depends on:** P2-1.
- **Completed:** 2026-09-26 — Rotation at consensus `circuit_max_lifetime_s` with ≤10 % jitter, build-then-DESTROY soft handover, no penalty (ADR 0038 §3). `ZERO_V3_CIRCUIT_LIFETIME_S` test switch. 4 unit tests + multi-process `test_real_circuit_rotation_at_lifetime`. Commit e0a93f3.

### [x] P2-4 — Link padding / PADDING cells / emission scheduler
- **Evidence:** V3 cover traffic is deliberately suppressed (`daemon.rs:3289-3302`) and nothing replaces it. `traffic_shaping.rs` (rate ladder) is unwired. Regression anchor EDS-006-T02.
- **Spec:** architecture §12.1–12.3.
- **Done when:** each shaped link sends constant-rate cells from the ladder, PADDING wire-identical to DATA.
- **Depends on:** D-A4.
- **Completed:** 2026-09-26 — Spec §5.9 PADDING (DATA-identical, keyed check), client top-up at step 0 (50 cells/s/circuit), guard mirrored backward padding, separate client padding replay window, `zero_link_padding_cells` counter. Switch `link_padding` / `ZERO_LINK_PADDING=0|1` (default on). 14 unit tests + multi-process on/off tests. Commit 5afec0c.

### [x] P2-5 — LOOP cells (L3)
- **Evidence:** no LOOP implementation; the health monitor uses ICMP echo instead (`daemon.rs:759-765`).
- **Spec:** architecture §12.4.
- **Depends on:** P2-4.
- **Completed:** 2026-09-26 — Spec §5.10 LOOP (DATA-identical, keyed loop_id), exit echo never injected, client LoopTracker (10 s loss, 3-in-a-row → rebuild), Poisson at consensus `loop_rate_l3`. Switch `loop_cells` / `ZERO_LOOP_CELLS=0|1` (default on, L3) + `ZERO_V3_LOOP_RATE_PER_MIN` (raise-only). 8 unit tests + multi-process `test_real_l3_loop_cells_return`. Commit 106d4f3.

### [x] P2-6 — RETRY stateless cookie
- **Evidence:** `spec/vectors/cookie.json` exists (generator `tools/gen-cookie-vectors.py`), but no Rust code implements or consumes it.
- **Spec:** architecture §7.7, `spec/handshake.md` §8. **Vector:** `spec/vectors/cookie.json`.
- **Done when:** relays can reply RETRY before any KEM work and verify the echoed cookie; vector test passes.
- **Completed:** 2026-09-26 — commit a9db564. src/retry.rs (cookie per spec §8 + cookie.json, per-slot keys, load gate); relay verifies/issues before KEM; client retries once with fresh ephemerals. Tests: 7 unit + 2 end-to-end UDP; multi-process suite passes.

### [x] P2-7 — Wire in-network consensus fetch (CONSENSUS_REQ/RESP)
- **Evidence:** `src/consensus_fetch.rs` has accept rules and vectors but no callers.
- **Spec:** ADR 0008, `spec/wire.md` §5.2–5.3. **Vector:** `consensus_fetch.json`.
- **Depends on:** D-P4 (or remove under P5-2).
- **Completed:** 2026-09-26 — Relay serves CONSENSUS_REQ from its own fresh verified document, V3-session peers only, rate-limited (anti-amplification). Client: single verify-then-load path, ADR 0008 §4 accept rules, guard fallback when the directory is unreachable (refresh task + require_v3 rebuild). `ZERO_V3_CONSENSUS_REFRESH_S` test switch. 6 unit tests + multi-process `test_real_in_network_consensus_refresh_via_guard`. Commit 2061e8c.

### [x] P2-8 — Populate `network_attribution` so diversity Rules 4/5 are real
- **Evidence:** AS and hosting-provider isolation is vacuous: `network_attribution` is hard-coded empty (`src/dirauth/dev_pg5_process.rs:4438`, `vote.rs:215`); ADR 0010 §3's DirAuth-side lookup was never implemented.
- **Spec:** ADR 0010, `spec/wire.md` §5.4. **Vector:** `network_attribution_aggregate.json`.
- **Completed:** 2026-09-26 — Admin DA fills `network_attribution` from its local dataset (`dirauth/attribution.rs`, `network_attribution_dataset` config, fail-closed load; converter `scripts/build_attribution_dataset.py`). Rules 4/5 + country rule now enforced when DAs configure a dataset. 7 unit tests + multi-process attributed-consensus and same-AS-refusal tests. Commit 8b5d866.

### [ ] P2-9 — Operator admission: identity, N-node cap and measured weight
- **Evidence:** no `probation`/`first_seen` in `src` (`first_seen_period` has zero occurrences); DirAuth measurement exists only in dev (`dirauth/dev_measure.rs`).
- **Spec:** architecture §3.3, §4.2.
- **~~Depends on: D-A6.~~ Unblocked 2026-10-01 by D-A6 / ADR 0049.** Build order: **0029 + 0033** (operator identity, consensus-visible `operator_id`) → **0031** (N=5 cap in the already-wired policy closure) → **0032** (production prober). **0030 (probation) is deferred** pending a relay-count threshold — a governance call.
- **Why it matters, concretely:** Rule 2 (operator-family exclusion) is keyed on a **self-declared** `family` from the relay's own descriptor, so it constrains honest operators only; an adversary declares nothing. Operator identity is what makes it real. See ADR 0049 §2.
- **"Stake" removed from this item's title** (D-A6): no ADR proposes a stake mechanism, and naming one here implied planned work that does not exist. It needs its own ADR if wanted.
- **Before coding:** ADRs 0030 and 0033 each add a consensus sibling field, so each needs its **test vector first** (`spec/vectors/consensus_aggregate.json`, `consensus_verify.json`).
- **Completed:**

### [x] P2-10 — Universal fragmentation
- **Evidence:** `wire_cell::fragment_message` exists but is used only for B′ close messages (feature-gated).
- **Spec:** architecture §8.5, `spec/wire.md` §6.
- **Completed:** 2026-09-26 — `wire_cell::FragmentReassembler`: §6 bounds (16 cells/frag_id, 64 sets, 5 s), silent discard of inconsistent sets, per-sender frag_id scope. B′ CLOSE and CONSENSUS_RESP moved onto it (old code deleted). 7 unit tests + B′ suite. Commit 6960fff.

### [ ] P2-11 — SLH-DSA-128s offline root key
- **Evidence:** no SLH-DSA anywhere in `src`.
- **Spec:** architecture §2.2, §5.2.
- **Completed:**

### [?] P2-12 — Link handshake with credential
- **Evidence:** no V3 link handshake; `spec/handshake.md` §10 says it is not frozen. Blind-RSA credentials were retired (ADR 0015) in favour of B′.
- **Depends on:** D-P4 (is B′ shipping?) and an ADR for the link handshake.
- **Completed:**

### [x] P2-13 — Containment that survives client process death
- **Evidence:** regression anchor EDS-007-T01 (open). The kill switch is installed and removed by the running daemon, so if the process dies (crash, `kill -9`) traffic can leave outside the tunnel.
- **Done when:** platform-level enforcement (e.g. nftables/pf/WFP rules installed with a lifetime independent of the process, removed only by an explicit disconnect) is in place, and a multi-process test kills the daemon mid-transfer and shows nothing leaves the physical interface.
- **Completed:** 2026-09-28 — ADR 0041. `src/client_runtime/containment.rs`: a dedicated `inet zero_containment` nftables table, `policy drop` on output, allowing only loopback, the TUN interface and the **Guard** endpoints. Installed at connect, removed only by an explicit disconnect, left standing across a crash — the filter is kernel state, so surviving process death is structural rather than cleanup logic. `is_active()` asks the kernel; there is no marker file to go stale in the direction that matters.
- **What the evidence was worth checking twice.** The first version of the leak probe was vacuous: in a bare network namespace every address is already unroutable, so it "passed" without any filter installed. The test now builds a routable egress path, requires a **control** probe to succeed before containment exists, then requires the same send to fail with **EPERM specifically** after the installing process is `kill -9`ed, and to succeed again after `remove()`. It runs inside `unshare -n` because a default-drop policy applied to the host namespace would cut its networking.
- **Found and fixed alongside:** (a) the previous Linux "kill switch" installed **no filtering rule at all** — it copied the default route to `/tmp` and printed `[killswitch] enabled` — and was only reachable from a Windows-gated branch, so on Linux it never ran; (b) the client kept a **bypass route for the Exit IP**, left from the classical `connect_exit()`/ZERO_PROXY path deleted in P3-4/P3-5, which was a standing hole for traffic addressed to the Exit to leave outside the tunnel.
- **Policy, recorded in ADR 0041 §3:** failure to install refuses the connection (`containment = true` by default). Connecting while reporting protection that is not installed is worse than refusing. The opt-out is explicit and prints an ERROR line every time; macOS (pf) and Windows (WFP) are not implemented and return `Unsupported`, so they need the flag until they are.
- **Tests:** 6 unit (policy, without root: default-drop preserved on an empty peer list, IPv6 uses `ip6 daddr`, interface names that could break out of the ruleset refused, idempotent re-install) + 1 behavioural process-death test. EDS-007-T01 re-pointed (it grepped for names the implementation does not use; adding them would have been gaming it) and added to CI's must-pass anchors.

### [x] P2-14 — Slot-scheduled emission (EDS-006-T02)
- **Evidence:** regression anchor EDS-006-T02 (open). P2-4 link padding tops the link up to ≥50 cells/s, but real cells are still sent on arrival rather than only in scheduled slots, so bursts above the rate are visible.
- **Done when:** outbound V3 cells go through an emission scheduler that sends exactly one cell per slot at the current rate-ladder step (real if queued, else padding), with step changes held ≥60 s; latency and throughput measured before switching it on by default.
- **Completed:** 2026-09-28 — ADR 0042. A packet arriving from the TUN device is now enqueued and nothing else; `spawn_emission_scheduler` (the former `spawn_link_padding`) is the only thing that transmits. `src/v3/emission.rs` holds the bounded per-circuit `EmissionQueue`; `CircuitCore::v3_emit_slots` fills each owed slot with the oldest queued packet if there is one and a PADDING cell if there is not; `LinkShaper::next_slot` makes that choice and keeps the link-aggregate counts.
- **This was mostly wiring, not invention.** `LinkShaper` already implemented §12.3 rules 2 and 4 — the real→loop→padding priority and the 60 s minimum hold on a ladder-step change — but the daemon used only `RateLadderStep` and `LoopScheduler` from that module, which is the narrower sense in which the 2026-09-27 audit called P5-7 wired. `LinkShaper` itself is now live. What was added is the queue, the arrival-side change, and the accounting that joins them.
- **The queue holds IP packets, not built cells,** because a V3 cell's epoch and sequence are drawn when it is built: building at enqueue time would let a PADDING cell overtake a queued packet's sequence number. Building at emission time makes emission order and wire order the same. Bounded at 64 packets (~1.3 s at step 0) with a tail drop — a head drop would reorder a TCP flow — and deliberately **no fallback send** when full, since a direct transmit is exactly the arrival-to-emission edge being removed.
- **Default off, on purpose** (`emission_scheduler = false`, `ZERO_EMISSION_SCHEDULER=1`; step via `emission_step` / `ZERO_EMISSION_STEP=0..3`). Step 0's 50 cells/s is ~0.5 Mbit/s, so the done-when's "latency and throughput measured before switching it on by default" is not yet satisfied and the flip is not claimed. Off does **not** mean unprotected: the scheduler still runs, the link still holds the ladder's constant rate, and idle slots are still padded — the only difference is that a real packet leaves on arrival rather than on its slot, i.e. exactly P2-4.
- **Tests:** 5 unit on `EmissionQueue` (order, bound, tail drop, refill, zero-capacity clamp), 2 on `LinkShaper::next_slot` (rule 2's priority; the decision path and the byte path account identically), 9 in `tests/phase6_emission_scheduler_tests.rs` driving the queue + `padding_shortfall` + shaper exactly as `v3_emit_slots` does — every owed slot carries something, the cell count is identical busy vs idle (rules 1/4), padding substitutes and never adds (rule 5), a long stall is forgiven rather than burst out, a flood is bounded and counted, and the step cannot move inside 60 s. Plus `test_real_traffic_over_slot_scheduled_emission` in the multiprocess suite: a real client with the scheduler on at step 0 carries real forward and return traffic over the real 4-hop circuit, and prints the round-trip latency under pacing.
- **Known gap, said out loud rather than found later (ADR 0042 §4):** B′'s forward-cell observation hangs off the TUN arrival path, which the scheduler bypasses, so with both enabled B′ would silently stop counting. Neither is on by default (B′ also needs `payments_bprime` + `ZERO_BPRIME_DEV_TEST`), and the daemon prints a `[security] ERROR` when it sees both. Moving that observation onto `v3_emit_slots` is a precondition for the default flip, alongside the measurement.
- **EDS-006-T02 closed and re-pointed** (it grepped only for the existence of the name; it now also asserts arrival hands packets to the queue and that the scheduler drains it). **`OPEN_DEFECTS` is now empty** — every anchored defect is fixed, and `anchor_open_defects_match_register` fails the build for any that comes back. All 12 anchors are in CI's must-pass set.

---

## P3 — require_v3 flip and legacy retirement

Order matters. Do not delete a layer until everything that depends on it is gone.

### [x] P3-1 — Merge PR #23 (flip `require_v3` default to true)
- **Evidence:** PR #23 changes `src/config.rs` defaults, updates two tests, adds ADR 0037. Open, no CI run (CI only runs on `main` pushes).
- **Done when:** merged with CI green; explicit `require_v3 = false` still works.
- **Depends on:** D-P1, ideally P0-1.
- **Completed:** 2026-09-26 — PR #23 (ADR 0037) cherry-picked as 57352c2 with ZERO_REQUIRE_V3 parsed as a 1/0 switch and a [security] WARNING on opt-out. Found and fixed on the way: relay EXTEND blocked the relay loop and dropped other traffic (remote DoS, L3 EXTEND timeouts) — 0c804d4.

### [x] P3-2 — Decide whether `require_v3 = false` is removed entirely
- **Depends on:** D-P1, D-P3, P3-1.
- **Completed:** 2026-09-27 — decided (D-P1, HS now on V3): `require_v3 = false` removed. config forces require_v3=true; ZERO_REQUIRE_V3=0 and `require_v3=false` no longer disable V3. Commit 2407613.

### [x] P3-3 — Relay-side switch to refuse classical traffic
- **Evidence:** `node_loop.rs` handles `MSG_HANDSHAKE` (0x01, X25519-only), `MSG_HANDSHAKE_WITH_CID` (0x04), `MSG_HANDSHAKE_PQ` (0x30), `MSG_HANDSHAKE_PQ_AUTH` (0x31), `MSG_CELL`, `MSG_RELAY`, `MSG_SPHINX`, `MSG_SPHINX_REPLY` with no opt-out.
- **Done when:** a relay config option makes the relay drop all classical message types; default decided by D-P3.
- **Depends on:** D-P3; hidden services still need classical until P4 is done.
- **Completed:** 2026-09-27 — relay is now unconditionally V3-only: the classical dispatch block (all MSG_HANDSHAKE*/MSG_CELL/MSG_RELAY/MSG_SPHINX*) and the ZERO_PROXY exit listener are deleted; the accept_classical switch is gone. Commit be3db30.

### [x] P3-4 — Retire the direct-to-exit TCP path (`tun_stack.rs`)
- **Evidence:** with `require_v3=false`, TCP goes to `tun_stack` which opens a direct `TcpStream` to the exit, bypassing Guard and Mixes (`daemon.rs:2992`, `tun_stack.rs:373`).
- **Depends on:** P3-2.
- **Completed:** 2026-09-27 — the TUN splitter no longer feeds tun_stack; TCP joins ICMP/UDP on the V3 forward path. `src/legacy/tun_stack.rs` (the task and `connect_exit`) is deleted, so the direct-to-exit shortcut is absent from the binary, not merely unreachable. Commits 2407613, 574aa32.

### [x] P3-5 — Retire the SOCKS5 legacy direct path
- **Evidence:** `socks5.rs:369` onward: direct `ZERO_PROXY` TCP to exit when not in V3 mode.
- **Depends on:** P3-2.
- **Completed:** 2026-09-27 — socks5 `.zero` classical path removed (P4-6); `start_socks5_proxy`/`handle_socks5` now take a non-`Option` `Socks5V3Context` and the classical `TcpStream::connect(exit_addr)` + `ZERO_PROXY` fallback is deleted. Every SOCKS5 CONNECT goes through the real V3 onion path. Commits earlier, 2407613, 574aa32.

### [x] P3-6 — Retire classical circuit builders and related daemon tasks
- **Evidence:** `build_one_circuit` (`daemon.rs:4471`, also makes non-telescoped per-hop V3 CREATEs), `build_one_circuit_tls` (`:5211`), classical rotation (`:3856`), `spawn_session_key_rotation`/`rekey_circuit_sessions`, classical health ping (`:767-830`), Sphinx cover traffic (`:3280`), `localhost_fallback` use, `store_relay_reply_key`, `verify_pq_auth_confirm`, `pq_auth_derive_circuit_key`.
- **Depends on:** P3-2.
- **Completed:** 2026-09-27 — classical client circuit builders (build_one_circuit, build_one_circuit_tls, rekey/rotation, classical health ping, Sphinx cover, sphinx_reply_keys path) all removed; dispatch is unconditional build_one_circuit_v3. Commits 2407613, 7b12e65.

### [x] P3-7 — Retire `sphinx.rs`
- **Evidence:** used by the classical L3 path, relay `MSG_SPHINX` handling and the `zero sphinx` demo. Hidden services no longer depend on it (ADR 0036, `hs_crypto.rs`).
- **Depends on:** P3-3, P3-6, D-P2.
- **Completed:** 2026-09-27 — src/legacy/sphinx.rs deleted; all daemon/forwarder/ops/relay Sphinx references removed. Commit 7b12e65.

### [x] P3-8 — Retire the CLI legacy modules
- **Evidence:** `vpn.rs` (`zero vpn`, X25519-only `MSG_HANDSHAKE`), `client.rs` (`zero client`/`demo`/`sphinx`, `MSG_HANDSHAKE_WITH_CID`), `onion_build.rs`. `main.rs:802-851`.
- **Depends on:** D-P2, and `vpn::localhost_fallback`/`build_onion_pub` removed from the daemon (P3-6).
- **Completed:** 2026-09-27 — legacy CLI (`zero vpn/client/demo/sphinx`) arms + run_demo removed; src/legacy/{vpn,client,onion_build}.rs deleted. Commit 7b12e65.

### [x] P3-9 — Retire `pq_kdf.rs`
- **Evidence:** only caller is the classical 0x31 path (`daemon.rs:6035`).
- **Depends on:** P3-6.
- **Completed:** 2026-09-27 — src/legacy/pq_kdf.rs deleted (only the classical 0x31 path used it). Commit 7b12e65.

### [x] P3-10 — Split shared files, then remove classical parts
- **Evidence:**
  - `crypto.rs`: keep PQ/signature primitives (used by V3 and DirAuth); remove `SessionKeys`, `onion_encrypt/decrypt`, `client_session`/`server_session`, `hybrid_derive_keys`, `encrypt_cell_with_nonce`, `decrypt_cell`, `RatchetState` once HS (P4) and classical builders are gone.
  - `packet.rs`: keep DHT/gossip constants, move them out; remove `MSG_*` classical framing, `Cell`, `RelayCell`, `RelayPayload` after P4.
  - `reply.rs`: keep `forward()`; remove `send_reply()`.
  - `forwarder.rs`: remove classical `forward_packet` (`MSG_SPHINX_REPLY`).
  - `daemon.rs`: remove the "transitional" `crypto::SessionKeys` filled in V3 builders (`:4589`, `:5023`, `:5163`) and `sphinx_reply_keys`.
- **Depends on:** P3-6, P4-6.
- **Completed:** 2026-09-27 (574aa32) —
  - `crypto.rs`: `SessionKeys`, `client_session`/`server_session`, `onion_encrypt`/`onion_decrypt`, `encrypt_cell_with_nonce`/`decrypt_cell`, `derive_keys`, `hybrid_derive_keys`, `derive_confirmation_mac`/`verify_confirmation_mac` and `RatchetState` (+`RATCHET_*`) all deleted. PQ/ML-DSA/Ed25519 primitives and `generate_keypair` (still used for the DHT key) stay.
  - `packet.rs`: every classical `MSG_*` byte (0x01/0x02/0x03/0x04/0x05/0x08/0x30/0x31), the ZeroCert wire lengths, `RelayPayload`, `Cell`, `RelayCell` and `is_classical_message` deleted. `MSG_PUNCH`/`MSG_KEEPALIVE`/`MSG_GOSSIP`/`MSG_DHT`, `RELAY_COVER`/`RELAY_LOOP`, `pad_to_cell`/`unpad_cell`, the cover/loop builders and `HsMessage` stay.
  - `reply.rs`: `send_reply()` deleted; `forward()` (the mix queue) stays.
  - `circuit.rs`: `CircuitState` (classical per-circuit `SessionKeys`) and `ReplyRoute` (Sphinx reverse route) deleted, plus the write-only `V3RelaySession::created_at`.
  - `node_loop.rs`: the write-only `pending`/`pending_order`/`pending_cid` half-handshake tables and the "transitional `SessionKeys`" copy of the V3 keys, the dead `fwd_reply` channel and its drain loop, the classical ZeroCert (0x31) load and `proxy_bind_addr` deleted.
  - `daemon.rs`: the write-only `CircuitCore::sessions`/`sphinx_reply_keys`/`cert_verified_hops`/`stun_external` fields, the classical `MSG_CELL`/`MSG_RELAY` inbound tail, the RELAY_PING/PONG congestion controller, `pad_payload`, the STUN return address, the 0x31 helpers and the DHT/gossip/seed candidate list that used to feed path selection (relay keys now come only from the verified consensus) deleted.
  - `forwarder.rs`: classical `forward_packet` was already gone with P3-7.
  - `identity/cert.rs`: the ZeroCert module itself deleted — no `src/` code referenced it once the 0x31 handshake went.
  - `config.rs`: `relay_accept_classical` (and `ZERO_RELAY_ACCEPT_CLASSICAL`) deleted now that the relay has no classical plane to accept; `require_v3`'s doc comment corrected — it is forced `true` in `load()` and `require_v3 = false` / `ZERO_REQUIRE_V3=0` no longer do anything. New test `require_v3_survives_being_set_false_in_a_config_file` pins that.
  - **ADR 0040 caveat, carried forward:** §7 justifies the RETRY exception by saying it leaks nothing "that a stateless cookie exchange does not already leak for free". True for a listed relay, whose address is in the consensus; **not** true for an unlisted bridge (ADR 0012), where the address's existence is the secret — and worse than the load-gate RETRY, which only answers under load rather than on every probe. No bridge serving path exists today (`bridge` is a descriptor role only), so nothing deployed is affected, but a future bridge MUST NOT expose this branch on a raw port. Recorded in ADR 0040 §4.
  - **Anchor closed:** `EDS-008-T01` (INV-ROUTE-02 / ZP-H-09, "a relay must retain no predecessor-successor association") comes off `OPEN_DEFECTS` — the `sphinx_routes` reverse-route table it named is deleted with the classical plane, and `anchor_eds_008_t01_relay_retains_no_linkage_state` is added to the must-pass list in `scripts/run_integration_tests.sh`.
  - **Regression found and fixed in the same pass:** `guard::is_reachable` still probed with a classical `MSG_HANDSHAKE` (0x01), which a V3-only relay never answers — every live guard would have been reported unreachable, breaking guard selection and §4.3 rotation. Replaced with a V3 liveness probe: a well-formed `CREATE` cell carrying an unsupported `suite_id`, answered with `RETRY` per `spec/handshake.md` §7 relay step 1 ("the `RETRY` tells it only that the relay is reachable at this address"). The relay side of that exchange was not implemented, so it was added — version/suite are checked from the raw payload before any asymmetric work, so the cost is one BLAKE2b-128 and one 1320-byte reply, never an amplifier. No wire-format change and no new ADR: both halves are what §7/§8 already specify. Three new tests in `guard.rs` pin the probe's shape. Recorded as **ADR 0040**, which also documents the one place it departs from §7's own reasoning (see below). Known limitation, documented on `is_reachable` and inherited from §8 rather than introduced here: the cookie has no specified IPv6 source encoding, so an IPv6-only relay stays silent and reads as unreachable — it fails closed (the guard is skipped, never wrongly trusted).

### [x] TLS-LEG — Carry the V3 Guard leg over the real TLS 1.3 transport
- **Evidence:** `build_one_circuit_v3` set `CircuitCore::tls_write: None` unconditionally. Only `build_one_circuit_tls`, deleted in P3-6, had ever populated it, so after that deletion the client never dialled the Guard's TLS listener — while the relay still bound it (`use_real_tls || L3`) and `CircuitCore::send_to_guard`/`recv_v3_backward` still branched on `tls_write`. Live plumbing on both ends with nothing connecting them.
- **Why it is only the Guard leg.** ADR 0028 telescopes the circuit: the Guard is the client's one network peer, so CREATE, every EXTEND and all data cells ride the same link. Choosing TLS therefore changes the transport for the whole circuit and nothing else — the hops, keys and verification are identical either way.
- **`GuardLink` (`src/transports/guard_link.rs`).** A two-variant enum (`Udp { socket, peer }` / `Tls { read, write }`) carrying one cell each way. It normalises the one genuine difference: UDP is datagram-framed but accepts anything, so it filters on the peer address; TLS is a byte stream with no boundaries, so `tls_transport`'s 4-byte length prefix supplies them and the session authenticates the peer. It knows nothing about cell contents — framing, header MAC, CID filtering and the handshake state machine all stay where they were.
- **One handshake, two transports.** `client_handshake_v3_over(&mut GuardLink, ..)` holds the CREATE/CREATED state machine, the RETRY rule and every verification step; the existing `client_handshake_v3(&UdpSocket, hop_addr, ..)` is now a thin wrapper that builds a `GuardLink::Udp` and delegates. Its signature is unchanged, so all ~20 callers (tests, `forwarder.rs`, HS) are untouched. The builder's EXTEND loop drives the same link.
- **Transport is not a downgrade axis.** Both arms run the identical telescoped V3 handshake; there is still exactly one circuit builder. `build_one_circuit_v3` remains as the UDP wrapper — hidden services deliberately keep it, because `recv_v3_backward` reads the socket directly and returns `None` on a TLS circuit whose reads the pump owns.
- **No silent transport change on rebuild.** The health monitor's rebuild previously called the UDP builder, so a TLS circuit[0] would have come back as UDP after any health-triggered replacement — the onion layers unaffected, but the transport a censor sees changing mid-session. It now carries the circuit's own transport across. The predicate is bound once as `guard_leg_uses_tls` and shared by the build and the rebuild so the two cannot drift.
- **The client takes the TLS leg only on explicit opt-in (`use_real_tls`), never inferred from its own privacy level.** The first cut used `use_real_tls || level_u8 >= 3`, mirroring the relay's own listener condition. That is wrong, and CI caught it: a client's privacy level says nothing about whether *its guard* is listening on `tls_guard_port`. The relay binds that listener from its own config (`use_real_tls || **its** level == L3`), the two are independent, and nothing in the consensus advertises a relay's TLS port, so the client cannot discover it. In the multiprocess testnet — relays spawned at level 2, the loop-cell test running the client at level 3 — an L3 client dialled a port the L2 relay had never opened and the whole circuit build failed (`test_real_l3_loop_cells_return`). Until a relay advertises TLS in its descriptor this is a both-sides configuration choice, so the client requires the operator to say so. My own pre-push testing missed this: the multiprocess suite is the only one that exercises real client↔relay networking, and I had run only the lib/bin and unprivileged suites.
- **Inbound.** A TLS read half cannot be shared the way a `UdpSocket` can, so each TLS circuit gets one pump task forwarding backward cells into the daemon's existing `tls_in_tx`/`tls_in_rx` channel, which the inbound loop already drained. Nothing is lost in the handover from build to pump: TLS runs over TCP, so cells sent in between wait in the stream.
- **Tests:** an end-to-end round trip in `handshake_runtime.rs` driving a real `GuardTlsListener`, the real `run_tls_udp_bridge`, a real relay UDP socket and a real `connect_tls_guard`, asserting all nine derived keys match the UDP path's — the transport must not touch the key schedule. Plus four `GuardLink` unit tests, including that the UDP variant discards datagrams from any source other than the Guard and consumes rather than restarts the remaining deadline. `GuardTlsListener::local_addr` was added so a test can bind port 0.
- **Completed:** 2026-09-27.

### [x] GUARD-REP — Enforce ADR 0013's guard reputation floor at construction and selection
- **Evidence:** `path_selection::GuardManager::get_or_create_guard_set` and `guard::construct_set` walked candidates applying only `DiversityValidator::check_diversity`, never consulting `ReputationStore`; `PathSelector::select_path` then took `connection_order(now).next()` unconditionally. A node the client had already scored below the blacklist threshold was therefore pinned as Primary purely for coming first in the candidate list, and pinning kept it there — the reputation blacklist had no effect on guards at all. `tests/beta_phase1_tests.rs::m01_reputation_weighted_path_excludes_blacklisted_node` caught it and failed **deterministically** (6/6 clean-HOME runs; the construction loop has no randomness and the test's blacklisted `1.2.3.4:9001` is first in `four_node_list().guards`). It passed on a developer machine only when `~/.zero_protocol` already held a guard set, which is why it went unnoticed locally while CI — always clean — failed its "Integration tests" job on **every commit of this branch including the first** (88f0517), and on `main` before it.
- **Not a new policy decision, so no new ADR.** ADR 0013 already requires both halves: §4 step 1 "select primary active guard H1 satisfying rep >= 25", and §5 lists "Reputation score drops below 25" as an eviction trigger. The eviction half was implemented (`RotationTrigger::LowReputation`, `check_and_rotate`); only the construction/selection half was missing. This is conformance with an existing decision, not a change to one.
- **Fix:** `guard::meets_reputation_floor(rep, address)` states the rule once — `!is_blacklisted && score >= GUARD_REPUTATION_FLOOR` — reusing the same `GUARD_REPUTATION_FLOOR` (25.0) constant `check_and_rotate` already tests against, so the two cannot drift. `construct_set` and `get_or_create_guard_set` take `Option<&ReputationStore>` and filter candidates through it; `PathSelector::select_path` takes the first member of `connection_order` that still meets the floor.
- **Deliberate boundaries.** (a) Selection *skips* a degraded pinned member, it does not evict it — eviction stays `check_and_rotate`'s job, so an attacker who can induce circuit failures cannot churn a client's guard set by this path. (b) `rep = None` and an empty store both admit every candidate: `score()` reports `SCORE_INITIAL` (== the floor) for an unseen node, so a fresh client is unaffected and this is not a bypass. (c) When no pinned member meets the floor, path selection fails closed — ADR 0013 §3 forbids "fallback, heuristic relaxation, or degraded security mode" for an unmet guard constraint, and `pick_candidate_from_pool` already fails closed in the identical all-blacklisted case.
- **Tests:** three in `guard.rs` (never pins a below-floor candidate; `None`/empty store admit everything; the helper agrees with `check_and_rotate`'s floor) and three in `phase5_path_selection_tests.rs` (skips a degraded pinned member for a healthy one without evicting it; fails closed when the whole set is degraded; unaffected without a store). `beta_phase1_tests` now passes 25/25 on a clean HOME, 3/3 runs.
- **Completed:** 2026-09-27.

### [x] P3-11 — Remove classical tests with their code
- **Evidence:** `deep_tests.rs`, `level_tests.rs` and many `tests/release*` files exercise classical paths.
- **Depends on:** the items above as each layer is removed.
- **Completed:** 2026-09-27 — removed the classical Sphinx/pq_kdf/handshake-downgrade/cover-task test files and updated every source-scanning test to the V3-only shape; 4 fixed EDS anchors taken off OPEN_DEFECTS. Commit 7b12e65; finished with P3-10 (574aa32), which removed the last classical test files (handshake_auth_fixes, handshake_auth_tests, handshake_runtime_validation, rekey_auth_tests, tls_circuit_auth_tests, w2_crypto_fix_tests).
- **Audit 2026-09-27 — closed.** Verified no test file exercises the classical plane any more: every remaining mention of `MSG_HANDSHAKE`/`MSG_SPHINX`/`onion_encrypt`/`client_session`/`RelayCell`/`crypto::SessionKeys` under `tests/` is either a comment or a *guard test asserting the term is absent* (`tcp_v3_bypass_remediation_tests`, `regression_anchors`), never a live call. `src/level_tests.rs` survives but is not classical — it tests per-level policy (hop counts, STUN gating); its two stale "Sphinx payloads embed the return address" comments were corrected in this audit, since the gating they explain is now about the Guard NAT mapping.

---

## P4 — Hidden services onto V3

Today HS is a third mechanism on the classical plane: `hs_circuit::build_hs_circuit` uses classical `MSG_HANDSHAKE_PQ` (0x30, no cert) to each hop directly; cells are `packet::RelayCell` over `MSG_CELL`/`MSG_RELAY` with `crypto::onion_encrypt/decrypt`; replies are framed with the `MSG_SPHINX_REPLY` byte and a `hs_crypto` BLAKE2b MAC; relay side is `node_loop` → `hs_relay::handle_relay_payload`. No `require_v3`, no WireCell. Never validated end-to-end live.

### [x] P4-1 — ADR + spec for INTRO (0x0D) and RENDEZVOUS (0x0E) payloads
- **Evidence:** `spec/wire.md` lists the type numbers but defines no payloads.
- **Depends on:** D-A1.
- **Completed:** 2026-09-26 — ADR 0039 settles D-A1: HS control rides V3 DATA cells with FLAG_INTRO/FLAG_RENDEZVOUS exit-layer flags (0x0D/0x0E registered, unsent); RP splices two V3 circuits. spec/wire.md §5.11-5.12, spec/vectors/hs_control.json (hand-verified), src/hs/hs_control.rs codec with 5 vector tests. Commit 000b9d4.

### [x] P4-2 — Build intro and rendezvous circuits with the telescoping V3 builder
- **Depends on:** P4-1, P0-4.
- **Completed:** 2026-09-27 — Done: telescoped intro/rendezvous V3 circuits built live via select_hs_path_to + build_one_circuit_v3 and driven by hs_v3_conn; proven in tests/hs_v3_live_test.rs. Commit 7f39a6d.

### [x] P4-3 — Relay-side splice of two V3 circuits at the rendezvous point
- **Depends on:** P4-1.
- **Completed:** 2026-09-26 — Relay-side HS terminal-hop control + rendezvous splice (`src/hs/hs_relay_v3.rs`, ADR 0039 §3-5) wired into node_loop; INTRODUCE gains service_pubkey demux; DESTROY/eviction unsplice + tear down the peer. 9 unit tests incl. real-crypto splice round trip (RP never sees plaintext); mp suite green.

### [x] P4-4 — Replace HS reply MAC and classical sessions with V3 backward layers + e2e AEAD
- **Depends on:** P4-2, P4-3.
- **Completed:** 2026-09-27 — Done: V3 backward layers + e2e AEAD replace the classical HS reply path, live over the rendezvous splice (hs_v3_conn + relay splice); tests/hs_v3_live_test.rs. Remaining classical hs_listener/hs_relay removal is P4-6. Commit 7f39a6d.

### [~] P4-5 — Wire intro-point proof-of-work and v3 addressing (`hs_v3.rs`)
- **Evidence:** `hs_v3.rs` has no callers.
- **Spec:** architecture §13.1, §13.5.
- **2026-09-30 — the v3 addressing half is done** (P5-3, ADR 0045, vector `spec/vectors/hs_address_v3.json`). `HsIdentity` gained the ML-DSA-65 key the address commits to, `onion_address()` is now the self-authenticating v3 form, and the 80-bit `zero-hs-v1-addr` it replaced is deleted.
- **2026-10-01 — `.zero` resolution is now self-authenticating** (ADR 0047). `node_ads::resolve_hs_address` takes the service key *from the address*, derives the descriptor's DHT location from it, and verifies with `verify_for_address`. SOCKS5's `.zero` handler parses and resolves through it.
- **A trap removed, not a feature migrated.** The old resolver was two-step: `dht_key_for_domain(domain)` → a `ZeroDnsRecord` giving the service key, then the descriptor. Step 1 could not be made safe — a name record is **self-signed**, its `owner_pubkey` is whoever signed it, and nothing binds the string `blog.zero` to any key. Anyone could claim any name, and a later record with a higher version wins. A client following that pointer would fetch the attacker's descriptor, verify it successfully (it really is the attacker's, correctly signed) and connect. Every signature check passes; the first link is unauthenticated and that is enough. Both halves (`publish_hs_name_record`, `lookup_descriptor`) were **dead code with no callers**, so this deletes a trap before anything fell into it.
- **A v3 address resolves; nothing else does.** `blog.zero` is refused with a reason. That looks like a missing feature and is the opposite: there is nothing to check such a name against, so resolving it means trusting the directory for identity — the exact trust ADRs 0045/0046 removed. Short names need a naming system with its own authority story; inventing one implicitly inside a resolver is how the deleted step came to exist.
- **Being at the right DHT key is not evidence.** A location is public and anyone can write near it; a test plants a valid descriptor belonging to another service at the victim's key and confirms the address binding still refuses it.
- **Tests:** 7 in `tests/phase8_hs_address_resolution_tests.rs` — the descriptor location is derivable from the address alone; a service's own descriptor satisfies its own address; an attacker's internally-valid descriptor is refused for a victim's address; a descriptor planted at the right key is still refused; a pre-v4 descriptor is refused on the version floor; the name-record path is gone from the source; and SOCKS5 parses as a v3 address (with `blog.zero` / `directory.zero` confirmed unparseable).
- **2026-10-01 — the duplex rendezvous relay is wired** (ADR 0048). `.zero` CONNECT now opens a real bidirectional tunnel: SOCKS5 resolves the address, establishes a rendezvous, sends the SOCKS success reply, and relays the stream over the splice. Protocols needing both directions open — TLS above all — work over a hidden service.
- **A security bug found on the way in, and fixed first.** The service sealed its reply under the **client's** message nonce (`encrypt_sc(&k_sc, n, ...)` with `n` straight off the wire). `n` is attacker-chosen, so a client sending two frames with the same `n` made the service produce two messages under `(k_sc, n)` — XChaCha20-Poly1305 under a repeated nonce leaks the XOR of the plaintexts and allows Poly1305 key recovery. A direct breach of "never reuse a `(key, nonce)` pair", reachable by any client that could complete a rendezvous. There was also no replay protection: any `n` was accepted, so an old frame spliced back in decrypted and was acted on.
- **`hs_client::StreamCounters`** holds a send counter never derived from the peer and a receive side that accepts only strictly-increasing nonces. Strictly increasing rather than contiguous: a repeat is a replay and a lower value a reorder, both indistinguishable from an attacker, while gaps are legitimate because cells get lost. Exhaustion returns `None` instead of wrapping.
- **Two bugs of my own, caught by the tests rather than shipped.** (a) The exhaustion path had an off-by-one that burned the last usable nonce — `checked_add` failed before the value was returned — found by the test that drives the counter to the edge, which is why that test constructs a counter *at* the limit instead of asserting something vacuous. (b) The first SOCKS5 retry loop moved the stream into the connect call inside the `for`; it compiled only because both match arms returned, so the "try each introduction point" comment described a loop that could never iterate. Now only the *rendezvous* is retried — it does not touch the socket — and the relay runs once.
- **The rendezvous point is random and never the introduction point.** Deterministic choice would send every client of a consensus to one relay, concentrating load and visibility; one relay on both legs would see both halves of the meeting.
- **Tests:** 11 in `tests/phase8_hs_stream_nonce_tests.rs` — send nonces strictly increasing from 1; inbound traffic never moves the send counter; repeats and reorders rejected; gaps allowed; exhaustion permanent; a message opens only under its own key *and* nonce; the two directions' keys differ so both may count from 1; a full-size sealed chunk fits a control-cell body; empty messages round-trip; tampering fails.
- **Still open — and deliberately not fudged:**
  - ~~The service side still echoes.~~ **Done the same day** (ADR 0048 §5): `serve` takes a required `--local-port` and relays the splice to `127.0.0.1:<port>`, keys swapped. The echo is deleted, not flagged off — it was a test fixture living in protocol code, and it was where the nonce-reuse bug lived. It now runs in `tests/hs_v3_live_test.rs` as a real local TCP server, which is the stronger test: the bytes the client receives are produced by something the hidden service relayed *to*. A local service that will not accept gets the rendezvous dropped with a log line, because holding a circuit open to nothing tells a client the service is there when it is not.
  - **A failure worth recording, because it looked like a protocol bug.** The first relayed run hung: downlink received, decrypted and wrote to the local socket; uplink never fired. The cause was the *test* — `#[tokio::test]` is a current-thread runtime and the test drives `hs-connect` with a blocking `Command::output()`, so the echo server sharing that runtime stopped accepting the moment the test blocked. The service was relaying faithfully into a socket nobody read. The fixture now runs on its own thread with its own runtime.
  - **Intro-point PoW is blocked on a frozen-spec amendment, not on wiring.** `spec/wire.md` §5.11 is FROZEN: INTRODUCE is `service_pubkey(32) ‖ u16(len) ‖ introduce_payload`, and the payload is explicitly *opaque to the introduction point*. There is nowhere to put a nonce the intro point is allowed to read. Wiring `IntroPointPow` means amending a frozen wire section with its own ADR and a `hs_control.json` vector update — a protocol change to be decided as one.
  - `VanguardManager` remains unwired.
- **Completed:** partial — v3 addressing, self-authenticating resolution and the duplex relay at **both** ends done; PoW (needs a FROZEN-spec amendment) and vanguards remain.

### [x] P4-8 — Hidden-service descriptors are dual-signed and bound to the address
- **Evidence:** found while doing P5-3 (2026-09-30). `HiddenServiceDescriptor` was Ed25519-only, like every version before it. Every other signed object in V3 — DirAuth votes, consensus documents, relay descriptors, bridge descriptors — is dual ML-DSA-65 + Ed25519.
- **Why it mattered:** ADR 0045 made the address commit to an ML-DSA-65 key, and said plainly at the time that nothing signed with it. An adversary who breaks Ed25519 could not forge the *address* but could forge the *descriptor*, and the descriptor is what tells a client which introduction points to use — winning the descriptor is winning the connection.
- **Descriptor v4 (ADR 0046, vector `spec/vectors/hs_descriptor_v4.json`).** v3's body plus `ml_dsa_65_pk(1952)`, then `ed25519_sig(64) ‖ ml_dsa_65_sig(3309)`. The format was already versioned and extended twice the same way, so v4 is the idiomatic step rather than a new object.
- **The post-quantum key sits INSIDE the signed body, which is the load-bearing detail.** Both signatures cover it, so the two cross-bind: an adversary who can forge Ed25519 cannot swap the ML-DSA-65 key for one it holds, and vice versa for `service_pubkey`. A test re-signs the post-quantum half after substituting the key and confirms the descriptor still fails, because Ed25519 covers the field too. Appending the key after the signatures would have left it unauthenticated and made the whole thing decorative.
- **Both signatures must verify; there is no accept-on-one path.** "One of the two held" is exactly the state an adversary who has broken a single primitive wants a verifier to accept.
- **The downgrade that mattered, and is now closed:** a client that knows the address refuses v1–v3 for that service. Verifying a descriptor's own signatures proves self-consistency, not version. Accept a v3 for a service whose address commits to a post-quantum key and an adversary who broke Ed25519 just publishes v3 — the post-quantum key would protect nothing. `verify_for_address` enforces the version floor first and logs the refusal.
- **`verify_for_address` is the client entry point, not `verify`.** `verify` answers "signed by the keys it names"; only the address answers "are those the right service's keys". A test confirms a perfectly valid descriptor belonging to a *different* service is refused — which `verify` alone accepts, correctly, because that is not the question it is asked.
- **DHT key unchanged** (`BLAKE2b-256("zero-hs-v1-desc" ‖ service_pubkey)`), so v4 replaces v3 in place and the sequence counter keeps ordering them.
- **Size:** ~5.4 KiB against ~250 B. The DHT read buffer is 65536 B so it fits one datagram; it IP-fragments on a 1500-byte path, which the DHT already tolerates for ML-KEM-bearing descriptors. That is what a post-quantum signature costs.
- **Tests:** 12 in `tests/phase8_hs_descriptor_v4_tests.rs` — the signed body matches the vector's layout byte for byte (including that it *ends* with the ML-DSA key, i.e. the key is inside the signed region) and hashes to the vector's digest; the DHT key matches and is unversioned; round trip and verify; either signature corrupted rejects; a missing PQ key or signature rejects; substituting the PQ key breaks both signatures even after re-signing the PQ half; a descriptor verifies against its own address; a valid descriptor for a *different* service is refused; a v3 descriptor is refused for an address-bearing service; truncation does not decode as something shorter; and the publishing path really seals v4.
- **Not done, deliberately:** v1–v3 still verify on their own terms — they are refused only on the address-bound path, because removing them breaks `from_bytes` for stored descriptors and is a separate cleanup once nothing publishes them. `ZeroDnsRecord` stays Ed25519-only: it carries generic `.zero` DNS records, and a `HIDDENSERVICE` record now points at a dual-signed descriptor, so the trust decision moved to the descriptor; putting 5 KiB of post-quantum signature on every DNS record is a different trade-off needing its own decision.
- **Completed:** 2026-09-30 — ADR 0046.

### [x] P4-6 — Remove HS dependence on `crypto.rs` classical family and `packet::RelayCell`
- **Depends on:** P4-4.
- **Completed:** 2026-09-27 — Classical HS client/service transport removed: deleted hs_listener/intro_circuit/rendezvous_circuit (used crypto::onion_*/client_session/RelayCell); socks5 .zero and daemon service start/stop/list refuse with a pointer to the V3 CLI; dropped DaemonState hidden_services/intro_managers; 18 classical HS integration tests removed. Relay-side hs_relay/hs_circuit/hs_crypto went with the classical data plane (P3-6/P3-7). Commit 5f5ae84.
- **Audit 2026-09-27 — closed.** The relay-side removal this entry was waiting on has happened: `src/hs/{hs_relay,hs_circuit,hs_crypto,intro_circuit,rendezvous_circuit}.rs` are all deleted, and the `crypto.rs` classical family and `packet::RelayCell` they depended on went with P3-10. Nothing under `src/hs/` references either.

### [x] P4-7 — Live end-to-end hidden-service test
- **Depends on:** P4-4.
- **Completed:** 2026-09-27 — Live multi-process test (tests/hs_v3_live_test.rs, in the multiprocess suite): real authorities + 4 relays + real `zero hs-serve`/`hs-connect` processes exchange e2e data (echo:hello-v3-hs) through the rendezvous splice. CircuitCore send_v3_control/recv_v3_backward, directory::select_hs_path_to, src/hs/hs_v3_conn.rs, CLI hs-serve/hs-connect. Commit 7f39a6d.

---

## P5 — Unwired modules: wire or remove

These have zero production callers today. Tests and ADRs still reference several, so each needs a decision (D-P4) before removal.

**Audit 2026-09-27 — four of these seven were resolved by other items and never re-marked.** Re-verified by grepping for callers outside each module's own file.

- [x] **P5-1** `sphinx::self_test` — **removed.** `src/legacy/sphinx.rs` was deleted whole by P3-7. **Completed:** 2026-09-27 (audit) — resolved by 7b12e65.
- [x] **P5-2** `consensus_fetch.rs` — **wired** by P2-7. Callers: `relay/node_loop.rs` (serves CONSENSUS_REQ), `client_runtime/daemon.rs` and `path/directory.rs` (guard fallback). **Completed:** 2026-09-27 (audit) — resolved by 2061e8c.
- [x] **P5-3** `hs_v3.rs` — **wired.** 2026-09-30, ADR 0045, vector `spec/vectors/hs_address_v3.json`.
  - **Why it was unwired turned out to be the finding.** `HsAddressV3` commits to an ML-DSA-65 key. `HsIdentity` had none — Ed25519 and X25519 only. So the module *could not* be called. Hidden services were the one identity in V3 that stayed classical, while DirAuth votes, consensus documents, relay descriptors and bridge descriptors are all dual ML-DSA-65 + Ed25519. In a protocol whose premise is that classical signatures will not hold, an adversary who breaks Ed25519 could mint a hidden-service identity indistinguishable from the real one.
  - **What was replaced, and why it was worse.** `onion_address()` returned `zero-hs-v1-addr`: an 80-bit BLAKE2b truncation of the Ed25519 key, hex-encoded. Deleted, not kept alongside. It committed to 80 bits rather than a 256-bit key plus a 256-bit commitment; it bound nothing post-quantum; and it was **not self-authenticating** — it held a hash, so a client had to be handed the key by the directory and could only check it afterwards. A v3 address carries the Ed25519 key in full, so a descriptor is verified against a key the client already holds.
  - **Vector first, hand-verified.** The all-zero case's 80-byte preimage hashes under BLAKE2b-256 to `2cddc767…`, first two bytes `2cdd`; decoding the published address string back to 67 bytes independently recovers the same checksum. Written before the implementation, as the rules require.
  - **The checksum is BLAKE2b-256, not SHA-256.** The code used SHA-256 while its own module doc said BLAKE2b. Every other digest here is BLAKE2b, and the type had no callers, so the code was the error and there was no compatibility cost to fixing it.
  - **ML-DSA-65 seed generated independently, never derived from the Ed25519 seed.** Deriving it would have kept addresses stable across the upgrade, and would have made the post-quantum key's secrecy contingent on classical key material — the dependency it exists to remove.
  - **A stored v1 identity is upgraded, not replaced:** it keeps its Ed25519 and X25519 keys and gains an ML-DSA-65 seed. The address changes and is logged loudly with the new value. My first draft regenerated the whole identity, which throws away the service's Ed25519 key — a far worse outcome than an address change, done silently.
  - **Found on the way: the identity file was not protected at rest.** The doc comment claimed "DPAPI/Argon2id wrapped"; the code wrote raw bytes under the umask. Now `key_protect`-wrapped and 0600, matching the node TLS key. Unprotected files are read and rewritten protected; a protected file that will not decrypt is fatal rather than regenerated, because quietly minting a new identity is how a service loses its name.
  - **No wire impact.** INTRO/RENDEZVOUS (`spec/wire.md` §5.11–5.12, FROZEN) carry `service_pubkey(32)` in full; the address is a naming artifact. New vector, no change to an existing one, `spec/wire.md` untouched.
  - **Tests:** 11 in `tests/phase8_hs_address_v3_tests.rs` — every vector case encodes and parses back; a one-character change at *any* of the ~104 body positions is rejected; an unknown version is refused before the checksum is consulted; an identity's address commits to both its keys and rejects a substitution of either; the ML-DSA key is real (right length, signs and verifies, differs between identities); and the retired 20-character v1 form is gone.
  - **Still open, and NOT claimed here:** intro-point PoW and vanguards remain unwired (P4-5); `.zero` resolution in SOCKS5 still refuses pending descriptor fetch over V3 (P4-5). Descriptors being Ed25519-only was the third gap, filed as P4-8 and **closed the same day** by ADR 0046 — the address's post-quantum commitment now has a consumer.
  - **Completed:** 2026-09-30 — ADR 0045.
- [~] **P5-4** `transport_selector.rs`, `quic_transport.rs`, `bridge.rs` — **one deleted as unsafe, two kept and still unwired.** **Partial, deliberately.** 2026-09-29, ADR 0044 (amends ADR 0012, Proposed). D-P4 deferred these — "not on the V3 critical path, revisit after P3" — and P3 is now 13/13, so the revisit came due.
  - **`quic_transport.rs` deleted. It was not QUIC.** A plain `UdpSocket` prefixing each cell with three constant bytes (`0x43 0x01 0x30`) for a fixed 1323-byte datagram, while its own doc claimed it was "disguised as HTTP/3 / QUIC traffic". No Initial packet, no TLS inside, no version or connection-ID negotiation, no header protection — and no QUIC library in `Cargo.toml` at all. Every datagram identical in length and starting with the same cleartext magic: a **sharper** fingerprint than the raw UDP it sat above. A user selecting it for censorship resistance would have been made easier to detect in the name of being harder to detect — CLAUDE.md's "fast path that skips a security property", in obfuscation form. Its test, `test_vector_quic_conformance`, round-tripped the framing through itself and conformed to nothing external.
  - **`TransportId::Quic = 0x04` stays reserved** — it is vocabulary shared with ZDIL's transport rankings and the bridge descriptor schema, so removing the variant would ripple into wire formats. `TransportSelector::create_transport` is now **fallible** and refuses it: an id can arrive from a consensus ranking or a bridge descriptor, and quietly substituting a different carrier than the one named would put a client on a transport it did not choose.
  - **`bridge.rs` kept, unwired.** Descriptor schema + offline dual (ML-DSA-65 + Ed25519) verification over RFC 8785 canonical JSON + HMAC partition slicing, reusing the project's real `dual_sign`/`dual_verify`. No serving path, so ADR 0040 §4's oracle hazard is not present in this code — it appears when a bridge *server* is written, and the constraint is restated in ADR 0044 §5.
  - **`transport_selector.rs` kept, unwired**, `FALLBACK_ORDER` now two tiers (RawUdp → Tls13). Falling between tiers is not a CLAUDE.md downgrade: same V3 cells, same crypto, different carrier.
  - **`spec/` touched, which is why there is an ADR:** `spec/vectors/transport_bridge.json` loses its QUIC entry and `TRYING_QUIC` step, with the amendment recorded in the vector's own `_meta`. `spec/wire.md` §11 already puts transport framing out of scope, so no normative text changed.
  - **Tests:** the misnamed conformance test is replaced by three that prove the trap is closed — selecting Quic fails closed rather than substituting, the identifier stays reserved, and every id actually in `FALLBACK_ORDER` is constructible (no rung that always breaks). 12/12 in `phase4_transport_bridge_tests`.
  - **Still open, hence `[~]`:** wiring bridges and the selector is a feature (bridge distribution, a bridge server, real QUIC via a library if wanted), not a cleanup. What this closes is the question P5-4 asked — these were not all dead code to delete, and one was actively dangerous.
  - **Two defaults now disagree, deliberately (ADR 0044 §6):** `FALLBACK_ORDER` is `[RawUdp, Tls13]`; ZDIL's `DEFAULT_TRANSPORT_RANKING` is still `[RawUdp, Quic, Tls13]`. ZDIL validates the shared *vocabulary* (a consensus may legitimately name Quic), the selector validates what it can *construct* and refuses the rest. Both halves asserted in `phase1g_zdil_params_tests`. Costs nothing today (the probe loop breaks out of an unconstructible tier at once) but should be closed by deriving ZDIL's default from the implemented set — a ZDIL change, so it sits with P5-6's remainder.
  - **Flagged, not changed (ADR 0044 §6):** `TransportSelector` persists `~/.zero/transport_state.json`, a durable per-node `last_working_transport` / `last_success_ts` map — a contact history on disk for every node, not just the deliberately-persisted guards. Not a forbidden-fields violation (that list governs logs and telemetry), and nothing reads or writes it in a running client, so there is no live exposure. But it wants a decision — what is stored, for how long, encrypted at rest? — **before** the selector is wired. **Completed:**
- [x] **P5-5** `mtu.rs` — **wired** by P0-3; `crate::mtu::` is called from the daemon's TUN splitter. **Completed:** 2026-09-27 (audit) — resolved by 9c5dbbd.
- [~] **P5-6** `zdil/` (11 files, ~5k LoC) — **consuming end wired and now reachable end to end; producer pipeline still open.** **Partial, deliberately.** 2026-09-29 (consumer), 2026-09-30 (fetch + verify), ADR 0043 and its §6 amendment.
  - **Not a decision.** D-P4 already settled it on 2026-09-26 under owner delegation — "ZDIL — ship and wire (P5)" — so removal was never on the table, and CLAUDE.md's "delete the path you replaced" does not apply (nothing replaced ZDIL). The open question was *which end first*.
  - **Consumer first, on purpose.** `src/zdil/runtime.rs` holds the live `ActiveZdilParameters`; `directory.rs` refreshes them at the single point a consensus becomes verified; `daemon.rs` spends them on the outbound path. That makes the ADR 0024 §3.1 clamp live and tested *before* any real value exists to clamp — and the clamp, not the producer, is what ADR 0026's threat model actually relies on. It also cannot regress anything: with nothing published, the fallback is what ran before ZDIL existed.
  - **A root alone never moves a parameter.** A consensus carries `merkle_knowledge_root` — a commitment — while the state it commits to lives outside the signed document and must be fetched and checked against that root. On seeing a bare root the client keeps the fallback and says so. There is no code path from a bare root to a live parameter, only `adopt_verified_knowledge_state`, which re-clamps regardless of what the caller checked. Tested.
  - **2026-09-30 — the commitment can now be opened (`src/zdil/fetch.rs`, ADR 0043 §6).** Given a root and period from an already-verified consensus, it fetches the snapshot, runs `KnowledgeSnapshotVerifier::verify_snapshot_raw` (schema, protocol version, epoch alignment with the consensus period, anti-rollback and jump limits, exact Merkle-root match) and calls `adopt_verified_knowledge_state` only on `Ok`. Wired into `DirectoryClient::fetch_nodes` *after* the consensus verifies, behind `zdil_knowledge_sync` / `ZERO_ZDIL_KNOWLEDGE_SYNC`, default off. Until this landed, `adopt_verified_knowledge_state` had no caller outside tests — so the "no path from a root to a parameter" claim was true only in the trivial sense that there was no path to a parameter at all. It is now true in the intended sense.
  - **The body is read with a ceiling applied as bytes arrive** (512 KiB, chunk by chunk). `Content-Length` is deliberately not consulted — it is a claim by the same party that would be lying — and the hot-path rule against unbounded allocation from network input applies here as much as in a forwarder.
  - **Every failure is a no-op, never a partial adoption.** Unreachable, error status, oversized, unparseable, wrong root, wrong epoch, rollback: each leaves in force exactly what `apply_consensus_knowledge_root` set when the consensus verified.
  - **Finding, recorded in ADR 0043 §6.3 because it contradicts what the earlier entry assumed.** ADR 0024 §3.1's `[25, 75] ms` window is enforced twice, and the outer one is stricter: `MerkleKnowledgeState::validate` *rejects* an out-of-range lambda as malformed, so a DirAuth majority publishing 600 000 ms is refused outright rather than clamped to 75 ms. `from_knowledge_state_safe` then *clamps* whatever reaches it, which matters only for a caller that adopts without the verifier. Both are kept and both are now pinned by tests, so neither can be deleted as redundant.
  - **The Poisson hold is off by default, for latency not safety.** ADR 0024's delay is a mixnet-grade budget: bounded default mean 40 ms against the 0–5 ms uniform jitter it replaces. Real anonymity gain (memoryless spacing breaks correlation that uniform jitter only blurs), ~16x mean per-packet hold. Same treatment as P2-14: `zdil_poisson_mixing` / `ZERO_ZDIL_POISSON_MIXING`, default off, pending measurement. `ZDIL_MIXING_MAX_HOLD` = 250 ms clamps the exponential tail (>3x the largest permitted mean, so only the far tail).
  - **`sample_with_zdil_params` now has a real caller** — that was the specific dead entry point this item named.
  - **Tests:** 5 unit in `zdil::runtime` + 7 in `tests/phase1j_zdil_runtime_wiring_tests.rs` (as before), plus **11 unit in `zdil::fetch`** (adoption on a matching root; refusal on root mismatch, epoch mismatch, rollback, oversize, unparseable bytes; out-of-range lambda refused by the verifier; the clamp still holding for a state that reaches adoption another way; no request made when there is no root; an unreachable directory changing nothing; the fallback being what runs until something verifies) and **5 in `tests/phase1k_zdil_knowledge_fetch_tests.rs`** over real HTTP against a hand-rolled directory that can answer badly (a served snapshot fetched/verified/adopted, an oversized body refused during the read, a 503 changing nothing, a served-but-wrong-root snapshot refused, and the switch being off by default).
  - **Still open, and this is why the item is `[~]` and not `[x]`:**
    - **The producer half** (ADRs 0020–0023): relay telemetry → privacy filter → signed knowledge delta → DirAuth aggregation → root publication. No DirAuth in this tree computes a `merkle_knowledge_root`, so every consensus still carries `None` and the consuming end idles on the fallback in practice. `TelemetryPrivacyPipeline`, `EphemeralRingBuffer`, `KnowledgeDeltaSigner`/`Verifier` and `DirAuthKnowledgeAggregator` are still referenced only within `src/zdil/`.
    - **Tier 2 persistence.** The fetch uses the pure `KnowledgeSnapshotVerifier`, not `KnowledgeStateSynchronizer`, so a verified state lives in memory for the life of the process. `KnowledgeStateSynchronizer` and `MultiTierMemoryStore` remain unwired. A cache, not a correctness property — a restart re-fetches — but it is the next thing to wire, not a thing that is done.
    - **The canary rollout controller** (ADR 0025).
    - `transport_selector.rs`'s ZDIL entry points stay dead because that module is unwired under P5-4.
  - **Open question recorded in ADR 0043 §5:** whether the Poisson hold and P2-14's emission scheduler may both run at once. Each delays an outbound packet and together they compose into a distribution neither ADR analysed. Both default off, so nothing is decided by accident, but it needs an answer before either flips. **Completed:**
- [x] **P5-7** `traffic_shaping.rs` — **wired** by P2-4/P2-5: the daemon uses `RateLadderStep::Step0_50` for the padding slot interval and rate, and `LoopScheduler` for L3 loop cells. **Completed:** 2026-09-27 (audit) — resolved by 5afec0c and 106d4f3. P2-14 then wired `LinkShaper` itself, which was the one substantial type in the module still unreferenced; `sample_with_zdil_params` remains the only dead entry point, and it is P5-6's (zdil) to resolve.

---

## P6 — Documentation corrections

- [x] **P6-1** CLAUDE.md points at `docs/architecture/…`, `docs/decisions/` and `docs/migration/INVENTORY.md`, which do not exist. Real paths are under `document/`. **Completed:** 2026-09-26 — CLAUDE.md source-of-truth paths repointed docs/→document/ (architecture, decisions, INVENTORY).
- [x] **P6-2** Architecture §6 still describes Blind-RSA credentials (retired by ADR 0015) and §16.4–16.5 proof-of-relay/payout (retired by ADR 0017) without a retirement note. **Completed:** 2026-09-26 — architecture §6 (Blind-RSA credentials) and §16.4-16.5 (proof-of-relay/payout) now carry retirement notes (superseded by B′/ADR 0027; RECEIPT 0x0F reserved-unimplemented).
- [x] **P6-3** Architecture §13 intro says HS "a working implementation exists" as if V3; record that HS runs on the classical plane (the ADR 0036 correction covers only the MAC helpers). **Completed:** 2026-09-26 — architecture §13 gained an ADR 0039 note: HS transport moving to V3 DATA cells + rendezvous splice, §13.1-13.5 frozen.
- [x] **P6-4** Regenerate `document/migration/INVENTORY.md` with `scripts/v3_inventory.py` (it still lists `node.rs`, `pq_sphinx.rs`, `mixnet.rs`, `router.rs`). **Completed:** 2026-09-26 — regenerated with scripts/v3_inventory.py: 149 files, stale node.rs/pq_sphinx.rs/mixnet.rs/router.rs gone.
- [x] **P6-5** Fix the stale comment at `src/directory.rs:908-915` (says `GuardSetMember` lacks `ml_kem_768`). **Completed:** commit 8390f11 (select_path_require_v3 doc comment rewritten).
- [x] **P6-6** ADR 0035 status → Accepted (implemented). **Completed:** 2026-09-26 for ADR 0035; ADRs 0029–0033 moved Proposed → Accepted on 2026-10-01 by D-A6 / ADR 0049, each carrying its sequence position and, for 0030, its deferral. ADR 0011 was corrected at the same time: Accepted since 2026-08-14 but never implemented (`first_seen_period` has zero occurrences in `src/`), now marked superseded by ADR 0030 so a status scan no longer implies a shipped property.
- [x] **P6-7** Decide on one documentation root. **Completed:** 2026-09-26 — `document/` is canonical (architecture, `decisions/`, `migration/INVENTORY.md`, spec vectors referenced from there); CLAUDE.md now points there (P6-1). The `docs/migration/` tree is historical completion reports, left in place as an archive — not a second live root.
- [x] **P6-8** `privacy.rs` still has `L1Direct` with `hop_roles` = `[Exit]` and `vpn::localhost_fallback` L1 = 1 hop, while V3 L1 is 2 hops. Align or remove with P3-8. **Completed:** 2026-09-27 (audit) — both halves resolved. `vpn::localhost_fallback` no longer exists (deleted with the legacy CLI in P3-8). `PrivacyLevel::L1Direct` now reports `[Entry, Exit]` and `"Client → Guard → Exit"`, matching `PathProfile::L1LowLatency`'s 2 hops. Scope check first: `hop_roles()`/`describe()` feed only human-readable output and have no runtime path-selection caller, so this was descriptive drift rather than a routing bug — recorded as such rather than overstated. Three tests updated to the corrected shape: `privacy::tests::{level_summary_hop_counts,hop_roles_ordering}` and `level_tests::tests::l1_has_two_hops` (renamed from `l1_has_one_hop`).
  **Verification miss worth recording:** the first attempt at this fix verified with `cargo test --lib privacy::` and pushed. `privacy.rs` is a lib module, but `src/level_tests.rs` is compiled into the **bin** target, so `--lib` never ran the third assertion and CI's Test (Linux) job caught it. Same class of error as the TLS regression earlier in the day — verifying with a narrower scope than the change reaches. For a change to a `PrivacyLevel`-style type consumed across targets, the minimum scope is `cargo test --lib --bins`, both feature sets.

---

## D — Decisions needed

Record the decision, who made it and the date, then tick.

### Product decisions
- [x] **D-P1** Merge PR #23, and later remove `require_v3 = false` entirely? **Decision:** 2026-09-26, under owner delegation: yes — require_v3 defaults to true now (PR #23 / ADR 0037 cherry-picked, 57352c2); `require_v3 = false` stays as an explicit, loudly logged opt-out (`ZERO_REQUIRE_V3=0`) until hidden services run on V3 (P4), then is removed (P3-2).
- [x] **D-P2** Keep or retire `zero vpn`, `zero client`, `zero demo`, `zero sphinx`? **Decision:** 2026-09-26, under owner delegation: retire `zero vpn`, `zero client`, `zero demo`, `zero sphinx` with the classical plane (P3-8); they exercise only classical paths.
- [x] **D-P3** Should relays keep serving classical clients? Is there a known deployed classical client population? **Decision:** 2026-09-26, under owner delegation: relays get an explicit accept-classical switch (1/0). Default stays accept until hidden services are on V3 (P4) — no known deployed classical client population outside HS — then flips to refuse and the classical relay code is removed (P3-3/P3-7).
- [x] **D-P4** Are ZDIL, QUIC/bridges, in-network consensus fetch and B′ payments shipping features? **Decision:** 2026-09-26, under owner delegation: in-network consensus fetch — ship (P2-7, censorship resilience when DirAuths are blocked); ZDIL — ship and wire (P5); B′ payments — keep, feature-gated (`payments_bprime`), not default; QUIC/bridges — keep as-is, not on the V3 critical path, revisit after P3.
- [ ] **D-P5** Keep hidden services classical for now, or block V3-only on migrating them? **Decision:**

### Architecture decisions
- [x] **D-A1** Hidden-service V3 cell payloads (INTRO/RENDEZVOUS). **Decision:** ADR 0039 (2026-09-26, under owner delegation): INTRO/RENDEZVOUS ride V3 DATA cells tagged by redundancy-header flags, not distinct wire types; RP splices two V3 circuits carrying e2e ciphertext. Implemented from P4-2.
- [x] **D-A2** Relay-key provenance for DHT/seed/gossip-discovered nodes vs the consensus-only rule. **Decision:** Under require_v3, relay keys come only from the verified consensus; DHT/gossip/seed are discovery hints only. Implemented in P0-4.
- [x] **D-A3** Guard persistence under `require_v3`. **Decision:** Reuse the persisted guard set, restricted to V3-capable guards in the current consensus with keys refreshed from it. Implemented in P0-5.
- [x] **D-A4** V3 padding / cover / LOOP design that is actually wired. **Decision:** ADR 0038 §4–5 (2026-09-26, under owner delegation): PADDING and LOOP are DATA-identical (0x03) cells recognised by keyed checks; client top-up link padding at step 0 with guard mirrored return padding; L3 loops echoed by the exit; switches ZERO_LINK_PADDING / ZERO_LOOP_CELLS. Implemented in P2-4, P2-5.
- [x] **D-A5** KEY_UPDATE ratchet and V3 circuit rotation details. **Decision:** ADR 0038 §2–3 (2026-09-26, under owner delegation): rekey signalled by the routing-header epoch (no KEY_UPDATE/ACK), 10 s previous-epoch grace, rekey at rekey_interval_s / 2^20 cells / before 2^32; rotation at circuit_max_lifetime_s with fresh handshake then DESTROY. Implemented in P2-2, P2-3.
- [x] **D-A6** ADR 0035 (diversity override) and ADRs 0029–0033 (admission/probation). **Decision:** 2026-10-01, under owner delegation — **ADR 0049**. Two unrelated halves. ADR 0035 was already Accepted/implemented; closing it only needed saying so. ADRs 0029–0033 are all **Accepted**, sequenced: **0029 + 0033 first** (operator identity and its consensus-visible form — the foundation), **0031 next** (N=5 cap, the first real use of the already-wired `validate_candidate` policy closure), **0032 last** (production prober). **0030 (probation) accepted in principle but implementation deferred** until a stated relay-count threshold exists — quarantining every new node on a four-relay testnet has no bite and real cost, and picking that number is a governance call, not an engineering one.
  - **What decided it:** Rule 2 ("operator family mutual exclusion") reads like Sybil resistance and is not. `family` is **self-declared** — it arrives verbatim from the relay's own descriptor (`dirauth/intake.rs:66`) — so an adversary running N relays declares nothing and the rule is vacuous against exactly the party it exists to stop. That is the Tor `MyFamily` weakness, reproduced here. The only working Sybil pressure is Rules 3–5 (subnet/AS/provider), themselves only as strong as a `network_attribution` the testnet does not publish. Without a verifiable operator identity there is no operator-level defence at all, only the appearance of one.
  - **Written into the code, not just the record:** Rule 2 now states what it does and does not guarantee, pinned by two tests — `rule_2_does_not_catch_an_operator_who_declares_no_family` and `rule_2_does_catch_an_operator_who_declares_their_family`. A limitation written only in prose can quietly stop being true.
  - **ADR 0011 corrected:** Accepted since 2026-08-14 with **zero occurrences of `first_seen_period` in `src/`**. Now marked never-implemented and superseded by ADR 0030, so a status scan stops implying a property the protocol does not have.
  - **"Stake" dropped from P2-9:** no ADR in the cluster proposes a stake mechanism — the word appears in none of them. A roadmap item naming an undesigned mechanism reads as planned work. If stake is wanted it needs its own ADR, with care: a stake visible enough to enforce is visible enough to deanonymise an operator.
  - **Implementation note carried forward:** ADRs 0030 and 0033 each add a consensus sibling field, so each needs a **test vector before implementation** (`spec/vectors/consensus_aggregate.json`, `consensus_verify.json`).
- [ ] **D-A7** Reconcile architecture §6/§16 with retired ADRs 0015/0017 and B′. **Decision:**
- [x] **D-A8** Inner MTU: 1220 (spec) vs 1420 (code). **Decision:** 1220 B, per spec.

---

## Reference: audit details

### What V3 is today (runtime path with `require_v3=true`)

```
CLIENT      main.rs "daemon" → daemon::run_daemon → start_vpn (daemon.rs:2004); ZeroConfig::load (config.rs; ZERO_REQUIRE_V3=1 env)
→ DIR/CONS  node list from DHT NodeAds | DirectoryClient::fetch_nodes (dirauth::verify) | seed nodes | gossip (daemon.rs ~2100–2270);
            consensus hash via dirauth::fresh_consensus_hash
→ PATH      directory::select_path_require_v3 (directory.rs:925) → path_selection::PathSelector + DiversityValidator
→ HANDSHAKE build_one_circuit_v3 (daemon.rs:4936): hop0 handshake_runtime::client_handshake_v3 (CREATE);
            hops≥1 handshake_engine::client_initiate → onion_fwd::build_client_extend_payload → EXTEND
            → relay node_loop.rs:1921 (consensus_index finds next hop, relay sends CREATE)
            → EXTENDED → onion_bwd::client_peel_extended_cell → handshake_engine::client_complete
→ WIRE CELL TUN capture → splitter (daemon.rs:2966) → TcpFlowAffinity → onion_fwd::build_client_forward_cell → UDP/TLS to Guard
→ GUARD     node_loop.rs:2303 Data: header MAC → session lookup → SlidingReplayWindow → Adiantum peel → CID remap → reply::forward → mix_local
→ MIX → MIX same code path
→ EXIT      forwarder::forward_packet_v3 (forwarder.rs:932) → real TCP/UDP/ICMP
→ RETURN    send_v3_backward_ip → onion_bwd::build_exit_return_cell_segment → relays apply_relay_backward_layer
            → client daemon.rs:3526: verify MAC → onion_bwd::client_peel_and_open_return_cell → bwd replay → bwd_reassembly → TUN
            (SOCKS5: socks5::handle_connect_v3)
```

### Feature status at baseline

A = implemented, runtime, tested · B = implemented, partially tested · C = partial · D = docs only · E = not implemented · F = superseded · G = unclear

| Feature | Status | Tracker item |
|---|---|---|
| DirAuth consensus (k-of-n, dual-signed) | B | — |
| Client consensus verification | A | — |
| Relay descriptors + authenticated publication | B | — |
| Relay admission + revocation | B | — |
| Probation / stake / measurement | C | P2-9 |
| Transparency / gossip cross-check | C | — |
| KEEPALIVE consensus advertise | B | — |
| CONSENSUS_REQ/RESP | C | P2-7, P5-2 |
| DHT + V3 NodeAds | B | P0-4 |
| V3 path selection | B | P0-4, P0-5 |
| Diversity Rules 1–3 | A | — |
| Diversity Rules 4–5 | C | P2-8 |
| Guard set under V3 | B (bypassed) | P0-5 |
| Hop counts 2/3/4 | A | — |
| Link padding | D/C | P2-4 |
| LOOP | E | P2-5 |
| Mix delay | B | — |
| PQ/classical primitives | A | — |
| SLH-DSA root | E | P2-11 |
| Onion layers | A (in-process **and** wire capture) / B (live) | P1-8 |
| Transcript binding | A | — |
| Telescoping CREATE/EXTEND | B | P1-4 |
| Fail-closed handshake | A | — |
| Credential link handshake | E | P2-12 |
| Blind-RSA credentials | F | P6-2 |
| RETRY cookie | E | P2-6 |
| Replay windows | A | — |
| KEY_UPDATE / ratchet | E | P2-2 |
| V3 circuit rotation | C | P2-3 |
| DATA fwd/return | B | P1-8 |
| DESTROY / PADDING / INTRO / RENDEZVOUS / RECEIPT | E | P2-1, P2-4, P4-1 |
| Fragmentation | C | P2-10 |
| MTU / MSS clamp | C | P0-3 |
| RAW/OBFS/TLS transports | B | — |
| QUIC / selector / bridges | D/C | P5-4 |
| TUN, SOCKS5 V3 bridge, flow affinity | B | P0-2 |
| DoH, kill switch | B | — |
| Health monitor (V3 ICMP) | B | — |
| Hidden services (as V3) | C | P4 |
| HS PoW / v3 addressing | D/C | P4-5 |
| Economics / proof-of-relay | F | P6-2 |
| B′ payments | C | D-P4 |

### Legacy / classical code still present

| Component | Runtime use | V3 dep. | HS dep. | CLI dep. | Tracker |
|---|---|---|---|---|---|
| `sphinx.rs` | Default L3; all relays | No | No | Yes | P3-7 |
| `crypto.rs` classical family | ~~Yes~~ removed | — | — | — | P3-10 done |
| `crypto.rs` PQ/signature wrappers | Yes | Yes | Yes | — | keep |
| `packet.rs` | Constants only (DHT/gossip/NAT/cover) | Constants | — | — | P3-10 done |
| `reply.rs` (`forward` shared, ~~`send_reply`~~ removed) | — | `forward` | via node_loop | — | P3-10 done |
| `mix_local.rs` | Yes | Yes | Yes | — | keep |
| `pq_kdf.rs` | Yes | No | No | No | P3-9 |
| `vpn.rs` | Yes | No | No | Yes | P3-8 |
| `client.rs` | CLI | No | No | Yes | P3-8 |
| `onion_build.rs` | Yes | No | No | Yes | P3-8 |
| ~~`tun_stack.rs`~~ deleted | — | — | — | — | P3-4 done |
| daemon classical builders/tasks | Default | No | No | No | P3-6 |
| ~~SOCKS5 legacy path~~ deleted | — | — | — | — | P3-5 done |
| `node_loop.rs` classical handlers | Always | No | Yes | Yes | P3-3 |
| ~~`forwarder::forward_packet`~~ removed | — | — | — | — | P3-10 done |
| `version2/` (139 docs) | — | — | — | — | P6-7 |

### `require_v3` behaviour at baseline

- **Defined:** `src/config.rs:91`, default `false` (serde default and `Default`). `ZERO_REQUIRE_V3=1|true` can only turn it on.
- **Read by:** only `daemon.rs` (~15 branches). Not read by `main.rs`, `vpn.rs`, `client.rs`, `node_loop.rs` or HS code.
- **`true` guarantees:** V3-capable (1184-byte ML-KEM) hops only, hard failure otherwise; telescoping builder only, every slot must succeed; transcript bound to verified unexpired consensus; all TUN traffic incl. TCP over V3 cells; SOCKS5 via V3 bridge; no Sphinx cover, classical ping or classical 10-minute rotation.
- **`true` does not guarantee:** consensus-sourced hop keys (P0-4); guard pinning (P0-5); padding/rekey/rotation (P2); absence of legacy handshakes (P0-1); anything for HS or relays.
- **`false` allows (default):** classical builders with mixed per-hop classical and non-telescoped V3 CREATEs; Sphinx at L3; classical onion cells at L1/L2; TCP direct to exit bypassing Guard and Mixes; `localhost_fallback`.

### V3 → legacy dependency map

| V3 feature | Legacy component | Reference | Category |
|---|---|---|---|
| Handshake | `crypto.rs` PQ/X25519 wrappers | `handshake_engine.rs` | true dependency (keep) |
| Relay forwarding + mixing | `reply::forward`, `mix_local` | `node_loop.rs` V3 Data arm | shared utility (keep) |
| Circuit struct | ~~`crypto::SessionKeys` "transitional"~~ removed (P3-10) | — | V3 keys only |
| Session rotation | classical rekey | `daemon.rs:4146` | behavioural leak (P0-1) |
| Constants/framing | `packet.rs` | NodeAd, DHT, gossip | split done (P3-10): classical bytes removed |
| Discovery | DHT/seed/gossip keys | `daemon.rs` ~2100–2270 | P0-4 |
| Hidden services | crypto session family, `RelayCell`, `MSG_SPHINX_REPLY`, `hs_crypto` | `hs_circuit.rs`, `hs_relay.rs` | HS dependency (P4) |
| CLI | `sphinx`, `client`, `vpn`, `onion_build` | `main.rs:802-851` | CLI/demo (D-P2) |
| Sphinx packet format | — | not used by V3 or HS | no dependency |

### History notes

- `1be2279` ("replace Sphinx routing with onion encryption") was rejected in merge `2b03d55` (1600 B Sphinx kept) because of compile, zeroization and logging defects; see `docs/migration/PR_MAIN_MERGE_CONFLICT_RESOLUTION_REPORT.md`.
- `7424903` is titled "docs" but adds TCP flow affinity, the same-subnet override and 135 lines of tests.
- `b2860aa` removed `exit_policy.rs`/`observability.rs` and deliberately kept ten ADR-scoped dead-code clusters pending product decisions.
- `e3cc483` removed retired legacy payment code (ADR 0015/0017).
- `437d3d6` moved HS reply-MAC helpers out of `sphinx.rs` into `hs_crypto.rs` (ADR 0036).

### Evidence gaps

- Everything before 2026-08-16 (single-commit import).
- Deployed client/relay population and their `require_v3` settings.
- Live HTTPS/SOCKS after the TCP flow-affinity fix.
- Whether the MTU mismatch caused earlier TCP delivery failures.
- Whether P0-1's direct Mix/Exit handshakes happen on live runs (code-traced only).

---

## Completion log

Add one line per completed item, newest first: `YYYY-MM-DD — ID — short description — commit / PR`.

- 2026-10-01 — D-A6 — Operator-admission cluster accepted and sequenced (ADRs 0029–0033); ADR 0011 corrected as never-implemented; Rule 2's self-declared-family limitation written into the code and pinned by tests; "stake" dropped from P2-9 as undesigned — ADR 0049 — (this commit)
- 2026-10-01 — P4-5 — Service side relays the splice to a real local TCP port; the in-process echo is deleted and moved to the test, where it belongs — ADR 0048 §5 — (this commit)
- 2026-10-01 — P4-5 — Duplex rendezvous relay wired, so `.zero` CONNECT opens a real bidirectional tunnel; fixes an attacker-chosen `(k_sc, nonce)` reuse in the service reply path and adds replay rejection — ADR 0048 — (this commit)
- 2026-10-01 — P4-5 — `.zero` resolution made self-authenticating: the service key comes from the address, the descriptor is verified against it, and the unauthenticatable self-signed name-record lookup is deleted — ADR 0047 — (this commit)
- 2026-09-30 — P4-8 — HS descriptors dual-signed (v4, ML-DSA-65 + Ed25519) with the post-quantum key inside the signed body, and bound to the v3 address so an older Ed25519-only descriptor cannot be substituted — ADR 0046, vector `hs_descriptor_v4.json` — (this commit)
- 2026-09-30 — P5-3 — `hs_v3.rs` wired: hidden services get a post-quantum identity and the self-authenticating v3 address that commits to it; the 80-bit Ed25519-only address is deleted — ADR 0045, vector `hs_address_v3.json` — (this commit)
- 2026-09-30 — P5-6 — ZDIL's knowledge-state fetch and verification wired (`zdil::fetch`), so a consensus commitment can finally be opened and adopted; default off, every failure a no-op — ADR 0043 §6 — (this commit)
- 2026-09-30 — P1-8 — CLAUDE.md's proof test now runs against captured wire bytes (AF_PACKET on `lo`), and SOCKS HTTPS is proven by a real TLS 1.3 session through the circuit; TUN HTTPS and the live Hetzner re-witness stay open — (this commit)
- 2026-09-30 — P1-10 — Link-padding "stall" resolved: the assertion was wrong, not the scheduler. New `zero_v3_forward_cells` guard counter; ON asserts total cell rate, OFF still asserts padding strictly zero — (this commit)
- 2026-09-30 — v3/epoch — Fail closed when a due rekey cannot ratchet: the circuit is marked exhausted and replaced instead of sending on un-ratcheted keys — 141b55b
- 2026-09-29 — P5-4 — "QUIC" transport (a UDP socket wearing a QUIC header byte) deleted; bridges kept designed and unwired — ADR 0044 — 4e050e6
- 2026-09-29 — P5-6 — ZDIL's consuming end wired to the verified consensus; a bare Merkle root never adopts — ADR 0043 — a360654
- 2026-09-29 — P1-9 — Exit file-descriptor exhaustion on SYN retransmit fixed (EMFILE, a remote DoS); 3/6 → 8/8 — 219624c
- 2026-09-27 — TLS Guard leg — V3 builder carries the Guard leg over real TLS 1.3 via `GuardLink`; health rebuild keeps the transport — (this commit)
- 2026-09-27 — guard reputation floor — ADR 0013 §4 step 1 enforced at guard-set construction and guard selection; blacklisted node can no longer be pinned (fixes the branch's long-standing red "Integration tests" job) — (this commit)
- 2026-09-27 — P3-4 / P3-5 / P3-10 / P3-11 — classical crypto, packet framing, reply and cert modules deleted; V3 liveness probe replaces the classical guard probe; EDS-008-T01 closed — 574aa32
- 2026-09-27 — P4-6 — Classical HS client/service transport removed (P4-6 partial; relay side with P3-7) — 5f5ae84
- 2026-09-27 — P4-4 — V3 backward-layer + e2e HS reply path, live (P4-4) — 7f39a6d
- 2026-09-27 — P4-2 — Intro/rendezvous circuits on the telescoping V3 builder, live (P4-2) — 7f39a6d
- 2026-09-27 — P4-7 — Live end-to-end V3 hidden service across processes (P4-7) — 7f39a6d
- 2026-09-26 — P4-4 — V3 backward-layer + e2e HS reply path proven (P4-4 protocol) — e411929
- 2026-09-26 — P4-2 — V3 HS introduce/rendezvous flow proven in process (P4-2 protocol) — e411929
- 2026-09-26 — P1-10 — Link-padding stall root-caused and fixed — 4200bcd
- 2026-09-26 — P4-3 — Rendezvous splice + HS relay control wired (P4-3); P1-10 padding stall fixed — 4200bcd
- 2026-09-26 — D-A1 — Decision recorded: D-A1 = ADR 0039 (HS on V3 DATA cells)
- 2026-09-26 — P4-1 — ADR 0039 + spec §5.11-5.12 + hs_control codec (P4-1) — 000b9d4
- 2026-09-26 — P3-3 — Relay classical-plane switch, unit + multi-process tests — 2ff018c
- 2026-09-26 — P3-1 — require_v3 default flipped; relay EXTEND blocking/drop defect fixed — 57352c2, 0c804d4
- 2026-09-26 — D-P3 — Decision recorded: D-P3 relay classical switch, default accept until P4
- 2026-09-26 — D-P2 — Decision recorded: D-P2 retire legacy CLI modes
- 2026-09-26 — D-P1 — Decision recorded: D-P1 flip default now, remove opt-out after P4
- 2026-09-26 — P2-10 — Universal §6 reassembler, both endpoints migrated — 6960fff
- 2026-09-26 — P2-8 — network_attribution populated (Rules 4/5 real), unit + multi-process tests; padding scheduler fix — 8b5d866
- 2026-09-26 — P2-7 — In-network consensus fetch wired, unit + multi-process tests — 2061e8c
- 2026-09-26 — D-P4 — Decision recorded: D-P4 feature scope
- 2026-09-26 — D-A5 — Decision recorded: rekey/rotation = ADR 0038 §2–3
- 2026-09-26 — D-A4 — Decision recorded: V3 padding/LOOP design = ADR 0038 §4–5
- 2026-09-26 — P1-7 — Regression anchors truthful + egress chokepoint security fix + random exit ports — e97f4e9
- 2026-09-26 — P2-5 — V3 L3 loop cells + ZERO_LOOP_CELLS switch, unit + multi-process tests — 106d4f3
- 2026-09-26 — P2-4 — V3 link padding + ZERO_LINK_PADDING switch, unit + multi-process tests — 5afec0c
- 2026-09-26 — P2-3 — V3 circuit rotation by lifetime, unit + multi-process tests — e0a93f3
- 2026-09-26 — P2-1 — V3 DESTROY teardown, relay + client, unit + multi-process tests — 2ab9e46
- 2026-09-26 — P2-2 — V3 epoch rekey runtime (client + relay), unit + multi-process tests — fe2eee8, cb77538
- 2026-09-26 — P2-6 — RETRY stateless DoS cookie — a9db564
- 2026-09-26 — P1-3 — integration + multi-process tests in CI — 87aa283
- 2026-09-26 — P1-2 — bin unit tests in CI — 87aa283
- 2026-09-26 — P1-6 — remaining pre-existing failures resolved — fee4466
- 2026-09-26 — P1-5 — stale source tests updated; zero-key EXTENDED fallback fixed — dae89db
- 2026-09-26 — P1-4 — multi-process V3 tests pass; same-period refetch bug fixed — 6b610cc
- 2026-09-26 — P1-1 — plain cargo test compiles — fe7cd1c
- 2026-09-26 — P6-5 — stale GuardSetMember comment removed — 8390f11
- 2026-09-26 — D-A3 — guard persistence under V3 decided
- 2026-09-26 — D-A2 — relay-key provenance decided: consensus only
- 2026-09-26 — P0-5 — persisted V3 guard set reused — 8390f11
- 2026-09-26 — P0-4 — V3 relays and keys come only from the verified consensus — 8390f11
- 2026-09-26 — D-A8 — inner MTU decided: 1220 B
- 2026-09-26 — P0-6 — forward-path unwraps removed — 5bb57aa
- 2026-09-26 — P0-3 — inner MTU 1220 enforced on the client — 9c5dbbd
- 2026-09-26 — P0-2 — destination identifiers removed from logs, scan extended — f44970e
- 2026-09-26 — P0-1 — classical rotation never touches V3 circuits — e2738b3
- 2026-09-26 — (setup) — progress.md created from the V3 state audit of `d32e17e`.
