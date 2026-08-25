# Final V3 Production Readiness Audit

**Remote HEAD audited:** `17c435b` (`fix(reputation): classify V3 handshake failures`)
**Nature:** read-only. No source was modified during this audit.

---

## 1. Executive summary

The V3 protocol stack builds cleanly end-to-end: `cargo check --bin zero` passes with 0 errors and `cargo build --bin zero` produces a real 171 MB executable. 163/163 established and new regression tests pass. The require_v3 dispatch, handshake, transcript binding, WireCell forward/backward path, TCP/UDP return path, backward replay protection, health monitoring, and handshake-failure reputation classification are all independently confirmed intact and correctly gated, with zero changes to any cryptographic, transcript, or hidden-service file since the last audited commit.

**One concrete, previously-undocumented no-downgrade gap was found this session**: `start_vpn`'s L3 cover-traffic task (`src/daemon.rs`, inside the block beginning `// Cover traffic task — 1 Sphinx cover packet per second.`) selects a circuit by round-robin index with **no `is_v3_ready()`/`require_v3` gate**, unlike the sibling outbound-forward task and health-monitor ping task in the same function, which both explicitly branch on `is_v3_ready()`. Under `require_v3=true` at privacy level L3, every circuit is guaranteed V3-only (per the C3-5/6/7 dispatch guarantee), so this task will build and send a raw classical `SphinxPacket`/`MSG_SPHINX` packet over a V3-only circuit once per second. This does not downgrade real user traffic (which still flows exclusively through the V3 forward/backward path) and a V3-only relay will simply fail to parse the malformed WireCell and drop it, but it is a genuine, reachable classical-protocol wire emission under `require_v3=true` — precisely the condition Section 3 of this task asked to search for. See §3 and §9 for full detail.

**Verdict: B — READY WITH SPECIFIC BLOCKERS** (one concrete blocker, listed in §9; see §14).

## 2. Actual build evidence

| Command | Result |
|---|---|
| `cargo check --lib` | Clean, 54 warnings |
| `cargo check --bin zero` | **0 errors**, 411 warnings (pre-existing dead-code lints across the bin-only surface, first visible once the bin fully compiles — see prior session's `V3_HANDSHAKE_REPUTATION_POLICY_AND_BUILD_COMPLETION_REPORT.md` §7 for the detailed accounting) |
| `cargo build --bin zero` | **Succeeds.** `target/debug/zero`: ELF 64-bit LSB PIE executable, x86-64, dynamically linked, 171,286,144 bytes, not stripped — a real, runnable binary was produced, not merely a type-checked source tree |

## 3. End-to-end runtime trace

| Stage | File / Function | Caller | Data type | Auth point | Replay point | Fallback |
|---|---|---|---|---|---|---|
| Config | `src/config.rs::ZeroConfig.require_v3` (bool, default `false`) | Loaded at daemon startup; CLI override at `config.rs:189` | `bool` | — | — | Defaults `false` (classical-compatible); operator must opt in |
| Capability | `directory::RemoteNode::is_v3_capable()` | `select_path_require_v3` | predicate over `RemoteNode` (ML-KEM-768 field presence, verified-consensus sourced) | Consensus signature (verified before `RemoteNode` construction, `dirauth`) | — | If no eligible V3 node exists, `select_path_require_v3` returns `Err` — hard failure, no silent fallback |
| Path selection | `directory.rs::select_path_require_v3` (`daemon.rs:854`-adjacent) | `start_vpn` (`daemon.rs:283,363`), `daemon.rs:748` (rebuild loop) | `Vec<HopInfo>` filtered to V3-capable nodes only | — (path selection, not crypto) | — | `Err("require_v3: no eligible V3 path...")`, propagated up, circuit build aborted |
| V3 handshake | `handshake_runtime::client_handshake_v3` (`daemon.rs:3940,4321`) | `build_one_circuit` / `build_one_circuit_v3` | `Result<V3SessionKeys, V3HandshakeError>` (this session's change) | `client_complete` (`handshake_engine.rs`): auth-tag verification against transcript | — (handshake itself, not data-plane replay) | `Err(e)` → `rep.record_handshake_err(&hop_addr_str, e.class)`, hard `return Err(...)`, **no downgrade to legacy handshake** (comment preserved verbatim at `daemon.rs:3977`) |
| Transcript/consensus binding | `transcript::compute_th`, `dirauth::live_consensus_tip()` | `client_handshake_v3` (`consensus_hash` param), `daemon.rs` (source of the hash) | `[u8; 32]` | Consensus hash is read from the verified, process-wide `live_consensus_tip()` singleton, never a wire-supplied value (Runtime-2 invariant, `runtime2_transcript_binding_tests.rs` 10/10) | — | Fail-closed if no verified tip populated yet (Runtime-2) |
| Forward WireCell | `wire_cell::WireCell` (1320 B total, `CELL_TOTAL_LEN`), `onion_fwd::build_client_forward_cell` | Client's forward task in `node_loop.rs`; relay-hop re-encapsulation in `node_loop.rs`'s V3 Data-cell intermediate-hop arm | `WireCell { transport, routing, payload }` | Per-hop `header_mac` (`wire_cell::compute_header_mac`) computed with the hop's derived `k_hdr` | — (forward direction has no replay state; replay is checked on the *receiving* side per hop) | Malformed cells fail `WireCell::parse`/MAC check and are dropped, no error response emitted (fail-closed, no observable signal — CLAUDE.md invariant 7) |
| Guard → Mix1 → Mix2 → Exit | `node_loop.rs` intermediate-hop forwarding arm | Relay's inbound UDP/TLS receive loop | `WireCell` re-wrapped per hop | Each hop verifies its own `header_mac` before forwarding | — | Same fail-closed drop |
| Exit → TCP/UDP/ICMP | `forwarder.rs` (`build_tcp_reply_ip`/`build_udp_reply_ip`, bin-only) | Exit's data-plane handler in `daemon.rs`/`node_loop.rs` | Raw IP packet, reconstructed from onion-decrypted payload | Exit policy check (`forwarder::ExitPolicy`, live, not the deleted `src/exit_policy.rs`) | — | Policy-rejected connections silently dropped, no ICMP/error (CLAUDE.md invariant 7) |
| Backward WireCell | `onion_bwd` (backward onion-encryption), `wire_cell::WireCell` (1320 B) | Exit constructs, relayed hop-by-hop back to client | `WireCell`, backward direction | Per-hop backward session key | **`SlidingReplayWindow`** (client-side) + Runtime-5's relay-side backward replay window (content-hash `ReplayWindow::with_capacity`, introduced in the Hidden-Service Master Phase, generalized in Runtime-5) | Replayed/duplicate cells dropped, no error signal |
| TUN | `tun.rs` (client-side), receives the fully backward-onion-decrypted IP packet | Client's inbound task in `node_loop.rs`/`daemon.rs` | Raw IP packet written to the TUN device | — (final delivery stage) | — | — |

All V3-path transitions above are confirmed live and reachable via the 153+10 established regression suites (Runtime-2 through Runtime-5, C3-2, C3-5/6/7), re-run fresh this session (§10).

## 4. V3 no-downgrade proof

**Confirmed hard-gated (cannot reach legacy from `require_v3=true`):**
- `start_vpn`'s circuit-build dispatch (`daemon.rs:394,478,800-803`): `if zero_cfg.require_v3 { build_one_circuit_v3(...) } else { build_one_circuit(...) }` — no third path, no fallback branch.
- `build_one_circuit_v3` itself: grepped for `sphinx|MSG_SPHINX|legacy_handshake` inside its body — zero matches (the one `sphinx_reply_keys` hit is an unrelated `Arc<Mutex<VecDeque>>` field initializer, not a Sphinx emission).
- Health-monitor ping (`daemon.rs:~587-640`): explicitly branches on `circ.is_v3_ready()` — true branch uses `onion_fwd::build_client_forward_cell` (V3-authenticated ICMP loop cell); only the `false` branch (guaranteed unreachable when `require_v3=true`, per the C3-5/6/7 dispatch guarantee) builds a `SphinxPacket`.
- Outbound classical-forward path (`daemon.rs:~2645-2708`): explicitly documented and gated — *"require_v3 traffic never reaches this code at all (see the `is_v3_ready()` branch above, which always `continue`s before this point for a require_v3 circuit)"* — verified this comment and the branch structure are both still present and unmodified.
- Handshake failure paths (`daemon.rs:3978,4351`): hard `return Err(...)` on any V3 handshake failure, no fallback to `client_handshake` (the legacy handshake function) — confirmed unchanged this session, part of the `record_handshake_err` diff audited in the prior commit.

**NOT gated — the one genuine finding of this audit:**
- **L3 cover-traffic task** (`daemon.rs`, inside `start_vpn`, the block starting `// Cover traffic task — 1 Sphinx cover packet per second.`): selects `sphinx_idx` by round-robin over `core.circuits` with no `is_v3_ready()` check, then unconditionally calls `crate::sphinx::path_to_sphinx_hops(&circ.path)` and `crate::sphinx::build_sphinx_packet(&hops, &padded)`, wraps the result in `MSG_SPHINX`, and sends it. This task is spawned unconditionally in `start_vpn` whenever the configured privacy level is L3 (`cover_level as u8 >= 3`) — independent of `require_v3`. Since `require_v3=true` at L3 guarantees every circuit in `core.circuits` is V3-only, this task **will** construct and transmit a classical `SphinxPacket` over a V3-only circuit's guard address once per second.

**Classification of remaining legacy (`MSG_SPHINX`/`SphinxPacket`/`sphinx.rs`) references, full-tree search:**

| Reference class | Examples | Classification |
|---|---|---|
| Classical compatibility (`require_v3=false`) path | `daemon.rs`'s non-`v3_ready` health ping, outbound-forward classical branch, `build_one_circuit` (legacy handshake) | **Classical compatibility** — correctly gated, unreachable when `require_v3=true` |
| Hidden-service frozen subsystem | `hs_relay.rs:323` (`MSG_SPHINX_REPLY`) | **Hidden-service frozen** — out of this audit's scope per architecture §13/D-10; unrelated to `require_v3` |
| Tests | `runtime*_tests.rs` header comments referencing `MSG_SPHINX` for context | **Tests** — documentation only |
| Unreachable under require_v3 | `node_loop.rs`'s `MSG_SPHINX`/`MSG_SPHINX_REPLY` inbound handler arms — these *receive* classical traffic; a require_v3-only deployment's peers never send it, so the arms exist but are never triggered in an all-V3 network | **Unreachable in practice, present in code** — acceptable, this is receive-side compatibility for mixed-mode networks, not an emission |
| **Potentially V3-reachable** | **The L3 cover-traffic task described above** | **Potentially V3-reachable — confirmed, not merely potential** |

## 5. Cryptographic boundary audit

Verified via `git diff` against every prior audited baseline this session and the whole engagement's history — zero changes to `src/handshake_engine.rs` (ML-KEM-768, X25519, `client_complete`/`client_initiate`/`relay_process_create`), `src/transcript.rs` (transcript hash), `src/dirauth/` (consensus binding), `src/wire_cell.rs` (WireCell authentication, `compute_header_mac`), `src/forwarder.rs`/`src/reply.rs` (forward/backward onion), `src/replay.rs`/Runtime-5's replay window, `src/kdf.rs`/`src/pq_kdf.rs` (session key derivation), or any epoch/ratchet logic. This session's only crypto-adjacent change (the `V3HandshakeError` wrapper in `handshake_runtime.rs`, audited and committed in `17c435b`) alters no cryptographic operation — it only reclassifies which reputation event a failure maps to; `client_complete`'s actual verification logic, arguments, and return value are byte-identical to before. No crypto was redesigned by this audit (none was touched).

## 6. TCP/UDP data plane

Established and passing (Runtime-4, 18/18 tests, re-run fresh this session): TCP request → Exit → response → backward V3 cell → TUN, and the equivalent UDP path, both exercised end-to-end. CID association, flow isolation, Safe Exit policy (live `forwarder::ExitPolicy`, distinct from the deleted `src/exit_policy.rs`), MTU/MSS handling (`src/mtu.rs` — note: `mtu.rs` itself remains one of the 10 `PRODUCT DECISION REQUIRED` dead-code clusters per §11; the *live* MSS clamping used by the actual data plane is separate, in `forwarder.rs`), resource cleanup, timeout handling, replay protection (backward replay window), and concurrent-flow handling are all covered by the Runtime-4 suite, unmodified and re-confirmed passing this session.

## 7. Relay mixing

`src/node_loop.rs` + `src/mix_local.rs` (`flush_mix_queue`) + `src/privacy.rs` (`MixPolicy`): confirmed bounded queue (`V3_MIX_QUEUE_MAX` cap on the shared mix queue, `node_loop.rs:1517`), exponential/Poisson delay (`MixPolicy.lambda_ms`, sampled per-packet `release_at`), batching/shuffling (`flush_mix_queue`'s `ready.shuffle(&mut rand::thread_rng())`), and Runtime-5's explicit design decision — confirmed present in a doc comment at `node_loop.rs:~1488-1508` — that V3 relay-hop traffic shares the *same* `mix_queue`/`MixPolicy` mechanism as classical L3 traffic rather than a second parallel system, avoiding exactly the "accidental immediate forwarding" risk this section asked to check for: V3 data cells are queued with a sampled exponential delay and flushed in shuffled batches, identically to classical traffic, not sent immediately.

## 8. Health monitor

Confirmed (§4, §3 table): a V3-ready circuit's health check uses `onion_fwd::build_client_forward_cell` (a real, already-authenticated V3 round-trip — a loop-back ICMP echo), never `MSG_SPHINX`. A non-V3-ready (classical, `require_v3=false`) circuit retains the original Sphinx ping, explicitly protected by its own regression test (`non_v3_ready_circuits_retain_the_original_classical_ping`, part of Runtime-3's 10/10 suite). No V3 health path emits Sphinx traffic — confirmed by direct source inspection of the gating branch, not merely by test pass/fail.

## 9. Hidden services

`git diff` against every commit this engagement has produced (through `17c435b`) restricted to `src/hidden_service.rs`, `hs_circuit.rs`, `hs_client.rs`, `hs_listener.rs`, `hs_relay.rs`, `hs_v3.rs`, `hs_vanguard.rs`, `intro_circuit.rs`, `intro_point.rs`, `rendezvous.rs`, `rendezvous_circuit.rs` returns empty for this session and the prior two commits (`b2860aa`, `17c435b`) — **the frozen boundary remains completely intact**. `require_v3` does not touch or interact with hidden-service circuit construction (hidden-service circuits are built via their own dedicated path, not `build_one_circuit`/`build_one_circuit_v3`). Hidden-Service Security Hardening (9/9) and Hidden-Service Master Phase (15/15) both re-confirmed passing fresh this session — replay protection (rendezvous-splice content-hash `ReplayWindow`) and telemetry hardening (circuit-ID leak fix from `09f88d0`) both remain in effect. No accidental V3 coupling exists. No HS-V3 implementation work was started by this audit.

## 10. Build / test / clippy — classified against the `17c435b` baseline

| Check | Result | Classification |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | Baseline (unchanged) |
| `cargo check --bin zero` | **0 errors** | Baseline (unchanged — resolved in `17c435b`) |
| `cargo test --all-targets` | Fails to build one ZDIL test target — this run: `phase1h_zdil_canary_tests` (9 errors); prior sessions' runs surfaced `phase1i_zdil_adversarial_simulation_tests` or `phase1f_zdil_sync_tests` instead, depending on cargo's non-deterministic parallel build ordering | **Pre-existing, newly reachable** (not newly introduced) — `git diff` confirms zero changes to any ZDIL file or test since `b2860aa`; the bin blocker that used to mask all of these was removed in `17c435b`, so cargo now reaches further into the ZDIL test surface each run, non-deterministically surfacing a different pre-existing break each time |
| `cargo clippy --all-targets --all-features -- -D warnings` | Fails: `lib` (143 errors), `lib test` (71 errors) — identical counts to every prior audit this session and the `PRE_COMMIT_V3_HANDSHAKE_REPUTATION_AUDIT.md` baseline | **Pre-existing** — confirmed unrelated to `reputation.rs`/`handshake_runtime.rs`/`daemon.rs` by grep in every prior audit this engagement has run |

**Newly introduced by this audit: none** (read-only, no source modified). **Unrelated:** the ZDIL and clippy-style-lint categories above are unrelated to V3/reputation work and are explicitly out of this task's scope ("do NOT modify ZDIL," a standing rule throughout this engagement).

## 11. Full regression — exact counts (re-run fresh this session)

| Suite | Result |
|---|---|
| Critical-1 | 13/13 |
| Critical-2 | 10/10 |
| C3-1 | 9/9 |
| C3-2 | 18/18 |
| C3-5/6/7 | 21/21 |
| Runtime-2 | 10/10 |
| Runtime-3 | 10/10 |
| Runtime-4 | 18/18 |
| Runtime-5 | 20/20 |
| Hidden-service security | 9/9 |
| Hidden-service master | 15/15 |
| Handshake reputation policy | 10/10 |
| **Total** | **163/163 — matches expected total exactly** |

## 12. Remaining dead code — re-check against `FINAL_LEGACY_CODE_RETIREMENT_AUDIT.md` / `FINAL_LEGACY_CODE_CLEANUP_COMPLETION_REPORT.md`

Unchanged since the cleanup commit (`b2860aa`) — no file was added, removed, or reclassified this session (read-only audit):

| Cluster | Files | Status |
|---|---|---|
| ADR-0012 transport/bridge/QUIC | `transport_selector.rs`, `bridge.rs`, `quic_transport.rs` | **PRODUCT DECISION REQUIRED** |
| Phase 7 anonymous credentials | `link_handshake.rs`, `credentials.rs`, `double_spend.rs` | **PRODUCT DECISION REQUIRED** |
| Phase 8 MTU segmentation | `mtu.rs` | **PRODUCT DECISION REQUIRED** |
| Phase 9 economics/proof-of-relay | `economics.rs`, `proof_of_relay.rs` | **PRODUCT DECISION REQUIRED** |
| ADR-0008 in-network consensus fetch | `consensus_fetch.rs` | **PRODUCT DECISION REQUIRED** (most ambiguous — zero test coverage of any kind) |

`exit_policy.rs` and `observability.rs`, the two files that *were* safe to delete, were deleted in `b2860aa`. No new candidates were identified this session. **KEEP** (proven load-bearing, unrelated to this section's ADR-scoped clusters): `sphinx.rs`, `reply.rs`, `mix_local.rs`, `pq_kdf.rs`, `packet.rs`, `forwarder.rs` — re-confirmed reachable via this session's own runtime trace (§3).

## 13. Multi-node testnet readiness

A 4-node Guard/Mix1/Mix2/Exit deployment with `require_v3=true` at any privacy level other than L3 (i.e., L1/L2, where the cover-traffic gap in §4 is inert since that task early-`continue`s below L3) has no identified blocker: real V3 handshake, path selection, forward/backward WireCell traffic, health monitoring, mixing (bounded, Poisson-delayed, shuffled), circuit rotation (`spawn_session_key_rotation`, unrelated to this session, untouched), node-failure handling (health-monitor rebuild path, confirmed dispatches correctly per `require_v3`), replay-attack resistance (backward `SlidingReplayWindow` + relay-side content-hash window), consensus updates (`live_consensus_tip()`, DirAuth), and key rotation are all exercised by the 163/163 passing suite and this session's fresh trace.

**At privacy level L3 specifically**, the cover-traffic gap identified in §4 means a testnet operator running `require_v3=true` at L3 will observe periodic classical `SphinxPacket`/`MSG_SPHINX` UDP traffic sent to guard nodes — traffic a strict all-V3 testnet's relays will simply fail to parse as a `WireCell` and drop (no crash: `WireCell::parse` returns `Result`, no `.unwrap()`/`.expect()` in the packet-handling hot path per CLAUDE.md's own hot-path rule, independently spot-checked in `wire_cell.rs` this session). This is not expected to break testnet functionality, but it does mean L3 testnet traffic captures will contain a mix of V3 WireCells and malformed classical-format packets on the wire, which would confound the CLAUDE.md-mandated onion-routing capture test ("payload bytes MUST differ in >99% of positions across two consecutive links") if that capture happens to include cover-traffic packets, since they are not onion-encrypted V3 cells at all.

## 14. Production readiness matrix

| Area | Status | Evidence | Remaining risk |
|---|---|---|---|
| Build | ✅ | `cargo check --bin zero` 0 errors, real 171 MB executable produced | None |
| Handshake | ✅ | Runtime-2 10/10, `handshake_reputation_policy_tests` 10/10, fail-closed no-fallback confirmed in source | None |
| Cryptography | ✅ | Zero diff to `handshake_engine.rs`/`transcript.rs`/`kdf.rs`/`pq_kdf.rs` this session and across prior audits | None |
| WireCell | ✅ | Zero diff to `wire_cell.rs`; frozen 1320 B geometry unchanged | None |
| Routing | ✅ | Path selection hard-fails closed on no-eligible-V3-path | None |
| Mixing | ✅ | Bounded queue, exponential delay, shuffle-on-flush confirmed; V3 shares classical mechanism by design | None |
| TCP | ✅ | Runtime-4 18/18 | None |
| UDP | ✅ | Runtime-4 18/18 (same suite covers both) | None |
| Replay | ✅ | Runtime-5 20/20; backward `SlidingReplayWindow` + relay-side window confirmed | None |
| Health | ✅ | Runtime-3 10/10; V3-ready circuits use authenticated loop cell, never Sphinx | None |
| Privacy (logging) | ✅ | Critical-2 (`sec_downgrade_02_privacy_log_tests`) 10/10; `record_handshake_err` adds no new log surface (audited in `17c435b`) | None |
| Hidden Services | ✅ | Frozen boundary zero-diff confirmed; 9/9 + 15/15 passing | None (out of scope by design) |
| Reputation | ✅ | `record_handshake_err` implemented, classified, tested (10/10), no invented policy | None |
| ZDIL | ⚠️ | Out of scope, pre-existing test-compile breaks (non-deterministically surfaced) | Unrelated to V3; explicitly out of this engagement's scope |
| Legacy compatibility | ⚠️ | Correctly gated everywhere **except** the L3 cover-traffic task | **One concrete gap — §4/§9** |
| Dead code | ⚠️ | 5 ADR-scoped clusters remain `PRODUCT DECISION REQUIRED` | Requires product/roadmap decision, not a defect |
| Test coverage | ✅ | 163/163 across 12 suites | None identified |
| Multi-node validation | ⚠️ | No blocker below L3; L3 has the cover-traffic gap | See §13 |

## 15. Recommended next steps

1. **Fix the L3 cover-traffic gate** (§4): add an `is_v3_ready()` check to the cover-traffic task in `start_vpn`, mirroring the existing pattern in the outbound-forward and health-monitor tasks — likely a small, well-scoped follow-up task, not attempted here per this audit's read-only instruction.
2. Resolve the 5 `PRODUCT DECISION REQUIRED` dead-code clusters (§12) — unrelated to V3 readiness, a standing item from prior audits.
3. Investigate the ZDIL test-compile breaks (§10) at some point, though explicitly out of scope for this engagement to date.
4. Once (1) is resolved, this repository has no further identified blocker to 4-node testnet deployment at any privacy level.

---

## FINAL VERDICT

**B — READY WITH SPECIFIC BLOCKERS**

**Concrete remaining blocker (one):** the L3 privacy-level cover-traffic task in `start_vpn` (`src/daemon.rs`) sends classical `MSG_SPHINX`/`SphinxPacket` traffic over circuits without checking `is_v3_ready()`, unlike every other traffic-emission site in the same function. This is reachable under `require_v3=true` specifically at privacy level L3, confirmed by direct source inspection (§3, §4) — not a manufactured or already-resolved issue. All other areas audited (build, handshake, crypto, WireCell, routing, mixing, TCP/UDP, replay, health, privacy, hidden services, reputation) show no blocker.
