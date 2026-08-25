# Final V3 Multi-Node Testnet Readiness Audit

**Remote HEAD audited:** `9f03577` (`fix(runtime): prevent legacy V3 cover traffic downgrade`)
**Nature:** read-only. No source modified, nothing built beyond `cargo check`/`cargo build`/`cargo test`, no network process actually deployed across separate hosts. Where a claim below is based on live local execution, it is marked so explicitly; everything else is source/config inspection.

---

## 1. Executive summary

The V3 protocol stack itself — handshake, transcript binding, WireCell forward/backward path, mixing, TCP/UDP return, replay protection, health monitoring, reputation, hidden services, and (as of the last two fixes) no-downgrade guarantees — is code-complete, builds to a real executable, and is exercised by 169/169 passing automated tests, several of which perform genuine client↔relay handshakes and data-plane round trips over real localhost UDP sockets with real ML-KEM-768/X25519 cryptography (not mocked). This audit additionally examined the **operational** dimension not previously covered: how an operator actually stands up 4 separate node processes and gets them talking. That inspection surfaced one concrete gap: **the default HTTP directory-authority mode has a client (`DirectoryClient` in `directory.rs`) but no server** — nothing in this repository listens on `dir_url` and serves consensus/descriptors over HTTP. A working, self-contained alternative exists and is real code, not a stub: the `--directory=dht` mode, backed by `DhtNode::run()`, a genuine peer-to-peer gossip implementation requiring no separate server process.

**Verdict: READY WITH SPECIFIC OPERATIONAL BLOCKERS** — one blocker (directory-server absence under the default mode, with a documented, real workaround), zero blockers in the V3 protocol logic itself.

## 2. Topology

Minimum realistic topology: Guard → Mix1 → Mix2 → Exit, each a separate `zero node <bind> <level> --type <role>` process, plus one client running `zero vpn` (or `zero client`).

- **Node configuration**: each node needs a `node.toml` (produced by `zero node install --type <guard|mix|exit> --bind <addr:port>`), containing the generated `NodeIdentity` and `dir_url`.
- **Identity/certificate material**: `node_install::install_node` (`src/node_install.rs:489`) generates, per node: Ed25519 signing keypair, ML-DSA-65 (post-quantum signing) keypair, X25519 keypair, **ML-KEM-768 keypair** — all four written to `node.toml` in one call. No separate certificate-authority step or manual key generation is required; this is fully self-contained.
- **ML-KEM relay capability**: generated automatically by `install_node`, confirmed present as `ml_kem_768_pk`/`ml_kem_768_sk` fields on `NodeIdentity` — matches the C3-2 work earlier in this engagement (relay ML-KEM-768 capability lifecycle).
- **Consensus requirements**: a reachable `dir_url` (default `http://127.0.0.1:8080`, `directory::DEFAULT_DIRECTORY_URL`) that either (a) serves an HTTP directory API — **no such server exists in this repo**, see §12 Blocker 1 — or (b) is bypassed via `--directory=dht`, a genuine peer-to-peer alternative.
- **V3 capability advertisement**: published as part of the node's descriptor (the ML-KEM-768 public key field), consumed by `directory::select_path_require_v3`/`RemoteNode::is_v3_capable()` — this mechanism is fully implemented and tested (C3-2, C3-5/6/7).
- **Transport/ports**: UDP for the V3 handshake/WireCell traffic (confirmed: `client_handshake_v3` uses `UdpSocket`); an optional TLS/write-half path also exists for some traffic (`circ.tls_write`, seen in the cover-traffic code). Default bind example in the CLI help is `0.0.0.0:9001`.
- **NAT/STUN**: `src/stun.rs` exists in the source tree (bin-only module per the earlier module-declaration audits in this engagement) — present for NAT traversal, not independently re-verified working end-to-end in this audit; a real multi-host testnet behind NAT would need this exercised for real, which this audit did not do (see §12).
- **OS/runtime prerequisites**: a Rust toolchain to build (`cargo build --bin zero`, confirmed succeeds, producing a 171 MB Linux x86-64 ELF executable this session); no other prerequisite beyond what `Cargo.toml`'s dependencies already pull in (tokio, rustls, ed25519-dalek, etc.) — no external database, no external crypto library, no container runtime required.

## 3. Node bootstrap — traced

```
zero node install --type guard --bind <addr>   → generates NodeIdentity (all 4 keypairs) + writes node.toml
zero node register                              → offline validity check (node.toml parses, admission config sane)
zero node <addr> <level> --type guard           → runs node_loop::run_node_typed_with_monitor (the actual relay process)
```

Every prerequisite for this path exists in the current code — `install_node`, `register_node_offline_check`, `run_node_typed_with_monitor` are all real, reachable, already-compiling functions (confirmed via `cargo check --bin zero` = 0 errors, so every one of these code paths at minimum type-checks and links). **What still requires manual setup**: a running directory/consensus backend (§2, §12 Blocker 1) and, if a strict admission-token policy is desired, `zero admission add` (offline, operator-driven, by design — not a gap).

Client side: `zero vpn <level> [--dir <url>]` → `vpn::run_vpn` → `daemon::start_vpn` → path selection (`select_path_require_v3` if `require_v3=true` in the loaded `ZeroConfig`) → V3 circuit establishment (`build_one_circuit_v3`). This is the exact path this engagement's Runtime-1 through Runtime-5 and the two most recent fixes (reputation classification, cover-traffic gating) all exercised and tested.

## 4. Real V3 handshake readiness

**Confirmed via live local execution this engagement (not merely code inspection):** `runtime2_transcript_binding_tests.rs`'s `live_consensus_tip_flows_into_a_real_v3_handshake_and_matches_both_sides` test — re-run and passing this session as part of the 169/169 total — binds two real `tokio::net::UdpSocket`s on `127.0.0.1`, generates real ML-KEM-768 and X25519 keypairs (`crypto::generate_keypair`, `crypto::pq_generate_keypair`), runs the real `client_handshake_v3`/`relay_handle_v3_create` pair over the real socket pair, and asserts the derived `V3SessionKeys` match bit-for-bit on both sides. This is a genuine handshake, not a mock — the only thing distinguishing it from a real deployed Guard is that both ends run in the same test process on loopback rather than on two separate machines.

Confirmed present and exercised: ML-KEM-768 (`pq_generate_keypair`/`client_complete`'s decapsulation), X25519 (`generate_keypair`, DH in `client_complete`), consensus hash binding (`live_consensus_tip()`/`new_consensus_tip()`, this exact test), transcript binding (`transcript::compute_th`, the same test suite's other items), session-key derivation (9 derived `V3SessionKeys` fields, asserted equal), authentication (auth-tag verification, `handshake_engine::HandshakeError::AuthTagMismatch` on mismatch, exercised by `handshake_reputation_policy_tests.rs`'s `cryptographic_verification_failure_classifies_as_verified`), and fail-closed behavior (no downgrade fallback, confirmed structurally and now further hardened by the cover-traffic fix).

**Not observed this session**: an actual `zero node`/`zero vpn` process pair run as separate OS processes/binaries exchanging real packets outside the test harness. This audit did not spawn `target/debug/zero node ...` and `target/debug/zero vpn ...` as live processes and watch them handshake — that would be the next natural verification step before real testnet deployment, and is called out explicitly in the runbook (§13) as something to execute, not something this audit claims to have already observed.

## 5. Real forward data readiness

1320-byte `WireCell` geometry (`CELL_TOTAL_LEN`, frozen per CLAUDE.md, unchanged this entire engagement), relay authentication (per-hop `header_mac`, `wire_cell::compute_header_mac`), replay protection (backward `SlidingReplayWindow` + relay-side content-hash window, Runtime-5), Poisson mixing (`MixPolicy`, exponential delay, bounded `V3_MIX_QUEUE_MAX=4096` queue, shuffle-on-flush — all confirmed in the prior `FINAL_V3_PRODUCTION_READINESS_AUDIT.md` §7 and re-verified present, unchanged, this session), and correct hop transitions (Guard→Mix1→Mix2→Exit onion-peeling, `onion_fwd::peel_forward_layer`) are all implemented and covered by the Runtime-4/Runtime-5 test suites, re-confirmed passing (18/18, 20/20) this session.

## 6. Real TCP/UDP readiness

Runtime-4 (`runtime4_general_tcp_udp_return_tests.rs`, 18/18, re-confirmed passing this session) exercises TCP request/response and UDP request/response through the real forward/backward WireCell pipeline over real localhost sockets, covering Safe Exit policy (live `forwarder::ExitPolicy`), MTU/MSS handling, CID association/isolation, backward replay, and concurrent flows. ICMP: confirmed exercised via the V3 health-monitor's loop-back ICMP echo mechanism (`build_icmp_echo_request`/`onion_fwd::build_client_forward_cell`, Runtime-3, re-confirmed 10/10 this session) — a real ICMP packet built, onion-encrypted, and round-tripped, not a mock. Teardown/timeout handling for TCP/UDP flow-table entries: present in `forwarder.rs` (`UDP_IDLE_TIMEOUT`, seen in this session's own tracing at forwarder.rs:~695-720); not independently re-derived in full this session, relying on the established Runtime-4 finding.

## 7. Real failure testing — procedures (not executed)

| Scenario | How to test with current code |
|---|---|
| Guard/Mix1/Mix2/Exit failure | Kill the process; the health-monitor rebuild path (`daemon.rs`'s per-circuit rebuild loop, gated on `require_v3`) should detect the failed pong and rebuild via `select_path_require_v3`/`build_one_circuit_v3` |
| Handshake timeout | `client_handshake_v3`'s deadline-timeout path — now classified `HandshakeFailureClass::Transient`, penalized via `record_timeout`'s existing policy (this engagement's most recent-but-one fix) |
| Malformed handshake | `WireCell::parse`/`HandshakeMessage` parse-error paths, also `Transient` |
| Invalid capability | `HandshakeFailureClass::Verified` (`CapabilityViolation` variant of `HandshakeError`) |
| Replay | `check_v3_bwd_replay`/`SlidingReplayWindow` — reject and drop, no observable signal |
| Stale/changed consensus | `live_consensus_tip()` fail-closed if unpopulated (Runtime-2); a consensus *change* mid-session is not independently re-verified this session — worth a dedicated testnet run |
| Circuit rotation | Health-monitor rebuild path, `daemon.rs:~800` `if require_v3 { build_one_circuit_v3(...) } else { build_one_circuit(...) }` |
| Node restart | Not independently tested this session — a real testnet run should verify a restarted relay re-publishes its descriptor and clients reconverge |

None of these were executed as a live adversarial run this session — this table is the **plan**, matching the task's explicit "do not implement anything during this audit."

## 8. Health monitoring

Confirmed (re-verified this session, matching the prior audit and this engagement's Runtime-3/cover-traffic work): a `v3_ready` circuit's health probe uses the real, authenticated V3 forward-cell mechanism (ICMP loop-back via `onion_fwd::build_client_forward_cell`), never Sphinx. A non-`v3_ready` (classical) circuit retains its original Sphinx ping — this is intentional compatibility behavior, protected by its own regression test. Circuit-rebuild-on-failure dispatches through the same `require_v3` gate as initial circuit build — no legacy fallback. **V3-required circuits never fall back to legacy traffic**, confirmed by the structural no-downgrade proof added in the immediately-prior task (`every_outbound_msg_sphinx_construction_site_in_daemon_is_gated`, 1/1 passing) — the health-monitor ping is one of the exactly-3 sites that test enumerates, and it's gated.

## 9. Mixing validation — how to measure

The codebase does not currently expose arrival/queue/release/forward timestamps as observable metrics (no `obs::event_*` hook for mix-queue timing was found this session). To measure real mixing behavior on a testnet: instrument `node_loop.rs`'s `flush_mix_queue` call sites (or add temporary, non-shipped tracing) to record `Instant::now()` at (a) enqueue, (b) each `release_at` check, (c) actual `socket.send_to` call — the `QueueEntry.release_at` field (`mix_local.rs`) already carries the sampled exponential delay, so confirming "cells actually experience configured mixing" reduces to confirming `send_time - enqueue_time` is distributed according to `MixPolicy.lambda_ms` across a sample of real V3 relay-hop cells during a testnet run. This was not measured this session (no live network to measure); it is a concrete, actionable runbook item (§13).

## 10. Observability / privacy

Re-confirmed this session (Critical-2 suite, `sec_downgrade_02_privacy_log_tests.rs`, 10/10 passing): no log site in `node_loop.rs`, `daemon.rs`, `forwarder.rs`, `reply.rs`, `hs_relay.rs`, or `ip_pkt.rs` interpolates a peer address, circuit ID, destination address, sequence number, or raw payload byte. The reputation-classification fix and the cover-traffic fix, both audited in this engagement, independently confirmed they add no new logging surface. Hidden-service identifier handling is unchanged (frozen boundary, zero diff across every commit this engagement produced). This was verified via the existing automated structural test suite, not a fresh manual log-grep of a live testnet run — a real testnet execution should still capture and grep actual stderr output as a final confirmation (§13 step 16).

## 11. Resource bounds

| Structure | Bound | Source |
|---|---|---|
| V3 relay session table | 4096 entries, oldest evicted past cap | `node_loop.rs:416` `MAX_V3_SESSIONS`, enforced at `:437` |
| Pending (non-V3) session table | 4096 entries | `node_loop.rs:380` `MAX_PENDING`, enforced at `:403` |
| Shared mix queue (classical + V3) | 4096 entries | `node_loop.rs:43` `V3_MIX_QUEUE_MAX`, enforced at `:1517` |
| Backward replay window | fixed `WINDOW_SIZE`, `HashSet`/`VecDeque` pre-sized via `with_capacity` | `replay.rs:37-45` |
| **Reputation store** (`entries: HashMap<String, ReputationEntry>`) | **No enforced cap found** | `reputation.rs` — grows with every distinct node ID ever observed; in a real network this is bounded by the number of relays that ever exist, not by attacker-controlled input directly, but it is worth noting as the one structure this audit found with no explicit size ceiling |
| Circuit pools (`MultiCircuit.circuits`) | Sized by configured circuit count at startup, not attacker-influenced | `daemon.rs` |
| Health-monitor state (`missed`, `last_pong_ms`) | Sized to `n_circuits`, bounded by the fixed circuit pool | `daemon.rs` |
| TCP/UDP flow tables (`forwarder.rs`) | Not independently re-derived this session; established Runtime-4 finding covers timeout-based eviction (`UDP_IDLE_TIMEOUT`) but this audit did not re-confirm an explicit entry-count cap | `forwarder.rs` |

**Potential memory-growth risk identified**: the reputation store's unbounded `HashMap` — on a real, long-running testnet with many rotating/Sybil-attempted node IDs, this could grow without bound. Low severity for a short testnet run, worth flagging for anything longer-lived.

## 12. Adversarial testnet plan (plan only, nothing implemented)

| Test | Mechanism to exercise | Expected result |
|---|---|---|
| 20% malicious telemetry deltas | Have a subset of test relays report fabricated bandwidth/uptime figures into consensus voting | `dirauth`'s k-of-n/order-statistic aggregation (ADR-0005/0011 patterns) should bound the impact; not independently re-verified this session |
| Replay attempts | Resend a captured backward WireCell | `SlidingReplayWindow`/relay-side window rejects, Runtime-5 already covers the unit-level mechanism |
| Forged capability | Advertise ML-KEM-768 capability without a valid descriptor signature | Consensus-signature verification (DirAuth) should reject before the relay is ever selectable |
| Malformed WireCell | Send truncated/corrupted cells to a relay | `WireCell::parse` returns `Result`, dropped fail-closed, no observable signal (CLAUDE.md invariant, independently spot-checked) |
| Invalid MAC | Tamper with `header_mac` | Per-hop MAC check fails, cell dropped |
| Wrong CID | Send with a stale/foreign circuit ID | No matching session, dropped |
| Stale sequence | Replay an old `sequence` value | Caught by the replay window |
| Node disappearance | Kill a relay mid-circuit | Health-monitor rebuild path (§7) |
| Delayed relay | Artificial latency injection (e.g., `tc netem`) | Should surface as `Transient` handshake/circuit failures, penalized via `record_timeout`'s policy, not treated as proof of compromise (this engagement's reputation-policy work) |
| Packet-loss spikes | `tc netem loss` | Same as above; also exercises the cover-traffic gate under real network conditions for the first time |

None of these were run this session — this is the plan the task asked for, explicitly not an execution.

## 13. Exact blockers

**Blocker 1 — no directory-authority HTTP server implementation.**
- **Source/config**: `src/directory.rs`'s `DirectoryClient` (`reqwest`-based) is a pure HTTP *client*; no `axum`/`warp`/`hyper` (or any) HTTP server binding was found anywhere in `src/` that would serve `GET`s against `dir_url` (default `http://127.0.0.1:8080`). `directory_publish()` (`main.rs:840`) only sends an IPC command to an already-running local daemon — it does not stand up a server either.
- **Why it blocks deployment**: under the default (non-DHT) directory mode, 4 nodes plus a client have no way to discover each other's descriptors or fetch a signed consensus document — there is nothing listening at `dir_url`.
- **Severity**: Medium — a real, working alternative exists in the same codebase.
- **Required action**: use `--directory=dht` for the testnet (backed by the genuine, non-stub `DhtNode::run()` peer-to-peer implementation, confirmed present at `dht.rs:913`), or write/deploy a directory-server component before attempting the default HTTP mode. This is an operational choice, not a code defect — flagging it here because the task asked for exact blockers with required action, and this is the one gap of that shape this audit found.

**No other blocker was found in the V3 protocol logic itself.** Per the task's own instruction, the previously-resolved build blocker, handshake-downgrade gap, and cover-traffic gap are not re-counted here — all three are closed, verified, and unrelated to this section.

## 14. Testnet runbook

1. **Build**: `cargo build --release --bin zero` (this audit used `--bin zero` debug build, confirmed 0 errors; use `--release` for real deployment).
2. **Node installation** (×4, one per host or one per port on a single host for a first pass): `zero node install --type guard --bind <addr:9001>` (repeat with `mix`/`mix`/`exit` and distinct ports/hosts).
3. **Identity/certificate setup**: automatic — step 2 generates and writes `node.toml` with all required keypairs; run `zero node register` on each to sanity-check.
4. **Guard deployment**: `zero node <bind-addr> 2 --type guard --dir <dir_url or use --directory=dht>`.
5. **Mix1 deployment**: same, `--type mix`.
6. **Mix2 deployment**: same, `--type mix`, distinct bind address.
7. **Exit deployment**: same, `--type exit`.
8. **Consensus setup**: given Blocker 1, use `--directory=dht` on every node and the client for a first testnet pass, or stand up a directory server separately before using the default HTTP mode.
9. **Client setup**: `zero vpn 2 --dir <same as above>` (or `--directory=dht`), with the client's `ZeroConfig.require_v3` set `true` if the intent is a strict V3-only test.
10. **V3 connection**: observe client logs for a successful `[TIMING][boc] ... V3 HS complete` line (the existing diagnostic already in `daemon.rs`, confirmed present); confirm no `record_handshake_err` events accumulate abnormally.
11. **TCP test**: from the client's TUN interface, `curl` or `nc` to a real external TCP endpoint through the Exit; confirm response returns via TUN.
12. **UDP test**: similarly with a UDP echo service or DNS query.
13. **Health-failure test**: kill Mix1, observe the health-monitor rebuild the circuit around it (per §7/§8) without ever falling back to Sphinx traffic — grep the relay's own traffic for `MSG_SPHINX` absence during this window as a live confirmation of the cover-traffic fix.
14. **Node-restart test**: restart Exit, confirm descriptor re-publication and client reconvergence.
15. **Replay test**: capture one real backward WireCell (e.g., via `tcpdump`) and resend it; confirm it is silently dropped and does not duplicate the client-visible response.
16. **Metrics/log collection**: `zero metrics serve` (confirmed as an existing CLI subcommand) plus raw stderr capture from each process; grep captured logs for the CLAUDE.md-forbidden field patterns as a live confirmation of §10.
17. **Teardown**: `zero service stop` per node (confirmed existing subcommand), or plain process termination for a first pass.
18. **Evidence collection**: archive each node's captured stdout/stderr, any `tcpdump` captures from steps 11/12/15, and the reputation store (`~/.zero_protocol/reputation.db`) from each node for post-run analysis.

## 15. Final verdict

**READY WITH SPECIFIC OPERATIONAL BLOCKERS**

The V3 protocol implementation — handshake, crypto, WireCell, mixing, TCP/UDP, replay, health monitoring, reputation, no-downgrade guarantees, hidden-service isolation — is genuinely complete, builds to a real binary, and is exercised by 169/169 passing tests including real (not mocked) localhost handshakes and data-plane round trips. The one concrete operational blocker (§13) is the absence of a directory-authority HTTP server, for which a real, already-implemented DHT-based alternative exists in this same codebase. No blocker was found in the protocol logic itself. A live multi-process/multi-host execution (the runbook in §14) was not performed by this audit and is the natural, concrete next step before declaring genuine testnet operation — this audit establishes that the code is ready for that attempt, not that the attempt has already succeeded.
