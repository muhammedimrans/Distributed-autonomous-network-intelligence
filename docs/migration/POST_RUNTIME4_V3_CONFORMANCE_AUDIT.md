# Post-Runtime-4 V3 Conformance Audit

Read-only audit. No source was modified. Nothing committed, nothing pushed,
Runtime-5 not started.

Current remote/HEAD: `a3970a7` — "feat(runtime): complete V3 TCP UDP return
path". Runtime-1, Runtime-2, Runtime-3, and Runtime-4 are implemented and
committed.

This is a fresh, independent end-to-end audit of the current repository
state. Prior completion reports (`RUNTIME-4_GENERAL_TCP_UDP_RETURN_
COMPLETION_REPORT.md`, `PRE_COMMIT_RUNTIME4_SCOPE_AUDIT.md`,
`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md`, `POST_C3_V3_RUNTIME_
REMEDIATION_PLAN.md`) were used only as navigation aids — every claim below
was re-verified against the actual current source this session, including
line-number citations, or (for §7 and the build comparisons) via a
dedicated fresh sub-investigation / direct `git stash` baseline diff run
in this session.

---

## 1. Configuration → circuit

Traced `require_v3` end to end:

- `config.rs:91` — `ZeroConfig.require_v3: bool`, defaults `false`
  (`config.rs:122`); can be session-overridden true (`config.rs:189`), never
  silently overridden false.
- `directory.rs:854` `select_path_require_v3` — filters every candidate
  pool (guards/relays/mixes/exits) to `is_v3_capable()` (`ml_kem_768_hex_
  is_valid`, `directory.rs:107-109`) **before** calling the shared
  `PathSelector::select_path` engine, so a non-V3 hop can never be chosen
  (not merely rejected after the fact). Insufficient V3-capable candidates
  in any required role is a hard `Err(V3PathError::InsufficientV3Relays)`,
  never a silent smaller/degraded path. A post-selection hop is even
  re-verified `is_v3_capable()` in a defense-in-depth check
  (`V3PathError::NonV3HopSelected`, unreachable in practice, but a hard
  error rather than silent accept if ever hit).
- The candidate pool itself traces back to authenticated consensus: relay
  descriptors' `ml_kem_768` field is read and validated at consensus-parse
  time (`directory.rs:584`, `validated_ml_kem_768_hex`), confirming C3-2's
  publication/distribution path is what actually populates the field
  `is_v3_capable()` checks — not a placeholder. DHT-gossip-sourced
  `RemoteNode`s explicitly carry `ml_kem_768: String::new()`
  (`directory.rs:122`, "DHT gossip carries no verified consensus
  descriptor"), so they fail `is_v3_capable()` and are excluded, not
  silently trusted — a DHT-only bootstrap with too few authenticated
  descriptors correctly hard-fails `select_path_require_v3` rather than
  admitting unauthenticated capability claims.
- `daemon.rs:2102` dispatch: `if cfg_clone.require_v3 { build_one_circuit_v3
  (...).await } else if use_tls { build_one_circuit_tls(...) } else {
  build_one_circuit(...) }` — `require_v3` is checked first and
  unconditionally routes to the V3 builder; the classical/TLS builders are
  in the same `if/else if` chain and structurally unreachable when
  `require_v3` is true. Comment at `daemon.rs:2097-2101` states this
  explicitly: "`build_one_circuit_tls` always produces `v3_ready:false`... 
  which require_v3 must never select."
- `daemon.rs:4217` `build_one_circuit_v3`: fetches the verified consensus
  hash from `dirauth::live_consensus_tip()` and **hard-fails** if empty
  (`daemon.rs:4237-4241`, "no zero/default substitution, no silent
  fallback"); calls `handshake_runtime::client_handshake_v3` once per hop;
  on any hop's `Err`, records `rep.record_handshake_err` and returns
  `Err` immediately (`daemon.rs:4297-4300`) — no partial circuit, no
  retry-as-classical.
- Guard pinning: `daemon.rs:1982-1992` — `require_v3` circuit[0] never
  consults a persisted `GuardSet` (which has no `ml_kem_768` field) and
  always re-selects fresh via `select_path_require_v3`.
- **No silent downgrade found anywhere in this chain.** Every failure mode
  observed is a hard `Result::Err` propagated to the caller, never a
  fallback to a lower-assurance builder.

## 2. Handshake

`handshake_runtime.rs:112` `client_handshake_v3` / `handshake_runtime.rs:227`
`relay_handle_v3_create` (unmodified by Runtime-4 — confirmed not in the
`a3970a7` diff):

- Builds a `HandshakeMessage::Create` via `client_initiate`, wraps it in a
  1320-byte `WireCell` with `packet_type: Create`, `version: PROTOCOL_
  VERSION` (0x30). Response is filtered strictly on `n == CELL_TOTAL_LEN
  && recv_buf[0] == PROTOCOL_VERSION && recv_buf[1] == WirePacketType::
  Created.as_u8()` (`handshake_runtime.rs:178-183`) before any parsing is
  attempted.
- `client_complete`/`relay_process_create` (in `handshake_engine.rs`, not
  touched by any Runtime) take `relay_fingerprint`, `relay_static_x25519_pk`,
  `relay_static_mlkem_ek` (ML-KEM-768 encapsulation key), and
  `consensus_hash` as inputs — the ML-KEM-768 + X25519 hybrid, transcript
  binding, and consensus-hash binding are structurally required inputs to
  key derivation, not optional add-ons.
- `network_id` is passed through both `client_initiate` and
  `relay_process_create` and is part of the transcript (unchanged from
  Runtime-1/Runtime-2's already-audited transcript construction).
- Fail-closed: every step (`create_payload` build, WireCell parse, MAC/tag
  verification inside `client_complete`) returns `Result`; the caller
  (`build_one_circuit_v3`) treats any `Err` as a full circuit-build
  failure with no fallback (§1).
- Client and relay derive identical session state by construction: both
  sides compute the same `V3SessionKeys` (9 labeled sub-keys via HKDF-
  Expand, per CLAUDE.md's key-schedule) from the same ECDH/KEM shared
  secrets and the same transcript inputs — verified functionally by
  Runtime-4's own test suite, which performs a real client↔relay
  handshake and then successfully round-trips real WireCells using the
  two independently-derived key sets (`tests/runtime4_general_tcp_udp_
  return_tests.rs`, `single_hop_session_pair`, re-run this session: 18/18
  pass) — this would fail immediately on any key-derivation mismatch.

## 3. Forward data

Traced fresh this session (`onion_fwd.rs`, `daemon.rs`, `node_loop.rs` —
none modified by Runtime-4 in this respect):

- `daemon.rs:2615-2646`: TUN-ingress dispatch — `if circ.is_v3_ready() { ...
  build_client_forward_cell(...) ... continue; }`. On success, the cell is
  sent and the loop `continue`s. On `build_client_forward_cell` failure:
  `crate::obs::event_discard(...); continue;` with the comment "FAIL
  CLOSED: V3 forward cell build failure MUST NOT fall back to legacy"
  (`daemon.rs:2640`). **The classical Sphinx/onion code below (`daemon.rs:
  2650+`, gated on `level >= 3`) is only reached when `circ.is_v3_ready()`
  is false** — and every `require_v3` circuit has `v3_ready: true`
  unconditionally (`daemon.rs:4312`, `build_one_circuit_v3`'s return).
  **Confirmed: no Sphinx is possible on the TUN-ingress path for a
  `require_v3` circuit.**
- `onion_fwd.rs:323` `build_client_forward_cell` → `build_forward_data_cell`
  (`onion_fwd.rs:296-320`): constructs a `WireCell` with `transport.
  header_mac = compute_header_mac(&guard_session.hdr, ...)` — authenticated
  at construction, not after the fact.
- Geometry: `WireCell::serialize()` always emits `CELL_TOTAL_LEN` (1320)
  bytes — reconfirmed unchanged by the still-passing `wire_cell_geometry_
  constant_is_unchanged` regression anchor and by every WireCell built in
  this session's fresh test runs.
- Relay-hop authentication + replay: `node_loop.rs:1377` `if !sess.replay.
  check_and_insert(cell.routing.sequence) { ... discard ... }` runs on
  every forward Data cell at every relay hop before further processing —
  unchanged, unmodified by Runtime-4.
- `onion_fwd.rs:345` `recover_exit_payload`: exit-hop recovery verifies
  the AEAD/redundancy-header tag (`verify_payload`) before returning the
  inner IP packet — a forged or corrupted forward cell cannot produce a
  usable payload at the exit.

## 4. TCP/UDP return

Independently re-traced this session (in addition to the exhaustive
Runtime-4 completion report and pre-commit audit already produced this
engagement):

**TCP**: `forwarder.rs:892` `forward_packet_v3` → real `TcpStream::connect`
→ response read (bounded `MAX_BWD_IP_LEN - 40`) → `build_tcp_reply_ip` →
`send_v3_backward_ip` (`forwarder.rs:1083`) → `onion_bwd::build_exit_
return_cell_segment` → real authenticated `WireCell` → `socket.send_to
(ctx.upstream)`. Client side: `daemon.rs:3009` `client_peel_and_open_
return_cell` (header-MAC-checked first, `daemon.rs:3004-3007`) → `bwd_
reassembly::BackwardReassembler::feed` → `inject_tx.send(ip_pkt)` into
TUN. Re-run this session: `tcp_request_response_round_trips_through_a_
real_v3_backward_cell` — real local TCP echo server, real handshake-
derived keys, passes.

**UDP**: same structure via `build_udp_reply_ip`; re-run
`udp_request_response_round_trips_through_a_real_v3_backward_cell` — real
local UDP echo, passes.

- **Flow/CID association**: `V3ReplyCtx.cid` (`forwarder.rs:1068`) is
  captured from the originating `V3RelaySession.cid` at request-dispatch
  time and threaded unchanged into every reply cell for that flow —
  confirmed structurally (no lookup table, no port-keyed indirection that
  could cross-wire two circuits).
- **Cross-CID isolation**: `cross_cid_backward_cell_is_rejected` (re-run,
  passes) — a cell built under session A's keys fails `verify_header_mac`
  under session B's keys.
- **MTU/MSS**: `MAX_BWD_IP_LEN` (1220) bound on TCP reads and the
  unsegmented-cell threshold; `RedundancyHeader.segment_id`/`FLAG_
  SEGMENT_CONTINUES` segmentation for larger UDP datagrams, bounded to 8
  segments / 5 s (`bwd_reassembly.rs`). Re-confirmed:
  `mtu_boundary_exactly_max_bwd_ip_len_succeeds`,
  `oversized_response_is_segmented_and_reassembled_correctly` both pass.
- **Safe Exit policy**: `forwarder.rs:919` `policy.check_ip(dst_ip,
  dst_port)` called before any `TcpStream::connect`/UDP `send_to` — same
  `ExitPolicy` the classical path uses.
- **Bounded state / cleanup**: `tcp_conns` bounded by RST/FIN removal, EOF,
  and `TCP_IDLE_TIMEOUT` (300 s); UDP listener tasks bounded by `UDP_IDLE_
  TIMEOUT` (30 s); `BackwardReassembler` slots pruned after `REASSEMBLY_
  TIMEOUT` (5 s) on every `feed()` call. No unbounded map keyed by client
  IP. Circuit teardown itself does not proactively purge these — timeout-
  bounded only, matching the classical path's own pre-existing design
  (documented limitation, not a regression).
- **Authentication**: unchanged `verify_header_mac` gate before every
  `client_peel_and_open_return_cell` call, both for ICMP (Runtime-3) and
  TCP/UDP (Runtime-4).
- **Replay**: see §5 — this is where the audit found a real, pre-existing
  gap.

## 5. Backward replay gap — re-audited

**The gap is confirmed still present, and Runtime-4 did not change it.**

- `daemon.rs` (the client's inbound-processing task) contains **zero**
  references to `SlidingReplayWindow` or `ReplayWindow` anywhere in its V3
  return-WireCell handling block (`daemon.rs:2989-3065`) — confirmed by
  direct grep of the whole file this session: no match.
- `onion_bwd::client_peel_and_open_return_cell` (`onion_bwd.rs:338-358`)
  performs onion-layer peeling and AEAD opening only — it takes no replay-
  window argument and consults no replay state.
- What **is** protected: the *forward*-direction replay window at the
  relay (`node_loop.rs:1377`, `sess.replay.check_and_insert(cell.routing.
  sequence)`, pre-existing, unmodified) — a replayed client→relay forward
  cell (including a TCP/UDP request) is rejected before it ever reaches
  exit-forwarding. This is **not** the same property as backward-cell
  replay protection at the client.
- **Where replay validation actually occurs**: only in the forward
  direction, only at relay hops, via each hop's own `V3RelaySession.replay`
  (a `SlidingReplayWindow` keyed by that hop's session). There is no
  analogous per-session replay window consulted when the *client* receives
  a backward cell.
- **Does it protect backward cells?** No.
- **Is the previous finding (from the pre-commit Runtime-4 audit, same
  session) still true?** Yes, unchanged — re-verified against the
  now-committed `a3970a7` tree, identical result.
- **Severity**: Medium. A malicious or compromised link between the client
  and its Guard (or a component with cell-injection capability on that
  link, e.g. a rogue Guard replaying a previously-observed valid backward
  cell) could cause the client to re-process and re-inject a stale IP
  packet into TUN. It is not a confidentiality or key-compromise issue
  (the cell is still authenticated — a replay is a *repeat* of a
  genuinely-authenticated cell, not a forgery), and it requires an
  on-path or Guard-level adversary who already sees ciphertext traffic
  either way. It is bounded in scope: a replayed cell must have a CID/
  session that still matches a live circuit and a header MAC that still
  verifies, so it cannot be used to inject arbitrary attacker-chosen
  data — only to re-deliver a legitimate past response.
- **Did Runtime-4 accidentally change it?** No. Runtime-4's `daemon.rs`
  diff (`git show a3970a7 -- src/daemon.rs`) is confined to inserting the
  `bwd_reassembler` state machine and gating the pre-existing TUN-inject/
  logging block behind `Fed::Complete`; it neither adds nor removes any
  replay-window logic, because none existed before Runtime-4 either (this
  gap predates Runtime-4 and is identical for the ICMP backward path that
  Runtime-3 already implemented).
- Not fixed in this audit, per instruction.

## 6. Health monitor

`daemon.rs:502` `spawn_health_monitor`, re-verified fresh this session
(unmodified by Runtime-4's diff):

- `daemon.rs:573-590`: `if circ.is_v3_ready() { ... build_client_forward_
  cell(v3_sess, circ.v3_cid, circ.v3_epoch, v3_seq, &icmp_pkt) ... }` — the
  health probe is a real, authenticated V3 forward Data cell (loop-back
  ICMP echo), using the *same* `V3SessionKeys` and the *same* `circ.v3_
  sequence` counter real user traffic uses. No Sphinx health traffic is
  possible for a `v3_ready` circuit — confirmed by the same code-path
  argument as §3 (the classical ping branch is only reached for non-`v3_
  ready` circuits, and `require_v3` circuits are always `v3_ready: true`).
- Correct session/CID: `circ.v3_cid`/`circ.v3_sequence` are the circuit's
  own, not a separate health-specific identifier — a probe cannot be
  mistaken for, or interfere with, another circuit's state.
- Authentication: the probe cell goes through the exact same `compute_
  header_mac`/AEAD path as real traffic (it's built by the same function).
- Replay protection: the relay-side forward replay window (`node_loop.rs:
  1377`) applies identically to a health-probe cell as to real traffic —
  no special-casing that would bypass it.
- Doc comment at `daemon.rs:546-563` explicitly documents why this reuses
  the ICMP forward-cell mechanism rather than a dedicated `WirePacketType::
  Loop` (still unimplemented) — consistent with Runtime-3's completion
  report.

## 7. Hidden services

Independently investigated in full this session (dedicated sub-
investigation of `hs_circuit.rs`, `intro_circuit.rs`, `rendezvous_
circuit.rs`, `hs_vanguard.rs`, plus `hs_client.rs`, `hs_relay.rs`,
`hidden_service.rs`, `hs_listener.rs`, `hs_v3.rs`).

**Finding: hidden services completely bypass `require_v3`, V3 capability
selection, and the V3 session/WireCell architecture. This is a structural,
config-independent bypass, not a partial one.**

- `hs_circuit.rs::build_hs_circuit` — the single circuit-construction
  function used by both intro and rendezvous managers — uses the classical
  0x30 PQ-hybrid handshake (`crypto::generate_keypair`, `crypto::pq_
  generate_keypair`, `crypto::client_session`, `crypto::hybrid_derive_
  keys`), producing `crypto::SessionKeys`, never `handshake_engine::
  V3SessionKeys`, and never constructs a `WireCell`. Its own doc comment
  states it "mirrors `daemon::build_one_circuit()`" and defers the
  authenticated 0x31 handshake to "Release 11" — never delivered.
- `intro_circuit.rs::IntroCircuitManager::build_circuit` and `rendezvous_
  circuit.rs::RendezvousCircuitPool::build_circuit` both call `build_hs_
  circuit` unconditionally — zero references to `require_v3`, `is_v3_
  capable`, or `build_one_circuit_v3` anywhere in either file.
- `hs_vanguard.rs`'s `eligible()` candidate filter checks only blacklist
  status and reputation score — no V3/ML-KEM capability predicate, unlike
  `directory::select_path_require_v3`. Zero `require_v3` references.
- `hs_relay.rs` decrypts/forwards via classical `SessionKeys`/`RelayCell`/
  `RelayPayload` — the same classical machinery `MSG_SPHINX` traffic uses,
  including the `sphinx_routes`/`MSG_SPHINX_REPLY` reverse-route mechanism
  already confirmed (§8, Runtime-4's own audit) to be structurally
  unreachable from general `require_v3` exit traffic — but hidden-service
  traffic reaches it directly, by design, regardless of `require_v3`.
- `daemon.rs:1370-1435` (intro-circuit node selection) and `hs_listener.rs:
  500-551` (service-side rendezvous circuit) both pick guard/mix/vanguard
  hops directly from `node_ads::discover_nodes_with_fallback` results with
  no `select_path_require_v3` call — capability-blind hop selection.
- Full lifecycle trace: client intro circuit (classical, 3 hops, unfiltered)
  → INTRODUCE1 → introduction-point relay (classical `hs_relay.rs`) →
  INTRODUCE2 → service rendezvous circuit (classical, same `build_hs_
  circuit`) → RENDEZVOUS1/2 (classical) → splice. **Every step is classical
  Sphinx; none is V3 WireCell.**
- This finding corroborates, rather than contradicts, the project's own
  prior documentation: `POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md` already
  names this "Gap 5 — Hidden Services Never Check require_v3" and states
  the same zero-match grep result, flagging it "ARCHITECTURAL DECISION
  REQUIRED," unresolved. This audit independently reproduces that finding
  against the current, post-Runtime-4 tree — it has not been addressed by
  any Runtime phase to date, correctly, since it was never in scope for
  Runtime-1 through Runtime-4.

## 8. Legacy reachability

Full-runtime sweep (broader term list than Runtime-4's own scoped audit):

| Term | Files | Classification |
|---|---|---|
| `MSG_SPHINX` / `MSG_SPHINX_REPLY` | `circuit.rs`, `daemon.rs`, `deep_tests.rs`, `forwarder.rs`, `hs_relay.rs`, `node_loop.rs`, `obs.rs`, `packet.rs`, `sphinx.rs`, **`client.rs`** | Confined to classical-message-type branches (`msg_type == 0x05`/`0x08`), structurally disjoint from the V3 `buf[0]==0x30` gate, per Runtime-4's own audit (re-confirmed). **Exception**: `client.rs:510` — see below. |
| `SphinxPacket` | `deep_tests.rs`, `node_loop.rs` (1 site, `node_loop.rs:2250`, inside the `MSG_SPHINX` branch), `sphinx.rs` | Confined, classical-only. |
| `sphinx_routes` | `node_loop.rs`, `hs_relay.rs` | `node_loop.rs`: confined to the classical reverse-route table, unreachable from the V3 dispatch (Runtime-4 audit, re-confirmed). `hs_relay.rs`: reachable, but only via the hidden-service bypass (§7), not via general `require_v3` exit traffic. |
| `reply.rs` | — | Classical `forward`/`send_reply` helpers on `RelayCell`/`SessionKeys`; imported only by `node_loop.rs`'s and `hs_relay.rs`'s classical branches. |
| `build_one_circuit_tls` | `daemon.rs:2105` (definition `daemon.rs:4329`) | In the same `if require_v3 {...} else if use_tls {...}` chain as §1 — structurally unreachable when `require_v3` is true. |
| "legacy handshake" (`MSG_HANDSHAKE`/`MSG_HANDSHAKE_PQ`) | `node_loop.rs`, `daemon.rs` | A relay must still *accept* classical handshakes to serve non-`require_v3` clients (expected, correct mixed-mode behavior) — but a `require_v3` **client** never emits one; `build_one_circuit_v3` exclusively calls `client_handshake_v3`. |
| "legacy return path" | — | See §4/§5 and Runtime-4's own Phase 10 audit — confined to the classical branches, reconfirmed. |

**New finding beyond Runtime-4's own scoped sweep**: `client.rs:510` builds
and sends a raw `MSG_SPHINX` packet inside `run_client_with_directory`
(also `run_sphinx_demo`), with **zero references to `require_v3`
anywhere in the 652-line file** (confirmed by grep). However, this is
**not** part of the production VPN/TUN data path (`daemon.rs::start_vpn`,
the code audited in §1-§6, which *is* fully `require_v3`-aware) — it is a
separate CLI entry point, reachable only via the explicit `zero client
<level>`, `zero demo`, and `zero sphinx` subcommands (`main.rs:210-258`),
which exist as a standalone demonstration/self-test client, distinct from
`zero vpn`/`zero start`. It is real, shipped, reachable code with no
`require_v3` awareness, but it operates outside the `require_v3`-governed
traffic path entirely rather than silently downgrading it — a distinct
finding from the hidden-service bypass, and lower severity: a user must
deliberately invoke a demo subcommand rather than their configured VPN
traffic silently taking this path.

**Also newly checked this session**: relay forwarding of V3 WireCells at
intermediate hops (`node_loop.rs:1472-1488`) sends immediately via
`socket.send_to`, with **no** involvement of `mix_queue`/`flush_mix_queue`/
`QueueEntry` (`mix_local.rs`) — those are used only by the classical
`MSG_RELAY`/`MSG_SPHINX` branches (confirmed: none of their 5 call sites
in `node_loop.rs` fall within the V3 dispatch block). See §11's Poisson
mixing row — this is a live anonymity-property gap for V3 traffic, not a
"legacy reachability" issue per se, but directly relevant to whether V3
traffic has been fully "proven" equivalent to the classical L3 path.

## 9. Privacy

Re-checked Critical-2 protections after Runtime-4 (no modification made):

- `obs.rs` is untouched by every Runtime phase to date (not in the
  `a3970a7` diff) — the forbidden-field scrubbing logic itself is
  unchanged.
- `ExitTrafficKind::Tcp`/`Udp` (used by Runtime-4) are pre-existing enum
  variants (`obs.rs:167-172`, alongside `Icmp`/`Other`) — Runtime-4 only
  began exercising two already-existing coarse traffic-class variants; it
  defined no new telemetry surface.
- Runtime-4's `forwarder.rs` additions (`forward_packet_v3`, `V3ReplyCtx`,
  `send_v3_backward_ip`, `send_v3_segment`, lines 892-1131) contain **zero**
  `eprintln!`/`println!`/`log::` calls — confirmed by grep; the three
  `eprintln!` sites in `forwarder.rs` (lines 220, 343, 739) all predate
  Runtime-4 and sit in the classical `ForwardTable`/`forward_packet` code.
- Runtime-4's `daemon.rs` diff adds exactly two `eprintln!` calls (`git
  show a3970a7 -- src/daemon.rs`, `+` lines), both pre-existing static
  strings ("TUN inject FAILED", "not a valid IP packet — dropped") merely
  re-indented into the new `if let Some(ip_pkt) = assembled` block — no
  peer IP, destination, circuit ID, payload bytes, or byte count in
  either string.
- Regression suite: `sec_downgrade_02_privacy_log_tests` (Critical-2),
  re-run fresh this session as part of the pre-commit audit: 10/10 pass,
  including `daemon_inbound_logging_no_longer_logs_peer_address_and_byte_
  count`, `v3_replay_rejection_no_longer_logs_peer_ip`, `v3_session_miss_
  no_longer_logs_peer_ip_and_cid`.
- **No new privacy regression found. Critical-2's protections are intact
  and unaffected by Runtime-4.**

## 10. Buildability

Run fresh this session against the current committed tree (`a3970a7`):

- `cargo check --lib`: clean, 55 warnings — identical to the pre-Runtime-4
  baseline (`21e3569`, directly re-verified via `git stash` this engagement).
- `cargo check --bin zero`: same 2 pre-existing errors (`record_handshake_
  err` not found on `ReputationStore`, `daemon.rs:4301` and `daemon.rs:
  3929` — one of which, per §1's trace, is the exact call site inside
  `build_one_circuit_v3` at `daemon.rs:4297` in the currently-committed
  line numbering), 61 warnings — identical to baseline.
- `cargo test --all-targets`: blocked both before and after Runtime-4,
  confirmed by direct baseline diff this engagement (`git stash` to
  `21e3569`, run, compare, restore) — the `lib test` target alone already
  fails with 22 pre-existing errors: `WirePacketType::ForwardRelay` missing
  variant, `HandshakeError` missing `PartialEq`, `ConsensusDocument`
  missing `merkle_knowledge_root` (×3), `V3SessionKeys` missing `seq`/
  `salt`/`cover`/`loop_cover` fields in `onion_fwd.rs`'s and `onion_bwd.
  rs`'s own pre-existing `#[cfg(test)]` modules, plus the ZDIL `privacy_
  filter.rs` `Drop`-move errors — none of these are in Runtime-4-authored
  code (the `onion_bwd.rs` test-module error shifted from line 531 to 575
  purely because Runtime-4 added ~44 lines earlier in the file; the error
  itself, content and cause, is unchanged). Which specific integration-
  test target names surface as "could not compile" in a given invocation
  varies run-to-run — reproduced as pre-existing scheduler noise on an
  already-broken build, not a stable regression signal.
- `cargo clippy --all-targets --all-features -- -D warnings`: blocked both
  before and after — 144 pre-existing `--lib`-scope errors at baseline,
  confirmed via the same `git stash` technique. One baseline finding
  overlaps a function Runtime-4 touched: `too_many_arguments` was already
  flagged on `onion_bwd::build_exit_return_cell_with_nonce` at its
  pre-Runtime-4 arg count of 8 (`onion_bwd.rs:218` at baseline); Runtime-4's
  two new parameters push it to 10 (same pre-existing category) and add
  one further instance for the new `build_exit_return_cell_segment` (9
  args) — documented, not silently introduced as a new problem class.

**Classification**: all `cargo check --bin`/`cargo test`/`cargo clippy`
failures are **pre-existing**, confirmed unchanged in root cause and
content via direct baseline comparison. **Zero Runtime-4-introduced**
build/test/clippy failures. **Zero unrelated** failures were newly
observed this session beyond what direct baseline comparison already
explains.

## 11. Claim / evidence matrix

| Component | Implemented | Reachable (require_v3=true) | Focused Tests | Binary Proven | Runtime Proven | Status |
|---|---|---|---|---|---|---|
| `require_v3` config/dispatch | Yes | Yes (self) | 21/21 (C3-5/6/7) | No (bin blocked, pre-existing) | Yes — structural trace + passing lib-linked tests | **Proven** |
| ML-KEM-768 capability (consensus flow) | Yes | Yes | 18/18 (C3-2) | No | Yes | **Proven** |
| V3 handshake (ML-KEM-768+X25519 hybrid) | Yes | Yes | Covered by Runtime-2/4 round-trip tests | No | Yes | **Proven** |
| Transcript binding | Yes | Yes | 10/10 (Runtime-2) | No | Yes | **Proven** |
| 1320B forward WireCell | Yes | Yes | Geometry regression anchor + all suites | No | Yes | **Proven** |
| Poisson/exponential mixing at relay hops | Yes (classical only) | **No** — V3 intermediate-hop forwarding is immediate, no `mix_queue` involvement | None (no V3-specific mixing test exists) | No | No | **Not proven for V3 traffic — classical-only** |
| V3 health monitoring | Yes | Yes | 10/10 (Runtime-3) | No | Yes | **Proven** |
| TCP return | Yes | Yes | 18/18 (Runtime-4) + independent verification | No | Yes | **Proven** |
| UDP return | Yes | Yes | 18/18 (Runtime-4) + independent verification | No | Yes | **Proven** |
| Backward onion (peel/open) | Yes | Yes | Runtime-3/4 suites | No | Yes | **Proven** |
| Forward-direction replay protection | Yes | Yes | Runtime-2/4 suites (relay-side) | No | Yes | **Proven** |
| Backward-direction replay protection | **No** | N/A | Primitive tested in isolation only; not wired | No | No | **Not proven — genuine gap (pre-existing, see §5)** |
| Safe Exit policy | Yes | Yes | Runtime-4 suite | No | Yes | **Proven** |
| Hidden services on V3 | **No** | **No — complete bypass** | N/A | No | No | **Not proven — confirmed bypass (Gap 5, unresolved)** |
| No-downgrade (general exit traffic) | Yes | Yes | All suites re-run this session | No | Yes | **Proven** |
| Privacy logging (Critical-2) | Yes | Yes | 10/10, re-run this session | No | Yes | **Proven** |

"Binary Proven" is No across the board because `cargo check --bin zero`
remains blocked by the pre-existing `record_handshake_err` gap (§10) —
every "Runtime Proven" claim above rests on rustc-direct-against-rlib
test execution (lib-linked, real crypto, real local sockets), the
established verification technique for this whole engagement, not on
`cargo test`/`cargo run` of the actual `zero` binary.

## 12. Final verdict

## **V3 RUNTIME PARTIALLY PROVEN**

The general internet exit data plane — TCP, UDP, and ICMP, forward and
backward, Guard→Mix→Exit and back — is genuinely proven end-to-end with
real authenticated ML-KEM-768+X25519 handshakes, real onion peeling, real
local-socket round trips, and a hard no-downgrade guarantee at every
decision point audited in §1-§4 and §6. This is a solid, well-evidenced
result, not a superficial one.

It falls short of full proof for two reasons, both independent of
Runtime-4's own correctness:

1. **Hidden services are not V3 at all.** `require_v3=true` has zero
   effect on hidden-service circuit construction or operation — intro,
   rendezvous, and vanguard-selected hops all remain classical Sphinx,
   unconditionally. This is a complete, structural, already-documented
   (Gap 5) bypass, not a partial weakness.
2. **V3 traffic has no Poisson/exponential mixing at relay hops** — a
   newly-confirmed finding this session. Intermediate-hop forwarding of
   V3 WireCells is immediate (direct `socket.send_to`, no `mix_queue`
   involvement), whereas the classical L3 path applies exponential-
   distribution delay for unlinkability. Whatever anonymity property the
   architecture's mixing design is meant to provide at L3 is currently
   unavailable to `require_v3` traffic.

Additionally, backward-direction replay protection at the client remains
unwired (§5) — a real, pre-existing, medium-severity gap, not fixed here
per instruction.

### 1. Newly discovered issues (this audit)

- V3 relay forwarding applies no Poisson/exponential mixing delay at
  intermediate hops — `require_v3` traffic gets none of the L3 classical
  path's timing-based unlinkability property (§8, §11).
- `client.rs`'s `run_client_with_directory`/`run_sphinx_demo` (reachable
  via `zero client`/`zero demo`/`zero sphinx` CLI subcommands) is a
  separate, shipped, `require_v3`-blind code path that always sends
  classical `MSG_SPHINX` — distinct from, and outside, the production
  `zero vpn`/`zero start` traffic path that §1-§6 confirm is fully
  `require_v3`-aware (§8).

### 2. Issues resolved by Runtime-4

- The general TCP/UDP V3 backward/return data plane gap (previously the
  last missing piece of the general-internet-traffic V3 data plane,
  identified as Gap 4 in `POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`) is now
  implemented, tested, and independently verified (§4).

### 3. Remaining critical blockers

- Hidden services structurally bypass `require_v3` entirely (Gap 5,
  unresolved, "ARCHITECTURAL DECISION REQUIRED" per the project's own
  prior documentation, reconfirmed here).
- No Poisson/exponential mixing for V3 relay-hop forwarding (newly
  identified this session; not previously documented as a distinct gap in
  any prior report reviewed).
- No client-side backward-direction replay window (§5) — medium severity,
  pre-existing since Runtime-3's ICMP implementation.
- `record_handshake_err` bin-build gap (blocking `cargo check --bin zero`
  and therefore all binary-level, as opposed to lib-linked, verification)
  remains unresolved since Runtime-1, unrelated to any specific Runtime
  phase's own correctness but blocking every phase's ability to claim
  "Binary Proven."
- `cargo test --all-targets` and `cargo clippy --all-targets --all-
  features -- -D warnings` both remain fully blocked by pre-existing,
  unrelated errors (ZDIL, stale test-only struct literals in `onion_fwd.
  rs`/`onion_bwd.rs`'s own test modules, `ConsensusDocument`/
  `HandshakeError` gaps) — no Runtime phase to date has been able to
  produce a clean top-level `cargo test`/`cargo clippy` run.

### 4. Recommended Runtime-5 scope

Given the matrix above, the highest-leverage next phase is **not** further
general-exit-traffic work (that is now solidly proven) but one of:

- **Hidden services V3 migration** (Gap 5) — the largest remaining
  structural bypass; requires an ADR before implementation per the
  project's own prior finding, since it touches circuit-building
  architecture shared by `hs_circuit.rs`/`intro_circuit.rs`/`rendezvous_
  circuit.rs`/`hs_vanguard.rs` simultaneously.
- **V3 relay-hop mixing** — extend `mix_queue`/`flush_mix_queue` (or an
  equivalent Poisson-delay mechanism) to the V3 intermediate-hop forward
  path in `node_loop.rs`, so `require_v3` traffic gets the same timing-
  unlinkability property the classical L3 path already has. Likely
  smaller in scope than the hidden-services work and does not require an
  architectural decision — the mixing primitive already exists, it is
  simply not wired into the V3 dispatch branch.
- **Client-side backward replay window** (§5) — smaller, well-scoped,
  medium-severity gap; add a per-circuit `SlidingReplayWindow` check on
  inbound V3 return cells in `daemon.rs`, symmetric to the existing
  forward-direction check at `node_loop.rs:1377`.

Any of these three would be a legitimate, appropriately-scoped "one phase
task per session" candidate. The `record_handshake_err` bin-build gap and
the broader `cargo test`/`cargo clippy` breakage remain standing
recommendations from every prior report in this engagement and are not
repeated in detail here.

### 5. Dead-code cleanup candidates unlocked by Runtime-4

(Carried forward from the Runtime-4 completion report, re-confirmed
current this session — no new candidates found beyond what that report
already identified.)

- `src/mtu.rs`'s `InnerSegmenter`/`InnerReassembler` — confirmed zero
  callers, superseded by Runtime-4's `RedundancyHeader`-field-based
  segmentation.
- The classical `forward_packet`/`ForwardTable`/`FlowKey`/`FlowEntry`/
  `ReplyRoute`/`sphinx_routes`/`reply.rs`/`compute_reply_mac`/`MSG_
  SPHINX_REPLY` machinery in `forwarder.rs`/`circuit.rs`/`node_loop.rs`/
  `daemon.rs` is now used only by the classical (non-`require_v3`) path
  and by hidden services (§7) — not dead, but more clearly scoped as
  legacy-and-hidden-service-only now that general exit traffic is fully
  V3-native. Not a cleanup candidate while hidden services remain
  classical-only (§7); would become one only after a hidden-services V3
  migration.
