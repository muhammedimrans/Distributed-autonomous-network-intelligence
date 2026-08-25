# Post-Merge V3 Runtime Conformance Audit

Read-only audit. No source modified. Nothing committed, nothing pushed,
Runtime-5 not started, no legacy files deleted.

Current merged HEAD: `2b03d55`. Every claim below was re-verified directly
against the current merged tree this session — via fresh `git show`/`grep`/
`Read` calls, fresh compiles, and fresh test runs — not copied from prior
reports. Prior reports (`PR_MAIN_MERGE_CONFLICT_RESOLUTION_REPORT.md`,
`POST_RUNTIME4_V3_CONFORMANCE_AUDIT.md`) were consulted only to know where
to look.

---

## 1. Merge integrity

```
$ git log --oneline --graph -10
*   2b03d55 merge(main): resolve V3 runtime conflicts
|\
| * 1be2279 refactor: replace Sphinx routing with onion encryption
* | a3970a7 feat(runtime): complete V3 TCP UDP return path
* | 21e3569 feat(runtime): move V3 health monitoring off Sphinx
...

$ git show --summary 2b03d55
commit 2b03d55b6cd42b7d3d528464395d04a40ac3c788
Merge: a3970a7 1be2279
```

- `HEAD == 2b03d55` — confirmed (`git rev-parse HEAD`).
- Exactly two parents — confirmed (`git log -1 --format=%P HEAD` →
  `a3970a7... 1be2279...`).
- `git status`: working tree clean of tracked-file changes (only four
  pre-existing, unrelated untracked docs from earlier tasks remain, each
  explicitly excluded by name in prior instructions).
- No unresolved merge state: `.git/MERGE_HEAD` and `.git/MERGE_MSG` both
  absent (expected — the merge commit is finalized).
- No conflict markers anywhere in `src/`/`tests/` (`grep -rln "^<<<<<<<..."`
  → empty).

**Merge integrity: confirmed clean.**

## 2. Current runtime architecture (config → circuit)

Traced fresh against the merged tree:

- `config.rs:91` — `ZeroConfig.require_v3: bool`.
- `directory.rs:107-109` / `:661-663` — `is_v3_capable()` →
  `ml_kem_768_hex_is_valid(&self.ml_kem_768)`, present unchanged.
- `directory.rs:854` — `select_path_require_v3`: filters every candidate
  pool to `is_v3_capable()` before selection; hard `Err` on insufficient
  V3-capable candidates in any required role; re-verifies every selected
  hop's capability defense-in-depth.
- `daemon.rs:1999-2000`, `:2078-2079`, `:2110` — every `select_path_
  require_v3`/circuit-builder dispatch site still gates on `zero_cfg.
  require_v3`/`cfg_clone.require_v3` first.
- `daemon.rs:2110-2121` (inside the merge-resolved region, verified
  unchanged from pre-merge): `if cfg_clone.require_v3 { build_one_circuit_v3
  (...) } else if use_tls { build_one_circuit_tls(...) } else {
  build_one_circuit(...) }` — `require_v3` checked first, unconditional;
  the classical/TLS builders are structurally unreachable when true.
- `daemon.rs:4217` `build_one_circuit_v3`: fetches `live_consensus_tip()`
  and hard-fails if empty (no zero/default substitution); calls `client_
  handshake_v3` per hop; any hop `Err` → immediate `Err` return, no
  partial circuit, no classical fallback.

**Proven**: `require_v3=true` cannot silently select a non-V3 relay (pool
pre-filtered), the legacy circuit builder (`build_one_circuit`/`build_one_
circuit_tls` structurally unreachable in that branch), a legacy handshake
(`build_one_circuit_v3` only ever calls `client_handshake_v3`), a legacy
transport, or legacy Sphinx (confirmed disjoint dispatch, §10). This
matches the pre-merge state exactly — `directory.rs` was not touched by
`1be2279` and `daemon.rs`'s dispatch chain sits entirely outside every
conflict region this merge resolved.

## 3. Handshake validation

`handshake_runtime.rs:112` `client_handshake_v3` / `:227` `relay_handle_v3_
create` — file untouched by the merge (not in `1be2279`'s diff; confirmed
`git show --stat 1be2279` lists no `handshake_runtime.rs`). Both still take
ML-KEM-768 (`relay_static_mlkem_ek`/`relay_mlkem_ek`), X25519 (`relay_
static_x25519_pk`/`_sk`), `relay_fingerprint`, `network_id`, and
`consensus_hash` as required inputs to `client_complete`/`relay_process_
create` (`handshake_engine.rs`, also untouched).

**Explicit search for `unwrap_or([0u8; 32])` and `consensus_hash = [0u8;
32]`-shaped patterns, every occurrence classified:**

| Location | Context | Classification |
|---|---|---|
| `handshake_runtime.rs:379` | `#[cfg(test)] fn test_relay_handle_v3_create_invalid_cell_version` | Test-only negative-test fixture; the test expects `res.is_err()` regardless of consensus_hash content (the injected fault is an invalid version byte). Not live runtime. |
| `handshake_runtime.rs:415` | `#[cfg(test)] fn test_relay_handle_v3_create_invalid_packet_type` | Same — test-only, negative-test fixture, fault is an invalid packet type, not consensus binding. |
| `node_loop.rs:658` | `ann_spk` — DHT NodeAd announce **signing** key fallback | Unrelated subsystem (DHT gossip signing key), not V3 handshake consensus hash. |
| `main.rs:1192` | DNS signing key load fallback | Unrelated subsystem (`zero_dns` signing key), not V3 handshake consensus hash. |
| `node_loop.rs:1243` | Obfs4-Lite transport key fallback | Unrelated subsystem (pluggable transport obfuscation key), not V3 handshake consensus hash. |
| `transport_selector.rs:119` | Obfs transport secret fallback | Same as above — unrelated subsystem. |

**Zero occurrences of a zero/default consensus hash anywhere in the live
V3 handshake runtime path.** Both real hits against `consensus_hash`
specifically are inert test fixtures for unrelated negative-test
assertions. Fail-closed behavior (`live_consensus_tip().read()...` →
hard `Err` on empty, `daemon.rs:3870`/`:4240`) confirmed present, unchanged.
Session-key agreement verified functionally by the still-passing Runtime-2
(`10/10`) and Runtime-4 (`18/18`, includes real client↔relay handshake
round trips) suites, both re-run fresh this session (§13).

## 4. Forward data plane

`daemon.rs:2617-2650` (inside the merge-resolved dedup region, §1's
`daemon.rs` conflict): `if circ.is_v3_ready() { ... build_client_forward_
cell(...) ... continue; }` — unmodified from pre-merge; the classical
Sphinx/onion code that follows is structurally unreachable for a `v3_
ready` circuit (which every `require_v3` circuit always is).

- `wire_cell.rs:21` — `CELL_TOTAL_LEN = TRANSPORT_HEADER_LEN +
  ROUTING_HEADER_LEN + CELL_PAYLOAD_LEN = 1320` — unchanged (file untouched
  by the merge).
- `onion_fwd.rs:313` — `transport.header_mac = compute_header_mac(...)` —
  authenticated at construction (file untouched by the merge).
- `node_loop.rs:1377` — `if !sess.replay.check_and_insert(cell.routing.
  sequence) { ... }` — relay-hop replay check present, unchanged (file
  kept exactly as pre-merge per the user's decision, §7 of the merge
  report).
- `onion_fwd.rs:345` `recover_exit_payload` — AEAD/redundancy-header
  verification before returning the inner IP packet, unchanged.
- No Sphinx on `require_v3`: confirmed via the same disjoint-dispatch
  argument as §10 below.

**Forward data plane: unchanged, intact, re-verified fresh.**

## 5. Mixing / anonymity analysis

**This finding is reconfirmed unchanged by the merge — `node_loop.rs` was
kept exactly as it was pre-merge (the user's explicit decision to reject
main's `node_loop.rs` rewrite), so this result is identical to the
Post-Runtime-4 audit's finding, now independently re-verified against the
actual merged tree rather than assumed to still hold.**

`node_loop.rs:1472-1488` — the intermediate-hop V3 relay-forward branch:

```rust
Err(_) => {
    // Intermediate hop — forward downstream if downstream route exists
    if let Some(downstream_addr) = sess.downstream {
        ...
        let cell_bytes = cell.serialize();
        let _ = socket.send_to(&cell_bytes, downstream_addr).await;
        ...
    }
}
```

Direct `socket.send_to`, no delay, no queue. Confirmed zero involvement of
`mix_queue`/`flush_mix_queue`/`QueueEntry` (`mix_local.rs`) in this branch
— all 5 call sites of `mix_queue` in `node_loop.rs` are in the classical
`MSG_RELAY`/`MSG_SPHINX` branches, none within the V3 dispatch block
(line range 1286-1493).

**V3 traffic → relay → immediate `socket.send_to()`. No Poisson/
exponential delay, no mix queue, no batch shuffling, no traffic shaping is
applied to V3 WireCell relay-forwarding.** The classical L3 path's
`reply::forward` (which does apply `Exp::new(policy.lambda_ms)` delay and
`mix_queue`/`flush_mix_queue` batching) is never called from the V3
dispatch path. This is a live anonymity-property gap for `require_v3`
traffic, not fixed here per instruction.

## 6. Health monitor

`daemon.rs:568-625` (the first merge-resolved conflict region):

```rust
if circ.is_v3_ready() {
    match circ.v3_sessions() {
        Some(v3_sess) => {
            let icmp_pkt = crate::ip_pkt::build_icmp_echo_request(...);
            ...
            match crate::onion_fwd::build_client_forward_cell(v3_sess, circ.v3_cid, circ.v3_epoch, v3_seq, &icmp_pkt) { ... }
        }
        None => false,
    }
} else {
    // classical Sphinx ping — unchanged from pre-merge
    let hops = crate::sphinx::path_to_sphinx_hops(&circ.path);
    ...
    if let Some(sp) = crate::sphinx::build_sphinx_packet(&hops, &payload) {
        let mut out = vec![crate::packet::MSG_SPHINX];
        ...
    }
}
```

**Confirmed the merge did not remove the intentional classical Sphinx
health behavior.** This required a correction during the merge itself:
the first resolution attempt adopted main's proposed unconditional
onion-cell ping for the `else` (non-V3) arm; re-running the Runtime-3
regression suite immediately caught this via `non_v3_ready_circuits_
retain_the_original_classical_ping`, and the hunk was reverted back to the
original Sphinx-based classical ping before the merge was finalized (see
the merge report §4). Re-verified fresh this session by reading the actual
current file content (above) — the classical ping is genuinely Sphinx-
based, not onion-cell.

- Session/CID binding: V3 branch uses `circ.v3_cid`/`circ.v3_sequence` —
  the circuit's own real identifiers, not a separate health-specific value.
- Authentication: V3 probe built via the same `build_client_forward_cell`
  real user traffic uses — same header MAC/AEAD path.
- Tamper rejection / replay handling: the relay-side forward replay window
  (`node_loop.rs:1377`) applies identically to a health-probe cell as to
  real traffic; no special-casing bypasses it.

## 7. TCP / UDP return path

`daemon.rs:2995-3069` — entirely outside every conflict region this merge
resolved (confirmed: `git diff a3970a7 HEAD -- src/daemon.rs` shows edits
only in the health-monitor ping block and the TUN-dispatch classical-path
dedup; this V3-return-cell block is untouched):

- **TCP**: `forwarder.rs::forward_packet_v3` (file completely untouched by
  the merge, confirmed zero diff against pre-merge HEAD) → real `TcpStream::
  connect` → `build_tcp_reply_ip` → `send_v3_backward_ip` →
  `onion_bwd::build_exit_return_cell_segment` → authenticated `WireCell` →
  `socket.send_to`. Client side: `daemon.rs:3016` `client_peel_and_open_
  return_cell` (header-MAC-verified first, `daemon.rs:3011`) → `bwd_
  reassembly::BackwardReassembler::feed` (`daemon.rs:3025`) → `inject_tx.
  send(ip_pkt)` (`daemon.rs:3043`) into TUN.
- **UDP**: same structure via `build_udp_reply_ip`.
- **CID/flow association**: `V3ReplyCtx.cid` captured from the originating
  `V3RelaySession.cid` at dispatch time (`forwarder.rs`, unchanged).
- **Concurrent flows / bounded state**: `tcp_conns` bounded by RST/FIN/EOF/
  `TCP_IDLE_TIMEOUT`; UDP listener tasks bounded by `UDP_IDLE_TIMEOUT`;
  `BackwardReassembler` slots pruned after `REASSEMBLY_TIMEOUT` on every
  `feed()` — all unchanged (`forwarder.rs`/`bwd_reassembly.rs` untouched).
- **Cross-CID isolation**: `verify_header_mac` (`daemon.rs:3011`) fails for
  a cell built under a different circuit's keys — unchanged mechanism.
- **Safe Exit policy**: `forwarder.rs::forward_packet_v3` still calls
  `policy.check_ip(dst_ip, dst_port)` before any connection — unchanged.
- **MTU/MSS**: `MAX_BWD_IP_LEN` bound + `RedundancyHeader.segment_id`/
  `FLAG_SEGMENT_CONTINUES` segmentation, unchanged (`onion_bwd.rs`
  untouched).
- **Authenticated backward cell**: `verify_header_mac` before any peel/open
  attempt, unchanged.
- **Replay behavior**: see §8 — unchanged (and still absent client-side).

**TCP/UDP return path: fully intact, zero files in this data path were
touched by the merge.**

## 8. Backward replay gap — re-verified independently

Fresh, direct search this session:

```
$ grep -n "SlidingReplayWindow\|ReplayWindow" src/daemon.rs
(no output)
$ grep -n "check_and_insert" src/onion_bwd.rs
(no output)
```

- **Is backward replay checking present?** No.
- **Where would it need to be?** `daemon.rs`'s V3 return-WireCell handling
  block (`daemon.rs:2995-3069`), specifically before or alongside `client_
  peel_and_open_return_cell` at `daemon.rs:3016`.
- **Which sequence state?** None exists — no per-circuit backward-direction
  `SlidingReplayWindow` is constructed or consulted anywhere in `daemon.rs`.
- **Which direction?** Backward (exit→client) only; the *forward*
  direction has its own, separate, working replay window at the relay
  (`node_loop.rs:1377`, `sess.replay.check_and_insert(cell.routing.
  sequence)`) — confirmed present and unaffected by the merge.
- **Which CID?** N/A — no replay state is keyed by CID for the backward
  direction at all.
- **Is it enforced before decryption?** N/A — since no check exists, this
  is moot. What *is* enforced before decryption is authentication
  (`verify_header_mac` at `daemon.rs:3011`, before `client_peel_and_open_
  return_cell` is even called) — a replayed cell is still a genuinely
  authenticated cell (a captured, re-sent copy of a real prior message),
  so authentication alone does not substitute for replay/freshness
  checking.
- **Severity**: Medium (unchanged from the prior audit's assessment) — an
  on-path or Guard-level adversary could cause the client to re-process
  and re-inject a stale IP packet into TUN. Bounded: the replayed cell
  must have a CID/session matching a live circuit and a still-valid header
  MAC, so it cannot deliver attacker-chosen data, only re-deliver a
  legitimate past response.
- **Pre-existing, not introduced or worsened by this merge**: `1be2279`
  never touched `daemon.rs`'s V3 return-cell block, `onion_bwd.rs`, or any
  replay-related code; this gap already existed identically before the
  merge (Runtime-3's ICMP implementation never had this either).

Not fixed here, per instruction.

## 9. Hidden services

Freshly re-audited this session (not merely re-citing the Post-Runtime-4
audit's subagent report):

```
$ git show --stat 1be2279 | grep -E "hs_circuit|intro_circuit|rendezvous_circuit|hs_vanguard"
(no output — none of these four files were touched by main's commit)

$ grep -n "require_v3\|is_v3_capable\|V3SessionKeys\|WireCell\|build_one_circuit_v3" \
    src/hs_circuit.rs src/intro_circuit.rs src/rendezvous_circuit.rs src/hs_vanguard.rs
(no output — zero matches across all four files)
```

`hs_circuit.rs:158` — `pub sessions: Vec<crate::crypto::SessionKeys>` (the
classical session-key type, not `V3SessionKeys`); `build_hs_circuit`
(called by both `intro_circuit.rs` and `rendezvous_circuit.rs`) uses the
classical PQ-hybrid handshake exclusively.

**Hidden-service circuits do not respect `require_v3`, do not validate V3
relay capability, do not use the V3 handshake, `V3SessionKeys`, `WireCell`,
or the V3 forward/backward data plane — confirmed unchanged by this
merge, structurally identical to the pre-merge state.** This is a complete,
config-independent bypass (setting `require_v3=true` has zero effect on
hidden-service traffic), already documented in this project's own
`POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md` as "Gap 5," explicitly marked
"ARCHITECTURAL DECISION REQUIRED" — an ADR is needed before any
implementation work here, since it touches circuit-building architecture
shared across all four files simultaneously. Not implemented in this
audit, per instruction.

## 10. Legacy path reachability

Fresh full-tree sweep against the merged HEAD:

```
$ grep -rl "MSG_SPHINX\b\|MSG_SPHINX_REPLY\|SphinxPacket\|sphinx_routes\|build_one_circuit_tls" src/*.rs
src/circuit.rs   src/client.rs   src/daemon.rs   src/deep_tests.rs
src/forwarder.rs src/hs_relay.rs src/node_loop.rs src/obs.rs
src/packet.rs    src/sphinx.rs
```

| File | Classification |
|---|---|
| `packet.rs` | Constant definitions only (`MSG_SPHINX = 0x05`, `MSG_SPHINX_REPLY = 0x08`) — not executable dispatch logic. |
| `circuit.rs` | `ReplyRoute` struct definition (classical reverse-route entry type) — not V3's `V3RelaySession`, unrelated struct. |
| `sphinx.rs` | The classical Sphinx primitive implementation itself — reachable only from classical dispatch call sites below. |
| `obs.rs` | Doc comment reference only (`"No sphinx_route for an inbound MSG_SPHINX_REPLY"`) — not code. |
| `node_loop.rs` | `sphinx_routes`/`MSG_SPHINX`/`MSG_SPHINX_REPLY` handling confined to `msg_type == packet::MSG_SPHINX` (line 2248) and `msg_type == packet::MSG_SPHINX_REPLY` (line 2385) branches — reachable only when the first byte is `0x05`/`0x08`. The V3 branch is reached only when `buf[0] == PROTOCOL_VERSION (0x30) && len == CELL_TOTAL_LEN` (line 1286) — a disjoint discriminant on the datagram's first byte. **Classical runtime, structurally unreachable from `require_v3` traffic.** |
| `daemon.rs` | The V3 return-WireCell branch (`raw[0] == 0x03 \|\| raw[0] == 0x30`, line 2996) `continue`s (line 3067) before the classical `raw[0] == packet::MSG_SPHINX_REPLY` check (line 3078) is ever reached for a matched V3 circuit. **Classical runtime, structurally unreachable from `require_v3` traffic.** |
| `forwarder.rs` | `compute_reply_mac` calls confined to the classical `forward_packet` (line 631); the V3 `forward_packet_v3` (line 892) contains none of these terms — confirmed by direct code reading and by the passing `v3_exit_dispatch_has_zero_reachable_legacy_return_path_terms` test. **Classical runtime, unreachable from V3 dispatch.** |
| `hs_relay.rs` | `sphinx_routes`/`MSG_SPHINX_REPLY` used by the hidden-service classical relay path. **Reachable — but only via the hidden-service bypass (§9), never via general `require_v3` exit traffic.** |
| `client.rs` | `run_client_with_directory`/`run_sphinx_demo` unconditionally build classical Sphinx packets. **Reachable — but only via the separate `zero client`/`zero demo`/`zero sphinx` CLI subcommands (`main.rs:210-258`), never via the production `zero vpn`/`zero start` traffic path that `require_v3` actually governs.** Zero `require_v3` references in the 652-line file. |
| `deep_tests.rs` | `#[cfg(test)]` module — test code, not a runtime path. |

**Answer to the key question: no, general `require_v3` exit/internet
traffic cannot reach any legacy code path** — every reachable occurrence
of legacy Sphinx machinery is confined to (a) the classical/non-`require_
v3` runtime, structurally gated by a disjoint first-byte discriminant, (b)
the hidden-service bypass (a separate, already-documented gap, §9), or (c)
a standalone demo/self-test CLI entry point outside the production traffic
path. This result is unchanged by the merge (`node_loop.rs`/`forwarder.rs`
untouched; `daemon.rs`'s conflict-resolved regions don't touch this
dispatch logic; `hs_relay.rs`'s only merge change was a harmless import
consolidation).

## 11. Security regression

- **Critical-1 (no handshake downgrade)**: `sec_downgrade_01_handshake_
  tests` re-run fresh, 13/13 pass (§13). No handshake-dispatch code was
  touched by the merge.
- **Critical-2 (no peer IP / destination / circuit-ID / payload logging)**:
  `sec_downgrade_02_privacy_log_tests` re-run fresh, 10/10 pass. Direct
  diff check: `git diff a3970a7 HEAD -- src/daemon.rs | grep "^+" | grep
  -i "eprintln\|println"` → empty — **zero new print statements of any
  kind were introduced by the merge**, let alone ones logging forbidden
  fields.
- **Runtime-2 (verified consensus transcript)**: `runtime2_transcript_
  binding_tests` re-run fresh, 10/10 pass. `handshake_runtime.rs`/
  `handshake_engine.rs`/`daemon.rs`'s consensus-hash fail-closed logic
  untouched by the merge (§3).
- **Runtime-3 (no legacy health traffic for V3-ready circuits)**:
  `runtime3_v3_health_monitor_tests` re-run fresh, 10/10 pass (after the
  in-merge correction documented in §6). `is_v3_ready()` gate confirmed
  present and correctly ordered.
- **Runtime-4 (no legacy return path for V3 traffic)**:
  `runtime4_general_tcp_udp_return_tests` re-run fresh, 18/18 pass.
  `forwarder.rs`/`circuit.rs`/`onion_bwd.rs`/`bwd_reassembly.rs` — the
  entirety of Runtime-4's own files — confirmed zero diff against
  pre-merge HEAD.

**No security regression found anywhere in the merged tree.**

## 12. Build / test results

Run fresh this session against `2b03d55`:

- `cargo check --lib`: clean, 55 warnings — identical to pre-merge
  baseline.
- `cargo check --bin zero`: same 2 pre-existing errors (`record_handshake_
  err` not found on `ReputationStore`), 61 warnings — identical to
  pre-merge baseline. **Classification: pre-existing.**
- `cargo test --all-targets`: `lib test` target fails with the same 22
  pre-existing errors (ZDIL `privacy_filter.rs` Drop-move issues,
  `WirePacketType::ForwardRelay` missing variant, `HandshakeError` missing
  `PartialEq`, `ConsensusDocument` missing `merkle_knowledge_root` ×3,
  `V3SessionKeys` missing `seq`/`salt`/`cover`/`loop_cover` fields in
  `onion_fwd.rs`/`onion_bwd.rs`'s own pre-existing test modules) — same
  root causes, same count as every prior baseline measurement this
  session. Different named integration-test targets surfaced as
  additional "could not compile" lines in this particular invocation
  (`phase1c_zdil_privacy_tests`, `phase1h_zdil_canary_tests`) than in
  earlier runs — this is the same previously-documented scheduler
  non-determinism on an already-broken build, not a new failure class.
  **Classification: pre-existing.**
- `cargo clippy --lib --all-features -- -D warnings`: 147 location lines —
  identical to the pre-merge baseline measured earlier this session via
  the same method. **Classification: pre-existing, zero new findings.**

**No merge-induced and no newly-discovered-unrelated build/test/clippy
failures.**

## 13. Regression suites — exact counts

All 8 suites recompiled fresh against `2b03d55`'s lib build
(rustc-direct-against-rlib, `--test-threads=1`):

| Suite | Result |
|---|---|
| Critical-1 | 13/13 ok |
| Critical-2 | 10/10 ok |
| C3-1 | 9/9 ok |
| C3-2 | 18/18 ok |
| C3-5/6/7 | 21/21 ok |
| Runtime-2 | 10/10 ok |
| Runtime-3 | 10/10 ok |
| Runtime-4 | 18/18 ok |

**Total: 109/109.**

## 14. Claim vs reality matrix

| Capability | Implemented | Reachable (require_v3=true) | Tested | Binary Buildable | Live Runtime Proven | Status |
|---|---|---|---|---|---|---|
| `require_v3` config/dispatch | Yes | Yes | 21/21 (C3-5/6/7) | No (bin blocked, pre-existing) | Yes | **Proven** |
| ML-KEM relay capability | Yes | Yes | 18/18 (C3-2) | No | Yes | **Proven** |
| Consensus transcript binding | Yes | Yes | 10/10 (Runtime-2) | No | Yes | **Proven** |
| V3 handshake (ML-KEM-768+X25519) | Yes | Yes | Runtime-2/4 round trips | No | Yes | **Proven** |
| WireCell 1320B | Yes | Yes | Geometry anchor + all suites | No | Yes | **Proven** |
| Forward onion | Yes | Yes | Runtime-4 suite | No | Yes | **Proven** |
| Relay peeling | Yes | Yes | Runtime-4 suite | No | Yes | **Proven** |
| Poisson mixing (V3) | **No** | **No — classical-only** | None (no V3 mixing test exists) | No | No | **Not proven — confirmed bypass** |
| V3 health monitoring | Yes | Yes | 10/10 (Runtime-3) | No | Yes | **Proven** |
| TCP return | Yes | Yes | 18/18 (Runtime-4) | No | Yes | **Proven** |
| UDP return | Yes | Yes | 18/18 (Runtime-4) | No | Yes | **Proven** |
| Backward onion | Yes | Yes | Runtime-3/4 suites | No | Yes | **Proven** |
| Forward-direction replay | Yes | Yes | Runtime-2/4 suites | No | Yes | **Proven** |
| Backward-direction replay | **No** | N/A | Primitive tested in isolation only | No | No | **Not proven — confirmed gap** |
| Safe Exit | Yes | Yes | Runtime-4 suite | No | Yes | **Proven** |
| Hidden services on V3 | **No** | **No — complete bypass** | N/A | No | No | **Not proven — confirmed bypass, ADR required** |
| No downgrade (general exit traffic) | Yes | Yes | All 8 suites, 109/109 | No | Yes | **Proven** |
| Privacy logging | Yes | Yes | 10/10 (Critical-2) | No | Yes | **Proven** |

"Binary Buildable" is No across the board — `cargo check --bin zero`
remains blocked by the pre-existing `record_handshake_err` gap (§12).
Every "Live Runtime Proven: Yes" rests on the established rustc-direct-
against-rlib technique (real crypto, real local sockets), not on running
the actual `zero` binary.

## 15. Dead-code candidates (preliminary — do not delete)

Unchanged from the Post-Runtime-4 audit's findings, re-confirmed against
the merged tree:

- **`src/mtu.rs`'s `InnerSegmenter`/`InnerReassembler`** — confirmed zero
  callers anywhere in the merged tree (`grep -rn "InnerSegmenter::\|
  InnerReassembler::" src/*.rs` outside `mtu.rs` itself → empty, including
  `bwd_reassembly.rs`'s only reference being a doc-comment explaining why
  it was rejected). Superseded by Runtime-4's `RedundancyHeader`-field
  segmentation.
- **Classical `forward_packet`/`ForwardTable`/`FlowKey`/`FlowEntry`/
  `ReplyRoute`/`sphinx_routes`/`reply.rs`/`compute_reply_mac`/`MSG_SPHINX_
  REPLY` machinery** (`forwarder.rs`, `circuit.rs`, `node_loop.rs`,
  `daemon.rs`) — not dead: still the only mechanism for (a) non-`require_
  v3` classical traffic and (b) hidden services (§9). Not a cleanup
  candidate while either remains classical-only.
- **`client.rs`'s `run_client_with_directory`/`run_sphinx_demo`** — a
  standalone demo/self-test CLI path, not wired to any V3 machinery. Not
  dead (reachable via named CLI subcommands), but a candidate for either
  V3-migration or removal once the demo/self-test surface is
  reconsidered — not attempted here.
- **`reply.rs`/`mix_local.rs`/`sphinx.rs`** — explicitly retained per this
  task's own Steps 6/7 instruction and the user's merge decision; not
  evaluated for deletion in this audit at all.

**Final migration gate, not yet reached**: hidden services remain
classical-only (§9) and the demo CLI path remains classical-only — until
both are either migrated to V3 or formally accepted as permanently
out-of-scope via ADR, none of the classical Sphinx/onion machinery they
depend on can be considered a safe deletion candidate, regardless of its
irrelevance to general `require_v3` exit traffic.

## 16. Newly discovered issues (this audit)

None beyond what the Post-Runtime-4 audit and the merge conflict
resolution already surfaced. This audit's role was independent
re-verification of those findings against the actual merged tree, which
they survived unchanged: the mixing gap (§5), the backward-replay gap
(§8), and the hidden-services bypass (§9) are all confirmed still present,
identically, post-merge — none was introduced, worsened, or fixed by the
merge.

## 17. Recommended Runtime-5 scope

Unchanged from the Post-Runtime-4 audit's recommendation, reconfirmed
still applicable:

1. **V3 relay-hop mixing** (§5) — extend `mix_queue`/`flush_mix_queue` (or
   an equivalent Poisson-delay mechanism) to the V3 intermediate-hop
   forward path in `node_loop.rs`. Smaller in scope than hidden-services
   work; the mixing primitive already exists, it's simply not wired into
   the V3 dispatch branch; no ADR required.
2. **Client-side backward replay window** (§8) — add a per-circuit
   `SlidingReplayWindow` check on inbound V3 return cells in `daemon.rs`,
   symmetric to the existing forward-direction check at `node_loop.rs:
   1377`. Small, well-scoped, medium-severity gap; no ADR required.
3. **Hidden services V3 migration** (§9) — the largest remaining
   structural bypass; requires an ADR before implementation, since it
   touches circuit-building architecture shared by `hs_circuit.rs`/
   `intro_circuit.rs`/`rendezvous_circuit.rs`/`hs_vanguard.rs`
   simultaneously.

The `record_handshake_err` bin-build gap and the broader `cargo test`/
`cargo clippy` baseline breakage remain standing, previously-documented
blockers, unrelated to any specific Runtime phase's scope, not repeated in
full detail here.

---

## Final verdict

## **V3 RUNTIME PARTIALLY PROVEN**

The merge introduced zero regressions to any V3 property: every symbol,
dispatch gate, authentication check, fail-closed behavior, and test this
audit re-verified is byte-for-byte or behaviorally identical to the
pre-merge state, confirmed via fresh reads of the actual merged source
rather than trust in prior reports. 109/109 tests pass; build and clippy
status are unchanged from baseline in every respect independently
re-measured this session.

The verdict is "partially" rather than fully proven for the same two
substantive, pre-existing reasons identified before this merge and
reconfirmed unchanged by it: **hidden services structurally bypass
`require_v3` entirely** (§9, a complete gap, not a partial one), and
**V3 relay-hop forwarding applies no Poisson/exponential mixing** (§5,
an anonymity property the classical L3 path has that `require_v3` traffic
currently lacks). A third, smaller, medium-severity gap — the absent
client-side backward-replay window (§8) — is also unchanged. None of the
three is new; none was caused by this merge; none is fixed by this audit,
per instruction.
