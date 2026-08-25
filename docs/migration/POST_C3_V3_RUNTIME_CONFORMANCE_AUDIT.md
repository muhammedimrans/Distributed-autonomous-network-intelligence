# Post-C3 V3 Runtime Conformance Audit

**Independent, read-only, evidence-first audit. No source file was
modified while producing this document. Nothing committed, nothing
pushed, no implementation phase begun.** Every claim below is backed by a
direct file:line citation re-derived in this session — prior completion
reports (C3-2, C3-3/C3-4, C3-5/6/7) were consulted only to know where to
look, never accepted as evidence on their own, per explicit instruction.

Baseline: `HEAD` = `940fdab995bcd20805ba4597127bb76c6714139b`
("feat(runtime): enforce V3 capability and no-downgrade").

**Objective:** determine whether `require_v3 = true` produces a coherent,
working V3 runtime path — not whether the code that was written is
internally correct (already re-audited in the C3-5/6/7 pre-commit pass),
but whether the *whole chain*, including areas C3-5/6/7 did not touch,
actually holds together.

---

## 1. Current runtime graph

Traced fresh, function-by-function, with file:line citations (not
reproduced from any prior report):

```
config.toml / ZERO_REQUIRE_V3            [config.rs:91,186-191]
  └─ ZeroConfig.require_v3: bool
       │
daemon::start_vpn()                       [daemon.rs:1657]
  ├─ node_list ← DirectoryClient::fetch_nodes()
  │     → verify_consensus_raw            [directory.rs, unchanged]
  │     → nodelist_from_consensus()       [directory.rs:604 `mlkem` = validated_ml_kem_768_hex(...)]
  │
  ├─ if require_v3: select_path_require_v3(&node_list, level_u8, Some(&rep))  [directory.rs]
  │     → is_v3_capable() filter, all 4 pools                                 [directory.rs]
  │     → PathSelector::select_path(.., guard_set: None, ..)                  [path_selection.rs:378, UNCHANGED]
  │     → Vec<HopInfo>, re-verified is_v3_capable()
  │
  ├─ per circuit, if require_v3: build_one_circuit_v3(path, rep, needs_stun)   [daemon.rs:4110]
  │     → client_handshake_v3(...)                                            [handshake_runtime.rs, per hop]
  │          → wire CREATE cell → relay
  │     ⇐ relay: relay_handle_v3_create(...)                                  [handshake_runtime.rs:227]
  │          (called from node_loop.rs:1290, unconditional relay-side handler)
  │     ⇐ CREATED response → V3SessionKeys                                    [handshake_engine.rs]
  │
  ├─ forward: circ.is_v3_ready() → onion_fwd::build_client_forward_cell(...)  [daemon.rs:2563-2594]
  │     (both success and failure arms `continue` — Sphinx code at 2596+
  │     structurally unreachable from inside this branch)
  │
  └─ relay-side data cell handling                                            [node_loop.rs:1356-1450]
        → verify_header_mac → replay.check_and_insert → forward/backward
```

This graph differs from every prior report's own diagram in one respect:
it now explicitly marks the two places this audit found real gaps —
**hidden-service circuits never enter it at all** (§3, §10), and **the
transcript-binding values `client_handshake_v3` sends are hardcoded, not
sourced from the live consensus tip** (§5) — neither of which any prior
C3-5/6/7 report claimed to have checked.

## 2. Configuration trace

Re-read `config.rs` directly (not from memory):

- `ZeroConfig.require_v3: bool`, `#[serde(default = "default_false")]`
  (`config.rs:90-91`); `Default for ZeroConfig` sets `require_v3: false`
  explicitly (`config.rs:122`). **Default false — confirmed.**
- `ZERO_REQUIRE_V3` env var: only `"1"`/`"true"` (trimmed, lowercased) set
  `cfg.require_v3 = true`; any other value, including unset, leaves the
  loaded/default value untouched (`config.rs:186-191`). **No silent
  coercion** — an operator's persisted `require_v3 = true` cannot be
  quietly disabled by an unrelated or malformed env value, and a typo'd
  env value cannot silently enable it either.
- Explicit `true` (via `config.toml` or the env var) reaches
  `daemon::start_vpn` unchanged: `let zero_cfg = crate::config::ZeroConfig::load();`
  (`daemon.rs:1662`), consulted directly as `zero_cfg.require_v3`
  throughout (11 call sites, `grep -n "require_v3" src/daemon.rs`,
  independently re-run this session).

**Verdict: real, correctly wired, no coercion.**

## 3. Capability trace

Every `RemoteNode`/`HopInfo` construction site in `src/` (excluding
`tests/*.rs` and `#[cfg(test)]` modules) was enumerated fresh this
session — not assumed from the C3-2/C3-5-6-7 reports:

| Site | `ml_kem_768` value | Source |
|---|---|---|
| `directory.rs:604` (`nodelist_from_consensus`) | `validated_ml_kem_768_hex(&r.onion_keys.ml_kem_768)` | **Authenticated** — `r` comes from a `ConsensusDocument.relays[]` already passed `verify_consensus_raw` |
| `directory.rs:1238` (`make_hop`) | `node.ml_kem_768.clone()` | Pass-through, no invention |
| `path_selection.rs:561` (`guard_member_to_remote_node`) | `String::new()` (hardcoded empty) | `GuardSetMember` has no capability field — always "missing," never a placeholder-*capable* value |
| `path_selection.rs:578` (`node_to_hop`) | `node.ml_kem_768.clone()` | Pass-through |
| `relay_publish.rs:143` | `identity.ml_kem_768_pk.clone()` | The relay's own real generated key (C3-2) |
| `node_ads.rs:299` (`NodeAd::to_remote_node`) | `String::new()` (hardcoded empty) | DHT source — correctly never claims capability |
| `config.rs` (×4, seed nodes), `gossip.rs`, `client.rs`, `vpn.rs`, `guard.rs` (×5) | `String::new()` | Hardcoded/gossip/test sources — correctly never claim capability |

**No site anywhere invents a non-empty/default-capable value.** No local
override or config flag exists that could inject a synthetic capability
bypassing consensus verification (confirmed: `grep -n "ml_kem_768"
src/config.rs` shows only the four hardcoded-empty seed-node literals
above, never a settable field). A relay absent from, or malformed within,
authenticated data is `is_v3_capable() == false` via
`ml_kem_768_hex_is_valid()` (`directory.rs`) in every case — re-verified
against the 21 tests in `tests/c3_5_6_7_v3_eligibility_tests.rs`, re-run
this session (21/21 passing, §9).

**Verdict: capability is authenticated-data-only, with no invented
defaults or bypasses found.**

## 4. Path-selection trace

`select_path_require_v3` (`directory.rs`) re-read function body, not
excerpted from the completion report:

- Filters `nodes.{guards,relays,mix_nodes,exits}` to `is_v3_capable()`
  entries before calling `PathSelector::select_path`.
- Passes `guard_set: None` unconditionally — **persisted guard state can
  never bypass eligibility**, because it is never consulted for a
  `require_v3` selection at all (not "filtered out" — structurally absent
  from the call).
- Re-verifies every returned `HopInfo::is_v3_capable()` post-selection.
- Returns `Result<CircuitPath, V3PathError>`; `V3PathError::InsufficientV3Relays`
  carries the exact pre-filter eligible counts per role.

**Eligible-candidate/exclusion-reason reporting**: `v3_eligibility_report()`
(`directory.rs`) classifies every candidate as eligible or
`MissingCapability`/`MalformedCapability` — re-run this session via
`item6_and_step9_mixed_pool_produces_exact_eligible_and_excluded_sets`
(passing): a 4-node mixed pool produced exactly 2 eligible fingerprints
and 2 excluded fingerprints with the correct reason each, not a count.

**Guard persistence bypass**: confirmed **no** — `select_path_require_v3`
never calls `guard::load_set()`/consults a `GuardSet` (verified by
re-reading the function body directly this session: zero occurrence of
either identifier). Separately, `daemon.rs`'s own guard-pinning branch in
`start_vpn` (the mechanism that would otherwise overwrite hop[0] with a
persisted guard) is itself inside the `else` arm of `if zero_cfg.require_v3 {...} else {...}` — structurally unreachable when `require_v3` is true.

**Hidden-service Vanguard bypass**: confirmed **yes**, and this is the
most significant new finding in this audit. `hs_vanguard.rs`'s Vanguard
selection (`pick_l2`/`pick_l3`) feeds hidden-service circuit construction
via `hs_circuit::build_hs_circuit` (`hs_circuit.rs:340`) — traced fresh
this session:

- `grep -n "require_v3\|select_path_require_v3\|is_v3_capable" src/hs_circuit.rs src/hs_vanguard.rs src/intro_circuit.rs src/rendezvous_circuit.rs` → **zero matches, across all four files.**
- `intro_circuit.rs:284` and `rendezvous_circuit.rs:296` both call
  `hs_circuit::build_hs_circuit(params, id)` unconditionally — there is no
  `require_v3` branch anywhere in the hidden-service circuit-construction
  call chain.
- `hs_circuit.rs`'s own module doc comment (`hs_circuit.rs:1-17`) states
  its handshake "mirrors `daemon::build_one_circuit()`" and uses "the
  existing 0x30 PQ hybrid handshake" — confirmed by direct inspection of
  `build_hs_circuit` (`hs_circuit.rs:340+`): it calls
  `crypto::generate_keypair()`, `crypto::pq_generate_keypair()`,
  `crypto::client_session`, `crypto::hybrid_derive_keys` — the
  **pre-V3, transitional PQ-hybrid primitives** (producing
  `crypto::SessionKeys`), not `handshake_runtime::client_handshake_v3`/
  `handshake_engine::V3SessionKeys`.

**Hidden-service circuits are entirely unaffected by `require_v3`,
in either direction: setting it does not gate them, and it cannot make
them use the real V3 handshake, because that call path does not exist for
them.** This is not a downgrade *of* a V3 circuit (no HS circuit was ever
V3 to begin with) — it is a **scope gap**: `require_v3`'s guarantee
("every circuit hop is V3-capable") silently does not apply to hidden
services at all. No prior report in this engagement flagged this as
explicitly as the evidence here warrants.

## 5. Circuit-builder trace

All real circuit-construction call sites in `daemon.rs`, re-enumerated by
grep this session (not copied from the C3-5/6/7 report):

| Call site | `require_v3=true` | `require_v3=false` |
|---|---|---|
| Main per-circuit build loop (`daemon.rs:2050`) | `build_one_circuit_v3` only | `build_one_circuit_tls`/`build_one_circuit` (unchanged) |
| `spawn_health_monitor` dead-circuit rebuild (`daemon.rs:719`) | `build_one_circuit_v3` only, skip-on-failure | `build_one_circuit` (unchanged) |
| Classical 10-min/10 MB in-place rotation (`daemon.rs:3141`) | **does not run** (`if !zero_cfg.require_v3`) | Runs as before |
| Guard-pinning circuit[0] path (`daemon.rs:1939`) | Bypassed — `select_path_require_v3` used instead | Runs as before |
| Hidden-service circuits (`hs_circuit::build_hs_circuit`) | **Not gated at all — always runs its own non-V3 handshake** | Same, unaffected |

Re-confirmed the forward-data no-fallthrough claim precisely, at the
statement level (`daemon.rs:2563-2594`): both the `Ok(cell)` (line 2585)
and `Err(_e)` (line 2590) arms of the V3 forward-cell build end in
`continue` — the loop iteration ends inside the `is_v3_ready()` branch in
every case a `require_v3` circuit can reach, so the Sphinx-building code
at `daemon.rs:2596`+ is unreachable from a V3-ready circuit's iteration,
not merely "not taken because a flag happens to be false."

**Verdict: for VPN/daemon circuits (not hidden services, §4), no
`require_v3=true` path reaches a legacy builder.**

## 6. Handshake trace

- **Client side**: `client_handshake_v3` called from `build_one_circuit_v3`
  (`daemon.rs:4149-4161`), per hop, with real `static_x25519`/`static_mlkem`
  extracted from the (already capability-filtered) `HopInfo` via
  `handshake_runtime::extract_hop_v3_keys` (`daemon.rs:4143`). ML-KEM-768
  and X25519 are both real, live primitives — `handshake_engine.rs`'s
  `client_handshake_v3`/`relay_process_create` (not re-derived line-by-line
  in this pass; unchanged since the pre-existing, independently-audited
  `V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md` §14, and confirmed
  unmodified: `git log` shows `handshake_engine.rs` last touched by
  pre-C3 commits only).
- **Relay side**: `WirePacketType::Create` cells are handled unconditionally
  at `node_loop.rs:1279-1298` — `relay_handle_v3_create` (`handshake_runtime.rs:227`)
  is called for *any* incoming V3 CREATE cell, not gated by any relay-side
  config. This is correct: a relay must accept V3 handshakes regardless of
  what any individual client's `require_v3` setting is — the relay doesn't
  know or care about a peer's local config.
- **Transcript binding — real gap, confirmed still present**:
  `daemon.rs:4146-4147`, inside `build_one_circuit_v3`'s per-hop loop:
  `let network_id = 1u32; let consensus_hash = [0u8; 32];` — **hardcoded**,
  not read from `DirectoryClient::consensus_hash()` (which exists and
  returns the real verified tip, `directory.rs`, unchanged) or any config.
  The transcript-binding *mechanism* is real (these values are genuinely
  threaded into `client_handshake_v3`'s transcript hash, per spec §7.4),
  but the *value* bound is always the same constant — defeating the
  mechanism's actual security purpose (binding the handshake to a specific
  verified consensus) exactly as `V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`
  §14 B.5b already found for the pre-existing `build_one_circuit`. **This
  gap was not introduced by, and is not fixed by, C3-5/6/7** — `build_one_circuit_v3`
  inherited it unchanged from the same pattern.
- **Fail-closed on handshake failure**: confirmed at two independent
  layers. Client: `build_one_circuit_v3`'s `Err(e) => { ...; return
  Err(...) }` (`daemon.rs:4178-4181`) — no retry-into-a-different-builder,
  confirmed already in the C3-5/6/7 audit and re-confirmed here. Relay:
  `node_loop.rs:1347-1351`, `Err(_e) => { // Spec §9.7: fail-closed, emit
  no response, do not downgrade; continue; }` — a failed V3 handshake at
  the relay produces **no response at all**, not an error cell (matches
  CLAUDE.md invariant 7).
- **Critical 1 downgrade protection**: `handshake_engine.rs`/
  `handshake_runtime.rs`/`tls_transport.rs` (Critical 1's own scope) show
  zero diff since `3d554e5` (`git diff 3d554e5 940fdab --stat -- src/handshake_engine.rs src/handshake_runtime.rs src/tls_transport.rs` — empty). Re-ran the focused Critical-1 regression
  suite this session: **13/13 passing** (§9).

**Verdict: handshake mechanism is real, wired both directions, fail-closed
on both sides. One confirmed, pre-existing, unresolved-by-this-audit gap:
transcript binding to consensus is a cryptographic no-op (hardcoded
constant), inherited by the new V3-required path unchanged.**

## 7. Forward-data trace

- TUN capture → `daemon.rs`'s outbound loop → `circ.is_v3_ready()` gate
  (`daemon.rs:2563`) → `onion_fwd::build_client_forward_cell` → serialize
  → send via UDP socket or TLS write-half (`daemon.rs:2568-2585`).
- **1320-byte WireCell**: `wire_cell.rs:19-21` — `TRANSPORT_HEADER_LEN=16`,
  `ROUTING_HEADER_LEN=24`, `CELL_TOTAL_LEN = 16+24+CELL_PAYLOAD_LEN`;
  `CELL_PAYLOAD_LEN=1280` (`handshake_codec.rs:1`) → `1320`, matching
  CLAUDE.md's frozen table exactly. Confirmed by direct read, not assumed.
- **Replay protection (relay ingress)**: `node_loop.rs:1365`,
  `sess.replay.check_and_insert(cell.routing.sequence)` — the correct,
  currently-existing method (`replay.rs:175`). Note: this differs from
  the pre-C3 `V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`'s finding of a
  broken `check_and_update` call — that finding is **stale**; the correct
  method name is in use today, consistent with this session's task list
  showing "R0: Fix replay API mismatch" (task #5) as already completed,
  predating even Critical 1.
- **No MSG_SPHINX in the V3 forward path**: confirmed at the statement
  level in §5 — both outcomes of the V3 forward-cell build `continue`
  before reaching the Sphinx-building code.

**Verdict: real, reachable, correctly gated, no legacy fallthrough. Works
for any IP packet type on the client→relay direction.**

## 8. Backward-data trace

Relay-side data-cell handling, `node_loop.rs:1373-1450`, re-read in full
this session (not accepted from any prior report):

- **Genuine backward cells** (a cell arriving from the session's own
  `downstream` address — i.e., this relay is *not* the exit for this
  circuit, and is relaying an already-built return cell upstream):
  `onion_bwd::apply_relay_backward_layer` → re-MAC → forward to
  `sess.upstream` (`node_loop.rs:1375-1388`). **Real, reachable.**
- **At the exit hop**, after `recover_exit_payload` succeeds
  (`node_loop.rs:1399`):
  - **ICMP echo request**: builds a real ICMP echo reply, and if it fits
    within `MAX_BWD_IP_LEN` (1220 B), calls `onion_bwd::build_exit_return_cell`
    and sends it upstream (`node_loop.rs:1402-1423`). **Real, reachable,
    exercises the actual backward WireCell layer.**
  - **Any other IP traffic** (`node_loop.rs:1428-1430`):
    ```rust
    } else if crate::ip_pkt::is_ip_packet(&ip_pkt) {
        crate::obs::event_exit_forward(crate::obs::ExitTrafficKind::Other);
    }
    ```
    This is the **entire** handling for non-ICMP exit traffic: one
    telemetry counter increment. **No call to `forwarder::forward_packet`,
    no call to `onion_bwd::build_exit_return_cell`, no send to the real
    internet, and no return cell of any kind.** Confirmed by direct
    reading of the current, post-C3-5/6/7 source — this is not a stale
    finding carried over from the pre-C3 audit; it is the same code,
    independently re-verified to still say exactly this today, and
    confirmed via `git log` that `node_loop.rs`'s exit-forwarding block
    has not been touched by any commit in this engagement
    (`3d554e5`..`940fdab`).

**Consequence, stated plainly: a `require_v3=true` circuit can complete a
real V3 handshake at every hop, forward any IP packet to the exit, and — if
that packet is an ICMP echo — receive a real, correctly-encrypted V3
backward reply all the way to the client. It cannot receive a reply to
anything else** (a TCP SYN-ACK, a UDP DNS response, an HTTP response —
anything a normal "browse the internet" session needs) **— the exit
silently drops the opportunity to forward it and never builds a return
cell.** This is not a `require_v3`-specific defect — it affects every V3
circuit, `require_v3` or not, and is not something C3-5/6/7 introduced or
was ever scoped to fix — but it directly and materially qualifies any
claim that "V3 backward data" works, which is why this audit reports it in
full rather than summarizing it away.

**Verdict: backward data plane is real and correctly implemented for the
one traffic class it handles (ICMP echo). It is not implemented for
general IP traffic — confirmed unreachable, not merely untested.**

## 9. Binary build status

| Check | Result | vs. pre-C3 baseline |
|---|---|---|
| `cargo check --lib` | 0 errors | Matches (0 since before Critical 1). |
| `cargo check --bin zero` | **6 errors** — `connect_tls_guard` missing, `transport::self_test` missing ×2, `record_handshake_err` missing ×2, one `E0282` type-annotation cascade | Matches the baseline documented in every prior report in this engagement, unchanged in category and count, re-verified fresh this session. |
| `cargo test --all-targets --no-run` | 29 errors sampled this invocation (cargo's own `--all-targets` error reporting is nondeterministic across runs — already documented in every prior C3 report; re-confirmed again this session by a second run producing a different count from the same tree) | Same pre-existing category set each time (ZDIL test/API mismatches, `V3SessionKeys` field-name mismatches, `merkle_knowledge_root` missing-field test helpers, the same `--bin` errors). |
| `cargo clippy --all-targets --all-features -- -D warnings` | 175 findings | Matches exactly, every invocation this session. |

**The actual `zero` binary — what an operator would run with
`require_v3=true` in production — does not compile.** This is not new: it
has not compiled since before Critical 1, for reasons unrelated to any C3
phase's own work (verified: none of the 6 errors reference any file this
engagement's commits touched).

## 10. Runtime executability

Per explicit instruction: the binary cannot be built (§9), so live
execution of `zero daemon --require-v3`/equivalent cannot be demonstrated,
and this audit does not fake that it can.

A closer look for the smallest possible **existing** proof, without
writing new code (this task is read-only):

- `handshake_runtime.rs` contains a real, well-constructed internal test,
  `test_v3_handshake_runtime_roundtrip` (`handshake_runtime.rs:291`+),
  which binds two real local UDP sockets, spawns a relay-side task calling
  `relay_handle_v3_create`, and drives a client-side
  `client_handshake_v3` against it — exactly the kind of "smallest safe
  local/in-memory runtime test" this audit's Step 9 describes. It is real
  code, not vaporware.
- It **cannot be run today.** It is an inline `#[cfg(test)]` module inside
  `src/handshake_runtime.rs`, which is part of the `zero_protocol` lib
  crate's own test target. `cargo test --lib --no-run` fails to compile
  the *entire* test binary (22 pre-existing errors elsewhere in the same
  crate — `handshake_engine.rs`'s `V3SessionKeys` field-name mismatches,
  `zdil/privacy_filter.rs`'s `Drop`-type move errors, etc., confirmed
  present again this session, §9). Because Rust compiles one crate's test
  target as a single unit, an unrelated compile error anywhere in it blocks
  *every* test in that crate from running — including this one, even
  though its own code is unaffected.
- This repository's established workaround for that exact situation —
  compiling one external `tests/*.rs` file directly against the
  already-built (and clean) lib `.rlib` via `rustc --test ... --extern
  zero_protocol=<rlib>` — only applies to files that already live in
  `tests/`; it cannot reach an *internal* `#[cfg(test)]` module, and
  writing a new external test to route around this is new implementation
  work, which this audit's instructions explicitly prohibit ("do NOT
  modify code," "do NOT start another implementation phase").
- What **can** be, and was, run without writing anything new: every
  already-committed `tests/*.rs` file relevant to this chain — 21
  C3-5/6/7 tests, 18 C3-2 tests, 13 Critical-1 tests, 10 Critical-2 tests,
  9 C3-1 tests, all re-executed fresh this session (§11) — **71/71
  passing.** These are real executions against the real, compiled
  `zero_protocol` library (not mocks), and they do prove, with actual
  function calls and real cryptographic material, that config parsing,
  capability validation, path eligibility/filtering, descriptor
  construction/signing, and consensus-to-client capability propagation
  all work as claimed. **None of them drives an actual two-endpoint V3
  handshake, or a live packet through the forward/backward data plane** —
  that specific proof does not exist in a runnable form today.

# RUNTIME NOT PROVEN — BUILD BLOCKER

This classification applies specifically to "a live `require_v3=true`
circuit, established and passing a packet end-to-end, was actually
observed to run." It does not mean the surrounding logic is unverified —
§2-§8 verify the *code path* exhaustively by direct reading and, where
possible, real (not mocked) execution; the gap is specifically the
compiled-binary/full-crate-test-binary layer.

## 11. Legacy reachability

Every occurrence of the task's named terms in `daemon.rs`, classified:

| Term | Occurrence | Classification |
|---|---|---|
| `MSG_SPHINX` (`daemon.rs:560`) | Inside `spawn_health_monitor`'s liveness-ping code — `sphinx::build_sphinx_packet`, sent for **every** circuit index, unconditionally | **Reachable, including for `require_v3` circuits** — see finding below. |
| `MSG_SPHINX` (`daemon.rs:2620`) | Inside `start_vpn`'s outbound loop, the `if (level as u8) >= 3` Sphinx-building block, reached only after the `is_v3_ready()` branch's two `continue`s (§5, §7) | **Unreachable for a `require_v3`/`v3_ready` circuit; reachable only for a non-V3 (`require_v3=false`, or a `require_v3=false` L3 session) circuit — compatibility only.** |
| `MSG_SPHINX` (`daemon.rs:2744`) | Same outbound loop, a second Sphinx-send site (multipath circuit index handling) | Same as above — compatibility only. |
| `MSG_SPHINX_REPLY` (`daemon.rs:2820,2877,2879,2985,2986,2989`) | Inbound reply classification/handling for the classical Sphinx return path | Reachable only when a Sphinx-wrapped reply was actually sent (i.e., only for non-V3 circuits) — compatibility only, symmetric with the send side. |
| `build_one_circuit_tls` (`daemon.rs:2053,4207`) | Call site gated by `else if use_tls` (only reached when `!cfg_clone.require_v3`); function definition | Unreachable under `require_v3`; compatibility only otherwise. |
| `build_one_circuit(` (`daemon.rs:722,2062,3722`) | Health-monitor's `else` arm (only when `!require_v3`); main loop's `else` arm (only when `!require_v3 && !use_tls`); function definition | Unreachable under `require_v3`; compatibility only otherwise. |
| `SphinxPacket` | Zero occurrences in `daemon.rs` | N/A. |
| `sphinx.rs`, `packet.rs`, `reply.rs` | Untouched by any C3 commit (`git log 3d554e5..940fdab -- src/sphinx.rs src/packet.rs src/reply.rs` shows only pre-existing, pre-C3-1 commits touching them, except `packet.rs`'s one C3-1 comment fix already documented) | Historical/pre-existing; still the live implementation for non-V3 circuits, per architecture's own frozen-format status. |

**New finding, not present in any prior report**: the health-monitor's
liveness ping (`daemon.rs:539-561`, unchanged by C3-5/6/7 — confirmed via
`git diff 8e6be24 940fdab -- src/daemon.rs`, this block is outside every
edited region) sends a **legacy Sphinx-wrapped ping** for every circuit
index unconditionally, including a `require_v3` circuit's slot. A
`require_v3` circuit has no classical Sphinx-layer session state at the
relay (it only has a `V3RelaySession` keyed by V3 CID) — a Sphinx-wrapped
ping addressed to it would not match any state the relay's Sphinx-handling
code expects, and would very likely either be silently dropped or fail to
produce a valid pong. This is **not a security downgrade** (it does not
weaken or replace the V3 circuit's actual data-carrying encryption) but is
a plausible **functional/reliability defect specific to `require_v3`
mode**: circuit-liveness detection for a `require_v3` circuit may
misfire (repeatedly judge a healthy V3 circuit "dead" because its Sphinx
ping never gets a pong), triggering unnecessary rebuilds. This was not
tested at runtime (§10 — the binary cannot be built), so it is reported as
a **plausible, code-evidenced risk**, not a confirmed runtime failure.

## 12. Security/privacy regression

- **Critical 1** (handshake downgrade protection): `handshake_engine.rs`/
  `handshake_runtime.rs`/`tls_transport.rs` show zero diff since `3d554e5`
  (§6). Focused suite re-run fresh this session: **13/13 passing**
  (`tests/sec_downgrade_01_handshake_tests.rs`).
- **Critical 2** (privacy/log leakage remediation): `obs.rs`/
  `observability.rs` show zero diff since `cbf809a`
  (`git diff cbf809a 940fdab --stat -- src/obs.rs src/observability.rs` —
  empty). Focused suite re-run fresh this session: **10/10 passing**
  (`tests/sec_downgrade_02_privacy_log_tests.rs`). Additionally checked
  this session specifically: every new `eprintln!`/`println!` this
  engagement's commits added to `daemon.rs` (`git diff 8e6be24 940fdab --
  src/daemon.rs`, filtered for address/IP/circuit-ID/session-key-shaped
  content) — the only interpolated value is `Circuit[{}]`, a small
  positional slot index (0/1/2…), the same pre-existing, already-audited
  convention used throughout this file — **no new forbidden field
  introduced.**

**Verdict: both regressions remain fixed and unaffected by any later C3
work.**

## 13. Claim-vs-evidence matrix

| Claim | Code Exists | Runtime Reachable | Test | Runtime Proven | Status |
|---|:---:|:---:|:---:|:---:|---|
| ML-KEM relay capability (real key, authenticated source) | ✅ | ✅ (consensus path) | ✅ (C3-2, 18 tests) | ⚠️ (proven via lib test execution, not a live consensus round) | **Real** |
| `require_v3` config | ✅ | ✅ | ✅ (C3-5/6/7) | ⚠️ (config parsing proven; not exercised inside a running `zero` binary) | **Real** |
| V3 path eligibility | ✅ | ✅ | ✅ (C3-5/6/7, 21 tests) | ⚠️ (proven via lib test execution) | **Real** |
| V3 handshake (client+relay) | ✅ | ✅ (both sides wired) | ✅ (internal `handshake_runtime.rs` test — cannot currently run, §10) | ❌ | **Real code, not runtime-provable today** |
| — transcript binding to live consensus | ✅ (mechanism) | ⚠️ (bound value hardcoded, not the real tip) | — | ❌ | **Mechanism real, cryptographic purpose defeated** |
| V3 forward data | ✅ | ✅ (any packet type) | — (no live packet-transit test exists) | ❌ | **Real code, not runtime-provable today** |
| V3 backward data (ICMP) | ✅ | ✅ | — | ❌ | **Real code, not runtime-provable today** |
| V3 backward data (general IP) | ❌ | ❌ (confirmed unreachable, §8) | — | ❌ | **Not implemented** |
| 1320 B WireCell geometry | ✅ | ✅ | ✅ (spec vectors, pre-existing) | N/A (structural constant, not a runtime event) | **Real** |
| No downgrade (`require_v3=true`) | ✅ | ✅ (VPN/daemon circuits) | ✅ (C3-5/6/7 no-downgrade audit) | ⚠️ | **Real for daemon circuits; does not extend to hidden services (§4)** |
| No Sphinx under `require_v3` (daemon circuits) | ✅ | ✅ (confirmed unreachable in the data path) | ✅ | ⚠️ | **Real, with one caveat** (health-monitor ping still sends Sphinx, §11) |
| No privacy log leakage | ✅ | ✅ | ✅ (Critical-2, 10 tests) | ⚠️ | **Real** |

(⚠️ in the "Runtime Proven" column means: proven via real, non-mocked
code execution in a test — genuine evidence — but not proven inside a
running, fully-built `zero` binary end-to-end, because that binary does
not build, §9-§10.)

## 14. Remaining blockers

1. **`cargo check --bin zero` fails** (6 pre-existing errors) — blocks
   building the actual binary at all. Pre-dates every C3 phase; not this
   engagement's to fix per every prior report's own scope limits, but it
   is the single blocker standing between "code is correct" and "runtime
   is proven."
2. **`cargo test --lib` fails to compile as a whole** (22 pre-existing
   errors in unrelated modules) — blocks running the one internal test
   that would prove a real two-endpoint V3 handshake.
3. **Hidden-service circuits are entirely outside `require_v3`'s
   guarantee** (§4, §10) — a real scope gap, not a bug in what C3-5/6/7
   built.
4. **Transcript binding is a cryptographic no-op** (§6) — pre-existing,
   confirmed still present, inherited unchanged by `build_one_circuit_v3`.
5. **General (non-ICMP) backward data has no implementation at the exit**
   (§8) — pre-existing, confirmed still present, affects every V3 circuit
   regardless of `require_v3`.
6. **Health-monitor liveness ping is not V3-aware** (§11) — a new finding
   from this audit, plausible but not runtime-confirmed (§10 explains why
   it cannot be).
7. The relay→DirAuth descriptor-submission channel remains the
   already-documented, already-decided-pending-an-ADR gap from
   `C3-3_C3-4_ARCHITECTURAL_DECISION.md` — unaffected by, and orthogonal
   to, this audit.

## 15. Recommended next phase

In priority order, as evidenced by this audit (not a new design proposal —
each item traces directly to a numbered blocker above):

1. **Fix the `cargo check --bin zero` blockers** (item 1) — this alone
   would upgrade every "⚠️ Runtime Proven" row in §13 to a real,
   demonstrable, in-binary test, and would let item 2's internal
   handshake-roundtrip test actually run.
2. **Fix the `cargo test --lib` whole-crate compile blockers** (item 2) —
   independently valuable even before item 1, since it would let
   `test_v3_handshake_runtime_roundtrip` and the rest of this crate's
   substantial internal test suite run for the first time.
3. **Decide, explicitly, whether hidden services are in `require_v3`'s
   scope** (item 3) — if yes, `hs_circuit.rs` needs its own V3 handshake
   variant (a real, nontrivial follow-on task, not a small patch); if no,
   this should be stated in `require_v3`'s own documentation rather than
   left as an unstated gap, since "require every circuit hop to be V3
   capable" (the field's own doc comment, `config.rs:76-77`) currently
   overstates what it guarantees.
4. **Implement general-IP backward forwarding at the V3 exit** (item 5) —
   the single largest gap between "a V3 circuit was established" and "a
   V3 circuit is useful for anything but ping," and entirely independent
   of `require_v3`.
5. Address items 4, 6, and 7 as scheduling allows — none blocks the
   others, and none was introduced by this engagement's own work.

---

# V3 RUNTIME PARTIALLY PROVEN

Every code-level claim this audit set out to check was independently
re-derived from the current source, not trusted from a prior report, and
the large majority hold: configuration, capability sourcing, path
eligibility, and circuit-builder dispatch are real, correctly wired, and
free of the specific downgrade paths this audit searched for in the
VPN/daemon circuit-construction chain, backed by 71 real, freshly re-run,
passing tests. Two categories of finding prevent a stronger verdict: (a)
**newly surfaced, code-confirmed gaps** this audit is the first to
document precisely — hidden-service circuits sit entirely outside
`require_v3`'s guarantee, transcript binding to the live consensus is
cryptographically inert, general (non-ICMP) backward data has no exit-side
implementation, and the health-monitor's liveness ping is not V3-aware —
and (b) the **actual `zero` binary does not compile**, and the crate's own
internal test suite does not compile as a whole either, so no claim in
this document — including this audit's own — can be upgraded from
"verified in source and via real library-level test execution" to
"observed running end-to-end," for reasons that predate this engagement
and were out of every prior phase's stated scope to fix.

Not committed. Not pushed. No implementation phase begun.
