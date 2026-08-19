# Pre-Commit Runtime-4 Scope Audit

Read-only audit. No code was modified while producing this document. Nothing
committed, nothing pushed, Runtime-5 not started.

Baseline: `21e3569` ("feat(runtime): move V3 health monitoring off Sphinx" —
the latest committed Runtime-3 commit). Runtime-4 (general TCP/UDP V3
backward/return data plane) is implemented but uncommitted, per
`docs/migration/RUNTIME-4_GENERAL_TCP_UDP_RETURN_COMPLETION_REPORT.md`.

---

## `git status` / `git diff --check` / `git diff --stat`

```
On branch claude/zero-protocol-v3-audit-8kxac9
Changes not staged for commit:
	modified:   src/circuit.rs
	modified:   src/daemon.rs
	modified:   src/forwarder.rs
	modified:   src/lib.rs
	modified:   src/main.rs
	modified:   src/node_loop.rs
	modified:   src/onion_bwd.rs

Untracked files:
	docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
	docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md
	docs/migration/RUNTIME-4_GENERAL_TCP_UDP_RETURN_COMPLETION_REPORT.md
	src/bwd_reassembly.rs
	tests/runtime4_general_tcp_udp_return_tests.rs
```

`git diff --check`: clean, no whitespace errors, exit 0.

`git diff --stat` (tracked files only):

```
 src/circuit.rs   |   6 ++
 src/daemon.rs    |  46 ++++++++--
 src/forwarder.rs | 258 ++++++++++++++++++++++++++++++++++++++++++++++++++++++-
 src/lib.rs       |   1 +
 src/main.rs      |   1 +
 src/node_loop.rs |  55 ++++++++++--
 src/onion_bwd.rs |  46 +++++++++-
 7 files changed, 393 insertions(+), 20 deletions(-)
```

Plus two new tracked-once-added files: `src/bwd_reassembly.rs` (242 lines)
and `tests/runtime4_general_tcp_udp_return_tests.rs` (422 lines).

## Hunk classification

**Every tracked-file hunk and every new file was read in full.** Classification:

| File | Hunks | Class |
|---|---|---|
| `src/lib.rs` | `pub mod bwd_reassembly;` | 1 — TCP/UDP return-path implementation |
| `src/main.rs` | `mod bwd_reassembly;` | 1 — TCP/UDP return-path implementation |
| `src/circuit.rs` | `V3RelaySession.bwd_sequence: Arc<AtomicU64>` field + doc comment | 1 — TCP/UDP return-path implementation |
| `src/onion_bwd.rs` | `build_exit_return_cell_with_nonce` gains `flags`/`segment_id` params; `build_exit_return_cell` now delegates to new `build_exit_return_cell_segment`; new `build_exit_return_cell_segment` fn | 1 — TCP/UDP return-path implementation |
| `src/forwarder.rs` | New `ExitForwarder::forward_packet_v3`, new `V3ReplyCtx` struct, new `send_v3_backward_ip`/`send_v3_segment` fns; `build_udp_reply_ip`/`build_tcp_reply_ip` visibility `fn` → `pub(crate) fn` | 1 — TCP/UDP return-path implementation |
| `src/node_loop.rs` | Boot-time `policy` → `exit_policy` rename (scope-hoist, avoids collision with pre-existing unrelated `MixPolicy policy`); `V3RelaySession` construction gains `bwd_sequence: ...AtomicU64::new(1)`; TCP/UDP exit-dispatch branch replacing the `ExitTrafficKind::Other`-only fallthrough | 1 — TCP/UDP return-path implementation |
| `src/daemon.rs` | New `let mut bwd_reassembler = BackwardReassembler::new()`; V3 return-cell handling now feeds `(hdr, chunk)` through the reassembler before the pre-existing IP-packet-check/TUN-inject/logging block, which is otherwise byte-for-byte unchanged | 1 — TCP/UDP return-path implementation |
| `src/bwd_reassembly.rs` (new) | Entire file — `BackwardReassembler`, `Fed`, `MAX_SEGMENTS`, `REASSEMBLY_TIMEOUT`, 7 inline unit tests | 1 — TCP/UDP return-path implementation |
| `tests/runtime4_general_tcp_udp_return_tests.rs` (new) | Entire file — 18 tests | 2 — Runtime-4 tests |
| `docs/migration/RUNTIME-4_GENERAL_TCP_UDP_RETURN_COMPLETION_REPORT.md` (new) | Entire file | 3 — Runtime-4 documentation |

**No hunk falls into class 4 (unexpected/unrelated).** Every change in the
tracked-file diff and every line of both new source/test files is
attributable to the general TCP/UDP return-path task. `git diff --name-only`
lists exactly 7 tracked files, none of which are outside `src/{lib,main,
circuit,onion_bwd,forwarder,node_loop,daemon}.rs` — confirmed by grepping
the full file list against every named excluded subsystem
(`zdil|dirauth|hidden_service|hs_client|hs_relay|dht|handshake_engine|
handshake_runtime|transcript|replay\.rs|sphinx\.rs|credentials|node_ops|
directory\.rs`): zero matches.

**Finding (not class 4, but flagged for visibility):** three untracked docs
predate Runtime-4 and are not part of its diff — `CRITICAL3_V3_RUNTIME_
SELECTION_PLAN.md` (2026-08-17, the C3-5/6/7 planning document),
`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md` and `POST_C3_V3_RUNTIME_
REMEDIATION_PLAN.md` (both 2026-08-18, the audit/plan that scoped Runtime-4
itself). All three are leftover documentation debt from prior phases that
was never committed alongside Runtime-3's own commit — not Runtime-4's
output, not touched by Runtime-4, and inert (no source-code effect either
way). They do not block Runtime-4's own commit but should be a conscious
inclusion/exclusion decision when staging, not swept in by an unqualified
`git add -A`.

## Explicit verification of Runtime-4 properties

- **TCP request → Exit → external destination → response → V3 backward
  WireCell**: confirmed. `forward_packet_v3`'s TCP branch (`forwarder.rs`)
  connects via real `TcpStream::connect`, writes the request payload,
  reads the response in a loop, and wraps each read via
  `build_tcp_reply_ip` → `send_v3_backward_ip` → a real
  `onion_bwd::build_exit_return_cell_segment` WireCell sent to
  `ctx.upstream`. Independently verified end-to-end against a real local
  TCP echo server in `tcp_request_response_round_trips_through_a_real_v3_backward_cell`
  (18/18 Runtime-4 tests pass, re-confirmed this session).
- **UDP request → response → V3 backward WireCell**: confirmed, same
  structure, `udp_request_response_round_trips_through_a_real_v3_backward_cell`
  against a real local UDP echo server.
- **CID/flow association**: confirmed. `V3ReplyCtx.cid` is captured from
  the originating `V3RelaySession.cid` at dispatch time and threaded
  unchanged into every `build_exit_return_cell_segment` call for that
  flow — a reply can only ever carry the CID of the circuit that issued
  the request. `v3_relay_session_carries_an_independent_backward_sequence_counter`
  and the TCP/UDP round-trip tests both assert `cell.routing.cid == cid`.
- **Backward authentication**: confirmed unchanged. Every V3 return cell
  is still MAC-verified client-side via `verify_header_mac` before
  `client_peel_and_open_return_cell` is even attempted (`daemon.rs`,
  unchanged call site, now simply followed by the new reassembly step on
  success). `tampered_backward_header_is_rejected` and
  `tampered_backward_payload_is_rejected` both pass.
- **Replay protection — verify explicitly, reported precisely**:
  *forward*-direction replay protection at the relay (`sess.replay.
  check_and_insert(cell.routing.sequence)`, `node_loop.rs:1377`, pre-
  existing and unmodified) is intact and runs before any TCP/UDP request
  ever reaches `forward_packet_v3` — a replayed forward request cell for
  a TCP/UDP flow is rejected before exit-forwarding is attempted. However,
  **there is no client-side backward-direction replay window wired into
  the actual runtime**: `daemon.rs` contains zero references to
  `SlidingReplayWindow`/`ReplayWindow` anywhere in its V3 return-cell
  handling (confirmed by direct grep). This is a **pre-existing condition,
  not a Runtime-4 regression** — the same gap already existed for ICMP's
  backward path before this phase, and Runtime-4 neither introduced nor
  worsened it; it also did not fix it, since doing so was not part of
  this phase's explicit task list and would touch client-side inbound
  packet handling well beyond "thread two existing wire fields through."
  The Runtime-4 test `replayed_backward_cell_sequence_is_rejected_by_the_
  shared_replay_window` demonstrates the `SlidingReplayWindow` primitive
  itself rejects a repeated sequence number in isolation — it does **not**
  demonstrate that the live runtime invokes that check on inbound backward
  cells, because it doesn't. Recorded here as a genuine, pre-existing gap
  worth a future phase's attention, not as a Runtime-4 defect.
- **MTU/MSS enforcement**: confirmed. TCP reads bounded to
  `MAX_BWD_IP_LEN - 40`; any payload up to `MAX_BWD_IP_LEN` (1220 B) goes
  out unsegmented; larger payloads are split via
  `RedundancyHeader.segment_id`/`FLAG_SEGMENT_CONTINUES`, bounded to 8
  segments, dropped in full if that bound would be exceeded.
  `mtu_boundary_exactly_max_bwd_ip_len_succeeds` and
  `oversized_single_backward_payload_is_rejected_at_the_primitive_level`
  both pass; `CELL_TOTAL_LEN == 1320` reconfirmed unchanged.
- **Safe Exit policy**: confirmed. `forward_packet_v3` calls
  `policy.check_ip(dst_ip, dst_port)` before any `TcpStream::connect` or
  UDP `send_to`, using the same `ExitPolicy` the classical/SOCKS5 path
  already enforces — no duplicate, no weakened copy.
  `forward_packet_v3_enforces_exit_policy_before_connecting` passes.
- **Stale-flow cleanup**: confirmed bounded. TCP: RST/FIN → immediate
  `tcp_conns` removal; EOF (`read() == 0`) or `TCP_IDLE_TIMEOUT` (300 s)
  → removal. UDP: per-flow listener task bounded by `UDP_IDLE_TIMEOUT`
  (30 s) between datagrams. Reassembly: `BackwardReassembler` prunes any
  slot older than `REASSEMBLY_TIMEOUT` (5 s) on every `feed()` call,
  verified by `expired_incomplete_set_is_discarded_silently`. No new
  unbounded map keyed by client IP was introduced. Circuit-teardown
  itself does not proactively purge these structures — this mirrors the
  classical path's own `ForwardTable::expire()`-only design and is
  documented, not silently new.
- **Cross-CID rejection**: confirmed.
  `cross_cid_backward_cell_is_rejected` builds a cell under session A's
  keys and shows `verify_header_mac` fails under session B's keys — a
  different circuit cannot be fooled into accepting another circuit's
  reply.
- **No legacy return path from `require_v3` traffic**: confirmed. Full
  sweep (below) of `MSG_SPHINX_REPLY`/`reply.rs`/`sphinx_routes`/
  `compute_reply_mac` shows every remaining occurrence lives strictly
  inside the classical `msg_type == MSG_SPHINX (0x05)` /
  `msg_type == MSG_SPHINX_REPLY (0x08)` branches, structurally disjoint
  from the V3 branch's `buf[0] == PROTOCOL_VERSION (0x30)` gate on both
  the relay (`node_loop.rs`) and client (`daemon.rs`, which `continue`s
  after handling a `0x30`/`0x03` cell, never falling through to the
  `0x08` check). `forwarder.rs`'s two `compute_reply_mac` call sites are
  inside the pre-existing classical `forward_packet` (line 631) only;
  the new `forward_packet_v3` (line 892) contains none of the four terms.
  `v3_exit_dispatch_has_zero_reachable_legacy_return_path_terms` and
  `node_loop_tcp_udp_exit_dispatch_uses_v3_forwarder_not_legacy` both pass.

## Verified ZERO changes to excluded subsystems

`git diff --name-only` against baseline `21e3569` lists exactly:
`src/circuit.rs`, `src/daemon.rs`, `src/forwarder.rs`, `src/lib.rs`,
`src/main.rs`, `src/node_loop.rs`, `src/onion_bwd.rs`. Grepping that list
against every excluded-subsystem pattern
(`zdil|dirauth|hidden_service|hs_client|hs_relay|dht|handshake_engine|
handshake_runtime|transcript|replay\.rs|sphinx\.rs|credentials|node_ops|
directory\.rs`) returns **zero matches**. Explicitly, by name:

- Runtime-2 transcript binding (`transcript.rs`, the consensus-hash
  extraction chain in `daemon.rs`/`node_loop.rs`'s handshake path) — not
  in the diff; Runtime-4's `daemon.rs`/`node_loop.rs` hunks are confined
  to the V3 return-Data-cell block and the boot-time policy-load block
  respectively, nowhere near the CREATE-handshake transcript code.
- Runtime-3 health monitoring (`node_loop.rs`'s health-probe cell
  handling, `V3RelaySession` liveness fields) — `V3RelaySession` gained
  exactly one new field (`bwd_sequence`); every pre-existing field
  (`created_at`, `last_active`, etc.) is untouched.
- Critical-1 downgrade protection (handshake confirmation-MAC dispatch)
  — not in the diff.
- Critical-2 privacy logging (`obs.rs`, forbidden-field scrubbing) —
  `obs.rs` is not in the diff; `ExitTrafficKind::Tcp`/`Udp` variants used
  by Runtime-4 already existed pre-Runtime-4 (confirmed: `obs.rs` diff is
  empty, and grepping the enum shows `Icmp, Tcp, Udp, Other` already
  present) — Runtime-4 only started exercising two pre-existing variants,
  it defined no new telemetry surface.
- C3-1 L4 removal — not in the diff.
- C3-2 ML-KEM identity — not in the diff.
- C3-5/6/7 `require_v3`/path eligibility — not in the diff; the boot-time
  `policy` → `exit_policy` rename in `node_loop.rs` touches only the
  exit-policy-logging block and its later Runtime-4 call site, never the
  `require_v3` capability/eligibility code paths (which live in
  `directory.rs`/`config.rs`, neither touched).
- ZDIL — not in the diff.
- DirAuth — not in the diff.
- DHT/NodeAd — not in the diff.
- Hidden services (`hs_client.rs`, `hs_relay.rs`, `hidden_service.rs`) —
  not in the diff. (`hs_relay.rs` still contains its own
  `MSG_SPHINX_REPLY`/`sphinx_routes` usage, pre-existing and untouched —
  correctly out of Runtime-4's scope per the remediation plan's Gap 5.)
- WireCell cryptographic primitives (`exit_seal`, `apply_layer`,
  `wire_cell.rs`'s MAC/AEAD code) — confirmed untouched. The only
  `onion_bwd.rs` change is two new trailing parameters threaded through
  `build_exit_return_cell_with_nonce` into `exit_seal`'s pre-existing
  `flags`/`segment_id` parameters (which `exit_seal` already accepted;
  no caller had ever passed non-zero values). `exit_seal`'s and
  `apply_layer`'s own bodies are byte-for-byte unchanged in the diff.
  `wire_cell.rs` is not in the diff at all.
- No unrelated legacy deletion — confirmed. `git diff --stat` shows only
  20 deletions total across all 7 files, all of which are lines rewritten
  in place (e.g. `let policy = ...` → `let exit_policy = ...`, the
  `if let Ok((_hdr, ip_pkt))` restructure in `daemon.rs`) — no file,
  function, or module was removed. `build_udp_reply_ip`/`build_tcp_reply_ip`
  had their visibility widened (`fn` → `pub(crate) fn`) but their bodies
  are unchanged and they remain called from the classical `forward_packet`
  exactly as before.

## Regression suites re-run fresh this session

All eight suites compiled (rlib-linked against the current uncommitted
tree) and run with `--test-threads=1`:

| Suite | Result |
|---|---|
| Runtime-4 (`runtime4_general_tcp_udp_return_tests`) | 18/18 ok |
| Runtime-3 (`runtime3_v3_health_monitor_tests`) | 10/10 ok |
| Runtime-2 (`runtime2_transcript_binding_tests`) | 10/10 ok |
| C3-5/6/7 (`c3_5_6_7_v3_eligibility_tests`) | 21/21 ok |
| C3-2 (`c3_2_mlkem_relay_capability_tests`) | 18/18 ok |
| Critical-1 (`sec_downgrade_01_handshake_tests`) | 13/13 ok |
| Critical-2 (`sec_downgrade_02_privacy_log_tests`) | 10/10 ok |
| C3-1 (`c3_1_l4_retirement_tests`) | 9/9 ok |

**109/109 tests pass, zero failures, zero regressions.**

## Build / test / clippy vs. baseline

- `cargo check --lib`: clean, 55 warnings — identical before and after
  Runtime-4's changes (re-confirmed this session).
- `cargo check --bin zero`: same 2 pre-existing errors
  (`record_handshake_err` not found on `ReputationStore`,
  `daemon.rs:4301` and `daemon.rs:3929`), 61 warnings — identical before
  and after.
- `cargo test --all-targets`: blocked both before and after Runtime-4.
  Directly confirmed this session by running the exact baseline commit
  (`git stash` to `21e3569`, `cargo test --all-targets`, `git stash pop`
  to restore Runtime-4): at baseline, the `lib test` target alone already
  fails with 22 pre-existing errors — `WirePacketType::ForwardRelay`
  missing variant (`handshake_runtime.rs` test module), `HandshakeError`
  missing `PartialEq` (`handshake_runtime.rs` test module),
  `ConsensusDocument` missing `merkle_knowledge_root` (`directory.rs` test
  module, 3 sites), `V3SessionKeys` missing `seq`/`salt`/`cover`/
  `loop_cover` fields (`onion_fwd.rs` and `onion_bwd.rs`'s own **pre-
  existing** `#[cfg(test)]` modules — confirmed at line 531 of
  `onion_bwd.rs`, structurally distant from and unrelated to Runtime-4's
  `build_exit_return_cell_segment` addition earlier in the same file),
  plus the ZDIL `privacy_filter.rs` `Drop`-move errors. None of these
  live in Runtime-4-authored code. Post-Runtime-4, the same root causes
  persist; which specific integration-test target names get reported
  as "could not compile" in a given `cargo test --all-targets` invocation
  varies run-to-run (observed `phase1a_zdil_types_tests` in one run,
  `phase6_traffic_shaping_tests` + `bin "zero" test` in another) — this is
  scheduler noise from an already-broken build, not a stable regression
  signal, and was reproduced as pre-existing by the direct baseline
  comparison above.
- `cargo clippy --all-targets --all-features -- -D warnings`: blocked
  both before and after Runtime-4 — 144 pre-existing errors at baseline
  (`--lib` scope alone), confirmed again this session via the same
  `git stash` baseline comparison technique used for `cargo test`. One
  baseline finding directly overlaps a function Runtime-4 modified:
  `too_many_arguments` was already flagged on
  `onion_bwd::build_exit_return_cell_with_nonce` at its pre-Runtime-4 arg
  count of 8 (`onion_bwd.rs:218` at baseline, over the 7-arg default
  threshold) — confirmed by running clippy against `21e3569` directly.
  Runtime-4's two new trailing parameters push that function to 10 args
  (same pre-existing lint category, not a new one) and the new
  `build_exit_return_cell_segment` (9 args) adds one further instance of
  the same category. This was reasoned about and consciously not
  refactored in the Runtime-4 completion report (§13) rather than fixed
  as an incidental side effect — reshaping the function's signature (e.g.
  a params struct) was outside this phase's sanctioned scope
  ("thread two existing wire fields through," not "redesign the
  function's signature").

No new build-error class, and no new clippy-error class beyond the single
already-baseline-flagged `too_many_arguments` category on a function
Runtime-4 was always going to touch, was introduced.

## Final recommendation

## **SAFE TO COMMIT**

Every hunk in the diff is attributable to the Runtime-4 general TCP/UDP
return-path task (implementation, tests, or documentation) — zero
class-4/unexpected hunks. All explicitly-requested properties (TCP/UDP
round trip, CID/flow association, backward authentication, MTU/MSS
enforcement, Safe Exit policy, stale-flow cleanup, cross-CID rejection, no
legacy return path) are verified true, with one honestly-flagged
pre-existing gap (no client-side backward-direction replay window in the
live runtime) that predates Runtime-4, is not worsened by it, and is not
silently claimed as fixed. Zero changes reach any of the eleven excluded
subsystems. 109/109 regression tests across eight suites pass. Build and
clippy status are unchanged from baseline in every case that was
independently re-verified against the actual baseline commit this session,
including the one clippy overlap, which is explained rather than hidden.

The three untracked pre-Runtime-4 documentation files
(`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`,
`POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md`,
`POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`) are not part of this
recommendation's scope — they predate Runtime-4 and are neither required
nor forbidden to be included in whatever commit follows; that is a staging
choice, not a safety finding.
