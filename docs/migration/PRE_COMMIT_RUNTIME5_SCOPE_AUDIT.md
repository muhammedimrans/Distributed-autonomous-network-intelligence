# Pre-Commit Scope Audit — Runtime-5 (Relay Mixing + Client Backward Replay)

**Baseline:** `2b03d55` (merged, pushed)
**Audited state:** uncommitted working tree on `claude/zero-protocol-v3-audit-8kxac9`
**Scope:** verify the entire Runtime-5 diff before it is committed. Read-only audit; no source was modified as part of this pass.

---

## 1. Scope audit

### `git status`

```
Changes not staged for commit:
	modified:   src/daemon.rs
	modified:   src/mix_local.rs
	modified:   src/node_loop.rs

Untracked files:
	docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
	docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md
	docs/migration/POST_MERGE_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_RUNTIME4_V3_CONFORMANCE_AUDIT.md
	docs/migration/RUNTIME-5_RELAY_MIXING_AND_BACKWARD_REPLAY_COMPLETION_REPORT.md
	tests/runtime5_relay_mixing_and_backward_replay_tests.rs
```

### `git diff --stat`

```
 src/daemon.rs    | 45 +++++++++++++++++++++++++++++++++++++++++++++
 src/mix_local.rs | 20 ++++++++++----------
 src/node_loop.rs | 54 ++++++++++++++++++++++++++++++++++++++++++++++++++----
 3 files changed, 105 insertions(+), 14 deletions(-)
```

### `git diff --check`

No output, exit code 0 — no whitespace-error/conflict-marker artifacts in the diff.

### Hunk classification

| File | Hunk | Class |
|---|---|---|
| `src/daemon.rs` | `CircuitCore` struct: add `v3_bwd_replay` field | **B** — backward replay protection |
| `src/daemon.rs` | `impl CircuitCore`: add `check_v3_bwd_replay()` | **B** |
| `src/daemon.rs` | V3 return-cell handling: call `check_v3_bwd_replay` before peel/open | **B** |
| `src/daemon.rs` | 4× `CircuitCore { … }` construction sites: initialize `v3_bwd_replay` | **B** |
| `src/node_loop.rs` | add `const V3_MIX_QUEUE_MAX` | **A** — relay mixing |
| `src/node_loop.rs` | V3 intermediate-hop forward arm: replace immediate `send_to` with bounded `reply::forward()` enqueue | **A** |
| `src/mix_local.rs` | `flush_mix_queue`: remove per-packet `eprintln!` logging dest address + payload first byte | **C** — privacy correction |
| `tests/runtime5_relay_mixing_and_backward_replay_tests.rs` (new) | 20 tests | **D** — tests |
| `docs/migration/RUNTIME-5_RELAY_MIXING_AND_BACKWARD_REPLAY_COMPLETION_REPORT.md` (new) | — | **E** — Runtime-5 documentation |
| `docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` (untracked) | — | **F — UNEXPECTED/UNRELATED** |
| `docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md` (untracked) | — | **F — UNEXPECTED/UNRELATED** |
| `docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md` (untracked) | — | **F — UNEXPECTED/UNRELATED** |
| `docs/migration/POST_MERGE_V3_RUNTIME_CONFORMANCE_AUDIT.md` (untracked) | — | **F — UNEXPECTED/UNRELATED** |
| `docs/migration/POST_RUNTIME4_V3_CONFORMANCE_AUDIT.md` (untracked) | — | **F — UNEXPECTED/UNRELATED** |

The five `F`-classified files are leftover untracked reports from earlier tasks in this engagement (pre-C3, post-C3, post-Runtime-4, post-merge audits) that were written to disk under an explicit "do not commit" instruction and never committed. They are **not** part of the Runtime-5 diff and are excluded from staging per the "do not silently include old untracked documents" instruction. `src/circuit.rs` was not modified by Runtime-5 (no hunk to classify there); `src/daemon.rs` was modified, and every hunk in it is Runtime-5 Part B work.

---

## 2. Relay mixing

Traced `node_loop.rs`'s V3 Data-cell intermediate-hop forward arm end to end:

authentication (`verify_header_mac`, pre-existing, unchanged) → peel (unchanged) → `cell.serialize().to_vec()` → **bound check** (`mix_queue.len() >= V3_MIX_QUEUE_MAX` → discard, no panic, no response) → `crate::reply::forward(&socket, &mut mix_queue, &policy, cell_bytes, downstream_addr, bind, morph)` → shared `mix_queue`/`MixPolicy` → `Exp::sample` delay (capped at `1.5/lambda_ms`) → `flush_mix_queue` shuffle → `socket.send_to`.

Confirmed:
- No immediate `send_to` remains on the V3 intermediate-hop path — the old two-line immediate send was fully replaced.
- `reply::forward` is the exact function classical L3 traffic already uses (same call shape as the pre-existing call site at `node_loop.rs:1127`); `mix_queue`, `policy` (`MixPolicy::for_level(level)`), `bind`, `morph_enabled`/`morphed_peers` are all pre-existing shared state, not newly introduced — no second mixing system.
- Queue is bounded: `V3_MIX_QUEUE_MAX = 4096`, checked before enqueue; overflow discards via `event_discard(DiscardReason::Malformed)`, not a panic or observable response.
- No unbounded per-CID state was added — `mix_queue` remains one shared, bounded queue; no per-circuit queue was introduced.
- Cell geometry: `cell.serialize()` still returns `[u8; 1320]` (`.to_vec()` only changes the container type for `reply::forward`'s `Vec<u8>` parameter, not the byte length). 1320-byte wire geometry unchanged.
- `policy.mixing_enabled == false` (L1/L2) path inside `reply::forward` sends immediately — matches this arm's pre-Runtime-5 behavior for those levels exactly; only L3 (where mixing was always intended) newly delays.

## 3. Backward replay

Traced `daemon.rs`'s V3 return-WireCell handling:

circuit identified via `circ` (the already-locked `CircuitCore` for this CID/session) → `verify_header_mac` (auth, pre-existing) → **`circ.check_v3_bwd_replay(cell.routing.sequence)`** (new) → only on success: `client_peel_and_open_return_cell` (decrypt/peel/open) → TUN write.

Confirmed:
- Correct sequence number: `cell.routing.sequence`, the WireCell's own routing-header sequence field (unchanged field, not newly derived).
- Correct CID/session association: `v3_bwd_replay` lives on `CircuitCore` itself, so the check is inherently scoped to the circuit that owns the `circ` guard — no cross-circuit sharing.
- Duplicate rejection, stale/out-of-window rejection, valid-higher-sequence acceptance: all delegated verbatim to `SlidingReplayWindow::check_and_insert`, the same primitive `node_loop.rs`'s relay-side `V3RelaySession.replay` already uses for the forward direction (`grep` confirms `crate::replay::SlidingReplayWindow::new()` at `node_loop.rs:1331` predates Runtime-5). No new replay algorithm.
- Circuit rotation resets state: all 4 `CircuitCore` construction sites (`build_one_circuit`, `build_one_circuit_v3`, `build_one_circuit_tls`, and the in-place rotation assignment `mc.circuits[0] = CircuitCore { … }`) initialize `v3_bwd_replay` fresh — confirmed by diff, no site reuses an old window.
- Concurrent access safety: `Arc<std::sync::Mutex<SlidingReplayWindow>>`, same interior-mutability pattern already used by this struct's `sphinx_reply_keys` field, accessed through the existing `RwLock` read-guard pattern on `circ`.
- Rejection happens before the expensive AEAD peel/open (`client_peel_and_open_return_cell`), after auth — a replayed cell is still MAC-valid so auth alone can't reject it, but the check is the very next gate before decryption.

## 4. Privacy

Diff-wide search for peer-address, destination, circuit-ID, or payload logging introduced by Runtime-5: none. The one logging-related hunk (`mix_local.rs`) is a **removal**, not an addition — it deletes a pre-existing `eprintln!` that printed the destination `SocketAddr` and the payload's first byte (both CLAUDE.md-forbidden fields: "destination addresses or ports", "payload bytes"). The surviving aggregate line (`println!("[mix] ⇒ Flushing {} packet(s)", ready.len())`) logs only a count, unchanged from before.

Scope of the fix: limited to exactly the leak Runtime-5 exposed. That `eprintln!` predated Runtime-5, but `flush_mix_queue` was, before this change, reached only by classical (non-V3) traffic; Runtime-5's Part A is what newly routes V3 relay-hop WireCells through this same function for the first time, so the pre-existing leak would have newly applied to V3 traffic had it been left in place. No other line in `mix_local.rs`, `node_loop.rs`, or `daemon.rs` was touched for privacy reasons, and no new log/metric/telemetry call was added anywhere in the diff beyond the pre-existing `crate::obs::event_*` calls (`event_discard`, `event_forward_relay`, `event_transport_send_failed`) — all coarse, non-identifying, already part of the `obs` module's existing vocabulary.

## 5. No legacy reintroduction

`git diff | grep -inE "MSG_SPHINX|MSG_SPHINX_REPLY|SphinxPacket|legacy reverse routing|legacy mix queue"` — **no matches** (the diff introduces none of these).

Current tree (`src/node_loop.rs`, `src/daemon.rs`, `src/mix_local.rs`) still contains `MSG_SPHINX` references, but every one is either a comment referring to the *classical* (non-V3) Sphinx path for contrast, or the pre-existing classical Sphinx forward/ping code itself (`node_loop.rs:2294`'s `MSG_SPHINX` branch, `daemon.rs`'s classical ping/TUN-dispatch blocks) — none of it sits on the `require_v3` V3 path, and none of it was added or modified by this diff. No V3 code path depends on `MSG_SPHINX`, `SphinxPacket`, or the legacy reverse-route/legacy mix-queue mechanisms.

## 6. Protected subsystems

`git diff --name-only` → exactly `src/daemon.rs`, `src/mix_local.rs`, `src/node_loop.rs`. A targeted grep for hidden-service (`hs_relay`), onion-crypto/WireCell (`onion`, `wire_cell`), directory/consensus (`directory`, `consensus`, `dirauth`), ZDIL (`zdil`), and health-monitor (`health`) file paths against the changed-file list returns **zero matches**. Combined with the hunk-by-hunk classification in §1 (every hunk is A/B/C, none touches anything outside the `CircuitCore` struct/replay wiring and the V3 relay-forward arm), this confirms Runtime-5 did not alter: Critical-1, Critical-2, C3-1, C3-2, C3-5/6/7, Runtime-2, Runtime-3, Runtime-4, DirAuth architecture, ML-KEM identity, consensus transcript, health-monitor dispatch, TCP/UDP return architecture, WireCell format, onion crypto, hidden-service code, or ZDIL.

## 7. Tests

Recompiled the current (uncommitted) lib via `cargo build --lib` and re-ran every suite against the fresh rlib using the established rustc-direct-compile technique (`--test-threads=1`):

| Suite | Result |
|---|---|
| Runtime-5 (new) | 20/20 ok |
| Critical-1 | 13/13 ok |
| Critical-2 | 10/10 ok |
| C3-1 | 9/9 ok |
| C3-2 | 18/18 ok |
| C3-5/6/7 | 21/21 ok |
| Runtime-2 | 10/10 ok |
| Runtime-3 | 10/10 ok |
| Runtime-4 | 18/18 ok |

**Regression total: 109/109 — matches expected baseline exactly.** Combined with Runtime-5's own 20/20: **129/129 tests passing** against the current uncommitted diff.

## 8. Build

| Check | Result | vs. merged baseline (`2b03d55`) |
|---|---|---|
| `cargo check --lib` | clean, 55 warnings | unchanged |
| `cargo check --bin zero` | 2 errors (both pre-existing `record_handshake_err` — `daemon.rs:3978`, `daemon.rs:4351`), 61 warnings | unchanged — identical error count and content |
| `cargo test --all-targets` | blocked by the same pre-existing `cargo check --bin zero` errors (test-target build fails before any test runs) | unchanged — pre-existing, not caused by this diff |
| `cargo clippy --lib --all-features -- -D warnings` | 144 errors, 0 in `daemon.rs`/`node_loop.rs`/`mix_local.rs` | all pre-existing, none in touched files |
| `cargo clippy --bin zero --all-features -- -D warnings` | same 144 lib errors (clippy halts at the lib stage before ever reaching bin-specific checks, since `-D warnings` fails the build there) | unchanged |

No unrelated blocker was touched or fixed, per instruction.

---

## 9. Recommendation

**SAFE TO COMMIT**

All Runtime-5 hunks are correctly scoped to relay mixing (A), backward replay (B), and one incidental, in-scope privacy fix (C), plus tests (D) and documentation (E). Five untracked files from earlier, unrelated tasks were identified and are excluded from staging. No legacy reintroduction, no protected-subsystem modification, 129/129 tests passing, build/clippy state unchanged from the merged baseline in every touched and untouched file alike.
