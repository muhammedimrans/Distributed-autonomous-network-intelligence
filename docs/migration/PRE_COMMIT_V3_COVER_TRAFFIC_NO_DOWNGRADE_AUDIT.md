# Pre-Commit Audit — V3 Cover-Traffic No-Downgrade Fix

**Baseline:** `17c435b` (`fix(reputation): classify V3 handshake failures`)
**Nature:** read-only audit. No code was modified during this audit — findings below re-verify the fix described in `docs/migration/V3_COVER_TRAFFIC_NO_DOWNGRADE_COMPLETION_REPORT.md`.

---

## 1–2. Diff scope — every hunk inspected

`git diff 17c435b --stat` for tracked files: **exactly one file changed** — `src/daemon.rs` (+16/−0). Plus two new untracked files: `tests/v3_cover_traffic_no_downgrade_tests.rs`, `docs/migration/V3_COVER_TRAFFIC_NO_DOWNGRADE_COMPLETION_REPORT.md`.

The entire `src/daemon.rs` diff is **one hunk**, inserting 16 lines (a comment block + a 3-line `if circ.is_v3_ready() { continue; }` guard) immediately after `let circ = c.get(sphinx_idx);` in the L3 cover-traffic task inside `start_vpn`. Zero lines removed, zero lines modified elsewhere in the file. This is precisely and exclusively **V3 cover-traffic gating** — no other hunk class is present (no test-file edits inside `daemon.rs` itself; the two other deliverables are the new test file and the new report, confirmed separately below).

## 3. Confirmed contents

- `src/daemon.rs`: the gating fix only, as described above.
- `tests/v3_cover_traffic_no_downgrade_tests.rs`: new file, 6 focused structural tests (verified compiling and passing, §5).
- `docs/migration/V3_COVER_TRAFFIC_NO_DOWNGRADE_COMPLETION_REPORT.md`: new file, the completion report.

No other file appears in the diff or is proposed for staging.

## 4. Zero changes to named-critical subsystems

```
git diff 17c435b --stat -- src/handshake_runtime.rs src/handshake_engine.rs src/transcript.rs \
  src/reputation.rs src/wire_cell.rs src/crypto.rs src/onion_fwd.rs src/forwarder.rs src/reply.rs \
  src/sphinx.rs src/mix_local.rs src/node_loop.rs src/replay.rs src/hidden_service.rs src/hs_*.rs \
  src/intro_*.rs src/rendezvous*.rs src/dirauth src/dht.rs src/zdil src/exit_policy.rs src/observability.rs
```
→ empty output. Confirms zero changes to: handshake (`handshake_runtime.rs`, `handshake_engine.rs`), transcript binding (`transcript.rs`), reputation (`reputation.rs` — the `17c435b` implementation is completely untouched), `WireCell` (`wire_cell.rs`), onion cryptography (`crypto.rs`, `onion_fwd.rs`), TCP/UDP return path (`forwarder.rs`, `reply.rs`), relay mixing (`mix_local.rs`), replay protection (`replay.rs`), hidden services (all 11 frozen files), DirAuth/DHT, ZDIL, and legacy-file deletion (`exit_policy.rs`/`observability.rs` remain deleted from the `b2860aa` cleanup, no new diff there).

**Health monitor** and **relay mixing**, both of which partly live inside `daemon.rs`/`node_loop.rs`: `node_loop.rs` has zero diff (covered above); `daemon.rs`'s entire diff is the single isolated cover-traffic hunk (§1–2) — the health-monitor ping task and any mixing-adjacent code elsewhere in `daemon.rs` are untouched, confirmed by the single-hunk inspection itself (no other location in the file differs from `17c435b`).

## 5. Tests and build — re-run fresh

| Suite | Result |
|---|---|
| `v3_cover_traffic_no_downgrade_tests` (new) | **6/6 pass** |
| `handshake_reputation_policy_tests` | 10/10 pass |
| Critical-1 | 13/13 pass |
| Critical-2 | 10/10 pass |
| C3-1 | 9/9 pass |
| C3-2 | 18/18 pass |
| C3-5/6/7 | 21/21 pass |
| Runtime-2 | 10/10 pass |
| Runtime-3 | 10/10 pass |
| Runtime-4 | 18/18 pass |
| Runtime-5 | 20/20 pass |
| Hidden-Service Security Hardening | 9/9 pass |
| Hidden-Service Master Phase | 15/15 pass |
| **Total** | **169/169 — zero regressions** |

| Build check | Result | vs. `17c435b` baseline |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | Unchanged |
| `cargo check --bin zero` | **0 errors** | Unchanged |
| `cargo build --bin zero` | Succeeds; `target/debug/zero` (171 MB ELF executable) produced | Unchanged |
| `cargo test --all-targets` | Fails to build one pre-existing ZDIL test target (this run: `phase1i_zdil_adversarial_simulation_tests`, 27 errors; non-deterministic which ZDIL file surfaces first, as documented in every prior audit this session) | Pre-existing — confirmed via `git diff` showing zero changes to any ZDIL file |
| `cargo clippy --all-targets --all-features -- -D warnings` | Fails: `lib` (143 errors), `lib test` (71 errors) — identical counts to every prior baseline this engagement has recorded | Pre-existing — grepped clippy output for the changed `daemon.rs` line range and the new test file, zero matches |

No unrelated failure was fixed, per instruction.

## FINAL VERDICT

**SAFE TO COMMIT**

The diff is exactly one isolated 16-line insertion in `src/daemon.rs`'s L3 cover-traffic task, plus one new test file and one new report — nothing else. Zero changes to any named-critical subsystem (handshake, transcript, reputation, WireCell, onion crypto, TCP/UDP return path, health monitor, relay mixing, replay protection, hidden services, DirAuth/DHT, ZDIL, or legacy-file deletion state). 169/169 tests pass. `cargo check --bin zero` remains 0 errors and a real binary still builds. `cargo test --all-targets`/clippy fail only at confirmed pre-existing, unrelated blockers untouched by this diff.
