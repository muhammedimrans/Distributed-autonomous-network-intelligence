# Pre-Commit Final Audit — Dead-Code Cleanup

**Baseline:** `60c8b41` (`fix(hidden-service): harden replay and telemetry`)
**Diff inspected:** `git diff 60c8b41..working-tree` (11 tracked files changed: 33 insertions, 577 deletions; 2 files deleted). Untracked `docs/migration/*.md` report files excluded from this diff — not part of the commit (see §5).

---

## 1–2. Full diff, hunk by hunk, classified

| File | Hunk(s) | Classification |
|---|---|---|
| `src/exit_policy.rs` | entire file (−331) | **dead-code deletion** |
| `src/observability.rs` | entire file (−168) | **dead-code deletion** |
| `src/lib.rs` | `-pub mod exit_policy;` / `-pub mod observability;` (−2) | **directly required module cleanup** |
| `src/main.rs` | `-mod exit_policy;` / `-mod observability;` (−2) | **directly required module cleanup** |
| `tests/phase1a_zdil_types_tests.rs` | 1 line, `zero_protocol_web`→`zero_protocol` | **test-harness repair** |
| `tests/phase5_path_selection_tests.rs` | 4 lines, `zero_protocol_web`→`zero_protocol` (import block + one inline path) | **test-harness repair** |
| `tests/phase6_traffic_shaping_tests.rs` | 8 lines, `zero_protocol_web`→`zero_protocol` (imports + 4 inline `packet::` paths) | **test-harness repair** |
| `tests/phase7_anonymous_credentials_tests.rs` | 4 lines, `zero_protocol_web`→`zero_protocol` | **test-harness repair** |
| `tests/phase4_transport_bridge_tests.rs` | 8 import lines `zero_protocol_web`→`zero_protocol`; `wire_cell::CELL_SIZE`→`CELL_TOTAL_LEN` at declaration + 4 use sites | **test-harness repair** |
| `tests/phase8_mtu_exit_hs_tests.rs` | import line drop (`use zero_protocol::exit_policy::*;`) + crate-name fix on remaining 2 imports; deletion of `test_exit_policy_hardened_comprehensive` (25 lines) | **test-harness repair** + **directly required module cleanup** (test exclusively exercised the deleted module) |
| `tests/phase9_economics_accounting_tests.rs` | import line drop (`use zero_protocol::observability::*;`) + crate-name fix on remaining 2 imports; deletion of `test_observability_schema_and_redaction` (14 lines) | **test-harness repair** + **directly required module cleanup** |

No hunk in the diff falls outside these four categories. **Zero "unexpected" hunks.** No hunk touches production runtime logic, wire format, crypto, or any file not named above.

## 3. Confirmed ZERO changes to named-critical subsystems

`git diff 60c8b41 --stat` restricted to each named path returns empty for all of:

- `src/daemon.rs`
- `src/node_loop.rs`
- V3 WireCell/onion crypto (`src/wire_cell.rs`, `src/sphinx.rs`, `src/pq_kdf.rs`, `src/packet.rs`)
- `require_v3` (no file implementing/consuming this config flag appears in the diff)
- DirAuth/DHT (`src/dirauth/`, `src/dht.rs`)
- ZDIL (`src/zdil/`)
- Hidden-service architecture (`src/hidden_service.rs`, `hs_circuit.rs`, `hs_client.rs`, `hs_listener.rs`, `hs_relay.rs`, `hs_v3.rs`, `hs_vanguard.rs`, `intro_circuit.rs`, `intro_point.rs`, `rendezvous.rs`, `rendezvous_circuit.rs`)
- Sphinx-compatibility modules (`src/sphinx.rs`, `src/reply.rs`, `src/mix_local.rs`, `src/forwarder.rs`)

Confirmed by direct command:
```
git diff 60c8b41 --stat -- src/daemon.rs src/node_loop.rs src/wire_cell.rs src/sphinx.rs \
  src/reply.rs src/mix_local.rs src/pq_kdf.rs src/packet.rs src/forwarder.rs src/dirauth \
  src/dht.rs src/zdil src/hidden_service.rs src/hs_*.rs src/intro_*.rs src/rendezvous*.rs
```
→ no output (zero changes).

## 4. Regression matrix re-run (153/153, established baseline)

All suites recompiled fresh against a newly rebuilt `libzero_protocol.rlib` and run via direct `rustc --extern` invocation (required — see §6):

| Suite | Result |
|---|---|
| Critical-1 (`sec_downgrade_01_handshake_tests`) | 13/13 pass |
| Critical-2 (`sec_downgrade_02_privacy_log_tests`) | 10/10 pass |
| C3-1 (`c3_1_l4_retirement_tests`) | 9/9 pass |
| C3-2 (`c3_2_mlkem_relay_capability_tests`) | 18/18 pass |
| C3-5/6/7 (`c3_5_6_7_v3_eligibility_tests`) | 21/21 pass |
| Runtime-2 (`runtime2_transcript_binding_tests`) | 10/10 pass |
| Runtime-3 (`runtime3_v3_health_monitor_tests`) | 10/10 pass |
| Runtime-4 (`runtime4_general_tcp_udp_return_tests`) | 18/18 pass |
| Runtime-5 (`runtime5_relay_mixing_and_backward_replay_tests`) | 20/20 pass |
| Hidden-Service Security Hardening | 9/9 pass |
| Hidden-Service Master Phase | 15/15 pass |
| **Total** | **153/153 — identical to established baseline, zero regressions** |

Plus the 7 repaired harness files: `phase1a` 3/3, `phase6` 8/8, `phase9` 3/3 clean; `phase4` 8/10, `phase5` 9/10, `phase7` 3/6, `phase8` 4/5 — all four partial results reproduce the exact same failing test names recorded in `FINAL_LEGACY_CODE_CLEANUP_COMPLETION_REPORT.md` §3 (pre-existing, unrelated to this cleanup).

## 5. Build / test / clippy vs. pre-cleanup baseline

| Check | Result | vs. baseline |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | Matches (−1 from 55, consistent with `observability.rs` removal) |
| `cargo check --bin zero` | 2 errors, both `record_handshake_err` not found (`daemon.rs:3978,4351`), 60 warnings | **Identical** to baseline — pre-existing, documented in `FINAL_BUILD_BLOCKER_INVESTIGATION.md`, explicitly out of scope |
| `cargo test --all-targets` | Fails to build 2 targets: bin `zero` (same 2 errors above) and test `phase1i_zdil_adversarial_simulation_tests` (27 errors, e.g. `DirAuthKnowledgeAggregator::new` not found) | `git diff` confirms **zero changes** to `tests/phase1i_zdil_adversarial_simulation_tests.rs` or `src/zdil/` — pre-existing ZDIL test-harness breakage, not introduced by this cleanup |
| `cargo clippy --all-targets --all-features -- -D warnings` | Fails to build 2 targets: lib (143 pre-existing style-lint errors, e.g. deprecated `chacha20::cipher::Array::from_slice`, `manual_clamp`) and lib test (71 pre-existing ZDIL test-compile errors under `--all-features`, e.g. `Drop`-type struct-update-syntax moves in `src/zdil/*`) | Grepped clippy output for `exit_policy`, `observability`, `zero_protocol_web` — **zero matches**. Neither failing target's errors reference any file this cleanup touched. |

None of the `cargo test --all-targets` / `cargo clippy` failures are new or caused by this cleanup — both are pre-existing, previously-documented blockers (`record_handshake_err`, ZDIL test-module compile breaks) that predate `60c8b41` and remain explicitly out of scope per this engagement's own prior investigations ("Do NOT modify ZDIL").

## 6. Methodology note

`cargo test`/`cargo test --all-targets` cannot run to completion while the `record_handshake_err` bin blocker exists (cargo builds the `zero` binary target as part of the workspace regardless of which test is requested). All 153 baseline-suite executions above therefore used the established direct-rustc-against-`libzero_protocol.rlib` compilation technique used throughout this engagement, not `cargo test`.

---

## VERDICT

**SAFE TO COMMIT.**

The diff contains exactly four hunk classes (dead-code deletion, test-harness repair, directly-required module cleanup, and their overlap in the two edited test files) and nothing else. Zero changes to any named-critical subsystem. 153/153 established regression tests pass. `cargo check --lib` clean. `cargo check --bin zero` unchanged from baseline (pre-existing, out-of-scope blocker). `cargo test --all-targets` and `cargo clippy --all-targets --all-features -- -D warnings` both fail only at pre-existing, unrelated blockers (bin `record_handshake_err`, ZDIL test-module compile breaks) that this cleanup did not introduce and does not touch — confirmed via `git diff` showing zero changes to any file those failures originate in.
