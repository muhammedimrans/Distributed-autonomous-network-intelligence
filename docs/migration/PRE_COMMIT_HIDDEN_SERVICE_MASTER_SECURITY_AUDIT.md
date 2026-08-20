# Pre-Commit Scope Audit — Hidden-Service Master Security Phase

**Baseline:** `09f88d0` (`fix(hidden-service): remove circuit identifier telemetry leak`)
**Audited state:** uncommitted working tree on `claude/zero-protocol-v3-audit-8kxac9`
**Authoritative report:** `docs/migration/HIDDEN_SERVICE_MASTER_SECURITY_AND_V3_COMPLETION_REPORT.md`

---

## 1. `git status`

```
Changes not staged for commit:
	modified:   src/hs_listener.rs
	modified:   src/hs_relay.rs
	modified:   src/intro_point.rs
	modified:   src/obs.rs
	modified:   src/rendezvous.rs
	modified:   src/replay.rs
	modified:   tests/hidden_service_security_hardening_tests.rs

Untracked files:
	docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
	docs/migration/HIDDEN_SERVICE_MASTER_SECURITY_AND_V3_COMPLETION_REPORT.md
	docs/migration/POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md
	docs/migration/POST_MERGE_V3_RUNTIME_CONFORMANCE_AUDIT.md
	docs/migration/POST_RUNTIME4_V3_CONFORMANCE_AUDIT.md
	tests/hidden_service_master_phase_tests.rs
```

Branch is 2 commits ahead of `origin` (unrelated to this phase — from the two prior, already-pushed-pending commits `8a3b49c`/`09f88d0`).

## 2. `git diff --check`

Exit code 0, no output — no whitespace-error or conflict-marker artifacts.

## 3. `git diff --stat`

```
 src/hs_listener.rs                               |  21 ++--
 src/hs_relay.rs                                  |  31 ++++--
 src/intro_point.rs                               |  10 +-
 src/obs.rs                                       |  25 +++++
 src/rendezvous.rs                                | 119 +++++++++++++++++++++++
 src/replay.rs                                    |  23 ++++-
 tests/hidden_service_security_hardening_tests.rs |  11 ++-
 7 files changed, 213 insertions(+), 27 deletions(-)
```

## 4. Hunk classification

| File | Hunks | Class |
|---|---|---|
| `src/replay.rs` | `ReplayWindow::with_capacity`, per-instance `window_size` field, `Clone`/`Debug` derive | **Replay protection** |
| `src/rendezvous.rs` | `SPLICE_REPLAY_WINDOW_CAPACITY`, `splice_content_hash`, `SpliceForward`, `RendezvousEntry.splice_replay` field (both construction sites), `check_splice_and_replay` | **Replay protection** |
| `src/hs_relay.rs` | Splice-forwarding arm now calls `check_splice_and_replay` instead of `get_other_circuit`, handles `Forward`/`Replay`/`NotSpliced` | **Replay protection** |
| `src/obs.rs` | `hs_unexpected_intro_messages` counter + `event_hs_unexpected_intro_message()`, `ObsSnapshot` field, `snapshot()`/`render_prometheus()` wiring | **Telemetry/privacy hardening** |
| `src/intro_point.rs` | Removed service-pubkey-prefix log line from `register()` | **Telemetry/privacy hardening** |
| `src/hs_listener.rs` | Removed `HsMessage` Debug-dump; removed raw pubkey from wrong-service error string | **Telemetry/privacy hardening** |
| `tests/hidden_service_security_hardening_tests.rs` | One test updated to match the new (post-Part-2) splice-forwarding call shape | **Tests** |
| `tests/hidden_service_master_phase_tests.rs` (new, untracked) | 15 tests covering replay protection and telemetry fixes | **Tests** |
| `docs/migration/HIDDEN_SERVICE_MASTER_SECURITY_AND_V3_COMPLETION_REPORT.md` (new, untracked) | — | **Documentation** |

Every hunk in every file falls into exactly one of: replay protection, telemetry/privacy hardening, tests, documentation. **Zero unexpected/unrelated hunks.**

The five other untracked `docs/migration/*.md` files (`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`, `POST_C3_V3_RUNTIME_CONFORMANCE_AUDIT.md`, `POST_C3_V3_RUNTIME_REMEDIATION_PLAN.md`, `POST_MERGE_V3_RUNTIME_CONFORMANCE_AUDIT.md`, `POST_RUNTIME4_V3_CONFORMANCE_AUDIT.md`) are leftover reports from earlier, unrelated read-only tasks in this engagement and are excluded from staging, per instruction.

## 5. Forbidden-content verification

```
$ git diff --name-only | grep -iE "wire_cell|require_v3|handshake_engine|handshake_runtime|dirauth|directory\.rs|node_ads|zdil|daemon\.rs|node_loop\.rs"
(no output, exit 1)

$ git diff --diff-filter=D --name-only
(no output — zero deletions)
```

Confirmed absent from the diff: hidden-service V3 migration, `require_v3`, `WireCell`, the general V3 VPN runtime (`handshake_engine.rs`, `handshake_runtime.rs`), DirAuth/consensus code (`directory.rs`), DHT (`node_ads.rs`), ZDIL, `daemon.rs`, `node_loop.rs`, and any legacy-file deletion. `hs_circuit.rs`, `hs_v3.rs`, `intro_circuit.rs`, `rendezvous_circuit.rs`, `hs_vanguard.rs`, and `hidden_service.rs` are also untouched (not in the file list at all).

`rendezvous::get_other_circuit` now has zero callers (superseded within this same diff by `check_splice_and_replay`) but was **not deleted** — confirmed present in the diff only as unused, not removed — per the explicit instruction to preserve it as a future cleanup item.

## 6. Test re-run (fresh lib rebuild)

| Suite | Result |
|---|---|
| Hidden-Service Master Phase (new) | 15/15 ok |
| Hidden-Service Security Hardening (Part A, updated) | 9/9 ok |
| Critical-1 | 13/13 ok |
| Critical-2 | 10/10 ok |
| C3-1 | 9/9 ok |
| C3-2 | 18/18 ok |
| C3-5/6/7 | 21/21 ok |
| Runtime-2 | 10/10 ok |
| Runtime-3 | 10/10 ok |
| Runtime-4 | 18/18 ok |
| Runtime-5 | 20/20 ok |

**Total: 153/153 — matches the expected count exactly.**

## 7. Build/clippy comparison

| Check | Result | vs. baseline (`09f88d0`) |
|---|---|---|
| `cargo check --lib` | clean, 55 warnings | unchanged |
| `cargo check --bin zero` | 2 errors (pre-existing `record_handshake_err`, `daemon.rs:3978,4351`), 61 warnings | unchanged, identical content |
| `cargo test --all-targets` | blocked by the same pre-existing bin errors before any test target builds | unchanged, pre-existing |
| `cargo clippy --lib --all-features -- -D warnings` | 144 errors, **zero in any of the 6 touched source files** | unchanged count, all pre-existing |
| `cargo clippy --bin zero --all-features -- -D warnings` | same 144 lib errors (halts before bin-specific checks) | unchanged |

No unrelated baseline blocker was touched or fixed.

---

## Recommendation

**SAFE TO COMMIT**

Every hunk is correctly scoped to replay protection, telemetry/privacy hardening, tests, or documentation. No forbidden subsystem was touched. No file was deleted. `rendezvous::get_other_circuit` was correctly left in place, unused, as instructed. 153/153 tests pass, matching the expected count exactly. Build and clippy state is unchanged from baseline in every touched and untouched file alike.
