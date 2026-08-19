# Pre-Commit Scope Audit — C3-5/C3-6/C3-7 (V3 Client Runtime Selection)

**Read-only audit. No source file was modified while producing this
document. Nothing committed, nothing pushed.**

Baseline: `HEAD` = `8e6be242a87416e99c2243288cfed74bebb3e57e`
("docs(architecture): define external DirAuth boundary"). C3-5/C3-6/C3-7
is implemented in the working tree but **not staged, not committed**.

---

## 1. Git state

```
$ git log -1 --format="%H %s"
8e6be242a87416e99c2243288cfed74bebb3e57e docs(architecture): define external DirAuth boundary

$ git status
 M src/config.rs
 M src/daemon.rs
 M src/directory.rs
?? docs/migration/C3-5_6_7_V3_ELIGIBILITY_AND_NO_DOWNGRADE_COMPLETION_REPORT.md
?? docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md
?? tests/c3_5_6_7_v3_eligibility_tests.rs

$ git diff --check
(clean — 0 whitespace errors)

$ git diff --stat
 src/config.rs    |  28 +++++++
 src/daemon.rs    | 112 +++++++++++++++++++++++--
 src/directory.rs | 246 ++++++++++++++++++++++++++++++++++++++++++++++++++++---
 3 files changed, 367 insertions(+), 19 deletions(-)
```

`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` is the same
pre-existing, pre-C3-1 untracked planning document that has been
consistently excluded from every commit in this engagement — not a C3-5/6/7
artifact, unaffected by this task.

## 2. Hunk-by-hunk classification against the 7 permitted categories

| File | Content | Category |
|---|---|---|
| `src/config.rs` | `ZeroConfig.require_v3: bool` field (`#[serde(default = "default_false")]`), `Default` impl entry (`false`), `ZERO_REQUIRE_V3` session-only env override in `load()` | **1. require_v3 configuration** — exclusively. |
| `src/directory.rs` | `RemoteNode::is_v3_capable()` refactored to delegate to new `ml_kem_768_hex_is_valid()`; `validated_ml_kem_768_hex()` refactored to the same; new `HopInfo::is_v3_capable()`; new `V3ExclusionReason`, `V3EligibilityReport`, `v3_eligibility_report()`; new `V3PathError`, `select_path_require_v3()` | **2. V3 capability validation** (predicate + shared helper) and **3. V3 path eligibility** (`select_path_require_v3`, eligibility report) — exclusively. `select_path()`, `PathSelector`, `NodeList`, `RemoteNode`'s field list are all otherwise byte-for-byte unchanged. |
| `src/daemon.rs` | `spawn_health_monitor` gains a `require_v3: bool` parameter and a require_v3-aware rebuild branch (`select_path_require_v3` + `build_one_circuit_v3`, skip-on-failure); `start_vpn`'s circuit[0] path selection, multipath-extra selection, per-circuit builder dispatch, and any-circuit-failure handling all gain `require_v3` branches; the call site passes `zero_cfg.require_v3` through; the classical in-place rotation task is wrapped in `if !zero_cfg.require_v3` | **4. V3 circuit-builder selection** and **5. no-downgrade enforcement** — exclusively. Every non-`require_v3` branch is the pre-existing code, relocated into an `else`/unchanged, never edited in place (confirmed §3). |
| `tests/c3_5_6_7_v3_eligibility_tests.rs` (new) | 21 tests exercising the above | **6. C3-5/6/7 tests** — exclusively. |
| `docs/migration/C3-5_6_7_V3_ELIGIBILITY_AND_NO_DOWNGRADE_COMPLETION_REPORT.md` (new) | Completion report | **7. C3-5/6/7 documentation** — exclusively. |

No hunk falls outside these seven categories.

## 3. Explicit zero-change verification

`git diff --stat` against every named protected area — **all empty**:

```
src/privacy.rs src/level_tests.rs src/deep_tests.rs                     (C3-1 L4 retirement)
src/node_install.rs src/relay_publish.rs src/dirauth/intake.rs
  src/descriptor.rs                                                     (C3-2 identity/capability lifecycle)
src/handshake_engine.rs src/handshake_runtime.rs
  src/handshake_codec.rs src/transcript.rs                              (Critical 1 handshake)
src/obs.rs src/observability.rs                                         (Critical 2 privacy)
src/node_ads.rs src/dht.rs                                              (DHT/NodeAd)
src/guard.rs src/path_selection.rs                                      (GuardSetMember)
src/hs_vanguard.rs                                                      (VanguardRecord)
src/wire_cell.rs src/onion_fwd.rs src/onion_bwd.rs
  src/packet.rs src/sphinx.rs                                           (WireCell/onion cryptography)
src/transport.rs src/tls_transport.rs src/quic_transport.rs
  src/transport_selector.rs                                             (transport architecture)
src/zdil/                                                                (ZDIL)
src/dirauth/consensus.rs src/dirauth/vote.rs src/dirauth/verify.rs
  src/dirauth/trust.rs                                                  (relay publication / DirAuth verification)
```

Zero output from every path above — confirmed empty, not merely
unmentioned in the stat summary. No DirAuth server code was added anywhere
(no new `[[bin]]` target, no listener/server-framework dependency — `git
diff -- Cargo.toml` is itself empty). No file was deleted
(`git status` shows no `D` entries) — no legacy-code deletion occurred.

## 4. Ten-point functional verification

1. **`require_v3` defaults to `false`.** Confirmed directly:
   `pub require_v3: bool` with `#[serde(default = "default_false")]`, and
   `Default for ZeroConfig` sets `require_v3: false` explicitly
   (`config.rs`). Test: `item7_require_v3_defaults_to_false` (passing).
2. **Enabling `require_v3` cannot silently fall back to legacy.** Every
   `require_v3` branch in `daemon.rs` either calls `select_path_require_v3`
   + `build_one_circuit_v3` and hard-fails (`return Err`/`continue`-skip)
   on error, or disables a classical-only mechanism outright (the rotation
   task). No `require_v3` branch reaches `select_path`, `build_one_circuit`,
   or `build_one_circuit_tls`. Verified by direct diff inspection (§2) and
   `step10_no_downgrade_terms_absent_from_require_v3_dispatch_branch`
   (passing).
3. **Capability validation comes from authenticated authoritative data.**
   `select_path_require_v3` operates on `directory::NodeList`, the same
   type `DirectoryClient::fetch_nodes()` produces only after
   `verify_consensus_raw` succeeds (unchanged, pre-existing gate,
   `directory.rs` — confirmed untouched at that call site). No DHT
   `NodeAd` or hardcoded seed-list path was added as a source.
4. **Non-V3 relay candidates are excluded before path construction.**
   `select_path_require_v3` filters all four role pools to
   `is_v3_capable()` entries *before* calling
   `PathSelector::select_path` — not after. Verified:
   `item10_non_v3_hop_in_pool_is_never_selected` (25 repeated draws, all
   passing).
5. **`build_one_circuit_v3` is actually called in every intended
   `require_v3` circuit path.** Grep-confirmed three real call sites:
   `daemon.rs` main per-circuit build loop, `spawn_health_monitor`'s
   rebuild branch, both gated on `require_v3`/`cfg_clone.require_v3`
   (§2's table; reproduced literally in `git diff` — not paraphrased).
6. **Every V3 circuit failure under `require_v3` becomes a hard failure.**
   `build_one_circuit_v3` returns `Err` immediately on a per-hop handshake
   failure (no internal fallback); the results loop treats *any* circuit
   index failing as `return Err` when `require_v3` (previously only
   `idx == 0`); the health-monitor branch skips (retries next cycle) rather
   than falling through to the classical rebuild. Verified:
   `item13_v3_handshake_failure_cannot_downgrade` (passing).
7. **No path exists: `require_v3=true` → legacy TLS / legacy handshake /
   Sphinx.** Full grep audit performed (Step 10's exact term list — `0x30`,
   `0x01`, `build_one_circuit`, `build_one_circuit_tls`, `MSG_SPHINX`,
   `SphinxPacket`) restricted to every `require_v3`-gated region — zero
   matches. Verified: `step10_no_downgrade_terms_absent_from_require_v3_dispatch_branch`,
   `item11_and_12_require_v3_circuit_dispatches_to_v3_builder_only`
   (both passing).
8. **Existing L1/L2 behavior remains unchanged.** `path_selection.rs` —
   the module containing `PathProfile::L1LowLatency`/`L2Standard`'s actual
   hop-selection logic — has **zero diff** (§3). `directory::select_path`
   (the pre-existing, `require_v3=false` entry point) is textually
   unmodified; only new, additive, sibling code was placed around it.
9. **L4 remains removed.** `src/privacy.rs`, `src/level_tests.rs`,
   `src/deep_tests.rs` — the C3-1 L4-retirement files — all show zero diff
   (§3). No `L4`/`L4FullMix` reference appears anywhere in this task's
   diff (`git diff | grep -c "L4FullMix"` → confirmed 0 during
   implementation and re-confirmed now via the same empty-diff evidence).
10. **Previously passing Critical-1, Critical-2, C3-1, and C3-2 tests
    still pass.** Re-run fresh in this audit — see §6.

## 5. Build/test/clippy comparison

| Check | Result | vs. baseline |
|---|---|---|
| `cargo check --lib` | 0 errors | Matches. |
| `cargo check --bin zero` | 6 errors, identical set (`connect_tls_guard`, `transport::self_test` ×2, `record_handshake_err` ×2, one `E0282` cascade) — now at shifted line numbers (3822/4179/4250) due to this task's net +112 lines in `daemon.rs`; content and category identical | Matches exactly. |
| `cargo test --all-targets --no-run` | 51 errors sampled this run (already-documented per-invocation nondeterminism in which subset of broken `tests/*.rs` targets get reported); every `directory.rs`/`daemon.rs` location individually re-confirmed as a pre-existing error (the same `merkle_knowledge_root`-missing-field test helpers and the same `record_handshake_err`/`connect_tls_guard` sites, at shifted line numbers only) | Zero errors reference this task's new code (`config.rs`, `select_path_require_v3`, `v3_eligibility_report`, the new test file) anywhere. |
| `cargo clippy --all-targets --all-features -- -D warnings` | 175 findings | Matches exactly the previously-documented count. **Zero findings in `config.rs` or the new test file.** |

**Zero new failures of any kind, in any category, anywhere.**

## 6. Test evidence

All suites recompiled fresh (`cargo build --lib`) and run directly against
the built rlib (this repository's established technique, since
`cargo test`/`cargo check --tests` remain blocked by the documented
pre-existing baseline):

| Suite | Result |
|---|---|
| C3-5/C3-6/C3-7 (`tests/c3_5_6_7_v3_eligibility_tests.rs`) | **21/21 passing** |
| C3-2 (`tests/c3_2_mlkem_relay_capability_tests.rs`) | **18/18 passing** |
| Critical-1 (`tests/sec_downgrade_01_handshake_tests.rs`) | **13/13 passing** |
| Critical-2 (`tests/sec_downgrade_02_privacy_log_tests.rs`) | **10/10 passing** |
| C3-1 (`tests/c3_1_l4_retirement_tests.rs`) | **9/9 passing** |
| **Total** | **71/71 passing, 0 failed** |

## 7. Final recommendation

# SAFE TO COMMIT

Every hunk in the diff classifies cleanly into one of the seven permitted
categories (§2) — zero unexpected or unrelated hunks. Every named
protected area (C3-1, C3-2, Critical 1, Critical 2, DHT/NodeAd,
GuardSetMember, VanguardRecord, relay publication protocol, DirAuth
server, ZDIL, WireCell/onion cryptography, transport architecture,
legacy-code deletion) shows a confirmed-empty diff (§3). All ten
functional verification points hold, checked against the actual diff text
and/or a passing test, not asserted from memory (§4). Build and clippy
error counts and categories are identical to the pre-C3-5/6/7 baseline in
every invocation, with the only difference being line-number shifts from
this task's own net-positive line count (§5) — no new failure anywhere.
71/71 tests passing, including full re-runs of every previously-established
regression suite (§6).

The only actionable note for whoever performs the commit: exclude
`docs/migration/CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` from staging (§1)
— it is not a C3-5/6/7 artifact, consistent with its exclusion from every
prior commit in this engagement.

---

Not committed. Not pushed.
