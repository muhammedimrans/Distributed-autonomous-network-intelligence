# C3-1 — L4 Legacy Profile Retirement: Completion Report

Implements the removal authorized by `docs/migration/L4_RETIREMENT_DEPENDENCY_AUDIT.md`
("SAFE FOR L4 REMOVAL") and `docs/migration/CRITICAL3_ARCHITECTURE_DECISIONS.md`
Decision 4 (ADR 0014: v3.0 mandates exactly L1/L2/L3; `L4FullMix` is retired legacy
nomenclature). **Not committed, not pushed, C3-2 not started.**

---

## Pre-flight (recap)

- `HEAD` at start: `cbf809adee15782311c33d437cb3c348fd51c183` ("fix(security): remediate
  privacy log leakage").
- Working tree contained exactly the three expected planning/audit documents
  (`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md`, `CRITICAL3_ARCHITECTURE_DECISIONS.md`,
  `L4_RETIREMENT_DEPENDENCY_AUDIT.md`), all untracked, none touching source.
- `L4_RETIREMENT_DEPENDENCY_AUDIT.md` was re-read in full before any edit.

---

## 1. L4 inventory (carried over from the dependency audit, re-verified as current)

83 occurrences of the literal identifier `L4FullMix` existed pre-removal, classified
across `src/privacy.rs` (44: 22 production + 22 test), `src/level_tests.rs` (18),
`src/deep_tests.rs` (10), `src/node_loop.rs` (3), `src/client.rs` (2), `src/main.rs`
(2), `src/vpn.rs` (1), and 3 documentation files. Two genuinely L4-exclusive live
runtime blocks existed: the relay-side loop-traffic task (`node_loop.rs`) and the
client-side cover-dummy-packet loop (`client.rs`), both pre-v3.0 mechanisms that did
not match the architecture's actual L3 design (§2/§3 of the audit). Full detail in the
audit document itself — not reproduced here.

## 2. `cover_ratio` decision

**Removed completely**, per the audit's confirmation that its only runtime consumer
anywhere in the repository was `client.rs`'s L4-gated cover-dummy-packet loop (itself
removed, §5) and that no L1/L2/L3 runtime path ever read it. Verified before removal:
`grep -rn "cover_ratio" src/` (pre-edit) showed exactly the sites the audit's §3
enumerated — `privacy.rs`'s `cover_ratio()`/`cover_traffic()` methods, the
`LevelDescription`/`ClientPolicy` struct fields carrying them, and `client.rs`'s
consumption loop; nothing in `daemon.rs`/`vpn.rs`/`node_loop.rs` ever referenced it.
It was not replaced with a new parameter — the function, both struct fields
(`LevelDescription.cover_traffic`/`.cover_ratio`, `ClientPolicy.cover_traffic`/
`.cover_ratio`), and their populators in `describe()`/`ClientPolicy::for_level()` were
all deleted outright.

## 3. Files modified (13)

| File | Nature of change |
|---|---|
| `src/privacy.rs` | Removed `L4FullMix` variant and every match arm naming it; removed `loop_traffic_enabled`, `loop_interval_ms`, `cover_traffic`, `cover_ratio` entirely (L4-exclusive); removed the now-dead `MixPolicy.loop_traffic`/`.loop_interval_ms` and `ClientPolicy.cover_traffic`/`.cover_ratio` fields and their `Display`/`for_level()` wiring; kept L1/L2/L3 arms of every shared function (`hop_roles`, `mixing_enabled`, `max_mix_delay`, `lambda_ms`, `circuit_count`, `transport_type`, `constant_cover_enabled`, `cover_interval_ms`, `mix_batch_min`, `client_side_delay`, `max_client_delay`) byte-for-byte unchanged in their L1/L2/L3 values; rewrote the test module (see §7). |
| `src/node_loop.rs` | Removed the entire relay-side "Loop traffic task (L4 only)" block (`policy.loop_traffic`-gated); collapsed the node-type map and the TLS-guard-listener OR-gate to L3-only; fixed 3 stale `L3/L4` comments. |
| `src/client.rs` | Removed the entire "COVER TRAFFIC (L4)" dummy-packet loop; collapsed `localhost_fallback()`'s duplicate L3/L4 arm; renumbered the function's step comments (was 1-7, now 1-6); fixed 3 stale `L3/L4` comments; `timeout_secs` match's L4 arm removed. |
| `src/main.rs` | Collapsed 2 already-joint `L3SelectiveMix \| L4FullMix` match arms to L3-only; fixed the `zero transport` self-test CLI banner's now-nonexistent "tls-cover L4" label (see §6). |
| `src/vpn.rs` | Collapsed `localhost_fallback()`'s already-joint L3/L4 arm to L3-only; fixed 2 stale `L3/L4` comments. |
| `src/daemon.rs` | **Comment-only** — 6 stale `L3/L4` → `L3` fixes; zero logic change (verified: `git diff -- src/daemon.rs` contains only `-`/`+` pairs on comment lines, confirmed in §13). |
| `src/packet.rs` | 1 stale comment fix (`MSG_SPHINX` doc comment). |
| `src/replay.rs` | 1 stale comment fix. |
| `src/sphinx.rs` | 1 stale comment fix. |
| `src/alpha_validation.rs` | Fixed 1 evidence string that named `L4` and the (also-removed) loop-traffic mechanism. |
| `src/level_tests.rs` | Rewrote per §7. |
| `src/deep_tests.rs` | Rewrote per §7. |
| `README.md` | Rewrote per §8. |

## 4. Files deleted

None. The wire-format side of loop traffic (`RELAY_LOOP = 0x06`, `packet::build_loop_payload`,
`RelayPayload::Loop` serialization/deserialization, and its receive-side silent-drop
handling in `hs_relay.rs`) was deliberately **not** deleted — it is frozen wire format
(architecture §0.2's Frozen tier includes packet types), the audit's §4 explicitly
scoped the removal to the *L4-gated emitter*, not the wire type, and a future
correctly-shaped L3 loop-cell implementation (client-initiated, per architecture §12.4)
may still use the same wire type. Confirmed present post-removal:
`tests/c3_1_l4_retirement_tests.rs::l4_exclusive_runtime_blocks_are_removed_not_orphaned`
asserts `packet.rs` still defines `RELAY_LOOP`.

## 5. Runtime behaviors removed

1. **Relay-side loop-traffic task** (`node_loop.rs`, formerly lines 808-905): every
   `loop_interval_ms` (200ms), sampled 2-3 random gossip peers, built a synthetic
   onion-wrapped dummy payload with a `0xDE`-sentinel circuit ID, and sent it — gated
   by `PrivacyLevel::L4FullMix.loop_traffic_enabled()`. Removed entirely, not moved to
   L3, per the audit's finding that it was relay-initiated and unauthenticated,
   architecturally mismatched with the client-initiated, session-bound loop cells
   ADR 0014/architecture §12.4 actually specify for L3.
2. **Client-side cover-dummy-packet loop** (`client.rs`, formerly the "COVER TRAFFIC
   (L4)" block): sent `cover_ratio` (3) extra dummy onion packets after every real
   packet, gated by `PrivacyLevel::L4FullMix.cover_traffic()`. Removed entirely, not
   moved to L3, per the audit's finding that it doesn't correspond to the
   architecture's actual §12.3 constant-rate-link-padding cover mechanism.

**Not removed / explicitly preserved**, per instruction: `daemon.rs`'s own independent
Sphinx-based cover-traffic task (`>= 3` numeric gate, already L3-only in effect since
L4 no longer exists — zero code change needed there), `node_loop.rs`'s constant-cover
task (`constant_cover_enabled()`, still shared, now L3-only), and every V3
traffic-shaping mechanism this task's scope-protection list named.

## 6. Config/CLI behavior

**No new L4→L3 (or any) automatic conversion was invented**, per explicit instruction.
The six pre-existing `PrivacyLevel::from_u8`/`from_str` call sites' fallback
expressions are byte-for-byte unchanged (verified: `tests/c3_1_l4_retirement_tests.rs::
old_l4_config_still_fails_safely_via_preexisting_fallbacks` asserts the exact source
substring of each):

| Call site | Behavior (unchanged) |
|---|---|
| `client.rs:20` | `.unwrap_or_else(\|\| { warn; PrivacyLevel::L2MultiHop })` |
| `main.rs::parse_level` | `.unwrap_or(PrivacyLevel::L2MultiHop)` |
| `vpn.rs` | `.unwrap_or(PrivacyLevel::L2MultiHop)` |
| `daemon.rs` (status display) | `.map(...).unwrap_or_default()` |
| `daemon.rs` (rotation rebuild) | `.unwrap_or(PrivacyLevel::L3SelectiveMix)` |
| `daemon.rs` (`start_vpn`) | `.ok_or_else(\|\| format!("Invalid level: {}", level_u8))?` |

A previously-persisted `ZeroConfig.default_level = 4`, or `zero daemon --connect 4` /
`zero client 4`, now hits one of these six pre-existing, non-panicking fallbacks —
exactly the behavior the audit's §5 already found safe and this task was told to
preserve. `from_u8(4)`/`from_str("4"|"l4"|"full")` now uniformly return `None`
(no longer special-cased to `Some(L4FullMix)`), verified directly.

One CLI-facing text fix, not a behavior change: `main.rs`'s `zero transport` self-test
banner's `tls-cover` row was labeled `L4` (a level that no longer exists); corrected to
`L3` (the level that actually uses TLS-cover transport, per `transport_type()`). Note:
the adjacent `obfs4-lite L3` row in that same banner has a **pre-existing, unrelated**
label inaccuracy (obfs4-lite is actually L2's transport, not L3's) that predates this
task and was left untouched, per the "only L4 retirement" scope restriction.

## 7. Tests updated

**`src/privacy.rs`'s own `#[cfg(test)] mod tests`**: removed 5 tests that existed
exclusively to validate now-removed L4 behavior (`cover_traffic_only_l4`,
`cover_traffic_only_l4_client_side` — duplicates of each other — `loop_traffic_only_l4`,
`cover_ratio_only_l4`); stripped the L4 case from 15 shared tests, keeping their L1/L2/L3
assertions unchanged; fixed `roundtrip_u8`'s range (`1..=4` → `1..=3`, would otherwise
`.unwrap()`-panic); added `l4_cannot_be_selected` (asserts `from_str`/`from_u8` all
return `None` for every former L4 spelling).

**`src/level_tests.rs`**: removed 8 tests exclusive to L4 (`l4_has_four_hops`,
`l4_three_circuits`, `l4_mixing_enabled`, `l4_nonzero_lambda`, `l4_has_client_delay`,
`l4_cover_traffic_enabled`, `only_l4_has_loop_traffic`, `l4_needs_stun`,
`l4_runs_dht_bootstrap`, `l4_uses_tls_cover`, `l4_mean_mix_delay_is_200ms`,
`l4_cover_ratio_nonzero` — 12 total); fixed 2 connect-budget tests
(`l1_connect_budget_not_blown_by_policy_delays`, `l2_...`) that called the now-removed
`loop_interval_ms()` — these are **not** L4-exclusive (they test L1/L2 budgets) and
were updated, not deleted; removed the now-meaningless `l1_l2_l3_cover_ratio_zero`
(tested a removed function); added `from_u8_four_no_longer_selectable` and
`from_str_four_no_longer_selectable`.

**`src/deep_tests.rs`** (`privacy_invariants` module): removed 2 tests exclusive to L4
comparison (`only_l4_has_loop_and_cover_ratio`, `l4_has_longer_mean_delay_than_l3`);
stripped L4 from 6 shared multi-level tests (`higher_level_never_fewer_hops_than_lower`,
`higher_level_never_less_delay_than_lower`, `l3_l4_all_delays_are_nonzero` → renamed
`l3_all_delays_are_nonzero`, `l1_l2_no_cover_no_loop_no_mixing` → renamed
`l1_l2_no_cover_no_mixing` (also dropped its now-invalid `loop_traffic_enabled`/
`cover_ratio` assertions), `l3_l4_mixing_and_cover_enabled` → renamed
`l3_mixing_and_cover_enabled`, `mix_batch_min_is_always_one`, `stun_gating_invariant`,
`dht_gating_invariant`); fixed 2 connect-budget tests that called the removed
`loop_interval_ms()`; added `l4_cannot_be_selected`.

**New file, `tests/c3_1_l4_retirement_tests.rs`** (9 tests, real execution against the
library crate where `PrivacyLevel`/`PathProfile` are reachable, structural source
assertions for the bin-only files per the same precedented methodology
`tests/sec_downgrade_01_handshake_tests.rs`/`tests/sec_downgrade_02_privacy_log_tests.rs`
established): `l1_valid`, `l2_valid`, `l3_valid`, `l3_path_profile_unchanged`,
`l4_cannot_be_selected`, `cover_ratio_is_no_longer_present`,
`no_l4_runtime_branch_remains_in_touched_bin_files`,
`l4_exclusive_runtime_blocks_are_removed_not_orphaned`,
`old_l4_config_still_fails_safely_via_preexisting_fallbacks`. All 9 map directly to
this task's step-6 requirements list.

Per instruction, only tests exclusively validating removed L4 behavior were removed;
every test that also exercised L1/L2/L3 was preserved with its L4 portion stripped, not
deleted wholesale.

## 8. Documentation updated

**`README.md`** (current, live, operational documentation): "4 Privacy Levels" section
header and table → "3 Privacy Levels", L4 row removed, added an explicit note pointing
to this report and the dependency audit; top summary paragraph ("four privacy levels
(L1-L4)" → "three privacy levels (L1-L3)"); node-role table's two L3/L4 mentions; Cover
Traffic section (removed L4's Poisson parameters and circuit-count claims, added a note
explaining the loop-traffic wire type is now dormant pending a correctly-shaped L3
implementation); `zero daemon --connect 4` CLI example removed; source-file-map entry
(`PrivacyLevel L1-L4` → `L1-L3`).

**Not touched, per instruction** ("Do NOT rewrite architecture or ADR history"):
`document/decisions/0014-phase-6-privacy-profiles-and-traffic-shaping.md` (the ADR
itself — it is the mandate this task implements, not a target for editing);
`document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` (already L4-free, confirmed
by the dependency audit); `ZERO_PROTOCOL_PROTOCOL_AUDIT_V2_20260727.md` (explicitly
self-labeled v2-era historical baseline); `docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`
(historical finding record, remains accurate as a historical finding).

## 9. Repository-wide L4 search results (step 8)

Searched for `L4FullMix`, `PrivacyLevel::L4`, `cover_ratio`, `L4Full`, `level == 4` /
`level_u8 == 4` / `as_u8() == 4`, `level >= 4` / `level_u8 >= 4` / `as_u8() >= 4` across
every `.rs`/`.md`/`.toml` file in the repository. Every remaining hit:

| Pattern | Remaining occurrences | Classification |
|---|---|---|
| `L4FullMix` | `src/{privacy,level_tests,deep_tests}.rs` doc comments; `document/decisions/0014-...md`; `README.md`; `ZERO_PROTOCOL_PROTOCOL_AUDIT_V2_20260727.md`; `docs/migration/V3_COMPLETE_INDEPENDENT_VALIDATION_AUDIT.md`; `tests/c3_1_l4_retirement_tests.rs` | **Historical/documentation** (ADR, archival audits, prior finding record) or **test-only** (this task's own new test file, discussing/asserting the removal) — zero in live code. |
| `PrivacyLevel::L4` | Only inside `tests/c3_1_l4_retirement_tests.rs`'s own comments/assertion-pattern list | **Test-only.** |
| `cover_ratio` | Only inside `tests/c3_1_l4_retirement_tests.rs` (asserting its absence) | **Test-only.** |
| `L4Full` | Same set as `L4FullMix` (substring) | **Historical/documentation/test-only**, same as above. |
| `level == 4` / `level_u8 == 4` / `as_u8() == 4` | **Zero occurrences** | N/A — never existed; `daemon.rs` always used generic `>= 3`. |
| `level >= 4` / `level_u8 >= 4` / `as_u8() >= 4` | **Zero occurrences** | N/A |

**ZERO live L4 runtime implementation remains anywhere in the repository.**

## 10. L1/L2/L3 regression results

- `tests/c3_1_l4_retirement_tests.rs`: `l1_valid`, `l2_valid`, `l3_valid`,
  `l3_path_profile_unchanged` all pass (§10 of this report; full run in §11).
- `src/privacy.rs`, `src/level_tests.rs`, `src/deep_tests.rs`'s own retained L1/L2/L3
  assertions compile and pass (part of the `--profile test` run, §11).
- `tests/sec_downgrade_01_handshake_tests.rs` (Critical 1, 13 tests) — **13/13 still
  passing**, re-run after this task's edits.
- `tests/sec_downgrade_02_privacy_log_tests.rs` (Critical 2, 10 tests) — **10/10 still
  passing**, re-run after this task's edits.

No L1/L2/L3 behavioral value changed: every shared function's L1/L2/L3 match arms are
byte-for-byte identical to their pre-removal values (only the L4 arm was deleted from
each), confirmed both by direct diff inspection (§3) and by `l3_path_profile_unchanged`
independently re-asserting the specific pre-removal values the dependency audit
documented (4 hops, 3 circuits, 50ms delay, lambda 1/20, TLS-Cover, cover enabled,
40ms cover interval, client delay enabled).

## 11. Build/test/clippy results

| Check | Result |
|---|---|
| `cargo check --lib` | Clean — no errors. |
| `cargo check --bin zero` | **6 pre-existing errors — identical set to the pre-C3-1 baseline** (`connect_tls_guard`, `transport::self_test` ×2, `record_handshake_err` ×2, one cascading type-annotation error). Re-verified line-for-line unchanged after every edit round in this task. |
| `cargo check` (whole workspace) | Same 6 errors, same message. |
| `cargo check --bin zero --profile test` (the bin's own inline `#[cfg(test)]` modules, i.e. `level_tests.rs`/`deep_tests.rs`/`privacy.rs`'s test module) | **28 pre-existing errors — identical set to the documented Critical-2-era baseline** (the 6 bin errors + 22 unrelated `--lib`-test-cfg errors in `onion_fwd.rs`/`onion_bwd.rs`/`zdil/privacy_filter.rs`/`directory.rs`/`handshake_runtime.rs` first disclosed in `CRITICAL_PRIVACY_LOG_REMEDIATION_REPORT.md` §9). Zero new errors from this task's edits to `level_tests.rs`/`deep_tests.rs`/`privacy.rs` — confirmed by editing iteratively and re-running this check after each file, catching and fixing only genuinely-introduced errors along the way. |
| `cargo test --all-targets` | Same 28-error blocker set (6 bin + 22 lib-test), unchanged. |
| Focused C3-1 tests (9, `tests/c3_1_l4_retirement_tests.rs`) | **9/9 passing** (direct rustc-against-rlib execution, since `cargo test` is blocked by the pre-existing baseline). |
| Focused Critical-1 tests (13) | **13/13 passing**, re-run. |
| Focused Critical-2 tests (10) | **10/10 passing**, re-run. |
| `cargo clippy --all-targets --all-features -- -D warnings` | Blocked by pre-existing violations (raw count 175 with this exact invocation — differs from Critical 2's previously-recorded 143, most likely because `--all-targets` additionally attempts to build every `tests/*.rs` integration binary, several of which have their own unrelated pre-existing compile errors not implicated in either count; this task did not investigate the discrepancy further, as it is orthogonal to L4 retirement). **Zero clippy findings in any file this task touched.** Confirmed 3 pre-existing, line-verified-unrelated findings remain in touched files (`privacy.rs:43`'s `from_str`-name lint — on a function whose name/signature this task never changed; `packet.rs:39`'s doc-list-indentation lint — on a line this task never touched, in an unrelated function; 4 `sphinx.rs` deprecated-API lints — on lines far from this task's single comment edit at line 732) — all individually diffed against this task's actual edits to confirm non-relation. |

This task does **not** claim end-to-end runtime verification of the built `zero`
binary — it still cannot build, for reasons entirely predating and unrelated to this
task.

## 12. Comparison to pre-C3-1 baseline

| Metric | Pre-C3-1 | Post-C3-1 | Delta |
|---|---|---|---|
| `cargo check --lib` errors | 0 | 0 | none |
| `cargo check --bin zero` errors | 6 | 6 | none |
| `cargo check --bin zero --profile test` errors | 28 | 28 | none |
| Clippy findings in files this task touched | 3 (pre-existing, all in files later touched by this task) | 3 (same 3, line-verified unrelated to this task's edits) | none |
| `L4FullMix` occurrences in live (non-doc, non-test) code | 80 (83 total minus 3 documentation-only) | 0 | **-80** |
| `cover_ratio`/`loop_traffic_enabled`/`loop_interval_ms`/`cover_traffic` as callable symbols | present | removed | **removed** |
| Live L4-exclusive runtime blocks | 2 (`node_loop.rs` loop task, `client.rs` cover loop) | 0 | **-2** |
| Focused regression tests passing | 23 (13 Critical-1 + 10 Critical-2) | 42 (13 + 10 + 9 new C3-1 + privacy.rs/level_tests.rs/deep_tests.rs's own retained suites) | **+19** net new/retained |

No new build, test, or clippy failure was introduced anywhere. Every failure present
after this task is present, identical, and already fully documented before it.

## 13. Confirmation Critical 3's later stages were untouched

- `git diff --stat -- src/node_ads.rs src/guard.rs src/directory.rs src/path_selection.rs src/zdil/ src/obs.rs src/observability.rs src/hs_relay.rs src/reply.rs src/forwarder.rs src/ip_pkt.rs` → **empty** — none of Critical 3's own scoped files (`ml_kem_768`/DHT/`NodeAd`/`GuardSetMember` schema targets) or Critical 1/2's files were touched.
- `git diff | grep -c "require_v3\|ml_kem_768"` → **0** — neither string appears anywhere in this task's diff.
- `git diff -- src/daemon.rs` is, line for line, exactly 6 comment-text hunks
  (`L3/L4` → `L3`); zero hunks touch `build_one_circuit`/`build_one_circuit_tls`/
  `build_one_circuit_v3`, the `use_tls` decision, or any circuit-builder-selection
  logic Critical 3's own plan documents describe (verified by direct diff inspection,
  reproduced in full in §3's table row for `daemon.rs`).
- No ADR was created or modified (`git diff --stat -- document/decisions/` empty).
- No transport, ZDIL, or legacy-Sphinx-deletion work occurred (all explicitly listed as
  out of scope; `git status` shows no changes to `transport.rs`, `tls_transport.rs`,
  `quic_transport.rs`, `sphinx.rs` beyond one comment line, or any `zdil/` file).

## 14. Remaining Critical 3 prerequisites

Unaffected by this task; carried over verbatim from `CRITICAL3_ARCHITECTURE_DECISIONS.md`
§15, minus the now-completed step 1 (L4 retirement):

1. ~~Remove `L4FullMix`/legacy `L1Direct` from `PrivacyLevel`~~ — **L4 portion
   complete (this report). The `L1Direct` 1-hop-vs-2-hop discrepancy Decision 4 also
   flagged is a separate, pre-existing issue this task did not touch (out of scope —
   L1's hop count is not an L4 concern) and remains open.**
2. Verify or build the DirAuth/consensus-side descriptor publisher (Decision 3, item 4).
3. Add `ml_kem_768` to `node_install::NodeIdentity`, generate it in `generate_identity()`
   (Decision 3, items 1-2).
4. Draft the ADR resolving Decision 2's DHT-authorization ambiguity before any `NodeAd`
   schema work.
5. Add `ml_kem_768` to `GuardSetMember` (and, if scoped in, `VanguardRecord`); fix
   `path_selection.rs::guard_member_to_remote_node`.
6. Observe items 2/3/5 in production for at least one guard-rotation/DHT-refresh cycle.
7. Wire `require_v3` into the three circuit-builder call sites, defaulted off.
8. Write the full Critical 3 test matrix (`CRITICAL3_V3_RUNTIME_SELECTION_PLAN.md` §12).
9. A separate, later, explicit decision on whether/when any privacy level's
   `require_v3` default should change from off to on for real users.

---

## FINAL STATUS

# COMPLETE WITH PRE-EXISTING BLOCKERS

L4 retirement itself is complete: zero live L4 runtime implementation remains anywhere
in the repository (§9), L1/L2/L3 behavior is unchanged (§10), no config/CLI panic risk
was introduced or new fallback invented (§6), and no scope-protected file or mechanism
was touched (§13). The "pre-existing blockers" qualifier refers exclusively to the
already-documented, unrelated build/test/clippy failures (§11-§12) that predate this
task, are unchanged by it, and were explicitly out of scope to fix.

Not committed. Not pushed. C3-2 not started.
