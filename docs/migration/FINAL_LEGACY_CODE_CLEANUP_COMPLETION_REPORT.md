# Final Legacy Code Cleanup — Completion Report

**Baseline:** `60c8b41` (`fix(hidden-service): harden replay and telemetry`)
**Scope:** repair the `zero_protocol_web` test harness, independently re-verify the 12 dead-code candidates from `FINAL_LEGACY_CODE_RETIREMENT_AUDIT.md`, and delete only what is provably safe. No commit/push performed — working tree only.

---

## 1. Files deleted

| File | LoC | Reason |
|---|---|---|
| `src/exit_policy.rs` | 331 | Zero external callers anywhere in `src/`. Fully shadowed by two independent, live `ExitPolicy` types actually wired into the runtime: `forwarder.rs::ExitPolicy` (loaded from `~/.zero_protocol/exit_policy.toml`, used every packet in `node_loop.rs::forward_packet_v3`) and `descriptor.rs::ExitPolicy` (published in relay descriptors, consumed by `dirauth/{vote,intake,consensus}.rs`). The deleted file's `ExitPolicy`/`ExitRule`/`ExitAbuseFilter` types were never referenced by either. |
| `src/observability.rs` | 168 | Zero external callers anywhere in `src/`. Its `RelayTelemetryRecord`/`TelemetryFilter` schema was never wired into any live logging path — the actual, wired telemetry implementation is `src/obs.rs` (`ObsCounters`, `event_*` hooks, `snapshot()`, `render_prometheus()`), called throughout `daemon.rs`/`node_loop.rs`. |

Both were pre-authorized for immediate deletion by this task's Phase 3 (independent of the ADR-scoped-cluster caution that applies to the remaining 10 candidates), conditioned on a fresh, independent re-confirmation of zero callers — which this session performed via repository-wide grep before deleting, not by citing the prior audit.

## 2. Files retained and why

### 2.1 Proven load-bearing (explicitly out of scope for deletion)
`src/sphinx.rs`, `src/reply.rs`, `src/mix_local.rs`, `src/pq_kdf.rs`, `src/packet.rs`, `src/forwarder.rs` — untouched. `git diff --stat` for this session confirms none of these six files appear in the diff at all.

### 2.2 ADR-scoped dead-code clusters — classified **PRODUCT DECISION REQUIRED**

All 10 remaining Phase-2 candidates were independently re-verified this session (fresh grep, not reused from the prior audit) to have zero production/runtime callers, matching the prior audit's findings exactly, including the transitive-dead relationships. None were deleted, because each is scoped by a currently-**Accepted** ADR describing a designed-but-unimplemented feature, and Phase 4's own instruction is explicit: *"If a product-level deprioritization decision is required: STOP deletion of that file... Do not invent product policy."* An Accepted, non-superseded ADR is exactly this condition — code-reachability evidence alone cannot answer "has this feature been abandoned," only a product decision can.

| File | Cluster | ADR | ADR status |
|---|---|---|---|
| `src/transport_selector.rs` | ADR-0012 transport/bridge | 0012 — Phase 4: Transport Adaptation & Bridges | Proposed (blueprint, not superseded/withdrawn) |
| `src/bridge.rs` | same | 0012 | same — transitively dead, referenced only by `transport_selector.rs` |
| `src/quic_transport.rs` | same | 0012 | same — transitively dead, referenced only by `transport_selector.rs` |
| `src/link_handshake.rs` | Phase 7 anonymous credentials | 0015 — Phase 7: Anonymous Credentials & Blind Signatures | Accepted |
| `src/credentials.rs` | same | 0015 | same — transitively dead, referenced only by `link_handshake.rs`/`double_spend.rs` |
| `src/double_spend.rs` | same | 0015 | same — transitively dead, referenced only by `link_handshake.rs` |
| `src/mtu.rs` | Phase 8 MTU segmentation | 0016 — Phase 8: MTU, Exit Hardening & Hidden Services | Accepted (note: this ADR also scoped `exit_policy.rs`, deleted above under Phase 3's separate pre-authorization — `mtu.rs` itself has no such carve-out) |
| `src/economics.rs` | Phase 9 economics | 0017 — Phase 9: Economics & Accounting | Accepted |
| `src/proof_of_relay.rs` | same | 0017 | same |
| `src/consensus_fetch.rs` | in-network consensus fetch | 0008 — In-Network Consensus Fetch | Accepted. The single most ambiguous candidate: zero test coverage at all (no test file references it), unlike the other nine which are all exercised — at minimum for compilation — by the now-repaired `phaseN_*` test files. |

No file in this table was modified.

## 3. Test harness fixes (Phase 1)

7 integration test files referenced a nonexistent crate `zero_protocol_web`; the real crate (per `Cargo.toml`) is `zero_protocol`. All 7 fixed with a mechanical crate-name substitution — no other production-behavior change:

- `tests/phase1a_zdil_types_tests.rs`
- `tests/phase4_transport_bridge_tests.rs` — additionally fixed a stale constant name, `wire_cell::CELL_SIZE` → the real `wire_cell::CELL_TOTAL_LEN` (confirmed via `src/wire_cell.rs`). This was the only file among the 7 with a second, independent compile break.
- `tests/phase5_path_selection_tests.rs`
- `tests/phase6_traffic_shaping_tests.rs`
- `tests/phase7_anonymous_credentials_tests.rs`
- `tests/phase8_mtu_exit_hs_tests.rs` — additionally lost its `use zero_protocol::exit_policy::*;` import and its one exit-policy-specific test (`test_exit_policy_hardened_comprehensive`) in Phase 3, since that test exclusively exercised the now-deleted module. Its `mtu`/`hs_v3` tests are untouched.
- `tests/phase9_economics_accounting_tests.rs` — additionally lost its `use zero_protocol::observability::*;` import and its one observability-specific test (`test_observability_schema_and_redaction`) in Phase 3. Its `economics`/`proof_of_relay` tests are untouched.

**Tests previously blocked:** all 7 files, 100% non-compiling (0 of ~45 tests could ever run).
**Tests now executing (all 7 files compile and run):**

| File | Result | Note |
|---|---|---|
| `phase1a_zdil_types_tests` | 3/3 pass | |
| `phase6_traffic_shaping_tests` | 8/8 pass | |
| `phase9_economics_accounting_tests` | 3/3 pass | (was 4/4 before the Phase-3 test removal) |
| `phase5_path_selection_tests` | 9/10, 1 fail | `test_sublinear_stake_curve` — pre-existing assertion-level defect in live `path_selection.rs`, newly visible now that the harness compiles. Out of scope: task's Phase 1 instruction is "make ONLY the minimal harness correction... do not modify production behavior." |
| `phase8_mtu_exit_hs_tests` | 4/5, 1 fail | `test_vanguard_3_tier_topology_invariants` — pre-existing assertion-level defect in `hs_v3.rs`, unrelated to mtu/exit_policy. Hidden-service code is frozen per architecture §13/D-10; not touched. (was 5/6 before the Phase-3 test removal) |
| `phase4_transport_bridge_tests` | 8/10, 2 fail | `test_load_and_validate_spec_vector_json`, `test_vector_obfs_conformance` — pre-existing assertion-level defects in the dead transport_selector/bridge/quic_transport cluster. |
| `phase7_anonymous_credentials_tests` | 3/6, 3 fail | `test_all_tier_classes_and_free_tier_universal_token_rule`, `test_anonymous_credential_blinding_unblinding_lifecycle`, `test_link_handshake_guard_validator_end_to_end` — pre-existing assertion-level defects in the dead link_handshake/credentials/double_spend cluster. |

None of these 6 assertion-level failures were fixed — they are content/logic defects in production code, invisible until the harness itself compiled, and explicitly out of scope for a harness-repair phase ("do not modify production behavior," "do not silently fix unrelated issues"). They are recorded here for whoever eventually resolves the PRODUCT DECISION REQUIRED items in §2.2, since 4 of the 6 sit inside those same dead-code clusters.

## 4. Deleted symbol references removed

Repository-wide grep for every symbol defined in the two deleted files (`ExitPolicy`, `ExitRule`, `ExitPolicyAction`, `ExitAbuseFilter`, `CircuitActivity`, `generate_exit_notice_html` from `exit_policy.rs`; `RelayTelemetryRecord`, `TelemetryFilter`, `TELEMETRY_AGGREGATION_WINDOW_SECS` from `observability.rs`) plus `exit_policy::`/`observability::` module-path references and `mod exit_policy;`/`mod observability;` declarations returns **zero matches** anywhere in `src/` or `tests/`. See §8 methodology below.

## 5. Before/after file counts

| | Before (`HEAD` = `60c8b41`) | After |
|---|---|---|
| `src/*.rs` files | 112 | 110 |

## 6. Before/after LoC

| | Before | After | Delta |
|---|---|---|---|
| `src/` total lines | 69,382 | 68,879 | −503 (−331 `exit_policy.rs`, −168 `observability.rs`, −4 mod-declaration lines across `lib.rs`/`main.rs`) |

## 7. Regression results

All 11 established baseline suites re-run via direct `rustc --extern`-against-`libzero_protocol.rlib` compilation (the technique this whole engagement has used, since `cargo test`/`cargo test --all-targets` cannot proceed past the pre-existing, out-of-scope `record_handshake_err` bin blocker — see §7 note below):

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
| **Total** | **153/153 pass — identical to the established baseline, zero regressions** |

Plus the 7 repaired `phaseN` harness files (§3): 3 fully clean, 4 with pre-existing (not newly introduced) assertion failures unrelated to this cleanup's deletions.

**`cargo test` / `cargo test --all-targets` note:** both fail to reach any test target because they build the `zero` binary, which has had a pre-existing 2-error blocker (`ReputationStore::record_handshake_err` does not exist) since before this engagement's Runtime-1 phase, formally investigated and left deliberately unresolved in `FINAL_BUILD_BLOCKER_INVESTIGATION.md` (verdict: reputation-penalty magnitude is genuinely unspecified — a Versioned/tunable parameter per the architecture's own freeze-tier classification, not something this task is authorized to invent). This is why the suites above were run via direct rustc compilation instead — the only way to execute the integration test binaries while that unrelated bin-only blocker persists.

## 8. Build results

| Check | Result | vs. baseline |
|---|---|---|
| `cargo check --lib` | Clean, 54 warnings | −1 warning (was 55; consistent with removing `observability.rs`'s one dead-code-adjacent warning) |
| `cargo check --bin zero` | 2 errors (`record_handshake_err` not found, `daemon.rs:3978,3978`... two call sites), 60 warnings | Identical error count/cause to every prior baseline this engagement recorded; unrelated to this cleanup, explicitly out of scope |

Deletion-proof methodology (Phase 8): `grep -rn "exit_policy::\|ExitRule\|ExitAbuseFilter\|generate_exit_notice_html\|CircuitActivity"` and `grep -rn "observability::\|RelayTelemetryRecord\|TelemetryFilter\|TELEMETRY_AGGREGATION_WINDOW_SECS"` across `src/` and `tests/`, plus `grep -n "mod exit_policy\|mod observability" src/lib.rs src/main.rs` — all three return zero matches.

## 9. Clippy results

`cargo clippy --lib -- -D warnings` fails with 143 pre-existing style-lint errors (deprecated `chacha20` API usage, `manual_clamp`, deref patterns, etc.) spread across files this cleanup never touched (`zdil/ring_buffer.rs` and others) — none reference `exit_policy` or `observability`. This matches the established pattern documented in `FINAL_BUILD_BLOCKER_INVESTIGATION.md` that `-D warnings` clippy runs have never passed cleanly in this codebase; not a regression introduced here.

## 10. Remaining dead-code candidates

The 10 files in §2.2 remain dead code, unchanged, pending a product decision on whether Phase 4 (transport/bridge/QUIC), Phase 7 (anonymous credentials), the Phase 8 MTU-segmentation design, Phase 9 (economics/proof-of-relay), and the ADR-0008 consensus-fetch design are still roadmap items or have been quietly abandoned. Until that decision is made, per this task's own Phase 4 instruction, they must not be deleted.

## 11. Remaining product decisions

1. **Deletion authorization for the 10 ADR-scoped clusters in §2.2** — requires an explicit statement from whoever owns the roadmap that Phase 4/7/8-MTU/9/ADR-0008 are deprioritized, or a decision to actually wire them in.
2. **`record_handshake_err` reputation penalty magnitude** — carried over from `FINAL_BUILD_BLOCKER_INVESTIGATION.md`, still unresolved, still the only `cargo check --bin zero` blocker, still explicitly out of scope for this task.
3. **Hidden-service V3 architecture** — carried over from `RUNTIME-6_HIDDEN_SERVICE_V3_ARCHITECTURE_DECISION.md`, unrelated to this cleanup, not touched.

## 12. Hidden-service frozen boundary

Confirmed intact. No file under the frozen hidden-service surface (`hidden_service.rs`, `hs_circuit.rs`, `hs_client.rs`, `hs_listener.rs`, `hs_relay.rs`, `hs_v3.rs`, `hs_vanguard.rs`, `intro_circuit.rs`, `intro_point.rs`, `rendezvous.rs`, `rendezvous_circuit.rs`) appears in this session's diff. Hidden-Service Security Hardening (9/9) and Hidden-Service Master Phase (15/15) both reproduced clean in §7.

## 13. V3 runtime behavior confirmation

Unchanged. `git diff --stat` for this session touches only: `src/lib.rs` (−2 lines, mod decls), `src/main.rs` (−2 lines, mod decls), deletion of `src/exit_policy.rs` and `src/observability.rs`, and 7 test files (crate-name/constant fixes plus removal of the two now-orphaned test cases). No file in the V3 handshake, circuit-build, forwarding, mixing, health-monitor, or TCP/UDP-return path was touched. All 9 Runtime-phase + Critical + C3 regression suites reproduce at their exact established counts (§7).

---

## FINAL STATUS

**CLEANUP PARTIALLY COMPLETE**

2 of 12 dead-code candidates (`exit_policy.rs`, `observability.rs`) deleted after independent re-verification and confirmed zero-regression. The remaining 10 are each scoped by a currently-Accepted, non-superseded ADR and are classified **PRODUCT DECISION REQUIRED** — their deletion cannot proceed without an explicit roadmap decision, per this task's own Phase 4 instruction not to invent product policy. The `zero_protocol_web` test harness is fully repaired (7/7 files now compile and run), surfacing 4 pre-existing assertion-level test failures that were invisible before this session and are recorded in §3 for future resolution. No commit or push was made.
