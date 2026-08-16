# 08 — Technical Debt Register

**Date:** 2026-07-31 · Effort in relative points.

Debt = cost carried by the codebase that is not itself a drift item. Architectural drift is in
`01_IMPLEMENTATION_AUDIT.md` §7 and is tracked separately as D-01…D-12.

---

| ID | Description | File(s) | Impact | Risk | Pri | Recommendation | Pts |
|---|---|---|---|---|---|---|---:|
| **TD-01** | **318 `unwrap()` calls in production source**, incl. 23 in `daemon.rs`, 14 in `node.rs`, 6 in `forwarder.rs` | repo-wide | Remote panic surface | **High** | P1 | Deny-lints on network-reachable modules; replace with error returns | 3 |
| **TD-02** | **`sphinx.rs` carries 30 asserts, 9 `panic!`, 16 `expect`, 4 `unwrap`** on a network-reachable path | `sphinx.rs` | Single malformed input can terminate a node (INV-IMPL-02) | **High** | P1 | Convert to error returns; fuzz the path | 1 |
| **TD-03** | **No fuzzing infrastructure** — no `fuzz/`, no `cargo-fuzz`, no `arbitrary` | repo-wide | The defect class TD-01/TD-02 create goes undetected | **High** | P0 | Fuzz harness for every parser; CI gate | 3 |
| **TD-04** | **No structured logging** — 1,916 `println!`/`eprintln!`, no framework, no levels | repo-wide | Cannot disable diagnostics in production; no field discipline possible | **High** | P1 | Adopt a framework; migrate | 4 |
| **TD-05** | **`daemon.rs` 4,676 LoC, `node.rs` 2,961 LoC** — 17% of production code in two files | `daemon.rs`, `node.rs` | Unreviewable; raises external-audit cost and lowers its yield (`ZP-M-81`) | Medium | P2 | Split to ~800 LoC modules **before** commissioning external review | 5 |
| **TD-06** | **3,470 LoC of test scaffold inside `src/`** — `deep_tests.rs` (1,451), `alpha_validation.rs` (919), `network_validation.rs` (668), `level_tests.rs` (432) | `src/` | Ships in production build unless feature-gated; gating NOT VERIFIED | Medium | P2 | Verify gating; move to `tests/` | 1 |
| **TD-07** | **Diagnostic instrumentation in the hot datapath** — `REPLY_DIAG`, `L2_ICMP_TRACE` at 10 sites | `daemon.rs` | Per-packet synchronous output; throughput and timing-behaviour risk | Medium | P1 | Delete | 0.5 |
| **TD-08** | **403 markdown files; root documentation contradicts `version2/`** | repo root, `docs/`, `paper/` | Contradictory documentation is how the original spec/code divergence arose | Medium | P2 | Mark superseded; single pointer to `version2/` | 2 |
| **TD-09** | **`accounting.rs` (674 LoC) has no EDS owner** — the incentive-layer retain-or-remove question is undecided (`ZP-M-62`, ARB register) | `accounting.rs` | Unowned production code; forensic liability per `ZP-M-63` | Medium | P2 | Escalate the decision; remove or assign an owner | 1 |
| **TD-10** | **No benchmark infrastructure** — no `benches/`, no `criterion` | repo-wide | No baseline; regression undetectable; ladder parameters unmeasurable | Medium | P0 | Benchmark harness, nine families | 2 |
| **TD-11** | **No Dockerfiles** despite multi-node topology needs | repo-wide | Integration and adversarial testing cannot be reproduced | Medium | P0 | Per-role images; compose topologies | 2 |
| **TD-12** | **CI lacks 6 of 11 required gates** — no fuzz, compliance, anchors, coverage, benchmarks, architecture guard | `.github/workflows/ci.yml` | Non-conformance and architecture drift can merge undetected | **High** | P0 | Add stages per `CICD_DESIGN.md` | 2 |
| **TD-13** | **Test naming is release-phase, not requirement-oriented** — 0 of 84 files map to an EDS | `tests/` | Conformance progress is unmeasurable | **High** | P0 | Compliance harness with named tests | 3 |
| **TD-14** | **No property-based testing** — no `proptest`/`quickcheck` | repo-wide | Round-trip and determinism invariants unverified | Low | P2 | Add for Sphinx round-trip, filler determinism, replay semantics | 2 |
| **TD-15** | **`crypto.rs` (891 LoC) has no module doc comment**; also `replay.rs`, `url_validation.rs`, `lib.rs` | 4 files | Reviewability | Low | P3 | Add module documentation | 0.5 |
| **TD-16** | **Two README files** (`README.md`, `README1.md`) with overlapping scope | repo root | Ambiguity about which is authoritative | Low | P3 | Consolidate | 0.5 |
| **TD-17** | **Investor decks committed to the source repository** (2 `.pptx`) | repo root | Repository hygiene; unrelated binary artefacts | Low | P3 | Move out of the source tree | 0.5 |
| **TD-18** | **`project-tracker.yml` workflow is not a quality gate** but runs in CI | `.github/workflows/` | Noise; no correctness value | Low | P3 | Review necessity | 0.5 |

---

## Debt totals

| Priority | Items | Points |
|---|---:|---:|
| P0 | 5 | 12 |
| P1 | 4 | 8.5 |
| P2 | 5 | 11 |
| P3 | 4 | 2 |
| **Total** | **18** | **33.5** |

## Technical Debt Score

| Dimension | Score |
|---|---|
| Panic surface | **Poor** — 318 `unwrap()`, no fuzzing to find the consequences |
| Observability hygiene | **Poor** — no framework, an active field-discipline violation |
| Module structure | **Poor** — 17% of code in two files |
| Test apparatus | **Poor** — large suite, no conformance value |
| Build/CI infrastructure | **Fair** — 7 gates present, 6 missing |
| Documentation hygiene | **Poor** — 403 files, root contradicts the frozen baseline |
| Dependency hygiene | **Good** — `cargo-audit` and `cargo-deny` enforced in CI |
| **Overall** | **3 / 10** |

**The single highest-leverage debt item is TD-13 + TD-03 together.** Without requirement-named tests and
fuzzing, neither conformance nor the panic surface can be measured, and every other item is being fixed
blind.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial register, 18 items. |
