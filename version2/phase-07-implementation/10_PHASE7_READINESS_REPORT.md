# 10 — Phase 7 Readiness Report

**Architecture baseline:** Zero Protocol V1.0 (READ ONLY) · **Date:** 2026-07-31
**Verdict authority:** Audit team

---

## 1. Verdict

> ## READY FOR IMPLEMENTATION — WITH ONE PRECONDITION
>
> The architecture is correctly specified and the repository is a viable base. **No conformance
> apparatus exists**, so progress toward V1.0 currently cannot be measured. Build the measurement
> apparatus first; everything else follows.

---

## 2. Is the repository ready for implementation?

**Yes, as a base.** 44,796 lines of production Rust across 67 coherent modules, 1,992 tests, working CI
with seven jobs, dependency auditing enforced. This is not a prototype and it should not be rewritten.

**No, as a measurable programme.** Zero of 125 compliance tests exist. Zero of 10 regression anchors
exist. No test names an EDS requirement or an invariant. Work can begin, but until the harness exists no
one can state how much of V1.0 is done — including this audit, which had to assess 61 of 131
requirements as **NOT VERIFIED**.

## 3. Is the architecture correctly reflected?

**Partially, and the gap is structural rather than accidental.** The implementation predates V1.0. It
faithfully implements the *earlier* design.

| | |
|---|---|
| Requirements verified conforming | **2 of 131** |
| Requirements verified absent | **50 of 131** |
| Confirmed architectural drift items | **12** |
| Subsystems with near-zero coverage | EDS-003 (~5%), EDS-006 (~3%) |

**One item has moved in the right direction and should be recorded:** `ZP-C-42`, the most practically
severe finding in the original audit, is **closed in code**. `directory.rs:258–264` rejects unsigned
consensus and `:310` removes the fallback. Someone fixed it, and the audit found it by looking rather
than assuming.

## 4. What blocks implementation?

**Nothing blocks starting.** Three things block *measuring*, and one is a live invariant violation.

| # | Blocker | Evidence | Effort |
|---|---|---|---:|
| **B-1** | No compliance harness — 0 of 125 tests | `tests/` naming is release-phase | 3 pts |
| **B-2** | No regression anchors — 0 of 10 | Ten confirmed defects untested | 2 pts |
| **B-3** | **Active invariant violation in logging** — `node.rs:1814` pairs `cid`+`from`+`upstream` | Direct inspection | **0.5 pts** |
| **B-4** | No fuzzing against a 318-`unwrap()` surface | No `fuzz/`, no `cargo-fuzz` | 3 pts |
| **B-5** | No benchmark baseline | No `benches/`, no `criterion` | 2 pts |

**B-3 is 0.5 points and removes a live violation of INV-ROUTE-02.** It should be the first commit of
Phase 7.

## 5. What should be built first?

```
  Week-scale wave 0 — measurement and harm reduction, ~11 points
  ├── B-3  Redact node.rs:1814                          0.5   ← first commit
  ├── TD-07 Remove REPLY_DIAG / L2_ICMP_TRACE           0.5
  ├── B-1  Compliance harness, 125 named tests          3
  ├── B-2  Ten regression anchors, expected-fail        2
  ├── B-4  Fuzzing harness + CI gate                    3
  └── S-C1 Local test network (3 authorities + 4 nodes) 3
```

Nothing in wave 0 changes protocol behaviour. All of it makes protocol behaviour measurable, and two
items remove live defects for one point of total effort.

## 6. Exact implementation order

| # | Work | Epic | Pts | Rationale |
|---:|---|---|---:|---|
| 1 | Redact `node.rs:1814` | EPIC-13 | 0.5 | Live invariant violation; trivial fix |
| 2 | Remove datapath diagnostics | EPIC-13 | 0.5 | Hot-path output; trivial |
| 3 | Compliance harness | EPIC-13 | 3 | **Nothing is measurable without it** |
| 4 | Ten regression anchors | EPIC-13 | 2 | Must fail at entry to prove they detect |
| 5 | Fuzzing harness + CI | EPIC-13 | 3 | 318 `unwrap()`, never fuzzed |
| 6 | Local test network | EPIC-13 | 3 | Prerequisite for integration work |
| 7 | Client containment ×3 platforms | EPIC-08 | 5 | Only item removing live user harm; no dependencies |
| 8 | Benchmark harness + baseline | EPIC-13 | 2 | Baseline before change |
| 9 | Delete `0x30` fallback | EPIC-03 | 1 | A deletion; closes D-04 |
| 10 | Randomise exit port allocation | EPIC-10 | 1 | Closes D-08 |
| 11 | Node-global replay state | EPIC-09 | 2 | Closes D-07 |
| 12 | Packet length invariance | EPIC-02 | 2 | Closes D-05 |
| 13 | Remove panic constructs (`sphinx.rs`) | EPIC-02 | 0.5 | Pairs with 12 |
| 14 | Authority threshold + C19 | EPIC-06 | 3 | Closes D-11 |
| 15 | Structured logging migration | EPIC-13 | 4 | Enables field discipline |
| 16 | Traffic shaping replacement | EPIC-07 | 10.5 | Closes D-03; ladder measurement long-lead |
| 17 | Circuit lifecycle remainder | EPIC-03 | 4 | — |
| 18 | Exit isolation + enforcement point | EPIC-10 | 7 | Closes D-08 remainder |
| 19 | **Reply path — duplex header** | EPIC-04 | 13 | Closes D-01; largest, most dependent |
| 20 | Congestion separation | EPIC-05 | 5 | Depends on ladder |
| 21 | Installer + registration + promotion | EPIC-11 | 7 | Gates Closed Beta |
| 22 | Module splitting | EPIC-12 | 5 | **Before** external audit |

**Ordering principle:** measurement first, then live-harm removal, then cheap drift closures, then
expensive ones. Items 9–13 are five confirmed drift items for 6.5 points total — disproportionate value.

## 7. Final metrics

| Metric | Value |
|---|---:|
| **Implementation coverage** | **~36%** |
| **Architecture coverage** | **~36%** |
| **EDS requirement coverage** | **~17%** (2 verified conforming of 131) |
| **Compliance coverage** | **0%** |
| **Testing coverage** (conformance value) | **~5%** |
| **Observability coverage** | **~25%** |
| **Technical debt score** | **3 / 10** |
| **Engineering readiness score** | **4 / 10** |

## 8. Critical risks

| # | Risk | Evidence |
|---|---|---|
| **CR-1** | Return direction has no unlinkability | D-01, verbatim forwarding |
| **CR-2** | Application traffic bypasses the onion path | D-02, TCP splitter |
| **CR-3** | No correlation resistance | D-03, additive cover |
| **CR-4** | Authentication strippable on-path | D-04, `0x30` fallback |
| **CR-5** | Single authority determines every client's path | D-11 |
| **CR-6** | **Logging reconstructs relay linkage** | **D-09, `node.rs:1814`** |
| **CR-7** | 318 `unwrap()` unfuzzed on network paths | TD-01, TD-03 |
| **CR-8** | Progress is unmeasurable | 0 compliance tests, 0 anchors |

## 9. Top 25 priorities

| # | Priority | Type |
|---:|---|---|
| 1 | Redact `node.rs:1814` (D-09) | Violation |
| 2 | Compliance harness, 125 tests | Apparatus |
| 3 | Ten regression anchors | Apparatus |
| 4 | Fuzzing harness + CI gate | Apparatus |
| 5 | Remove datapath diagnostics (D-12) | Debt |
| 6 | Local test network | Apparatus |
| 7 | Client containment ×3 platforms | Harm |
| 8 | Benchmark harness + baseline | Apparatus |
| 9 | Delete `0x30` fallback (D-04) | Drift |
| 10 | Randomise exit port allocation (D-08) | Drift |
| 11 | Node-global replay state (D-07) | Drift |
| 12 | Packet length invariance (D-05) | Drift |
| 13 | Remove `sphinx.rs` panic constructs | Debt |
| 14 | Authority threshold + C19 (D-11) | Drift |
| 15 | CI architecture guard | Apparatus |
| 16 | Structured logging migration | Debt |
| 17 | Metric label audit + `replay_state_bytes` | Observability |
| 18 | Remove reverse-route tables (D-06) | Drift |
| 19 | Traffic shaping replacement (D-03) | Drift |
| 20 | Route TCP through the onion path (D-02) | Drift |
| 21 | Exit single enforcement point | Drift |
| 22 | Activity isolation | Missing |
| 23 | Duplex reply header (D-01) | Missing |
| 24 | Interactive installer | Missing |
| 25 | Split `daemon.rs` / `node.rs` | Debt |

## 10. Audit limitations

Stated so the numbers are read correctly.

1. **61 of 131 requirements were NOT VERIFIED.** Not inspected — not absent. Closing this is work item
   one of the next audit cycle.
2. **The hidden-service subsystem (9 modules, 4,883 LoC) was catalogued but not audited** against
   requirements. It sits outside the current EDS set by design.
3. **Call graphs, memory ownership, and concurrency were analysed for 8 modules of 67.**
4. **Coverage percentages are subsystem-level judgements** from cited evidence, not per-line
   measurements.

An audit that reported a single confident percentage for 71,046 lines would be less useful than one that
says where it looked.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Audit team | Initial readiness report. |
