# Engineering Work Breakdown Structure

**Version:** 1.0 · **Date:** 2026-07-30

Task IDs: `ZP-T-####`. Every Story names its requirements, invariant, and compliance test.

---

## EPIC-01 — Engineering Environment · Phase 5.1

| Feature | Stories | Verifies |
|---|---|---|
| F-01-01 CI pipeline | Lint, format, static analysis, dependency audit gates | `CICD_DESIGN.md` §2 |
| F-01-02 Fuzzing harness | Targets for every wire parser; persistent corpus; CI integration | INV-IMPL-02 |
| F-01-03 Compliance harness | Execute all 108 tests; per-test verdicts; machine-readable report | All |
| F-01-04 Regression anchors | 10 anchors wired, expected-fail at entry | EMP §2.1 |
| F-01-05 Benchmark harness | Nine benchmark families; baseline capture | `PERFORMANCE_BENCHMARK_PLAN.md` |

**Exit:** all 108 tests executable; 10 anchors failing; CI enforced on every merge.

---

## EPIC-02 — Packet Construction · EDS-001 · Phase 5.2 · 3 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-02-01 Length-preserving payload transform | R01, R04, R05 | INV-WIRE-01, INV-PKT-02, INV-PKT-03 | T01, T04, T05 |
| F-02-02 Path-length padding | R02 | INV-WIRE-02 | T02 |
| F-02-03 Epoch validation and replay rejection | R09, R10 | INV-TIME-01 | T08, T09 |
| F-02-04 Delay rejection without clamping | R12 | — (ADR-004) | T11 |
| F-02-05 Panic-free parsing, constant-time comparison | R13, R14, R06 | INV-IMPL-02, INV-AUTH-05, INV-ROUTE-03 | T06, T12, T13, T14 |

**Regression anchor:** T01. **Must not regress:** T06 (RS-03 verified passing).

---

## EPIC-03 — Circuit Lifecycle · EDS-002 · Phase 5.4 · 5 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-03-01 Selection application | R02, R07, R11 | INV-TRUST-04, INV-TRUST-05 | T02, T09 |
| F-03-02 Establishment, no fallback | R03, R04 | INV-AUTH-01, INV-AUTH-02 | T03 |
| F-03-03 Liveness within emission schedule | R06 | INV-COVER-01 | T04 |
| F-03-04 Rotation, unobservable | R08, R09, R15 | — | T05, T11 |
| F-03-05 Destruction and key zeroing | R10 | INV-TIME-03 | T06 |
| F-03-06 Fail-closed recovery | R11, R12, R13, R14 | INV-IMPL-01, INV-LEVEL-02 | T07, T08, T10 |

**Regression anchor:** T03.

---

## EPIC-04 — Reply Path · EDS-003 · Phase 5.6 · 13 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-04-01 Duplex reply header construction | R01, R02 | INV-WIRE-01, INV-ROUTE-06 | T01, T02 |
| F-04-02 Stateless reverse processing | R03 | INV-ROUTE-02, INV-ROUTE-06 | T03 |
| F-04-03 Rung-coupled supply | R07, R11 | INV-ROUTE-06 | T07 |
| F-04-04 Silent exhaustion, no signal | R08, R09, R10 | INV-ROUTE-06, INV-IMPL-01 | T08, T09, T10 |
| F-04-05 O(1) key selection | R05, R06 | — | T05, T06 |
| F-04-06 Reverse replay rejection | R04, R12 | INV-TIME-01 | T04 |

**Regression anchor:** T01. **Highest complexity in the programme.**

---

## EPIC-05 — Congestion Behaviour · EDS-004 · Phase 5.5 · 5 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-05-01 Flow-blind discard rule | R01, R02, R03, R10 | INV-ROUTE-05 | T01, T02, T03, T09 |
| F-05-02 Continuous estimator | R06 | INV-COVER-04 | T08b |
| F-05-03 Epoch-gated decision logic | R06a, R06b, R06c | INV-COVER-04 | T08, T08a |
| F-05-04 Bounded emergency descent | R06d | INV-COVER-04 | T08c |
| F-05-05 Load-invariant relay behaviour | R04, R05, R07, R08, R09 | INV-LEVEL-02 | T04, T05, T06, T07 |

---

## EPIC-06 — Authority System · EDS-005 · Phase 5.4 · 8 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-06-01 Threshold verification | R01, R02, R12 | INV-TRUST-01 | T01, T02, T03, T11 |
| F-06-02 Freshness and rollback rejection | R04, R05 | INV-TRUST-02 | T05, T06 |
| F-06-03 C19 bootstrap gate | R06, R07 | INV-TRUST-06 | T04 |
| F-06-04 Fail-closed divergence | R08 | INV-TRUST-06 | T07 |
| F-06-05 Discovery is not trust | R09, R10 | INV-TRUST-03 | T08, T09 |
| F-06-06 Epoch key distribution | R11, R13, R03 | INV-TIME-03, INV-AUTH-06 | T10 |

**Deployment blocked on governance.** Build and test against a synthetic three-authority set.

---

## EPIC-07 — Traffic Shaping · EDS-006 · Phase 5.5 · 8 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-07-01 Memoryless emission schedule | R04 | INV-COVER-02 | T03 |
| F-07-02 Slot substitution | R01, R02, R03 | INV-COVER-01 | T01, T02 |
| F-07-03 Geometric ladder | R05, R06, R07, R12, R13 | INV-COVER-03 | T04, T05, T08 |
| F-07-04 Epoch-gated transitions with hysteresis | R08, R09, R09a, R10, R11 | INV-COVER-04 | T06, T07 |
| F-07-05 Client-originated cover | R14, R15 | INV-PKT-04 | T09, T10 |
| F-07-06 Returned cover and suppression detection | R16 | — | T11 |
| F-07-07 Supply carriage and keepalive folding | R17, R18 | INV-ROUTE-06, INV-WIRE-03 | T12, T13 |

**Regression anchors:** T01, T02. **Long-lead:** parameter measurement starts W0.

---

## EPIC-08 — Client Behaviour · EDS-007 · Phases 5.1 / 5.8 · 8 pts

| Feature | Requirements | Invariants | Tests | Phase |
|---|---|---|---|---|
| F-08-01 Fail-closed containment ×3 platforms | R01, R02, R03 | INV-IMPL-01 | T01, T02, T03 | 5.1 |
| F-08-02 All address families | R04 | INV-IMPL-01 | T04 | 5.1 |
| F-08-03 Event-driven enforcement | R05, R06 | INV-LEVEL-03 | T05, T06 | 5.1 |
| F-08-04 Human-confirmed level change | R07, R08 | INV-LEVEL-02 | T07, T08 | 5.8 |
| F-08-05 Level transition sequence | R09, R10 | — | T09 | 5.8 |
| F-08-06 Selection and context mapping | R11, R12 | INV-TRUST-04, INV-EXIT-02 | T10, T11 | 5.8 |
| F-08-07 Surfaced conditions, invariant cadence | R13, R14, R15 | INV-TRUST-05, INV-WIRE-03 | T12, T13, T14 | 5.8 |

**Regression anchor:** T01 — delivered in Phase 5.1, first anchor to pass.

---

## EPIC-09 — Relay Behaviour · EDS-008 · Phase 5.3 · 8 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-09-01 Reverse-route table removal | R01, R02, R02a | INV-ROUTE-02 | T01 |
| F-09-02 Node-global replay, epoch rollover | R05, R06, R07 | INV-TIME-02 | T03, T04, T05 |
| F-09-03 Pre-authentication rejection | R09 | INV-AUTH-04 | T07 |
| F-09-04 Indistinguishable rejection | R08 | INV-AUTH-05 | T06 |
| F-09-05 Delay rejection, load invariance | R03, R12, R13 | — | T02, T10, T11 |
| F-09-06 Panic-free network paths | R11 | INV-IMPL-02 | T09 |
| F-09-07 Epoch grace and destruction | R14, R10 | INV-TIME-03, INV-PKT-04 | T08, T12 |

**Regression anchors:** T01, T03.

---

## EPIC-10 — Exit Behaviour · EDS-009 · Phase 5.7 · 8 pts

| Feature | Requirements | Invariants | Tests |
|---|---|---|---|
| F-10-01 Unified egress enforcement | R01, R02, R13 | INV-EXIT-01, INV-IMPL-03 | T01 |
| F-10-02 Fail-closed enforcement | R03 | INV-EXIT-01 | T02 |
| F-10-03 Activity isolation | R04, R05, R06 | INV-EXIT-02, INV-LEVEL-03 | T03, T04 |
| F-10-04 Per-client quotas | R07 | INV-EXIT-03 | T05 |
| F-10-05 Randomised attribute allocation | R08 | INV-EXIT-02 | T06 |
| F-10-06 Exit-side resolution, per-context | R09, R10, R11, R12, R14 | — | T07–T11 |

**Regression anchors:** T01, T06.

---

## EPIC-11 — Integration & Verification · Phases 5.8–5.9

| Feature | Content |
|---|---|
| F-11-01 End-to-end datapath | All four protection levels operational |
| F-11-02 Adversarial peer harness | Malicious relay behaviours per `TESTING_STRATEGY.md` §5 |
| F-11-03 Security review execution | Eight review types, all signed |
| F-11-04 Full benchmark suite | Nine families against gates |

## EPIC-12 — Release & Beta Readiness · Phase 5.10

| Feature | Content |
|---|---|
| F-12-01 Reproducible builds | Binary-to-source correspondence |
| F-12-02 Release signing | Real trust root, not the placeholder |
| F-12-03 Operator and user documentation | Accurate claims only |
| F-12-04 Disclosure process | Security contact and policy |

---

## EPIC-13 — Operations & Observability · Phase 6 package · Phases 5.1–5.10 · 21 pts

Traced by **constraint**, not by EDS requirement. Full detail in
`phase-06-operations/ENGINEERING_PROGRAMME_UPDATE.md`.

| Feature | Constraint | Invariant | Tests |
|---|---|---|---|
| F-13-01 Structured logging | OBS-C1, OBS-C4, OBS-C5 | INV-ROUTE-02 | OBS-T01, T06 |
| F-13-02 Metrics and health endpoints | OBS-C1, OBS-C2, OBS-C3 | INV-ROUTE-02, INV-AUTH-05, INV-COVER-01, INV-TIME-02 | OBS-T02, T03, T04, T07 |
| F-13-03 Dashboards | OBS-C4 | — | OBS-T06 |
| F-13-04 Alerting and incident response | OBS-C4, OBS-C5 | — | OBS-T06 |
| F-13-05 Local test network | OPS-C5 | INV-TRUST-06 | S-13-05-6 |
| F-13-06 Deployment topologies | OPS-C3, OPS-C7 | INV-AUTH-05 | OBS-T03 |
| F-13-07 Node installer | INST-C1…C7 | INV-AUTH-05, INV-TIME-01, INV-TIME-03 | INST-T01…T07, T09, T10 |
| F-13-08 Authority registration | INST-C6 | INV-TRUST-03 | INST-T08 |
| F-13-09 Probation and promotion | — | INV-TIME-02, INV-ROUTE-02, INV-EXIT-01 | INST-T08 |
| F-13-10 Upgrade and rollback | OPS-C8 | INV-TIME-03 | — |

**Operational anchor:** OBS-T01 — non-waivable.

---

## Traceability completeness

| Metric | Value |
|---|---:|
| Epics | 13 |
| Features | 77 |
| Requirements covered | 132 / 132 |
| Compliance tests mapped | 125 / 125 |
| Regression anchors mapped | 10 / 10 |
| Operational anchors mapped | 1 / 1 |
| Features without an invariant | 0 |

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial WBS. |
| 1.1 | 2026-07-31 | Chief Systems Engineer | EPIC-13 added. |
