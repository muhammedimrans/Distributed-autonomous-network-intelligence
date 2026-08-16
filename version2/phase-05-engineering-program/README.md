# Phase 5 — Engineering Programme

**Status:** Active · **Version:** 1.0 · **Date:** 2026-07-30
**Architecture baseline:** Zero Protocol **V1.0** (frozen — read-only)

---

## Purpose

The engineering execution programme for Zero Protocol V1.0. Defines **how** the frozen architecture is
built. Contains no architectural decisions.

**All architecture documents are read-only.** See `ENGINEERING_GOVERNANCE_GUIDE.md` §2.

## Documents

| # | Document | Purpose |
|---|---|---|
| 1 | [`ENGINEERING_MASTER_PLAN.md`](ENGINEERING_MASTER_PLAN.md) | **The anchor.** Per-subsystem breakdown, traceability, roles |
| 2 | [`ENGINEERING_ROADMAP.md`](ENGINEERING_ROADMAP.md) | Ten phases: objectives, risks, exit criteria |
| 3 | [`IMPLEMENTATION_SCHEDULE.md`](IMPLEMENTATION_SCHEDULE.md) | Waves, sequencing, critical path |
| 4 | [`GITHUB_PROJECT_PLAN.md`](GITHUB_PROJECT_PLAN.md) | Epics, labels, milestones, issue template |
| 5 | [`WORK_BREAKDOWN_STRUCTURE.md`](WORK_BREAKDOWN_STRUCTURE.md) | 67 features mapped to requirements, invariants, tests |
| 6 | [`ENGINEERING_DEPENDENCY_GRAPH.md`](ENGINEERING_DEPENDENCY_GRAPH.md) | Build order |
| 7 | [`ENGINEERING_RISK_REGISTER.md`](ENGINEERING_RISK_REGISTER.md) | 15 implementation risks |
| 8 | [`TESTING_STRATEGY.md`](TESTING_STRATEGY.md) | Eleven test classes |
| 9 | [`CICD_DESIGN.md`](CICD_DESIGN.md) | Five pipeline stages and gates |
| 10 | [`SECURITY_REVIEW_PLAN.md`](SECURITY_REVIEW_PLAN.md) | Eight review types |
| 11 | [`PERFORMANCE_BENCHMARK_PLAN.md`](PERFORMANCE_BENCHMARK_PLAN.md) | Nine benchmark families |
| 12 | [`RELEASE_MANAGEMENT_PLAN.md`](RELEASE_MANAGEMENT_PLAN.md) | Six release stages, claim discipline |
| 13 | [`ENGINEERING_GOVERNANCE_GUIDE.md`](ENGINEERING_GOVERNANCE_GUIDE.md) | Escalation, change control |
| 14 | [`DEFINITION_OF_DONE.md`](DEFINITION_OF_DONE.md) | Eleven-point DoD |
| 15 | [`IMPLEMENTATION_READINESS_REPORT.md`](IMPLEMENTATION_READINESS_REPORT.md) | Go/no-go for Phase 5.1 |

**Reading order:** Readiness Report → Master Plan → Roadmap → Definition of Done → the rest as needed.

**Operational engineering** is in [`../phase-06-operations/`](../phase-06-operations/), registered as
EPIC-13 by `ENGINEERING_PROGRAMME_UPDATE.md`.

## Status

| | |
|---|---:|
| Recommendation | **Ready to commence Phase 5.1** |
| Epics / Features / Requirements | 13 / 77 / 132 |
| Compliance tests / anchors | 125 / 11 |
| Invariants to satisfy | 43 |
| Complexity / critical path | 92 / 37 points |
| Open ARB escalations | 0 |
| Deployment gate | **Governance — three independent authorities** |

## The one-line summary

Ten regression anchors currently fail. Every one encodes a confirmed defect. Making all ten pass, with
43/43 invariants asserted and eight security reviews signed, is what this programme is for.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial Phase 5 programme. |
| 1.1 | 2026-07-31 | Chief Systems Engineer | EPIC-13 and Phase 6 package registered. |
