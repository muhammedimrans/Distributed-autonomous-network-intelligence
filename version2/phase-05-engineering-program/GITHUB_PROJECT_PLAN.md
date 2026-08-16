# GitHub Project Plan

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Board structure

Single GitHub Project (v2), board name **Zero Protocol V1.0 Implementation**.

**Hierarchy:** `Epic → Feature → Story → Task`

| Level | Represents | Closed when |
|---|---|---|
| **Epic** | One EDS or one programme function | All Features closed and EDS completion criteria met |
| **Feature** | One coherent capability within an EDS | All Stories closed and its requirements verified |
| **Story** | One or more requirements delivered together | Acceptance criteria met and DoD satisfied |
| **Task** | A unit of work under a Story | Merged and CI green |

**Views:** By Phase · By Epic · Critical Path · Regression Anchors · Blocked · Security Review Queue.

---

## 2. Epics

| Epic | Title | EDS | Phase | Points |
|---|---|---|---|---:|
| EPIC-01 | Engineering Environment | — | 5.1 | — |
| EPIC-02 | Packet Construction | EDS-001 | 5.2 | 3 |
| EPIC-03 | Circuit Lifecycle | EDS-002 | 5.4 | 5 |
| EPIC-04 | Reply Path | EDS-003 | 5.6 | 13 |
| EPIC-05 | Congestion Behaviour | EDS-004 | 5.5 | 5 |
| EPIC-06 | Authority System | EDS-005 | 5.4 | 8 |
| EPIC-07 | Traffic Shaping | EDS-006 | 5.5 | 8 |
| EPIC-08 | Client Behaviour | EDS-007 | 5.1 / 5.8 | 8 |
| EPIC-09 | Relay Behaviour | EDS-008 | 5.3 | 8 |
| EPIC-10 | Exit Behaviour | EDS-009 | 5.7 | 8 |
| EPIC-11 | Integration & Verification | All | 5.8–5.9 | — |
| EPIC-12 | Release & Beta Readiness | All | 5.10 | — |
| **EPIC-13** | **Operations & Observability** | — (Phase 6 package) | 5.1–5.10 | **21** |

## 3. Features

Feature IDs follow `F-<epic>-<nn>`. Full enumeration in `WORK_BREAKDOWN_STRUCTURE.md`.

| Epic | Features | Count |
|---|---|---:|
| EPIC-01 | CI, fuzzing, compliance harness, benchmark harness, platform matrix | 5 |
| EPIC-02 | F-02-01 … F-02-05 | 5 |
| EPIC-03 | F-03-01 … F-03-06 | 6 |
| EPIC-04 | F-04-01 … F-04-06 | 6 |
| EPIC-05 | F-05-01 … F-05-04 | 4 |
| EPIC-06 | F-06-01 … F-06-06 | 6 |
| EPIC-07 | F-07-01 … F-07-07 | 7 |
| EPIC-08 | F-08-01 … F-08-07 | 7 |
| EPIC-09 | F-09-01 … F-09-07 | 7 |
| EPIC-10 | F-10-01 … F-10-06 | 6 |
| EPIC-11 | Conformance, adversarial harness, security reviews, benchmarks | 4 |
| EPIC-12 | Reproducible builds, signing, docs, disclosure process | 4 |
| EPIC-13 | F-13-01 … F-13-10 | 10 |
| **Total** | | **77** |

---

## 4. Labels

**Type:** `epic` `feature` `story` `task` `bug` `chore`
**Phase:** `phase-5.1` … `phase-5.10`
**Subsystem:** `eds-001` … `eds-009` `infra` `operations` `observability`
**Priority:** `P0-critical-path` `P1-anchor` `P2-standard` `P3-deferred`
**Status:** `blocked` `needs-traceability` `needs-security-review` `needs-compliance-verdict` `ready`
**Special:** `regression-anchor` `operational-anchor` `arb-escalation` `governance-dependency` `long-lead` `read-only-violation`

**Label rules.**
- `regression-anchor` and `operational-anchor` issues may **not** be closed without a passing verdict
  from the Compliance Engineer. They may not be relabelled to reduce priority. `operational-anchor`
  currently designates OBS-T01 only.
- `arb-escalation` blocks its parent Feature automatically and may only be closed by the Architecture
  Liaison.
- `needs-traceability` blocks entry to any sprint.
- `read-only-violation` is applied to any PR touching an architecture document; such PRs are closed, not
  reviewed.

---

## 5. Issue template — mandatory traceability

Every Story and Task MUST carry a complete chain. Issues without one are labelled
`needs-traceability` and are not workable.

```
## Traceability
Requirement:      EDS-nnn·Rnn — <text>
EDS:              EDS-nnn <name>
ADR:              ADR-nnn [+ Am.nn]
Invariant:        INV-CAT-nn
Compliance test:  EDS-nnn·Tnn
Threat:           A-XXXX
Security Model:   §n

## Objective
<what this delivers — behaviour, not implementation>

## Acceptance criteria
- [ ] Requirement satisfied as written
- [ ] Named compliance test passes
- [ ] Invariant not violated (verification method executed)
- [ ] Definition of Done satisfied

## Out of scope
<explicitly excluded; prevents scope drift into architecture>
```

**Rejection rule.** A Story whose traceability names no invariant is rejected at grooming. Every
requirement in every EDS traces to at least one; a Story that cannot name one has misread its source.

---

## 6. Milestones

| Milestone | Gate | Contains |
|---|---|---|
| **M1 — Environment Ready** | Phase 5.1 exit | EPIC-01, containment subset of EPIC-08 |
| **M2 — Packet Conformance** | Phase 5.2 exit | EPIC-02 |
| **M3 — Relay Conformance** | Phase 5.3 exit | EPIC-09 |
| **M4 — Trust and Circuits** | Phase 5.4 exit | EPIC-06, EPIC-03 |
| **M5 — Shaping Operational** | Phase 5.5 exit | EPIC-07, EPIC-05 |
| **M6 — Reply Path Conformance** | Phase 5.6 exit | EPIC-04 |
| **M7 — Exit Conformance** | Phase 5.7 exit | EPIC-10 |
| **M8 — Integrated Datapath** | Phase 5.8 exit | EPIC-08 remainder, EPIC-11 partial |
| **M9 — Architecture Conformance** | Phase 5.9 exit | EPIC-11 |
| **M10 — Beta Gate** | Phase 5.10 exit | EPIC-12 |

**M9 is the programme's substantive completion gate**: 108/108 compliance, 10/10 anchors, eight security
reviews signed. M10 is a release gate and is partly outside engineering's control.

---

## 7. Priority scheme

| Priority | Meaning | Rule |
|---|---|---|
| `P0-critical-path` | On EDS-005 → 001 → 002 → 003 → 009 | Never de-prioritised without programme approval |
| `P1-anchor` | Delivers a regression anchor | Cannot be deferred past its phase gate |
| `P2-standard` | Normal delivery | Default |
| `P3-deferred` | Post-M9 | Must not block any gate |

---

## 8. Dependency expression

Dependencies are recorded as GitHub issue links using `blocked by` / `blocks`, mirrored from
`ENGINEERING_DEPENDENCY_GRAPH.md`. The graph is the source of truth; board links are a view of it. A
board link contradicting the graph is corrected to match the graph.

---

## 9. Definition of Ready

An issue enters a sprint only when:

- [ ] Complete traceability chain present
- [ ] Acceptance criteria stated and testable
- [ ] Named compliance test exists in the harness
- [ ] Dependencies resolved or explicitly waived by the programme
- [ ] Sized in points
- [ ] Not labelled `blocked`, `needs-traceability`, or `arb-escalation`

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Technical Programme Manager | Initial project plan. |
| 1.1 | 2026-07-31 | Technical Programme Manager | EPIC-13 registered; operational labels added. |
