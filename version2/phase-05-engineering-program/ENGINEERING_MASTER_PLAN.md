# Engineering Master Plan (EMP)

**Document type:** Authoritative implementation guide
**Programme:** Zero Protocol V1.0 implementation
**Version:** 1.0 · **Date:** 2026-07-30
**Owner:** Chief Systems Engineer / Technical Programme Manager
**Architecture baseline:** Zero Protocol **V1.0** — frozen 2026-07-30, `phase-04-freeze/ARCHITECTURE_FREEZE_REPORT_V1.0.md`

---

## 1. Purpose and standing

The EMP defines **how** Zero Protocol V1.0 will be built. It does not define what the protocol is.

Every architectural question is answered by the frozen baseline. Where this plan and the architecture
appear to differ, the architecture governs and this plan is in error. Engineering does not resolve
architectural questions — it escalates them (§9).

**All architecture documents are read-only.** ADRs, the Architecture Specification, Security Model,
Threat Model, Architecture Invariants, and Engineering Design Specifications MUST NOT be modified by
engineering. Change requires a superseding ADR and ARB ratification.

---

## 2. What is being built

Nine subsystems specified across EDS-001 through EDS-009, comprising:

| Artefact | Count |
|---|---:|
| Normative engineering requirements | 132 |
| Compliance tests | 108 |
| Regression anchors (currently failing) | 10 |
| Architecture invariants to satisfy | 43 |
| Governing ADRs (incl. 5 amendments) | 21 + 5 |

### 2.1 The work is corrective, not greenfield

This is the single most important framing in the plan. Phase 2.5 verification established that seven of
eight investigated findings were confirmed: the implementation diverges from the architecture in ten
independently testable ways.

**Ten regression anchors currently fail.** Each encodes a confirmed defect. Each MUST fail against the
present codebase and MUST pass on completion. They are the acceptance bar for the entire programme —
not a subset of it.

| Anchor | Defect | Owning EDS |
|---|---|---|
| EDS-001·T01 | Packet size varies by hop | Packet |
| EDS-002·T03 | Handshake falls back to unauthenticated | Circuit |
| EDS-003·T01 | Reply bytes identical on every link | Reply Path |
| EDS-006·T01 | Emission rate depends on real traffic | Traffic Shaping |
| EDS-006·T02 | Direct edge from arrival to emission exists | Traffic Shaping |
| EDS-007·T01 | Containment does not survive termination | Client |
| EDS-008·T01 | Relay retains predecessor→successor state | Relay |
| EDS-008·T03 | Replay memory scales with session count | Relay |
| EDS-009·T01 | Egress policy diverges between datapaths | Exit |
| EDS-009·T06 | Flow attribute allocation is sequential | Exit |

---

## 3. Programme structure

```
Phase 5.1  Engineering Environment + Client Containment
Phase 5.2  Packet Layer
Phase 5.3  Relay Layer
Phase 5.4  Circuit Layer
Phase 5.5  Traffic Shaping
Phase 5.6  Reply Path
Phase 5.7  Exit Layer
Phase 5.8  Integration
Phase 5.9  Verification
Phase 5.10 Beta Readiness
```

Full definitions in `ENGINEERING_ROADMAP.md`. Sequencing rationale in `IMPLEMENTATION_SCHEDULE.md`.

### 3.1 Phase-to-EDS mapping

| Phase | EDS | Epic |
|---|---|---|
| 5.1 | EDS-007 (containment subset R01–R06) | EPIC-01, EPIC-08 |
| 5.2 | EDS-001 | EPIC-02 |
| 5.3 | EDS-008 | EPIC-09 |
| 5.4 | EDS-005, EDS-002 | EPIC-06, EPIC-03 |
| 5.5 | EDS-006, EDS-004 | EPIC-07, EPIC-05 |
| 5.6 | EDS-003 | EPIC-04 |
| 5.7 | EDS-009 | EPIC-10 |
| 5.8 | EDS-007 (remainder) | EPIC-08, EPIC-11 |
| 5.9 | All — conformance | EPIC-11 |
| 5.10 | All — beta gate | EPIC-12 |

---

## 4. Per-subsystem implementation breakdown

Complexity is expressed in **relative points** (1 = smallest unit of meaningful work). No calendar
estimates are given: the programme has no established velocity data, and inventing durations would
produce a schedule that is precise and wrong. See `IMPLEMENTATION_SCHEDULE.md` §1.

### EDS-001 — Packet Construction · EPIC-02

- **Objective.** Restore constant wire size across hops and preserve the verified forward construction.
- **Dependencies.** EDS-005 (epoch key material) for full function; size-invariance work is independent.
- **Complexity.** **3 points** — lowest in the programme. RS-03 verified the forward construction
  correct; work is size invariance plus conformance preservation.
- **Features.** F-02-01 length-preserving payload transform · F-02-02 path-length padding ·
  F-02-03 epoch validation · F-02-04 delay rejection (never clamp) · F-02-05 panic-free parsing
- **Deliverables.** Conforming packet construction and processing; wire-length invariant assertion.
- **Compliance tests.** T01–T14 (14). **Regression anchor:** T01.
- **Security review.** Cryptography, protocol compliance, side-channel (constant-time MAC comparison).
- **Performance.** Per-hop processing cost; packet size overhead.
- **Completion.** All 15 requirements met; T01 passes; T06 continues to pass (must not regress).

### EDS-002 — Circuit Lifecycle · EPIC-03

- **Objective.** Path establishment, rotation, destruction, and recovery with no relay linkage state.
- **Dependencies.** EDS-001, EDS-005.
- **Complexity.** **5 points** — mostly restructuring around statelessness.
- **Features.** F-03-01 selection application · F-03-02 establishment with mandatory authentication ·
  F-03-03 liveness within emission schedule · F-03-04 rotation · F-03-05 destruction and key zeroing ·
  F-03-06 fail-closed recovery with independent re-selection
- **Compliance tests.** T01–T11 (11). **Regression anchor:** T03.
- **Security review.** Protocol compliance, threat-model validation (route capture), architecture conformance.
- **Performance.** Circuit build time; rotation overhead.
- **Completion.** 15 requirements met; T03 passes; no fallback path exists in code.

### EDS-003 — Reply Path (Duplex Reply Header) · EPIC-04

- **Objective.** Session-scoped duplex reply header; stateless reverse processing.
- **Dependencies.** EDS-002, EDS-006 (supply rate), EDS-001.
- **Complexity.** **13 points** — highest in the programme. Construction adopted from an external
  specification; supply management; the most severe confirmed defect.
- **Features.** F-04-01 duplex reply header construction · F-04-02 stateless reverse processing ·
  F-04-03 rung-coupled supply · F-04-04 silent exhaustion, no signal · F-04-05 O(1) key selection via
  rotating identifier · F-04-06 reverse replay rejection
- **Compliance tests.** T01–T10 (10). **Regression anchor:** T01.
- **Security review.** Cryptography, network, protocol compliance, threat-model validation — **full
  review mandatory**, this subsystem carries the most severe confirmed defect.
- **Performance.** Reply path latency; supply overhead; inbound processing cost (must be O(1)).
- **Completion.** 12 requirements met; T01 passes — reply bytes differ on every link.

### EDS-004 — Congestion Behaviour · EPIC-05

- **Objective.** Stateless relay queue management; separated estimator / decision logic / transition.
- **Dependencies.** EDS-006 (ladder), EDS-008 (relay queue).
- **Complexity.** **5 points** — deliberately minimal by ADR-016; relay side is a discard rule.
- **Features.** F-05-01 flow-blind discard rule · F-05-02 continuous congestion estimator ·
  F-05-03 epoch-gated decision logic · F-05-04 bounded emergency descent
- **Compliance tests.** T01–T09 incl. T08a–c (12).
- **Security review.** Protocol compliance, threat-model validation (congestion as route capture).
- **Performance.** Queue behaviour under load; recovery characteristics.
- **Completion.** 14 requirements met; no code path from congestion observation to rung change.

### EDS-005 — Authority System · EPIC-06

- **Objective.** Threshold-verified membership; trust establishment; client validation.
- **Dependencies.** None technical. **Governance dependency blocks deployment, not build.**
- **Complexity.** **8 points.**
- **Features.** F-06-01 threshold signature verification · F-06-02 freshness and rollback rejection ·
  F-06-03 C19 bootstrap gate (≥3 roots) · F-06-04 fail-closed divergence handling ·
  F-06-05 discovery-is-not-trust separation · F-06-06 epoch key distribution
- **Compliance tests.** T01–T11 (11).
- **Security review.** Cryptography, protocol compliance, threat-model validation (A-DIR is the most
  consequential adversary), architecture conformance.
- **Performance.** Membership verification cost; fetch cadence invariance.
- **Completion.** 13 requirements met; client refuses to bootstrap below three roots; **tested against a
  synthetic three-authority set**.

### EDS-006 — Traffic Shaping · EPIC-07

- **Objective.** Replace additive fixed-period cover with a Loopix-class scheduled emission over a
  geometric rate ladder.
- **Dependencies.** EDS-001 (geometry).
- **Complexity.** **8 points** — full replacement; three coupled consumers; unmeasured parameters.
- **Features.** F-07-01 memoryless emission schedule · F-07-02 slot substitution · F-07-03 geometric
  ladder · F-07-04 epoch-gated transitions with hysteresis · F-07-05 client-originated cover ·
  F-07-06 returned cover and suppression detection · F-07-07 keepalive folding
- **Compliance tests.** T01–T13 (13). **Regression anchors:** T01, T02.
- **Security review.** Protocol compliance, threat-model validation, side-channel (timing).
- **Performance.** **Traffic shaping overhead is the headline metric** — bandwidth cost, throughput
  ceiling per rung, mobile viability.
- **Completion.** 18 requirements met; T01 and T02 pass; ladder parameters measured and fixed.

### EDS-007 — Client Behaviour · EPIC-08

- **Objective.** Startup, containment, level handling, session lifecycle, shutdown.
- **Dependencies.** Containment subset (R01–R06): **none**. Remainder: EDS-002, EDS-005.
- **Complexity.** **8 points** — platform-level containment on three platforms.
- **Features.** F-08-01 fail-closed containment (×3 platforms) · F-08-02 all-address-family coverage ·
  F-08-03 event-driven enforcement · F-08-04 human-confirmed level change · F-08-05 level transition
  sequence · F-08-06 activity context mapping · F-08-07 surfaced conditions
- **Compliance tests.** T01–T14 (14). **Regression anchor:** T01.
- **Security review.** Memory safety, network, threat-model validation (A-LOCAL), architecture conformance.
- **Performance.** Containment establishment latency; reaction latency to configuration change.
- **Completion.** 15 requirements met; T01 passes on all three platforms.

### EDS-008 — Relay Behaviour · EPIC-09

- **Objective.** Stateless forwarding; node-global replay; cheap unauthenticated rejection.
- **Dependencies.** EDS-001, EDS-005.
- **Complexity.** **8 points** — corrections plus state removal.
- **Features.** F-09-01 reverse-route table removal · F-09-02 node-global replay with epoch rollover ·
  F-09-03 pre-authentication rejection · F-09-04 indistinguishable rejection · F-09-05 delay rejection ·
  F-09-06 panic-free network paths · F-09-07 epoch grace and destruction
- **Compliance tests.** T01–T12 (12). **Regression anchors:** T01, T03.
- **Security review.** Memory safety, cryptography, network, side-channel, protocol compliance.
- **Performance.** **Relay performance is a headline metric** — per-packet cost, memory under session
  load, rejection cost ratio.
- **Completion.** 15 requirements met; T01 and T03 pass.

### EDS-009 — Exit Behaviour · EPIC-10

- **Objective.** Single egress enforcement point; activity isolation; randomised flow attributes.
- **Dependencies.** EDS-002 (paths), EDS-007 (context definition).
- **Complexity.** **8 points** — two corrections plus isolation as a new build.
- **Features.** F-10-01 unified egress enforcement · F-10-02 fail-closed enforcement ·
  F-10-03 activity isolation · F-10-04 per-client resource quotas · F-10-05 randomised attribute
  allocation · F-10-06 exit-side resolution with per-context isolation
- **Compliance tests.** T01–T11 (11). **Regression anchors:** T01, T06.
- **Security review.** Network, protocol compliance, threat-model validation, architecture conformance.
- **Performance.** Egress enforcement cost; isolation path multiplication cost.
- **Completion.** 14 requirements met; T01 and T06 pass; operator-facing policy claims are true.

### 4.1 Complexity summary

| EDS | Points | Rank |
|---|---:|---|
| EDS-003 Reply Path | 13 | Highest |
| EDS-005, EDS-006, EDS-007, EDS-008, EDS-009 | 8 each | High |
| EDS-002, EDS-004 | 5 each | Moderate |
| EDS-001 | 3 | Lowest |
| **Total** | **71** | |

The lowest-complexity subsystem sits on the critical path; the highest does not. This is why EDS-003 is
scheduled last despite carrying the most severe defect — it depends on the most.

---

## 5. Traceability

Every engineering task MUST carry the full chain:

```
Requirement (EDS-nnn·Rnn) → EDS → ADR → Invariant → Compliance Test
```

A task lacking any link is **not ready for work** and is rejected at grooming. The chain is enforced by
the issue template (`GITHUB_PROJECT_PLAN.md` §5) and verified at Definition of Done (§7 of
`DEFINITION_OF_DONE.md`).

Worked example:

| Link | Value |
|---|---|
| Requirement | EDS-006·R01 — observed emission rate independent of real traffic rate |
| EDS | EDS-006 Traffic Shaping |
| ADR | ADR-013 (sending process), ADR-021 + Am.01 (ladder) |
| Invariant | INV-COVER-01 |
| Compliance test | EDS-006·T01 (regression anchor) |
| Threat | A-TWO (end-to-end correlator) |

---

## 6. Team responsibilities

Roles, not headcount. The programme may be executed by a small team or by one engineer wearing several
hats; the separations below are **review separations** and matter regardless of team size.

| Role | Owns | Must not also perform |
|---|---|---|
| **Implementation Engineer** | Feature delivery, unit tests | Own security sign-off |
| **Compliance Engineer** | Compliance and regression test execution and verdicts | Implementation of the subsystem under test |
| **Security Reviewer** | Security review gates (§`SECURITY_REVIEW_PLAN.md`) | Implementation of the code under review |
| **Performance Engineer** | Benchmark execution and gate verdicts | — |
| **Release Manager** | Release gates, artefact integrity | — |
| **Architecture Liaison** | Escalation to ARB; conformance verdicts | Architectural decisions (ARB owns these) |

**Mandatory separation.** The engineer who implements a subsystem MUST NOT issue its security review
verdict or its compliance verdict. Where the team is one person, an external reviewer is required for
these two verdicts on all Critical-path subsystems (EDS-001, EDS-002, EDS-003, EDS-005, EDS-009).

---

## 7. Governing constraints on all engineering work

| # | Constraint | Source |
|---|---|---|
| C-01 | Architecture documents are read-only | Freeze Report §12 |
| C-02 | No requirement may be implemented without full traceability | EMP §5 |
| C-03 | No architectural question may be answered locally — escalate | EMP §9 |
| C-04 | Regression anchors may not be waived, deferred, or amended | EMP §2.1 |
| C-05 | No security check may have more than one implementation | INV-IMPL-03 |
| C-06 | No network input may cause abnormal termination | INV-IMPL-02 |
| C-07 | Deployment is not authorised until the governance dependency clears | Freeze Report §12 |

---

## 8. Deliverable set

| # | Document | Purpose |
|---|---|---|
| 1 | `ENGINEERING_MASTER_PLAN.md` | This document — the anchor |
| 2 | `ENGINEERING_ROADMAP.md` | Ten phases with objectives, risks, exit criteria |
| 3 | `IMPLEMENTATION_SCHEDULE.md` | Sequencing, waves, critical path |
| 4 | `GITHUB_PROJECT_PLAN.md` | Epics, features, labels, milestones, templates |
| 5 | `WORK_BREAKDOWN_STRUCTURE.md` | Task-level breakdown with traceability |
| 6 | `ENGINEERING_DEPENDENCY_GRAPH.md` | Build-order dependencies |
| 7 | `ENGINEERING_RISK_REGISTER.md` | Implementation risks and mitigations |
| 8 | `TESTING_STRATEGY.md` | Eleven test classes |
| 9 | `CICD_DESIGN.md` | Pipeline stages and gates |
| 10 | `SECURITY_REVIEW_PLAN.md` | Eight mandatory review types |
| 11 | `PERFORMANCE_BENCHMARK_PLAN.md` | Nine benchmark families |
| 12 | `RELEASE_MANAGEMENT_PLAN.md` | Six release stages |
| 13 | `ENGINEERING_GOVERNANCE_GUIDE.md` | Escalation, change control, conformance |
| 14 | `DEFINITION_OF_DONE.md` | Eleven-point project-wide DoD |
| 15 | `IMPLEMENTATION_READINESS_REPORT.md` | Go/no-go for Phase 5.1 |

---

## 9. Escalation

Engineering does not answer architectural questions. Where implementation encounters a conflict with the
frozen baseline:

1. **Stop work** on the affected task.
2. Record the conflict with evidence, the governing ADR, and why implementation cannot proceed.
3. Raise it as an issue labelled `arb-escalation`, blocking the parent Feature.
4. Route to the Architecture Liaison for ARB submission.

**Do not implement a workaround.** Two Phase 3 escalations (E-01, E-02) were resolved this way and both
produced better outcomes than a local fix would have. Procedure in `ENGINEERING_GOVERNANCE_GUIDE.md` §3.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial EMP against frozen architecture V1.0. |
