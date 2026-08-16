# Engineering Design Index

**Document type:** Phase 3 index
**Status:** Ratified — architecture baseline V1.0
**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Authorisation status

The Architecture Review Board has issued final decisions on both outstanding conflicts (**E-01**,
**E-02**). No unresolved architectural conflict remains.

The architecture is at baseline **V1.0**. All nine Engineering Design Specifications are ratified for
implementation. One subsystem (EDS-005) remains **operationally contingent** on a governance dependency —
three independent authorities — which is a deployment precondition, not an engineering blocker.

See `ARCHITECTURE_FREEZE_REPORT_V1.0.md`.

## 2. Specifications

| EDS | Subject | Status | Governing ADRs |
|---|---|---|---|
| [EDS-001](EDS-001-packet-construction.md) | Packet Construction | **Ratified** | ADR-003, ADR-004, ADR-005, ADR-005 Am.01, ADR-012 |
| [EDS-002](EDS-002-circuit-lifecycle.md) | Circuit Lifecycle | **Ratified** | ADR-006, ADR-010, ADR-004, ADR-016 |
| [EDS-003](EDS-003-reply-path.md) | Reply Path (Duplex Reply Header) | **Ratified** | ADR-006, ADR-005 Am.01, ADR-018, ADR-021 |
| [EDS-004](EDS-004-congestion-behaviour.md) | Congestion Behaviour | **Ratified** | ADR-016, ADR-021, ADR-004, ADR-010 |
| [EDS-005](EDS-005-authority-system.md) | Authority System | **Ratified** — operationally contingent | ADR-009, ADR-019 |
| [EDS-006](EDS-006-traffic-shaping.md) | Traffic Shaping | **Ratified** | ADR-013, ADR-021, ADR-018, ADR-016 |
| [EDS-007](EDS-007-client-behaviour.md) | Client Behaviour | **Ratified** | ADR-002, ADR-010, ADR-017, ADR-020 |
| [EDS-008](EDS-008-relay-behaviour.md) | Relay Behaviour | **Ratified** | ADR-006, ADR-004, ADR-012, ADR-016, ADR-007 |
| [EDS-009](EDS-009-exit-behaviour.md) | Exit Behaviour | **Ratified** | ADR-014, ADR-017, ADR-010 |

## 3. Supporting deliverables

| Document | Contents |
|---|---|
| [Cross-Reference Matrix](ENGINEERING_CROSS_REFERENCE_MATRIX.md) | Architecture → ADR → EDS → Invariant, generated from source |
| [Conformance Test Matrix](CONFORMANCE_TEST_MATRIX.md) | 105 observable tests; 10 regression anchors |
| [Dependency Graph](ENGINEERING_DEPENDENCY_GRAPH.md) | Edges, critical path, parallelisation waves |
| [Engineering Readiness Report](ENGINEERING_READINESS_REPORT.md) | Per-subsystem readiness, risks, implementation order |

## 4. Final ARB decisions applied

| ID | Decision | Amendments | Effect |
|---|---|---|---|
| **E-01** | Stateless relay architecture preserved; interim relay-state remediation permanently rejected; session-scoped duplex reply header adopted for interactive transport | ADR-018 Am.01 | EDS-002, EDS-003, EDS-008 unblocked; two-stage migration eliminated; F-12 withdrawn |
| **E-02** | Congestion estimation and ladder transition formally separated; transitions evaluated only at traffic-independent decision epochs | ADR-016 Am.01, ADR-021 Am.01 | EDS-004, EDS-006 unblocked; INV-COVER-04 added |

**No unresolved architectural conflict remains.**

## 5. Totals

| Metric | Count |
|---|---:|
| Specifications | 9 |
| Normative requirements | 132 |
| Compliance tests | 108 |
| Regression anchors (currently failing) | 10 |
| ARB escalations | **0** |
| Subsystems ratified | **9** |

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-29 | Chief Systems Engineer | Initial Phase 3 index. |
| 1.0 | 2026-07-30 | Architecture Secretary | E-01 and E-02 applied. All nine EDS ratified. |
