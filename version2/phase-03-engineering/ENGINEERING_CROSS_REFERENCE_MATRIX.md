# Engineering Cross-Reference Matrix

**Document type:** Phase 3 traceability  
**Version:** 1.0 · **Date:** 2026-07-30  
**Baseline:** Zero Protocol V1.0 architecture (post final ARB decisions E-01, E-02)

Generated from the Engineering Design Specifications. Regenerated whenever any EDS changes.

---

## 1. Architecture → ADR → EDS

| ADR | Realised in |
|---|---|
| ADR-001 | EDS-006 |
| ADR-001 Am.01 | EDS-001, EDS-002, EDS-007, EDS-008 |
| ADR-002 | EDS-007, EDS-009 |
| ADR-003 | EDS-001 |
| ADR-004 | EDS-001, EDS-002, EDS-004, EDS-008 |
| ADR-005 | EDS-001, EDS-008 |
| ADR-005 Am.01 | EDS-001, EDS-003 |
| ADR-006 | EDS-002, EDS-003, EDS-008 |
| ADR-007 | EDS-008 |
| ADR-009 | EDS-005, EDS-007 |
| ADR-010 | EDS-002, EDS-004, EDS-007, EDS-009 |
| ADR-012 | EDS-001, EDS-008 |
| ADR-013 | EDS-001, EDS-006 |
| ADR-014 | EDS-009 |
| ADR-016 | EDS-002, EDS-004, EDS-006, EDS-008 |
| ADR-016 Am.01 | EDS-004, EDS-006 |
| ADR-017 | EDS-002, EDS-007, EDS-009 |
| ADR-018 | EDS-002, EDS-003, EDS-004, EDS-006 |
| ADR-018 Am.01 | EDS-002, EDS-003, EDS-006, EDS-008 |
| ADR-019 | EDS-005 |
| ADR-020 | EDS-002, EDS-007 |
| ADR-021 | EDS-003, EDS-004, EDS-006 |
| ADR-021 Am.01 | EDS-004, EDS-006 |

---

## 2. Invariant → EDS

| Invariant | Enforced in |
|---|---|
| INV-AUTH-01 | EDS-002 |
| INV-AUTH-02 | EDS-002 |
| INV-AUTH-04 | EDS-008 |
| INV-AUTH-05 | EDS-001, EDS-004, EDS-008 |
| INV-AUTH-06 | EDS-005 |
| INV-COVER-01 | EDS-002, EDS-004, EDS-006 |
| INV-COVER-02 | EDS-004, EDS-006 |
| INV-COVER-03 | EDS-004, EDS-006 |
| INV-COVER-04 | EDS-004, EDS-006 |
| INV-EXIT-01 | EDS-009 |
| INV-EXIT-02 | EDS-002, EDS-007, EDS-009 |
| INV-EXIT-03 | EDS-009 |
| INV-IMPL-01 | EDS-002, EDS-003, EDS-007 |
| INV-IMPL-02 | EDS-001, EDS-008 |
| INV-IMPL-03 | EDS-009 |
| INV-LEVEL-01 | EDS-006, EDS-007 |
| INV-LEVEL-02 | EDS-002, EDS-004, EDS-007 |
| INV-LEVEL-03 | EDS-007, EDS-009 |
| INV-PKT-01 | EDS-001 |
| INV-PKT-02 | EDS-001 |
| INV-PKT-03 | EDS-001 |
| INV-PKT-04 | EDS-001, EDS-006, EDS-008 |
| INV-ROUTE-02 | EDS-002, EDS-003, EDS-004, EDS-008 |
| INV-ROUTE-03 | EDS-001 |
| INV-ROUTE-04 | EDS-001 |
| INV-ROUTE-05 | EDS-004, EDS-008 |
| INV-ROUTE-06 | EDS-003, EDS-006 |
| INV-TIME-01 | EDS-001, EDS-003, EDS-008 |
| INV-TIME-02 | EDS-008 |
| INV-TIME-03 | EDS-002, EDS-005, EDS-008 |
| INV-TRUST-01 | EDS-005, EDS-007 |
| INV-TRUST-02 | EDS-005 |
| INV-TRUST-03 | EDS-005, EDS-008 |
| INV-TRUST-04 | EDS-002, EDS-005, EDS-007 |
| INV-TRUST-05 | EDS-002, EDS-007 |
| INV-TRUST-06 | EDS-005 |
| INV-WIRE-01 | EDS-001, EDS-003 |
| INV-WIRE-02 | EDS-001 |
| INV-WIRE-03 | EDS-005, EDS-006, EDS-007 |

---

## 3. Finding → EDS

| Finding | Specified in |
|---|---|
| `ZP-C-01` | EDS-001 |
| `ZP-C-18` | EDS-001, EDS-008 |
| `ZP-C-28` | EDS-001, EDS-006 |
| `ZP-C-42` | EDS-005 |
| `ZP-H-08` | EDS-003 |
| `ZP-H-17` | EDS-008 |
| `ZP-H-26` | EDS-008 |
| `ZP-H-30` | EDS-006 |
| `ZP-H-45` | EDS-005 |
| `ZP-H-64` | EDS-009 |
| `ZP-H-65` | EDS-009 |
| `ZP-M-52` | EDS-009 |
| `ZP-M-66` | EDS-009 |
| `ZP-M-70` | EDS-007 |
| `ZP-M-73` | EDS-007 |
| `ZP-M-75` | EDS-006 |

---

## 4. EDS coverage summary

| EDS | Title | Reqs | Tests | ADRs | Invariants | Status |
|---|---|---:|---:|---:|---:|---|
| EDS-001 | Packet Construction | 15 | 14 | 7 | 11 | **Ratified** |
| EDS-002 | Circuit Lifecycle | 15 | 11 | 9 | 10 | **Ratified** |
| EDS-003 | Reply Path | 12 | 10 | 5 | 5 | **Ratified** |
| EDS-004 | Congestion Behaviour | 14 | 12 | 7 | 8 | **Ratified** |
| EDS-005 | Authority System | 13 | 11 | 2 | 8 | **Ratified** |
| EDS-006 | Traffic Shaping | 19 | 13 | 8 | 8 | **Ratified** |
| EDS-007 | Client Behaviour | 15 | 14 | 6 | 9 | **Ratified** |
| EDS-008 | Relay Behaviour | 15 | 12 | 8 | 10 | **Ratified** |
| EDS-009 | Exit Behaviour | 14 | 11 | 4 | 5 | **Ratified** |
| **Total** | | **132** | **108** | | | **0 blocked** |

---

## 5. Final ARB decision coverage

| Decision | Amendments | EDS updated | Invariants |
|---|---|---|---|
| **E-01** Stateless relay / duplex reply header | ADR-018 Am.01 | EDS-002, EDS-003, EDS-008 | INV-ROUTE-02 (clarified), INV-ROUTE-06 (restated) |
| **E-02** Congestion estimator separation | ADR-016 Am.01, ADR-021 Am.01 | EDS-004, EDS-006 | INV-COVER-04 (new) |

---

## 6. Traceability rule

Every requirement carries a `Traces to` column naming at least one invariant, ADR decision item, or
specification section. **No requirement exists without architectural authority.**

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-29 | Chief Systems Engineer | Initial. |
| 1.0 | 2026-07-30 | Architecture Secretary | Regenerated after final ARB decisions E-01 and E-02. |
