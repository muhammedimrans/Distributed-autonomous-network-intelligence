# Summary of Modified Documents — Final ARB Decisions E-01 and E-02

**Document type:** Editorial change record
**Date:** 2026-07-30
**Prepared by:** Architecture Secretary
**Scope:** Documentation updates only. No architectural decision was made, reopened, or altered.

---

## 1. New documents

| Document | Purpose |
|---|---|
| `adr/ADR-018-AMENDMENT-01-stateless-reply-path.md` | Records final ARB decision E-01 |
| `adr/ADR-016-AMENDMENT-01-congestion-separation.md` | Records final ARB decision E-02 (congestion) |
| `adr/ADR-021-AMENDMENT-01-decision-epochs.md` | Records final ARB decision E-02 (ladder) |
| `phase-04-freeze/ARCHITECTURE_FREEZE_REPORT_V1.0.md` | Authoritative V1.0 baseline declaration |
| `phase-04-freeze/MODIFIED_DOCUMENTS_SUMMARY.md` | This record |

Each amendment contains the required sections: amendment ID, reason, previous wording, final ARB
decision, engineering impact, security impact, traceability updates, superseded text, effective
architecture.

---

## 2. Modified documents

### 2.1 Architecture Decision Records

| Document | Change |
|---|---|
| `ADR-016-congestion-response.md` | Amendment banner added. **Content preserved unaltered.** |
| `ADR-018-reply-path-supply.md` | Amendment banner added. **Content preserved unaltered.** |
| `ADR-021-rate-ladder-structure.md` | Amendment banner added. **Content preserved unaltered.** |

Historical ADR text was not rewritten. Each banner names the superseded section, the governing final
decision, and the amendment that governs where the two differ.

### 2.2 Architecture

| Document | Change |
|---|---|
| `ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` | §6.5 reverse routing in-packet; §7.9 three-component congestion separation; §12.3 and §5.4 transition triggers restated; §4.2 low-latency unlinkability bound documented; §17.2 congestion gap removed |
| `ARCHITECTURE_INVARIANTS.md` | INV-ROUTE-02 clarified (permitted operational state enumerated); INV-ROUTE-06 restated for the duplex reply header; **INV-COVER-04 added**; summary updated to 43; INV-TRUST-06 added (completes ADR-019) |
| `SECURITY_MODEL.md` | §6.1 interim posture removed, defect status corrected; §10 low-latency transport bound added; §15 condition restated |
| `THREAT_MODEL.md` | A-TWO transport-class bound added; A-DOS residual updated for epoch gating; **R15 emergency-descent residual added** |
| `PROTOCOL_STATE_MACHINE.md` | Forbidden transitions **F13** and **F14** added |

### 2.3 Engineering Design Specifications

| Document | Change |
|---|---|
| `EDS-002-circuit-lifecycle.md` | Status ratified; R01 extended to reverse traffic; §10 escalation replaced with applied decision |
| `EDS-003-reply-path.md` | Retitled *Session-Scoped Duplex Reply Header*; R03 restated for in-packet reverse routing; §10 escalation replaced |
| `EDS-004-congestion-behaviour.md` | Status ratified; **R06a–R06d added**; §3.2 replaced with the three-component architecture; **T08a–T08c added**; §10 escalation replaced |
| `EDS-006-traffic-shaping.md` | R08, R09 restated as epoch-evaluated; **R09a emergency descent added**; state machine and inputs updated; T06 restated |
| `EDS-008-relay-behaviour.md` | Status ratified; **R02a permitted operational state added**; §10 escalation replaced |

### 2.4 Engineering supporting documents

| Document | Change |
|---|---|
| `ENGINEERING_CROSS_REFERENCE_MATRIX.md` | Regenerated. §5 final-decision coverage added |
| `CONFORMANCE_TEST_MATRIX.md` | Regenerated. §3 tests-added-by-decision section added |
| `ENGINEERING_DEPENDENCY_GRAPH.md` | Both blocked edges removed; §6 sequencing change from E-01 |
| `ENGINEERING_DESIGN_INDEX.md` | Authorisation status rewritten; all nine EDS ratified; escalations section replaced |
| `ENGINEERING_READINESS_REPORT.md` | Recommendation changed to **READY FOR IMPLEMENTATION**; risks, dependencies, sequence, and conditions updated |

---

## 3. Change metrics

| Metric | Before | After |
|---|---|---|
| Open ARB escalations | 2 | **0** |
| EDS ratified | 5 of 9 | **9 of 9** |
| Blocked dependency edges | 2 | **0** |
| Invariants | 41 | **43** |
| Normative requirements | 126 | **132** |
| Compliance tests | 105 | **108** |
| Return-direction migrations | 2 | **1** |
| Freeze criteria outstanding | 1 | **0** (F-12 withdrawn) |

---

## 4. Editorial discipline

| Constraint | Compliance |
|---|---|
| No architecture review performed | ✅ |
| No ADR discussion reopened | ✅ |
| No new protocol features introduced | ✅ |
| No alternative architectures suggested | ✅ |
| No new findings created | ✅ |
| No new unresolved issues created | ✅ |
| No protocol goals changed | ✅ |
| No unrelated sections modified | ✅ |
| No speculative improvements added | ✅ |
| Historical ADR content preserved | ✅ — amendments are separate documents |

All changes derive directly from the two final ARB decisions. Where a document was not affected by
E-01 or E-02, it was not touched.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Architecture Secretary | Initial change record. |
