# Zero Protocol V2 — Traceability Validation

**Review type:** Independent architecture review
**Method:** Mechanical trace of all 86 findings through the required chain
**Date:** 2026-07-28

---

## 1. Required chain

```
Finding  ──►  ADR  ──►  Architecture  ──►  Invariant
(problem)  (decision)  (specification)  (enforceable property)
```

A link is **complete** when the finding is named in an ADR's Related Findings, that ADR governs a
specification section, and an invariant derived from that ADR names the finding with a verification
method.

Validation was performed programmatically against the source documents rather than against
`ARCHITECTURE_DECISION_TRACEABILITY.md`, so that the traceability document itself is under test.

---

## 2. Results

| Link | Complete | Incomplete | Rate |
|---|---:|---:|---|
| Finding → ADR | 70 | **16** | 81% |
| Finding → Architecture | 70 | 16 | 81% |
| Finding → Invariant | 50 | **36** | 58% |
| **Full chain** | **50** | **36** | **58%** |

**42% of findings do not reach an enforceable invariant.**

---

## 3. Break at Finding → ADR (16 findings)

| Finding | Severity | Routed to | Assessment |
|---|---|---|---|
| `ZP-C-12` | **Critical** | Engineering Design | **Unacceptable.** This is the named ratification blocker for ADR-001, the foundational decision. No ADR records what the architecture becomes if the finding is confirmed |
| `ZP-C-68` | **Critical** | Engineering Design | **Unacceptable.** Whether the system fails closed is architectural, not an implementation technique |
| `ZP-C-69` | **Critical** | Engineering Design | **Unacceptable.** As above |
| `ZP-H-13` | High | Engineering Design | Acceptable — component selection |
| `ZP-H-77` | High | Engineering Design | Acceptable — implementation discipline |
| `ZP-H-78` | High | Engineering Design | Acceptable — test strategy |
| `ZP-H-83` | High | Engineering Design | Acceptable — test strategy |
| `ZP-H-85` | High | Engineering Design | **Marginal.** Release trust root is arguably an identity-lifecycle decision (see AR-J-08) |
| `ZP-M-20`, `ZP-M-21`, `ZP-L-53`, `ZP-M-79`, `ZP-M-80`, `ZP-M-81`, `ZP-M-82`, `ZP-L-84` | Medium/Low | Engineering Design / process | Acceptable |

Three Critical findings bypass the decision layer. See **AR-C-05**.

Note that `ZP-C-68` and `ZP-C-69` do reach invariants (INV-IMPL-01, INV-LEVEL-03), so they are enforced
— but with no recorded reasoning, no alternatives considered, and no traceable justification for the
approach taken. That is precisely the condition the ADR process was introduced to eliminate.

---

## 4. Break at Finding → Invariant (36 findings)

Critical and High findings that reach no invariant:

| Finding | Severity | Subject | Consequence |
|---|---|---|---|
| `ZP-C-54` | **Critical** | Service address truncation | No enforceable uniqueness property; no verification method |
| `ZP-C-55` | **Critical** | Descriptor protection from public data | No enforceable confidentiality property against the storing node |
| `ZP-H-34` | High | Website fingerprinting | Explicitly not claimed — acceptable |
| `ZP-H-45` | High | Discovery amplification | Requirement exists in §9.6; no invariant |
| `ZP-H-49` | High | Lookup address disclosure | Requirement exists in §10.4; no invariant |
| `ZP-H-50` | High | Service enumeration | Requirement exists in §10.4; no invariant |
| `ZP-H-56` | High | Hidden-service handshake | Covered transitively by INV-AUTH-01/02 |
| `ZP-H-57` | High | Introduction abuse | Requirement exists in §10.6; no invariant |
| `ZP-H-64` | High | Egress enforcement | Covered by INV-EXIT-01 |
| `ZP-H-65` | High | Exit resource exhaustion | Covered by INV-EXIT-03 |

**The hidden-service subsystem is the least enforced part of the architecture.** Six of its findings —
including both Critical ones — have requirements in §10 but no invariant, meaning no verification
method and no conformance test. Given that §10.8 already concedes the subsystem cannot deliver its
purpose at current scale, the absence of enforceability compounds a subsystem already identified as
weakest for the highest-risk users. See **AR-J-07**.

---

## 5. Reverse trace — do invariants trace back?

| Check | Result |
|---|---|
| Invariants naming at least one ADR | 39 / 39 |
| Invariants naming at least one finding | 39 / 39 |
| Invariants with a verification method | 39 / 39 |
| Invariants with a status | 39 / 39 |

**The reverse direction is complete.** Every invariant is justified. The defect is in the forward
direction: requirements exist that no invariant enforces.

---

## 6. ADR → Architecture coverage

| Check | Result |
|---|---|
| ADRs realised in at least one specification section | 15 / 15 |
| Specification sections with a governing ADR | 17 / 17 |
| ADRs producing at least one invariant | 15 / 15 |

Complete.

---

## 7. Validation of the traceability document itself

`ARCHITECTURE_DECISION_TRACEABILITY.md` was independently regenerated during this review and compared
to the committed version.

| Check | Result |
|---|---|
| Finding-to-ADR mapping matches | **Yes** |
| Finding count matches (86) | **Yes** |
| Findings-without-ADR count matches (16) | **Yes** |
| Blocked-invariant count matches (25) | **Yes** |
| Regeneration provenance recorded | **No** — see AR-E-03 |

The document is accurate. It carries no stamp indicating when it was generated or from what, so
staleness will be undetectable. See **AR-E-03**.

---

## 8. Summary

| Assessment | Result |
|---|---|
| Reverse traceability (invariant → decision → problem) | **Complete** |
| Forward traceability (problem → enforceable property) | **58%** |
| Critical findings with a complete chain | **17 of 20** |
| Structural integrity of the mapping | **Sound** |

**Traceability score: 6 / 10.** The framework is well-built and the reverse direction is exemplary.
The score reflects that 42% of findings — including two Critical ones — terminate before reaching an
enforceable property, and that three Critical findings bypass the decision layer entirely.

The distinction that matters: this is not a documentation defect. A requirement with no invariant has
no verification method, and the document set's own premise (`ARCHITECTURE_INVARIANTS.md` §1) is that
requirements without assertions are not detected when violated — the exact mechanism by which the three
most severe findings in the original register survived 2,294 tests.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Independent Principal Protocol Reviewer | Initial traceability validation. |
