# Architecture Freeze — Definition and Criteria

**Document type:** Governance record — milestone definition
**Board:** Zero Protocol Architecture Review Board (ARB)
**Date:** 2026-07-28
**Status:** Adopted
**Origin:** ARB-009 (R1 AR-003, AR-004)

---

## 1. Why this milestone exists

The Version 2 process defined six phases but no terminal gate between architecture and engineering. The
practical consequence is that "the architecture is finished" has no definition, and without one it is
decided by whoever begins Phase 3 first.

Architecture Freeze is that definition.

---

## 2. Definition

**Architecture Freeze** is the point at which the Version 2 architecture becomes closed to change
except through the superseding-ADR process.

At freeze:

- Every ADR is `Accepted`.
- Every specification section is `Ratified`.
- Every invariant is `Ratified`.
- Every ARB freeze blocker is closed.
- The architecture may no longer be amended by editing. Change requires a superseding ADR, ARB
  re-ratification, and a specification version increment.

**Freeze is not completion.** Deferred items remain open; research topics remain open; the network-scale
precondition remains unmet. Freeze asserts only that the architecture is stable enough that Engineering
Design will not be invalidated by it.

---

## 3. What freeze does and does not authorise

| Freeze authorises | Freeze does not authorise |
|---|---|
| Phase 3 Engineering Design to begin | Phase 5 implementation |
| Wire formats and key schedules to be specified against ratified sections | Any security claim to be made publicly |
| Conformance tests to be written against ratified invariants | Deployment |
| External cryptographic review to be commissioned | The architecture to be described as complete |

Engineering Design additionally requires the Engineering Readiness Review (ARB-011), which is a separate
gate.

---

## 4. Entry criteria

Freeze **MUST NOT** be declared until all eleven criteria are satisfied. Each is objectively checkable.

### F-01 — Eight ratification blockers resolved
Every finding in `PHASE_2_5_RATIFICATION_PLAN.md` has left `Needs Testing` with a recorded result.
**Closes:** ARB-006. **Effect:** unblocks 25 invariants and nine specification sections.

### F-02 — Packet construction decided
An amending ADR selects bespoke or adopted construction. Specification §6 loses `[Pending Decision]`.
**Closes:** ARB-001.

### F-03 — Congestion control decided
A new ADR specifies the mechanism and records its evaluation against INV-COVER-01.
**Closes:** ARB-002.

### F-04 — Activity context defined
The isolation unit is defined normatively. INV-EXIT-02 has a verification method that can be executed.
**Closes:** ARB-003.

### F-05 — Reply-block exhaustion specified
Behaviour on exhaustion is normative, including whether a signal is emitted and how it is concealed.
**Closes:** ARB-004.

### F-06 — Rate ladder structure specified
Rung count and the inter-rung rule are normative. Exact rates may remain deferred.
**Closes:** ARB-007.

### F-07 — Authority threshold adopted with governance
Constraint C19 is adopted **and** the governance ADR establishing authority selection, admission, and
removal is `Accepted`. Neither may be adopted without the other.
**Closes:** ARB-008, ARB-019 (governance).

### F-08 — Client leak containment decided
An ADR covering `ZP-C-68`, `ZP-C-69`, `ZP-M-70` is `Accepted`.
**Closes:** ARB-019 (leak containment), ARB-005 (partial).

### F-09 — L1 contradiction resolved
Either the invariants carry a justified L1 exemption or L1 is redefined. A correct implementation must
exist.
**Closes:** ARB-013.

### F-10 — Guarantee language harmonised
Specification §4.2 uses the Security Model's classification vocabulary. No section claims a property the
Security Model classifies as Conditional without stating the condition inline.
**Closes:** ARB-014.

### F-11 — All ADRs Accepted, all sections and invariants Ratified
No `Draft`, `Pending Ratification`, or `Pending Decision` marker remains anywhere in the Phase 2
document set.
**Closes:** the process precondition in `version2/README.md`.

---

## 5. Exit criteria — what freeze produces

| Artefact | Content |
|---|---|
| **Freeze declaration** | Signed record naming the specification version frozen, the date, and the ARB members assenting |
| **Frozen specification version** | Version incremented to 1.0; all status markers removed or set to `Ratified` |
| **Open-items register** | Every deferred item, research topic, and unmet precondition, explicitly carried forward |
| **Amendment procedure** | The superseding-ADR path, now the only route to architectural change |

---

## 6. Criteria explicitly NOT required for freeze

Recorded to prevent scope creep at the gate.

| Not required | Reason |
|---|---|
| Network scale precondition (T9) met | A deployment property. Freeze is about architectural stability, not about whether the network yet delivers anonymity |
| Authority set operational | C19 must be *adopted*; the authorities must exist before deployment, not before freeze |
| Diagrams produced (ARB-024) | Documents the architecture; does not decide it |
| Formal analysis complete | Research topic; correctly outside Phase 2 |
| Website fingerprinting addressed | Explicitly not claimed; a declared gap |
| Entry point distribution solved | Blocks a claim, not a design |
| Incentive layer decided | No dependency on any frozen section |

---

## 7. Freeze status as at this record

| Criterion | Status |
|---|---|
| F-01 Ratification blockers | **OPEN** — 8 findings |
| F-02 Packet construction | **OPEN** |
| F-03 Congestion control | **OPEN** |
| F-04 Activity context | **OPEN** |
| F-05 Reply-block exhaustion | **OPEN** |
| F-06 Rate ladder structure | **OPEN** |
| F-07 Authority threshold + governance | **OPEN** |
| F-08 Leak containment | **OPEN** |
| F-09 L1 contradiction | **OPEN** |
| F-10 Guarantee language | **OPEN** |
| F-11 All ratified | **OPEN** |

**0 of 11 criteria satisfied. Architecture Freeze MUST NOT be declared.**

---

## 8. Estimated path

The ARB records that none of the eleven criteria requires research.

| Criterion group | Nature |
|---|---|
| F-01 | Verification against existing code — 8 tasks |
| F-02, F-03, F-04, F-05, F-06 | Decisions requiring no new information — 5 ADRs |
| F-07, F-08 | New decisions — 2 ADRs, one with a governance dependency |
| F-09, F-10 | Corrections to existing documents |
| F-11 | Process — ratification once the above close |

F-07's governance component is the only criterion with an external dependency: it requires identifying
parties willing to operate authorities in distinct jurisdictions. The ARB flags this as the item most
likely to determine the freeze date, and notes it is not an engineering task.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Architecture Review Board | Initial freeze definition. 0 of 11 criteria satisfied. |
