# Architecture Review Board — Finding Disposition Register

**Document type:** Governance record — authoritative disposition of all review findings
**Board:** Zero Protocol Architecture Review Board (ARB)
**Date:** 2026-07-28
**Status:** Final for Phase 2

---

## 1. Purpose and authority

This register is the single authoritative disposition of every finding raised by the three independent
reviews. It supersedes the individual review documents for the purpose of deciding what will be acted
upon.

The source reviews remain in the repository as evidence and are not amended. Where this register and a
source review differ, this register governs.

### 1.1 Disposition vocabulary

| Disposition | Meaning |
|---|---|
| **ACCEPTED** | The finding is valid and will be actioned as stated |
| **ACCEPTED WITH MODIFICATION** | The finding is valid; the ARB alters its scope, severity, or remedy |
| **DEFERRED** | The finding is valid; action is scheduled after a named milestone |
| **REJECTED** | The ARB declines to act, with recorded reason and accepted residual risk |
| **MERGED** | Duplicate of another finding; disposition inherited |

### 1.2 Gate classification

| Gate | Meaning |
|---|---|
| **FREEZE BLOCKER** | Architecture Freeze cannot be declared while open |
| **PRE-DESIGN** | Must close before Phase 3 begins, may follow freeze |
| **POST-FREEZE** | May be actioned after freeze without reopening the architecture |

### 1.3 Provenance

`R1` = ChatGPT review · `R2` = Gemini review · `R3` = Independent Principal Protocol Review

---

## 2. Summary

| Disposition | Count |
|---|---:|
| ACCEPTED | 25 |
| ACCEPTED WITH MODIFICATION | 5 |
| DEFERRED | 3 |
| REJECTED | 1 |
| **Total dispositions** | **34** |

| Gate | Count |
|---|---:|
| FREEZE BLOCKER | 11 |
| PRE-DESIGN | 12 |
| POST-FREEZE | 10 |
| REJECTED (no gate) | 1 |

**Source findings merged:** 39 raised across three reviews → 34 distinct dispositions after merging.

Identifier `ARB-010` is unassigned: R1 AR-003 and AR-004 were merged into ARB-009 during disposition.
Unassigned identifiers are not reused.

---

## 3. Freeze blockers

Architecture Freeze cannot be declared while any of these remain open.

### ARB-001 — Packet construction decision is unmade
**Source:** R3 AR-C-01 · **Severity:** Critical · **Disposition: ACCEPTED** · **Gate: FREEZE BLOCKER**

ADR-005 leaves bespoke-versus-adopted open and assigns burden of proof to retention. Specification §6
is marked `[Pending Decision]`. §5, §7, §12, §13 depend on §6.

**Action:** Complete the ADR-005 evaluation; issue an amending ADR selecting one option.
**Owner:** Chief Protocol Architect. **Not blocked by any finding** — this is a decision, not a
verification, and can be made now.

---

### ARB-002 — Congestion control absent under mandatory statelessness
**Source:** R2 AR-001 + R3 AR-C-02 (merged) · **Severity:** Critical · **Disposition: ACCEPTED** ·
**Gate: FREEZE BLOCKER**

INV-ROUTE-02 removes the state conventional congestion control requires. No replacement specified.

**ARB addition (see D-04):** any candidate mechanism MUST be evaluated against INV-COVER-01 before
adoption. A mechanism that modulates sending in response to congestion modulates sending in response to
traffic, which that invariant forbids. This tension is the substance of the finding.

**Action:** New ADR. R2's Active Queue Management proposal is recorded as a candidate input, not as the
decision.

---

### ARB-003 — "Activity context" is circularly defined
**Source:** R3 AR-C-03 · **Severity:** Critical · **Disposition: ACCEPTED** · **Gate: FREEZE BLOCKER**

The isolation unit is defined by the requirement placed on it, not by what constitutes it. INV-EXIT-02
is unverifiable as a result. Granularity determines both privacy delivered and path count required,
which feeds back into ADR-010 diversity constraints.

**Action:** Define normatively in an amending ADR-014. Until then Specification §11.3 is to be marked
`[Pending Decision]`.

---

### ARB-004 — Reply-block exhaustion behaviour unspecified
**Source:** R3 AR-C-04 · **Severity:** Critical · **Disposition: ACCEPTED** · **Gate: FREEZE BLOCKER**

Described as a consequence, never specified as a requirement. Signalling is a candidate side channel
(supply correlates with expected return volume); silence is a usability failure that will be
misdiagnosed as network fault.

**Action:** Specify normatively in an amending ADR-006, including whether any signal is emitted and how
it is concealed.

---

### ARB-006 — 64% of invariants unenforceable pending eight verifications
**Source:** R2 AR-003 + R3 AR-C-06 (merged) · **Severity:** Critical · **Disposition: ACCEPTED** ·
**Gate: FREEZE BLOCKER**

25 of 39 invariants Pending Ratification, blocked by `ZP-C-07`, `ZP-C-12`, `ZP-C-15`, `ZP-C-28`,
`ZP-C-36`, `ZP-H-26`, `ZP-M-04`, `ZP-M-66`. No ADR Accepted; no section Ratified.

**ARB note:** R1 classified three of these as "monitoring items." The ARB rejects that classification —
monitoring is appropriate for accepted residual risk, not for unverified facts on which security
properties depend.

**Action:** Phase 2.5 Ratification Sprint (R2's framing, adopted). See
`PHASE_2_5_RATIFICATION_PLAN.md`.

---

### ARB-007 — Rate ladder structure unspecified
**Source:** R3 AR-C-07 · **Severity:** Critical → **Major** · **Disposition: ACCEPTED WITH
MODIFICATION** · **Gate: FREEZE BLOCKER**

**ARB modification.** R3 required the ladder to be specified. The ARB separates two questions:
- **Structure** — rung count and the rule relating rungs — is architectural, because it determines
  whether INV-COVER-03 can be verified. **Must be specified before freeze.**
- **Exact rates** are a measurement question and are correctly deferred to Engineering Design.

Severity reduced to Major on the basis of that separation.

---

### ARB-008 — Single-authority posture; multi-authority threshold
**Source:** R2 AR-002 + R3 AR-J-08/R-07 (merged) · **Severity:** Critical · **Disposition: ACCEPTED
WITH MODIFICATION** · **Gate: FREEZE BLOCKER**

**Adopted:** Constraint C19 — production clients hardcode *n* ≥ 3 distinct authority trust roots and
refuse to bootstrap below threshold.

**ARB modification (see D-05):** C19 makes the product non-functional until three independent
authorities exist. The ARB does not overturn this — it is correct fail-closed behaviour — but records
that it converts a technical constraint into a business commitment. C19 MUST be adopted concurrently
with the governance ADR (ARB-019), or the network cannot operate.

---

### ARB-013 — L1 contradicts INV-WIRE-02 and INV-ROUTE-02
**Source:** R3 AR-J-02 · **Severity:** Major · **Disposition: ACCEPTED** · **Gate: FREEZE BLOCKER**

Verified by the ARB (D-02). At L1 the entry node infers path length and must associate return traffic
with the client. Neither invariant carries an L1 exception. **No correct implementation exists.**

**Action:** Resolve explicitly — scope the invariants with a justified L1 exemption, or redefine L1.

---

### ARB-014 — Specification §4.2 overstates L3's guarantee
**Source:** R3 AR-J-03 · **Severity:** Major · **Disposition: ACCEPTED** · **Gate: FREEZE BLOCKER**

§4.2 states L3 "**Guarantees:** … resistance to correlation"; `SECURITY_MODEL.md` classifies the same
property Conditional and concludes the system "does not provide anonymity."

**ARB note:** this is the defect class Version 2 exists to eliminate, present in the authoritative
document. Given the architecture will become a public specification, this carries reputational as well
as technical weight.

**Action:** Adopt the Security Model's classification vocabulary in both documents.

---

### ARB-009 — Architecture Freeze milestone not defined
**Source:** R1 AR-004 + R1 AR-003 (merged) · **Severity:** Major · **Disposition: ACCEPTED** ·
**Gate: FREEZE BLOCKER**

No terminal gate exists between review and Engineering Design. **Action:**
`ARCHITECTURE_FREEZE_CRITERIA.md`, produced in this phase.

---

### ARB-019 — Governance and leak-containment decisions absent
**Source:** R3 AR-J-08 (split) · **Severity:** Major · **Disposition: ACCEPTED WITH MODIFICATION** ·
**Gate: FREEZE BLOCKER (partial)**

R3 identified five domains without a governing ADR. The ARB splits them by gate:

| Domain | Gate |
|---|---|
| **Governance** — authority selection, admission, removal | **FREEZE BLOCKER** — ADR-009's central property depends on it; prerequisite for ARB-008 |
| **Client leak containment** (`ZP-C-68`, `ZP-C-69`, `ZP-M-70`) | **FREEZE BLOCKER** — whether the system fails closed is architectural |
| Recovery | PRE-DESIGN — fold into amended ADR-006 |
| Identity lifecycle | PRE-DESIGN |
| Deployment | POST-FREEZE |

---

## 4. Pre-design items

Must close before Phase 3 begins; may follow freeze.

| ID | Finding | Source | Disposition | Note |
|---|---|---|---|---|
| **ARB-005** | Three Critical findings bypass the ADR layer (`ZP-C-12`, `ZP-C-68`, `ZP-C-69`) | R3 AR-C-05 | ACCEPTED | `ZP-C-12` additionally requires a recorded contingency: what the architecture becomes if the finding is confirmed |
| **ARB-012** | Specification §15/§16 duplicate the invariant catalogue | R3 AR-J-01 | ACCEPTED | Collapse to references. Reproduces the defect INV-IMPL-03 prohibits |
| **ARB-015** | INV-ROUTE-02 scope silent on entries and exits | R3 AR-J-04 | ACCEPTED | Exits require flow state; invariant must scope or justify |
| **ARB-016** | INV-LEVEL-02 asserts a conceded impossibility | R3 AR-J-05 | ACCEPTED | Restate as protocol-scope; acknowledge OS limitation inline |
| **ARB-017** | T9 "sufficient scale" is unfalsifiable | R3 AR-J-06 | ACCEPTED | Define threshold or derivation method. Gates every anonymity claim |
| **ARB-018** | Two Critical hidden-service findings reach no invariant | R3 AR-J-07 | ACCEPTED | Add invariants for address-to-key uniqueness and descriptor confidentiality |
| **ARB-021** | "Surface" carries normative force, undefined | R3 AR-J-10 | ACCEPTED | Define in Glossary with a minimum bar |
| **ARB-022** | Delay class count unspecified | R3 AR-J-11 | ACCEPTED WITH MODIFICATION | Count must be stated; distribution parameters deferred to Engineering |
| **ARB-023** | Emission rate × per-hop delay joint bound unspecified | R3 AR-J-12 | ACCEPTED | Specify node behaviour when queue bound is reached |
| **ARB-026** | Deprecated term "circuit" in a section heading | R3 AR-N-01 | ACCEPTED | Normalise to *path* or withdraw the deprecation |
| **ARB-028** | Reserved extension points carry no invariant | R3 AR-N-03 | ACCEPTED | Promote both §17.1 requirements to invariants |
| **ARB-032** | "Provisional" semantics conflict between README and §16 | R3 AR-E-02 | ACCEPTED | Distinguish "not ratified" from "not binding" |

---

## 5. Post-freeze items

May be actioned after freeze without reopening the architecture.

| ID | Finding | Source | Disposition | Note |
|---|---|---|---|---|
| **ARB-011** | Engineering Readiness Review absent | R1 AR-006 | ACCEPTED | Produce before Phase 3; gates design, not architecture |
| **ARB-020** | Goals §1.3 misuse RFC 2119 keywords | R3 AR-J-09 | ACCEPTED WITH MODIFICATION | **Severity Major → Minor.** Goals are not requirements; remove keywords rather than harmonise them |
| **ARB-024** | Topology and sequence diagrams absent | R1 AR-001 + R1 AR-002 + R2 AR-004 (merged) | DEFERRED | Union of requested scope. Documents the architecture; does not decide it. Producing before blockers close guarantees redrawing |
| **ARB-027** | State machine F11 cites an unsupporting finding | R3 AR-N-02 | ACCEPTED | Editorial |
| **ARB-029** | ADR-002 L1 "full speed" conflicts with ADR-013 | R3 AR-N-04 | ACCEPTED | Amend ADR-002 with a supersession note |
| **ARB-030** | §4 status marker granularity | R3 AR-N-05 | ACCEPTED | Move markers to subsection level |
| **ARB-031** | Specification §2 restates the Threat Model | R3 AR-E-01 | ACCEPTED | Reduce to pointer plus class table |
| **ARB-033** | Traceability document lacks provenance stamp | R3 AR-E-03 | ACCEPTED | Add generation stamp; add regeneration to amendment procedure |
| **ARB-034** | Deployment decisions absent | R3 AR-J-08 (split) | DEFERRED | To Phase 4 |
| **ARB-035** | Review capacity named as a security resource but unbudgeted | R3 R-12 | DEFERRED | Assess before expanding document volume further |

---

## 6. Rejected

### ARB-025 — Create `DESIGN_PRINCIPLES.md`
**Source:** R1 AR-005 · **Disposition: REJECTED**

**Reason.** Specification §1.5 defines P1–P5. R2's review cites P1, P2, and P5 by number as
architectural strengths, demonstrating the principles are discoverable where they are. A second document
would create two expressions of one content set — the defect ARB-012 exists to remove and INV-IMPL-03
prohibits.

**Residual risk accepted.** Principles are less prominent than a dedicated document would make them.
The ARB judges this acceptable given the demonstrated discoverability.

**Accepting authority.** Architecture Review Board, 2026-07-28.

---

## 7. Findings requiring monitoring — reclassified

R1 designated four items "Findings Requiring Monitoring." The ARB reclassifies all four.

| R1 item | ARB reclassification |
|---|---|
| Cover traffic substitution semantics | `ZP-C-28` — **freeze blocker** (ARB-006) |
| Hidden-service lookup behaviour | `ZP-H-49` — **freeze blocker** (ARB-006) |
| Packet authentication scope | `ZP-M-04` — **freeze blocker** (ARB-006) |
| Other pending ratification items | **freeze blockers** (ARB-006) |

**Basis.** Monitoring is the correct disposition for an accepted residual risk whose parameters are
known. These are unverified facts on which stated security properties depend. Until verified, the
architecture does not know whether the properties hold.

---

## 8. Merge record

| Merged into | Source findings | Basis |
|---|---|---|
| ARB-002 | R2 AR-001, R3 AR-C-02 | Same defect: statelessness removes congestion control |
| ARB-006 | R2 AR-003, R3 AR-C-06 | Same eight blockers, same 25/39 count |
| ARB-008 | R2 AR-002, R3 AR-J-08(part), R3 R-07 | Same underlying single-authority exposure |
| ARB-009 | R1 AR-003, R1 AR-004 | Gate and freeze milestone are one process defect |
| ARB-024 | R1 AR-001, R1 AR-002, R2 AR-004 | Same artefact class; scope unioned |
| ARB-019 | R3 AR-J-08 (split into five domains by gate) | Split rather than merged |

**39 source findings → 34 dispositions.**

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Architecture Review Board | Initial disposition register. 34 dispositions; 11 freeze blockers. |
