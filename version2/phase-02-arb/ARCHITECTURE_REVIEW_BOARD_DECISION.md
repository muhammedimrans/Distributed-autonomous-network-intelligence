# Architecture Review Board — Phase 2 Decision

**Document type:** Governance record — authoritative Phase 2 disposition
**Board:** Zero Protocol Architecture Review Board (ARB)
**Date:** 2026-07-28
**Status:** **FINAL**

---

## 1. Decision

> ### The Version 2 architecture is **NOT APPROVED FOR ARCHITECTURE FREEZE**.
>
> **Phase 2.5 (Ratification Sprint) is opened.**
> **Phase 3 (Engineering Design) remains closed.**
> **No fundamental architectural redesign is required.**

**0 of 11 freeze criteria are satisfied.**

This decision is unanimous among the reviews on the question that matters most — all three independent
reviews agree the architecture is structurally sound and requires no redesign. The decision not to
freeze concerns completeness, not soundness.

---

## 2. Authority and scope

This record is the authoritative disposition of Phase 2. It supersedes the individual review documents
for the purpose of deciding what will be acted upon. The source reviews remain in the repository as
evidence and are not amended.

**Inputs considered:**

| Reviewer | Document | Verdict | Score |
|---|---|---|---|
| R1 — ChatGPT | `Zero_Protocol_V2_Independent_Architecture_ChatGPT_Review.md` | READY WITH MINOR CHANGES | 9.8 / 10 |
| R2 — Gemini | `gemini_review_of_zero_v2.md` | READY WITH MINOR CHANGES | 9.8 / 10 |
| R3 — IPPR | `phase-02-review/` (7 documents) | NOT READY | 4 / 10 |

Together with the full Phase 1 and Phase 2 document set: 39 architecture documents, 86 verified
findings, 15 ADRs, 39 invariants.

---

## 3. Basis of the decision

The ARB was required to reconcile a verdict split of 2–1. It did not resolve it by majority. Where a
claim was mechanically checkable, the ARB checked it.

### 3.1 Disputed claims, adjudicated

| Claim | Asserted by | ARB measurement | Ruling |
|---|---|---|---|
| Traceability 100% / 10 of 10 | R2, R1 | Finding→ADR 81%; Finding→Invariant **58%** | **R3 upheld.** R2's claim is contradicted by the repository's own traceability document, which states "16 of 86 findings have no governing ADR" |
| Internal consistency 9.9 / 10, no contradictions | R2, R1 | Two normative contradictions reproduced | **R3 upheld** |
| READY WITH MINOR CHANGES | R1, R2 | See §3.2 | **R3 upheld** |

Full adjudication in `ARB_DISAGREEMENT_RESOLUTIONS.md`.

### 3.2 Why the readiness verdict went to the minority

Four grounds, each independently sufficient.

**(a) R2's verdict contradicts R2's own finding.** R2's AR-003 states that 25 of 39 invariants — 64% —
are unenforceable pending eight open findings. A defect affecting 64% of a system's enforceable
properties is not a "minor change." R2 identified the correct problem and attached the wrong label.

**(b) R1 classified three freeze blockers as "monitoring items."** R1's monitoring list contains
`ZP-C-28`, `ZP-H-49`, and `ZP-M-04`. Monitoring is the correct disposition for an accepted residual risk
with known parameters. These are unverified facts on which stated security properties depend — until
verified, the architecture does not know whether those properties hold.

**(c) An architectural decision is deliberately unmade.** ADR-005 leaves packet construction open;
Specification §6 is marked `[Pending Decision]`. Neither R1 nor R2 addresses this. §5, §7, §12, and §13
depend on §6. Engineering cannot specify a packet layer without knowing whether it is specifying a
construction or integrating one.

**(d) Two normative contradictions admit no correct implementation.** At L1 the entry node infers path
length (violating INV-WIRE-02) and must associate return traffic with the client (violating
INV-ROUTE-02). Neither invariant carries an L1 exception.

### 3.3 What the majority contributed

The ARB adopted material from R1 and R2 that R3 did not identify:

- **R1** identified that the process had no terminal gate. This is R1's most valuable contribution and
  is adopted in full: `ARCHITECTURE_FREEZE_CRITERIA.md` exists because of it. R3 measured the
  architecture against the process; R1 observed the process was incomplete.
- **R2** proposed the multi-authority threshold (C19) and the Ratification Sprint framing. Both are
  adopted — C19 with a sequencing caveat, the sprint as `PHASE_2_5_RATIFICATION_PLAN.md`.

No review was adopted wholesale and none was dismissed.

---

## 4. Dispositions

| Disposition | Count |
|---|---:|
| ACCEPTED | 25 |
| ACCEPTED WITH MODIFICATION | 5 |
| DEFERRED | 3 |
| REJECTED | 1 |
| **Total** | **34** (merged from 39 source findings) |

| Gate | Count |
|---|---:|
| **FREEZE BLOCKER** | **11** |
| PRE-DESIGN | 12 |
| POST-FREEZE | 10 |
| REJECTED (no gate) | 1 |

Full register: `ARB_FINDING_DISPOSITION_REGISTER.md`.

### 4.1 The eleven freeze blockers

| ID | Subject | Source |
|---|---|---|
| ARB-001 | Packet construction decision unmade | R3 |
| ARB-002 | Congestion control absent under statelessness | R2 + R3 |
| ARB-003 | "Activity context" circularly defined | R3 |
| ARB-004 | Reply-block exhaustion unspecified | R3 |
| ARB-006 | 64% of invariants unenforceable — 8 findings | R2 + R3 |
| ARB-007 | Rate ladder structure unspecified | R3 |
| ARB-008 | Single-authority posture; C19 threshold | R2 + R3 |
| ARB-009 | Architecture Freeze milestone undefined | R1 |
| ARB-013 | L1 contradicts two invariants | R3 |
| ARB-014 | §4.2 overstates L3's guarantee | R3 |
| ARB-019 | Governance and leak-containment decisions absent | R3 |

### 4.2 Sole rejection

**ARB-025 — create `DESIGN_PRINCIPLES.md` (R1).** Rejected: Specification §1.5 already defines P1–P5,
and R2's review cites them by number, demonstrating discoverability. A second document would create the
duplication defect that ARB-012 exists to remove and that INV-IMPL-03 prohibits. Residual risk —
principles are less prominent than a dedicated document would make them — accepted by the Board.

---

## 5. Consolidated scoring

The ARB reconciles three divergent scorecards into one authoritative set. Where reviewers disagreed, the
adjudicated position governs.

| Dimension | R1 | R2 | R3 | **ARB** | Basis |
|---|---:|---:|---:|---:|---|
| Architecture completeness | 9.8 | 9.7 | 5 | **5** | Five blocking gaps; one core decision unmade |
| Internal consistency | 9.8 | 9.9 | 6 | **6** | Two normative contradictions reproduced |
| Security architecture | 9.7 | 9.8 | 6 | **6** | Threat model strong; two Critical findings unenforced |
| Threat model | — | 10.0 | — | **9** | Thorough and honest; one invariant asserts a conceded impossibility |
| Traceability | 10 | 10 | 6 | **6** | Measured 58% forward |
| Documentation quality | 10 | 10 | 8 | **8** | Disciplined; normative misuse in goals; deprecated term in a heading |
| Governance | 10 | 9.8 | — | **7** | Process strong but had no terminal gate until this record |
| Implementability | — | — | 3 | **3** | Four sections undesignable; two contradictions admit no correct implementation |
| Reviewability | — | — | 8 | **8** | Structure permitted mechanical adjudication |
| Maintainability | — | — | 6 | **6** | Duplicated requirement sets; un-stamped generated documents |
| **Engineering readiness** | 9.5 | 9.4 | 4 | **4** | 0 of 11 freeze criteria satisfied |

The ARB records the size of this divergence — 9.5 against 4 on the same dimension — as itself a finding
about review methodology (`ARB_DISAGREEMENT_RESOLUTIONS.md` §12).

---

## 6. What the ARB affirms

The decision not to freeze should not obscure what the review process established. The ARB affirms,
unanimously across all three reviews:

- **No fundamental redesign is required.** The architecture is structurally sound.
- **The separation between architecture and implementation is maintained without exception.** Zero
  instances of code, pseudocode, file names, libraries, or byte layouts across 39 documents.
- **Security claims are honestly bounded.** The Security Model classifies anonymity as Conditional and
  currently unachieved, and censorship resistance as Not Provided despite substantial mechanism. Both
  are unusual and correct.
- **Every invariant carries a verification method.** The reverse traceability chain is complete: all 39
  invariants name an ADR, a finding, and a means of verification.
- **Reference integrity is clean.** Zero dangling references across the document set.

The gaps identified are gaps in completeness, not defects in judgement.

---

## 7. Path to freeze

```
  Phase 2 Review          ARB Decision         Phase 2.5              Freeze Gate         Phase 3
  (complete)         ──►  (this record)   ──►  Ratification    ──►    11 criteria   ──►  Engineering
                                               Sprint                 checked             Design
                                               + 7 decisions                              (+ Engineering
                                                                                           Readiness Review)
```

| Stage | Work | Nature |
|---|---|---|
| **Phase 2.5** | 8 verifications | Code inspection and capture. Not research |
| **Decisions** | 7 ADRs: packet construction, congestion, activity context, reply-block exhaustion, rate ladder, governance, leak containment | No new information required except governance |
| **Corrections** | L1 contradiction, guarantee language, §15/§16 collapse, invariant scoping | Editing against decided positions |
| **Freeze gate** | 11 criteria checked | Objective |

**The ARB records that no item on this path requires research.** The single external dependency is
governance: identifying parties willing to operate authorities in distinct jurisdictions. The Board
flags this as the item most likely to determine the freeze date and notes it is not an engineering task.

---

## 8. Instructions

**To the Chief Protocol Architect:**
1. Open Phase 2.5 per `PHASE_2_5_RATIFICATION_PLAN.md`. Sequence by invariant leverage as specified.
2. Do not open Phase 3. Engineering Design remains closed until freeze and the Engineering Readiness
   Review.
3. Record contingencies for unfavourable verification outcomes, not merely remediation plans.
4. Address the eleven freeze blockers. Pre-design items may proceed concurrently.

**To Engineering:**
1. Phase 3 is closed. No design work may commence on Specification §6, §7, §11.3, or §12.3.
2. Any architectural question encountered during preparatory work is escalated to the ARB, never
   answered locally. Engineering Design does not answer architectural questions.

**To the Board:**
1. Reconvene at Phase 2.5 completion to re-assess the eleven freeze criteria.
2. Require measurement to be shown for any mechanically checkable review dimension in future cycles.

---

## 9. Register of open preconditions carried forward

Recorded so that freeze, when reached, does not imply their resolution.

| Precondition | Status | Gates |
|---|---|---|
| T9 — sufficient network scale | Unmet, undefined (ARB-017) | All anonymity claims |
| T4/T5 — authority set exists and is independent | Unmet | Authenticity; path integrity |
| Entry point distribution | Unsolved | Any censorship-resistance claim |
| Website fingerprinting defence | Not architected | Explicitly not claimed |
| Formal analysis of handshake and construction | Not performed | External assurance |
| Independent implementation | Not possible | Interoperability |

---

## 10. Board record

| Field | Value |
|---|---|
| Decision | **NOT APPROVED FOR ARCHITECTURE FREEZE** |
| Freeze criteria satisfied | 0 of 11 |
| Dispositions issued | 34 |
| Reviews reconciled | 3 |
| Disagreements adjudicated | 8 |
| Findings merged | 39 → 34 |
| Redesign required | **None** |
| Next gate | Phase 2.5 completion, then freeze re-assessment |

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Architecture Review Board | Final Phase 2 decision. Not approved for freeze; Phase 2.5 opened. |
