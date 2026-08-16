# Architecture Review Board — Disagreement Resolutions

**Document type:** Governance record — adjudication of reviewer conflict
**Board:** Zero Protocol Architecture Review Board (ARB)
**Date:** 2026-07-28
**Status:** Final

---

## 1. Purpose

Three independent reviews of the Version 2 architecture reached materially different conclusions. This
document adjudicates every point of conflict and records the reasoning. It is the ARB's answer to the
question *which reviewer is correct, and on what evidence*.

The ARB does not resolve disagreement by majority. Two reviews reaching the same conclusion by
inspection is weaker evidence than one review reaching a different conclusion by measurement. Where a
claim is checkable, the ARB checked it.

---

## 2. Reviews under adjudication

| Reviewer | Document | Verdict | Overall score |
|---|---|---|---|
| **R1 — ChatGPT** | `Zero_Protocol_V2_Independent_Architecture_ChatGPT_Review.md` | READY WITH MINOR CHANGES | 9.8 / 10 |
| **R2 — Gemini** | `gemini_review_of_zero_v2.md` | READY WITH MINOR CHANGES | 9.8 / 10 |
| **R3 — IPPR** | `phase-02-review/` (7 documents) | NOT READY | 4 / 10 |

---

## 3. D-01 — Traceability completeness

**Conflict.** R2 states the architecture "provides 100% forward and backward traceability across all 86
verified findings" and scores traceability 10/10. R1 scores traceability 10/10 without stating a basis.
R3 measures forward traceability at 58% and identifies 16 findings with no ADR and 36 with no invariant.

**Adjudication method.** The ARB independently parsed all 86 finding identifiers, all 15 ADRs, and the
39-invariant catalogue, and re-derived the mapping.

**Result.**

| Link | Measured | R2 claim |
|---|---|---|
| Finding → ADR | 70 / 86 (81%) | 100% |
| Finding → Invariant | 50 / 86 (58%) | 100% |

The measurement is further corroborated by the repository's own
`ARCHITECTURE_DECISION_TRACEABILITY.md` §5, which states plainly: *"16 of 86 findings have no governing
ADR."*

**Ruling. R3 is upheld. R1 and R2 are overruled on this point.**

R2's claim is contradicted by a document inside the review scope. The ARB draws no inference about
review quality generally, but records that this specific claim was not verified against the source
before being asserted, and that a reviewer scoring a dimension 10/10 has a duty to have checked it.

**Consequence.** Traceability is a **6/10** dimension. Two Critical findings (`ZP-C-54`, `ZP-C-55`)
terminate before reaching an enforceable property, and three Critical findings (`ZP-C-12`, `ZP-C-68`,
`ZP-C-69`) bypass the decision layer entirely.

---

## 4. D-02 — Internal consistency

**Conflict.** R2 scores internal consistency 9.9/10. R1 scores it 9.8/10. Neither reports a single
contradiction. R3 reports five, two of them normative.

**Adjudication method.** The ARB tested the two contradictions R3 classified as normative.

**Result — contradiction 1 (L1 versus two invariants).**
- Specification §5.3 permits "post-entry path" variation at L1 — confirmed present.
- INV-WIRE-02 states path length "MUST NOT be inferable from any packet," with no L1 exception —
  confirmed absolute.
- INV-ROUTE-02 forbids relays retaining predecessor-successor associations; at L1 the entry must
  associate return traffic with the client.

**Result — contradiction 2 (L3 guarantee).**
- Specification §4.2 uses "**Guarantees:**" for L3 correlation resistance — confirmed present.
- `SECURITY_MODEL.md` classifies the same property **Conditional** — confirmed.

**Ruling. R3 is upheld. R1 and R2 are overruled.**

Both contradictions are present in the current documents and are reproducible. An architecture
containing a requirement set that admits no correct implementation cannot score 9.9 on consistency.

**Consequence.** Consistency is a **6/10** dimension. ARB-013 and ARB-014 are classified as freeze
blockers.

---

## 5. D-03 — Readiness verdict

**Conflict.** R1 and R2 conclude READY WITH MINOR CHANGES. R3 concludes NOT READY.

**Adjudication.** The ARB considered four factors.

**(a) R2's verdict is internally inconsistent with R2's own finding.** R2's AR-003 states that 25 of 39
invariants — 64% — remain unenforceable, blocked by eight open findings. A defect affecting 64% of a
system's enforceable properties is not a "minor change" under any ordinary reading. R2 identified the
correct problem and attached the wrong label to it.

**(b) R1 classifies the same blockers as "monitoring items."** R1's *Findings Requiring Monitoring*
section lists cover-traffic substitution semantics, hidden-service lookup behaviour, and packet
authentication scope. These are `ZP-C-28`, `ZP-H-49`, and `ZP-M-04` — three of the eight ratification
blockers. Monitoring is the appropriate disposition for an accepted residual risk, not for an
unverified fact on which a security property depends.

**(c) An undecided architectural decision is dispositive.** ADR-005 leaves the packet construction
question open by design, and the Specification marks §6 `[Pending Decision]`. Neither R1 nor R2
addresses this. Engineering Design cannot specify a packet layer without knowing whether it is
specifying a construction or integrating one, and §5, §7, §12, and §13 depend on §6.

**(d) Two normative contradictions admit no correct implementation** (D-02).

**Ruling. R3 is upheld. The ARB adopts NOT READY.**

The ARB records that this is not a rejection of the architecture. All three reviews agree that **no
fundamental redesign is required**, and the ARB endorses that finding unanimously. The disagreement is
about whether the remaining work is "minor changes" or a gate. The ARB rules it is a gate, because four
specification sections cannot be designed and 64% of invariants cannot be enforced.

---

## 6. D-04 — Congestion control

**Conflict.** R2 (AR-001) and R3 (AR-C-02) both identify the absence of congestion control created by
mandatory relay statelessness. R1 is silent. R2 proposes a specific mechanism — Active Queue Management
dropping packets without inspecting flow identifiers. R3 declines to propose a mechanism, holding that
a review should not design.

**Ruling. The finding is upheld (2/3 independent agreement, uncontested). The proposed remedy is
noted but not adopted.**

The ARB agrees with R3's procedural position: specifying the mechanism is the ADR's job, not the
review's. R2's AQM proposal is recorded as a **candidate input** to that ADR and is a serious one — it
satisfies statelessness by construction.

The ARB adds a constraint neither reviewer stated: any congestion mechanism must be evaluated against
INV-COVER-01 (emission independent of real traffic) before adoption. A mechanism that modulates sending
in response to congestion is modulating sending in response to traffic, which is the precise behaviour
that invariant forbids. This tension is the substance of the finding and must be resolved in the ADR,
not discovered in implementation.

---

## 7. D-05 — Single-authority posture

**Conflict.** R2 (AR-002) proposes Constraint **C19**: production clients hardcode *n* ≥ 3 distinct
authority trust roots and refuse to bootstrap below that threshold. R3 raises the same underlying issue
as a governance gap (AR-J-08, R-07) without proposing a threshold. R1 is silent.

**Ruling. Upheld and adopted with modification.**

The ARB accepts C19's principle: the interim single-authority posture violates T4/T5 and leaves path
integrity exposed to A-DIR, and a threshold enforced in the client is the correct mechanism.

The ARB modifies it in one respect that R2 did not address. C19 as written makes the product
non-functional until three independent authorities exist — a client that refuses to bootstrap below
*n* = 3 will refuse to bootstrap today. That is arguably correct fail-closed behaviour, and the ARB does
not overturn it, but it converts a technical constraint into a business commitment and must be adopted
knowingly rather than incidentally.

**Adopted as ARB-008 with the sequencing caveat recorded.** The governance ADR (ARB-019) must establish
the authority set before or concurrently with C19's enforcement, or the network cannot operate.

---

## 8. D-06 — Design principles document

**Conflict.** R1 (AR-005) recommends creating `DESIGN_PRINCIPLES.md`. R2 and R3 are silent.

**Ruling. Rejected.**

Specification §1.5 already defines protocol philosophy P1–P5, and R2's own review cites P1, P2, and P5
by number as architectural strengths — demonstrating that the principles are discoverable where they
are. Creating a second document would produce two expressions of the same content.

The ARB notes this would reproduce precisely the defect R3 identifies in ARB-012 (Specification §15 and
§16 duplicating the invariant catalogue) and that the architecture itself prohibits in INV-IMPL-03. A
review recommendation that creates a known defect class is not adopted.

**Disposition: REJECTED.** Reason recorded per `FINDING_STATUS_GUIDE.md` §3.7: the concern is real —
principles should be discoverable — and is already satisfied by §1.5.

---

## 9. D-07 — Diagrams

**Conflict.** R1 (AR-001, AR-002) and R2 (AR-004) both request topology and sequence diagrams, with
overlapping but non-identical scope.

**Ruling. Upheld, merged, and deferred.**

Two independent reviewers requesting the same artefact is strong evidence of a genuine comprehension
gap. The ARB merges them into ARB-024 with the union of requested scope.

Deferred to post-freeze. Diagrams document the architecture; they do not decide it. Producing them
before the freeze blockers are resolved would guarantee they are drawn twice.

---

## 10. D-08 — Process gates

**Conflict.** R1 (AR-003, AR-004, AR-006) identifies that no Architecture Freeze milestone, no
readiness gate, and no Engineering Readiness Review exist. R2 references "formal Architecture Freeze"
in its recommendations without identifying its absence as a finding. R3 does not address process.

**Ruling. Upheld, uncontested, and adopted in full.**

This is R1's most valuable contribution and the ARB records it as such. R3's review measured the
architecture against the process; R1 observed that the process itself has no terminal gate. Both
observations are correct and neither substitutes for the other.

`ARCHITECTURE_FREEZE_CRITERIA.md` is produced in response.

---

## 11. Summary of rulings

| ID | Subject | Upheld | Overruled | Basis |
|---|---|---|---|---|
| D-01 | Traceability completeness | R3 | R1, R2 | Measurement; corroborated by repository's own document |
| D-02 | Internal consistency | R3 | R1, R2 | Two contradictions reproduced |
| D-03 | Readiness verdict | R3 | R1, R2 | R2 internally inconsistent; undecided ADR-005 dispositive |
| D-04 | Congestion control | R2, R3 | — | Independent agreement; remedy deferred to ADR |
| D-05 | Single authority | R2 | — | Adopted with sequencing caveat |
| D-06 | Design principles doc | — | R1 | Duplicates §1.5; creates prohibited defect class |
| D-07 | Diagrams | R1, R2 | — | Merged, deferred to post-freeze |
| D-08 | Process gates | R1 | — | Uncontested, adopted in full |

**Net:** R3's substantive findings are upheld where disputed. R1 and R2 contribute the process gates
and the authority threshold respectively, neither of which R3 identified. No review is adopted wholesale
and none is dismissed.

---

## 12. Board note on review methodology

The ARB records one observation for future review cycles, without prejudice to any reviewer.

The two reviews scoring the architecture at 9.8/10 assessed dimensions — traceability, internal
consistency — that are mechanically checkable, and scored them at or near maximum without checking. The
review that scored them lower did check, and its figures are reproducible. Where a review dimension can
be measured, the ARB will in future require the measurement to be shown.

This is a procedural finding about review conduct, not a judgement about the architecture.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Architecture Review Board | Initial adjudication. Eight disagreements resolved. |
