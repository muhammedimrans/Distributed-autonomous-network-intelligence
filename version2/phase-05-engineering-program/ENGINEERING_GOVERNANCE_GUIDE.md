# Engineering Governance Guide

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Authority

| Body | Owns | Cannot |
|---|---|---|
| **Architecture Review Board** | All architectural decisions; ADRs; invariants; the frozen baseline | Direct engineering execution |
| **Engineering Programme** | How the architecture is built; sequencing; resourcing | Change any architectural decision |
| **Architecture Liaison** | Escalation routing; conformance verdicts | Decide an escalation |
| **Compliance Engineer** | Compliance and anchor verdicts | Implement the subsystem under test |
| **Security Reviewer** | Security verdicts | Review own implementation |

## 2. Read-only architecture

The following are frozen at V1.0 and MUST NOT be modified by engineering:

`version2/adr/**` · `version2/phase-02-architecture/**` · `version2/phase-02-arb/**` ·
`version2/phase-03-engineering/EDS-*.md` · `version2/phase-04-freeze/**`

Enforced technically by the CI architecture guard (`CICD_DESIGN.md` §4). A PR touching these paths is
closed, not reviewed.

**Engineering documents** (`version2/phase-05-engineering-program/**`) are owned by the programme and
are updated normally.

## 3. Escalation procedure

When implementation encounters a conflict with the frozen baseline:

1. **Stop work** on the affected task. Do not implement a workaround.
2. Open an issue labelled `arb-escalation`, blocking the parent Feature.
3. Record: the conflict, evidence, the governing ADR, and **why implementation cannot proceed**.
4. State what engineering would have to decide in order to proceed — this is what makes it architectural.
5. Route to the Architecture Liaison for ARB submission.
6. Work resumes only on a ratified ARB decision, applied editorially by the Architecture Secretary.

**Precedent.** Two Phase 3 escalations (E-01, E-02) followed this path. Both produced better outcomes
than a local fix: E-01 eliminated a two-stage migration entirely; E-02 dissolved a rule conflict rather
than adjudicating it. Escalation is not friction — it is the mechanism working.

**Test for an architectural question:** if resolving it would change *what the protocol is* rather than
*how it is built*, it is architectural. If two conforming implementations could differ because of it, it
is architectural.

## 4. Change control — engineering documents

| Change | Requires |
|---|---|
| Task or Story scope | Programme lead approval |
| Feature scope | Programme lead approval; traceability re-verified |
| Phase exit criteria | **Programme approval recorded in writing**; risk register updated |
| Regression anchor status | **Programme approval; may not be waived** (`DEFINITION_OF_DONE.md` §2) |
| Sequencing | Programme lead; dependency graph updated in the same change |
| Definition of Done | Programme approval; applies prospectively only |

## 5. Conformance verdicts

Issued by the Architecture Liaison at each phase gate. A verdict states, for the phase's subsystems:

- Every invariant is asserted by an executing test — with the coverage figure
- No architectural decision was made during implementation
- No architecture document was modified
- Every escalation encountered was raised, not resolved locally

A gate does not pass without a conformance verdict.

## 6. Decision log

Every programme decision that alters scope, sequence, or a gate is recorded with date, decider,
rationale, and affected documents. The log is the evidence trail for the external audit and for any
future review of why the programme ran as it did.

## 7. Conflict between programme documents

Precedence, highest first:

1. Frozen architecture (ADRs, Specification, Invariants, Security Model, Threat Model, EDS)
2. `ENGINEERING_MASTER_PLAN.md`
3. `DEFINITION_OF_DONE.md`
4. Remaining programme documents

A programme document contradicting the architecture is in error and is corrected. The architecture is
never adjusted to match a programme document.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Technical Programme Manager | Initial governance guide. |
