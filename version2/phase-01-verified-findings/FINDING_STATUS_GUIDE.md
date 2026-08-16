# Finding Status Guide

**Document type:** Normative reference
**Applies to:** Verified Findings Register (VFR) and all future Zero Protocol finding records
**Version:** 1.0
**Status:** Active

---

## 1. Purpose

Every finding tracked by Zero Protocol carries exactly one **status** at any given time. The status
is the finding's position in its lifecycle — from initial report, through verification, to a decision
and finally to closure. This guide is the normative definition of each status and of the permitted
transitions between them.

A status is a claim about *where a finding is in the process*, not a claim about its severity.
Severity measures how bad the finding is if real; status measures how far the finding has progressed
toward resolution. The two are independent: a Critical finding may sit at `Needs Testing` and a Low
finding may be `Verified`.

Two rules govern the whole system:

1. **A finding has one and only one status.** If a record could plausibly carry two, the earlier one
   in the lifecycle wins until the later one is formally justified in the record.
2. **Every status change is recorded with a date, an author, and a one-line justification** in the
   finding's `Notes` field. The register is an audit trail; silent status changes defeat its purpose.

---

## 2. The status lifecycle

```
                 ┌───────────────┐
   (new finding) │ Needs Testing │
                 └───────┬───────┘
          ┌──────────────┼───────────────┬──────────────┐
          ▼              ▼               ▼              ▼
   ┌────────────┐  ┌──────────────┐ ┌──────────────┐ ┌──────────┐
   │ Confirmed  │  │False Positive│ │ Design Choice│ │ Deferred │
   └─────┬──────┘  └──────────────┘ └──────┬───────┘ └────┬─────┘
         │              (closed)           │              │
         ▼                                 ▼              │
   ┌────────────┐                    ┌──────────┐         │
   │  Accepted  │◄───────────────────┤ (revisit)│◄────────┘
   └─────┬──────┘   ┌──────────┐     └──────────┘
         │          │ Rejected │  (closed — decision not to act)
         ├─────────►└──────────┘
         ▼
   ┌──────────────┐
   │ Implemented  │
   └──────┬───────┘
          ▼
   ┌──────────────┐
   │   Verified   │  (closed — resolved and proven)
   └──────────────┘
```

A finding is either **open** (somewhere in the flow above and not yet closed) or **closed**
(`False Positive`, `Rejected`, or `Verified`). Closed findings are never deleted; they remain in the
register for provenance.

---

## 3. Status definitions

### 3.1 Needs Testing

**Definition.** The finding is credible on the evidence available but has not been confirmed against
the running system. Its truth depends on facts that require code inspection, instrumentation, or
measurement to establish.

**When it applies.** This is the default entry status for any finding derived from the specification
alone, and the mandatory status for every finding the source audit classified `INFER` or `CHECK`. A
finding stays here until a named verification method (recorded in the finding) has been executed and
its result recorded.

**Exit criteria.** Execution of the finding's `Recommended verification method`, producing a result
that moves the finding to `Confirmed` (the concern is real) or `False Positive` (it is not).

**What it does not mean.** It does not mean the finding is doubtful or low-priority. A Critical
finding at `Needs Testing` is a Critical finding; the status only records that verification is
outstanding.

---

### 3.2 Confirmed

**Definition.** The finding has been established as a true property of the current system. Either the
specification states the behaviour unambiguously and the specification is authoritative for that
detail, or code inspection / instrumentation has reproduced it.

**When it applies.** Findings the source audit classified `SPEC` and which describe a behaviour the
specification asserts directly (for example, a documented constant or a stated algorithm) enter the
register as `Confirmed`, because the specification is the project's declared source of truth for
those details. Findings that required testing become `Confirmed` when that testing reproduces the
behaviour.

**Exit criteria.** A resolution decision — `Accepted`, `Design Choice`, `Deferred` — or, if further
evidence overturns it, `False Positive` (rare, and requires an explicit justification).

**What it does not mean.** `Confirmed` is a statement about the *problem*, not about any fix. It does
not imply a decision has been made, only that the problem is real.

---

### 3.3 False Positive

**Definition.** Verification established that the reported concern does not exist in the current
system — the behaviour is not present, or a mitigation already in place fully addresses it.

**When it applies.** A `Needs Testing` or (rarely) `Confirmed` finding is moved here when inspection
or measurement disproves it. This is a **closed** state.

**Requirement.** A `False Positive` record must cite the specific evidence that disproves the finding
(the file and line, the captured trace, the test result). "Could not reproduce" is insufficient; the
record must show *why* the concern does not hold.

**What it does not mean.** It does not mean the audit was wrong to raise the finding. False positives
are an expected and healthy output of an adversarial review; recording them prevents the same concern
being re-raised later.

---

### 3.4 Design Choice

**Definition.** The behaviour is real and understood, but it is the result of a deliberate design
decision with a stated rationale and accepted trade-offs, rather than a defect.

**When it applies.** Use this only when the current behaviour was chosen on purpose, the reasons are
documented, and a competent reviewer could reasonably have made the same call. It is a holding state,
not an excuse: a `Design Choice` must still record the trade-off and remains subject to revision in a
later phase.

**Exit criteria.** The V2 architecture phase either re-affirms the choice (the record notes this and
the finding is effectively closed for V2) or overturns it (the finding moves to `Accepted` for
redesign).

**What it must not be used for.** `Design Choice` must never be used to close a finding that is
simply inconvenient to fix. If the behaviour is a defect, it is a defect regardless of whether it was
intentional. Intent does not neutralise, for example, an unauthenticated network path.

---

### 3.5 Deferred

**Definition.** The finding is real and accepted as needing resolution, but its resolution is
deliberately scheduled for a later phase or is out of scope for the current redesign cycle.

**When it applies.** Two common cases: (a) the finding depends on work not yet done (for example, a
governance or deployment problem that no code change resolves); (b) the finding is genuine but its
priority places it in a later roadmap phase. A `Deferred` finding must name the phase or precondition
that will bring it back into scope.

**Exit criteria.** Arrival of the named phase or precondition, at which point the finding returns to
`Accepted` (or directly into design work).

**What it does not mean.** `Deferred` is not `Rejected`. The finding is agreed to be worth fixing;
only its timing is deferred.

---

### 3.6 Accepted

**Definition.** A confirmed finding for which the project has decided to act. The problem is real and
a fix (or redesign) is committed to the roadmap.

**When it applies.** A finding moves from `Confirmed` (or `Design Choice` / `Deferred` on revisit)
to `Accepted` once a decision to address it has been taken and an architectural direction is agreed.

**Exit criteria.** Completion of the corresponding implementation work moves it to `Implemented`.

---

### 3.7 Rejected

**Definition.** The finding is real (or its reality is undisputed) but the project has made a
reasoned, recorded decision **not** to act on it.

**When it applies.** Rarely, and only with an explicit, defensible justification — for example, a
mitigation cost that is disproportionate to a genuinely negligible residual risk, or a finding
superseded entirely by another accepted change. This is a **closed** state.

**Requirement.** Every `Rejected` record must state the residual risk being accepted and the
authority accepting it. "We decided not to" is insufficient.

**What it does not mean.** `Rejected` is not `False Positive`. `False Positive` says the problem is
not there; `Rejected` says the problem is there and will not be fixed.

---

### 3.8 Implemented

**Definition.** The fix or redesign has been built and merged, but has not yet been independently
verified to resolve the finding.

**When it applies.** Immediately after the implementing change lands. The finding remains open
because implementation is a claim of resolution, not proof of it.

**Exit criteria.** Independent verification — a passing regression test that would have failed before
the change, a fresh measurement, or a re-review — moves the finding to `Verified`.

---

### 3.9 Verified

**Definition.** The fix is in place **and** has been independently proven to resolve the finding by a
method recorded in the finding. This is the terminal success state.

**When it applies.** Only when there exists concrete, repeatable evidence that the original concern no
longer holds — most often a committed regression test that encodes the finding as an assertion.

**Requirement.** A `Verified` record must link the specific test, measurement, or review artefact
that constitutes the proof. A finding is not `Verified` on the word of the implementer alone.

**Closure.** `Verified` findings are closed. They remain in the register permanently as evidence of
resolution and as regression anchors.

---

## 4. Status quick reference

| Status | Open/Closed | Meaning in one line | Requires to leave |
|---|---|---|---|
| Needs Testing | Open | Credible, not yet verified against the system | Verification result |
| Confirmed | Open | Established as a real property of the system | A resolution decision |
| False Positive | Closed | Verification disproved it | — (cite disproving evidence) |
| Design Choice | Open | Real, but a deliberate documented trade-off | Re-affirm or overturn in design phase |
| Deferred | Open | Real and accepted, scheduled for a later phase | Arrival of named phase/precondition |
| Accepted | Open | Decided to fix; on the roadmap | Implementation |
| Rejected | Closed | Real, but a reasoned decision not to act | — (cite accepted residual risk) |
| Implemented | Open | Fix built and merged, not yet proven | Independent verification |
| Verified | Closed | Fix built and independently proven | — (terminal) |

---

## 5. Status assignment at Phase 1

This register is produced during Phase 1, before any code inspection or architectural decision has
been ratified. Accordingly, at the close of Phase 1 **every finding is in exactly one of three
statuses**:

- **Confirmed** — the specification asserts the behaviour directly and is authoritative for it. These
  are predominantly the source audit's `SPEC` findings.
- **Needs Testing** — the finding depends on a fact that only code inspection or measurement can
  settle. These are the source audit's `INFER` and `CHECK` findings, plus any `SPEC` finding whose
  precise impact is contingent.
- **Deferred** — the finding is real and accepted but resolves through governance, deployment, or a
  later research phase rather than through the V2 protocol/implementation work, and is recorded as
  such so it is not lost.

No finding is `Accepted`, `Rejected`, `Implemented`, or `Verified` at Phase 1, because those states
presuppose decisions and work that belong to Phases 2 through 6. No finding is `False Positive` or
`Design Choice` at Phase 1, because both require a verification or design judgement that has not yet
been made. Those states become available as the register is worked in later phases.

---

*End of Finding Status Guide.*
