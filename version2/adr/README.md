# Architecture Decision Records

**Directory:** `version2/adr/`
**Phase:** Version 2, Phase 1.5 — bridging the Verified Findings Register and the Architecture
**Status:** Active
**Companion documents:** `ADR_TEMPLATE.md`, `ADR_INDEX.md`

---

## 1. What is an Architecture Decision Record?

An Architecture Decision Record documents a single architecturally significant decision: the problem
that forced the decision, the options that were genuinely available, the option chosen, and the
consequences accepted as a result.

An ADR is **not** a specification. It does not say what the system does. It says **why the system is
the way it is** — which is precisely the information that specifications omit and that is lost first
as a project ages.

A decision is architecturally significant if it satisfies at least one of:

- It is expensive to reverse once implemented.
- It constrains other decisions that depend on it.
- It trades one desirable property against another, such that a reasonable engineer could have chosen
  differently.
- It determines what security claims the system may honestly make.

Decisions that fail all four tests are engineering choices, not architecture, and belong in the
Engineering Design Document.

---

## 2. Why ADRs exist

Zero Protocol's Version 1 documentation describes the system accurately and, in Appendix B, corrects
itself against the code. What it cannot do is explain *why* the system is shaped as it is. Reading it,
one cannot tell which properties were designed and which were accidents; which trade-offs were
weighed and which were never noticed; which constants were derived and which were guessed.

That gap has concrete costs, and the adversarial audit found all four of them:

**Decisions get silently reversed.** Without a record of why a constraint exists, a later change
removes it as an obstacle. A protocol accumulates defects this way faster than it accumulates
features.

**The same debate is held repeatedly.** An option rejected for good reasons is re-proposed a year
later because the reasons were never written down, and re-litigated from scratch.

**Reviewers cannot review.** An external auditor given a specification can check whether the system
matches it. Given an ADR set, they can check whether the design is *correct* — a far more valuable
review, and the one Zero Protocol most needs.

**Claims outrun design.** Several Version 1 security claims describe an intended design rather than
the deployed one. An ADR that states the assumptions a property depends on makes such drift visible
at the moment it occurs, rather than at audit time.

An ADR is therefore written for three readers: the maintainer in two years who has forgotten;
the contributor who was not present; and the auditor who must decide whether to trust the system.

---

## 3. Numbering

ADRs are numbered `ADR-NNN`, assigned sequentially in order of creation, zero-padded to three digits.

**Numbers are permanent.** An ADR number is never reused, never renumbered, and never retired. This
holds even when an ADR is superseded or deprecated — the record remains, so that references in commit
messages, findings, and other ADRs stay valid indefinitely.

Numbers carry no meaning beyond creation order. They do not encode subsystem, priority, or severity.
Grouping by subject is the job of `ADR_INDEX.md`, not of the numbering scheme, because subject
boundaries change and numbers must not.

---

## 4. Status lifecycle

Every ADR carries exactly one status.

| Status | Meaning |
|---|---|
| **Draft** | The decision is proposed and reasoned but not ratified. It may be revised freely. No implementation may depend on it. |
| **Accepted** | The decision is ratified and binding. Engineering design and implementation proceed from it. Changing it requires a superseding ADR. |
| **Superseded** | A later ADR replaces this decision. The record remains, annotated with the superseding number, so the reasoning history is preserved. |
| **Deprecated** | The decision no longer applies because the problem it addressed no longer exists — a removed subsystem, an abandoned goal. Distinct from Superseded: nothing replaced it. |

```
Draft ──► Accepted ──► Superseded (by ADR-NNN)
   │           │
   │           └─────► Deprecated
   └─────────────────► Deprecated  (problem withdrawn before ratification)
```

### 4.1 How an ADR becomes Accepted

An ADR is ratified only when all of the following hold:

1. **No unresolved dependency.** Every finding the decision rests on has left `Needs Testing` status in
   the Verified Findings Register. A decision built on an unverified assumption is a guess with
   formatting.
2. **Alternatives genuinely evaluated.** Each documented alternative is stated in the form its
   strongest advocate would state it, with its real advantages, not as a straw man.
3. **Consequences accepted explicitly.** The trade-offs and risks sections describe costs the project
   is knowingly taking on. An ADR with no costs listed has not been thought through.
4. **Dependent ADRs are consistent.** Ratifying a decision that contradicts an Accepted ADR requires
   superseding that ADR in the same change.
5. **Recorded approval.** The revision history names who ratified it and when.

Ratification is a deliberate act, not a default that occurs through inattention. An ADR left in Draft
is a decision not yet made, and the correct response to a stalled Draft is to resolve its blocking
dependency — not to promote it.

### 4.2 How ADRs are updated

- **Before acceptance:** edit freely; increment the minor version; note the change in the revision
  history.
- **After acceptance:** an Accepted ADR is amended only for clarification — wording, added rationale,
  corrected references — never to change the decision itself.
- **To change an accepted decision:** write a new ADR that supersedes it. The new ADR states what
  changed and, importantly, *what new information made the original decision wrong*. Mark the original
  `Superseded`, add a forward reference, and leave its content intact.
- **Never delete an ADR.** A decision that was wrong is more instructive than one that was right. The
  reasoning that led to an error is the most valuable content the record can hold.

---

## 5. Document types: what belongs where

The most common failure of an ADR system is scope drift — records that grow into specifications and
then into implementation notes, becoming unmaintainable and unread. Zero Protocol maintains five
distinct document types with strict boundaries.

| Document | Answers | Written when | Changes when |
|---|---|---|---|
| **Audit** | *What is wrong with the system as it exists?* | After a system exists | A new review occurs |
| **ADR** | *Why is the design shaped this way?* | When a significant choice is made | Never (superseded instead) |
| **Architecture** | *What is the system?* | After the decisions are ratified | The decisions change |
| **Engineering Design** | *How is the system built?* | After the architecture is approved | Implementation approach changes |
| **Migration Plan** | *In what order do we get there, safely?* | After the design is complete | Sequencing or network conditions change |

### 5.1 The boundaries in practice

**Audit → ADR.** The audit and the Verified Findings Register identify problems. An ADR resolves a
*class* of problems at the level of design intent. The relationship is many-to-many: one ADR typically
addresses several findings, and a complex finding may be resolved across several ADRs. An ADR must
never merely restate a finding — if it contains no reasoning the finding did not already contain, it
should not exist.

**ADR → Architecture.** The ADR records the choice and its justification. The Architecture document
describes the resulting system as a coherent whole, without re-arguing the choices. A reader who wants
to know *what the system is* reads the Architecture; a reader who asks *why isn't it done the other
way* is directed to an ADR.

**ADR → Engineering Design.** This is the boundary most easily violated. ADRs are
**implementation-independent**. They contain no source code, no pseudocode, no module or file names,
no API signatures, no wire formats, no field offsets, no library selections, and no constants except
where a specific value is itself the decision being made or is cited as evidence of the current
system's behaviour. If a statement would change when the code is refactored, it belongs in the
Engineering Design Document.

The test: *could a competent team implement this decision in a different language, with a different
structure, and still be faithful to the ADR?* If not, the ADR has over-specified.

**Engineering Design → Migration Plan.** The design says what the target is. The migration plan says
how to move a live network there without leaving it, at any intermediate step, weaker than it was.

---

## 6. Relationship to the Verified Findings Register

The Register and the ADR set are complementary and neither subsumes the other.

- The **Register** is finding-oriented, tracks status through a lifecycle, and answers *is this
  problem resolved?*
- The **ADR set** is decision-oriented, is permanent once accepted, and answers *why did we resolve it
  that way?*

Every ADR lists the findings it addresses. Every finding's `Recommended architectural direction`
should, once the corresponding ADR is Accepted, defer to that ADR rather than duplicating its
reasoning. Where the two disagree, an Accepted ADR governs design intent and the Register is updated
to match; where an ADR is Draft, the Register governs.

---

## 7. Writing standard

ADRs are written to the standard of mature protocol projects — WireGuard, Tor, QUIC, TLS, the Noise
Protocol Framework. Concretely:

- **State the problem before the solution.** A reader must be able to disagree with the decision on
  its merits, which requires seeing what it was solving.
- **Present alternatives fairly.** Every alternative is written as its advocate would write it. An
  alternative dismissed in one sentence was not evaluated. If an alternative has no advantages, it was
  not a real alternative and should not be listed.
- **Name the costs.** A decision with no trade-offs is either trivial or dishonest.
- **Distinguish what is known from what is assumed.** Where a decision rests on an unverified finding,
  say so and name the finding.
- **Avoid advocacy language.** The record should read as analysis, not persuasion. The strength of the
  chosen option should be evident from the comparison, not from adjectives.

---

## 8. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-28 | Principal Security Architect | Initial ADR framework established; ADR-001 through ADR-015 created in Draft. |
