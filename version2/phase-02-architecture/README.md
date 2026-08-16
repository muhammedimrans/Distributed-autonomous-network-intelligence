# Phase 2 — Architecture

**Directory:** `version2/phase-02-architecture/`
**Phase:** Version 2, Phase 2 — Architecture Specification
**Document set status:** **Provisional — no section is ratified**
**Version:** 0.1
**Date:** 2026-07-28

---

## 1. Purpose

Phase 2 produces the authoritative architecture of Zero Protocol Version 2. It answers **what Zero
Protocol is**. It does not answer how it is built, which is Phase 3, nor in what order it is delivered,
which is Phase 4.

Once ratified, this document set is normative. An implementation that diverges from it is incorrect,
and the correct remedy is to amend the architecture through the Architecture Decision Record process —
not to accept the divergence. Version 1's central documentation failure was that the specification
described an intended system while the code implemented a different one, and neither was authoritative
over the other. Phase 2 exists to make the architecture authoritative.

---

## 2. Ratification status — read before use

**As of Phase 2.5 (2026-07-29) all sections and all 41 invariants are Ratified.** The text below
describes the Phase 2 baseline and is retained for provenance. All fifteen Architecture Decision Records are in
`Draft` status, and nine of them carry named ratification blockers: findings that must leave
`Needs Testing` in the Verified Findings Register before the decision resting on them can be accepted.

This is the correct state at the end of Phase 2, not a defect. The source audit was conducted against
the specification rather than the repository, so a substantial number of findings remain unverified.
An architecture ratified on unverified findings would be a set of guesses with formatting.

Accordingly, every section of the Architecture Specification carries one of three status markers:

| Marker | Meaning | Engineering may rely on it? |
|---|---|---|
| **[Provisional]** | Derives from a Draft ADR with no outstanding blocker. Expected to ratify substantially unchanged. | For planning. Not for implementation. |
| **[Pending Ratification: `ZP-x-nn`]** | Derives from an ADR blocked on the named unresolved finding. The decision may change when that finding is settled. | No. |
| **[Pending Decision: ADR-nnn]** | The governing ADR deliberately left a choice open. The architecture records the constraint, not the answer. | No. |

**No implementation work begins on any section until its status is `Ratified`.** This follows the
Version 2 process rule established in `version2/README.md`.

---

## 3. Document set

| Document | Answers |
|---|---|
| `ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` | What the protocol is, in seventeen normative sections |
| `THREAT_MODEL.md` | Who the adversaries are, what they can do, what is assumed, what remains |
| `SECURITY_MODEL.md` | Which security properties are guaranteed, which are not, and under what conditions |
| `ARCHITECTURE_INVARIANTS.md` | Every property that MUST hold, with reason, provenance, and verification method |
| `PROTOCOL_STATE_MACHINE.md` | The protocol's conceptual states and permitted transitions |
| `ARCHITECTURE_GLOSSARY.md` | Normative definitions of every protocol term |
| `ARCHITECTURE_DECISION_TRACEABILITY.md` | Finding → ADR → Architecture, in both directions |

### 3.1 Reading order

- **To understand the system:** Specification §1–§4, then the Glossary, then Specification §5 onward.
- **To evaluate its security:** Threat Model, then Security Model, then Specification §15–§16.
- **To implement (once ratified):** Invariants and Specification §15–§16 first — these bound everything
  Phase 3 may decide — then the relevant specification sections.
- **To audit:** Traceability, which maps every architectural statement to the finding that motivated it
  and the decision that resolved it.

---

## 4. Relationship to other phases

```
Phase 1  Findings ────► Phase 1.5  Decisions ────► Phase 2  Architecture
  (what is wrong)         (why we chose this)        (what the system is)
                                                             │
                                                             ▼
Phase 6  Validation ◄─── Phase 5  Implementation ◄─── Phase 3/4  Design & Migration
  (does it hold)            (build it)                  (how, and in what order)
```

The architecture is downstream of the decisions and upstream of the design. It must not contain
reasoning — that belongs in the ADRs — and it must not contain construction detail — that belongs in
Engineering Design. Where this specification states a property without justifying it, the justification
is in the ADR named in the section's provenance line.

---

## 5. Scope boundaries

**This document set contains:** protocol properties, invariants, roles, states, trust relationships,
security claims and their limits, and the conditions under which each holds.

**This document set does not contain:** byte layouts, field offsets, algorithms, parameter values,
source organisation, interfaces, libraries, languages, or performance targets. Where a specific value
is architecturally significant, the architecture states the constraint the value must satisfy and
defers the value itself to Engineering Design.

A statement belongs here if changing it would change what the protocol *is*. A statement belongs in
Engineering Design if changing it would change only how the protocol is realised.

---

## 6. Amendment

This specification is amended only through the ADR process:

1. A new or superseding ADR is written and ratified.
2. The affected specification sections are updated to conform.
3. The traceability document is updated in the same change.
4. The specification version is incremented.

The specification is never amended directly. An architectural change with no ADR behind it is
indistinguishable from drift, and drift is what Version 2 exists to correct.

---

## 7. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial Phase 2 document set. All sections provisional; no section ratified. |
