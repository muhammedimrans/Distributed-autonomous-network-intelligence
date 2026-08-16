# ADR Template

**Document type:** Normative template
**Applies to:** Every Zero Protocol Architecture Decision Record
**Version:** 1.0

---

## 1. Usage

Copy §3 in full for each new ADR. File naming convention:

```
ADR-NNN-short-kebab-case-title.md
```

Every section is mandatory. A section with nothing to say is filled with `None.` or `Not applicable.`
and a brief reason — never left blank, because a blank section is indistinguishable from an
unconsidered one.

Register the new ADR in `ADR_INDEX.md` in the same change that creates it.

## 2. Section guidance

| Section | Purpose | Common failure to avoid |
|---|---|---|
| **Status** | Position in the lifecycle | Promoting to Accepted before dependencies resolve |
| **Context — Problem Statement** | What forces a decision now | Describing the solution instead of the problem |
| **Context — Requirements** | What any acceptable solution must satisfy | Writing requirements that only the preferred option meets |
| **Context — Threat Model** | Which adversary this decision concerns | Listing every adversary rather than the relevant ones |
| **Context — Constraints** | What is fixed and not up for debate | Omitting non-technical constraints (maintainer capacity, network size, governance) |
| **Alternatives Considered** | The options genuinely available | Straw men; an alternative with no stated advantages |
| **Decision** | What was chosen, stated plainly | Hedging; stating a direction rather than a decision |
| **Why This Decision Was Chosen** | The comparative reasoning | Restating benefits instead of comparing against the alternatives |
| **Consequences** | What follows, good and bad | Listing only benefits |
| **Security Impact** | Effect on the threat model and on claims | Asserting improvement without naming the adversary defeated |
| **Performance Impact** | Cost in latency, throughput, memory, bandwidth | Ignoring costs borne by relays or by mobile clients |
| **Implementation Impact** | Scope and blast radius of the resulting work | Estimating effort (that belongs in Engineering Design) |
| **Migration Impact** | Whether this breaks compatibility, and how | Deferring the question entirely to the Migration Plan |
| **Related Findings** | Every finding ID this addresses | Omitting findings that constrain but are not resolved |
| **Related ADRs** | Dependencies, dependents, conflicts | Listing only dependencies and not dependents |
| **Future Work** | What this decision deliberately defers | Using it as a place to hide unresolved problems |
| **Revision History** | Attributable change log | Undated or unattributed entries |

**Implementation independence.** No source code, pseudocode, module or file names, API signatures,
wire formats, field offsets, or library selections. Specific numeric values appear only where the
value is itself the decision, or is cited as evidence of current behaviour.

---

## 3. Template

Copy from here.

---

# ADR-NNN: <Title>

**Status:** <Draft | Accepted | Superseded by ADR-NNN | Deprecated>
**Date:** <YYYY-MM-DD>
**Deciders:** <role(s)>
**Version:** <X.Y>

---

## Context

### Problem Statement

<What situation forces a decision, and why now. State the problem in terms a reader can evaluate
independently of the answer. If the problem was identified by audit findings, describe the underlying
issue rather than citing the finding text.>

### Requirements

<Numbered properties any acceptable solution must satisfy. Written before the alternatives are
weighed, so that they do not encode the preferred answer.>

- **R1.** <requirement>
- **R2.** <requirement>

### Threat Model

<The adversaries this decision concerns, and what each can do. Only the relevant ones. State
explicitly which adversaries this decision does *not* address.>

### Constraints

<What is fixed: prior accepted decisions, deployment reality, maintainer capacity, network size,
governance, compatibility obligations. Non-technical constraints are as binding as technical ones and
are more often omitted.>

---

## Alternatives Considered

### Alternative A — <name>

<Description. Then advantages, stated as its strongest advocate would state them. Then disadvantages.>

### Alternative B — <name>

<As above.>

### Alternative C — <name>

<As above.>

---

## Decision

<What was chosen, stated plainly and unambiguously in one or two paragraphs. A reader must be able to
tell exactly what was decided without reading further.>

---

## Why This Decision Was Chosen

<Comparative reasoning against each alternative, referring to the requirements. Explain what the
rejected options fail to deliver, and — where a rejected option is superior on some axis — say so and
explain why that axis was weighted lower. This is the section that justifies the ADR's existence.>

---

## Consequences

### Benefits

<What improves, and for whom.>

### Tradeoffs

<What is knowingly given up. Every non-trivial decision has these.>

### Risks

<What could go wrong with this decision, including residual weaknesses it does not remove and
assumptions it depends on. Where a risk is unquantified, say so.>

---

## Security Impact

<Effect on the threat model. Name the adversary capabilities defeated and those left intact. State
which security claims become sayable, and which remain unsupportable.>

## Performance Impact

<Latency, throughput, memory, bandwidth, CPU — for clients, relays, and mobile clients separately
where they differ. Direction and rough magnitude; precise figures belong in Engineering Design.>

## Implementation Impact

<Scope and blast radius: which subsystems are affected, what new capability is required, what becomes
obsolete. Not effort estimation.>

## Migration Impact

<Whether this breaks wire compatibility, on-disk state, addressing, or user expectations; whether it
can be staged or must be a coordinated change; what a network in a partially-migrated state looks
like.>

---

## Related Findings

<Every relevant finding ID from the Verified Findings Register, with one line each on the
relationship. Distinguish findings this decision *resolves* from findings that merely *constrain* it.>

## Related ADRs

<Dependencies (what must be decided first), dependents (what rests on this), and conflicts.>

## Future Work

<What this decision deliberately leaves open, and what would need to be true to revisit it.>

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | <YYYY-MM-DD> | <author> | Initial draft. |
