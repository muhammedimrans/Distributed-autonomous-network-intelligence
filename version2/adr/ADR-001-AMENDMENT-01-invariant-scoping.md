# ADR-001 Amendment 01: Invariant Scoping for Authorised Variation

**Status:** Accepted
**Date:** 2026-07-29
**Amends:** ADR-001 (Unified Wire Image)
**Deciders:** Chief Protocol Architect
**Authority:** ARB-013 · Freeze criterion F-09
**Version:** 1.0

---

## Context

The Architecture Review Board confirmed a contradiction between the protection-level definitions and two
invariants (ARB-013, verified in `ARCHITECTURE_CONSISTENCY_REPORT.md` §5.1).

Specification §5.3 authorises "post-entry path" variation at L1, visible to the entry node — a party
which, at L1, is inside the user's trusted set by definition (§4.2). Two invariants are stated
absolutely and carry no corresponding exception:

- **INV-WIRE-02** — "Actual path length MUST NOT be inferable from any packet." At L1 the entry node
  infers it.
- **INV-ROUTE-02** — "A relay MUST NOT retain state associating traffic received from one peer with
  traffic sent to another." At L1 the entry must associate return traffic with the client.

An implementer following the invariants cannot build L1; one following §4.2 violates two invariants. No
correct implementation exists.

The ARB directed that the resolution be either a justified exception or a modified invariant, choosing
the architecturally cleaner option.

---

## Alternatives Considered

### Alternative A — Redefine L1 to use the full path

L1 becomes topologically identical to L2, with no mixing delay.

**Advantages.** Removes the contradiction entirely with no exception. Every level uses one path shape,
which is the strongest possible reading of ADR-001.

**Disadvantages.** L1 and L2 become topologically identical, so the trust ladder collapses — L1 would no
longer *remove* a different party from the trusted set than L2 does, which is the organising principle of
ADR-002. It also imposes full multi-hop latency on the level whose purpose is to serve users whose
adversary is the local network, forfeiting the mass-market case that ADR-001 §Why relies on for
population.

### Alternative B — Scope the invariants to parties outside the level's trusted set

The invariants are restated to constrain inference and state-holding by parties the level does not
already trust. The authorised variation in §5.3 becomes the explicit exception.

**Advantages.** Records what the architecture already decided rather than changing it — §5.3 authorised
this variation deliberately and with reasoning (ADR-001 §Decision). The defect is that the invariants
were written absolutely while the specification carried the exception. Preserves the trust ladder and
the mass-market case. Minimal change.

**Disadvantages.** Scoped invariants are weaker than absolute ones and harder to verify — the
verification method must now establish who can infer, not merely whether inference is possible.
Exceptions accumulate if the pattern is repeated.

### Alternative C — Remove L1

**Advantages.** Removes the contradiction and the weakest level in one step.

**Disadvantages.** Forfeits the population that ADR-001 depends on: L1 users share the access-link wire
image and therefore provide cover for L4 users. Removing them shrinks the anonymity set for everyone,
which is the inversion ADR-001 §Why was written to achieve.

---

## Decision

**Alternative B.** The two invariants are scoped to parties outside the trusted set of the protection
level in use.

- **INV-WIRE-02** is restated: actual path length MUST NOT be inferable by any party outside the trusted
  set of the level in use. At L1 the entry node is within that set (§4.2); at all other levels no party
  may infer it.
- **INV-ROUTE-02** is restated: a relay MUST NOT retain state associating traffic received from one peer
  with traffic sent to another, except where that relay is the entry node at L1, whose association with
  the client is the defining property of that level.
- **Scope is bounded.** No further exception may be added to either invariant without a superseding ADR.
  The exception is specific to L1 and to the entry position.

---

## Why This Decision Was Chosen

A is the cleanest reading of the wire-image principle and was rejected on what it costs elsewhere.
Collapsing L1 into L2 destroys the trust ladder's organising claim — that each level removes exactly one
party — and removes the level that supplies the population making the access-link unification worth
having. It would resolve a documentation defect by discarding two load-bearing architectural decisions.

C fails for the same reason more directly.

B is chosen because the contradiction is a drafting defect, not a design defect. ADR-001 §Decision
explicitly enumerates four permitted variation channels and lists post-entry path among them, with the
reasoning that the entry node at L1 is already trusted. The specification recorded that decision; the
invariants did not. Correcting the invariants to match a decision already taken is the minimal change
and the honest one.

The bounded-scope clause is included because scoped invariants are the mechanism by which invariant sets
decay. An exception that can be extended by argument is not an exception but a precedent. Requiring a
superseding ADR for any further exception keeps the cost of the next one visible.

---

## Consequences

**Benefits.** A correct implementation exists. The trust ladder and the population argument are
preserved. The invariants now state what the architecture decided.

**Tradeoffs.** Both invariants are weaker as written and their verification methods are more involved —
each must now establish the observing party's position, not merely whether inference is possible.

**Risks.** Scoped invariants invite further scoping. The bounded-scope clause mitigates this but depends
on being enforced. Verification methods referencing "trusted set of the level in use" require §4.2 to
remain precise about what each level trusts.

---

## Impact

**Security.** No change to any delivered property. L1's exposure to its entry node was already stated in
§4.2 and in the Security Model; this records it in the invariants.

**Performance.** None.

**Implementation.** None beyond verification method updates.

**Migration.** None. Documentation only.

---

## Related

**Findings.** Resolves ARB-013. Related to `ZP-H-09` (confirmed, RS-02), which the L1 exception does not
excuse at other levels.
**ADRs.** Amends ADR-001. Related to ADR-002 (trust ladder), ADR-006 (statelessness).
**Specification.** §5.3 unchanged — already correct. §15 and §16 updated to match.
**Invariants.** INV-WIRE-02 and INV-ROUTE-02 restated and ratified.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. |
