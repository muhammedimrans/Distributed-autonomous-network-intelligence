# ADR-017: Activity Context

**Status:** Accepted
**Date:** 2026-07-29
**Deciders:** Chief Protocol Architect
**Authority:** ARB-003 · Freeze criterion F-04
**Version:** 1.0

---

## Context

### Problem Statement

Specification §11.3 requires that a client's distinct activity contexts be carried on distinct paths so
that an exit cannot associate them. The Glossary defined *activity context* as "a grouping of a user's
traffic that MUST be carried on a path separate from other groupings" — the requirement placed on the
unit, not what constitutes it.

INV-EXIT-02 is unverifiable in consequence: there is no way to test whether contexts are correctly
separated when the term is undefined. Two conforming implementations would choose different
granularities and deliver materially different privacy.

Granularity is architectural rather than a tuning choice. It determines the privacy obtained, the number
of concurrent paths required, and therefore whether ADR-010's diversity constraints can be satisfied at
a given network scale.

### Requirements

- **R1.** The unit must be determinable by the client without inspecting traffic content.
- **R2.** Separation must correspond to something the user would recognise as a separate activity.
- **R3.** The number of concurrent contexts must be bounded, so path demand is bounded.
- **R4.** The partitioning rule must not itself carry information about the user.
- **R5.** The definition must be verifiable — INV-EXIT-02 must become testable.

### Threat Model

- **A-NODE** at the exit position, correlating a user's destinations into a profile. Requires no attack
  and no special capability; this is the adversary the mechanism exists to defeat.
- **A-LINK** on the exit's onward link, grouping flows by attribute proximity (`ZP-M-66`, confirmed).

---

## Alternatives Considered

### Alternative A — Per-destination-address

A distinct context per destination network address.

**Advantages.** Trivially determinable and verifiable. Maximal separation: no two destinations share a
path. No dependence on higher-layer information.

**Disadvantages.** Unbounded context count — a single page load contacting many hosts creates many
contexts and demands many paths, violating R3. At current network scale the diversity constraints could
not be satisfied for even one ordinary browsing session. Also over-separates: resources genuinely
belonging to one user activity are split, gaining nothing while costing paths.

### Alternative B — Per-registered-domain

A distinct context per registrable domain, grouping subdomains and directly-addressed hosts under the
domain that governs them.

**Advantages.** Bounded: a browsing session touches few registrable domains even when it contacts many
hosts, satisfying R3. Corresponds to what a user recognises as "a site," satisfying R2. Determinable
from the destination the client was asked to reach, satisfying R1. Verifiable: two destinations under
one registrable domain share a path, two under different domains do not — a directly testable
assertion, satisfying R5.

**Disadvantages.** Requires a rule for grouping names under a registrable domain, which is external
data. Does not separate distinct activities directed at the same domain. Where the client is given an
address rather than a name, no grouping information exists.

### Alternative C — Per-application or per-caller

A distinct context per requesting application or local credential.

**Advantages.** Corresponds closely to user intent — separate applications are separate activities.
Bounded by the number of applications. Requires no external data.

**Disadvantages.** Fails R4: the set of applications a user runs is itself identifying, and encoding it
into path structure exposes it to observation of path behaviour. A single application performing many
distinct activities receives no separation at all, which is the common case for a browser and therefore
the case that matters most.

---

## Decision

**An activity context is the registrable domain of the destination the client was asked to reach.**

1. Destinations sharing a registrable domain constitute one context and share one path.
2. Destinations under different registrable domains constitute different contexts and MUST NOT share a
   path within a rotation interval.
3. Where the client is given an address with no associated name, the address itself is the context.
4. Where the requesting party supplies an explicit isolation credential, that credential takes
   precedence over the derived context and defines the boundary. This is the mechanism by which a
   caller that knows more about its own activity structure than the client can express it (ADR-014,
   `ZP-L-74`).
5. Context count is bounded per client; on exhaustion the least-recently-used context is retired rather
   than merged. Merging would silently reduce separation, which INV-LEVEL-03 and Specification §9.4
   forbid.

---

## Why This Decision Was Chosen

A was rejected on bounded path demand. Per-destination separation is the strongest rule and is
unusable: an ordinary browsing session would demand more concurrent paths than the network can supply
under diversity constraints, and the failure would surface as constraint violation rather than as a
privacy gain. A rule that cannot be satisfied provides no protection.

C was rejected on R4 and on the case that matters. The set of applications a user runs is identifying,
and a browser — where most activity occurs — would receive a single context, leaving the profiling
problem entirely unaddressed for the majority of traffic.

B is chosen because it is the coarsest rule that still separates what a user would call separate
activities, and coarseness is a virtue here: it bounds path demand, which is the binding constraint at
current network scale. It also aligns the protocol's unit of separation with the unit the wider web
already uses for security boundaries, so the separation the protocol provides corresponds to a boundary
the user's other software already respects.

The precedence given to an explicit isolation credential resolves a limitation B has on its own: B
cannot separate distinct activities directed at one domain, but a caller that understands its own
structure can express that, and the architecture should accept the better information when it is
offered. This reuses the credential mechanism ADR-014 already requires for the local proxy interface,
so one mechanism serves two purposes.

Retirement rather than merging on exhaustion follows the architecture's general rule against silent
degradation. A client that has run out of contexts has a capacity problem; merging would convert it
into a privacy problem invisibly.

---

## Consequences

**Benefits.** INV-EXIT-02 becomes testable. Path demand is bounded and predictable. Separation
corresponds to a boundary users and their software already recognise. Callers with better information
can supply it.

**Tradeoffs.** Activities directed at one domain are not separated absent an explicit credential.
Requires external data to determine registrable domains. Address-only destinations receive
per-address separation, which is finer than intended and consumes more paths.

**Risks.** The registrable-domain rule set changes over time; a stale rule set silently alters
separation boundaries. Context count bounds interact with ADR-010 diversity constraints at small
network scale, and the interaction is not yet quantified. LRU retirement may cause a context to be
rebuilt on a new path, which is observable as a path construction event.

---

## Impact

**Security.** Removes the exit's default view of a user's complete activity profile — the largest
practical privacy exposure at that position (`ZP-C-67`). Does not prevent an exit observing traffic
within a single context.

**Performance.** More concurrent paths, therefore more construction latency for a first contact with a
new context and higher client and relay resource use.

**Implementation.** Affects path pool management and the client's destination-handling path. Requires a
registrable-domain rule set as external data.

**Migration.** Not wire-breaking. Client-side policy over the existing protocol; may be deployed
independently.

---

## Related

**Findings.** Resolves `ZP-C-67`, and enables `ZP-M-52` and `ZP-M-66` remediation to be verified.
Constrained by `ZP-C-61`, `ZP-M-86`.
**ADRs.** Depends on ADR-010, ADR-014. Related to ADR-002.
**Specification.** §11.3 status changes from `[Pending Decision]` to `[Ratified]`; definition inserted.
Glossary entry replaced.
**Invariants.** INV-EXIT-02 ratified with a testable verification method.

## Future Work

- Quantify the interaction between context count and diversity constraints at defined network scales.
- Determine the per-client context bound.
- Decide how the registrable-domain rule set is distributed and updated without becoming a
  fingerprinting vector.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. |
