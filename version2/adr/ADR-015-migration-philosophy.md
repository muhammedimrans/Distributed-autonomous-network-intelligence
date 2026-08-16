# ADR-015: Migration Philosophy

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Version 2 contains many changes that are not backward compatible. The packet geometry changes, the
routing structure changes, the handshake is replaced, the trust model changes, service addresses
change, and the meaning of two protection levels changes. Any one of these prevents a client running
the old design from interoperating with one running the new.

The question is not whether to make these changes but how to sequence and deliver them, and this
question has security consequences rather than merely operational ones.

Three properties make migration in an anonymity network different from migration in ordinary software.

Version negotiation is a downgrade surface. A protocol that can speak both versions can be induced to
speak the older one by an adversary who interferes with the newer. Every compatibility mechanism is
therefore a potential mechanism for reinstating the vulnerability it was introduced to escape.

Version is observable, and observable properties partition the anonymity set. A network containing old
and new clients contains two distinguishable populations, and during a long transition each is smaller
than the whole. Migration itself temporarily weakens the property being improved.

Both of these are strongly affected by network size, and Zero Protocol is currently very small. The
usual reasoning about migration assumes a large installed base where coordination is impossible and
compatibility is essential. That assumption does not hold here, and reasoning imported from it will
give the wrong answer.

There is also a communication dimension. Two changes are user-visible regressions: the default level
becomes substantially slower, and the most protective level loses public-internet access. Both are
corrections rather than defects, but a user experiencing them without explanation will read them as
breakage.

### Requirements

- **R1.** No transitional state may leave the network weaker than either endpoint.
- **R2.** No mechanism introduced for compatibility may be usable as a downgrade path.
- **R3.** Distinguishable populations must exist for as short a time as possible.
- **R4.** Changes whose cost grows with adoption must be sequenced before adoption grows.
- **R5.** User-visible regressions must be communicated as deliberate corrections.
- **R6.** The migration approach must be re-evaluated as network size changes, since its justification
  depends on size.

### Threat Model

- **The downgrade adversary**, who forces the older version where both are supported.
- **The partition observer**, who distinguishes migrated from unmigrated traffic.
- **The transitional-state adversary**, who attacks a network in a mixed configuration whose properties
  neither endpoint's analysis covers.

### Constraints

- **The network is very small**, with few operators and few users. This makes coordination feasible and
  makes partition costs proportionally severe.
- **Several changes are mutually dependent** and cannot be sequenced independently — geometry, routing
  structure, and handshake are entangled.
- **Some changes require operator action**, so their timing depends on operator availability.
- **One subsystem's migration shape is contingent** on a verification result not yet available.

---

## Alternatives Considered

### Alternative A — Incremental compatibility

Support both versions simultaneously, negotiate per connection, and migrate gradually as clients and
nodes update at their own pace.

**Advantages.** Smoothest experience: no coordinated action, no service interruption, no operator
deadline. It is the standard approach for good reasons, and it tolerates operators who are slow to
upgrade — valuable when operators are volunteers who cannot be compelled. It allows problems in the new
version to be discovered gradually with a working fallback available.

**Disadvantages.** Negotiation is a downgrade surface, violating R2, and the fallback that makes the
approach safe operationally is exactly what an adversary uses to reinstate the old vulnerabilities.
Migrated and unmigrated traffic are distinguishable for the whole transition, violating R3, and the
transition is long by design. It also requires maintaining two implementations concurrently, doubling
the surface at the moment the project can least afford it.

### Alternative B — Coordinated cutover with bundled changes

Group the breaking changes and transition the network at a defined point. Reject the old version
outright afterwards, with no negotiation and no fallback.

**Advantages.** No downgrade surface, since there is nothing to downgrade to, satisfying R2 completely.
One wire image at all times except during a brief transition, satisfying R3. Only one implementation
exists at any moment, so the surface never doubles. Bundling means one coordination event rather than
several, which is less total disruption than the number of changes suggests.

**Disadvantages.** Requires coordinated action across all operators, and any who do not act are
excluded — a serious cost when operators are scarce. There is no fallback if a problem is found after
the transition, so the change must be right the first time. It is disruptive to users, who experience a
hard requirement to update.

### Alternative C — Parallel network

Run Version 2 as a separate network alongside Version 1, and migrate users across at their own pace,
retiring Version 1 when adoption is sufficient.

**Advantages.** Complete isolation between versions: no negotiation, no downgrade path, no mixed-state
uncertainty. Version 1 users are unaffected until they choose to move, and Version 2 can be validated
with real traffic before anyone is required to depend on it. Rollback is straightforward, since Version
1 continues to exist.

**Disadvantages.** Splits an already very small anonymity set into two smaller ones for the duration,
and the duration is long — this is the worst possible outcome at current size, since both networks
become too small to protect anyone. It requires operating two networks, doubling operational burden for
a project with one maintainer. And it creates an incentive to remain on the old network, since it will
initially have more users.

---

## Decision

Zero Protocol Version 2 migrates by **coordinated cutover with bundled breaking changes** —
Alternative B — with **no version negotiation and no fallback to the previous protocol.**

Specific decisions:

- **Breaking changes are bundled into as few coordinated transitions as possible.** The entangled
  changes — geometry, routing structure, handshake, key epoch, replay bounding — transition together as
  one event, because they are mutually dependent and separating them would create intermediate states
  none of the analysis covers.
- **A hard version floor is enforced.** Older versions are rejected rather than accommodated. There is
  no negotiation mechanism, because a negotiation mechanism is a downgrade mechanism.
- **Non-breaking changes are deployed ahead of the cutover**, independently and incrementally. Path
  selection, stream isolation, exit policy consolidation, and the leak-prevention work require no wire
  change and should not wait.
- **Changes whose cost grows with adoption are sequenced first.** The service address change is the
  clearest instance: nearly free now, progressively more expensive as services are published.
- **User-visible regressions are communicated as corrections**, with the reason stated, before they
  are delivered.
- **This decision is explicitly size-dependent and is scheduled for re-evaluation.** Its justification
  is that the network is currently small enough for coordination to be cheap. When that ceases to be
  true, this ADR should be superseded rather than stretched.

---

## Why This Decision Was Chosen

The decisive observation is that the standard reasoning about migration assumes conditions that do not
currently hold, and applying it unexamined would give the wrong answer.

Alternative A is the default approach in most software, and for good reason: with a large installed
base, coordination is impossible and compatibility is the only option. Zero Protocol does not have a
large installed base. It has a handful of nodes, one operator, and few users. The coordination cost
that makes A necessary elsewhere is close to zero here, while A's costs — a permanent downgrade
surface and a long-lived partition — are proportionally severe in a small network. A is the right
answer to a problem the project does not have, and adopting it would import a downgrade path into a
system whose most serious findings are precisely about downgrade paths and unauthenticated fallbacks.

There is a deeper point. Several of Version 2's most important changes exist to remove fallbacks: the
unsigned node-list fallback, the unauthenticated handshake alternative, the negotiated post-quantum
capability. Adopting a migration strategy built on negotiated fallback would reintroduce the same
structural weakness at the version layer while removing it everywhere else. The migration strategy
should be consistent with what the migration is for.

Alternative C is the most attractive on operational grounds and the worst on anonymity grounds. Running
two networks splits an already minimal anonymity set, and neither half is large enough to provide
meaningful protection. It would also create a lasting incentive to remain on the old network, since
that is where the users are — so the transition might never complete. For a project whose binding
constraint is population, deliberately halving it is the one thing that should not be done.

B's costs are real. There is no fallback if a problem is discovered after cutover, and operators who do
not act are excluded. Both are accepted because the alternative costs are worse and because the current
network size makes B's costs unusually low: with few operators, coordination is a conversation rather
than a campaign, and with few users, the disruption affects few people.

This is the central asymmetry: **now is the cheapest moment this project will ever have to make
breaking changes.** Every user gained and every service published raises the cost. The correct response
is not to defer breaking changes until they are affordable — they become less affordable over time —
but to make them now, while the cost is near zero, and to be deliberate about which changes are
breaking so that this is not needed again.

The address-format sequencing follows directly. Its cost is proportional to how many addresses exist,
which is currently near zero. Deferring it trades a small cost now for a large one later with no
benefit in between, which is a straightforwardly bad trade and the clearest instance of R4.

Separating non-breaking from breaking changes is a practical decision with a security benefit. Path
selection, stream isolation, exit policy consolidation, and leak prevention require no wire change and
address serious findings. Holding them for a coordinated event would delay real improvements for no
reason, and would make the cutover larger and riskier than necessary.

The size-dependence clause is included because the reasoning above will expire. When the network is
large, coordination will be infeasible and A's costs will be justified. An ADR whose justification has
lapsed but which is still followed is worse than no ADR, so the condition is stated explicitly and the
re-evaluation scheduled rather than left to be noticed.

---

## Consequences

### Benefits

- No downgrade surface at the version layer, consistent with removing fallbacks elsewhere in Version 2.
- Distinguishable populations exist only briefly rather than for the length of a gradual transition.
- One implementation exists at any time; the surface never doubles.
- Breaking changes are made at the cheapest moment they will ever be available.
- Non-breaking improvements are delivered promptly rather than held.
- The anonymity set is never deliberately split.

### Tradeoffs

- Requires coordinated operator action, and operators who do not act are excluded from a network where
  operators are already scarce.
- No fallback after cutover: the change must be correct the first time.
- Users experience a hard update requirement.
- Bundling makes the cutover a large single event with correspondingly concentrated risk.

### Risks

- **A defect discovered after cutover has no fallback.** This is the principal risk and argues for
  substantial validation before the event.
- **Operator loss at cutover.** Any operator who does not act is lost, and at current size each is a
  significant fraction of network capacity.
- **Bundling concentrates risk**, since several interdependent changes take effect simultaneously and a
  problem may be hard to attribute.
- **The contingent subsystem may require two transitions**, if the return-path verification requires an
  interim fix, which would double coordination in that area.
- **The size-dependence clause may be overlooked**, and the strategy followed past the point where its
  justification holds.

---

## Security Impact

Prevents the migration itself from introducing a downgrade path — a real risk, since the standard
approach would do exactly that, and would do so in a system whose most severe findings concern
downgrade paths.

Minimises the duration of a distinguishable-population partition, avoiding a period in which migration
weakens the property being improved.

Ensures changes whose cost grows with adoption are made while cheap, which is a security benefit
because deferred security changes tend to become permanently deferred.

Leaves intact: the risk inherent in a cutover with no fallback, which is accepted and mitigated by
validation rather than by design.

## Performance Impact

None directly. Performance effects arise from the individual changes rather than from the migration
approach.

The cutover implies a brief service interruption during transition.

## Implementation Impact

Affects release engineering, version enforcement, and operator coordination.

Requires new capabilities: hard version floor enforcement with no negotiation, and a coordination
process for operator-affecting transitions.

Renders obsolete any version negotiation mechanism, which should not be built.

## Migration Impact

This ADR is the migration approach. Its consequence for other decisions is that each must identify
whether it is breaking, and if so, join the bundled transition rather than defining its own.

---

## Related Findings

**Resolves:**
- No finding directly. This decision governs how the findings resolved by other ADRs are delivered.

**Substantially addresses:**
- `ZP-L-84` — documentation and reporting integrity, in that migration communication is subject to the
  same honesty requirement as the rest of Version 2.

**Constrains but does not resolve:**
- `ZP-C-54` — the address change, whose cost-of-delay drives its sequencing.
- `ZP-C-01`, `ZP-C-22`, `ZP-H-03`, `ZP-C-14`, `ZP-H-25` — the entangled breaking changes that must
  transition together.
- `ZP-C-07` — the contingent return-path change, whose migration shape depends on a verification result.
- `ZP-M-86` — network size, which is the justification for this approach and the condition under which
  it expires.

## Related ADRs

- **Depended on by:** every ADR with a breaking change — ADR-001, ADR-003, ADR-004, ADR-005, ADR-006,
  ADR-007, ADR-008, ADR-012 — each of which defers its sequencing here.
- **Related:** ADR-002 (user communication of level changes), ADR-009 (interim trust posture and its
  accurate description), ADR-011 (address change sequencing).

## Future Work

- Define the coordination process for the cutover, including operator notice period and readiness
  criteria.
- Determine the validation required before cutover, given the absence of a fallback.
- Resolve the contingent return-path branch once verification completes.
- Schedule re-evaluation of this decision against network size, with a defined threshold at which
  coordinated cutover ceases to be appropriate.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Approach is explicitly justified by current network size and scheduled for re-evaluation as size changes. |
