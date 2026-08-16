# ADR-010: Path Selection

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Path selection determines which nodes carry a user's traffic. It is the point at which every other
protection either holds or becomes irrelevant, because an adversary who occupies the right positions in
a path does not need to break anything.

Version 1 selects nodes using a reputation score each client computes from its own observations —
handshake successes, circuit completions, measured response times. The score directly determines
selection probability, replacing any other weighting.

Four problems follow, and they compound.

The first is that the mechanism is steerable. An adversary who degrades honest nodes — dropping
packets, adding latency, failing circuits — lowers their scores while their own nodes accumulate
credit. Because score determines selection probability, the adversary steers clients onto themselves.
The attack is cheap, requires no privileged position, and is indistinguishable from network trouble.

The second is that the score vector is a client fingerprint. Every client's observations differ, so
every client's selection distribution differs. A node observing which paths a client builds can
recognise it across address changes and circuit rotations — a persistent identifier constructed by the
protection mechanism itself.

The third is that node capacity is ignored entirely. Selection weight is reputation alone, so a node
with minimal capacity and a node with substantial capacity are equally likely to be chosen. This
misallocates traffic and, more seriously, removes the economic barrier to creating many identities: an
adversary wanting a given share of paths needs that share of the *node count*, not of the network's
capacity.

The fourth is that the reputation dynamics do not achieve their stated purpose. New nodes begin above
the exclusion threshold, so a newly created identity is immediately eligible; a decay process pulls all
scores toward a midpoint, so excluded nodes are automatically reinstated over time; and a small number
of transient failures excludes an honest node, which is a reliability problem for operators.

Separately, first-hop pinning is short. Frequent rotation of the position that observes the client's
address means more opportunities over time for an adversary to occupy it.

### Requirements

- **R1.** Selection weights must be identical across clients, so that selection cannot fingerprint.
- **R2.** Selection must not be steerable by an adversary degrading other nodes.
- **R3.** Occupying a share of paths must cost a proportionate share of network capacity.
- **R4.** Paths must not concentrate in a single network, jurisdiction, or operator.
- **R5.** The position observing the client's address must be pinned long enough to limit exposure
  accumulation.
- **R6.** Node exclusion must be reserved for unambiguous misbehaviour, not for transient failure.

### Threat Model

- **The steering adversary**, who manipulates a client's selection by degrading competitors. This
  adversary succeeds today at low cost.
- **The Sybil adversary**, who creates many identities to occupy a disproportionate share of selection.
- **The path-observing adversary**, who recognises a client by its selection distribution.
- **The network-position adversary** — an autonomous system or exchange point observing multiple links,
  which is the realistic form of a large-scale passive adversary.
- **The first-position adversary**, who observes client addresses and benefits from frequent rotation.

### Constraints

- **Selection weights must come from somewhere trustworthy**, which makes this decision dependent on
  ADR-009.
- **Capacity measurement is an infrastructure requirement**, not merely an algorithm; someone must
  measure and publish.
- **Diversity constraints reduce the effective pool**, which at current network size may leave too few
  candidates to satisfy them.
- **Pinning trades exposures.** A long-pinned position observes more of one client's traffic; a
  short-pinned one is sampled more often. Neither is uniformly better.

---

## Alternatives Considered

### Alternative A — Local reputation, corrected

Retain client-computed reputation but fix the dynamics: lower initial scores, remove or slow automatic
reinstatement, require more evidence before exclusion, and combine reputation with capacity rather than
replacing it.

**Advantages.** Requires no measurement infrastructure, which is a substantial practical advantage —
it works today with no new operational role. It responds to what a client actually experiences, so a
node that is unreachable or slow *for this client* is avoided, which network-wide weights cannot
capture. It degrades gracefully when the directory is stale. And local observation cannot be gamed by
a node that reports its own capacity dishonestly.

**Disadvantages.** Steerability is inherent to the approach, not a tuning defect: if a client's own
observations determine selection, an adversary who influences those observations influences selection.
No parameter change removes this. The fingerprint is likewise inherent, since per-client scores are
per-client by construction. These are the two most serious problems and neither is addressed by
correction.

### Alternative B — Network-wide capacity weights with diversity constraints

Selection weight derives from measured capacity published in the verified node list, identical for all
clients. Local observation is reduced to excluding nodes for unambiguous protocol violations.
Constraints prevent multiple positions in one path from sharing a network or operator.

**Advantages.** Satisfies R1 and R2 structurally: identical weights cannot fingerprint, and an
adversary degrading honest nodes does not change published weights, so steering fails. Satisfies R3,
because occupying a share of selection requires supplying a share of capacity — the economic barrier
Sybil resistance actually depends on. Diversity constraints address the network-position adversary,
which is the realistic large-scale threat and is currently unaddressed. It has strong precedent.

**Disadvantages.** Requires capacity measurement infrastructure — an operational role that must be
staffed, and one that becomes a trusted component with its own compromise and manipulation concerns.
Clients cannot avoid nodes that are unreachable for them specifically. Measurement can be gamed by
nodes that behave differently toward measurers. Diversity constraints may be unsatisfiable at current
network size.

### Alternative C — Uniform random selection

Select uniformly at random from eligible nodes, with no weighting.

**Advantages.** Satisfies R1 and R2 completely and trivially: there is nothing to fingerprint and
nothing to steer. Requires no measurement infrastructure. Simple to implement, reason about, and audit,
with no parameters to tune and no mechanism to attack. Prevents any single node from attracting
disproportionate traffic by any means.

**Disadvantages.** Ignores capacity entirely, so traffic is misallocated — small nodes are overloaded
and large ones idle, degrading the network for everyone. More importantly it fails R3 in the same way
as the current design: an adversary's share of selection equals their share of node count, and node
count is cheap. Uniform selection is maximally Sybil-friendly, which is the opposite of the intent.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B**: network-wide capacity-derived selection weights,
published in the verified node list, identical across all clients.

Specific decisions:

- **Selection weight derives from measured capacity**, published in the node list and identical for
  every client.
- **Local observation excludes but never weights.** A client may exclude a node for unambiguous
  misbehaviour — signature failure, protocol violation, identity mismatch — but local experience never
  influences relative selection probability.
- **Exclusion requires unambiguous evidence.** Transient failures do not exclude; slowness never
  excludes.
- **Diversity constraints apply to every path**, preventing multiple positions from sharing a network,
  autonomous system, or operator.
- **The first position is pinned for substantially longer than at present**, using a sampled set rather
  than a single node.
- **Where diversity constraints cannot be satisfied at current network size, the client surfaces the
  reduced protection rather than silently relaxing the constraint.**

---

## Why This Decision Was Chosen

The decisive insight is that per-client reputation is not a weaker version of network-wide weighting
but a different mechanism with a different failure mode, and the failure mode is severe.

Alternative A's advantages are real. Local observation captures conditions network-wide measurement
cannot: a node unreachable from a particular client, a path that is slow for a particular user. It
requires no infrastructure, which for a project without operational staff is a genuine benefit. These
are the reasons the approach is attractive and presumably why it was chosen.

It was rejected because both of its critical defects are structural. If selection depends on what a
client observes, then an adversary who influences observations influences selection — this follows
directly from the mechanism and cannot be tuned away. And if each client's observations are its own,
its selection distribution is its own, which is a fingerprint by construction. An adversary who both
degrades honest nodes and observes the resulting path choices gets steering and identification from a
single campaign, and the campaign is indistinguishable from ordinary network trouble. The most
successful system in this space deliberately avoids client-observed reputation for exactly this reason,
and that choice reflects experience rather than oversight.

Alternative C deserves more consideration than it usually receives, because its simplicity is a real
security property: no parameters, no measurement, no mechanism to attack, no fingerprint. In a system
where complexity has been a consistent source of defects, that is not nothing.

It fails on the economics. Uniform selection gives an adversary influence proportional to identity
count, and identities are nearly free. Capacity weighting is the mechanism that makes Sybil attacks
cost something real: to obtain a given share of paths, an adversary must supply that share of the
network's capacity, which is an expense that scales with the network. This is why capacity weighting is
not primarily a performance optimisation — it is the economic foundation of Sybil resistance, and C
discards it. Version 1 has the same defect for the same reason.

B's cost is that capacity measurement becomes a trusted component. This is a real transfer of risk
rather than an elimination of it: measurement can be manipulated by nodes that behave differently
toward measurers, and the measurement role itself can be compromised. The transfer is nonetheless
favourable, because a compromised measurement system is a discrete component that can be audited,
replicated, and monitored, whereas steerable client-side reputation is a diffuse property with no
component to inspect. Concentrating risk in something observable is generally better than spreading it
across something that is not.

Diversity constraints are included because the realistic large-scale passive adversary is a network
operator or exchange point, not an omniscient global observer. A path whose positions share a network
provides much less protection than its position count suggests, and Version 1 does not consider this at
all. This is a substantial improvement that is largely independent of the weighting question.

Longer first-position pinning follows from the exposure arithmetic. Each rotation is an opportunity to
select an adversary-controlled node; frequent rotation means many opportunities, and over a long period
the probability of eventually selecting one approaches certainty. Pinning trades a larger exposure to
one node against a much smaller probability of ever selecting a hostile one, and for a position that
observes the client's address, that trade is clearly favourable.

The decision to surface rather than silently relax unsatisfiable diversity constraints follows the
project's honesty principle. At current network size the constraints may not be satisfiable, and the
correct response is to tell the user their protection is reduced — not to quietly select a path that
does not meet the stated property.

---

## Consequences

### Benefits

- Selection ceases to be steerable: degrading honest nodes does not change published weights.
- Selection ceases to fingerprint, since all clients use identical weights.
- Sybil influence requires proportionate capacity rather than proportionate identity count, restoring
  the economic barrier.
- The network-position adversary is addressed for the first time, through diversity constraints.
- Traffic allocation matches capacity, improving network performance.
- Honest nodes are no longer excluded by transient failure, removing an operator-facing reliability
  problem.
- First-position exposure accumulates more slowly.

### Tradeoffs

- Requires capacity measurement infrastructure and an operational role to run it.
- Measurement becomes a trusted component with its own attack surface.
- Clients lose the ability to avoid nodes that are problematic specifically for them.
- Diversity constraints reduce the effective candidate pool, which at current size may be severe.
- Longer first-position pinning means a single node observes more of one client's activity.

### Risks

- **Capacity measurement may be gamed** by nodes behaving differently toward measurers, which is a
  known difficulty in comparable systems and has no complete solution.
- **The measurement role may not be staffed**, leaving the system without weights and forcing a fallback
  whose properties must be defined in advance rather than improvised.
- **Diversity constraints may be unsatisfiable** at current network size, making the honest-disclosure
  path the common case rather than the exception.
- **Longer pinning concentrates exposure**, and the correct duration has not been determined.
- **Loss of client-specific avoidance may degrade usability** where a node is unreachable for a subset
  of clients.

---

## Security Impact

Closes the steering attack, by which an adversary currently directs clients onto their own nodes at low
cost using a campaign indistinguishable from network trouble.

Closes the selection fingerprint, by which a client is currently recognisable across address changes
through its path-choice distribution.

Restores the economic barrier to Sybil attacks, making selection share cost capacity share.

Addresses the network-position adversary for the first time.

Leaves intact: an adversary who genuinely supplies large capacity; manipulation of the measurement
system; and the dependence on ADR-009 for a trustworthy list — weights are only as good as their
source.

## Performance Impact

Network-wide performance improves, since traffic allocation follows capacity rather than being uniform
across heterogeneous nodes.

Individual clients may see worse performance in specific cases, having lost the ability to avoid nodes
that are slow for them particularly.

Diversity constraints may lengthen path construction where the constraint solver must reject candidates.

Measurement imposes ongoing network cost.

## Implementation Impact

Affects selection weighting, node eligibility, exclusion policy, first-position management, and node
list content.

Requires new capabilities: capacity measurement and publication; constraint-satisfying selection;
sampled first-position management; and a defined behaviour when constraints cannot be satisfied.

Renders obsolete client-side reputation weighting, the decay and reinstatement process, and short
first-position pinning.

## Migration Impact

Not wire-breaking. Selection is a client-side policy over the node list, so it can change without
affecting the protocol.

It does require node list content changes — capacity, network, and operator attributes — and therefore
depends on ADR-009's list format. It can be introduced before or after the wire-breaking changes,
which makes it a useful early candidate.

---

## Related Findings

**Resolves:**
- `ZP-C-61` — client-computed reputation driving selection, with its steerability, fingerprinting,
  absent capacity weighting, and ineffective Sybil deterrence.

**Substantially addresses:**
- `ZP-M-62` — the incentive layer's Sybil-friendly reward structure, in that capacity weighting is the
  mechanism making identity creation costly; the incentive design itself is separate.
- `ZP-C-44` — Sybil influence over the network view, by removing identity count as the basis of
  selection share.

**Constrains but does not resolve:**
- `ZP-C-42`, `ZP-C-43` — directory trust, on which weights depend entirely.
- `ZP-M-86` — operator concentration, which bounds what diversity constraints can achieve and may make
  them unsatisfiable.
- `ZP-H-32` — timing resistance, which depends on path composition as well as on delay.

## Related ADRs

- **Depends on:** ADR-009 (weights and attributes come from the verified node list).
- **Depended on by:** ADR-011 (hidden-service circuit selection uses the same mechanism), ADR-004
  (congestion is handled through selection rather than through delay shedding).
- **Related:** ADR-002 (the honest-disclosure path where constraints cannot be met).

## Future Work

- Design the capacity measurement system, including resistance to nodes behaving differently toward
  measurers, and identify who operates it.
- Determine diversity constraint parameters and the fallback behaviour when they cannot be satisfied.
- Determine first-position pinning duration and sampled set size.
- Define behaviour when capacity measurements are unavailable or stale, so the fallback is designed
  rather than improvised.
- Evaluate whether a client's particular view of the node list is itself identifying, which interacts
  with ADR-009's scaling work.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
