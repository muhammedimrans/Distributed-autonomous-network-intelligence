# ADR-014: Exit Policy

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

The exit is where traffic leaves the network for the public internet. It is the position that sees
destinations, the position whose operator bears legal and reputational exposure for what users do, and
the position at which a user's separate activities can be recombined into a profile.

Version 1 has four problems here.

The policy governing what traffic may leave is enforced on one path and not on another. The proxy path
applies the full policy; the primary datapath applies only part of it, omitting the port-based rules
that block the traffic most likely to generate complaints. Operators believe restrictions are in force
that are not. This is an operator-facing problem before it is a user-facing one: abuse complaints are
the most common reason exit operators withdraw, and an operator who withdraws because of a policy they
were told was enforced is a compounding loss.

The root cause is duplication. The policy is implemented separately per path, so the paths diverged.

The table tracking outbound flows has a single global capacity limit with no per-user allocation, so
one user can consume the whole table and make the exit unusable for everyone.

Source ports for outbound connections may be allocated in a way that groups a user's flows together,
which would let an observer at the exit's uplink associate a user's separate destinations.

Most significantly, there is no stream isolation. All of a user's traffic shares a small pool of paths,
so the exit sees every destination a user contacts, linked. Financial, medical, professional, and
political activity arrive from one exit attributable to one path set within one rotation interval. For
an ordinary user this is arguably a larger practical privacy loss than any cryptographic weakness in
the system, because it does not require an adversary with special capabilities — the exit operator sees
it by default.

### Requirements

- **R1.** Egress policy must be enforced identically on every path traffic can take.
- **R2.** No user may exhaust exit resources to the detriment of others.
- **R3.** A user's separate activities must not be linkable at the exit.
- **R4.** Exit-side flow attributes must not group a user's flows.
- **R5.** Operator exposure must be treated as a first-class requirement, not a side consideration.
- **R6.** Name resolution must not create a cross-activity correlation channel.

### Threat Model

- **The exit operator or anyone with access to the exit**, who under the current design observes a
  user's complete activity profile. This is the primary adversary here and requires no special
  capability.
- **The exit-uplink observer**, who sees outbound flows and may group them by allocation pattern.
- **The resource attacker**, who exhausts the flow table.
- **The abuse complainant** — not an adversary but a source of operator loss, and therefore a threat to
  the network's existence.

### Constraints

- **Stream isolation costs paths.** Isolating activity requires more circuits, each with construction
  latency and resource cost.
- **Operator willingness is the binding constraint on exit capacity.** Exits are the scarcest and most
  exposed role; anything that increases operator risk reduces the number of exits.
- **The exit necessarily sees destinations.** No design removes this; only the linkage between them is
  addressable.
- **Isolation granularity trades privacy against cost**, and the correct granularity is not obvious.

---

## Alternatives Considered

### Alternative A — Correct the policy on each path independently

Apply the full policy on the primary datapath as well as the proxy path, keeping the implementations
separate.

**Advantages.** The smallest change, immediately closing the operator-facing gap. It keeps each path's
enforcement adapted to its own context, which allows path-specific handling where the paths genuinely
differ. No restructuring, so no risk of a refactor introducing new defects.

**Disadvantages.** It fixes the instance and not the cause. Duplication is why the paths diverged, and
retaining duplication guarantees they will diverge again — the next path added, or the next policy
rule, reopens the gap. It also addresses only one of the four problems, leaving isolation, resource
allocation, and flow grouping untouched.

### Alternative B — Single enforcement point plus isolation and resource allocation

Route every egress through one enforcement point that all paths must traverse. Add per-user resource
allocation, randomised flow attributes, and stream isolation by destination context.

**Advantages.** Structurally prevents divergence: there is one implementation, so paths cannot differ,
and adding a path does not add a policy implementation. Addresses all four problems coherently rather
than separately. Stream isolation removes the exit's default view of a user's complete profile, which
is the largest practical privacy improvement available at this position. Per-user allocation removes
the exhaustion vector. It also directly reduces operator exposure, which supports the network's
capacity to exist.

**Disadvantages.** More work than A, and a chokepoint that every path traverses is also a single point
of failure and a potential bottleneck. Stream isolation multiplies circuit count with corresponding
latency and resource costs, and choosing the isolation granularity is a genuine design problem with no
obvious answer.

### Alternative C — Remove public-internet egress entirely

The network carries no traffic to the public internet. All services are internal.

**Advantages.** Eliminates the exit adversary, the operator legal exposure, the abuse complaint
problem, and the flow-table and isolation problems simultaneously — every issue in this ADR disappears
because the position that creates them no longer exists. It removes the hardest operator recruitment
problem, since internal relays carry far less risk than exits. It is the strongest possible answer to
R5.

**Disadvantages.** Without public-internet access the system is not usable for what most users want,
and the population collapses — which is itself an anonymity failure. Its value would depend entirely on
an internal service ecosystem that does not currently exist. It abandons the mass-market use case and
with it the population that provides cover for everyone.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B**: a single egress enforcement point, per-user resource
allocation, randomised flow attributes, and stream isolation.

**Alternative C is adopted as an option available to users at the most protective level** (ADR-002),
where it is a deliberate user choice rather than a network-wide constraint.

Specific decisions:

- **One egress enforcement point.** Every path capable of sending traffic to the public internet
  traverses the same check. Adding a path does not add a policy implementation.
- **Per-user resource allocation** on the flow table, with fair-share reclamation under pressure, so
  that one user cannot deny the exit to others.
- **Flow attributes are randomised** across the full available range from a shared pool, so that an
  exit-uplink observer cannot group a user's flows by allocation pattern.
- **Stream isolation by destination context**, so that separate activities do not share a path within
  a rotation interval.
- **Name resolution occurs at the exit**, not at the client, and resolution state is not shared across
  isolation contexts.
- **Operator exposure is a first-class requirement.** Policy defaults are set to minimise complaint
  volume, and the policy is enforced where operators are told it is enforced.

---

## Why This Decision Was Chosen

The choice between A and B is a choice between fixing an instance and fixing a cause, and the evidence
for the cause is already in hand: the paths diverged because the policy was implemented twice, and
nothing about A prevents the next divergence. A single chokepoint makes the failure structurally
impossible rather than merely currently absent, which for a property operators are relying on is the
right standard.

B's chokepoint concern is real but manageable, and the trade favours the chokepoint. A single
enforcement point is a bottleneck and a failure point, but it is also a single place to audit, test,
and reason about. For a security-relevant check, concentrating it where it can be verified is generally
better than distributing it where it must be verified repeatedly and may drift.

Alternative C deserves serious treatment because its argument is strong and because the decision
adopts part of it. C is right that the exit is the source of most of this ADR's problems, and right
that removing it would solve them completely. It is also right that operator exposure at the exit is
the network's hardest recruitment problem, and that reducing it is valuable.

C was rejected as a network-wide choice because of the population argument that recurs throughout
Version 2. A network without public-internet access serves almost no one today, so its population
collapses, and a small population is an anonymity failure regardless of how good the protocol is. The
users who would remain are precisely those with the highest exposure, concentrated and identifiable.
C's protections are real but they are protections for a network that would have too few users to
protect anyone.

Adopting C as a per-user option at the most protective level captures its benefit without its cost. A
user who chooses it removes the exit adversary from their own threat model entirely, which is a genuine
and substantial improvement, while the network as a whole retains the population that makes anonymity
possible. This is the same reasoning as ADR-002's level structure: the strongest protection is a
restriction the user opts into, not a constraint imposed on everyone.

Stream isolation is the most consequential element and is easy to under-weight because it is not a
cryptographic property. Without it, the exit sees a user's complete activity profile by default,
requiring no attack and no special capability — the operator simply observes it. Every other protection
in the system is directed at adversaries who must do something to gain information; this one gains it
by doing nothing. For a typical user, correcting this is worth more than any single cryptographic
improvement in Version 2, and it is notable that it was absent entirely rather than weak.

Resolving names at the exit rather than the client follows the same reasoning. Client-side resolution
with shared state creates a correlation channel across isolation contexts, which would undo isolation
through a side channel — and resolution requests are among the most revealing traffic a user generates.

Treating operator exposure as a first-class requirement is a decision about what the design is
optimising. Exits are the scarcest role and the one with real personal risk attached. A design that
increases that risk reduces exit count, which reduces capacity and diversity for everyone. The network's
existence depends on people willing to run exits, and telling them a policy is enforced when it is not
is a direct breach of that relationship.

---

## Consequences

### Benefits

- Policy divergence between paths becomes structurally impossible rather than currently absent.
- Operators receive the protection they are told they have, removing a direct cause of operator loss.
- No user can deny the exit to others through resource exhaustion.
- A user's separate activities cease to be linkable at the exit — the largest practical privacy
  improvement available at this position, and one that addresses an adversary requiring no capability.
- Flow attributes cease to group a user's traffic for an uplink observer.
- Name resolution stops being a cross-context correlation channel.
- Users at the most protective level can remove the exit adversary entirely.

### Tradeoffs

- Stream isolation multiplies circuit count, with corresponding construction latency and resource cost
  at clients and relays.
- The single enforcement point is a bottleneck and a failure point.
- Isolation granularity is a genuine design problem: too coarse provides little, too fine is expensive
  and may itself be identifying.
- Exit-side name resolution moves work to the scarcest role.

### Risks

- **Isolation granularity is unset**, and the correct choice is not obvious. Too coarse fails to
  protect; too fine is costly and the isolation pattern may itself carry information.
- **Circuit multiplication may be prohibitive** at current network size, where the node pool may not
  support many concurrent isolated paths with adequate diversity under ADR-010's constraints.
- **The enforcement point's failure modes** must be defined: what happens when it is unavailable, and
  whether it fails open or closed. Failing open would silently reproduce the current defect.
- **Operator exposure is reduced but not eliminated**, and no policy makes exit operation risk-free.
- **The most protective level's value depends on an ecosystem that does not exist**, so C's benefit is
  currently theoretical.

---

## Security Impact

Closes the exit's default view of a user's complete activity profile. This is the most significant
practical privacy improvement in Version 2 for ordinary users, because it addresses an adversary who
requires no capability and no attack.

Closes flow grouping by an exit-uplink observer, and the cross-context correlation channel through
shared resolution state.

Closes exit resource exhaustion as a denial-of-service vector.

Ensures that policy claims made to operators are true, which is a security property of the operator
relationship even though it is not a protocol property.

Leaves intact: the exit's necessary knowledge of destinations, which no design removes; and the exit's
ability to observe traffic within a single isolation context.

## Performance Impact

Circuit count multiplies with isolation, increasing construction latency for new destination contexts
and resource usage at clients and relays.

The single enforcement point adds a per-flow check, which is small but universal.

Exit-side resolution adds work at the exit and may improve or worsen resolution latency depending on
placement.

Per-user allocation may reduce peak throughput for heavy users under contention, which is the intended
behaviour.

## Implementation Impact

Affects egress checking, flow table management, flow attribute allocation, circuit management, and name
resolution placement.

Requires new capabilities: a unified enforcement point all paths traverse; per-user resource
allocation with fair-share reclamation; destination-context isolation with a context-to-path mapping;
and exit-side resolution with per-context state.

Renders obsolete duplicated policy implementations, the global-only flow limit, and client-side shared
resolution caching.

## Migration Impact

Not wire-breaking. These are client-side path management and exit-side policy changes over the existing
protocol.

Stream isolation is user-visible through increased connection setup latency for new destinations.
Exit-side resolution changes which party observes resolution requests, which is user-visible in
behaviour if not in interface.

These changes can be deployed independently of the wire-breaking work, making them good early
candidates.

---

## Related Findings

**Resolves:**
- `ZP-H-64` — policy enforced on one path and not another; the operator-facing finding.
- `ZP-H-65` — global flow table exhaustion by a single user.
- `ZP-M-66` — flow attribute allocation potentially grouping a user's flows.
- `ZP-C-67` — absent stream isolation; the most consequential finding at this position.
- `ZP-M-52` — resolution design leaking to providers and correlating across contexts.

**Substantially addresses:**
- `ZP-L-74` — local proxy authentication, whose credential mechanism is reused as the isolation key.

**Constrains but does not resolve:**
- `ZP-M-86` — operator concentration, which this decision supports by reducing exposure but cannot
  solve.
- `ZP-C-61` — path selection, which isolation depends on for adequate diversity across many concurrent
  paths.

## Related ADRs

- **Depends on:** ADR-010 (isolation requires many paths satisfying diversity constraints), ADR-002
  (the most protective level's egress prohibition).
- **Depended on by:** ADR-002 (the level structure's strongest tier is defined by this decision's
  option).
- **Related:** ADR-006 (the exit generates return traffic and must be supplied accordingly).

## Future Work

- Determine isolation granularity, balancing protection against circuit cost and considering whether
  the isolation pattern itself carries information.
- Determine whether current network size supports the required concurrent path count under ADR-010's
  diversity constraints, and what to do if it does not.
- Define the enforcement point's failure behaviour, which must fail closed.
- Assess whether exit-side resolution should use a diverse provider set selected per context.
- Revisit the most protective level's practical value as the internal service ecosystem develops.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Network-wide egress removal considered and adopted only as a per-user option. |
