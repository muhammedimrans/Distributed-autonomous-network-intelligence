# ADR-001: Unified Wire Image

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Zero Protocol Version 1 offers four privacy levels that differ from one another in ways an observer
can see: the transport framing differs, the cover-traffic emission rate differs, the number of hops
differs, and the presence of loop traffic differs. Each of these differences is directly observable on
the network link between the client and its first hop.

The consequence is that the user population is divided into four groups before any other analysis
occurs. An adversary watching a link does not begin by asking "who is this user among all Zero
Protocol users" — they begin by asking "which of four configurations is this," and only then face the
remaining ambiguity.

This matters more than it might appear, because the division is not even. The levels intended for the
highest-risk users are the least-used, so their groups are the smallest. The mechanism that is
supposed to provide the strongest protection instead isolates the people relying on it. A user who
selects the most protective configuration has, by that act, made themselves more identifiable than a
user who selected the least protective one.

A decision is needed on whether user-selectable protection levels may differ in ways visible on the
wire, and if not, what may vary instead.

### Requirements

- **R1.** An observer on the link between a client and its first hop must not be able to determine
  which protection level the client has selected.
- **R2.** The system must still offer a meaningful choice between latency and protection, because a
  single fixed operating point cannot serve both a user avoiding local network surveillance and a user
  facing a network-wide adversary.
- **R3.** The number of distinguishable configurations must be minimised, and where a distinction is
  unavoidable, the boundary must be as far from the user as possible.
- **R4.** The resulting design must be maintainable by a very small team; a solution that doubles the
  protocol surface fails this requirement regardless of its other merits.
- **R5.** Any residual distinguishability must be documented explicitly rather than claimed away.

### Threat Model

This decision principally concerns:

- **The link observer** — an ISP, local network operator, hosting provider, or autonomous system that
  sees traffic on one link. This is the adversary the decision is designed to defeat, and the one most
  users actually face.
- **The relay-level observer** — a node inside the path that sees traffic it processes. Some
  distinguishability at this vantage is harder to remove.
- **The end-to-end correlator** — an adversary observing both the client's link and the exit's link.

It does **not** address adversaries who compromise the client endpoint, nor does it address the
question of whether the protection levels themselves provide their claimed properties, which is
ADR-002 and ADR-013.

### Constraints

- **Latency cannot be hidden from an end-to-end adversary.** Mixing is delay, and delay is observable
  by anyone watching both ends. No design eliminates this; the question is only who else can see it.
- **Constant-rate padding and variable throughput are fundamentally in tension.** A sending rate high
  enough for video is untenable on metered connections; a rate low enough for metered connections
  cannot carry video. This constraint shapes the solution and cannot be engineered away.
- **The project has one maintainer and an existing codebase already assessed as too large to review
  comfortably.** Solutions that multiply the protocol surface carry a security cost through reduced
  reviewability that must be counted against their benefits.
- **The network is currently very small.** Anonymity-set arguments that assume a large population do
  not apply yet, but the design must not foreclose them.

---

## Alternatives Considered

### Alternative A — Retain per-level wire images

Each protection level continues to use the transport, hop count, and cover schedule best suited to its
purpose. The fast level is genuinely fast because it carries no padding overhead; the strong level
carries full padding.

**Advantages.** Each level is optimised for its own use case without compromise. The fast level costs
users nothing they do not need — no padding bandwidth, no added hops, no latency. Users on metered or
mobile connections can use the system at all, which a universal padding requirement might prevent.
Implementation is straightforward because each level's behaviour is independent, and a change to one
level cannot break another. It is also the status quo, so it carries no migration cost.

**Disadvantages.** It produces one anonymity set per configuration, and the sets are unequal in size.
Effective anonymity for a user is bounded by the size of their configuration's population, not the
network's population. With four configurations and a realistic usage distribution, a user of the most
protective level may have an effective anonymity set an order of magnitude smaller than the network.
The levels also compete for users, and the fast levels win, so the population continually drains from
the configuration that most needs population. Users of the fast levels provide no cover for users of
the slow ones despite being on the same network.

### Alternative B — Two protocol modes

The system is split into two explicitly separate products: a low-latency tunnel making no anonymity
claim, and a message-oriented mixnet making a full anonymity claim, each with its own protocol.

**Advantages.** Claims become honest by construction: each mode is designed for what it actually
provides, and neither is tempted to borrow the other's language. Each mode can be optimised without
compromising the other — the tunnel can be genuinely fast, the mixnet genuinely mixing, with no design
forced to serve both. It resolves the architectural tension identified in the audit directly rather
than papering over it. It reduces four configurations to two, which is a real improvement over the
status quo.

**Disadvantages.** It still partitions, into two sets rather than four, so it does not satisfy R1 or
R3 — it only improves them. It creates two protocols to maintain, fuzz, formally model, defend against
denial of service, and audit, which directly violates R4 and, for a single-maintainer project, likely
costs more security through reduced reviewability than the cleaner separation gains. The mode names
are also mechanism names, which a non-specialist user cannot evaluate, so the choice that determines
their protection is presented in terms they cannot assess.

### Alternative C — Single wire image with variation confined to encrypted state and local policy

All levels share one transport, one packet geometry, one handshake, and one sending schedule. What
varies between levels is carried inside the encrypted portion of the packet, or is a purely local
policy that never appears on the network.

**Advantages.** Satisfies R1 at the link vantage: an observer on the access link cannot distinguish
protection levels because there is nothing to distinguish. Satisfies R4 with one datapath to build,
test, and review. Users of the fast level contribute cover for users of the slow level rather than
draining the population, inverting the cannibalisation dynamic. The anonymity set at the access link
becomes the whole population.

**Disadvantages.** The fast levels inherit the cost of the shared geometry and sending schedule; they
are slower and more bandwidth-hungry than they would otherwise be, which is a genuine cost on metered
and mobile connections. It does not eliminate distinguishability entirely — a relay that processes
many packets from one circuit can still statistically infer the delay class in use. It requires the
sender-controlled delay mechanism (ADR-004) as a prerequisite, so it cannot be adopted in isolation.

---

## Decision

Zero Protocol Version 2 presents a **single wire image**. All protection levels share the same
transport framing, packet geometry, handshake, sending schedule, circuit pool behaviour, keepalive
cadence, and discovery traffic pattern.

Variation between protection levels is confined to four channels, in descending order of exposure:

1. **A delay parameter carried inside the encrypted routing information**, invisible to link observers
   and only weakly recoverable by a relay inside the path.
2. **What occurs after the first hop**, visible only to the first hop — which, at the level where this
   varies, is already inside the user's trusted set.
3. **Whether egress to the public internet is permitted**, visible only to exit-tier nodes, and only
   by absence.
4. **Purely local policy** that never appears on the network at all.

Anything not on that list is invariant across levels. The invariant set explicitly includes leak
prevention and stream isolation, which are correctness requirements rather than protection options and
are therefore applied at maximum strength at every level.

---

## Why This Decision Was Chosen

The audit's original recommendation was Alternative B, and this ADR departs from it deliberately.

The reasoning that produced B was that observable per-level differences partition the anonymity set.
That reasoning is correct. The conclusion drawn from it — that there should be fewer user-facing
options — does not follow, because it conflates two separable things: what the user selects, and what
the network reveals. A label partitions nothing. Only the wire image partitions. Once that distinction
is made, the question becomes how much variation can be moved off the wire, and the answer turns out
to be almost all of it.

Alternative B also fails its own principle. If partitioning disqualifies four configurations, it
disqualifies two; B improves the problem without solving it, while paying a large maintainability cost
that A does not pay. For a project whose existing codebase is already too large to review, a second
protocol is a security cost, not merely an engineering one. The audit under-weighted this.

Against Alternative A, the decisive argument is the population dynamic rather than the partition
itself. Under A, the levels compete, the fast ones win, and the protective configuration is
continually drained of exactly the traffic that gives it meaning. Under C, that dynamic inverts: every
user of the fast level is generating traffic indistinguishable, at the access link, from a user of the
strongest level. A's optimisation advantage is real and is the strongest argument in its favour, but
it optimises each level in isolation while the property being optimised — anonymity — is collective.
A level that is individually efficient and collectively self-defeating is not a good trade.

The reason C is available at all is the constraint that latency cannot be hidden end-to-end. Because
that is true regardless of design, the goal is not to eliminate partitioning but to relocate it.
Sender-controlled delay (ADR-004) moves the latency choice from the network into the encrypted packet,
so the only parties who can observe it are a relay inside the path — statistically, over many packets —
and an end-to-end correlator who, by construction, is the adversary the delay exists to defeat. This
is the observation that makes a single wire image compatible with a genuine latency choice, and it is
why C dominates rather than merely competes.

The costs of C are accepted knowingly. The fast levels become slower and heavier, and on metered
connections this is a real burden. This is the price of the access-link unification, and it is
mitigated but not eliminated by the shared rate ladder described in ADR-013.

---

## Consequences

### Benefits

- The anonymity set at the access link — the link most users' realistic adversary observes — becomes
  the entire user population rather than a fraction of it.
- Users of the least protective level contribute cover traffic for users of the most protective level,
  reversing the population dynamic that previously made protection self-defeating.
- One datapath to implement, fuzz, formally model, and audit. The maintainability gain is also a
  security gain, because a reviewable system is one whose defects are found.
- Adding or adjusting a protection level in future no longer requires a protocol change, because
  levels are policy over a fixed protocol.
- Users of the fast level are indistinguishable from users of the strong level to their own network
  operator, which is precisely the adversary the fast level exists to defeat.

### Tradeoffs

- The fast levels inherit the full packet geometry and sending schedule and are consequently slower
  and more bandwidth-hungry than a purpose-built tunnel. On broadband this is unnoticeable; on metered
  mobile connections it is significant and constrains how low the sending rate can be set.
- Per-level optimisation is foreclosed. A future case for a level that genuinely needs different
  geometry would require superseding this ADR.
- The design depends on ADR-004; it cannot be adopted independently.

### Risks

- **Residual relay-visible partition.** A relay processing many packets from a single circuit can
  infer the delay class statistically. This is bounded by limiting the number of delay classes and by
  circuit rotation, but it is not eliminated, and its practical exploitability has not been measured.
- **Rate-ladder tuning is unvalidated.** The mechanism reconciling constant-rate emission with variable
  throughput is a design assumption that has not been evaluated against real traffic. If the rung
  structure is poorly chosen, it becomes a fingerprint in its own right.
- **Invariance discipline may erode.** The value of this decision depends entirely on the invariant set
  remaining invariant. Every future feature that varies by level is a partial reversal, and such
  changes are individually easy to justify. This requires ongoing enforcement, ideally mechanical.
- **Unification may be incomplete in ways not yet identified.** Discovery traffic patterns, circuit
  pool sizing, and error behaviour are all candidate leaks that have not been exhaustively enumerated.

---

## Security Impact

Defeats level-classification by a link observer, which is currently available at negligible cost and
yields a substantial reduction in the search space before any other analysis. Removes the perverse
property that selecting stronger protection makes a user more identifiable.

Does **not** defeat: an end-to-end correlator, who observes latency directly; a relay inside the path,
who retains a weak statistical signal; or an adversary who identifies Zero Protocol traffic as such —
that is the transport question, addressed in ADR-008.

Makes sayable the claim that protection level is not observable on the access link. Does not by itself
make any claim about whether the protection levels deliver their intended properties.

## Performance Impact

The fast levels lose performance: they inherit the shared geometry's per-packet overhead and the
shared sending schedule's bandwidth floor. Direction is unambiguously negative for those levels;
magnitude depends on the rate ladder's lowest rung and is a tuning question for ADR-013.

The protective levels are unaffected or slightly improved, since they were already carrying these
costs and now share them across a larger population.

Relays see more uniform traffic, which simplifies capacity planning and removes level-dependent
processing paths.

Mobile clients bear the greatest cost and are the binding constraint on how low the sending rate can
be set.

## Implementation Impact

Affects the transport selection logic, the packet construction path, the cover-traffic scheduler, the
circuit pool manager, and the discovery client — each of which must become level-independent.

Requires a new capability: an enforced invariant set, ideally checkable mechanically, so that
level-dependent behaviour cannot be reintroduced accidentally. The audit demonstrated that a large
test suite does not catch invariant violations unless the invariant is stated as an assertion.

Renders obsolete the per-level transport selection and the per-level cover-rate configuration.

## Migration Impact

Breaking. The wire image changes for every level, so a partially-migrated network contains clients
that cannot interoperate. It also cannot be staged level-by-level, because staging would itself create
the distinguishable configurations the decision exists to remove — a partially-migrated network is a
partitioned network.

This argues for bundling with other breaking changes into a single coordinated transition, which is
the subject of ADR-015.

---

## Related Findings

**Resolves:**
- `ZP-H-11` — hidden-service circuit identification, a wire-visible partition by construction.
- `ZP-H-29` — fixed-clock cover emission, whose rate differs per level and is therefore a level
  identifier.
- `ZP-M-75` — keepalive periodicity, a second level-correlated timing signal.

**Substantially addresses:**
- `ZP-C-22` — the negotiated post-quantum capability creates a capable/incapable partition; a single
  mandatory format removes it.
- `ZP-C-36`, `ZP-M-39`, `ZP-M-41` — per-level transport variation, removed by a single transport.
- `ZP-H-30` — the default level's absent client cover is a level-distinguishing property.

**Constrains but does not resolve:**
- `ZP-C-01` — packet size varying by hop is a distinguishability problem this decision depends on
  being fixed; resolved in ADR-003.
- `ZP-M-72` — padding overhead, which this decision extends to more users and therefore makes more
  pressing.
- `ZP-M-86` — network size bounds the value of any anonymity-set argument, including this one.

## Related ADRs

- **Depends on:** ADR-004 (sender-controlled delay is the enabling mechanism), ADR-003 (uniform
  geometry is a precondition).
- **Depended on by:** ADR-002 (the level architecture is expressed over this wire image), ADR-008
  (single transport), ADR-013 (single sending schedule).
- **Related:** ADR-015 (the migration cannot be staged per level).

## Future Work

- Enumerate the invariant set exhaustively and define a mechanical check for it. The current list is
  believed complete but has not been derived systematically.
- Measure the residual relay-visible delay-class signal to determine whether two classes is the right
  number, or whether one is required.
- Determine whether discovery and directory-fetch traffic can be fully unified, or whether it
  constitutes a separate observable pattern.
- Revisit if a future use case genuinely requires per-level geometry; this would require superseding
  this ADR rather than amending it.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Departs from the audit's two-mode recommendation; rationale recorded in "Why This Decision Was Chosen". |
