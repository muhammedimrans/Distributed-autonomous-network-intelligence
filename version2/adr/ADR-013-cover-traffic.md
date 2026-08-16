# ADR-013: Cover Traffic

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Cover traffic is the system's principal defence against an adversary who observes both ends of a
connection and correlates them. Encryption hides content; onion routing hides routing; mixing delays
hide instantaneous timing. None of these hides the *pattern* of a user's activity — when they are
active, how much they send, how their volume varies. Cover traffic exists to make that pattern
uninformative.

Version 1's implementation does not achieve this, for reasons that compound.

The most consequential is that cover traffic appears to be added to real traffic rather than to
substitute for it. If a constant stream is generated and real traffic is sent in addition, then total
volume is the real volume plus a known constant, and an observer recovers the real pattern by
subtraction. Padding of this kind hides only complete silence — it establishes that the user is
connected, not what they are doing. The system's own security analysis proves the silence property and
does not address the pattern property, which is the one that matters against correlation.

Cover packets are also emitted on a fixed schedule. A perfectly periodic signal is among the most
detectable things in network measurement: autocorrelation over a short capture identifies it regardless
of what the packets contain. The period differs between protection levels, so it identifies the level
as well.

At the default protection level there is no client-generated cover at all. Nodes emit cover among
themselves, but the link from the client — the link a user's own network operator observes, and the
one whose pattern correlates with the user's activity — carries only real traffic.

Cover packets terminate at the exit rather than returning to the sender. This forgoes two properties:
the sender cannot detect that cover is being dropped, which would indicate an active attack; and if
cover is distinguishable from real traffic at any hop, a node can discard it and restore the
correlation signal at no cost.

Beneath all of this sits a constraint that shapes any solution: constant-rate emission and variable
throughput are incompatible. A rate high enough for video is untenable on metered connections; a rate
low enough for metered connections cannot carry video.

### Requirements

- **R1.** Observed sending rate must be independent of real traffic rate.
- **R2.** Emission must not be periodic.
- **R3.** Client-generated cover must be present at every level claiming resistance to correlation.
- **R4.** Cover must be indistinguishable from real traffic at every hop.
- **R5.** The sender must be able to detect that its cover is being suppressed.
- **R6.** The mechanism must support throughput ranging over several orders of magnitude without the
  rate revealing the protection level.
- **R7.** Emission rate must not identify the protection level.

### Threat Model

- **The end-to-end correlator**, who observes the client link and the exit link and matches patterns.
  This is the adversary cover traffic exists to defeat.
- **The pattern observer** on the client link alone, who infers activity from volume even without the
  other end.
- **The cover-suppressing node**, which discards cover to restore the correlation signal.
- **The periodicity detector**, who identifies the protocol from its emission clock.

### Constraints

- **Constant rate and variable throughput are incompatible.** This is not a tuning problem and shapes
  the entire solution.
- **Cover traffic consumes real bandwidth**, borne by users and by relays, and is particularly costly
  on metered connections.
- **Cover is only effective if indistinguishable**, which depends on ADR-003's geometry.
- **Rate changes are observable**, so any mechanism permitting throughput variation must control how
  that variation appears.

---

## Alternatives Considered

### Alternative A — Constant background stream

Generate cover at a fixed rate independent of real traffic; send real traffic in addition.

**Advantages.** Simple to implement and reason about, with no interaction between the cover generator
and the real traffic path — the two are independent, which eliminates a class of coupling bug. It
genuinely hides whether a user is active at all, which is a real if limited property, and it does so
without constraining throughput: real traffic proceeds at whatever rate it needs. It is the status quo,
so it carries no migration cost.

**Disadvantages.** Total volume is real volume plus a constant, so the real pattern is recoverable by
subtraction, and R1 fails. It provides essentially no correlation resistance while consuming bandwidth
as though it did, which is the worst combination — cost without benefit. It also invites the claim that
the system has cover traffic, which is technically true and materially misleading.

### Alternative B — Scheduled emission with substitution

Emit on a schedule drawn from a memoryless distribution. Each emission opportunity carries a queued
real packet if one is available, and a dummy otherwise. Real traffic never causes an off-schedule
emission.

**Advantages.** Satisfies R1 structurally: observed rate equals the schedule rate regardless of real
traffic, so subtraction yields nothing. Satisfies R2 through the memoryless distribution, so there is
no clock to detect. Superposition of such flows retains the same distributional character, which makes
mix behaviour analytically tractable. It is the construction the literature specifies and its
properties are established.

**Disadvantages.** Throughput is capped by the schedule rate, which is the crux: a rate low enough to
be affordable cannot carry a large transfer, and a rate high enough for a large transfer is unaffordable
when idle. Latency increases, since a real packet waits for the next emission opportunity. It couples
the cover generator to the real traffic path, which is where implementation defects arise.

### Alternative C — Adaptive padding

Pad reactively according to observed traffic, inserting dummies to obscure gaps and bursts rather than
maintaining a fixed rate.

**Advantages.** Far cheaper than constant-rate emission, since padding is generated only when it
changes the observable pattern, making it viable on metered and mobile connections where B is not. It
is effective against traffic fingerprinting, which is a real and largely unaddressed threat. It imposes
no throughput cap and much less latency.

**Disadvantages.** Padding derived from real traffic is correlated with real traffic, so the observed
pattern remains a function of the true one — weaker against an end-to-end correlator than B, and R1 is
not satisfied. It is a defence against a different adversary: strong on fingerprinting, weak on
correlation. Adopting it in place of B would substitute a solution to one problem for a solution to
another.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B**, scheduled emission with substitution, as the
mechanism for correlation resistance, combined with **a shared discrete rate ladder** to reconcile
constant-rate emission with variable throughput.

Specific decisions:

- **Emission follows a schedule drawn from a memoryless distribution.** Real packets are queued and
  carried by the next emission opportunity; a dummy is emitted when the queue is empty. There are no
  off-schedule emissions.
- **The sender occupies one rung of a small discrete set of rates**, remaining for a minimum dwell time
  and moving between adjacent rungs on a rate-limited schedule. The observable becomes which rung is
  occupied rather than the traffic pattern within it.
- **The rung is determined by traffic volume, not by protection level.** A heavy user at the least
  protective level and a heavy user at the most protective level occupy the same rung and are
  indistinguishable. If the rung were level-dependent, the level would be recoverable from bandwidth,
  defeating ADR-001.
- **The rate ladder is identical across all protection levels**, as are dwell times and transition
  policy.
- **Client-generated cover is present at every level.**
- **Cover is indistinguishable from real traffic at every hop**, with dummy status visible only to the
  final recipient.
- **Cover returns to the sender at levels claiming correlation resistance**, so that suppression is
  detectable.
- **Adaptive padding is retained as a complementary mechanism against traffic fingerprinting**, not as
  a substitute for scheduled emission.

---

## Why This Decision Was Chosen

Alternative A's defect is not that it is weak but that its cost and its benefit are mismatched. It
consumes continuous bandwidth from every user and every relay, and in exchange hides only whether a
user is connected. Against the adversary cover traffic exists to defeat, subtraction of a known
constant recovers the pattern. Paying a large ongoing cost for a property that does not address the
threat is worse than paying nothing, and it is compounded by the claim it invites — the system says it
has cover traffic, which is true and which a reader will reasonably interpret as correlation
resistance.

B is the only one of the three that satisfies R1, and R1 is the property the mechanism exists to
provide. Once emission is scheduled and real traffic substitutes into scheduled slots rather than
adding to them, the observed rate carries no information about the real rate. This is structural: there
is no statistical technique that recovers what was never emitted.

B's throughput cap is the genuine problem, and the rate ladder is the answer rather than an evasion of
it. The incompatibility between constant rate and variable throughput cannot be resolved — one must
give. A ladder gives up perfect rate constancy in exchange for usability, but does so in a controlled
way: instead of a continuously varying rate that reveals the traffic pattern, the observable is a
coarse rung occupied for a minimum duration, with transitions rate-limited. The information available
to an observer drops from a detailed pattern to a slow, coarse signal.

The decision that the rung depends on traffic volume rather than protection level is the subtle part
and is essential. If protective levels used lower rungs — which would be natural, since they are
slower — then bandwidth would reveal the level, and ADR-001's unification would be defeated through a
side channel. Tying the rung to what the user is doing rather than to what protection they have chosen
keeps heavy users indistinguishable from one another regardless of level. Getting this backwards would
be an easy mistake with serious consequences.

Alternative C is not rejected but reclassified. Adaptive padding is a good defence against traffic
fingerprinting, which is a real threat the system does not address at all. It is a poor defence against
end-to-end correlation, because padding derived from real traffic remains correlated with it. Treating
C as an alternative to B would substitute a solution to one problem for a solution to another and leave
the correlation threat unaddressed. Both are needed, for different adversaries, and the clarity of that
separation is worth more than the apparent economy of choosing one.

Returning cover to the sender rather than terminating it at the exit provides a property that is easy to
overlook: without it, the sender cannot tell whether their cover is being delivered. A node that
discards cover restores the correlation signal at no cost and with no indication to anyone. Returned
cover makes suppression detectable, which converts a silent attack into an observable one — and it also
means intermediate nodes cannot distinguish cover from real traffic, since both traverse the full path.

---

## Consequences

### Benefits

- Observed sending rate becomes independent of real traffic rate, providing the correlation resistance
  the mechanism exists to deliver and which is currently absent.
- Emission ceases to be periodic, removing a signal detectable by autocorrelation regardless of packet
  content.
- Emission rate ceases to identify the protection level.
- Cover suppression becomes detectable rather than silent.
- Cover becomes indistinguishable from real traffic at every hop, so it cannot be selectively
  discarded.
- The rate ladder makes constant-rate emission compatible with a usable range of throughput.

### Tradeoffs

- Throughput is capped by the occupied rung, and rung transitions are deliberately slow, so the system
  responds to changing demand less promptly than an unconstrained one.
- Latency increases, since real packets wait for the next emission opportunity.
- Bandwidth cost is substantial and continuous, and is borne by users including those on metered
  connections.
- The cover generator couples to the real traffic path, creating an interaction where defects are
  likely.
- Rung transitions are themselves observable, providing a coarse residual signal.

### Risks

- **Rate ladder design is unvalidated.** Rung count, spacing, dwell times, and transition policy are all
  unset, and a poor choice produces either a new fingerprint or unusable throughput.
- **Bandwidth cost may be prohibitive on mobile**, potentially excluding a population whose
  participation matters for anonymity-set size — a cost that is self-defeating in the same way A's is.
- **Transition patterns may be identifying**, since the timing and direction of rung changes carry
  information the design does not currently bound.
- **Coupling the generator to the traffic path** is a likely source of subtle defects in which real
  traffic influences emission timing, silently undoing R1.
- **Returned cover doubles cover cost**, since each cover packet traverses the path twice.

---

## Security Impact

Provides correlation resistance, which is the system's flagship claim and is currently unsupported by
the implementation. This is the difference between the claim being true and being aspirational.

Removes emission periodicity as a protocol identifier and as a level identifier.

Makes cover suppression detectable, converting a silent active attack into an observable one.

Leaves intact: the residual signal from rung occupancy and transitions, which is coarse but nonzero;
traffic fingerprinting, which requires the complementary mechanism; and the fundamental dependence on
network size, since cover traffic enlarges a candidate set that must have candidates in it.

## Performance Impact

Latency increases from queueing for emission opportunities, in addition to the mixing delay of
ADR-004.

Throughput is capped by the occupied rung and responds slowly to demand changes.

Bandwidth consumption increases substantially and continuously, with the largest impact on metered and
mobile connections and on relay capacity.

Returned cover doubles cover-related network load.

## Implementation Impact

Affects the sending path, cover generation, queue management, and the rate ladder controller.

Requires new capabilities: memoryless schedule generation; substitution logic ensuring real traffic
never triggers off-schedule emission; rung management with dwell and transition limits; and returned
cover with a suppression detector.

Renders obsolete the fixed-interval generator, the additive cover model, and per-level cover rates.

## Migration Impact

Not wire-breaking in itself — the packets are the same shape — but it changes traffic behaviour
substantially and is user-visible through both bandwidth consumption and throughput characteristics.

It can in principle be deployed independently of the wire-breaking changes, though its benefit depends
on ADR-003's geometry making cover indistinguishable, so it should not precede it.

---

## Related Findings

**Resolves:**
- `ZP-C-28` — additive rather than substituting cover; the principal finding.
- `ZP-H-29` — fixed-clock emission and its level-identifying period.
- `ZP-H-30` — absent client cover at the default level.
- `ZP-H-31` — cover terminating at the exit, with no suppression detection.

**Substantially addresses:**
- `ZP-H-32` — correlation resistance, jointly with ADR-004's delay mechanism; neither alone suffices.
- `ZP-M-75` — keepalive periodicity, absorbed into the emission schedule.

**Constrains but does not resolve:**
- `ZP-H-34` — traffic fingerprinting, for which adaptive padding is retained as a complementary
  mechanism and which is not resolved here.
- `ZP-M-33` — path splitting, a separate fingerprinting-oriented mechanism.
- `ZP-M-72` — bandwidth overhead, which this decision increases.
- `ZP-M-86` — network size, which bounds what any cover mechanism can achieve.

## Related ADRs

- **Depends on:** ADR-003 (indistinguishable geometry), ADR-004 (sender timing control), ADR-001 (rate
  must not identify level).
- **Depended on by:** ADR-002 (levels claiming correlation resistance depend on this mechanism).
- **Related:** ADR-012 (mixing effectiveness assumes replay protection holds), ADR-008 (the schedule
  operates over the transport).

## Future Work

- Design the rate ladder: rung count, spacing, dwell times, and transition policy, validated against
  real traffic so that transitions do not become a fingerprint.
- Determine the lowest viable rung for mobile and metered connections, since exclusion of that
  population is self-defeating.
- Design the complementary adaptive padding mechanism for traffic fingerprinting, as a distinct
  mechanism with a distinct adversary.
- Quantify the residual signal from rung occupancy and transitions.
- Determine whether returned cover is affordable at all levels or only at the most protective ones.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
