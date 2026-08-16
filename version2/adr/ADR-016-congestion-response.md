# ADR-016: Congestion Response

**Status:** Accepted
**Date:** 2026-07-29
**Deciders:** Chief Protocol Architect
**Authority:** ARB-002 · Freeze criterion F-03
**Version:** 1.0

> **AMENDED — ADR-016-AM-01.** §Decision item 3 of this ADR is superseded by final ARB decision **E-02**.
> See [`ADR-016-AMENDMENT-01-congestion-separation.md`](ADR-016-AMENDMENT-01-congestion-separation.md). Historical content below is preserved unaltered; where the two
> differ, the amendment governs.

---

## Context

### Problem Statement

INV-ROUTE-02 forbids relays from retaining any predecessor-successor association. Conventional
congestion control depends on exactly that state: it identifies flows, tracks their rates, and signals
back along them. Removing the state removes the mechanism, and no replacement was specified.

The difficulty is not merely that a mechanism is absent. Any congestion mechanism modulates sending
behaviour in response to network conditions. INV-COVER-01 requires that observed emission be
independent of real traffic, and INV-COVER-02 requires that emission be non-periodic and memoryless.
A congestion response that adjusts a client's sending in response to congestion is adjusting sending in
response to traffic — the precise behaviour those invariants forbid.

A mechanism satisfying congestion control and violating the cover invariants would function correctly
and silently destroy the protocol's central privacy property. This is the risk the ARB recorded when it
declined to adopt a specific mechanism from review.

### Requirements

- **R1.** No relay may retain per-flow state (INV-ROUTE-02).
- **R2.** Observed client emission rate must remain independent of real traffic (INV-COVER-01).
- **R3.** Emission must remain memoryless and non-periodic (INV-COVER-02).
- **R4.** Congestion must not produce a wire-visible signal attributable to a flow.
- **R5.** Congestion response must not be an adversary-invokable path to reduced protection
  (Specification §7.8).
- **R6.** Relay memory must be bounded independently of offered load.

### Threat Model

- **A-DOS** — induces congestion to force circuit rebuilds, a route-capture technique.
- **A-NODE** — observes queue behaviour to infer flow identity or rate.
- **A-LINK** — observes emission changes correlated with congestion.

### Constraints

- Relays are stateless and cannot identify flows.
- Sender-specified per-hop delay (ADR-004) means a relay's queue occupancy is a function of arrival
  rate multiplied by requested delay, neither of which it controls.
- The emission rate ladder (ADR-021) is the only permitted mechanism for varying client rate.

---

## Alternatives Considered

### Alternative A — Per-flow congestion control with an exemption to statelessness

Grant relays narrowly scoped flow state for congestion purposes only.

**Advantages.** Uses proven mechanisms with well-understood behaviour. Precise: it slows exactly the
flows causing congestion. Bounded memory if the state is small.

**Disadvantages.** Any per-flow state is a linking oracle regardless of the purpose it was introduced
for — a relay that can identify a flow to slow it can identify it to track it. The exemption would
nullify INV-ROUTE-02 in substance while preserving it in wording, which is worse than removing it
honestly. Congestion signals attributable to a flow also violate R4 directly.

### Alternative B — Stateless queue management at relays, with no end-to-end signal

Relays manage a single queue without inspecting or distinguishing packets. Under pressure, packets are
discarded by a rule that consults no flow identifier. No congestion notification is generated. Clients
observe loss and respond only through the rate ladder's existing transition rules.

**Advantages.** Satisfies R1 by construction — the mechanism cannot inspect what it does not read.
Satisfies R4: there is no signal, so no signal can be attributed. Satisfies R6, since the queue is
bounded by configuration rather than by load. Client response is confined to the ladder, which is
already constrained by dwell times and transition limits, so R2 and R3 are preserved by a mechanism
already ratified.

**Disadvantages.** Imprecise: it penalises all traffic through a congested relay, not the traffic
responsible. Loss-based response is slower and coarser than an explicit signal. Discarded packets have
consumed upstream work.

### Alternative C — Admission control at circuit construction

Relays advertise capacity; clients avoid congested relays at selection time; no in-flight response.

**Advantages.** No wire signal and no per-flow state. Uses path selection, an existing mechanism.
Congestion is expressed where ADR-004 already directs it — through capacity advertisement affecting
future selection.

**Disadvantages.** Responds only at circuit-construction granularity, which is far too slow for
transient congestion. Worse, it makes congestion a selection input, and selection inputs are
steerable — an adversary who induces congestion at honest relays steers clients onto its own, which is
exactly the attack ADR-010 exists to prevent. Fails R5.

---

## Decision

Zero Protocol adopts **Alternative B**, with elements of C for sustained conditions.

1. **Relays apply stateless queue management.** Under pressure, packets are discarded by a rule that
   consults no flow identifier, no source, no destination, and no packet content beyond what routing
   already requires. The rule must be independent of any property that could distinguish one flow from
   another.
2. **Relays generate no congestion signal.** There is no notification, no mark, and no explicit
   feedback. Congestion is observable to a client only as loss.
3. **Client response is confined to the rate ladder.** A client experiencing loss may move down the
   ladder subject to the dwell time and transition limits of ADR-021. It has no other congestion
   response and MUST NOT alter emission outside those rules.
4. **Sustained congestion is expressed through capacity advertisement**, affecting future path
   selection through the directory (ADR-010), never through in-flight behaviour.
5. **A relay MUST NOT vary per-hop delay in response to load.** ADR-004 already forbids this; it is
   restated because congestion is the condition under which it would be tempting.

---

## Why This Decision Was Chosen

The decisive property of B is that its compliance is structural rather than behavioural. A queue rule
that does not read flow identifiers cannot leak flow information, cannot be tuned into leaking it, and
cannot drift into leaking it through a later optimisation. A reviewer establishes compliance by
confirming what the rule reads, not by reasoning about what it does.

A was rejected because an exemption to statelessness for congestion purposes is an exemption to
statelessness. The capability that lets a relay slow a flow is the capability that lets it track one,
and the architecture cannot grant the first without granting the second. Retaining INV-ROUTE-02's
wording while creating the capability it forbids would be worse than amending it, because it would
misrepresent the guarantee.

C was rejected on R5, and the reason generalises. Making congestion an input to selection creates a
mechanism by which an adversary who can degrade honest relays influences which relays clients choose.
ADR-010 removed client-observed reputation from selection for precisely this reason; reintroducing
congestion as a selection input at in-flight granularity would restore the same attack under a
different name. C survives only for *sustained* conditions expressed through advertised capacity, where
the timescale is long enough for directory-mediated measurement rather than client observation.

The cost is accepted knowingly. Loss-based response without signalling is coarse and slow, and B
penalises traffic that did not cause the congestion. The architecture judges imprecise congestion
response preferable to precise congestion response that leaks flow identity, because the protocol's
purpose is the property that would be leaked.

---

## Consequences

**Benefits.** Compliance with INV-ROUTE-02, INV-COVER-01, and INV-COVER-02 is structural. No new
wire-visible signal is introduced. Relay memory is bounded by configuration. No new adversary-invokable
degradation path is created.

**Tradeoffs.** Congestion response is imprecise and slower than signalled schemes. Throughput under
congestion will be worse than a conventional design. Discarded packets waste upstream work.

**Risks.** Behaviour under sustained heavy load is unvalidated. The interaction between loss, ladder
descent, and circuit rotation may produce oscillation; the dwell-time constraint mitigates but does not
eliminate this. Queue capacity is bounded by configuration and its correct value is not established
here.

---

## Impact

**Security.** Preserves the cover invariants under a condition that would otherwise defeat them.
Prevents congestion becoming a route-capture channel. Does not defend against an adversary with
sufficient bandwidth to congest a relay — that remains an availability matter (Security Model §13).

**Performance.** Worse under congestion than a conventional design. Neutral otherwise.

**Implementation.** Affects relay queue handling and the client's ladder controller. Requires that the
queue rule's inputs be enumerable and reviewable.

**Migration.** Not wire-breaking. No packet or transport change. May be deployed independently.

---

## Related

**Findings.** Resolves the gap recorded in Specification §17.2. Constrained by `ZP-C-28`, `ZP-H-03`,
`ZP-H-09`, `ZP-M-66`.
**ADRs.** Depends on ADR-004, ADR-006, ADR-010, ADR-013, ADR-021. Depended on by none.
**Specification.** Adds §7.9 (Congestion Response). Removes the corresponding entry from §17.2.
**Invariants.** Adds INV-ROUTE-05. Preserves INV-ROUTE-02, INV-COVER-01, INV-COVER-02.

## Future Work

- Establish queue capacity bounds jointly with the ADR-004 maximum delay, since occupancy is their
  product (`ZP-M-J-12` / ARB-023).
- Validate that loss-driven ladder descent does not oscillate.
- Determine whether advertised capacity requires a congestion component or whether measured bandwidth
  suffices.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. |
