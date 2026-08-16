# ADR-012: Replay Protection

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Replay protection prevents an adversary from resending a captured packet. In a mixing network this
matters more than in most systems, because replay is not merely a duplication nuisance — it is the
mechanism behind the classical attack on mix networks. An adversary who can inject a known packet into
a mix and observe which output corresponds to it has defeated the mixing for that packet, and by
extension can trace a flow. Replay protection is what makes that attack unavailable.

Version 1 detects replay by remembering recently seen packet identifiers, up to a fixed count. Two
problems follow.

The first is that a count-bounded memory is defeated by volume. The system's own documentation
calculates the protection window in time by dividing the count by the cover-traffic rate, which yields
a comfortable figure. But real traffic rates are far higher than the cover rate, so the actual window
is much shorter than claimed. More importantly, an adversary need not wait: by sending traffic they
cause the memory to fill and older entries to be discarded, after which a captured packet can be
replayed. The protection is bypassed by generating volume, which is inexpensive.

The second is that this memory is maintained per circuit as well as globally. Each instance is
substantial, circuits are inexpensive to create, and node memory is limited. An adversary who creates
circuits forces the node to allocate memory until it fails.

Underlying both is that packets carry no time reference. Without one, validity cannot be bounded in
time, so it must be bounded by count — which is the source of both problems.

### Requirements

- **R1.** Replay protection must be bounded by time, not by volume of intervening traffic.
- **R2.** Memory required for replay detection must not scale with the number of circuits an adversary
  creates.
- **R3.** Detection must be reliable within the validity period; a packet accepted once must not be
  accepted again while it remains valid.
- **R4.** State must survive restart, or the restart itself must not create a replay opportunity.
- **R5.** The mechanism must not require per-circuit state at relays, per ADR-006.

### Threat Model

- **The mix-tracing adversary**, who replays a captured packet into a mix and observes the
  corresponding output to defeat mixing for that packet. This is the primary adversary.
- **The window-flushing adversary**, who generates traffic to displace older entries and enable a
  delayed replay.
- **The memory-exhaustion adversary**, who creates circuits to force allocation.
- **The restart-timing adversary**, who induces or waits for a restart and replays across it.

### Constraints

- **A time reference must exist in the packet** for time-bounded validity, which makes this decision
  dependent on ADR-005.
- **Perfect detection requires remembering every packet in the validity period**, which is a memory
  cost proportional to traffic volume.
- **ADR-006 removes per-circuit relay state**, so any mechanism requiring it is unavailable at the
  onion layer.
- **False positives are more damaging than false negatives** at high volume: a rejected legitimate
  packet is a visible failure, while an accepted replay is a security event whose consequences depend
  on the adversary's other capabilities.

---

## Alternatives Considered

### Alternative A — Larger count-bounded memory

Retain the existing approach and increase the number of remembered identifiers.

**Advantages.** Trivial to implement, requiring no packet format change and no dependency on other
decisions — it could be deployed immediately. It genuinely reduces the practical window for a casual
replay and would defeat an unsophisticated adversary. It preserves exact detection with no false
positives, which no probabilistic approach offers.

**Disadvantages.** It scales memory rather than security: the flushing attack still works, only more
expensively, and the cost to the adversary is generating traffic, which is cheap and which they may be
doing anyway. It worsens the memory-exhaustion problem if maintained per circuit. It addresses the
symptom while leaving the cause — absent time bounding — untouched.

### Alternative B — Time-bounded detection tied to key epochs

Packets carry a key epoch. A packet is valid only within its epoch and the immediately preceding one.
Detection memory covers the current validity period and is discarded wholesale at rollover.

**Advantages.** Satisfies R1 structurally: replay is bounded by elapsed time, and no amount of traffic
extends the window, because expiry is a function of the clock rather than of memory occupancy. Memory
is bounded by traffic within one period rather than by an arbitrary count. It composes naturally with
key rotation, since the same epoch serves both — one mechanism providing two properties. Discarding
state wholesale at rollover is simple and avoids incremental eviction logic entirely.

**Disadvantages.** Requires the packet format change and depends on ADR-005. Memory within a period
still scales with traffic, so a high-volume attacker imposes a memory cost even though they cannot
extend the window. Clock synchronisation becomes a correctness requirement across the network. And
epoch boundaries are a potential observable, since traffic patterns may shift at rollover.

### Alternative C — Sequence numbers with a sliding acceptance window

Each sender numbers its packets; the receiver tracks a window of recently accepted numbers and rejects
duplicates and stale numbers.

**Advantages.** Very efficient: constant and small memory regardless of traffic volume, with exact
detection and no false positives. It is a well-understood mechanism with wide deployment. It requires
no time reference and no clock synchronisation, avoiding B's operational requirement entirely.

**Disadvantages.** Requires per-sender state at the receiver, which at the onion layer means
per-circuit state at relays — precisely what ADR-006 removes. A sequence number is also a linkability
signal if visible, since it identifies packets as belonging to one sequence. It is well suited to a
point-to-point transport with a stable association and poorly suited to a stateless relay.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B at the onion layer**: time-bounded replay detection tied
to the key epoch, with detection state discarded wholesale at epoch rollover.

**Alternative C is adopted for any point-to-point transport association that remains**, where a stable
sender-receiver relationship exists and per-association state is already present.

Supporting decisions:

- **Packets carry a key epoch**, which selects key material and bounds validity. Packets outside the
  current and immediately preceding epoch are rejected regardless of detection state.
- **Detection state is global at each node, not per circuit**, so that memory does not scale with
  adversary-created circuits.
- **State persistence across restart is not relied upon.** Because validity is time-bounded, a restart
  within an epoch creates at most a bounded replay opportunity, and the epoch boundary closes it.
- **Where an approximate structure is used to bound memory**, parameters are chosen so that false
  rejections are negligible, since a rejected legitimate packet is a visible failure.

---

## Why This Decision Was Chosen

The choice turns on recognising that the current design's problem is not that its memory is too small
but that memory occupancy is the wrong thing to bound validity by.

Alternative A treats the symptom. It would help against an adversary who replays opportunistically, and
it is the cheapest available improvement. But the flushing attack does not care how large the memory
is: an adversary sends traffic until the target packet's entry is displaced, and the cost is
proportional to memory size but remains small in absolute terms — and is traffic the adversary may be
generating for other reasons anyway. A mechanism whose security parameter is "how much traffic must the
adversary send" is weak when traffic is cheap, and traffic is cheap.

B changes what bounds validity. Once expiry is a function of the clock, no amount of traffic extends
the window, because occupancy and validity are decoupled. This is a structural improvement rather than
a quantitative one, and it is the reason B is preferred despite requiring a packet format change that A
does not.

The composition with key rotation is what makes B clearly correct rather than merely better. ADR-005
requires rotating key material, which requires an epoch in the packet. Once that epoch exists, replay
bounding comes almost free — the same field serves both purposes, and the state discarded at key
rollover is the same state discarded at replay-window rollover. Two properties from one mechanism, with
no additional wire cost, is the kind of economy worth designing for. Adopting B alone would be harder
to justify; adopting it alongside key rotation is close to free.

Alternative C is the most efficient mechanism of the three and is not rejected on its merits. Constant
memory regardless of volume is better than either alternative, and no clock synchronisation is
required. It is unavailable at the onion layer for a structural reason: it requires the receiver to
maintain state per sender, and ADR-006 removes exactly that state in order to stop relays being linking
oracles. Adopting C at the onion layer would reintroduce per-circuit relay state to solve replay,
undoing a decision made for a more important reason. It is retained where per-association state
legitimately exists, because there its cost is already paid and its efficiency is a genuine benefit.

The decision not to depend on persistence across restart follows from time bounding and is worth
stating because the current design does persist. Once validity expires with the epoch, a restart
creates at most a bounded opportunity that closes automatically. Persistence would narrow that window
slightly at the cost of durability machinery and its own failure modes, which is not a good trade for a
window that closes on its own.

The false-positive caution reflects an asymmetry that is easy to get wrong. If memory within a period
is bounded by an approximate structure, its error mode must be tuned toward accepting an occasional
replay rather than rejecting legitimate traffic. A rejected packet is a visible, reproducible failure
that users experience as breakage; an accepted replay is a security event whose consequences depend on
what else the adversary can do. At the volumes involved, tuning in the wrong direction produces
frequent user-visible failures for a marginal security gain.

---

## Consequences

### Benefits

- Replay protection is bounded by time, so the flushing attack fails regardless of adversary traffic
  volume.
- Memory no longer scales with adversary-created circuits, closing the exhaustion vector.
- The epoch mechanism serves both replay bounding and key rotation, at no additional wire cost.
- Wholesale state discard at rollover removes incremental eviction logic and its failure modes.
- Restart ceases to be a durability problem, since validity expires independently.
- No per-circuit relay state is required, preserving ADR-006's structure.

### Tradeoffs

- Requires a packet format change and depends on ADR-005.
- Memory within a period still scales with traffic, so a high-volume attacker imposes cost even though
  they cannot extend the window.
- Clock synchronisation becomes a correctness requirement across the network.
- Epoch length trades replay exposure against memory: shorter is safer and more expensive
  operationally.

### Risks

- **Clock skew becomes a correctness problem.** A node with a badly wrong clock rejects valid traffic
  or accepts stale traffic, and the failure may be intermittent and hard to diagnose.
- **Epoch boundaries may be observable** if traffic or processing patterns shift at rollover, creating
  a network-wide synchronised signal.
- **Memory within a period is unbounded in principle**, and behaviour under a sustained high-volume
  attack has not been determined.
- **Epoch length is not established**, and it couples to key rotation, so the two must be chosen
  together.
- **Approximate structures require careful parameter choice**, and an error toward false rejection
  produces user-visible failures.

---

## Security Impact

Closes the window-flushing attack, restoring replay protection as a defence against the mix-tracing
attack — the classical attack this mechanism exists to prevent, and one currently available to an
adversary willing to generate traffic.

Closes the memory-exhaustion vector from adversary-created circuits.

Leaves intact: replay within the validity period before a packet is first seen, which is inherent to
any detection scheme; and the memory cost imposed by high-volume traffic within a period.

Makes sayable a claim about the maximum interval within which replay is possible. No such statement is
currently supportable, because the current bound depends on adversary-controlled traffic volume.

## Performance Impact

Memory usage becomes predictable, bounded by traffic within a period rather than by a fixed count per
circuit — generally lower at relays, since per-circuit instances are eliminated.

Detection cost per packet is comparable. Wholesale discard at rollover is cheaper than incremental
eviction.

Clock synchronisation imposes a small operational cost.

## Implementation Impact

Affects packet validation, epoch handling, detection state management, and node memory management.

Requires new capabilities: epoch validation against the current time, wholesale state rollover, and
clock synchronisation monitoring sufficient to detect a node whose clock has drifted.

Renders obsolete per-circuit detection state, count-bounded eviction, and state persistence across
restart.

## Migration Impact

Wire-breaking, since the packet carries a new epoch field — though the field is required by ADR-005
regardless, so the marginal migration cost attributable to this decision is nil.

Not stageable: a node that does not understand epochs cannot validate packets carrying them, and a node
that does cannot validate packets without them.

Bundles with ADR-005 under ADR-015; the two changes share a field and should share a transition.

---

## Related Findings

**Resolves:**
- `ZP-H-25` — the flushable window and its miscalculated coverage; the principal finding.
- `ZP-H-26` — per-circuit detection memory as an exhaustion vector.
- `ZP-L-27` — persistence durability, resolved by removing the dependency on persistence.

**Substantially addresses:**
- `ZP-M-47` — discovery record replay, which the same time-bounding reasoning applies to, though the
  mechanism is separate and belongs to ADR-009.

**Constrains but does not resolve:**
- `ZP-C-22` — key rotation, with which the epoch is shared and which must be designed jointly.
- `ZP-H-09` — relay state, which this decision must not reintroduce and which constrained the choice
  against Alternative C.
- `ZP-H-32` — mixing effectiveness, which replay protection supports but does not provide.

## Related ADRs

- **Depends on:** ADR-005 (the epoch field and key rotation), ADR-006 (no per-circuit relay state,
  which excludes Alternative C at the onion layer).
- **Depended on by:** ADR-013 (mixing effectiveness assumes replay protection holds).
- **Related:** ADR-009 (discovery record replay uses analogous reasoning), ADR-015 (shares a transition
  with ADR-005).

## Future Work

- Determine epoch length jointly with key rotation period, balancing replay exposure, memory, and
  operational burden.
- Determine behaviour under sustained high-volume traffic within a period, and whether an approximate
  structure is required.
- Establish clock synchronisation requirements and a means of detecting a node whose clock has drifted
  out of tolerance.
- Assess whether epoch rollover is observable network-wide and whether staggering is warranted.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
