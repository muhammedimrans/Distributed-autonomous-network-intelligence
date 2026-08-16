# ADR-006: Return Path Architecture

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Traffic flows in both directions, and the architecture of the return direction has received far less
attention than the forward one. In Version 1 the asymmetry is severe.

Forward packets carry their own routing information, so each hop learns only where to send the packet
next and nothing about the rest of the path. Return packets carry no routing information at all. They
are routed by state that each relay holds, associating an incoming circuit with an outgoing one. Two
consequences follow.

The first concerns whether return packets are re-encrypted at each hop. If they are not — and the
available description suggests they may not be, since the client verifies a value produced by the
final hop, implying that value survives the whole return path — then identical bytes traverse every
return link. An observer on any two return links associates them with certainty, and an observer on
the client's link and the exit's link deanonymises the user directly. This would be a more severe
defect than any other in the system.

The second concerns the state itself. A relay that holds an association between an incoming and an
outgoing circuit is, for the lifetime of that circuit, a linking oracle. It knows the flow. This
nullifies the central property of the packet format: the format is designed so that a relay learns
nothing linking its input to its output, and per-circuit state supplies exactly that link by another
route. The forward direction's careful unlinkability is undone by the return direction's bookkeeping.

There is also a practical problem. Because return packets carry no identifier, the client must
determine which circuit a packet belongs to by attempting verification against every key it holds — a
linear search over a large key set per packet. This is expensive enough to be a denial-of-service
amplifier and leaks information through the time taken.

### Requirements

- **R1.** Return packets must not be linkable across hops by content.
- **R2.** Relays must not hold state that associates the forward and return directions of a flow.
- **R3.** The client must identify the relevant key for an inbound packet without a linear search.
- **R4.** The return path must share the forward path's geometry, so that direction is not observable.
- **R5.** Return routing must not require the client to have a stable reachable address, since most
  clients are behind address translation.
- **R6.** Return packet integrity must be verifiable by the client.

### Threat Model

- **The two-vantage link observer**, who watches two links and associates traffic between them. Against
  an unencrypted-per-hop return path this adversary succeeds trivially, which is why R1 is first.
- **The relay as a linking oracle**, which under a stateful design knows the flow it carries regardless
  of the packet format's properties.
- **The resource attacker**, who floods a client with invalid return packets to consume the cost of the
  linear key search.
- **The timing observer**, who measures how long a client takes to process an inbound packet and infers
  which key matched.

### Constraints

- **Clients are generally not addressable.** Address translation means the return path cannot be a
  simple reversal in which each hop independently routes to the client.
- **Return routing information consumes packet capacity** under ADR-003's fixed geometry.
- **The forward and return directions must be indistinguishable in geometry**, or direction itself
  becomes a signal.
- **The relevant finding is unverified.** Whether return packets are re-encrypted per hop has not been
  established, and the severity of the current situation depends on the answer.

---

## Alternatives Considered

### Alternative A — Stateful circuits with per-hop re-encryption

Retain relay-held circuit state for return routing, but ensure each hop applies its own encryption
layer so that return packets differ on every link.

**Advantages.** The smallest change from the current design, and it directly closes the worst possible
defect — bitwise-identical return traffic — without restructuring anything. Return packets need carry
no routing information, preserving capacity for payload. It matches the model used by the most widely
deployed system in this space, so its properties are well understood and its operational behaviour is
proven at scale. Circuit state also makes congestion control and flow management straightforward,
which stateless designs find difficult.

**Disadvantages.** Relay state remains, so R2 is unmet and every relay continues to be a linking oracle
for the circuits it carries. The system continues to pay the cost of a stateless packet format while
receiving the linkability of a stateful one. It also does not address the client's key-identification
problem, which needs a separate fix. And relay state is memory that an adversary can force a relay to
allocate.

### Alternative B — Single-use reply blocks

The sender constructs return routing information in advance and supplies it to the recipient, who uses
it to route a reply. Each block is used once. Relays hold no per-flow state.

**Advantages.** Satisfies R1 and R2 together: the return path acquires the same per-hop unlinkability
as the forward path, and relays hold nothing that associates directions. It removes relay state as a
memory-exhaustion target and as a linking oracle simultaneously. It works naturally for
non-addressable clients, since the return route is specified by the sender rather than discovered. It
makes the two directions structurally symmetric, which simplifies reasoning and makes R4 easier to
satisfy. It is the construction the packet format's design intends.

**Disadvantages.** Substantially more complex. Reply blocks must be generated, delivered, tracked, and
replenished, and running out of them stalls the return direction — a failure mode the stateful design
does not have. They consume capacity in the forward direction. Congestion control becomes harder
without per-circuit state. Single use means the generation rate must match the reply rate, which for
asymmetric traffic such as a large download is a demanding requirement. It is the larger implementation
by a wide margin.

### Alternative C — Stateful for the low-latency levels, reply blocks for the mixing levels

Use relay state where latency matters and reply blocks where unlinkability matters, selecting per
protection level.

**Advantages.** Each level gets the return architecture suited to its actual guarantee — no reply-block
machinery where its properties are not claimed, and no relay state where they are. Avoids imposing
reply-block complexity on the fast path, where the linking-oracle objection is weaker because the level
does not claim resistance to an in-path adversary anyway.

**Disadvantages.** Two return architectures to build, test, and audit, in a project already constrained
by review capacity. Worse, the two produce different observable behaviour, so the protection level
becomes inferable from the return path's structure — directly violating ADR-001, which is the decision
this would undermine most. It also doubles the surface for the very defect this ADR exists to fix, in a
subsystem where that defect is catastrophic.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B**: single-use reply blocks, with relays holding no
per-flow state associating the forward and return directions.

Supporting decisions:

- **The return path shares the forward path's geometry**, so that direction is not observable from
  packet structure.
- **Inbound packets carry an opaque, rotating identifier** sufficient for the client to select the
  correct key directly, eliminating the linear search.
- **Reply-block supply is managed explicitly**, with generation and replenishment treated as a
  first-class concern rather than an assumed side effect, because exhaustion is a stall condition.
- **Alternative A is adopted as an interim measure only if verification establishes that return
  packets are currently unencrypted per hop**, since in that case the defect is severe enough to
  warrant an immediate partial fix ahead of the full redesign.

**This decision is blocked on verification.** The finding establishing whether return packets are
re-encrypted per hop must be resolved before ratification, because it determines both the urgency and
the sequencing.

---

## Why This Decision Was Chosen

The choice between A and B is the clearest instance in Version 2 of the architectural tension the audit
identified: the system pays a stateless packet format's costs while accepting a stateful design's
linkability.

Alternative A is a coherent position and is the one the most successful system in this space took. Its
argument is that per-circuit state is unavoidable for a usable low-latency network — congestion
control, flow management, and reliable delivery all become materially harder without it — and that
relay-held state is an acceptable cost because a relay must be trusted not to collude regardless. That
argument is sound on its own terms, and if Zero Protocol were positioning itself as a low-latency onion
router it would be the right answer.

It was rejected because the system's claims are mixnet claims. The packet format is chosen for
unlinkability across hops, senders pay a public-key operation per hop per packet to obtain it, and the
protection levels are described in terms of resistance to in-path adversaries. Retaining relay state
means paying that cost and not receiving the property, because the state supplies the link the format
was chosen to withhold. Under A the correct response would be to also revise the claims downward,
which returns the project to the position the audit criticised.

Alternative C is superficially the pragmatic compromise and is the weakest of the three. Making the
return architecture level-dependent makes the protection level inferable from return-path structure,
which reintroduces the partition ADR-001 exists to remove — and does so in the subsystem where an
observable difference is most damaging, since return traffic is what an observer near the client sees.
It also doubles the implementation of a subsystem whose current defect may be the most severe in the
system. A compromise that undermines a foundational decision while doubling the risk surface is not a
compromise worth making.

B's costs are real and are accepted with less comfort than elsewhere in this document. Reply-block
exhaustion is a genuine failure mode with no analogue in the stateful design: a client that has not
supplied enough blocks simply stops receiving data. For asymmetric traffic — a large download against a
small request — the generation rate must substantially exceed the naive expectation, and getting this
wrong produces stalls that will be diagnosed as network problems. Congestion control without
per-circuit state is a genuinely unsolved area in this system's design and is listed as future work
rather than claimed as handled.

The decision to hold ratification pending verification is deliberate and follows the ADR framework's
acceptance criteria. If return packets are currently unencrypted per hop, the situation is a total
break requiring immediate remediation, and the correct sequence is a fast partial fix followed by the
full redesign — which is a different plan from proceeding directly to reply blocks. Ratifying before
knowing which situation obtains would be deciding without the information that determines the answer.

---

## Consequences

### Benefits

- The return direction gains the same per-hop unlinkability as the forward direction, closing what may
  currently be the system's most severe defect.
- Relays cease to be linking oracles, which is what makes the packet format's cost worth paying.
- Relay memory ceases to be a per-flow resource an adversary can force allocation of.
- The client's inbound processing cost drops from a linear key search to a direct lookup, removing both
  a denial-of-service amplifier and a timing side channel.
- Forward and return directions become structurally symmetric, so direction is not observable.

### Tradeoffs

- Substantially more complex than the stateful alternative, in a project with limited review capacity.
- Reply blocks consume forward capacity, reducing payload throughput.
- Block exhaustion is a stall condition with no equivalent in the current design.
- Congestion control loses per-circuit state and becomes an open problem.
- Asymmetric traffic patterns impose demanding block-generation rates.

### Risks

- **Block supply management is the principal risk.** Under-supply stalls the return direction, and the
  correct generation rate for realistic traffic has not been determined. This is the most likely source
  of user-visible failure in Version 2.
- **Congestion control without circuit state is unresolved.** No mechanism is currently proposed, and
  the absence may manifest as poor behaviour under load rather than as an outright failure, making it
  hard to detect in testing.
- **The verification outcome may force a two-stage migration**, with an interim fix followed by the
  full redesign, doubling the migration work in this subsystem.
- **Reply blocks are themselves a resource** and may introduce their own exhaustion or replay concerns
  that have not been analysed.

---

## Security Impact

If return packets are currently unencrypted per hop, this decision closes a total break — an adversary
on any two return links, or on the client and exit links, currently deanonymises users with certainty
and at no cost. Even if they are re-encrypted, the decision removes relay state as a linking oracle,
which is the property the packet format is chosen to provide and does not currently deliver.

Removes a client-side denial-of-service amplifier and a timing channel that leaks circuit identity and
key age.

Leaves intact: end-to-end correlation, which return-path structure does not address; and the
reply-block supply channel, whose security properties are not yet analysed.

## Performance Impact

Client inbound processing improves substantially, from a linear search over a large key set to a direct
lookup — a large reduction in per-packet cost and a large increase in the cost of flooding a client.

Forward capacity decreases, since reply blocks occupy space that would otherwise carry payload.

Relay memory decreases, since per-flow state is eliminated.

Behaviour under congestion is expected to be worse until a replacement congestion mechanism exists,
and this is the main performance risk.

## Implementation Impact

Affects return packet construction and processing, relay forwarding, client key management, and the
inbound datapath.

Requires new capabilities: reply-block generation, delivery, tracking, and replenishment; opaque
rotating inbound identifiers; and a congestion approach that does not rely on per-circuit state.

Renders obsolete relay per-flow return state and the client's linear key-search path.

## Migration Impact

Wire-breaking. The return packet structure changes, and relays change from stateful to stateless
forwarding, so a mixed network cannot route replies consistently.

If the interim fix is required, this subsystem migrates twice, which is the only place in Version 2
where that is anticipated. Sequencing is therefore contingent on the verification outcome, and ADR-015
must accommodate both branches.

---

## Related Findings

**Resolves:**
- `ZP-C-07` — return packets potentially bitwise-identical end-to-end; the finding that determines this
  ADR's urgency and remains unverified.
- `ZP-H-08` — the linear reply-key search, its denial-of-service amplification, and its timing channel.
- `ZP-H-09` — per-hop circuit state nullifying stateless unlinkability.
- `ZP-M-10` — circuit identifiers as a cross-link linkability tag, removed with the state that requires
  them.

**Constrains but does not resolve:**
- `ZP-C-01`, `ZP-M-05` — geometry and capacity, which reply blocks consume.
- `ZP-H-03` — sender-controlled timing, which reply blocks require.
- `ZP-H-11` — circuit identifier partitioning, addressed in ADR-001 but interacting with the identifier
  scheme chosen here.

## Related ADRs

- **Depends on:** ADR-003 (shared geometry and capacity), ADR-004 (sender timing control is a
  prerequisite for reply blocks), ADR-005 (the return path shares the construction).
- **Depended on by:** ADR-012 (reply blocks interact with replay protection), ADR-014 (the exit
  produces return traffic and must be supplied with blocks).
- **Related:** ADR-001 (direction and level must not be observable), ADR-015 (contingent two-stage
  migration).

## Future Work

- Resolve the verification question. This blocks ratification and determines the migration shape.
- Determine reply-block generation rates for realistic asymmetric traffic, and the behaviour on
  exhaustion — whether to stall, to signal, or to fall back.
- Design a congestion-control approach that does not depend on per-circuit relay state. This is
  currently the largest unsolved problem created by this decision.
- Analyse reply blocks as a resource in their own right, including exhaustion and replay considerations.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Ratification explicitly blocked pending verification of the current return-path behaviour. |
