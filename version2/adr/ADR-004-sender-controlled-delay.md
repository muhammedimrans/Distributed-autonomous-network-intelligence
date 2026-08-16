# ADR-004: Sender-Controlled Delay

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Mixing works by making the time a packet leaves a node unpredictable from the time it arrived. Zero
Protocol Version 1 implements this by having each mixing node draw its own random delay locally. The
routing information the sender constructs contains no delay instruction.

This places the mechanism entirely in the hands of the party it is supposed to constrain. A node that
declines to delay is behaving identically, from every other party's perspective, to a node that
delays as intended. The sender cannot specify a delay, cannot detect that one was not applied, and
cannot distinguish an honest node from one that forwards immediately. At the default level, which uses
a single mixing hop, one such node removes mixing entirely for every packet it handles.

There is a second, less obvious consequence. Because the delay is a property of the node rather than
of the packet, different protection levels must be realised by configuring nodes differently or by
selecting different nodes — either of which makes the protection level a property of the path, and
therefore observable. Under ADR-001 this is disqualifying.

A third consequence is that the sender cannot reason about its own end-to-end latency distribution,
which is the quantity every timing-resistance argument is stated in terms of. An argument about a
distribution the sender does not control is an argument about an assumption.

### Requirements

- **R1.** The delay applied at each hop must be determined by the sender, not by the node.
- **R2.** The delay instruction must be authenticated, so that a node cannot alter it undetectably.
- **R3.** The delay instruction must be readable only by the hop it applies to.
- **R4.** Delay must not be observable to an adversary watching a single link.
- **R5.** The maximum delay a sender can request must be bounded, so that queue memory at a node
  cannot be driven arbitrarily high.
- **R6.** The mechanism must permit the sender to compute its own end-to-end latency distribution.

### Threat Model

- **The malicious or lazy mixing node**, which declines to apply delay in order to assist correlation
  or simply to reduce its own load. This is the adversary the decision principally addresses.
- **The link observer**, who must not learn the protection level from the delay in use.
- **The relay as an inference adversary**, who sees the delay values assigned to packets it handles
  and may infer the sender's delay class over many observations. This adversary is not fully defeated.
- **The resource attacker**, who might use a delay instruction to force nodes to hold packets.

Not addressed: the end-to-end correlator, who observes total latency by construction and against whom
delay is a defence rather than a secret.

### Constraints

- **Delay is observable end-to-end regardless of design.** No mechanism hides latency from an observer
  at both ends. The objective is to control who *else* can see it.
- **Routing capacity is finite.** Per-hop instructions consume header space, which is a fixed budget
  under ADR-003.
- **Nodes must be able to bound their own memory.** An unbounded delay instruction is a
  resource-exhaustion vector.
- **ADR-001 requires that protection levels not be distinguishable on the link**, which constrains how
  delay classes may be expressed.

---

## Alternatives Considered

### Alternative A — Node-selected delay

The current design retained: each node draws its own delay from a locally configured distribution.

**Advantages.** No header cost at all, which is meaningful under a fixed routing budget. Nodes can
adapt their delay to local conditions — shedding delay under load, increasing it when idle — which is a
genuine operational benefit that sender-controlled delay forfeits. It is simple, requires no
authentication of a new field, and is the status quo, so it carries no migration cost. It also means a
node's behaviour can be improved without any client change.

**Disadvantages.** The delay is unverifiable by anyone. A node that does not delay is
indistinguishable from one that does, so the mechanism provides no guarantee, only a hope. With a
single mixing hop, one dishonest node defeats it entirely. The sender cannot compute its own latency
distribution, so every timing-resistance claim rests on an assumption about node behaviour rather than
on a property of the protocol. And because delay is a node property, protection levels become path
properties and therefore observable, which conflicts with ADR-001.

### Alternative B — Sender-selected delay carried in the encrypted routing instruction

The sender draws a delay for each hop and encodes it in that hop's routing instruction, protected by
the existing header authentication.

**Advantages.** Satisfies R1 through R4 and R6 together. The sender controls and can compute the
end-to-end distribution, so timing arguments become statements about the protocol rather than about
node behaviour. Because the instruction is inside the encrypted header, a link observer sees nothing,
which is what permits protection levels to share a wire image under ADR-001. Header authentication
already covers the routing block, so the integrity requirement is met without new machinery. It also
unlocks sender-scheduled reply blocks and loop traffic, both of which require the sender to control
timing along the path.

**Disadvantages.** Consumes routing capacity, which is scarce. Requires an enforced upper bound to
protect node memory, adding a policy that must be consistent network-wide. Forfeits the ability of
nodes to adapt delay to their own load, which under congestion is a real loss. And it does not fully
hide the delay class: a node sees the delay values in the packets it handles and can, over many
packets from one circuit, infer which class the sender is using.

### Alternative C — Negotiated delay policy

Nodes advertise their delay parameters through the directory, and senders select paths whose
advertised parameters match their intended protection level.

**Advantages.** Preserves node autonomy over its own load while giving the sender predictability, so it
appears to capture the main advantage of each of A and B. The sender can compute an expected latency
distribution from advertised parameters, partially satisfying R6. It requires no header capacity.

**Disadvantages.** The advertised parameters are still unverifiable — a node can advertise one thing
and do another, so R1 and R2 remain unmet, and the appearance of a guarantee is arguably worse than
A's honest absence of one. Worse, selecting paths by advertised delay makes protection level a
property of path selection, which is observable to anyone who can see which nodes a client chooses, and
directly conflicts with both ADR-001 and ADR-010's requirement that selection be uniform across
clients. It also adds a negotiation surface, and negotiation surfaces are downgrade surfaces.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B**: the sender draws a delay for each hop and carries it
in that hop's routing instruction, within the authenticated and encrypted routing structure.

Supporting decisions:

- **A network-wide maximum delay is enforced by every node**, and instructions exceeding it are
  rejected rather than clamped, so that a node's queue memory is bounded by policy rather than by
  sender cooperation.
- **The number of distinct delay classes is kept to the minimum the protection levels require**, in
  order to limit what a node can infer from the values it observes. Two classes is the working
  assumption.
- **Delays are drawn from a memoryless distribution**, and any upper bound applied is far enough into
  the tail that the memoryless property is not materially disturbed. A tight bound converts an
  unpredictable delay into a bounded one and hands the adversary a hard limit on their uncertainty.

---

## Why This Decision Was Chosen

Alternative A's strongest argument is load adaptation, and it should not be dismissed. A node that can
shed delay under congestion degrades gracefully; a node that must honour a sender's instruction
regardless of its own state cannot. On a small network of modest machines this is a genuine
operational cost of B.

It was rejected because a mixing guarantee that the mixing node can silently decline to provide is not
a guarantee. The distinction matters most precisely when it matters at all: an adversary who has
compromised or operates a mixing node is exactly the party who benefits from not delaying, and under A
they may do so at no cost and with no possibility of detection. A defence that is present only when the
adversary chooses to allow it is not a defence, and describing it as one — which Version 1's
documentation does — is the kind of claim this redesign exists to eliminate.

The load-adaptation loss is also partly recoverable by other means. A node under genuine pressure can
decline traffic or lower its advertised capacity, which affects path selection through ADR-010, rather
than silently weakening the protection of traffic it has already accepted. Shedding delay is the wrong
lever because it trades a security property for a performance one without telling anyone.

Alternative C is the option that most rewards examination, because it appears to combine the strengths
of the other two and does not. Advertised parameters are unverified assertions; a node that advertises
a large delay and applies none is undetectable in exactly the way A permits, but now the sender
believes it has a guarantee. That is worse than A, which at least does not pretend. Beyond that, C
makes protection level determine path selection, which means an observer who can see a client's chosen
path can infer its protection level — reintroducing precisely the partition ADR-001 removes, at a
different layer. C also introduces negotiation, and every negotiation mechanism in this system is a
place where an adversary can force a weaker outcome.

The decisive consideration for B is that it makes the latency choice a property of the packet rather
than of the path or the node. That is what allows all protection levels to share one wire image, and it
is therefore the mechanism on which ADR-001 and ADR-002 both rest. Without it, either the levels are
observable or there are no levels. Its cost — routing capacity — is affordable because ADR-003 raises
the maximum path length and thereby creates the room.

The residual weakness is accepted and stated: a node sees the delay values in packets it handles and
can classify the sender's delay class statistically over many packets from one circuit. This cannot be
eliminated while a latency choice exists at all, since the delay must be legible to the node that
applies it. It is bounded by keeping the number of classes small and by circuit rotation, and it is a
substantially better position than A, where the delay class is a property of the path and therefore
visible without any statistical work.

---

## Consequences

### Benefits

- Mixing becomes a property of the protocol rather than an assumption about node behaviour; the sender
  can compute its own end-to-end latency distribution and state timing arguments in terms of it.
- A dishonest node can no longer silently decline to mix; the instruction is authenticated and its
  absence is a protocol violation rather than a permitted local choice.
- The latency choice moves off the link entirely, which is the enabling condition for a single wire
  image across protection levels.
- Sender-scheduled reply blocks and loop traffic become possible, both of which ADR-006 and ADR-013
  depend on.
- Node queue memory becomes bounded by enforced policy rather than by sender cooperation.

### Tradeoffs

- Nodes lose the ability to adapt delay to their own load, and must instead manage congestion by
  declining traffic or reducing advertised capacity.
- Routing capacity is consumed, constraining what other per-hop instructions can be carried.
- A network-wide maximum delay must be agreed and consistently enforced, which is a coordination
  requirement rather than a purely local one.

### Risks

- **Delay-class inference by a node in the path remains open.** The practical exploitability of this
  signal has not been measured, and the assumption that two classes is sufficiently few is unvalidated.
- **A poorly chosen upper bound undermines the mechanism.** Bounding too tightly destroys the
  memoryless property and hands the adversary a hard limit on uncertainty; bounding too loosely exposes
  node memory. The correct value is not yet established.
- **Enforcement asymmetry.** If some nodes enforce the maximum and others do not, behaviour becomes
  node-dependent in a way that is potentially observable.
- **The security benefit depends on the delay magnitudes chosen in ADR-013.** Correctly delivering a
  delay that is too small to matter is an improvement in mechanism without an improvement in outcome.

---

## Security Impact

Converts mixing from an unverifiable node behaviour into an authenticated protocol instruction. The
adversary defeated is the mixing node that declines to delay — currently free and undetectable, and at
the default level sufficient on its own to remove the property.

Removes delay from the set of signals available to a link observer, which is the precondition for
ADR-001.

Leaves intact: the end-to-end correlator, against whom delay is the defence rather than a secret; and
the in-path node's ability to infer delay class statistically.

Makes sayable a statement about the end-to-end latency distribution that is a property of the
protocol. No such statement is currently supportable.

## Performance Impact

Neutral in aggregate. The delay values are the same magnitudes; only the party choosing them changes.
Header capacity consumption is small relative to payload.

Under congestion, behaviour worsens relative to the current design, since nodes can no longer reduce
delay to shed load and must instead decline traffic.

Sender-side computation increases marginally, as the sender now draws a delay per hop per packet.

## Implementation Impact

Affects the routing instruction structure, packet construction, per-hop processing, and node queue
management.

Requires new capabilities: sender-side per-hop delay sampling, and node-side enforcement of the
network-wide maximum with rejection rather than clamping.

Renders obsolete the node-local delay configuration and any per-node delay parameter in the directory.

## Migration Impact

Wire-breaking, since the routing structure changes. It is also not meaningfully stageable: a network
in which some nodes honour sender-specified delays and others apply their own produces an end-to-end
latency distribution the sender cannot compute, which is the defect being fixed.

Bundles with the other wire-breaking changes under ADR-015.

---

## Related Findings

**Resolves:**
- `ZP-H-03` — no sender-chosen delay in the routing header; the finding this ADR exists to address.

**Substantially addresses:**
- `ZP-H-32` — inadequate delay magnitude, in that this decision provides the mechanism by which
  magnitude becomes a sender-controlled protocol parameter rather than a node configuration. The
  magnitude itself is ADR-013.

**Constrains but does not resolve:**
- `ZP-M-05` — routing capacity, which this decision consumes and ADR-003 must provide.
- `ZP-C-28` — the sending process, which depends on sender timing control but is ADR-013's subject.
- `ZP-C-07` — the return path, which requires sender timing control to support reply blocks.

## Related ADRs

- **Depends on:** ADR-003 (routing capacity for the delay instruction).
- **Depended on by:** ADR-001 (delay must be off-link for a single wire image), ADR-002 (the latency
  ladder is expressed as delay classes), ADR-013 (delay magnitudes and the sending process), ADR-006
  (reply blocks require sender timing control).
- **Related:** ADR-010 (congestion is handled through selection rather than through delay shedding).

## Future Work

- Establish the network-wide maximum delay, balancing node memory against distributional fidelity.
- Measure the delay-class inference signal available to an in-path node and confirm whether two classes
  is acceptable or whether one is required.
- Determine how nodes should express congestion now that delay shedding is unavailable, and how that
  interacts with path selection.
- Consider whether the delay instruction should carry additional per-hop directives, given that the
  capacity is now established.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
