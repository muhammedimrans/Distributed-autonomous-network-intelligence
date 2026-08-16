# ADR-008: Transport Architecture

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

The transport layer carries protocol messages between nodes and determines what a network observer sees
when they look at the traffic. Its job is not confidentiality — the packet construction handles that —
but blending: making Zero Protocol traffic unremarkable enough to survive a censor's attention.

Version 1 approaches this by mimicry. Traffic is wrapped in framing that resembles a common secure web
protocol, on the theory that traffic inspection equipment will classify it as ordinary web browsing.
Different protection levels use different transports, which ADR-001 already disqualifies.

The mimicry fails on three independent grounds, and the reasons are more instructive than the specific
defects.

It fails on **fidelity**: the framing does not match the protocol it imitates in details that
inspection equipment routinely checks, and it is applied over a datagram transport where the imitated
protocol does not run at all. Framing that claims to be a protocol which cannot exist in that context
is a stronger signal than unstructured bytes would be — the mimicry is worse than nothing.

It fails on **statistics**: the size distribution used to shape traffic is a hand-chosen fixed mixture,
whereas real traffic of the imitated kind has content-dependent, non-stationary size behaviour.

Most importantly, it fails on **active probing**, and this failure is structural rather than
correctable. A censor who suspects a server connects to it and observes the response. Zero Protocol
nodes respond to unauthenticated approaches, present distinctive credentials, and run on fixed
addresses. Any of these identifies a node in a single probe. No improvement in passive mimicry
addresses this, because the adversary is not passively classifying — they are asking the server
directly, and the server answers.

Beneath all of this is a reachability problem the transport layer cannot solve alone: the network's
entry points are a small fixed set of addresses, blockable by enumeration.

### Requirements

- **R1.** One transport image, selected by network reachability rather than by protection level.
- **R2.** A node must not be identifiable by an active prober who does not already possess a node
  credential.
- **R3.** The transport must contain no fixed plaintext at any predictable position.
- **R4.** Where the transport imitates another protocol, the imitation must be correct in the details
  inspection equipment checks, and must be applied only in contexts where the imitated protocol
  genuinely occurs.
- **R5.** Transports must be replaceable without protocol changes, since blocking evolves faster than
  protocol versions.
- **R6.** Network entry must not depend on a small set of published addresses.

### Threat Model

- **The active prober** — a censor who connects to suspected servers and observes their behaviour. This
  is the primary adversary, and the one mimicry cannot address.
- **The traffic classifier** — inspection equipment performing passive protocol identification, by
  parsing structure and by statistical classification. These are distinct capabilities requiring
  distinct defences.
- **The enumerating blocker**, who discovers and blocks the network's entry points.
- **The first-contact adversary**, present when a client first connects and able to substitute
  credentials permanently under trust-on-first-use.

Not addressed: adversaries who can read traffic content, which the packet construction handles; and
traffic-analysis adversaries, which ADR-013 handles.

### Constraints

- **Mimicry without authentication cannot survive active probing.** No fidelity improvement changes
  this; it is a property of the interaction, not of the imitation.
- **Blending requires a population to blend into.** A transport imitating a rare protocol provides
  little cover regardless of fidelity.
- **Datagram and stream transports have genuinely different characteristics**, and a design that
  imitates a stream protocol over datagrams is incoherent.
- **The project cannot maintain many transports.** Each is a distinct implementation with distinct
  failure modes.
- **Bridge distribution is a hard, partly non-technical problem** with no cheap solution.

---

## Alternatives Considered

### Alternative A — Improve the existing mimicry

Correct the framing defects, derive size distributions empirically from real traffic, apply the
transport only over the appropriate underlying protocol, and unify it across protection levels.

**Advantages.** The smallest change, building on an existing implementation the maintainer understands.
It genuinely does address the passive classification failures — correct framing and empirically derived
statistics would defeat much of the inspection equipment actually deployed, which is often less
sophisticated than the state of the art. It requires no new dependencies and no new subsystem.

**Disadvantages.** It does not address active probing at all, and active probing is the technique the
most capable censors actually use. A transport that survives passive classification and fails a single
probe provides protection only against adversaries who are not looking carefully — which is not the
adversary the system claims to defend against. Mimicry is also an arms race the imitator loses over
time, since the imitated protocol evolves independently and each divergence is a new signal.

### Alternative B — Authenticated obfuscation

Replace mimicry with a transport whose traffic is indistinguishable from random and whose initiation
requires knowledge of a node credential. A node that receives an initiation it cannot authenticate does
not respond distinguishably.

**Advantages.** Directly defeats active probing, satisfying R2: a prober without the credential cannot
elicit any distinguishing response, so the server cannot be identified by asking it. No fixed plaintext
means no structural signature, satisfying R3. It is a mature approach with substantial deployment
experience against capable censors. The authentication mechanism can share the handshake's
pre-authentication check (ADR-007), so one mechanism serves two purposes.

**Disadvantages.** Traffic indistinguishable from random is not traffic that looks normal — a censor
who blocks unclassifiable traffic blocks it, and some networks do exactly that. It provides no
population to blend into, so it protects against identification but not against wholesale blocking of
unrecognised protocols. It also requires credential distribution, which is the bridge problem.

### Alternative C — Masquerade within a large real protocol population

Carry traffic inside a protocol that is genuinely ubiquitous, using a real implementation rather than
imitation framing, so that the traffic is not merely similar to the cover protocol but is an instance
of it.

**Advantages.** Provides genuine population to blend into, addressing the weakness of both A and B: the
traffic is not unclassifiable, and it is not an imperfect imitation, because it is real. Blocking it
requires blocking a protocol the censor's own users depend on, which raises the political cost of
blocking far above the technical cost. A real implementation does not diverge from the protocol over
time, eliminating the mimicry arms race.

**Disadvantages.** Substantially more complex, since it means carrying the protocol properly rather than
imitating its surface. Implementation-level fingerprints remain: a real implementation of a protocol
still has a recognisable signature distinct from the common ones, so blending is imperfect at a deeper
level. It may impose the cover protocol's own performance characteristics. And it does not by itself
defeat active probing — a real implementation still answers.

---

## Decision

Zero Protocol Version 2 adopts **authenticated obfuscation as the mandatory foundation** — Alternative
B — with **masquerade in a large real protocol population** — Alternative C — as the strategy for
contexts where unclassifiable traffic is itself blocked.

Specific decisions:

- **All transports authenticate the initiator before responding distinguishably.** A node that cannot
  authenticate an approach does not answer in a way that distinguishes it from any other host. This is
  a property of every transport, not of one.
- **The transport is selected by reachability, never by protection level.** Level and transport are
  orthogonal, per ADR-001.
- **Transports are pluggable**, so that a blocked transport can be replaced without a protocol change.
  Blocking evolves faster than protocol versions, and a transport bound into the protocol cannot keep
  pace.
- **No fixed plaintext at predictable positions** in any transport.
- **Mimicry framing is retired**, not repaired. Where imitation is used at all, it is by carrying a
  real protocol, not by imitating one.
- **Trust-on-first-use is eliminated** for node credentials; identity comes from the directory
  (ADR-009).
- **Network entry via unpublished access points with a distribution mechanism** is required, and is
  recognised as a partly non-technical problem needing its own design.

---

## Why This Decision Was Chosen

The decisive consideration is that active probing and passive classification are different attacks
requiring different defences, and Version 1 defends only against the weaker one.

Alternative A improves passive resistance and leaves active probing untouched. That would be a
reasonable prioritisation if passive classification were the binding threat, but it is not: the censors
that matter probe, and probing is cheap, reliable, and produces no false positives. A transport that
survives inspection and fails a probe protects against an adversary who is not really trying. Since the
system's threat model explicitly includes capable state adversaries, A does not meet it. A is also a
losing arms race — the imitated protocol evolves and each divergence is a new signature — so its
benefit decays even against the adversary it does address.

B was chosen as the foundation because it defeats the attack that A cannot, and because it defeats it
structurally rather than by degree. A prober without a credential cannot distinguish a node from any
other host, no matter how carefully they look, because the node's behaviour toward them is
indistinguishable from an unrelated service. This is a property that does not erode as the adversary
improves, unlike mimicry fidelity.

B's weakness is real and is why it is not the whole answer. Traffic indistinguishable from random is
conspicuous in a network that permits only recognised protocols, and blocking-by-default is an
increasingly common posture. B protects the node from identification but not the connection from being
blocked. This is why C is adopted alongside rather than instead: C provides the population B lacks, and
B provides the probing resistance C lacks. Their weaknesses are complementary, which is unusual and is
what makes the combination worth its cost.

The choice to *carry* a real protocol rather than imitate one is the specific lesson of Version 1's
failure. Imitation is a claim that must be maintained against an evolving target, and every detail not
maintained is a signature. Carrying the real protocol eliminates the maintenance burden and the class
of defect entirely — there is no divergence to detect, because there is no imitation. The cost is that
implementation-level fingerprints remain, which is a real but smaller problem, and one shared by every
implementation of every protocol.

Pluggability deserves explicit justification because it is easy to treat as an engineering nicety. It
is not. Censorship changes on a timescale of weeks; protocol versions change on a timescale of months
or years. A transport bound into the protocol guarantees that the system will at some point be blocked
and unable to respond within its release cadence. Making transports replaceable is what allows the
system to respond at the speed the adversary operates at, and it is therefore a security property.

The entry-point problem is acknowledged rather than solved here. A network reachable only through a
small set of published addresses is blockable regardless of transport quality, so transport work
without a distribution mechanism protects traffic that cannot arrive. This is called out as a
dependency because it is the kind of problem that is easy to defer indefinitely while transport
sophistication increases and reachability does not.

---

## Consequences

### Benefits

- Nodes cease to be identifiable by active probing, defeating the technique capable censors actually
  use.
- The transport ceases to be a level identifier, satisfying ADR-001.
- Structural signatures — fixed plaintext, incorrect framing, protocol-context mismatches — are
  eliminated rather than corrected.
- The mimicry maintenance burden disappears, along with its associated class of defect.
- Transports become replaceable at the speed blocking evolves.
- Trust-on-first-use is eliminated, closing the permanent first-contact substitution.
- The pre-authentication mechanism is shared with ADR-007, so one mechanism provides both probing
  resistance and flooding resistance.

### Tradeoffs

- Unclassifiable traffic is conspicuous where only recognised protocols are permitted, which is why
  two approaches are needed rather than one.
- Carrying a real protocol is substantially more complex than imitating one and may impose that
  protocol's performance characteristics.
- Multiple transports mean multiple implementations to maintain, contrary to the general preference for
  fewer moving parts.
- Credential distribution is required, introducing a hard and partly non-technical problem.

### Risks

- **Entry-point distribution is unsolved** and is the binding constraint on censorship resistance.
  Transport quality without it protects traffic that cannot arrive, and it is the risk most likely to
  be deferred indefinitely.
- **Implementation fingerprints persist** even when carrying a real protocol; a real implementation is
  still identifiable as a particular implementation.
- **Transport count may grow beyond maintainability.** Pluggability makes adding transports easy, and
  easy additions accumulate.
- **The blending assumption is unvalidated.** Which protocols provide genuine population in the
  networks that matter has not been measured, and the answer varies by region.

---

## Security Impact

Defeats the active prober, which is the attack the current transport most clearly fails and the one
most likely to be used against a network of this size. Removes structural and statistical signatures
available to passive classification.

Removes trust-on-first-use, closing a permanent credential substitution available to an adversary
present at first contact.

Leaves intact: an adversary who blocks all traffic they cannot classify, against whom the masquerade
strategy is a partial answer; and implementation-level fingerprinting, which is not fully solvable.

Makes sayable a claim about resistance to identification by probing. No claim about resistance to
blocking is supportable until entry-point distribution exists.

## Performance Impact

Authenticated obfuscation adds negligible cost — a symmetric check per initiation.

Carrying a real protocol may impose that protocol's overhead and congestion behaviour, which could be
better or worse than the current transport depending on the protocol chosen.

Pre-authentication filtering substantially reduces cost under attack, since unauthenticated approaches
are discarded before any expensive processing.

## Implementation Impact

Affects transport selection, framing, initiation handling, and credential management.

Requires new capabilities: a pluggable transport interface, authenticated initiation with
indistinguishable rejection, and unpublished entry points with a distribution mechanism.

Renders obsolete the mimicry framing, per-level transport selection, and trust-on-first-use credential
pinning.

## Migration Impact

Wire-breaking at the transport layer. Because transports become pluggable, subsequent transport changes
are not protocol changes — this is the last transport change that requires a coordinated transition,
which is a significant part of its value.

Entry-point distribution can be introduced incrementally after the transport change, since it is
additive rather than breaking.

---

## Related Findings

**Resolves:**
- `ZP-C-35` — incorrect framing details in the mimicry layer.
- `ZP-C-36` — mimicry applied over an inappropriate underlying protocol.
- `ZP-C-37` — absent probing resistance; the finding of greatest structural significance here.
- `ZP-M-39` — the hand-chosen size distribution.
- `ZP-M-41` — fixed plaintext in the obfuscation layer.
- `ZP-H-38` — trust-on-first-use credential pinning and distinctive credentials.

**Substantially addresses:**
- `ZP-M-48` — blockable published entry points, through the distribution requirement, though the design
  remains future work.
- `ZP-M-40` — dependence on a third-party service for address discovery, which is both a metadata leak
  and a blocking point.

**Constrains but does not resolve:**
- `ZP-M-75` — keepalive periodicity, which is a transport-visible timing signal handled in ADR-013.
- `ZP-L-76` — connectivity establishment fragility, which interacts with transport selection.
- `ZP-H-34` — traffic fingerprinting, a distinct concern the transport does not address.

## Related ADRs

- **Depends on:** ADR-001 (one transport image), ADR-007 (shared pre-authentication mechanism),
  ADR-009 (credentials come from the directory, not from first contact).
- **Depended on by:** ADR-013 (the sending schedule operates over the transport).
- **Related:** ADR-015 (last transport change requiring coordination).

## Future Work

- Design the entry-point distribution mechanism. This is the binding constraint on censorship
  resistance and is the largest open item in this ADR.
- Select the cover protocol for the masquerade strategy, informed by measurement of which protocols
  provide genuine population in the networks that matter.
- Characterise the residual implementation fingerprint and determine how far it can be reduced.
- Define the pluggable transport interface, including how transport selection is made without the
  selection itself becoming a signal.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
