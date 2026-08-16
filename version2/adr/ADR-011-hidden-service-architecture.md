# ADR-011: Hidden Service Architecture

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Hidden services allow a service to be reached without revealing its network location, protecting the
operator as well as the user. They serve the smallest population in the system and the one with the
highest exposure — an operator whose location is revealed generally cannot recover from it.

Version 1's implementation is comprehensive in scope and weak in several fundamentals, which is an
unfortunate combination: the subsystem is large enough to carry significant risk and not strong enough
to justify it.

The service address is a truncated hash of the service key, short enough that two keys mapping to the
same address can be found with modest effort, and short enough that finding a key for a *specific*
existing address is within reach of a well-resourced adversary over time. An address that does not
uniquely determine a key does not identify a service.

The service descriptor, which lists the contact points through which the service is reached, is
encrypted under a key derived entirely from public information. Anyone knowing the address can decrypt
it, including the node storing it. That node therefore learns which service it hosts and where that
service's contact points are — it can censor the service, attack its contact points, or observe
introductions. Because the storage location is also derived from public information, services can be
enumerated wholesale by traversing the storage space.

Circuits to hidden services use the unauthenticated handshake, so they are subject to the same
substitution attack as any other path. The service's identity key is stored unprotected, despite a
comment asserting otherwise — and a false assurance in a comment is worse than none, because it
defeats review. Hidden-service circuits are marked distinguishably, so the small population using them
is separable from everyone else. Lookups for a service may be performed directly from the client's
address, which would associate the client with the service before the protocol that hides that
association begins. Introduction rate limiting is per-circuit, and circuits are cheap, so it does not
limit anything. And the key exchange used at rendezvous is bespoke and unanalysed.

### Requirements

- **R1.** A service address must uniquely determine the service key.
- **R2.** A node storing a descriptor must not learn which service it hosts.
- **R3.** Services must not be enumerable by traversing the storage space.
- **R4.** Circuits to hidden services must be authenticated to the same standard as all other circuits.
- **R5.** Hidden-service traffic must not be distinguishable from other traffic.
- **R6.** Lookups must not associate the client's address with the service sought.
- **R7.** Service identity material must be protected at rest.
- **R8.** Introduction cost to an attacker must scale with attack volume.

### Threat Model

- **The address-forging adversary**, who finds a key for an existing address and impersonates the
  service.
- **The hosting node**, which under the current design learns what it hosts and can censor, attack, or
  observe.
- **The enumerating adversary**, who catalogues all services.
- **The location-discovery adversary**, who seeks the service's network position — the adversary the
  entire subsystem exists to defeat.
- **The denial-of-service adversary**, who makes a service unreachable.
- **The client-association adversary**, who learns which client sought which service.

### Constraints

- **Address format changes are maximally disruptive.** An address is a durable identifier that
  operators publish and users record; changing it invalidates every reference.
- **The service ecosystem is currently empty**, which bounds the near-term value of the subsystem and
  simultaneously makes an address change nearly free.
- **The subsystem is large** and consumes review capacity disproportionate to its user population.
- **Location hiding depends on path selection and network size**, so this subsystem's protection is
  bounded by ADR-010 and by operator diversity.

---

## Alternatives Considered

### Alternative A — Incremental hardening

Address each defect in place: lengthen the address, protect the identity key, authenticate the
handshake, remove the distinguishing marker, route lookups over circuits, strengthen rate limiting.

**Advantages.** Each fix is individually well-understood and independently deployable, allowing
progress without a large coordinated change. It preserves the existing structure, which the maintainer
knows. It avoids the risk of a wholesale redesign introducing new defects in a subsystem that currently
works functionally.

**Disadvantages.** It does not address the descriptor design, which is the subsystem's deepest problem
— storage location and encryption key both derived from public information is an architectural choice,
not a bug, and cannot be patched away. Enumeration and hosting-node knowledge would persist. The
bespoke key exchange would remain unanalysed. The result would be a subsystem with its most serious
weakness intact.

### Alternative B — Adopt an established hidden-service design

Replace the design with the mature approach used by the leading system in this space: full-length
addresses derived from the complete key, storage locations and descriptor keys derived from a blinded
key that rotates and is computable only from the address, optional client authorisation, and a client
proof-of-work for introduction.

**Advantages.** Addresses every requirement including the descriptor problem, which is the one A cannot
reach. The blinding construction is the specific mechanism that prevents both enumeration and
hosting-node knowledge, and no simpler mechanism is known to achieve either. It inherits a design
refined against a decade of real attacks, including denial-of-service experience this project has not
had. Adopting a known design is far cheaper to review than evaluating a novel one.

**Disadvantages.** A large change, replacing most of the subsystem. It requires cryptographic
operations the system does not currently use. It imports design decisions made for a different system,
some of which may not fit. And it is a substantial effort directed at the smallest user population,
competing with work that benefits everyone.

### Alternative C — Defer the subsystem from Version 2

Remove hidden services from Version 2's scope. Retain the address-format change, since it is cheap now
and expensive later, but defer the remainder until the network is large enough for location hiding to
be meaningful.

**Advantages.** Concentrates limited capacity on work benefiting all users rather than the smallest
group. Honest about a real constraint: with the current node count and operator concentration, location
hiding is not achievable regardless of implementation quality, so the subsystem cannot deliver its
purpose no matter how well it is built. Removing a large subsystem from scope materially reduces the
review surface, which the audit identified as a limiting factor. It avoids building against
requirements that will be better understood later.

**Disadvantages.** Abandons a genuine differentiator and a capability with real value to at-risk users
once the network grows. It leaves a large body of code in the tree unmaintained, which is its own risk —
unmaintained security code is worse than absent security code because it may still be reachable. Users
relying on the current implementation would lose it. And deferral tends to become permanent.

---

## Decision

Zero Protocol Version 2 adopts **Alternative B**, the established design, **with the address format
change sequenced immediately and the remainder scheduled after the changes that benefit all users.**

Specific decisions:

- **Addresses derive from the complete service key**, with no truncation. Longer addresses are accepted
  as the correct trade.
- **Storage location and descriptor protection derive from a blinded key** that rotates per period and
  is computable only by a party holding the address, so a hosting node cannot determine which service
  it hosts and the storage space cannot be traversed to enumerate services.
- **Client authorisation is supported**, allowing a service to restrict who can use its descriptor.
- **Hidden-service circuits use the single handshake from ADR-007**, with no separate path.
- **Hidden-service traffic is indistinguishable from other traffic**; the distinguishing marker is
  removed, per ADR-001.
- **Lookups traverse a circuit**, never the client's direct address.
- **Service identity material is protected at rest**, using the same protection as other long-term key
  material, and the false comment is removed.
- **Introduction requires demonstrable client effort**, with difficulty adjustable by the service.
- **The address change is sequenced first**, because it is nearly free now and becomes progressively
  more expensive as services are published.
- **The remainder is scheduled after the all-user changes.**

---

## Why This Decision Was Chosen

Alternative C is the option this decision takes most seriously and does not adopt, and the reasoning
matters because C's argument is strong.

C is right that location hiding cannot work at current network size. With few nodes and one operator,
a service's location is not hidden from anyone with access to those nodes, regardless of how well the
protocol is implemented. It is also right that the subsystem consumes review capacity disproportionate
to the population it serves, and that the audit identified review capacity as a binding constraint. A
project with limited resources building a large subsystem that cannot deliver its purpose is
misallocating effort, and that is a fair description of the present situation.

C was not adopted for two reasons. The first is that deferring does not remove the code. A large
unmaintained security subsystem in the tree is worse than an absent one, because it remains reachable
and its defects remain exploitable while nobody is looking at it. Genuine deferral would require
removing the subsystem, which is a larger and more contentious step than C proposes. The second is the
address format. Changing an address invalidates every published reference, and the cost grows with
every service that exists. Right now there are effectively none, which makes this the cheapest moment
the project will ever have to make the change. Deferring the subsystem defers the address change to a
point where it is expensive — trading a small cost now for a large one later, with no benefit in
between. C's own logic argues for doing the address change immediately, which is what this decision
does.

Between A and B, the descriptor design settles it. Storage location and descriptor key both derived
from public information is not a defect that can be patched; it is the architecture. Any fix is
equivalent to adopting the blinding construction, so A collapses into B for the part that matters most
while leaving the other weaknesses to be solved independently and without a coherent design. The
blinding construction is also not something to invent: it is subtle, it is the mechanism preventing
both enumeration and hosting-node knowledge simultaneously, and no simpler construction achieving both
is known. Adopting it is the only proportionate response.

The same reasoning that governs ADR-005 and ADR-007 applies here and applies most strongly. This
subsystem protects the users with the highest stakes, it contains the most bespoke cryptography, and it
has received the least review. Adopting a design refined against a decade of real attacks — including
denial-of-service experience this project has not had and would otherwise acquire the hard way — is the
best assurance available at a cost the project can pay.

The sequencing decision reflects the honest assessment C provides. The address change happens
immediately because delay makes it costlier. The remainder is scheduled after the changes benefiting
all users, because a subsystem that cannot deliver its purpose at current network size should not
displace work that improves protection for everyone. This is C's argument accepted as a sequencing
principle rather than as a scope exclusion.

---

## Consequences

### Benefits

- Addresses uniquely determine service keys, eliminating impersonation by address collision.
- Hosting nodes cannot determine which service they host, so they cannot censor, attack contact points,
  or observe introductions selectively.
- Services cannot be enumerated by traversing the storage space.
- Hidden-service circuits gain the same authentication as all others.
- Hidden-service users cease to be separable from the general population.
- Client lookups no longer associate the client's address with the service.
- Service identity material is protected at rest, and a false assurance is removed.
- Denial of service against introduction becomes proportionate to attacker effort.

### Tradeoffs

- Addresses become substantially longer and harder to communicate — the correct trade, but a real cost
  to usability.
- A large implementation change to the subsystem serving the smallest population.
- Introduces cryptographic operations not currently used.
- Client effort requirements impose cost on legitimate users, particularly on constrained devices.
- Imports design decisions made for a different system.

### Risks

- **The subsystem cannot deliver location hiding at current network size**, and this remains true after
  every change here. The improvements are real but their benefit is contingent on network growth.
- **Adaptation risk**, as with every adoption decision: an adapted design has neither the original's
  review nor a coherent bespoke design.
- **Client effort calibration is difficult** — too low is ineffective, too high excludes constrained
  devices, and the correct level varies with attack intensity.
- **Sequencing risk**: scheduling the bulk after all-user work means it may be deferred indefinitely
  while the address change alone is delivered.
- **The bespoke rendezvous key exchange** should be reconsidered under ADR-007's reasoning but is not
  settled here.

---

## Security Impact

Closes address forgery by collision, hosting-node knowledge of hosted services, wholesale enumeration,
circuit substitution on hidden-service paths, client-address association at lookup, and unprotected
identity material at rest. Makes introduction denial of service proportionate to attacker effort.

Removes an anonymity-set partition affecting the highest-risk population.

Leaves intact: location discovery through path-selection weaknesses and network size, which is the
adversary the subsystem exists to defeat and which no change here addresses. This is the most important
limitation to state plainly — the subsystem becomes much better built without becoming able to deliver
its purpose until the network grows.

## Performance Impact

Descriptor operations become more expensive from blinding, though this is infrequent relative to data
transfer.

Introduction becomes slower for clients by design, with the effect concentrated on constrained devices.

Circuit construction is unchanged; the same handshake is used.

Longer addresses have negligible protocol cost and a real usability cost.

## Implementation Impact

Affects address derivation, descriptor construction and storage, lookup, circuit construction,
introduction handling, and identity storage.

Requires new capabilities: key blinding, client authorisation, client effort verification with
adjustable difficulty, and circuit-routed lookups.

Renders obsolete truncated addresses, public-derived descriptor protection, the separate
hidden-service handshake path, the distinguishing circuit marker, and per-circuit introduction rate
limiting as the primary defence.

## Migration Impact

The address change is breaking for every existing service address and cannot be staged — an address is
either the old form or the new one. The cost is currently near zero and grows with adoption, which is
the argument for immediate sequencing.

The descriptor change is breaking between clients and services. The remaining changes are largely
independent and can be staged.

---

## Related Findings

**Resolves:**
- `ZP-C-54` — truncated addresses.
- `ZP-C-55` — descriptor protection derived from public information.
- `ZP-H-50` — enumeration and hosting-node knowledge.
- `ZP-H-56` — unauthenticated hidden-service circuits, via ADR-007.
- `ZP-H-57` — ineffective introduction rate limiting.
- `ZP-M-59` — activity disclosure through a monotonic counter visible to the contact point.
- `ZP-M-24` — unprotected identity material and the false assurance in comments.
- `ZP-H-49` — lookups associating the client address with the service sought.

**Substantially addresses:**
- `ZP-H-11` — the distinguishing circuit marker, resolved jointly with ADR-001.
- `ZP-M-60` — unprotected contact-set storage, addressed by the at-rest protection decision.

**Constrains but does not resolve:**
- `ZP-M-58` — the bespoke rendezvous key exchange, deferred to future work under ADR-007's reasoning.
- `ZP-M-86` — network size and operator concentration, which bound what this subsystem can deliver.
- `ZP-C-44` — discovery-layer weaknesses, on which descriptor storage depends.

## Related ADRs

- **Depends on:** ADR-007 (single authenticated handshake), ADR-009 (hardened discovery for descriptor
  storage), ADR-001 (indistinguishable traffic), ADR-010 (circuit selection).
- **Related:** ADR-002 (the most protective level depends on this subsystem for its value), ADR-015
  (address change sequencing).

## Future Work

- Reconsider the rendezvous key exchange under ADR-007's bespoke-versus-adopted reasoning.
- Calibrate client effort requirements, including behaviour on constrained devices and adjustment under
  attack.
- Determine whether contact sets can be derived rather than stored, removing a stored secret entirely.
- Revisit the subsystem's overall priority as network size changes, since its value is contingent on
  growth in a way most other subsystems' value is not.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Deferral was seriously considered and rejected; address change sequenced immediately on cost-of-delay grounds. |
