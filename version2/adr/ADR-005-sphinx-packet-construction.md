# ADR-005: Sphinx Packet Construction

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

ADR-003 settles the geometry of a packet. This ADR settles its construction: how routing information
is protected, how per-hop keys are derived, what a packet must carry beyond routing and payload, and —
most consequentially — whether the construction is a bespoke one maintained by this project or an
established one adopted from elsewhere.

Four issues drive the decision.

The first is that the post-quantum variant of the packet format is optional and negotiated. Nodes
advertise whether they support it, and senders use it where available. The consequence is that the
default routing layer is protected by classical cryptography only, so the system's post-quantum claim
covers the transport handshake but not the onion layer that actually determines routing. An adversary
recording traffic today and gaining quantum capability later recovers the routing path of every
packet. The negotiation is also a partition: post-quantum-capable and incapable traffic are
distinguishable.

The second is that the construction is bespoke. It follows published designs but is independently
implemented, with its own key-derivation structure, its own filler mechanism, and its own choices of
primitive. It has not been independently reviewed, and one specific question about it — whether the
routing-block filler is covered by the header authentication — remains open and would, if answered
badly, permit route manipulation.

The third is that the packet carries no notion of time. Without one, replay detection must be bounded
by count rather than by validity period, and key rotation has nothing to bind to. Both ADR-012 and the
forward-secrecy problem depend on this being fixed.

The fourth is that node keys used for the per-hop key agreement are long-lived, and for the network's
seed nodes they are fixed in the client. There is no rotation schedule, so compromise of a node key
retroactively exposes the routing information of every packet ever sent through it.

### Requirements

- **R1.** One packet construction only. No negotiation, no capability advertisement, no fallback.
- **R2.** The routing layer must be protected against an adversary with future quantum capability.
- **R3.** All routing information, including any filler, must be covered by authentication such that
  no part can be altered undetectably.
- **R4.** The packet must carry a time reference sufficient to bound its validity.
- **R5.** Per-hop key agreement must use key material that rotates on a schedule, so that compromise
  does not expose historical traffic indefinitely.
- **R6.** Key derivation must be domain-separated such that keys serving different purposes cannot
  collide or be substituted for one another.

### Threat Model

- **The harvest-now-decrypt-later adversary**, who records traffic and decrypts it once quantum
  capability exists. This adversary is the reason R2 exists and is currently unaddressed at the
  routing layer.
- **The node-key compromise adversary**, who obtains a node's long-term key by compromise, seizure, or
  legal process, and retroactively decrypts recorded traffic.
- **The active route manipulator**, who alters routing information to redirect or truncate a path.
- **The replaying adversary**, who resends a captured packet to observe where it emerges.

### Constraints

- **Per-hop key agreement inherently uses the node's published key.** Forward secrecy at this layer can
  come only from rotating that key, not from making it ephemeral.
- **Post-quantum key material is large**, and carrying it per hop consumes substantially more space
  than the classical equivalent — a direct cost against ADR-003's geometry budget.
- **The project has limited cryptographic review capacity.** A bespoke construction consumes review
  budget that an adopted one does not.
- **Any construction change is wire-breaking.**

---

## Alternatives Considered

### Alternative A — Retain the bespoke construction and repair it

Keep the existing design, fix the open questions: make the post-quantum variant mandatory, verify and
correct the filler authentication, add a time reference, introduce key rotation.

**Advantages.** Preserves work already done and understood by the maintainer, which for a
single-maintainer project is a substantial practical benefit — familiarity is a real asset. Each fix is
individually well-understood and contained. It permits choices tailored to this system's specific
needs, including the per-hop delay instruction of ADR-004, without negotiating them against another
project's design. It carries no dependency on an external project's release cadence or direction.

**Disadvantages.** The construction remains unreviewed, and the fixes do not change that. This project
has one maintainer and no independent cryptographic review, which is precisely the situation in which
bespoke constructions accumulate subtle defects — the open filler question is an existing instance, and
its presence suggests others may exist that have not been noticed. Every future change reopens the
question of whether the construction is still correct.

### Alternative B — Adopt an established packet construction

Replace the bespoke construction with one from a mature project that has been independently reviewed
and is in production use, adapting it only where this system's requirements genuinely differ.

**Advantages.** Inherits review that this project cannot afford to buy, which is the single largest
available improvement in cryptographic assurance per unit of effort. Existing test vectors permit
validation against a reference rather than only against itself, which is the strongest available check
on format correctness. Established constructions already handle the epoch and rotation questions,
because production mix networks encountered them years ago. It reduces the surface a future external
audit must cover, making that audit cheaper and more productive.

**Disadvantages.** Adaptation is required, and adaptation is where adopted designs acquire novel
defects — a modified construction has neither the original's review nor a bespoke design's coherence.
The delay instruction of ADR-004 and any per-hop directives may not fit an existing structure without
change. It introduces a dependency on another project's decisions, and divergence over time is likely.
The migration is larger than repairing in place, and the maintainer's familiarity advantage is lost.

### Alternative C — Retain the bespoke construction but subject it to formal analysis

Keep the existing design and its repairs, and additionally produce machine-checked models of the
construction and its key derivation.

**Advantages.** Addresses the review deficit directly rather than by proxy, and produces an artefact —
a formal model — that is itself durable and re-checkable as the design evolves. It preserves the
tailoring advantage of A. Formal analysis of protocol constructions is now standard practice in mature
projects, so this aligns the project with the norm it aspires to.

**Disadvantages.** Formal modelling of a packet construction is substantially harder than modelling a
handshake, and the properties that matter most here — unlinkability across hops — are not the ones
these tools express most naturally. It is a large effort with an uncertain completion date, and it does
not validate the *implementation*, only the design. It also does not provide test vectors or a
reference to check against.

---

## Decision

Zero Protocol Version 2 adopts **a single mandatory packet construction with post-quantum protection
at the routing layer**, with no negotiation and no classical-only fallback.

On the bespoke-versus-adopted question, the decision is to **evaluate adoption of an established
construction as the default position, and to justify retention of the bespoke construction explicitly
if evaluation finds adoption unworkable.** The burden of proof rests on retention, not on adoption.
This evaluation is a Phase 2 deliverable and its outcome is recorded in a superseding or amending ADR.

Additional decisions, which hold under either outcome:

- **Node key material used for per-hop agreement rotates on a schedule**, with the current and next
  key published, a grace period during which the previous key is retained for in-flight packets, and
  destruction thereafter.
- **The packet carries a key epoch**, which both selects the key material and bounds the packet's
  validity period.
- **No key material other than long-term node identity keys is fixed in the client.** Identity keys
  are pinned; the keys used for packet processing are discovered and rotate.
- **All routing information, including filler, is covered by authentication**, and this is verified
  explicitly rather than assumed.
- **Key derivation is domain-separated with prefix-free labels**, one label per purpose.

---

## Why This Decision Was Chosen

The mandatory-post-quantum decision is the clearest of the three and requires the least argument. A
negotiated security property is not a security property: an adversary who can influence negotiation
selects the weaker option, and an adversary who merely observes learns which option was selected. The
negotiation therefore delivers a downgrade surface and an anonymity partition in exchange for
compatibility with nodes that do not support the stronger option — and the correct treatment of such
nodes is to require them to upgrade, not to weaken every packet that touches them. This also corrects
a claim: the system currently describes itself as post-quantum while its routing layer is not, and no
amount of transport-layer post-quantum protection compensates for routing information that a future
adversary can read.

The bespoke-versus-adopted question is harder, and the decision deliberately does not settle it
outright, because settling it correctly requires information the project does not yet have — namely
whether an established construction can accommodate the per-hop delay instruction of ADR-004 without
modification. What the decision does settle is where the burden of proof lies.

That allocation is the substantive choice. The default assumption in most projects is that an existing
construction is retained unless something forces a change, and here that default is wrong. This project
has one maintainer, no independent cryptographic review, and an already-identified open question in the
existing construction that would, if answered badly, permit route manipulation. In that situation the
scarce resource is not implementation effort but *review*, and adoption is the only available way to
obtain review at a cost the project can pay. A bespoke construction is a standing liability
proportional to how long it goes unreviewed, and this one has gone unreviewed since inception.

Alternative C is genuinely attractive and is not rejected so much as deferred. Formal analysis is the
right long-term answer and should happen regardless of which construction is used — a model of an
adopted construction is as valuable as a model of a bespoke one. It was not chosen as the primary
answer because it is a long effort with an uncertain endpoint, it does not produce test vectors, and it
validates a design rather than an implementation. Adoption delivers review, vectors, and a reference
implementation immediately; formal analysis delivers a stronger but narrower assurance later. The
project should do both, in that order.

The key-rotation decision follows from a property of this class of construction that is easy to
overlook: the per-hop key agreement uses the node's published key, so there is no ephemeral contribution
on the node's side and therefore no forward secrecy from the construction itself. Forward secrecy at
this layer can come only from the key ceasing to exist. Version 1 has no rotation schedule and fixes
seed-node keys in the client, which means those keys can never rotate without a client update and are
effectively permanent. Rotation is therefore not an enhancement but the only available source of a
property the system is generally assumed to have.

---

## Consequences

### Benefits

- The routing layer gains post-quantum protection, so a recording adversary with future quantum
  capability cannot reconstruct paths. This is currently the largest unaddressed exposure in the
  cryptographic design.
- The capability-negotiation partition and its associated downgrade surface are removed.
- Node key compromise stops exposing historical traffic indefinitely; exposure is bounded by the
  rotation period and grace window.
- A key epoch in the packet provides the time reference that replay protection and key selection both
  require.
- Under adoption, the construction gains independent review and validatable test vectors — assurance
  the project cannot otherwise obtain.

### Tradeoffs

- Post-quantum key material at the routing layer is substantially larger than the classical
  equivalent, consuming geometry budget and reducing payload capacity or increasing packet size.
- Mandatory post-quantum excludes nodes that cannot support it, which at current network size is a
  meaningful fraction of a very small network.
- Key rotation requires operational discipline from node operators and a working key-distribution path,
  neither of which currently exists.
- Under adoption, the maintainer's familiarity with the existing construction is lost, and a dependency
  on another project's direction is acquired.

### Risks

- **The filler authentication question remains open.** If the existing construction does not cover the
  filler, route manipulation may be possible today. This must be resolved before any decision is
  ratified, and it is the highest-priority verification item in this ADR.
- **Adaptation risk under adoption.** A modified construction inherits neither the original's review nor
  a coherent bespoke design. If ADR-004's delay instruction cannot be accommodated cleanly, adoption may
  deliver less assurance than it appears to.
- **Rotation introduces failure modes.** Clients holding stale key material, grace periods that are too
  short for in-flight packets, and operators who fail to rotate are all new sources of breakage that a
  static key does not have.
- **Post-quantum size cost may force geometry changes** that ADR-003 has not budgeted for, requiring
  the two decisions to be reconciled.

---

## Security Impact

Extends post-quantum protection to routing information, addressing the harvest-now-decrypt-later
adversary at the layer that determines who talks to whom. Removes a negotiation-based downgrade
surface and the associated partition.

Bounds the consequence of node key compromise in time, converting an unlimited retrospective exposure
into one limited by the rotation period.

Provides the time reference on which ADR-012's replay protection depends; without it, replay
protection can only be bounded by count, which is defeatable by volume.

Under adoption, materially raises assurance in the construction's correctness — the least quantifiable
but possibly largest security effect of this decision.

## Performance Impact

Packet size increases from carrying post-quantum key material at the routing layer, with a direct cost
to bandwidth and, given constant-rate emission, to effective throughput.

Per-hop processing cost increases from the additional key-agreement operation. On the modest relay
hardware currently in use, this is a meaningful addition to a cost already dominated by public-key
operations.

Key rotation imposes a periodic distribution cost on the directory and a small validation cost on
clients.

## Implementation Impact

Affects packet construction and processing, key derivation, node key management, directory publication
of key material, and client key selection.

Requires new capabilities: scheduled key rotation with publication and grace-period handling; epoch
selection and validation; and, under adoption, integration of an external construction.

Renders obsolete the capability-negotiation mechanism, the classical-only construction path, and fixed
key material in the client.

## Migration Impact

Wire-breaking and among the most disruptive changes in Version 2. It cannot be staged by node, since
mixed capability is exactly the negotiated state being eliminated.

Key rotation additionally requires operational readiness across all nodes before the transition — a
node that cannot rotate cannot participate — so this change has a deployment prerequisite that the
others do not.

Bundles under ADR-015, and is likely to be the change that determines the transition's timing.

---

## Related Findings

**Resolves:**
- `ZP-C-22` — no key rotation and a classical-only default routing layer; the principal finding here.
- `ZP-M-04` — filler authentication, which this decision requires be verified explicitly rather than
  assumed.
- `ZP-L-06` — nonce derivation fragility, addressed by domain-separated derivation.
- `ZP-M-23` — the unused forward-secrecy mechanism, superseded by key rotation as the actual source of
  the property.

**Substantially addresses:**
- `ZP-M-05` — routing capacity, in that the construction must accommodate ADR-004's instruction.
- `ZP-H-25` — replay window bounding, by providing the epoch that ADR-012 requires.

**Constrains but does not resolve:**
- `ZP-C-01`, `ZP-H-02` — geometry and integrity placement, settled in ADR-003 and assumed here.
- `ZP-M-20`, `ZP-M-21` — post-quantum library maturity and key hygiene, which mandatory post-quantum
  makes more consequential.

## Related ADRs

- **Depends on:** ADR-003 (geometry, and the capacity for post-quantum key material), ADR-004 (the
  delay instruction the construction must carry).
- **Depended on by:** ADR-012 (replay protection requires the epoch), ADR-006 (the return path shares
  the construction), ADR-009 (the directory must publish rotating key material).
- **Related:** ADR-007 (handshake construction faces the same bespoke-versus-adopted question and
  should be decided consistently).

## Future Work

- Resolve the filler authentication question. This is a verification task and blocks ratification.
- Evaluate established constructions against this system's requirements, specifically whether the
  per-hop delay instruction can be accommodated without modification. Record the outcome in an
  amending ADR.
- Determine the key rotation period, balancing forward-secrecy exposure against operational burden on
  operators.
- Produce formal models of the construction once the bespoke-versus-adopted question is settled,
  pursuing Alternative C's benefit regardless of the outcome.
- Reconcile post-quantum size cost with ADR-003's geometry budget.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Bespoke-versus-adopted question deliberately left open with the burden of proof allocated to retention. |
