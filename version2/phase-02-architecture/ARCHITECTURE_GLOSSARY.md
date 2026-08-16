# Zero Protocol Version 2 — Architecture Glossary

**Document type:** Normative definitions
**Status:** **Provisional**
**Version:** 0.1
**Date:** 2026-07-28

---

## 1. Use

Definitions here are normative. Where a term defined here appears in any Version 2 document, it carries
this meaning and no other.

Several terms are defined **against** a common but incorrect usage, because that usage caused a
documented defect. Those definitions carry a *Distinguish from* note. These are the definitions most
worth reading.

Terms are alphabetical. Cross-references are in *italics*.

---

## 2. Definitions

**Activity context** — The **registrable domain of the destination the client was asked to reach**. Destinations
sharing a registrable domain constitute one context and share one *path*; destinations under different
registrable domains MUST NOT share a path within a rotation interval. Where no name is available, the
destination address is the context. An explicit isolation credential supplied by the requesting party
takes precedence over the derived context. The unit of *isolation*. Normative source: ADR-017.

**Adversary class** — A set of capabilities, not an identity or an organisation. Adversaries are
defined by what they can observe and do. *Distinguish from:* a description such as "a state actor,"
which specifies no capability and cannot be designed against.

**Anonymity** — The property that a user is indistinguishable from other users of the network with
respect to their activity. Anonymity is bounded by the size of the set within which the user is
indistinguishable, and therefore by network *scale*. *Distinguish from:* *unlinkability*, which is a
property of the protocol's mechanisms; anonymity additionally requires a population. A protocol can
provide unlinkability and no anonymity.

**Authority** — A party whose signature contributes to attesting network *membership*. Authorities MUST
be operated by distinct parties in distinct jurisdictions; the security property is the independence of
the signers, not the signature threshold itself.

**Authority set** — The collection of *authorities* whose signatures a client accepts, at a defined
threshold. Ships with the client. *See also:* *trust root*.

**Client** — The party originating traffic. Trusted by the architecture; a compromised client is out of
scope.

**Circuit** — See *path*. The terms are used interchangeably in Version 2 documentation, with *path*
preferred. *Note:* in Version 1 "circuit" implied relay-held state; in Version 2 it MUST NOT, because
relays are *stateless*.

**Cover traffic** — Traffic emitted to make the *emission schedule* independent of real traffic. Cover
traffic MUST be indistinguishable from real traffic at every hop, and its category MUST be discernible
only to the final recipient. *Distinguish from:* padding added alongside real traffic, which permits
recovery of the real pattern by subtraction and provides no correlation resistance.

**Delay class** — One of a small set of per-hop delay distributions, selected by *protection level* and
carried inside the encrypted *routing information*. The number of classes MUST be the minimum the level
structure requires, because a *path participant* can classify a client's delay class statistically over
many packets.

**Directory** — The system by which a client learns network *membership*. The protocol's *trust root*
and its most consequential component: an adversary who determines a client's directory view chooses the
client's entire *path*.

**Discovery** — Peer-to-peer learning of reachable nodes. Discovery provides *reachability* and MUST
NOT provide trust. A node learned only through discovery MUST NOT be selectable until attested in
verified *membership*. *Distinguish from:* the *directory*. Conflating them is what makes eclipse a
path-selection attack rather than an availability problem.

**Emission schedule** — The memoryless timing process governing when a client sends. Real traffic is
substituted into scheduled emissions; it MUST NOT cause emission outside the schedule.

**Entry** — The first node in a *path*. Learns the client's network address and nothing else. The only
role that knows who the client is.

**Epoch** — A bounded period of time identifying which key material a packet was constructed against.
Bounds both *replay* validity and key rotation; the two MUST be chosen together. Carried in every
packet.

**Exit** — The final node in a *path* carrying traffic to the public internet. Learns the destination
and the traffic content; MUST NOT learn the client's address, and MUST NOT be able to associate the
client's distinct *activity contexts*.

**Fail closed** — The requirement that any protocol failure results in no traffic rather than in
degraded or unprotected traffic. Protections MUST be established before the tunnel carries traffic and
MUST persist through abnormal termination.

**Forward secrecy** — The property that compromise of key material does not expose traffic recorded
before the compromise beyond a bounded window. At the *routing* layer this can come only from key
material rotating and being destroyed, because per-hop key agreement uses the node's published
material and has no node-side ephemeral contribution.

**Hidden service** — A service reachable within the network without disclosing its network location.
Identified by an address that uniquely determines its identity key.

**Introduction point** — A node through which a client initiates contact with a *hidden service*. Knows
that it serves an unidentified service; MUST NOT learn which service or where it is.

**Invariant** — A property that MUST hold in every conforming implementation at all times. Violation
makes an implementation non-conforming regardless of other considerations. *Distinguish from:* a
requirement or a goal, which may be traded off. An invariant may not.

**Isolation** — The separation of a user's *activity contexts* onto distinct *paths* so they cannot be
associated at the *exit*. A correctness requirement applied at every *protection level*, never a
protection option.

**Loop traffic** — *Cover traffic* returning to its originator, so that suppression by an intermediate
node is detectable.

**Membership** — The set of nodes a client believes exist, with their identities and selection weights.
Accepted only with signatures from the *authority set* threshold, within a validity period, at a
non-regressing version.

**Mix** — A *relay* that additionally applies a sender-specified delay. Functionally distinct from a
relay; MUST NOT be distinguishable from one to an observer.

**Node** — Any participant that processes protocol traffic on behalf of others. Occupies exactly one
*role* in a given *path*.

**Node identity** — A node's long-term key. The thing to which attestation, selection eligibility, and
history attach. Distinct from the key material used in packet processing, which rotates by *epoch* and
MUST NOT be pinned.

**Path** — An ordered sequence of nodes through which a client sends. Exists in the client's state and,
at each node, only as key material — never as an association between a predecessor and a successor.
*Preferred over:* "circuit".

**Path participant** — An *adversary class*: a party operating one or more nodes in a path.

**Post-quantum** — Resistant to an adversary who records traffic now and later acquires quantum
capability. In Version 2 this MUST apply to the *routing* layer, not only to the hop handshake, because
routing information determines the association the protocol exists to hide.

**Protection level** — One of four user-selectable policies, forming a *trust ladder*. A level is a
policy selection, not a protocol selection: all levels use the same protocol, packet construction,
handshake, transport, and emission schedule. Level MUST NOT be observable to a link observer.
*Distinguish from:* a strength grade. The levels differ in which adversary they exclude, not in the
amount of a single quantity.

**Rate ladder** — A small discrete set of *emission schedule* rates. A client occupies one rung,
observing a minimum dwell time and rate-limited transitions. The occupied rung MUST be determined by
traffic volume and never by *protection level*, because a level-dependent rung makes level recoverable
from bandwidth.

**Reachability** — Whether a client can contact the network at all. Provided by *transport* and
*discovery*. Distinct from trust: a node may be reachable and not trusted.

**Relay** — An intermediate node forwarding traffic. Learns its predecessor and successor and nothing
else. MUST be *stateless*.

**Rendezvous point** — A node joining a client's path and a *hidden service*'s path. Learns that it
joins two paths; MUST NOT learn either party's identity or location.

**Replay** — Resending a captured packet. In a mixing network, replay is the mechanism of the classical
tracing attack: an adversary injects a known packet into a *mix* and observes which output corresponds
to it. *Distinguish from:* duplication, which is a reliability concern.

**Role** — The position a node occupies in a given *path*: *entry*, *relay*, *mix*, *exit*,
*introduction point*, or *rendezvous point*. A node MAY be eligible for several roles across different
paths, but occupies exactly one in any given path. Role MUST NOT be observable from the traffic a node
carries.

**Routing information** — The portion of a packet directing it through the *path*. Each hop can read
only its own instruction. Authenticated in full, including any filler region. Carries the next hop, the
delay to apply, and the *epoch*.

**Scale** — The number of independently operated nodes and the diversity of their operators and
jurisdictions. A precondition of every *anonymity* property in the architecture, not a mechanism of it.
No protocol change substitutes for scale.

**Stateless** — Of a *relay*: retaining no association between traffic received from one peer and
traffic sent to another. A relay holding such an association is a linking oracle regardless of the
packet construction's properties.

**Trust ladder** — The organising principle of the *protection levels*: each level removes exactly one
party from the set the user must trust. Gives each level a one-sentence description a user can
evaluate — *who can still deanonymise you*.

**Trust root** — The *authority set* keys shipped with the client. MUST NOT be established by first
contact.

**Unlinkability** — The property that a packet arriving at a node cannot be associated by content with
the packet departing it. A property of the protocol's mechanisms. *Distinguish from:* *anonymity*,
which additionally requires a population.

**Wire image** — Everything about the protocol's traffic that is observable to a party who does not
hold its keys: sizes, timing, rates, framing, and any structure. Version 2 presents **one** wire image.

---

## 3. Deprecated terminology

Terms from Version 1 documentation that MUST NOT be used in Version 2, with their replacements.

| Deprecated | Use instead | Reason |
|---|---|---|
| "Security level" | *Protection level* | "Security" implies a single quantity; the levels differ in which adversary they exclude |
| "Circuit state" (at a relay) | — | Relays are *stateless*; the concept must not exist |
| "Decentralised directory" | *Directory* with its actual trust posture stated | Version 1 described a single authority as decentralised |
| "Post-quantum" (unqualified) | *Post-quantum* with the layer named | Version 1's claim covered the handshake, not *routing* |
| "Cover traffic" for additive padding | *Cover traffic* only where substituting | Additive padding provides no correlation resistance |
| "Anonymity" (unqualified) | *Anonymity* with the *scale* condition stated | The property does not hold at current scale |

---

## 4. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial glossary, including deprecated Version 1 terminology. |
