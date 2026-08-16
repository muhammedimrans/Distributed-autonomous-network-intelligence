# Zero Protocol Version 2 — Architecture Specification

**Document type:** Authoritative architecture specification
**Status:** **Provisional — no section ratified** (see `README.md` §2)
**Version:** 0.1
**Date:** 2026-07-28
**Editor:** Chief Protocol Architect

---

## 0. About this document

This is the highest-level technical specification of Zero Protocol Version 2. It describes what the
protocol **is**. It does not describe how it is implemented.

### 0.1 Normative language

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**,
**SHOULD NOT**, **RECOMMENDED**, **MAY**, and **OPTIONAL** are to be interpreted as described in
RFC 2119 and RFC 8174, when and only when they appear in capitals.

Statements not expressed in normative language are explanatory and carry no requirement.

### 0.2 Section status

Every section carries a status line naming its governing decisions and one of:

- **[Provisional]** — derives from a Draft ADR with no outstanding blocker.
- **[Pending Ratification: `ZP-x-nn`]** — derives from an ADR blocked on an unresolved finding. The
  requirements stated MAY change when that finding is settled.
- **[Pending Decision: ADR-nnn]** — the governing ADR deliberately left a choice open. This
  specification states the constraint the eventual answer must satisfy, and MUST NOT be read as
  stating the answer.

Requirements in a section marked *Pending Ratification* or *Pending Decision* are not yet binding on
implementation. They are binding on design: no Phase 3 work may contradict them, and any Phase 3 work
that depends on them MUST record that dependency.

### 0.3 Precedence

Where this specification and an ADR conflict, the ADR governs and this specification is in error and
MUST be corrected. Where this specification and an implementation conflict, this specification governs
and the implementation is incorrect. Where this specification and Version 1 documentation conflict,
this specification governs.

---

## 1. Introduction

**Governing decisions:** process rules in `version2/README.md`; ADR-015.
**Status:** [Provisional]

### 1.1 Purpose

Zero Protocol is an anonymity network that carries network traffic between a client and a destination
such that no single party learns both the client's identity and the destination, and such that an
adversary observing the network cannot recover that association by analysis of traffic patterns.

This specification defines the protocol's architecture: its roles, its invariants, its trust
relationships, its security properties, and the precise limits of those properties.

### 1.2 Scope

**In scope.** Protocol roles and their responsibilities; the properties of packets, circuits,
transports, and traffic; the trust model and its root; privacy levels and their guarantees; security
invariants and architectural constraints; the conditions under which each stated property holds.

**Out of scope.** Byte layouts, field encodings, algorithm and parameter selection, source
organisation, interfaces, libraries, languages, performance targets, deployment procedure, and
implementation sequencing. Where a value is architecturally significant, this specification states the
constraint the value MUST satisfy and defers the value itself.

### 1.3 Goals

- **G1 — Routing unlinkability.** No party other than the client SHOULD be able to associate a packet's
  origin with its destination.
- **G2 — Traffic-analysis resistance.** An adversary observing both the client's link and the
  destination-side link SHOULD NOT be able to associate them by timing or volume.
- **G3 — Post-quantum confidentiality.** Traffic recorded today SHOULD remain confidential against an
  adversary who later acquires quantum capability.
- **G4 — Path integrity.** A client MUST NOT construct a path whose composition an adversary chose.
- **G5 — Indistinguishability of users.** Users MUST NOT be separable into observable classes by their
  choice of protection level or by any other protocol-visible configuration.
- **G6 — Honest claims.** Every security property this specification asserts MUST hold at the
  configuration in which the protocol is delivered, or MUST be stated with the condition it requires.

### 1.4 Non-goals

- **N1 — Endpoint security.** Zero Protocol does not protect a compromised client or a compromised
  destination.
- **N2 — Content protection at the destination.** Traffic leaving the network to the public internet is
  subject to whatever protection that traffic carries itself.
- **N3 — Guaranteed availability.** Zero Protocol makes no availability guarantee against an adversary
  who can block network access.
- **N4 — Anonymity at insufficient network scale.** Every anonymity property in this specification is
  bounded by the number of independently operated nodes. At small scale these properties do not hold,
  and this specification does not claim otherwise (see §2.6, `ZP-M-86`).
- **N5 — Deniability.** Zero Protocol does not attempt to make a user's participation in the network
  deniable, only their activity within it unlinkable.

### 1.5 Protocol philosophy

Five principles govern the architecture. They are stated because they resolve questions this document
does not anticipate.

**P1 — One of everything.** One packet construction, one handshake, one wire image, one authentication
model, one replay model, one routing model. Every alternative is a downgrade target, an
anonymity-set partition, and an additional surface to review. Where a second mechanism appears
necessary, the correct response is first to establish why one cannot serve.

**P2 — No fallback.** A mechanism that degrades to a weaker mechanism on failure provides the weaker
mechanism's guarantee, because an adversary induces the failure. Failure MUST be failure.

**P3 — Variation off the wire.** Necessary variation MUST be confined to state an observer cannot
read. What a user chooses MUST NOT be what an observer sees.

**P4 — Claims bounded by configuration.** A property is claimed only for the configuration in which it
is delivered. A property that holds only at a network scale not yet reached is stated with that
condition attached.

**P5 — Review capacity is a security resource.** The project's capacity to review its own design is
finite and is the binding constraint on assurance. Architectural choices that reduce reviewable
surface have a security value, and choices that increase it have a security cost, independent of their
other merits.

### 1.6 Versioning policy

**Status:** [Provisional] — ADR-015

- The protocol has a single version identifier applying to the whole protocol. Subsystems MUST NOT
  carry independent versions.
- Nodes and clients MUST enforce a hard version floor. A peer below the floor MUST be rejected.
- There MUST NOT be a version negotiation mechanism. A protocol able to speak two versions can be
  induced to speak the older, which contradicts P2.
- Breaking changes MUST be bundled into as few coordinated transitions as possible, so that
  distinguishable populations exist for the shortest possible time.
- Non-breaking changes MAY be deployed independently and SHOULD NOT be held for a coordinated
  transition.
- The versioning policy is justified by current network scale and MUST be re-evaluated as scale
  changes (ADR-015 §Future Work).

---

## 2. Threat Model

**Governing decisions:** ADR-007, ADR-009, ADR-010, ADR-013.
**Status:** [Provisional]
**Full treatment:** `THREAT_MODEL.md`. This section is a summary and is subordinate to it.

### 2.1 Adversary classes

| Class | Designation | Capability |
|---|---|---|
| Link observer | **A-LINK** | Observes traffic on one network link |
| Two-vantage observer | **A-TWO** | Observes two links, including client-side and destination-side |
| Global passive observer | **A-GPA** | Observes all links simultaneously |
| Path participant | **A-NODE** | Operates one or more nodes in a path; sees all traffic they process |
| Active network adversary | **A-ACTIVE** | Modifies, injects, drops, delays, or replays traffic on any link |
| Directory adversary | **A-DIR** | Influences what a client believes about network membership |
| Sybil adversary | **A-SYBIL** | Creates many identities to occupy a disproportionate share of selection |
| Censor | **A-CENSOR** | Blocks traffic, and probes servers to identify them |
| Quantum adversary | **A-QUANTUM** | Records traffic now; acquires quantum capability later |
| Resource adversary | **A-DOS** | Consumes protocol resources to deny service |
| Local adversary | **A-LOCAL** | Executes code on the client device without full compromise |
| Compulsion adversary | **A-LEGAL** | Compels an operator to disclose or act |

### 2.2 Capabilities assumed

Every adversary class is assumed able to: read all traffic on links it observes; know the protocol
specification in full; operate nodes; and select which parts of the network to observe. No adversary
is assumed able to break the cryptographic primitives the protocol relies on, except A-QUANTUM, which
is assumed able to break classical public-key cryptography but not lattice-based key encapsulation.

### 2.3 Trust assumptions

- The client device is trusted. A compromised client is out of scope (N1).
- Cryptographic primitives are trusted within their stated security assumptions.
- The directory authority set is trusted to the extent of the signature threshold, and MUST NOT be
  trusted beyond it (§9).
- No individual node is trusted. The architecture MUST NOT contain a property that depends on any
  single node behaving correctly.
- Node operators are trusted not to collude beyond the fraction the path diversity constraints assume,
  and this assumption is explicitly unverifiable by clients.

### 2.4 Security goals against each adversary

| Adversary | Goal |
|---|---|
| A-LINK | Learns nothing about content, destination, path position, protection level, or activity pattern |
| A-TWO | Cannot associate the two links they observe |
| A-NODE | Cannot associate its input with its output; cannot learn both endpoints |
| A-ACTIVE | Cannot modify traffic undetectably; cannot force a weaker configuration |
| A-DIR | Cannot determine a client's view of network membership below the signature threshold |
| A-CENSOR | Cannot identify a node by probing it |
| A-QUANTUM | Cannot recover routing or content from recorded traffic |
| A-DOS | Cannot deny service at a cost lower than the defender's |

### 2.5 Out-of-scope threats

Endpoint compromise; destination-side logging; traffic analysis of content the user themselves
discloses; legal compulsion of the user; physical surveillance; and denial of network access by an
adversary who controls the user's only network path.

### 2.6 The scale precondition

**All anonymity goals in §2.4 are conditional on network scale.** Anonymity derives from the size of
the set a user is indistinguishable within, and that set is bounded by the number of independently
operated nodes and by the diversity of their operators and jurisdictions.

At the scale of the Version 1 reference deployment, no anonymity goal in this specification holds
(`ZP-M-86`). This is a precondition of the architecture, not a limitation of it: no protocol change
substitutes for independent operators. Implementations MUST surface the current network scale to
users so that users can assess whether the conditions for the stated guarantees are met.

---

## 3. Protocol Overview

**Governing decisions:** ADR-001, ADR-002, ADR-006, ADR-014.
**Status:** [Ratified] — `ZP-C-12` **Confirmed** (RS-01); architecture unchanged, implementation diverges

> **Resolved (RS-01, 2026-07-29).** `ZP-C-12` is **Confirmed**: connection-oriented traffic is dispatched
> to a direct path to the exit and does not traverse the onion construction. This section's architecture is
> unchanged and correct; the implementation diverges from it. See `PHASE_2_5_RATIFICATION_RESULTS.md` §RS-01.

### 3.1 High-level architecture

A **client** originates traffic. Traffic is carried through a **path** of nodes to either an **exit**,
which forwards it to the public internet, or to a **hidden service**, which is reached through a
rendezvous within the network. Nodes learn about one another and about network membership through a
**directory** whose contents are signed by an **authority set**.

The protocol carries all traffic in fixed-size **packets** emitted on a **schedule** that is
independent of the traffic being carried, so that observed traffic reveals nothing about real traffic.

### 3.2 Protocol layers

The architecture is layered. Each layer MUST depend only on the layer below it, and MUST NOT require
the layer below to distinguish traffic classes it carries.

| Layer | Responsibility |
|---|---|
| **Application interface** | Accepts traffic from the user's applications; applies isolation policy |
| **Scheduling** | Emits on a traffic-independent schedule; substitutes real traffic into scheduled emissions |
| **Circuit** | Establishes and maintains paths; supplies return routing |
| **Packet** | Constructs and processes fixed-size packets; per-hop routing and confidentiality |
| **Transport** | Carries packets between adjacent nodes; provides obfuscation and reachability |

The transport layer MUST NOT be able to distinguish packet categories. The packet layer MUST NOT be
able to distinguish protection levels except through the delay parameter (§5.3). The scheduling layer
MUST NOT allow real traffic to influence emission timing (§12).

### 3.3 Node roles

A node occupies exactly one role in a given path. A node MAY be eligible for several roles across
different paths.

| Role | Position | Learns | MUST NOT learn |
|---|---|---|---|
| **Entry** | First | The client's network address | The destination; the path beyond the next hop |
| **Relay** | Intermediate | Its predecessor and successor | Either endpoint; the traffic content |
| **Mix** | Intermediate | Its predecessor and successor; the delay it is instructed to apply | Either endpoint; the traffic content |
| **Exit** | Final | The destination and the traffic content | The client's network address or identity |
| **Introduction point** | Hidden service | That it serves an unidentified service | Which service; the service's location |
| **Rendezvous point** | Hidden service | That it joins two circuits | Either party's identity or location |

A **Mix** is a Relay that additionally applies a sender-specified delay. The distinction is functional,
not structural: mixes and relays MUST be indistinguishable to an observer, and a node's role in a path
MUST NOT be observable from the traffic it carries.

### 3.4 Client responsibilities

A client MUST:

- select paths using network-wide weights and diversity constraints (§9.4), never using its own
  observations to weight selection;
- construct packets such that every packet is indistinguishable from every other (§5, §6);
- sample per-hop delays and encode them in the packet (§5.3);
- emit on a traffic-independent schedule and substitute real traffic into scheduled emissions (§12);
- supply return routing to the far end (§7.4);
- isolate distinct activity contexts onto distinct paths (§11.3);
- verify the directory's signature threshold before using any network membership information (§9.2);
- fail closed: on any protocol failure, the client MUST NOT emit traffic outside the tunnel (§16);
- surface, rather than silently relax, any condition under which a stated guarantee does not hold.

A client MUST NOT: adapt its protection level automatically; accept a protection level change from
software rather than a person; or accept unauthenticated network membership information under any
circumstance.

### 3.5 Relay responsibilities

A relay MUST:

- process each packet without reference to any other packet, and without retaining state that
  associates its predecessor with its successor (§7.2);
- apply the delay the packet specifies, and reject a packet specifying a delay beyond the
  network-wide maximum rather than clamping it (§5.3);
- reject packets outside their validity period (§13);
- reject unauthenticated initiations without a distinguishable response (§8.4);
- forward cover and real traffic identically, being unable to distinguish them (§12.4);
- never terminate abnormally on any network input (§16).

A relay MUST NOT retain per-circuit state, advertise its own delay parameters, or distinguish
protection levels.

### 3.6 Exit responsibilities

An exit MUST:

- enforce egress policy through a single enforcement point that every egress path traverses (§11.2);
- allocate flow resources per client such that no client can exhaust them (§11.4);
- randomise flow attributes so that a single client's flows are not groupable by an observer of the
  exit's onward link (§11.4);
- perform name resolution on behalf of the client, with resolution state isolated per activity context
  (§11.5);
- authenticate return traffic to the client (§6.5).

An exit MUST NOT learn the client's network address, and MUST NOT be able to associate distinct
activity contexts originating from the same client (§11.3).

### 3.7 Hidden service responsibilities

A hidden service MUST:

- be identified by an address that uniquely determines its identity key (§10.3);
- publish reachability information under a derived identifier that a storing node cannot associate
  with the service (§10.4);
- reach clients through a rendezvous that reveals the service's location to no party (§10.5);
- require demonstrable client effort before accepting an introduction (§10.6);
- construct its circuits using the same handshake and packet construction as all other traffic, and
  produce traffic indistinguishable from all other traffic (§10.7).

---

## 4. Privacy Model

**Governing decisions:** ADR-002, with L3 dependent on ADR-013 and L4 dependent on ADR-011 and ADR-014.
**Status:** [Ratified] for the level structure and L1–L2. L3 and L4 carry Conditional classifications
per Security Model §7 and §10; `ZP-C-28` is **Confirmed** (RS-04), so L3's correlation resistance is
not delivered by the current implementation and is stated as a target property only.

### 4.1 Model

Zero Protocol defines four protection levels. The levels form a **trust ladder**: each level removes
exactly one party from the set the user must trust. The levels do not differ in strength of a single
quantity; they differ in which adversary they exclude.

A level is a **policy selection**, not a protocol selection. All levels use the same protocol, the same
packet construction, the same handshake, the same transport, and the same emission schedule (§5.2).

### 4.2 Level definitions

#### L1

- **Removes trust in:** the local network — the user's network operator, local network, and any
  observer of the client's access link.
- **Continues to trust:** the entry node, which observes both the client's address and the destination.
- **Provides (Guaranteed):** confidentiality and integrity of traffic against A-LINK on the client's access link;
  concealment of destination from A-LINK; indistinguishability from all other Zero Protocol users on
  the access link (§5.2).
- **Does NOT provide:** anonymity against the entry node; resistance to A-TWO; resistance to A-NODE.
- **Note.** L1 differs from the other levels in kind rather than degree. It MUST be presented as a
  distinct category and MUST NOT be presented as the base of a strength ladder (ADR-002).

#### L2

- **Removes trust in:** the entry node.
- **Continues to trust:** that no adversary observes both the client's link and the destination-side
  link.
- **Provides (Guaranteed):** everything L1 provides, plus that no single node in the path learns both the
  client's address and the destination (G1).
- **Does NOT provide:** resistance to A-TWO or A-GPA, because no mixing delay is applied.

#### L3 — default

- **Removes trust in:** timing. This is the level at which the protocol's traffic-analysis resistance
  is claimed.
- **Continues to trust:** the exit, which observes the destination.
- **Provides (Conditional — see Security Model §10):** everything L2 provides, plus resistance to correlation by A-TWO through
  sender-specified mixing delay (§5.3) and traffic-independent emission (§12).
- **Does NOT provide:** concealment of the destination from the exit; resistance to A-GPA at
  insufficient network scale (§2.6); resistance to website fingerprinting (§17.2); **full mixnet
  unlinkability** — low-latency interactive transport cannot achieve it, because latency requirements
  fundamentally permit timing correlation. This is a property of the transport class, not a defect of
  the reply-path design (final ARB decision E-01). Interactive traffic preserves Tor-class anonymity
  expectations.
- **L3 MUST be the default.** Levels below it MUST be presented as reductions in protection.
- **L3's mixing delay MUST be of a magnitude at which the stated resistance holds.** A delay
  insufficient to provide the property MUST NOT be delivered under a level claiming it (`ZP-H-32`).
  This entails materially higher latency than Version 1, and that consequence is accepted.

> **Resolved (RS-04, 2026-07-29).** `ZP-C-28` is **Confirmed**: emission is a fixed-period unconditional
> timer with no reference to any real-traffic queue. Cover is additive. `ZP-H-29`, `ZP-H-30`, and `ZP-H-31`
> are confirmed by the same evidence. ADR-021 settles the replacement ladder structure.

#### L4

- **Removes trust in:** the exit, by removing the exit. Traffic MUST NOT leave the network.
- **Continues to trust:** nothing further within the protocol's scope. Residual exposure is to A-GPA at
  scale and to long-term intersection analysis (§17.3).
- **Provides (Conditional — see Security Model §7, §10):** everything L3 provides, plus that no party observes both the client and a
  public-internet destination, because no such destination is contacted.
- **Does NOT provide:** protection against a hidden service that is itself adversarial; anonymity
  at insufficient network scale; resistance to long-term intersection analysis.
- **L4 is a functional restriction, not a performance tier.** It provides no additional delay over L3;
  it removes an adversary class.

> **Open.** `ZP-H-49` was not in the Phase 2.5 scope and remains unverified. Hidden-service work is
> sequenced after all-user changes per ADR-011; L4's stated value is contingent on this finding.

### 4.3 Level properties that MUST hold across all levels

- Protection level MUST NOT be observable to A-LINK (§5.2).
- Leak prevention MUST be applied at maximum strength at every level. It is a correctness requirement,
  not a protection option.
- Activity isolation MUST be applied at every level (§11.3).
- The emission rate ladder MUST be identical at every level, and the occupied rung MUST be determined
  by traffic volume, never by protection level (§12.3).

### 4.4 Level transitions

A level change is a security event and MUST be handled as one.

- A client MUST tear down all existing circuits on a level change.
- A client MUST delay rebuilding by a randomised interval, so that the transition is not a point event
  observable to the entry node.
- A client MUST select a new entry position on transitions into a level claiming timing resistance.
- A client MUST NOT change level automatically, for any reason, including degraded network conditions.
- A client MUST require confirmation from a person before changing level. Software on the client
  device MUST NOT be able to effect a level change (`ZP-M-73`).
- Downward transitions SHOULD require more explicit confirmation than upward transitions.

---

## 5. Wire Architecture

**Governing decisions:** ADR-001, ADR-004, ADR-005, ADR-007.
**Status:** [Ratified] — `ZP-C-12` **Confirmed** (RS-01); architecture unchanged, implementation diverges

### 5.1 The unified wire image

Zero Protocol presents a **single wire image**. All protection levels, all traffic categories, all
path lengths, and all node roles produce traffic that is identical in every observable respect except
those enumerated in §5.3.

### 5.2 Wire invariants

The following MUST hold identically for every client, at every protection level, at every hop:

| Invariant | Statement |
|---|---|
| **Packet size** | Every packet MUST be identical in size, on every link, for every path length, for every traffic category |
| **Path length** | Every packet MUST be padded to the maximum supported path length; actual path length MUST NOT be observable |
| **Construction** | One packet construction. No negotiation, no capability advertisement, no alternative format |
| **Handshake** | One handshake. No negotiation, no alternative, no fallback |
| **Transport** | One transport image per reachability context, selected by reachability and never by protection level |
| **Emission schedule** | One schedule distribution and one rate ladder, identical at all levels |
| **Traffic category** | Cover, loop, and real traffic MUST be indistinguishable at every hop |
| **Circuit identifiers** | Drawn from one uniform space; MUST NOT encode traffic type, level, or purpose |
| **Keepalive** | Folded into the emission schedule; MUST NOT be separately observable |
| **Discovery traffic** | Fetch cadence and query pattern MUST NOT vary by level |

### 5.3 Permitted variation

Variation between protection levels is confined to the following, in descending order of exposure. No
other variation is permitted.

| Channel | Visible to | Constraint |
|---|---|---|
| **Delay parameter** | A node in the path, statistically over many packets | Carried inside the authenticated, encrypted routing information. MUST NOT be visible to A-LINK. The number of distinct delay classes MUST be the minimum the level structure requires |
| **Post-entry path** | The entry node | Applies only at L1, where the entry node is already within the trusted set |
| **Egress permission** | Exit-tier nodes, by absence | Applies only at L4 |
| **Local policy** | No party | Any policy with no protocol-observable effect |

### 5.4 Timing invariants

- Emission MUST follow a schedule drawn from a memoryless distribution. Emission MUST NOT be periodic.
- Real traffic MUST NOT cause an emission outside the schedule.
- The observed emission rate MUST be independent of the real traffic rate.
- Rate changes MUST be confined to transitions between rungs of a discrete ladder, with a minimum dwell
  time, mandatory hysteresis, and evaluation only at traffic-independent decision epochs (§12.3).
- Per-hop delay MUST be drawn from a memoryless distribution. Any upper bound MUST be far enough into
  the distribution's tail that the memoryless property is not materially disturbed.

### 5.5 Routing invariants

- Routing information MUST be readable only by the hop it addresses.
- Routing information MUST be authenticated such that no part, including any filler, can be altered
  undetectably.
- Per-hop instructions MUST include the delay to apply and the key epoch.
- A node MUST NOT learn the path beyond its immediate successor, nor the path before its immediate
  predecessor.
- A node MUST NOT retain state associating a predecessor with a successor (§7.2).

### 5.6 Authentication invariants

- Every hop handshake MUST bind the node's long-term identity, such that only the holder of that
  identity can complete it.
- Key derivation MUST bind the complete handshake transcript, including the handshake type, with
  length-delimited inputs.
- There MUST be exactly one handshake type. There MUST NOT be a fallback.
- A node MUST be able to reject an unauthenticated initiation before performing any expensive
  operation.
- A node MUST NOT respond distinguishably to an initiation it cannot authenticate.

### 5.7 Forward secrecy requirements

- Node key material used for per-hop key agreement MUST rotate on a schedule.
- The current and next key epoch MUST be published; the previous epoch's material MUST be retained for
  a grace period sufficient for in-flight packets and MUST be destroyed thereafter.
- Only long-term identity keys MAY be pinned in a client. Key material used in packet processing MUST
  NOT be pinned and MUST be discoverable.
- Compromise of any node's key material MUST NOT expose traffic recorded outside the retention window.

### 5.8 Post-quantum requirements

- The routing layer MUST be protected against A-QUANTUM. Protection of the transport handshake alone
  is insufficient, because routing information determines the association the protocol exists to hide.
- Post-quantum protection MUST NOT be negotiated, advertised as a capability, or subject to fallback.
  A negotiated security property is not a security property (P2), and a capability distinction is an
  anonymity-set partition (P3).
- Key derivation MUST be secure unless both the classical and post-quantum components are broken.

---

## 6. Packet Architecture

**Governing decisions:** ADR-003, ADR-005, ADR-012.
**Status:** [Ratified] — `ZP-M-04` disproved (RS-03); ADR-005 Amendment 01 settles construction

> **Resolved (ADR-005 Amendment 01, 2026-07-29).** The construction question is settled: the forward path is
> **retained** (verified correct by RS-03) and the return direction **adopts single-use reply blocks** from an
> established specification. One construction, two directions.

This section does not define byte layouts, field positions, or encodings. Those are Engineering Design.

### 6.1 Packet model

A packet is a fixed-size unit comprising **routing information** and a **payload**. Every packet on
every link MUST be the same size. A packet carries traffic for exactly one path.

### 6.2 Routing responsibilities

Routing information MUST:

- address each hop in the path individually, such that each hop can read only its own instruction;
- be re-randomised at each hop, such that a packet arriving at a hop is not linkable by content to the
  packet departing that hop;
- carry, for each hop, the next hop's address, the delay to apply, and the key epoch;
- be padded to the maximum supported path length, so that actual path length is not observable;
- reserve capacity for future per-hop instructions (§17.1).

### 6.3 Authentication responsibilities

- Routing information MUST be authenticated at each hop, covering all of it including any filler
  region, such that no part can be altered undetectably.
- The payload MUST be integrity-protected **end to end**, verified by the final recipient.
- The payload MUST NOT be integrity-protected per hop. Per-hop payload authentication creates a
  confirmation channel: a node can modify a payload and observe rejection at the next hop, learning
  whether a packet belongs to a flow it is watching (`ZP-H-02`).

### 6.4 Payload responsibilities

- The per-hop payload transform MUST be length-preserving. A transform that changes payload size
  discloses path position and permits cross-link correlation by size alone (`ZP-C-01`).
- The payload MUST be padded such that its length carries no information about the traffic it holds.
- Traffic category — real, cover, or loop — MUST be discernible only to the final recipient, and MUST
  NOT be discernible to any intermediate node.

### 6.5 Return traffic

**Status:** [Ratified] — `ZP-C-07` **Confirmed** (RS-02); ADR-005 Am.01 + ADR-018 govern remediation

- Return traffic MUST share the forward direction's size and construction, so that direction is not
  observable.
- Return traffic MUST be re-randomised at each hop. Identical bytes MUST NOT traverse multiple links.
- Reverse routing information MUST travel **inside the packet** as a session-scoped duplex reply header.
  Relays MUST process reverse packets using the same stateless model as forward packets and MUST NOT
  store predecessor→successor associations (ADR-018 Am.01, final ARB decision E-01).
- Return traffic MUST carry an opaque, rotating identifier sufficient for the client to select the
  correct key directly. A client MUST NOT be required to search its key set (`ZP-H-08`).
- Return traffic MUST be authenticated to the client.

### 6.6 Time validity model

- Every packet MUST carry a key epoch identifying the key material it was constructed against.
- A node MUST reject a packet whose epoch is outside the current epoch and the immediately preceding
  one.
- Validity MUST be bounded by elapsed time, never by the volume of intervening traffic (§13).

### 6.7 Replay model

- A node MUST reject a packet it has already processed within the packet's validity period.
- Replay detection state MUST be global to the node, never per circuit (§13.3).
- Replay detection MUST NOT depend on state surviving a restart. Time-bounded validity limits the
  exposure a restart creates, and the epoch boundary closes it.

---

## 7. Circuit Architecture

**Governing decisions:** ADR-006, ADR-010, ADR-004.
**Status:** [Ratified] — `ZP-C-07` **Confirmed** (RS-02); ADR-005 Am.01 + ADR-018 govern remediation

> **Resolved (RS-02, 2026-07-29).** `ZP-C-07` is **Confirmed at its severe branch**: relays forward reply
> bytes verbatim with no transform, so identical bytes traverse every return link and the return direction
> currently provides no unlinkability. ADR-018 specifies interim remediation (freeze criterion F-12) and
> ADR-005 Amendment 01 specifies the reply-block target.

### 7.1 Circuit model

A **circuit** is a client-side construct: an established sequence of nodes, with key material
negotiated for each, through which the client can send packets. A circuit exists in the client's state
and, at each node, only as key material — never as an association between a predecessor and a
successor.

### 7.2 Statelessness requirement

A node MUST NOT retain state associating the traffic it receives from one peer with the traffic it
sends to another. A node holding such an association is a linking oracle for that traffic, which
nullifies the unlinkability the packet construction is designed to provide and which the protocol pays
a per-packet public-key cost to obtain (`ZP-H-09`).

### 7.3 Construction

- A client MUST select the path before construction, using network-wide weights and diversity
  constraints (§9.4).
- A client MUST establish key material with each hop using the single handshake (§5.6).
- Construction MUST fail if any hop cannot be authenticated. There MUST NOT be a fallback to an
  unauthenticated exchange, and a failed construction MUST NOT be retried with weaker requirements.
- A client MUST maintain sufficient circuits to satisfy activity isolation (§11.3).

### 7.4 Return routing

- A client MUST supply return routing to the far end in advance of receiving return traffic.
- Return routing units MUST be single-use.
- A client MUST manage the supply of return routing as a first-class concern. Exhaustion stalls the
  return direction, which is a failure mode with no analogue in a stateful design.
- Return routing supply MUST NOT be inferable from observed traffic, since supply correlates with
  expected return volume.

### 7.5 Maintenance

- A client MUST monitor circuit liveness.
- Liveness monitoring MUST NOT produce traffic distinguishable from any other traffic, and MUST be
  carried within the emission schedule (§12).
- A client MUST NOT use its own observations of circuit performance to weight future path selection
  (§9.4). Observations MAY be used only to exclude a node for unambiguous protocol violation.

### 7.6 Rotation

- Circuits MUST be rotated on an interval and on a volume threshold, whichever occurs first.
- Rotation bounds the traffic any node observes for a single client and limits long-term intersection
  exposure (§17.3).
- Rotation MUST NOT be observable as a distinct event. Construction of a replacement circuit MUST be
  indistinguishable from any other construction.

### 7.7 Destruction

- A client MUST destroy circuit key material on rotation, on level change, and on shutdown.
- Destruction MUST render the key material unrecoverable from the client's memory.
- A node MUST discard key material at the end of its epoch grace period regardless of circuit activity
  (§5.7).

### 7.8 Failure handling and recovery

- A circuit failure MUST NOT cause traffic to be emitted outside the tunnel. The client MUST fail
  closed (§16).
- A client MUST NOT respond to failure by reducing its protection level, selecting a shorter path, or
  relaxing diversity constraints. Failure-driven degradation is a mechanism an adversary can invoke.
- Where a client cannot construct a path satisfying the stated constraints, it MUST surface that
  condition rather than construct a path that does not satisfy them (§9.4).
- Recovery MUST select a new path independently. A replacement circuit MUST NOT reuse the failed
  circuit's node selection, since repeated selection under induced failure is a route-capture
  mechanism.

---

## 8. Transport Architecture

**Governing decisions:** ADR-008, ADR-007.
**Status:** [Ratified] — `ZP-C-36` **Confirmed** (RS-06)

> **Resolved (RS-06, 2026-07-29).** `ZP-C-36` is **Confirmed**: mimicry record framing is present on the
> datagram datapath, using the non-conforming record version of `ZP-C-35`. Both findings confirmed by the
> same evidence.

### 8.1 Transport abstraction

A **transport** carries packets between adjacent nodes. The transport layer is responsible for
reachability and for obfuscation. It is not responsible for confidentiality, integrity, or
unlinkability, which the packet layer provides and which MUST NOT depend on the transport.

### 8.2 Transport independence

- The packet layer MUST NOT depend on any property of the transport. A packet MUST be valid and
  processable regardless of which transport carried it.
- The transport MUST be selected by **reachability** — what the client's network permits — and MUST NOT
  be selected by protection level (§5.2).
- Transports MUST be replaceable without a protocol version change. Blocking evolves faster than
  protocol versions; a transport bound into the protocol guarantees that the protocol will at some
  point be blocked and unable to respond within its release cadence.

### 8.3 Reachability

- The network MUST NOT depend for reachability on a small set of published addresses.
- Entry points that are not publicly enumerable MUST be supported, together with a mechanism for
  distributing them to users without disclosing them wholesale to an adversary.
- Reachability discovery MUST NOT depend on a third-party service, which is both a metadata
  disclosure and a single point of blocking (`ZP-M-40`).

### 8.4 Active probing resistance

- A node MUST NOT be identifiable by an adversary who connects to it without possessing a node
  credential.
- A node MUST authenticate an initiation before responding in any manner that distinguishes it from an
  unrelated service.
- A node's response to an unauthenticated initiation MUST be indistinguishable from that of a host not
  running the protocol.
- This requirement is structural. No degree of passive mimicry fidelity satisfies it, because the
  adversary is not classifying traffic but querying the server directly (`ZP-C-37`).

### 8.5 Censorship resistance goals

- **No fixed plaintext.** No transport may contain constant bytes at predictable positions.
- **No incorrect mimicry.** Where a transport presents as another protocol, it MUST carry that protocol
  correctly rather than imitate its surface, and MUST be used only in contexts where that protocol
  genuinely occurs. Framing that claims to be a protocol which cannot exist in its context is a
  stronger signal than unstructured traffic (`ZP-C-36`).
- **Population blending.** A transport SHOULD blend into a large real population of similar traffic.
  Traffic indistinguishable from random is unidentifiable but conspicuous where unrecognised protocols
  are blocked.
- **No trust on first use.** Node credentials MUST come from the directory (§9), never from the first
  connection.

### 8.6 Limits

The transport layer cannot provide anonymity, only unremarkability. A transport that perfectly resists
identification does not prevent an adversary who blocks all traffic they cannot classify, and does not
protect a network whose entry points are enumerable. Censorship resistance is bounded by §8.3, which is
currently unsatisfied.

---

## 9. Directory Architecture

**Governing decisions:** ADR-009, ADR-010, ADR-005.
**Status:** [Provisional]

### 9.1 Trust model

The directory determines what a client believes about network membership. An adversary who determines
that belief chooses the client's path, and choosing the path is equivalent to compromising every hop
in it. The directory is therefore the protocol's root of trust and its most consequential component.

- Network membership information MUST be signed by a **threshold of an authority set**.
- Authority public keys MUST ship with the client. Trust on first use MUST NOT be used for the root of
  trust.
- Authorities MUST be operated by distinct parties in distinct jurisdictions. This is a governance
  requirement with no technical substitute: threshold signing among authorities under common control
  provides the appearance of distributed trust without its substance, which is worse than an honest
  single authority because it invites misplaced confidence.
- The directory is trusted **only** for network membership and node identity. It MUST NOT be trusted
  with any information about client activity, and the architecture MUST NOT contain a mechanism by
  which a client discloses activity to it.

### 9.2 Consensus

- A client MUST reject membership information not carrying signatures from the required threshold.
- There MUST NOT be an unsigned path, a warn-and-continue path, or an alternative unsigned endpoint.
  A degraded mode is an adversary's preferred mode (`ZP-C-42`).
- A client that cannot obtain valid membership information MUST NOT construct paths. It MUST fail
  closed.

### 9.3 Freshness

- Membership information MUST carry a validity period and a monotonically increasing version.
- A client MUST reject information that is expired, dated in the future beyond a small tolerance, or
  whose version is lower than one it has already accepted.
- Without freshness enforcement, an adversary who cannot forge membership information can replay
  older valid information to reinstate nodes since withdrawn or found malicious. This is the natural
  next attack once signing is enforced.

### 9.4 Path selection

- Selection weights MUST derive from measured node capacity, MUST be published in the signed
  membership information, and MUST be **identical for every client**.
- A client MUST NOT use its own observations to weight selection. Client-observed weighting is
  steerable — an adversary who degrades honest nodes redirects clients onto its own — and produces a
  per-client selection distribution that identifies the client across address changes (`ZP-C-61`).
- A client MAY exclude a node for unambiguous protocol violation. Exclusion MUST NOT influence relative
  weighting, and transient failure or slowness MUST NOT cause exclusion.
- Selection MUST enforce diversity constraints such that positions in one path do not share a network,
  autonomous system, or operator. The realistic large-scale passive adversary is a network operator,
  and a path whose positions share a network provides far less protection than its length suggests.
- The entry position MUST be pinned for a substantially longer period than other positions, and MUST be
  drawn from a sampled set. Frequent rotation of the position that observes the client's address
  multiplies the opportunities for an adversary to occupy it.
- Where diversity constraints cannot be satisfied at the current network scale, the client MUST surface
  the reduced protection and MUST NOT silently relax the constraint.

### 9.5 Identity and key lifecycle

- A node's long-term identity key is its identity. Reputation, history, and eligibility attach to it.
- Key material used in packet processing MUST be distinct from the identity key, MUST rotate on a
  schedule, and MUST be published through the directory for the current and next epoch (§5.7).
- Only identity keys MAY be pinned in a client. Pinning packet-processing key material makes rotation
  impossible without a client update, which forecloses forward secrecy (`ZP-C-22`).
- Membership records MUST be individually authenticated, MUST carry a nonce preventing replay within
  their validity period, and MUST support revocation. Without revocation, a compromised key publishes
  records that cannot be retracted.

### 9.6 Discovery and its limits

Peer-to-peer discovery MAY be used to find reachable nodes, to resist blocking, and to operate when the
directory is unreachable.

- Discovery MUST NOT be a source of trust. A node learned only through discovery MAY be contacted but
  MUST NOT enter path selection until it appears in verified membership information.
- Discovery records MUST be authenticated and MUST support revocation.
- Discovery MUST resist displacement of established contacts: contact retention MUST favour established
  peers over new ones, identifiers MUST cost work to generate, sender identity MUST be authenticated,
  lookups MUST traverse multiple independent paths, and contacts MUST be constrained for diversity.
- Discovery responses MUST NOT be larger than the requests that elicit them unless the requester's
  address has been validated, so that discovery cannot be used as a traffic amplifier against third
  parties (`ZP-H-45`).

### 9.7 Interim posture

The authority set does not currently exist. Until it does, the protocol operates with a single
authority. This posture MUST be stated accurately wherever the trust model is described. Describing
the system as decentralised while operating a single authority is precisely the class of overstatement
Version 2 exists to eliminate.

---

## 10. Hidden Service Architecture

**Governing decisions:** ADR-011, ADR-007, ADR-009.
**Status:** [Ratified] — `ZP-H-49` remains open; hidden services deferred per ADR-011 sequencing

> **Open.** `ZP-H-49` was outside Phase 2.5 scope and remains unverified. Hidden-service work is sequenced
> after all-user changes per ADR-011. L4's stated value is contingent on this finding.

### 10.1 Goals

A hidden service is reachable without disclosing its network location. The subsystem protects the
service operator as well as the user, and its failure is generally unrecoverable for the operator.

### 10.2 Threat model additions

Beyond §2, the hidden-service subsystem faces:

| Adversary | Capability |
|---|---|
| **A-HOST** | Stores a service's reachability information |
| **A-ENUM** | Attempts to catalogue all services |
| **A-LOCATE** | Attempts to determine a service's network location — the adversary the subsystem exists to defeat |
| **A-IMPERSONATE** | Attempts to be reached at another service's address |

### 10.3 Naming

- A service address MUST uniquely determine the service's identity key. Truncation that permits
  distinct keys to map to one address MUST NOT be used (`ZP-C-54`).
- Address length MUST be sacrificed to uniqueness where the two conflict.
- A service address MUST be sufficient, on its own, to reach the service. The address is the
  credential.

### 10.4 Discovery

- Reachability information MUST be published under an identifier derived such that a storing node
  cannot determine which service it stores. A-HOST MUST NOT learn what it hosts.
- The derived identifier MUST rotate, and MUST be computable only by a party holding the service
  address.
- It MUST NOT be possible to enumerate services by traversing the storage space (`ZP-H-50`).
- Reachability information MUST be protected such that a party without the address cannot read it.
  Protection derived from information the storing node already possesses is not protection (`ZP-C-55`).
- A service MAY restrict which clients can use its reachability information.
- Lookups MUST traverse a circuit and MUST NOT be issued from the client's network address.

### 10.5 Rendezvous

- A client and a service MUST meet at a rendezvous node such that neither party's location is disclosed
  to the other, to the rendezvous node, or to the introduction node.
- Introduction and rendezvous circuits MUST use the same handshake and packet construction as all other
  traffic (§5.6, §6).
- Circuits carrying hidden-service traffic MUST be indistinguishable from circuits carrying exit
  traffic. Identifiers MUST NOT encode purpose (§5.2, `ZP-H-11`).

### 10.6 Abuse resistance

- A service MUST require demonstrable client effort before accepting an introduction, with difficulty
  adjustable by the service.
- Rate limiting per circuit is insufficient, because circuits are inexpensive to create. Attack cost
  MUST scale with attack volume, not with circuit count (`ZP-H-57`).
- Effort requirements MUST remain satisfiable by constrained client devices.

### 10.7 Security properties

- A service's identity key MUST be protected at rest to the same standard as other long-term key
  material.
- A service MUST NOT disclose its activity rate to its introduction nodes (`ZP-M-59`).
- Sets of long-lived intermediate positions used for hidden-service circuits, where used, MUST NOT be
  stored in a form that discloses them on seizure of the host (`ZP-M-60`).

### 10.8 Limits

**Location hiding is bounded by network scale and by path selection, and no requirement in this section
changes that.** At insufficient scale, a service's location is not hidden from an adversary with
access to the network's nodes regardless of the quality of this subsystem. The requirements here make
the subsystem correct; they do not make it effective. Effectiveness is contingent on §2.6.

---

## 11. Exit Architecture

**Governing decisions:** ADR-014, ADR-010.
**Status:** [Ratified] — `ZP-M-66` **Confirmed** (RS-08); ADR-017 defines the isolation unit

### 11.1 Trust assumptions

The exit observes destinations and traffic content. This is inherent and MUST NOT be claimed otherwise.
What the architecture addresses is the **linkage** between a client's separate activities, not the
exit's knowledge of any one of them.

The exit MUST NOT learn the client's network address or identity.

### 11.2 Egress enforcement

- Egress policy MUST be enforced at a **single point** that every path capable of reaching the public
  internet traverses.
- Policy MUST NOT be implemented separately per path. Duplication is why enforcement diverged in
  Version 1, and retaining duplication guarantees it will diverge again (`ZP-H-64`).
- The enforcement point MUST fail closed. If it cannot evaluate, traffic MUST NOT egress.

### 11.3 Activity isolation

- A client's distinct activity contexts MUST be carried on distinct paths, such that an exit cannot
  associate them.
- Without isolation, the exit observes a client's complete activity profile by default — requiring no
  attack and no special capability. This is the largest practical privacy exposure at this position and
  it is addressed by no other mechanism (`ZP-C-67`).
- Isolation MUST apply at every protection level (§4.3).

### 11.4 Resource allocation and flow attributes

- Exit resources MUST be allocated per client such that no client can exhaust them to the detriment of
  others (`ZP-H-65`).
- Flow attributes visible on the exit's onward link MUST be assigned such that a single client's flows
  cannot be grouped by an observer of that link.

> **Resolved (RS-08, 2026-07-29).** `ZP-M-66` is **Confirmed**: flow attributes are allocated from a
> single sequential cursor with no randomness. ADR-017 defines the isolation unit; allocation must be
> randomised for INV-EXIT-02 to deliver its property.

### 11.5 Name resolution

- Name resolution MUST be performed at the exit, not at the client.
- Resolution state MUST be isolated per activity context. Shared resolution state is a correlation
  channel across contexts and would undo isolation through a side channel (`ZP-M-52`).

### 11.6 Operator protection

Operator exposure is a first-class architectural requirement, not a side consideration. Exits are the
scarcest role and carry real personal risk; a design that increases that risk reduces the number of
exits, which reduces capacity and diversity for every user.

- Egress policy MUST be enforced where operators are told it is enforced. A false assurance to an
  operator is a breach of the relationship the network depends on.
- Policy defaults SHOULD be set to minimise complaint volume.

---

## 12. Cover Traffic

**Governing decisions:** ADR-013, ADR-004, ADR-001.
**Status:** [Ratified] — `ZP-C-28` **Confirmed** (RS-04); ADR-021 settles ladder structure


### 12.1 Purpose

Cover traffic defeats the adversary who observes both the client's link and the destination-side link
and correlates activity patterns. Encryption hides content; the packet construction hides routing;
delay hides instantaneous timing. None of these hides **when a user is active and how much they send**.
Cover traffic exists to make that pattern uninformative.

### 12.2 Emission model

- Emission MUST follow a schedule drawn from a memoryless distribution. Emission MUST NOT be periodic.
  A periodic signal is detectable by autocorrelation regardless of packet content, and identifies both
  the protocol and — if the period varies — the protection level (`ZP-H-29`).
- Real traffic MUST be queued and carried by the next scheduled emission. Real traffic MUST NOT cause
  an emission outside the schedule.
- Where no real traffic is queued at a scheduled emission, a dummy MUST be emitted.
- The observed emission rate MUST therefore be independent of the real traffic rate. Padding added to
  real traffic rather than substituting for it permits the real pattern to be recovered by subtraction
  and provides no correlation resistance (`ZP-C-28`).

### 12.3 Rate ladder

Constant-rate emission and variable throughput are incompatible: a rate sufficient for high-volume
traffic is untenable on constrained connections, and a rate tenable on constrained connections cannot
carry high-volume traffic. The architecture resolves this as follows.

- A client MUST occupy one rung of a small discrete set of emission rates.
- A client MUST remain on a rung for a minimum dwell time; transitions MUST be between adjacent rungs;
  hysteresis is mandatory; and transitions MUST be evaluated only at traffic-independent decision epochs
  (ADR-021 Am.01).
- **The occupied rung MUST be determined by traffic volume, never by protection level.** If the rung
  were level-dependent, protection level would be recoverable from bandwidth, defeating §5.2 through a
  side channel.
- The ladder, its dwell times, and its transition policy MUST be identical at every protection level.

### 12.4 Traffic categories

- Cover traffic MUST be indistinguishable from real traffic at every hop. Dummy status MUST be
  discernible only to the final recipient.
- A node that can identify cover traffic can discard it and restore the correlation signal at no cost
  and with no indication to any party (`ZP-H-31`).
- Client-originated cover MUST be present at every level. Cover exchanged between nodes does not protect
  the client's link, which is the link whose pattern correlates with the client's activity (`ZP-H-30`).

### 12.5 Suppression detection

At levels claiming correlation resistance, cover traffic MUST return to its originator, so that
suppression by an intermediate node is detectable. Without this, a node discarding cover restores the
correlation signal silently.

### 12.6 Limitations

- Cover traffic enlarges the set of candidates an adversary must consider. It cannot create candidates.
  Its effectiveness is bounded by §2.6.
- Rung occupancy and rung transitions remain observable. The residual signal is coarse but non-zero.
- Cover traffic does not defend against website fingerprinting, which is a distinct adversary requiring
  a distinct mechanism (§17.2).
- Cover traffic imposes continuous bandwidth cost on users and relays. Where that cost excludes a
  population — constrained or metered connections — the exclusion is itself an anonymity loss, because
  it reduces the set within which users are indistinguishable.

---

## 13. Replay Protection

**Governing decisions:** ADR-012, ADR-005.
**Status:** [Ratified] — `ZP-H-26` **Confirmed** (RS-07)

### 13.1 Goals

Replay protection prevents an adversary from resending a captured packet. In a mixing network this is
not a duplication concern: it is the defence against the classical attack in which an adversary injects
a known packet into a mix and observes which output corresponds to it, thereby defeating the mixing for
that packet and tracing the flow.

### 13.2 Security model

- Validity MUST be bounded by **elapsed time**, never by the volume of intervening traffic. A
  count-bounded mechanism is defeated by an adversary who generates traffic to displace older entries,
  which is inexpensive and may be traffic the adversary is generating anyway (`ZP-H-25`).
- A packet MUST be rejected if its epoch is outside the current epoch and the immediately preceding one
  (§6.6).
- A packet MUST be rejected if it has already been processed within its validity period.

### 13.3 State model

- Replay detection state MUST be global to the node. It MUST NOT be maintained per circuit, because
  circuits are inexpensive to create and per-circuit state is therefore an exhaustion vector
  (`ZP-H-26`).
- Detection state MUST be discarded wholesale at epoch rollover rather than evicted incrementally.
- Detection MUST NOT depend on state surviving a restart. Time-bounded validity limits the exposure a
  restart creates.

> **Resolved (RS-07, 2026-07-29).** `ZP-H-26` is **Confirmed**: replay windows of 65,536 entries are
> constructed per session in addition to a node-global instance, so detection memory scales with
> adversary-inducible session count.

### 13.4 Lifetime model

Epoch length couples replay exposure to key rotation (§5.7). Shorter epochs reduce both replay exposure
and detection memory, and increase operational burden. The two MUST be chosen together; they MUST NOT
be selected independently.

### 13.5 Assumptions

- Nodes are assumed to maintain clocks within a tolerance the epoch length accommodates. A node outside
  tolerance will reject valid traffic or accept stale traffic.
- Where an approximate detection structure is used, its parameters MUST be chosen so that false
  rejection is negligible. A rejected legitimate packet is a visible, reproducible failure; an accepted
  replay is a security event whose consequence depends on the adversary's other capabilities. The
  error mode MUST be tuned accordingly.

---

## 14. Migration Principles

**Governing decisions:** ADR-015.
**Status:** [Provisional]

### 14.1 Compatibility philosophy

- The protocol MUST NOT support more than one version simultaneously.
- There MUST NOT be a version negotiation mechanism. Negotiation is a downgrade surface, and several of
  Version 2's most significant changes exist precisely to remove downgrade surfaces. A migration
  strategy built on negotiated fallback would reintroduce at the version layer the weakness being
  removed everywhere else.
- A transitional state MUST NOT leave the network weaker than either endpoint of the transition.

### 14.2 Versioning

- One version identifier for the whole protocol (§1.6).
- A hard version floor MUST be enforced. Peers below the floor MUST be rejected.

### 14.3 Upgrade strategy

- Breaking changes MUST be bundled into as few coordinated transitions as possible, minimising the
  period during which distinguishable populations exist.
- Mutually dependent changes MUST transition together. Separating them creates intermediate states that
  no analysis covers.
- Non-breaking changes MUST NOT be held for a coordinated transition.
- Changes whose cost grows with adoption MUST be sequenced before adoption grows. Service address
  format is the clearest instance: nearly free now, progressively more expensive later.
- User-visible regressions MUST be communicated as deliberate corrections, with the reason stated,
  before they are delivered.

### 14.4 Deprecation policy

- A deprecated mechanism MUST be removed, not retained as a fallback. A retained fallback is a
  reachable weaker mechanism (P2).
- Deprecation of a mechanism that operators depend on MUST be announced with sufficient notice for
  operator action.

### 14.5 Scale dependence

The migration strategy is justified by current network scale, which makes coordination inexpensive and
makes partition costs proportionally severe. When scale changes, this justification lapses. The
strategy MUST be re-evaluated rather than followed past the point at which its reasoning holds.

---

## 15. Security Invariants

**Status:** Mixed — see `ARCHITECTURE_INVARIANTS.md` for per-invariant status.

The following MUST hold in every version of Zero Protocol Version 2 and MUST NOT be changed except by
a superseding ADR. The full catalogue, with reasons, provenance, and verification methods, is in
`ARCHITECTURE_INVARIANTS.md`.

| # | Invariant |
|---|---|
| 1 | **One protocol.** No subsystem carries an independent version or an alternative mode |
| 2 | **One packet construction.** No negotiation, no capability advertisement, no alternative format |
| 3 | **One handshake.** No negotiation, no alternative, no fallback |
| 4 | **One wire image.** All levels, categories, path lengths, and roles produce identical observable traffic except as §5.3 permits |
| 5 | **One authentication model.** Every hop handshake binds node identity; no unauthenticated path exists |
| 6 | **One replay model.** Time-bounded, epoch-scoped, global to the node |
| 7 | **One routing model.** Sender-specified, authenticated, per-hop-readable, stateless at relays |
| 8 | **No fallback.** No mechanism degrades to a weaker mechanism on failure |
| 9 | **No unauthenticated trust.** No membership or identity information is accepted without threshold verification |
| 10 | **No observable configuration.** No user-selectable setting is visible to a link observer |
| 11 | **Constant packet size.** Identical on every link, for every path length, for every category |
| 12 | **Traffic-independent emission.** Observed rate never depends on real traffic rate |
| 13 | **Stateless relays.** No relay associates a predecessor with a successor |
| 14 | **Post-quantum routing.** The routing layer is protected against a future quantum adversary, unconditionally |
| 15 | **Fail closed.** Any protocol failure results in no traffic, never in degraded traffic |

---

## 16. Architecture Constraints

**Status:** Binding on Phase 3 and Phase 5.

Constraints Engineering MUST NOT violate. A design or implementation violating any of these is
incorrect regardless of its other merits, and the remedy is to amend the architecture through the ADR
process, not to accept the violation.

| # | Constraint |
|---|---|
| C1 | **No level-specific packet formats.** Packet construction MUST NOT vary by protection level |
| C2 | **No level-specific transports.** Transport MUST be selected by reachability only |
| C3 | **No level-specific emission rates.** The rate ladder MUST be identical at all levels |
| C4 | **No downgrade paths.** No mechanism may fall back to a weaker mechanism on failure |
| C5 | **No unauthenticated routing.** No packet may be routed on unauthenticated instructions |
| C6 | **No unauthenticated trust acceptance.** No membership information may be used without threshold verification |
| C7 | **No observable level selection.** Protection level MUST NOT be inferable by a link observer, including from bandwidth, timing, path length, or transport |
| C8 | **No duplicated protocol logic.** Any security check MUST have exactly one implementation that all paths traverse |
| C9 | **No per-circuit relay state.** Relays MUST NOT retain predecessor-successor associations |
| C10 | **No per-hop payload authentication.** Payload integrity MUST be end-to-end only |
| C11 | **No variable-length packets.** Size MUST NOT vary by hop, path length, or category |
| C12 | **No abnormal termination on network input.** No input may cause a node or client to terminate |
| C13 | **No automatic protection reduction.** No condition may cause protection to decrease without human instruction |
| C14 | **No client-observed selection weighting.** Local observation may exclude, never weight |
| C15 | **No pinned packet-processing key material.** Only identity keys may be pinned |
| C16 | **No trust on first use.** For the trust root or for node credentials |
| C17 | **No silent constraint relaxation.** Where a stated constraint cannot be met, the condition MUST be surfaced |
| C18 | **No security machinery off the datapath.** A mechanism not exercised by the live datapath MUST be removed rather than retained (`ZP-M-23`) |

---

## 17. Future Extensions

**Status:** [Provisional] — informative, non-normative except where stated.

### 17.1 Reserved extension points

The architecture reserves the following. Reservation means Phase 3 MUST provide for them; it does not
mean they are specified.

- **Per-hop instruction capacity.** Routing information MUST reserve capacity beyond the delay and
  epoch instructions currently defined (§6.2), so that future per-hop directives do not require a
  format change.
- **Path length headroom.** The maximum supported path length MUST exceed the operating path length
  (§5.2), so that longer paths do not require a format change.
- **Client authorisation for hidden services.** §10.4 permits a service to restrict which clients may
  use its reachability information; the mechanism is reserved.
- **Post-quantum signatures.** The identity layer SHOULD anticipate a future transition from classical
  to post-quantum signatures. Signature size is materially larger and will affect membership
  information distribution.

### 17.2 Known gaps requiring future architecture

The following adversaries or properties are **not** addressed by this specification and require
architectural work not yet done. They are recorded so that their absence is deliberate rather than
overlooked.

| Gap | Nature |
|---|---|
| **Website fingerprinting** | A distinct adversary from the correlator of §12. Fixed packet size is insufficient. Requires a separate padding mechanism with its own threat model (`ZP-H-34`, `ZP-M-33`) |
| **Entry point distribution** | Created by §8.3. The binding constraint on censorship resistance. Currently unsolved |
| **Naming model** | Squatting, renewal, and recovery for service names are unresolved (`ZP-M-51`) |
| **Incentive layer** | Whether an operator contribution mechanism is retained at all is undecided (`ZP-M-62`) |

### 17.3 Research topics

- **Intersection resistance.** Long-term statistical analysis across sessions defeats small mixnets and
  is not addressed by any mechanism here. Circuit rotation (§7.6) mitigates but does not solve it.
- **Membership distribution at scale.** Distributing full membership information does not scale, and a
  client's particular view of membership may itself be identifying (§9.4).
- **Formal analysis.** The handshake, the packet construction, and the rendezvous exchange SHOULD be
  machine-checked. This is standard practice in comparable protocols and is currently absent.
- **Scale economics.** The relationship between operator count, jurisdictional diversity, and achieved
  anonymity is asserted qualitatively in §2.6 and has not been quantified for this architecture.

---

## 18. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial Phase 2 specification. All sections provisional; no section ratified. Nine sections carry named ratification blockers. |
