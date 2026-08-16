# Zero Protocol Version 2 — Architecture Invariants

**Document type:** Normative invariant catalogue
**Status:** **Provisional** — per-invariant status recorded below
**Version:** 0.1
**Date:** 2026-07-28

---

## 1. Purpose and use

An **invariant** is a property that MUST hold in every conforming implementation, in every version of
Version 2, at all times. Invariants are the strongest statements in the architecture: they bound what
Engineering Design may decide and what implementation may do.

An invariant is not a goal, a requirement, or a recommendation. It is a property whose violation makes
an implementation non-conforming regardless of any other consideration. The correct response to an
invariant that cannot be satisfied is to amend the architecture through the ADR process — never to
accept the violation.

**Each invariant carries a verification method.** This is deliberate and follows the audit's central
lesson: a large test suite does not detect invariant violations unless the invariant is expressed as an
assertion. The three most severe findings in the Verified Findings Register all survived 2,294 tests
because no test asserted the invariant they broke.

### 1.1 Identifier scheme

```
INV-<CATEGORY>-<NN>
```

Identifiers are permanent and are never reused or renumbered, including when an invariant is
superseded.

| Category | Domain |
|---|---|
| `WIRE` | Observable properties of traffic |
| `PKT` | Packet construction and processing |
| `AUTH` | Authentication and identity |
| `ROUTE` | Routing and path handling |
| `TIME` | Timing, epochs, and validity |
| `COVER` | Emission and cover traffic |
| `TRUST` | Directory, membership, and selection |
| `EXIT` | Egress and isolation |
| `LEVEL` | Protection levels |
| `IMPL` | Constraints binding on Engineering and implementation |

### 1.2 Status

| Status | Meaning |
|---|---|
| **Provisional** | From a Draft ADR with no outstanding blocker |
| **Pending Ratification** | From an ADR blocked on a named unresolved finding |

No invariant is Ratified. See `README.md` §2.

---

## 2. Wire invariants

### INV-WIRE-01 — Constant packet size

**Statement.** Every packet MUST be identical in size on every link, for every path length, for every
traffic category, and at every hop.

**Reason.** Size that varies by hop discloses path position and permits association of traffic across
links by size alone, without timing analysis. The packet construction's unlinkability argument assumes
fixed length; without it the argument is unavailable, not merely weakened.

**ADRs.** ADR-003, ADR-001. **Findings.** `ZP-C-01`, `ZP-H-02`.

**Verification.** Assert byte-length equality at every hop, across every supported path length, for
real, cover, and loop traffic. The assertion MUST fail against any construction that expands or
contracts per hop.

**Status.** Ratified — `ZP-M-04` disproved (RS-03).

---

### INV-WIRE-02 — Path length not observable

**Statement.** Every packet MUST be padded to the maximum supported path length. Actual path length MUST
NOT be inferable by any party outside the trusted set of the protection level in use. At L1 the entry
node is within that set (Specification §4.2, §5.3); at all other levels no party may infer it.

*Scoped by ADR-001 Amendment 01. No further exception may be added without a superseding ADR.*

**Reason.** Path length correlates with protection level and with traffic purpose. The packet
construction's value is a structure independent of actual path length; operating at exactly the
maximum forfeits it.

**ADRs.** ADR-003. **Findings.** `ZP-M-05`, `ZP-C-01`.

**Verification.** Assert that packets for paths of differing length are indistinguishable in size and
structure. Assert maximum supported length strictly exceeds operating length.

**Status.** Ratified — `ZP-M-04` disproved (RS-03).

---

### INV-WIRE-03 — One wire image

**Statement.** All protection levels, traffic categories, path lengths, and node roles MUST produce
traffic identical in every observable respect, except the variation channels enumerated in
Specification §5.3.

**Reason.** Each observable difference partitions the user population into a separately identifiable
set. Partitions are unequal, and the smallest set is invariably the one whose users have the highest
exposure.

**ADRs.** ADR-001. **Findings.** `ZP-H-11`, `ZP-H-29`, `ZP-H-30`, `ZP-C-22`, `ZP-C-36`, `ZP-M-39`,
`ZP-M-41`, `ZP-M-75`.

**Verification.** Enumerate every observable property and assert invariance across levels and
categories. Capture traffic at each level and assert statistical indistinguishability.

**Status.** Ratified — `ZP-C-12` confirmed (RS-01).

---

### INV-WIRE-04 — No fixed plaintext

**Statement.** No transport may place constant bytes at predictable positions.

**Reason.** A constant at a fixed offset is a signature identifying the protocol on inspection,
regardless of what the rest of the traffic looks like.

**ADRs.** ADR-008. **Findings.** `ZP-M-41`, `ZP-C-35`.

**Verification.** Statistical analysis of position-wise byte distributions across many captured
packets; assert no position exhibits a constant.

**Status.** Ratified — `ZP-C-36` confirmed (RS-06).

---

## 3. Packet invariants

### INV-PKT-01 — One packet construction

**Statement.** There MUST be exactly one packet construction. No negotiation, no capability
advertisement, no alternative format, no fallback.

**Reason.** An alternative format is a downgrade target and an anonymity-set partition. A negotiated
security property is not a security property, because an adversary influencing negotiation selects the
weaker option and an adversary merely observing learns which was selected.

**ADRs.** ADR-005, ADR-001. **Findings.** `ZP-C-22`.

**Verification.** Assert that no code path constructs or accepts a packet of any other form. Assert
absence of any capability field governing construction.

**Status.** Ratified — `ZP-M-04` disproved (RS-03); ADR-005 Amendment 01 settles the construction.

---

### INV-PKT-02 — Length-preserving per-hop transform

**Statement.** The per-hop payload transform MUST NOT change payload length.

**Reason.** Directly entails INV-WIRE-01. A transform adding or removing per-hop authentication
material changes size and discloses position.

**ADRs.** ADR-003. **Findings.** `ZP-C-01`.

**Verification.** Assert input and output payload lengths are equal at every hop.

**Status.** Ratified — `ZP-M-04` disproved (RS-03).

---

### INV-PKT-03 — End-to-end payload integrity only

**Statement.** Payload integrity MUST be verified only by the final recipient. Payload integrity MUST
NOT be verified per hop.

**Reason.** Per-hop payload authentication creates a confirmation oracle: a node modifies a payload and
observes rejection at the next hop, learning at negligible cost whether a packet belongs to a flow it
is watching. Confirmation attacks are how users are deanonymised in practice.

**ADRs.** ADR-003. **Findings.** `ZP-H-02`.

**Verification.** Assert a mid-path payload modification is not detected before the final recipient,
and is detected there.

**Status.** Ratified — `ZP-M-04` disproved (RS-03).

---

### INV-PKT-04 — Traffic category concealed from intermediates

**Statement.** Whether a packet carries real, cover, or loop traffic MUST be discernible only to the
final recipient.

**Reason.** A node that can identify cover traffic can discard it, restoring the correlation signal at
no cost and with no indication to any party.

**ADRs.** ADR-013, ADR-003. **Findings.** `ZP-H-31`.

**Verification.** Assert no field readable by an intermediate node varies with traffic category.

**Status.** Ratified — `ZP-C-28` confirmed (RS-04).

---

## 4. Authentication invariants

### INV-AUTH-01 — One handshake

**Statement.** There MUST be exactly one hop handshake. No negotiation, no alternative, no fallback.

**Reason.** Every retained alternative is a downgrade target, and the value of authentication is
bounded by the weakest reachable alternative. Multiple handshakes are also observable and therefore
partition the population.

**ADRs.** ADR-007. **Findings.** `ZP-C-14`, `ZP-C-15`.

**Verification.** Assert exactly one handshake path exists. Assert that inducing handshake failure
produces circuit failure and never an alternative exchange.

**Status.** Ratified — `ZP-C-15` confirmed (RS-05).

---

### INV-AUTH-02 — Identity binding mandatory

**Statement.** Every hop handshake MUST bind the node's long-term identity such that only the holder of
that identity can complete it.

**Reason.** Without binding, an adversary substituting key material completes the handshake normally
and the client builds a path the adversary chose. This is the most realistic complete compromise of the
system and requires no cryptanalysis.

**ADRs.** ADR-007, ADR-009. **Findings.** `ZP-C-14`, `ZP-H-56`.

**Verification.** Assert a handshake completes only when the peer holds the expected identity key.
Assert substitution of key material causes failure.

**Status.** Ratified — `ZP-C-15` confirmed (RS-05).

---

### INV-AUTH-03 — Full transcript binding

**Statement.** Key derivation MUST bind the complete handshake transcript, including the handshake
type identifier, with length-delimited inputs.

**Reason.** A derived key that does not depend on the messages producing it permits alteration without
detection, and omitting the type identifier permits cross-protocol confusion. Length delimitation
prevents ambiguity when any field later becomes variable-length.

**ADRs.** ADR-007. **Findings.** `ZP-H-16`, `ZP-M-19`.

**Verification.** Assert that altering any transcript byte, including type and version, produces a
different derived key.

**Status.** Ratified — `ZP-C-15` confirmed (RS-05).

---

### INV-AUTH-04 — Cheap rejection before expensive work

**Statement.** A node MUST be able to reject an unauthenticated initiation before performing any
expensive cryptographic operation.

**Reason.** Otherwise a node performs substantial public-key work for any packet any stranger sends,
from a possibly spoofed source. The relevant quantity is not nominal cost but the ratio of attacker
effort to defender effort.

**ADRs.** ADR-007, ADR-008. **Findings.** `ZP-H-17`.

**Verification.** Measure the cost of rejecting an invalid initiation; assert it is orders of magnitude
below the cost of a valid one.

**Status.** Ratified — `ZP-C-15` confirmed (RS-05).

---

### INV-AUTH-05 — Indistinguishable rejection

**Statement.** A node's response to an initiation it cannot authenticate MUST be indistinguishable from
that of a host not running the protocol.

**Reason.** A censor identifies servers by connecting to them and observing the response. No degree of
passive traffic mimicry addresses this, because the adversary is querying the server rather than
classifying traffic.

**ADRs.** ADR-008, ADR-007. **Findings.** `ZP-C-37`.

**Verification.** Probe a node without credentials from an unrelated client; assert the response is
indistinguishable from a control host.

**Status.** Ratified — `ZP-C-36` confirmed (RS-06).

---

### INV-AUTH-06 — No trust on first use

**Statement.** Neither the trust root nor node credentials may be established by first contact.
Authority keys MUST ship with the client; node credentials MUST come from verified membership
information.

**Reason.** First contact is exactly the moment a user in a hostile network is most likely observed. An
adversary present then establishes themselves permanently.

**ADRs.** ADR-009, ADR-008. **Findings.** `ZP-C-43`, `ZP-H-38`.

**Verification.** Assert no code path persists a key learned from a peer without prior verification.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

## 5. Routing invariants

### INV-ROUTE-01 — Sender-specified delay

**Statement.** The delay applied at each hop MUST be specified by the sender, carried inside the
authenticated encrypted routing information, and MUST NOT be chosen by the node.

**Reason.** A node choosing its own delay may decline to delay, undetectably and at no cost. At a path
with a single mixing position, one such node removes the property entirely. A mixing guarantee the
mixing node may silently decline to provide is not a guarantee.

**ADRs.** ADR-004. **Findings.** `ZP-H-03`, `ZP-H-32`.

**Verification.** Assert the routing instruction carries a delay field; assert it is covered by routing
authentication; assert a node applies the specified delay and rejects out-of-range values.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-ROUTE-02 — Relay statelessness

**Statement.** A relay MUST NOT retain state associating traffic received from one peer with traffic sent
to another, except where that relay is the entry node at L1, whose association with the client is the
defining property of that level. This prohibition is absolute for all other relay positions and applies
to reverse traffic identically to forward traffic.

**Permitted operational state.** State that cannot associate incoming traffic with outgoing traffic
remains permitted, including replay-protection caches, replay tags, sequence windows, metrics, and rate
counters. The test is whether the state can link an input to an output, not whether it is per-packet or
persistent.

*Scoped by ADR-001 Amendment 01. Clarified by ADR-018 Amendment 01 (final ARB decision E-01). No further
exception may be added without a superseding ADR.*

**Reason.** A relay holding such an association is a linking oracle for that traffic, nullifying the
unlinkability the packet construction is designed to provide and which the protocol pays a per-packet
public-key cost to obtain.

**ADRs.** ADR-006. **Findings.** `ZP-H-09`, `ZP-M-10`, `ZP-C-07`.

**Verification.** Inspect relay state for any predecessor-successor mapping; assert none exists. Assert
relay memory does not grow with the number of distinct flows carried.

**Status.** Ratified — `ZP-C-07` confirmed (RS-02).

---

### INV-ROUTE-03 — Full routing authentication

**Statement.** Routing information MUST be authenticated at each hop, covering all of it including any
filler region.

**Reason.** If authentication excludes any region, an adversary rewrites that region undetectably,
permitting route manipulation and path truncation.

**ADRs.** ADR-003, ADR-005. **Findings.** `ZP-M-04`.

**Verification.** Assert that altering any byte of routing information, including filler, causes
rejection at the next hop.

**Status.** Ratified — `ZP-M-04` disproved (RS-03).

---

### INV-ROUTE-04 — Per-hop readability limit

**Statement.** A node MUST be able to read only its own routing instruction. It MUST NOT learn the path
beyond its immediate successor or before its immediate predecessor.

**Reason.** This is the defining property of the routing model; without it a node learns the path and
the layered construction serves no purpose.

**ADRs.** ADR-005, ADR-003. **Findings.** `ZP-C-01`.

**Verification.** Assert a node processing a packet cannot recover any address other than its
successor's.

**Status.** Ratified — `ZP-M-04` disproved (RS-03).

---

## 6. Time invariants

### INV-TIME-01 — Time-bounded validity

**Statement.** Packet validity MUST be bounded by elapsed time, never by the volume of intervening
traffic.

**Reason.** A count-bounded mechanism is defeated by an adversary generating traffic to displace older
entries — inexpensive, and possibly traffic the adversary generates anyway. Replay enables the
classical mix-tracing attack.

**ADRs.** ADR-012, ADR-005. **Findings.** `ZP-H-25`.

**Verification.** Assert a packet is rejected after its validity period regardless of intervening
volume. Assert generating arbitrary traffic does not restore acceptance of a previously seen packet.

**Status.** Ratified — `ZP-H-26` confirmed (RS-07).

---

### INV-TIME-02 — Global replay state

**Statement.** Replay detection state MUST be global to the node and MUST NOT be maintained per
circuit.

**Reason.** Circuits are inexpensive to create, so per-circuit state is a memory-exhaustion vector.

**ADRs.** ADR-012. **Findings.** `ZP-H-26`.

**Verification.** Assert replay memory does not scale with circuit count. Create many circuits and
assert memory remains bounded.

**Status.** Ratified — `ZP-H-26` confirmed (RS-07).

---

### INV-TIME-03 — Key material rotation

**Statement.** Key material used for per-hop key agreement MUST rotate on a schedule. Only long-term
identity keys MAY be pinned in a client.

**Reason.** Per-hop agreement inherently uses the node's published key material, so there is no
ephemeral node-side contribution and forward secrecy can come only from the material ceasing to exist.
Pinning makes rotation impossible without a client update.

**ADRs.** ADR-005, ADR-009. **Findings.** `ZP-C-22`, `ZP-M-23`.

**Verification.** Assert key material carries an epoch; assert previous-epoch material is destroyed
after the grace period; assert no non-identity key material is pinned.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

## 7. Cover traffic invariants

### INV-COVER-01 — Traffic-independent emission

**Statement.** The observed emission rate MUST be independent of the real traffic rate. Real traffic
MUST NOT cause emission outside the schedule.

**Reason.** Padding added to real traffic rather than substituting for it permits recovery of the real
pattern by subtraction, providing no correlation resistance while consuming bandwidth as though it did.

**ADRs.** ADR-013. **Findings.** `ZP-C-28`.

**Verification.** Statistical test asserting the emission rate distribution is identical under idle and
under saturating real traffic, within a rung.

**Status.** Ratified — `ZP-C-28` confirmed (RS-04).

---

### INV-COVER-02 — Non-periodic emission

**Statement.** Emission MUST follow a memoryless distribution and MUST NOT be periodic.

**Reason.** A periodic signal is detectable by autocorrelation over a short capture regardless of
packet content, identifying both the protocol and, where the period varies, the protection level.

**ADRs.** ADR-013. **Findings.** `ZP-H-29`, `ZP-M-75`.

**Verification.** Autocorrelation analysis of captured emission times; assert no significant peak.

**Status.** Ratified — `ZP-C-28` confirmed (RS-04).

---

### INV-COVER-03 — Rung independent of protection level

**Statement.** The occupied emission rate rung MUST be determined by traffic volume and MUST NOT be
determined by protection level. The ladder MUST be identical at every level.

**Reason.** A level-dependent rung makes protection level recoverable from bandwidth, defeating
INV-WIRE-03 through a side channel.

**ADRs.** ADR-013, ADR-001. **Findings.** `ZP-C-28`, `ZP-H-30`.

**Verification.** Assert two clients at different levels with identical traffic volume occupy identical
rungs.

**Status.** Ratified — `ZP-C-28` confirmed (RS-04).

---

### INV-ROUTE-05 — Congestion response reads no flow information

**Statement.** A relay's queue-management rule MUST NOT consult any flow identifier, source, destination,
or packet content beyond what routing already requires. Relays MUST NOT generate a congestion signal.

**Reason.** A mechanism that can distinguish flows in order to manage them can distinguish flows in order
to track them. Compliance must be structural — established by what the rule reads, not by reasoning about
what it does.

**ADRs.** ADR-016. **Findings.** `ZP-H-09`, `ZP-C-28`.

**Verification.** Enumerate the inputs to the queue rule; assert none distinguishes flows. Assert no
congestion notification message type exists.

**Status.** Ratified.

---

### INV-ROUTE-06 — Reply-path supply carries no signal

**Statement.** Reverse routing information MUST travel inside the packet as a session-scoped duplex
reply header. Relays MUST process reverse packets using the same stateless model as forward packets and
MUST NOT store predecessor→successor associations. Reply-path supply MUST be a function of the occupied
emission rate rung and MUST NOT respond to observed demand. No exhaustion signal may exist. Supply level
MUST NOT be inferable from observed traffic.

**Reason.** Supply correlates with expected return volume, so any demand-responsive signal exposes that
quantity. Exhaustion must fail silently rather than emit an observable event.

**ADRs.** ADR-018, ADR-018 Am.01, ADR-021. **Findings.** `ZP-C-07`, `ZP-H-08`, `ZP-H-09`, `ZP-M-10`.

**Verification.** Assert no message type communicates supply state. Assert supply rate is determined by
rung alone under varying demand.

**Status.** Ratified.

---

### INV-COVER-04 — Ladder transitions occur only at traffic-independent decision epochs

**Statement.** Congestion estimation MUST NOT directly trigger a ladder transition. Transitions MUST be
evaluated only at traffic-independent decision epochs, which MUST NOT be synchronised using any global
clock and MUST preserve indistinguishable client behaviour. Hysteresis and minimum dwell are mandatory.
Emergency descent MAY exist only for severe sustained congestion, and MUST be rare, bounded, and MUST
NOT introduce predictable transition behaviour.

**Reason.** If an observed condition directly produces a transition, an adversary able to induce that
condition can time an observable transition. Epoch-gating limits the adversary to influencing an
internal estimate.

**ADRs.** ADR-016 Am.01, ADR-021 Am.01. **Findings.** `ZP-C-28`, `ZP-H-29`.

**Verification.** Induce loss at arbitrary times; assert transitions occur only at epoch boundaries.
Correlate epoch timing across many clients; assert no clustering. Assert emergency descent frequency is
bounded and its timing unpredictable.

**Status.** Ratified.

---

## 8. Trust invariants

### INV-TRUST-01 — No unverified membership acceptance

**Statement.** A client MUST NOT accept network membership information without signatures from the
required authority threshold. There MUST NOT be an unsigned path, a warn-and-continue path, or an
alternative unsigned source.

**Reason.** An adversary who determines a client's membership view chooses the client's path, which is
equivalent to compromising every position in it, without breaking cryptography.

**ADRs.** ADR-009. **Findings.** `ZP-C-42`, `ZP-C-43`.

**Verification.** Present unsigned and below-threshold membership information; assert rejection in
every case. Assert no alternative retrieval path exists.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-TRUST-02 — Freshness and rollback rejection

**Statement.** Membership information MUST carry a validity period and a monotonic version. A client
MUST reject expired, future-dated, and version-regressing information.

**Reason.** An adversary unable to forge membership information can replay older valid information to
reinstate withdrawn or malicious nodes. This is the natural next attack once signing is enforced.

**ADRs.** ADR-009. **Findings.** `ZP-C-43`, `ZP-M-47`.

**Verification.** Replay an earlier valid membership document; assert rejection.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-TRUST-03 — Discovery is not trust

**Statement.** Peer-to-peer discovery MUST NOT be a source of trust. A node learned only through
discovery MAY be contacted but MUST NOT enter path selection until it appears in verified membership
information.

**Reason.** Self-authenticating records prove authorship, not legitimacy or independence. Without a
party establishing which nodes genuinely exist, membership information describes an adversary as
readily as a network. Conflating discovery with trust is what makes eclipse a path-selection attack
rather than an availability problem.

**ADRs.** ADR-009. **Findings.** `ZP-C-44`, `ZP-H-46`, `ZP-M-47`.

**Verification.** Assert a discovery-learned node is not selectable until present in verified
membership.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-TRUST-04 — Uniform selection weights

**Statement.** Path selection weights MUST be identical for every client. A client MUST NOT use its own
observations to weight selection; local observation MAY exclude only for unambiguous protocol
violation.

**Reason.** Client-observed weighting is steerable — an adversary degrading honest nodes redirects
clients onto its own — and produces a per-client selection distribution that identifies the client
across address changes and rotations.

**ADRs.** ADR-010. **Findings.** `ZP-C-61`.

**Verification.** Assert two clients with different observation histories and identical membership
information produce identical selection distributions.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-TRUST-05 — Path diversity

**Statement.** Positions in a single path MUST NOT share a network, autonomous system, or operator.
Where the constraint cannot be satisfied, the condition MUST be surfaced and MUST NOT be silently
relaxed.

**Reason.** The realistic large-scale passive adversary is a network operator. A path whose positions
share a network provides far less protection than its length suggests.

**ADRs.** ADR-010. **Findings.** `ZP-C-61`, `ZP-M-86`.

**Verification.** Assert constructed paths satisfy the constraints. Assert that where they cannot, the
client surfaces the condition rather than constructing a non-conforming path.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-TRUST-06 — Authority set threshold and independence

**Statement.** A production client MUST hold three or more distinct authority trust roots and MUST refuse
to bootstrap below that threshold. Two authorities MUST NOT share a jurisdiction, an owner, or an
infrastructure provider. On below-threshold agreement among authorities, a client MUST fail closed and
MUST NOT select a majority view.

**Reason.** Threshold signing among authorities under common control provides the appearance of
distributed trust without its substance, which is worse than an acknowledged single authority because it
invites misplaced confidence. Selecting a majority view among disagreeing authorities is a fallback, and
an adversary who compromises enough authorities to create disagreement must not thereby gain the power
to decide which view prevails.

**ADRs.** ADR-019, ADR-009. **Findings.** `ZP-C-42`, `ZP-C-43`, `ZP-M-86`.

**Verification.** Start a client with fewer than three roots; assert refusal to bootstrap. Serve
divergent membership from different authorities; assert fail-closed with no majority selection. Inspect
published attestations for jurisdiction, ownership, and infrastructure distinctness.

**Status.** Ratified.

---

## 9. Exit invariants

### INV-EXIT-01 — Single enforcement point

**Statement.** Egress policy MUST be enforced at exactly one point that every path capable of reaching
the public internet traverses. It MUST fail closed.

**Reason.** Duplication is why enforcement diverged in Version 1; retaining duplication guarantees it
will diverge again. Operators rely on the stated policy, and a false assurance to an operator is a
breach of the relationship the network depends on.

**ADRs.** ADR-014. **Findings.** `ZP-H-64`.

**Verification.** Assert every egress path traverses the same check. Send blocked traffic on each path;
assert rejection on all.

**Status.** Ratified — `ZP-M-66` confirmed (RS-08).

---

### INV-EXIT-02 — Activity isolation

**Statement.** A client's distinct activity contexts MUST be carried on distinct paths such that an
exit cannot associate them. Isolation applies at every protection level.

**Reason.** Without isolation the exit observes a client's complete activity profile by default,
requiring no attack and no special capability. This is the largest practical privacy exposure at the
exit position and is addressed by no other mechanism.

**ADRs.** ADR-014. **Findings.** `ZP-C-67`, `ZP-M-52`, `ZP-M-66`.

**Verification.** Assert distinct contexts do not share a path within a rotation interval. Assert
resolution state is not shared across contexts.

**Status.** Ratified — `ZP-M-66` confirmed (RS-08).

---

### INV-EXIT-03 — Per-client resource allocation

**Statement.** Exit resources MUST be allocated per client such that no client can exhaust them.

**Reason.** A single global limit permits one client to deny the exit to all others.

**ADRs.** ADR-014. **Findings.** `ZP-H-65`.

**Verification.** Saturate resources from one client; assert others remain served.

**Status.** Ratified — `ZP-M-66` confirmed (RS-08).

---

## 10. Level invariants

### INV-LEVEL-01 — Level not observable

**Statement.** Protection level MUST NOT be inferable by a link observer, including from packet size,
timing, path length, transport, bandwidth, or emission rate.

**Reason.** Level selection is a user choice; a user's choice MUST NOT be what an observer sees.

**ADRs.** ADR-001, ADR-002, ADR-013. **Findings.** `ZP-H-11`, `ZP-H-29`, `ZP-H-30`.

**Verification.** Capture traffic at each level under identical workloads; assert statistical
indistinguishability across all observable dimensions.

**Status.** Ratified — `ZP-C-12` confirmed (RS-01).

---

### INV-LEVEL-02 — No automatic protection reduction

**Statement.** No condition may cause protection level to decrease without explicit human instruction.
Software on the client device MUST NOT be able to change level.

**Reason.** An automatic downgrade is a protection change triggered by conditions an adversary may
control, occurring at a moment the user did not choose.

**ADRs.** ADR-002. **Findings.** `ZP-M-73`.

**Verification.** Assert no code path changes level without human confirmation. Simulate degraded
conditions; assert level is unchanged.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-LEVEL-03 — Leak prevention and isolation are level-independent

**Statement.** Leak prevention and activity isolation MUST be applied at maximum strength at every
level. They are correctness requirements, not protection options.

**Reason.** A level offering weaker leak prevention is not a faster product but a broken one. Traffic
escaping the tunnel discloses the user's address regardless of protection level.

**ADRs.** ADR-002, ADR-014. **Findings.** `ZP-C-67`, `ZP-C-68`, `ZP-C-69`, `ZP-M-70`.

**Verification.** Assert leak-prevention behaviour is identical at every level. Terminate the client
abnormally during transfer; assert no traffic egresses outside the tunnel at any level.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

## 11. Implementation invariants

### INV-IMPL-01 — Fail closed

**Statement.** Any protocol failure MUST result in no traffic, never in degraded traffic. A client that
cannot satisfy its stated protections MUST NOT emit traffic outside the tunnel.

**Reason.** The failure mode that causes concrete user harm is traffic escaping in the clear from the
user's real address without warning. Failure must be failure.

**ADRs.** ADR-002, ADR-014. **Findings.** `ZP-C-68`, `ZP-C-69`, `ZP-M-70`.

**Verification.** Terminate the client abnormally mid-transfer on every supported platform; capture on
the physical interface; assert zero egress. Assert protections are established before the tunnel
carries traffic and removed only on clean shutdown.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-IMPL-02 — No abnormal termination on network input

**Statement.** No input received from the network may cause a node or client to terminate abnormally.

**Reason.** A single malformed input that terminates a node is a remote denial of service, and on a
client it triggers the failure INV-IMPL-01 exists to prevent.

**ADRs.** ADR-007. **Findings.** `ZP-C-18`, `ZP-H-77`.

**Verification.** Fuzz every parser reachable from the network; assert no termination. Assert no
termination-capable construct exists on any network-reachable path.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-IMPL-03 — Single implementation of each security check

**Statement.** Any security check MUST have exactly one implementation, which every relevant path
traverses.

**Reason.** Duplication permits divergence, and divergence in a security check is undetectable from
either implementation alone. This is the mechanism by which egress enforcement diverged in Version 1.

**ADRs.** ADR-014, ADR-007. **Findings.** `ZP-H-64`, `ZP-C-14`.

**Verification.** Assert each security check has one implementation. Exercise every path; assert
identical outcomes for identical inputs.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

### INV-IMPL-04 — No security machinery off the datapath

**Statement.** A security mechanism not exercised by the live datapath MUST be removed rather than
retained.

**Reason.** Machinery that contributes no security while contributing complexity, test surface, and a
false impression of protection to readers is a net negative. Version 1 retains a forward-secrecy
mechanism that the live datapath does not exercise.

**ADRs.** ADR-005. **Findings.** `ZP-M-23`.

**Verification.** Assert every security mechanism present is exercised by the live datapath; assert
none is reachable only from an alternative path.

**Status.** Ratified — governing ADR accepted; no blocking finding.

---

## 12. Invariant summary

| Category | Count | Ratified | Pending |
|---|---:|---:|---:|
| WIRE | 4 | 4 | 0 |
| PKT | 4 | 4 | 0 |
| AUTH | 6 | 6 | 0 |
| ROUTE | 6 | 6 | 0 |
| TIME | 3 | 3 | 0 |
| COVER | 4 | 4 | 0 |
| TRUST | 6 | 6 | 0 |
| EXIT | 3 | 3 | 0 |
| LEVEL | 3 | 3 | 0 |
| IMPL | 4 | 4 | 0 |
| **Total** | **43** | **43** | **0** |

**All 43 invariants are Ratified.** The 25 previously blocked on eight findings were released by the
Phase 2.5 Ratification Sprint (`PHASE_2_5_RATIFICATION_RESULTS.md`): seven findings confirmed, one
disproved. Four invariants — INV-ROUTE-05, INV-ROUTE-06, INV-COVER-04, INV-TRUST-06 — were added by ADR-016,
ADR-018, ADR-019, and the final ARB decisions E-01 and E-02. Two —
INV-WIRE-02 and INV-ROUTE-02 — were scoped by ADR-001 Amendment 01 (ARB-013).

A ratified invariant states a property the architecture requires. Seven of the eight sprint findings
established that the **current implementation violates** the corresponding invariant. Ratification
records that the requirement is settled, not that the implementation meets it.

---

## 13. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial invariant catalogue. 39 invariants; none ratified. |
