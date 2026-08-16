# Zero Protocol Version 2 — Threat Model

**Document type:** Normative threat model
**Status:** **Provisional** — subordinate to `ZERO_PROTOCOL_V2_ARCHITECTURE_SPECIFICATION.md` §2
**Version:** 0.1
**Date:** 2026-07-28

---

## 1. Purpose and method

This document defines who Zero Protocol defends against, what those adversaries can do, what the
architecture assumes, and what exposure remains. It is the reference against which every security
claim in the Security Model is evaluated.

Two principles govern it.

**Adversaries are defined by capability, not by identity.** "A nation state" is not a threat model.
What matters is how many links an adversary observes, whether they can modify traffic, whether they
operate nodes, and whether they can compel disclosure. A well-resourced criminal and a state agency
with the same capabilities present the same problem.

**Residual exposure is stated, not omitted.** An adversary the architecture does not defeat is
recorded here with what they achieve. A threat model that lists only defeated adversaries is a
marketing document.

---

## 2. Adversary catalogue

### 2.1 Passive network adversaries

#### A-LINK — Link observer

**Capability.** Observes all traffic on one network link. Cannot modify, inject, or delay. Typical
instances: the user's network operator, a local network operator, a hosting provider, a transit
network.

**Objectives.** Determine that a user is using Zero Protocol; determine the user's protection level;
determine what the user is doing; determine the user's destinations.

**Architecture response.** Packet size is constant (§5.2); protection level is not observable (§5.3);
emission is independent of real traffic (§12.2); traffic categories are indistinguishable (§12.4).

**Residual.** A-LINK learns that the user is running *something* with the protocol's traffic shape,
and learns the occupied rate rung and its transitions (§12.6). Whether the protocol is identifiable as
Zero Protocol specifically is a transport question (§8) and is currently unsatisfied at the
reachability level (§8.3).

#### A-TWO — Two-vantage observer

**Capability.** Observes two links simultaneously, characteristically the client's access link and the
destination-side link. Passive.

**Objectives.** Associate the two observations, thereby linking the user to their destination.

**Architecture response.** Sender-specified mixing delay (§5.3); traffic-independent emission (§12.2);
cover traffic enlarging the candidate set (§12.1).

**Residual.** A-TWO is defeated only at protection levels applying mixing delay of sufficient
magnitude — L3 and L4 (§4.2). At L1 and L2 no defence is claimed. Effectiveness at all levels is
bounded by network scale (§2.6): cover traffic enlarges a candidate set but cannot create candidates.

**Transport-class bound.** Low-latency interactive transport cannot achieve full mixnet unlinkability,
because latency requirements fundamentally permit timing correlation. Interactive traffic preserves
Tor-class anonymity expectations. This is a property of the transport class rather than a weakness of
any component (final ARB decision E-01).

#### A-GPA — Global passive observer

**Capability.** Observes all links simultaneously. Passive.

**Objectives.** As A-TWO, without needing to choose vantage points.

**Architecture response.** The same mechanisms as A-TWO, whose effectiveness against A-GPA depends
entirely on the size of the anonymity set.

**Residual.** **A-GPA is not defeated at any network scale the project has reached.** This is stated as
a non-goal (§1.4, N4). Resistance to A-GPA is a property of a large, diverse network using these
mechanisms — not a property of the mechanisms alone. Claims of A-GPA resistance MUST NOT be made.

### 2.2 Path-participant adversaries

#### A-NODE — Path participant

**Capability.** Operates one or more nodes. Sees all traffic those nodes process, including timing,
volume, and adjacency. May be an entry, relay, mix, exit, or hidden-service position.

**Objectives.** Associate its input traffic with its output traffic; learn both endpoints of a path;
identify which flows belong together.

**Architecture response.** Per-hop re-randomisation (§6.2); statelessness (§7.2); end-to-end payload
integrity removing the per-hop tagging oracle (§6.3); constant size (§6.4); indistinguishable traffic
categories (§12.4).

**Residual.** A node observes the delay values it is instructed to apply and can classify the
originating delay class statistically over many packets from one circuit (§5.3). An entry node knows
the client's address by construction. An exit knows the destination by construction. A single node in
a path of *k* positions where the adversary controls *c* positions learns nothing linking endpoints
for *c* ≤ *k*−2; for larger *c* the guarantee does not hold.

#### A-SYBIL — Identity multiplier

**Capability.** Creates many node identities to occupy a disproportionate share of path selection.

**Objectives.** Occupy multiple positions in the same path; observe a large fraction of network
traffic.

**Architecture response.** Selection weight derives from measured capacity, not identity count, so
share of selection costs share of capacity (§9.4). Diversity constraints prevent multiple positions in
one path sharing a network or operator (§9.4). Discovery identifiers cost work to generate (§9.6).

**Residual.** An adversary who genuinely supplies large capacity obtains proportionate selection, which
is by design and is not defeated. Capacity measurement can be manipulated by a node behaving
differently toward measurers, and no complete defence is known. Diversity constraints may be
unsatisfiable at current scale, in which case protection is reduced and MUST be surfaced (§9.4).

### 2.3 Active adversaries

#### A-ACTIVE — Active network adversary

**Capability.** Modifies, injects, drops, delays, reorders, or replays traffic on links it controls.

**Objectives.** Alter routing; force a weaker configuration; confirm that a packet belongs to a flow;
trace a packet through a mix by replay.

**Architecture response.** Routing information authenticated at each hop including filler (§6.3);
one handshake with no fallback (§5.6); no version negotiation (§14.1); time-bounded replay rejection
(§13.2); payload integrity end-to-end so tagging requires endpoint control (§6.3).

**Residual.** A-ACTIVE can always drop traffic, which is a denial of service and, if selective, an
availability-based confirmation channel. Cover traffic return (§12.5) makes cover suppression
detectable but does not prevent it. An adversary who drops traffic until a client rebuilds a circuit
influences selection; recovery MUST NOT reuse the failed selection (§7.8).

#### A-DIR — Directory adversary

**Capability.** Influences what a client believes about network membership: by compromising an
authority, by compelling one, by interposing on the retrieval, or by exploiting a client that accepts
unverified information.

**Objectives.** Cause a client to construct a path composed of adversary-controlled nodes.

**Architecture response.** Threshold signing across an authority set (§9.1); no unsigned path (§9.2);
freshness and monotonic version enforcement (§9.3); authority keys shipped with the client (§9.1);
discovery excluded as a trust source (§9.6).

**Residual.** **This is the most consequential adversary in the model.** An adversary who determines a
client's membership view chooses the client's entire path, defeating every other protection without
breaking cryptography. The architecture reduces this to compromising a threshold of authorities — but
the authority set does not yet exist, and until it does the protocol operates with a single authority
(§9.7). In the interim posture, A-DIR is reduced but not distributed. Authority independence is also
unverifiable by clients and depends on external transparency.

#### A-LEGAL — Compulsion adversary

**Capability.** Compels an operator to disclose records, alter behaviour, or surrender keys.

**Objectives.** Obtain traffic records; obtain key material; cause an authority to sign false
membership information.

**Architecture response.** Node key rotation bounding retrospective exposure (§5.7); statelessness
limiting what a relay can retain (§7.2); authorities in distinct jurisdictions (§9.1); exit-side
records minimised.

**Residual.** Compulsion of an entry node yields client addresses for traffic it currently carries.
Compulsion of an authority in the interim single-authority posture yields the ability to determine
membership views. Jurisdictional diversity is the only defence and is a governance property, not a
technical one.

### 2.4 Censorship adversaries

#### A-CENSOR — Blocking and probing adversary

**Capability.** Blocks traffic by address, protocol signature, or statistical classification. Connects
to suspected servers to identify them. Enumerates published infrastructure.

**Objectives.** Prevent access to the network; identify its nodes; identify its users.

**Architecture response.** Authenticated initiation with indistinguishable rejection (§8.4); no fixed
plaintext (§8.5); correct rather than imitative protocol carriage (§8.5); pluggable transports
replaceable without a protocol change (§8.2).

**Residual.** **Entry point distribution is unsolved** (§8.3, §17.2). A network whose entry points are
enumerable is blockable regardless of transport quality, and transport work protects traffic that
cannot arrive. This is the binding constraint on censorship resistance and no claim of censorship
resistance is supportable until it is addressed. Implementation-level fingerprints also persist even
when a real protocol is carried correctly.

### 2.5 Cryptographic adversaries

#### A-QUANTUM — Retrospective quantum adversary

**Capability.** Records traffic now. Later acquires the ability to break classical public-key
cryptography. Assumed unable to break lattice-based key encapsulation.

**Objectives.** Recover routing information and content from recorded traffic.

**Architecture response.** Post-quantum protection at the routing layer, mandatory and non-negotiable
(§5.8); hybrid derivation secure unless both components break (§5.8); node key rotation bounding the
window of recorded traffic any single key exposes (§5.7).

**Residual.** Traffic recorded before the transition to post-quantum routing remains exposed. The
assumption that lattice-based encapsulation resists quantum attack is an assumption, and its failure
would be catastrophic and undetectable in advance — this is why hybrid derivation is required rather
than post-quantum alone.

### 2.6 Resource adversaries

#### A-DOS — Resource exhaustion adversary

**Capability.** Generates traffic, creates circuits, initiates handshakes, sends invalid input. May
spoof source addresses.

**Objectives.** Deny service; force a client to rebuild circuits until an adversary node is selected;
displace replay detection state to enable a later replay.

**Architecture response.** Cheap pre-authentication rejection before expensive operations (§5.6);
source validation under load (§5.6); global rather than per-circuit replay state (§13.3); per-client
exit resource allocation (§11.4); no abnormal termination on network input (§16, C12); response size
bounded by request size in discovery (§9.6).

**Residual.** Denial of service in an anonymity network is not merely an availability problem: forcing
circuit rebuilds is a route-capture technique. Congestion induced by an adversary influences only a
client's internal congestion estimate and cannot time an observable ladder transition, which is
evaluated at traffic-independent decision epochs (final ARB decision E-02). §7.8 requires that recovery not reuse a failed
selection, which mitigates but does not eliminate this. Packet-carrying capacity can always be
consumed by an adversary willing to pay for bandwidth.

### 2.7 Local adversaries

#### A-LOCAL — Local software adversary

**Capability.** Executes code on the client device with the user's privileges, without full device
compromise.

**Objectives.** Reduce the user's protection level; disable the tunnel; attribute its own traffic to
the user's circuits; read client state.

**Architecture response.** Protection level changes require human confirmation and MUST NOT be
effected by software (§4.4); activity isolation limits attribution (§11.3).

**Residual.** Same-privilege isolation on general-purpose operating systems is weak. A-LOCAL with the
user's privileges can read client state, and the architecture does not claim otherwise. Full device
compromise is out of scope (§1.4, N1).

---

## 3. Trust assumptions

The architecture depends on the following. Each is stated because its failure invalidates specific
guarantees.

| # | Assumption | If false |
|---|---|---|
| T1 | The client device is not compromised | All guarantees void |
| T2 | Cryptographic primitives hold within their stated assumptions | Corresponding guarantees void |
| T3 | Lattice-based encapsulation resists quantum attack | Post-quantum guarantee void; hybrid derivation preserves classical security only |
| T4 | A threshold of authorities is honest and independent | Path integrity void; A-DIR succeeds completely |
| T5 | Authorities are in genuinely distinct jurisdictions | Compulsion resistance void |
| T6 | Node operators do not collude beyond the fraction diversity constraints assume | Endpoint unlinkability degrades |
| T7 | Capacity measurement is not systematically manipulated | Selection weighting degrades toward identity-count-proportional |
| T8 | Node clocks are within the tolerance epoch length accommodates | Valid traffic rejected or stale traffic accepted |
| T9 | The network has sufficient independently operated nodes | **All anonymity guarantees void** |

**T9 is the assumption most likely to be false.** It is currently false (§2.6 of the specification,
`ZP-M-86`). Every other assumption in this table is a normal cryptographic or operational assumption;
T9 is a precondition the project has not met.

**T4 and T5 are also currently false**, since the authority set does not exist (§9.7).

---

## 4. Residual risk register

Exposures the architecture does not remove, in descending order of significance.

| # | Residual risk | Why it remains |
|---|---|---|
| R1 | **Anonymity does not hold at current network scale** | Scale is a precondition, not a mechanism. No protocol change substitutes for independent operators |
| R2 | **Interim single-authority trust** | The authority set does not yet exist. A-DIR is reduced but not distributed |
| R3 | **A-GPA is not defeated** | Explicit non-goal. Resistance is a property of a large network, not of these mechanisms alone |
| R4 | **Censorship resistance is unsupported** | Entry point distribution is unsolved. Transport quality protects traffic that cannot arrive |
| R5 | **Website fingerprinting is unaddressed** | A distinct adversary requiring a separate mechanism, not yet architected |
| R6 | **Long-term intersection analysis** | Circuit rotation mitigates; nothing solves it. Defeats small mixnets specifically |
| R7 | **Delay class inference by a path node** | Cannot be eliminated while a latency choice exists; bounded by class count and rotation |
| R8 | **Rate rung and transition observability** | Inherent to reconciling constant-rate emission with variable throughput |
| R15 | **Emergency descent observability** | Permitted for severe sustained congestion; bounded by the requirement that it be rare, bounded, and unpredictable (E-02) |
| R9 | **Capacity measurement manipulation** | No complete defence known |
| R10 | **Diversity constraints may be unsatisfiable** | At current scale the honest-disclosure path may be the common case, not the exception |
| R11 | **Same-privilege local adversary** | Operating system limitation, not a protocol one |
| R12 | **Traffic recorded before the post-quantum transition** | Retrospective protection is impossible |
| R13 | **Congestion behaviour without relay state** | Created by statelessness; currently unsolved |
| R14 | **Cover traffic cost may exclude constrained connections** | Exclusion is itself an anonymity loss, since it shrinks the indistinguishable set |

---

## 5. What this threat model does not cover

- Endpoint compromise, at either end.
- Information the user discloses through their own activity.
- Physical surveillance, coercion of the user, or legal process against the user.
- Correlation via information outside the protocol — account identifiers, login patterns, writing
  style, or timing of activity relative to real-world events.
- Denial of network access where the adversary controls the user's only path to the internet.

---

## 6. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial threat model. T4, T5, and T9 recorded as currently false. |
