# Zero Protocol Version 2 — Security Model

**Document type:** Normative security model
**Status:** **Provisional**
**Version:** 0.1
**Date:** 2026-07-28
**Depends on:** `THREAT_MODEL.md`

---

## 1. Purpose

This document states which security properties Zero Protocol provides, which it does not, and the
conditions under which each holds. It is the authoritative answer to "what does Zero Protocol
guarantee."

Each property is classified:

| Class | Meaning |
|---|---|
| **Guaranteed** | Holds against the named adversary whenever the stated conditions are met |
| **Conditional** | Holds only under a condition the project has not yet met |
| **Partial** | Holds against some adversaries in the class and not others |
| **Not provided** | Explicitly not claimed |

A property whose conditions are not met MUST NOT be described as guaranteed in any user-facing or
public material. This rule exists because Version 1's central documentation failure was precisely
this: properties described unconditionally that held only under conditions never stated.

---

## 2. Property summary

| Property | Class | Against | Principal condition |
|---|---|---|---|
| Confidentiality | **Guaranteed** | A-LINK, A-TWO, A-GPA, A-NODE | Primitives hold (T2) |
| Integrity | **Guaranteed** | A-ACTIVE | Primitives hold (T2) |
| Authenticity (node) | **Conditional** | A-ACTIVE, A-DIR | Authority set exists (T4, T5) |
| Unlinkability (per-hop) | **Guaranteed** | A-NODE, A-LINK | Primitives hold; statelessness enforced |
| Anonymity (endpoint) | **Conditional** | A-TWO, A-NODE | Sufficient scale (T9) — **currently unmet** |
| Anonymity (vs A-GPA) | **Not provided** | A-GPA | Explicit non-goal |
| Forward secrecy | **Conditional** | A-LEGAL, A-NODE | Key rotation deployed |
| Post-quantum confidentiality | **Guaranteed** (prospectively) | A-QUANTUM | Lattice assumption holds (T3); traffic sent after transition |
| Traffic-analysis resistance | **Conditional** | A-TWO | Levels L3/L4 only; sufficient scale (T9) |
| Censorship resistance | **Not provided** | A-CENSOR | Entry distribution unsolved |
| Website fingerprinting resistance | **Not provided** | A-LINK | No mechanism architected |
| Availability | **Not provided** | A-DOS, A-CENSOR | Explicit non-goal |

---

## 3. Confidentiality

**Class: Guaranteed.**

**Statement.** Traffic content is not readable by any party other than the client and the final
recipient. No intermediate node, and no observer of any link, learns the content of traffic it carries
or observes.

**Mechanisms.** Layered per-hop encryption (§6.4); end-to-end payload protection (§6.3); hybrid key
derivation (§5.8).

**Conditions.** T2 — the primitives hold.

**Limits.** The exit necessarily observes traffic content leaving the network to the public internet
(§11.1). Traffic protected end-to-end by the application retains that protection; traffic not so
protected is visible to the exit. This is inherent to any system that forwards to the public internet
and MUST NOT be described otherwise.

---

## 4. Integrity

**Class: Guaranteed.**

**Statement.** Modification of traffic in transit is detected and the traffic is discarded.

**Mechanisms.** Routing information authenticated at each hop, covering all of it including filler
(§6.3); payload integrity verified end-to-end by the final recipient (§6.3).

**Conditions.** T2. Additionally, the filler-coverage property is **unverified** (`ZP-M-04`) — if
routing authentication does not cover the filler region, route manipulation is possible and this
guarantee does not currently hold.

**Limits.** Payload modification is detected only at the endpoint, not per hop. This is a deliberate
choice: per-hop payload authentication would create a confirmation oracle allowing a node to test
whether a packet belongs to a flow it is watching (§6.3, `ZP-H-02`). The consequence is that corrupted
traffic consumes network resources for the full path before being discarded.

---

## 5. Authenticity

**Class: Conditional.**

**Statement.** A client that completes a handshake with a node has established that the node holds the
identity key the client intended, and that identity is one the directory attests to.

**Mechanisms.** Identity binding in the handshake such that only the identity holder can complete it
(§5.6); single handshake with no fallback (§5.6); threshold-signed membership (§9.1); no unsigned path
(§9.2).

**Conditions.** T4 and T5 — a threshold of authorities is honest and independent. **These are currently
false**: the authority set does not exist and the protocol operates with a single authority (§9.7).

**Limits.** Authenticity is only as good as the identity source. Binding a handshake to an identity
supplied by a compromised directory achieves authenticated communication with the adversary. This
dependency is the reason authenticity is classified Conditional rather than Guaranteed, and it is the
most easily overlooked limitation in this model.

---

## 6. Unlinkability

**Class: Guaranteed** (per-hop) / **Conditional** (end-to-end).

### 6.1 Per-hop unlinkability

**Statement.** A packet arriving at a node cannot be associated by content with the packet departing
that node, by that node or by any observer.

**Mechanisms.** Per-hop re-randomisation of routing information (§6.2); length-preserving payload
transform giving constant size at every hop (§6.4); relay statelessness (§7.2); indistinguishable
traffic categories (§12.4).

**Conditions.** T2. Additionally depends on `ZP-C-01` being resolved: while packet size varies by hop,
association by size alone is possible and this property does not hold.

**Limits.** Return traffic unlinkability is a **confirmed implementation defect** (`ZP-C-07`, RS-02):
relays currently forward reply bytes verbatim, so identical bytes traverse every return link and
unlinkability fails completely in that direction.

The architectural remedy is the **session-scoped duplex reply header** (ADR-018 Am.01, final ARB
decision E-01): reverse routing travels inside the packet and relays process reverse packets with the
same stateless model as forward packets. The previously specified interim relay-state remediation was
**permanently rejected** by the Board; no transitional posture based on relay linkage state will exist.
The defect therefore persists until the duplex reply header is implemented, and is recorded as an
implementation defect rather than an architectural interim state.

### 6.2 End-to-end unlinkability

**Statement.** No party associates a client with their destination.

**Mechanisms.** Path length ensuring no single node sees both endpoints (§3.3); mixing delay (§5.3);
traffic-independent emission (§12.2); activity isolation at the exit (§11.3).

**Conditions.** T6 (operators do not collude beyond the assumed fraction), T9 (sufficient scale) —
**T9 currently unmet**.

---

## 7. Anonymity

**Class: Conditional — currently not achieved.**

**Statement.** A user is indistinguishable from the other users of the network with respect to their
activity.

**Mechanisms.** All of the above, plus the unified wire image ensuring users are not separable into
observable classes (§5.2), and the rate ladder ensuring bandwidth does not disclose protection level
(§12.3).

**Conditions.** **T9 — sufficient independently operated nodes and sufficient operator and
jurisdictional diversity. This condition is not met.**

**This is the most important statement in this document.** Anonymity derives from the size of the set a
user is indistinguishable within. The architecture's mechanisms determine *what* that set is — all
users, rather than users of one protection level — but they cannot determine its *size*. At the scale
of the Version 1 reference deployment, the set is too small for the property to exist regardless of
implementation quality.

Zero Protocol MUST NOT claim anonymity until T9 is met. Implementations MUST surface current network
scale so that users can evaluate this for themselves (§2.6).

---

## 8. Forward secrecy

**Class: Conditional.**

**Statement.** Compromise of a node's long-term key material does not expose traffic recorded before
the compromise, beyond a bounded retention window.

**Mechanisms.** Scheduled rotation of packet-processing key material with a grace period and
destruction thereafter (§5.7); prohibition on pinning packet-processing keys in clients (§9.5);
circuit key material destroyed on rotation (§7.7).

**Conditions.** Key rotation must be deployed and operators must perform it. Neither is currently true:
Version 1 has no rotation schedule and pins seed-node key material in the client, so those keys are
effectively permanent (`ZP-C-22`).

**Limits.** Per-hop key agreement inherently uses the node's published key material, so there is no
ephemeral contribution from the node side. Forward secrecy at this layer can come only from the key
material ceasing to exist. There is no post-compromise security: an adversary who compromises a node
reads its traffic until keys rotate, and circuit rotation rather than any ratchet is what bounds this.

---

## 9. Post-quantum security

**Class: Guaranteed prospectively.**

**Statement.** Traffic sent after the post-quantum transition remains confidential against an adversary
who records it now and acquires quantum capability later.

**Mechanisms.** Post-quantum protection at the routing layer, mandatory and non-negotiable (§5.8);
hybrid derivation secure unless both classical and post-quantum components break (§5.8).

**Conditions.** T3 — the lattice assumption holds.

**Limits.** Traffic recorded before the transition is permanently exposed; retrospective protection is
impossible. Version 1's routing layer is classical-only by default, so its recorded traffic is exposed
(`ZP-C-22`) — and the post-quantum claim currently made covers the transport handshake, not the routing
layer that determines the association the protocol exists to hide. The hybrid construction exists
precisely because T3 could fail: if it does, classical security remains, which is why post-quantum
alone is not acceptable.

---

## 10. Traffic-analysis resistance

**Class: Conditional — levels L3 and L4 only.**

**Statement.** An adversary observing the client's link and the destination-side link cannot associate
them by timing or volume.

**Mechanisms.** Sender-specified mixing delay of sufficient magnitude (§5.3, §4.2); memoryless emission
schedule (§12.2); real traffic substituted into scheduled emissions rather than added (§12.2); cover
returned to the originator so suppression is detectable (§12.5).

**Conditions.** Protection level L3 or L4; T9; and `ZP-C-28` resolved — if emission adds rather than
substitutes, this property does not hold at any level.

**Limits.**
- **Low-latency interactive transport cannot achieve full mixnet unlinkability.** Latency requirements
  fundamentally permit timing correlation. This is a property of the transport class, not a weakness of
  any component, and it bounds this property at every level. Interactive traffic preserves Tor-class
  anonymity expectations (final ARB decision E-01).
- Not claimed at L1 or L2.
- Rung occupancy and transitions remain observable (§12.6).
- Delay magnitude must be sufficient. A delay too small to defeat a correlator integrating over
  thousands of packets provides the mechanism without the property (`ZP-H-32`), and Version 1's
  parameters are insufficient.
- Effectiveness is bounded by scale: cover traffic enlarges a candidate set but cannot create
  candidates.

---

## 11. Censorship resistance

**Class: Not provided.**

**Statement.** No claim of censorship resistance is currently supportable.

**Mechanisms present.** Authenticated initiation with indistinguishable rejection (§8.4); no fixed
plaintext (§8.5); pluggable transports (§8.2).

**Why not claimed.** Entry point distribution is unsolved (§8.3, §17.2). A network whose entry points
are enumerable is blockable regardless of transport quality. Transport mechanisms protect traffic that
cannot arrive.

**Partial property that IS provided.** Resistance to node *identification by active probing*, once
§8.4 is implemented. This is a real and distinct property: a censor cannot confirm that a given server
runs Zero Protocol. It is not the same as resistance to blocking, and MUST NOT be presented as such.

---

## 12. Website fingerprinting resistance

**Class: Not provided.**

**Statement.** No claim is made that an adversary observing a client's link cannot infer which sites
the client visits from traffic patterns.

**Why not.** Constant packet size and constant-rate emission raise the cost but do not defeat
classifiers operating on burst structure and volume over time. Defeating them requires a mechanism with
its own threat model, not yet architected (§17.2, `ZP-H-34`).

**Interaction.** The rate ladder (§12.3) provides partial protection, since throughput is quantised and
transitions are rate-limited. The residual signal has not been quantified.

---

## 13. Availability

**Class: Not provided.**

**Statement.** No availability guarantee is made.

**Mechanisms present.** Cheap rejection of unauthenticated initiations (§5.6); per-client resource
allocation at exits (§11.4); global rather than per-circuit replay state (§13.3); bounded discovery
response sizes (§9.6); no abnormal termination on network input (C12).

**Why not claimed.** An adversary with sufficient bandwidth can always deny service. More importantly,
denial of service in an anonymity network is not only an availability concern — forcing repeated
circuit construction is a route-capture technique, which is why §7.8 requires that recovery not reuse a
failed selection.

---

## 14. Property interaction and dependency

Several properties depend on others. A failure propagates.

```
Scale (T9) ──────────────► Anonymity ──────► Traffic-analysis resistance
                                │
Authority set (T4,T5) ──► Authenticity ──► Path integrity ──► every other property
                                                    │
Primitives (T2) ──► Confidentiality, Integrity, Unlinkability
                                │
Key rotation ──────────► Forward secrecy
```

**Path integrity is the load-bearing property.** If an adversary determines a client's path, every
other guarantee is void — not degraded, void — because the adversary occupies every position. This is
why the directory trust model (§9) is architecturally the most consequential component, and why
authenticity being Conditional rather than Guaranteed is the single most significant qualification in
this document.

---

## 15. Summary of unmet conditions

| Condition | Status | Blocks |
|---|---|---|
| T9 — sufficient scale | **Unmet** | Anonymity; traffic-analysis resistance |
| T4, T5 — authority set exists and is independent | **Unmet** | Authenticity; path integrity |
| Key rotation deployed | **Unmet** | Forward secrecy |
| Post-quantum routing deployed | **Unmet** | Post-quantum confidentiality for traffic sent before transition |
| Entry point distribution | **Unsolved** | Censorship resistance |
| `ZP-C-28` resolved | **Unverified** | Traffic-analysis resistance |
| `ZP-C-07` remediated | **Confirmed defect** | Return-path unlinkability — architectural remedy is the duplex reply header |
| `ZP-M-04` resolved | **Unverified** | Routing integrity |
| `ZP-C-12` resolved | **Unverified** | Whether the primary datapath is protected at all |

**Until these are resolved, Zero Protocol Version 2 provides confidentiality and per-hop
unlinkability, and does not provide anonymity.** That is the accurate summary and it is the one that
MUST be used.

---

## 16. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial security model. Anonymity classified Conditional and currently unachieved. |
