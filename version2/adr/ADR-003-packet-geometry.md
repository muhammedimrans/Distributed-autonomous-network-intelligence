# ADR-003: Packet Geometry

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

The central premise of the packet format Zero Protocol uses is that every packet is the same size,
everywhere in the network. That property is what makes packets on one link unlinkable to packets on
another by inspection: if all packets look alike in length, length reveals nothing.

Version 1 does not have this property. Each hop's encryption layer contributes an authentication tag,
so a packet leaving the client is larger than the same packet arriving at the exit, shrinking by a
fixed amount at every hop. Wire length is therefore a monotone function of position in the path.

The consequences follow immediately. An observer on any single link learns how many hops remain. An
observer on two links can associate traffic between them by length alone, without timing analysis.
Path length is public. And because cover traffic must match real traffic in size to be
indistinguishable, cover cells generated at a single size are distinguishable at every hop but one.

Three further geometry questions are unresolved. The maximum path length equals the actual path length
at the protective levels, leaving no capacity for routing instructions and making path length fixed
rather than hidden. The tunnel's maximum transmission unit exceeds what a single packet payload can
carry, so oversized packets must be fragmented or discarded, and neither behaviour is specified.
And the payload is small relative to the per-packet public-key cost, which places a ceiling on
throughput.

### Requirements

- **R1.** Packet length must be identical on every link, for every path length, and for every category
  of packet including cover and loop traffic.
- **R2.** The actual path length must not be inferable from the packet.
- **R3.** The routing structure must have capacity for per-hop instructions beyond the next-hop
  address, including at minimum a delay parameter (ADR-004) and a key epoch (ADR-012).
- **R4.** Payload capacity and the tunnel's maximum transmission unit must be mutually consistent, with
  defined behaviour for every packet size the tunnel accepts.
- **R5.** Integrity of the payload must be verifiable, though not necessarily at every hop.
- **R6.** The geometry must be a single fixed choice, not a negotiated or level-dependent one
  (ADR-001).

### Threat Model

Principally the **link observer**, who currently reads path position from length; and the
**two-vantage observer**, who can associate links by length without any timing analysis.

Also relevant is the **malicious relay** performing a tagging attack — modifying a payload and
observing where it is rejected, which yields a confirmation channel. The choice of where payload
integrity is checked determines this adversary's cost.

Not addressed: adversaries who observe timing, which is ADR-004 and ADR-013.

### Constraints

- **Per-hop authentication and constant length are mutually exclusive** under any construction where
  each hop adds a tag. One must give way.
- **Public-key operations dominate per-packet cost.** Payload size determines how that fixed cost is
  amortised, so geometry and throughput are directly coupled.
- **A larger structure worsens latency for small packets** and coarsens the granularity at which
  traffic is padded.
- **Any geometry change is wire-breaking** and cannot be staged.

---

## Alternatives Considered

### Alternative A — Length-preserving per-hop transform with end-to-end integrity

Each hop applies a transform that does not change length, and payload integrity is verified once, by
the final recipient, using a key shared end-to-end.

**Advantages.** Restores constant length with minimal machinery, satisfying R1 directly. It is the
model the original packet-format literature specifies, so it inherits an existing security argument
rather than requiring a new one. It removes the per-hop tagging oracle: a relay that modifies a payload
learns nothing, because rejection occurs at the far end regardless of where the modification happened,
so a confirmation attack requires controlling the endpoint. Implementation is contained and adds no
per-hop cost.

**Disadvantages.** A corrupted payload is carried the full length of the path before being discarded,
wasting the network's work on packets already known-bad by whoever corrupted them. Relays cannot
distinguish a corrupted packet from a valid one, so a malicious relay can inject garbage that consumes
downstream resources. Payload integrity depends on a single end-to-end check, so an error in that
check has no backstop.

### Alternative B — Per-hop authentication with deterministic re-padding

Each hop continues to authenticate its own layer, but after removing its tag appends deterministic
filler derived from its own key material, restoring the original length. The sender precomputes the
same filler when constructing the packet.

**Advantages.** Preserves per-hop integrity, so corrupted packets are dropped at the first hop after
corruption rather than traversing the whole path — better resource behaviour under attack, and a relay
can detect that it received a malformed packet. It satisfies R1 without abandoning per-hop
verification, and the filler mechanism is one the format already uses for its routing block, so the
concept is not new to the system.

**Disadvantages.** Retains the tagging oracle: a relay that flips a payload bit observes rejection at
the very next hop, yielding a reliable one-bit-per-packet confirmation channel at no cost. This is a
significant anonymity weakness that Alternative A eliminates. It also requires the filler machinery in
two places rather than one, with the sender and every hop computing identical values — a class of
mechanism where a subtle divergence produces failures that are hard to diagnose and may be
security-relevant.

### Alternative C — Wide-block length-preserving cipher

The payload is transformed by a cipher over the entire block, such that any change to the ciphertext
randomises the whole plaintext.

**Advantages.** The strongest theoretical property of the three: any modification destroys the payload
entirely and unpredictably, giving tagging attacks no usable signal at all rather than merely delaying
detection. Length preservation is inherent rather than arranged. It has precedent in deployed mix
systems, so it is not novel.

**Disadvantages.** Substantially more expensive — several passes over the payload at every hop, on top
of the public-key operation already dominating cost, on relays that are already modest single-core
machines. Implementation is considerably more involved and the constructions are less familiar than
standard stream ciphers, which matters for a project with limited review capacity. The additional
assurance over Alternative A is real but narrow: A's end-to-end check already makes tagging attacks
require endpoint control.

---

## Decision

Zero Protocol Version 2 adopts **Alternative A**: a length-preserving per-hop payload transform with a
single end-to-end integrity check verified by the final recipient.

Additional geometry decisions:

- **Maximum path length is set above the operating path length**, and every packet is padded to the
  maximum regardless of the actual number of hops, so path length is never observable.
- **The routing structure carries per-hop instructions** — at minimum a delay parameter and a key
  epoch — in addition to the next-hop address, and these are covered by the existing header
  authentication.
- **The tunnel's maximum transmission unit is set to fit within a single payload** after all overhead,
  rather than relying on fragmentation. Where fragmentation remains possible, reassembly resources are
  explicitly bounded per circuit and per client.
- **A single geometry applies to all levels, all packet categories, and all path lengths.** The
  specific payload size is a tuning decision deferred to Engineering Design and settled by measurement,
  but that it is *one* size is settled here.

---

## Why This Decision Was Chosen

The choice between A and B is a choice about where payload integrity is checked, and it is genuinely a
trade rather than a clear win.

B is better under denial of service. A relay that injects corrupted packets under A consumes the full
path's resources for each one, and no relay can tell it is being used this way. Under B, corruption is
caught immediately. That is a real operational advantage, and on a network of small single-core relays
it is not a trivial one.

A was chosen because the tagging oracle B retains is an anonymity weakness, and anonymity weaknesses
outrank resource weaknesses in a system whose purpose is anonymity. Under B, a relay in the path can
mark a packet and learn — reliably, cheaply, with no false positives — whether a specific packet
belongs to a flow it is watching. That is a confirmation attack, and confirmation attacks are how
users are deanonymised in practice. Under A, the same relay learns nothing unless it also controls the
endpoint, which is a far stronger requirement. The literature's decision to accept end-to-end integrity
was made for this reason, and the reasoning still holds.

The secondary argument is machinery. B requires the sender and every hop to compute identical filler
independently. That class of mechanism fails silently and asymmetrically, and the audit already
identified an unverified question about exactly this construction in the existing routing block. Adding
a second instance of the same pattern, in the payload path, increases the surface for a defect that is
difficult to detect and potentially security-relevant.

C was rejected on cost rather than on merit. Its guarantee is genuinely stronger than A's — not merely
delayed detection but no usable signal at all. But the increment over A is narrow, because A already
requires endpoint control for a tagging attack to yield anything, and the cost is several additional
passes over every payload at every hop on hardware that is already the throughput bottleneck. For a
project with limited implementation and review capacity, spending that budget here rather than on the
unresolved findings elsewhere in the register is not the best allocation. C should be revisited if
relay hardware assumptions change or if a tagging attack against A is demonstrated to be more practical
than currently believed.

Padding all paths to a maximum above the operating length is separable from the integrity question and
is straightforwardly correct: the format's advantage is a structure independent of actual path length,
and Version 1 forfeits that advantage by operating at exactly the maximum. Raising it also creates the
capacity R3 requires, which ADR-004 and ADR-012 both depend on.

---

## Consequences

### Benefits

- Packet length ceases to be an observable signal: path position, path length, and packet category all
  become unreadable from size.
- The tagging oracle available to a malicious relay is closed; a confirmation attack now requires
  endpoint control.
- Cover traffic can be made genuinely indistinguishable from real traffic at every hop, which ADR-013
  depends on.
- Capacity exists for the per-hop instructions that ADR-004 and ADR-012 require.
- Fragmentation ambiguity and the associated resource-exhaustion surface are removed.

### Tradeoffs

- Corrupted packets traverse the full path before being discarded, wasting network resources and giving
  a malicious relay a cheap way to consume downstream capacity.
- Relays lose the ability to detect that they were handed a malformed payload, which removes a
  diagnostic signal.
- Padding all paths to a longer maximum increases per-packet overhead for every user, including at
  levels using fewer hops.
- Payload integrity rests on a single check with no redundancy.

### Risks

- **The end-to-end integrity check becomes a single point of failure.** A defect in it is not caught by
  any other mechanism, so it requires proportionate test attention.
- **Injected-garbage resource attacks are unquantified.** The cost to a relay of forwarding
  attacker-generated invalid packets has not been measured, and the mitigation strategy is not yet
  determined.
- **The filler construction in the routing block remains unverified.** ADR-005 depends on resolving
  this; the payload decision does not remove the question for the header.
- **Payload size is unsettled.** Deferring it to measurement is correct, but the throughput ceiling
  cannot be assessed until it is fixed.

---

## Security Impact

Removes length as an observable, defeating length-based cross-link correlation by a two-vantage
observer and path-position inference by a single-link observer. Restores the precondition on which the
format's unlinkability argument depends — that argument is currently unavailable, not merely weakened.

Closes the per-hop tagging confirmation channel available to any relay in the path.

Leaves intact: timing-based correlation, which length invariance does not address; and the resource
asymmetry from carrying invalid packets end-to-end, which is a new and accepted exposure.

## Performance Impact

Per-hop cost decreases slightly, as a stream transform is cheaper than authenticated encryption.
Per-packet overhead increases, because all paths pad to a longer maximum. Net direction depends on the
payload size chosen and is expected to be approximately neutral.

Under attack, relay load may increase, since invalid packets are forwarded rather than dropped early.

Aligning the tunnel's maximum transmission unit with payload capacity eliminates fragmentation work,
which is a modest improvement in the common case and a significant one in the pathological case.

## Implementation Impact

Affects packet construction, per-hop processing, the reply path, cover-packet generation, and tunnel
configuration.

Requires a new capability: a wire-length invariant assertion covering every path length and packet
category. The audit established that a large test suite does not detect invariant violations unless the
invariant is expressed as an assertion, and this is the specific instance that demonstrated it.

Renders obsolete per-hop payload authentication and any fragmentation path that the revised maximum
transmission unit makes unnecessary.

## Migration Impact

Wire-breaking and not stageable. Packets constructed under the old and new geometries are mutually
unprocessable, and a mixed network would reintroduce exactly the length-based distinguishability the
decision removes — migrated and unmigrated traffic would be trivially separable.

Must therefore be bundled into a coordinated transition with the other wire-breaking changes, per
ADR-015.

---

## Related Findings

**Resolves:**
- `ZP-C-01` — packet size disclosing circuit position; the primary finding this ADR exists to address.
- `ZP-H-02` — the per-hop tagging oracle, eliminated by moving integrity end-to-end.
- `ZP-M-05` — no routing capacity and fixed path length, addressed by raising the maximum.
- `ZP-M-71` — the maximum transmission unit and payload capacity mismatch.

**Substantially addresses:**
- `ZP-M-72` — padding overhead and its throughput consequences, through the payload-size decision
  deferred to measurement.

**Constrains but does not resolve:**
- `ZP-M-04` — the routing-block filler construction, which remains unverified and is ADR-005's concern;
  this decision assumes it is correct.
- `ZP-L-06` — nonce derivation fragility in the payload transform, which the new construction must not
  reintroduce.
- `ZP-C-28` — cover-traffic indistinguishability, which depends on this decision but is not resolved by
  it.

## Related ADRs

- **Depends on:** ADR-001 (a single geometry follows from a single wire image).
- **Depended on by:** ADR-004 (the delay parameter needs routing capacity), ADR-012 (the key epoch
  needs routing capacity), ADR-005 (packet construction builds on this geometry), ADR-013 (cover
  indistinguishability depends on length invariance), ADR-006 (the return path must share the
  geometry).
- **Related:** ADR-015 (bundling of wire-breaking changes).

## Future Work

- Settle payload size by measurement, evaluating the throughput and latency trade-off across
  representative traffic.
- Determine the maximum path length value, balancing hidden-path-length benefit against per-packet
  overhead.
- Quantify the injected-garbage resource attack and decide whether a mitigation is warranted, such as
  a rate limit on packets from a single upstream neighbour.
- Revisit Alternative C if relay hardware assumptions change materially or if a practical tagging
  attack against end-to-end integrity is demonstrated.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
