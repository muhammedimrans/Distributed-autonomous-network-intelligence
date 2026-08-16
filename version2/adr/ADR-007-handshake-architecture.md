# ADR-007: Handshake Architecture

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Zero Protocol Version 1 supports four distinct handshake types, established over time and coexisting.
Two are classical, one adds post-quantum key material without authentication, and one adds both
post-quantum key material and certificate-based authentication. The last of these is not the one in
general use; the certificate infrastructure that would support it is built but not connected, so the
deployed system predominantly uses the unauthenticated post-quantum variant.

The consequence is that a client performs an anonymous key exchange with each hop. Nothing in the
handshake binds the exchange to the identity of the node the client believes it is talking to. Identity
comes entirely from whatever the directory said, and the directory has its own weaknesses (ADR-009).
Chained together, an adversary who can influence what the directory returns supplies their own key
material, the unauthenticated handshake completes normally, and the client builds a path composed
entirely of the adversary. No cryptography is broken. This is the most realistic complete compromise of
the system, and it requires no cryptanalysis at all.

Several supporting problems compound it. Multiple handshake types are a downgrade surface: if a client
attempting the authenticated variant falls back to the unauthenticated one on failure, an active
adversary forces that fallback by interfering. Multiple types are also an anonymity partition, since
which handshake a client uses is observable. The key combination for the hybrid exchange does not bind
the transcript, so the derived key does not depend on the messages that produced it. There is no
mechanism to make an unauthenticated handshake expensive for the initiator, so a node must perform
substantial public-key work for any packet an unauthenticated stranger sends. And at least one input
validation failure aborts rather than returning an error, making a single packet sufficient to stop a
node.

### Requirements

- **R1.** Every hop handshake must bind the exchange to the node's long-term identity, such that only
  the holder of that identity can complete it.
- **R2.** Exactly one handshake type. No negotiation, no fallback, no downgrade path.
- **R3.** The derived key must depend on the complete handshake transcript, including the handshake
  type, so that any alteration produces a different key.
- **R4.** Security must hold unless both the classical and post-quantum components are broken.
- **R5.** A node must be able to reject an unauthenticated or spoofed initiation cheaply, before
  performing any expensive operation.
- **R6.** No input from the network may cause a node to terminate abnormally.
- **R7.** The handshake must be amenable to formal analysis.

### Threat Model

- **The active man-in-the-middle**, who substitutes key material for one or more hops. This adversary
  currently succeeds against the deployed handshake, and defeating them is the primary purpose of this
  decision.
- **The downgrade adversary**, who interferes with a stronger handshake to force a weaker one.
- **The resource attacker**, who floods nodes with handshake initiations from spoofed sources to
  consume public-key computation.
- **The single-packet denial-of-service attacker**, who sends malformed input to terminate a node.
- **The harvest-now-decrypt-later adversary**, against whom the post-quantum component is directed.

### Constraints

- **Node identity must come from somewhere trustworthy.** Binding the handshake to an identity is only
  useful if the client learned the correct identity, which makes this decision dependent on ADR-009.
- **Post-quantum key material is large**, so handshake messages are large, which interacts with the
  amplification and flooding concerns.
- **Relay hardware is modest.** Public-key operations per handshake are the dominant cost and the
  binding constraint on resistance to flooding.
- **The project has limited cryptographic review capacity**, which favours established constructions
  over bespoke ones — the same consideration as ADR-005.

---

## Alternatives Considered

### Alternative A — Retain multiple handshake types, connect and default to the authenticated one

Keep the existing types, complete the certificate infrastructure, and make the authenticated variant
the default while retaining others for compatibility.

**Advantages.** The smallest change, and it addresses the central authentication defect directly. The
authenticated variant already exists and has a defined structure, so much of the work is connection
rather than construction. Retaining other types preserves interoperability with nodes that have not
upgraded, which on a small network with heterogeneous operators has real practical value. It allows a
gradual transition rather than a coordinated one.

**Disadvantages.** Every retained type is a downgrade target, and the value of authentication is
bounded by the weakest reachable alternative — an adversary who can force a fallback has defeated the
entire mechanism. Multiple types remain observable and therefore partition the anonymity set. Four
handshake paths is four times the surface to fuzz, model, and audit, in a project that has done none of
those. The compatibility benefit is real but small, since the network is tiny and the operators few.

### Alternative B — One bespoke authenticated hybrid handshake

Consolidate to a single handshake type, designed for this system, binding node identity, combining
classical and post-quantum key agreement with full transcript binding, and incorporating a cheap
pre-authentication check.

**Advantages.** Satisfies every requirement directly, with no downgrade surface and no partition. A
single path to fuzz, model, and audit — a large reduction in surface relative to four. Tailored to this
system's specific needs, including its identity model and its anti-flooding requirements, without
compromise. One handshake is also far easier to reason about when arguing security properties.

**Disadvantages.** It is a bespoke authenticated key exchange, and bespoke authenticated key exchanges
are among the most reliably error-prone constructions in applied cryptography. The failure modes are
subtle, the review requirement is high, and this project has no independent cryptographic review. The
existing hybrid combination already exhibits a transcript-binding defect, which is evidence that the
capacity to get this right unaided is not established.

### Alternative C — One handshake built on an established analysed framework

Consolidate to a single handshake type, but construct it as an instance of an existing framework for
authenticated key exchange, extended with post-quantum key agreement following an established pattern.

**Advantages.** Satisfies the same requirements as B while inheriting an existing security argument
rather than requiring a new one. Frameworks of this kind have machine-checked analyses, published
patterns for the identity-binding property required here, and established approaches to hybrid
post-quantum extension. R7 becomes achievable rather than aspirational, because the framework is
designed to be analysable. Reviewers can check conformance to a known pattern instead of evaluating a
novel design, which is a much cheaper and more reliable review.

**Disadvantages.** Framework patterns may not fit this system's requirements exactly, and adapting one
is where adopted designs acquire novel defects — with neither the original's analysis nor a bespoke
design's coherence. The anti-flooding mechanism required here is not part of most such frameworks and
must be layered on. It constrains future changes to what the framework can express. And there is a
learning cost for a maintainer who has already built something different.

---

## Decision

Zero Protocol Version 2 adopts **exactly one hop handshake**, constructed on **an established analysed
framework** extended with post-quantum key agreement — Alternative C.

Specific decisions:

- **Identity binding is mandatory.** The node's long-term identity is an input to key derivation, so
  that only the identity holder can complete the exchange. A handshake that completes is proof of
  identity.
- **All other handshake types are retired**, with no fallback and no negotiation. Failure to complete
  is failure to build the path.
- **Key derivation binds the complete transcript**, including the handshake type and all public
  values, with length-delimited inputs.
- **The hybrid combination follows an established construction**, so that the composite retains its
  security properties rather than depending on an ad-hoc combination.
- **A cheap pre-authentication check precedes any expensive operation**, allowing a node to discard
  unauthenticated initiations at negligible cost, and a source-validation mechanism is available under
  load to defeat spoofed flooding.
- **No network input may cause abnormal termination.** Validation failures produce errors and silent
  discards.
- **Silence on failure.** A node that rejects an initiation does not respond distinguishably, which is
  also required by ADR-008 for probing resistance.

---

## Why This Decision Was Chosen

Alternative A's compatibility argument deserves weight, because on a network this small the loss of any
operator is significant, and a coordinated upgrade is a real burden. But the argument fails on its own
terms: retaining a weaker handshake for compatibility means an adversary can force it, so the network
does not actually gain the authentication it is upgrading to obtain. The compatibility is with an
option that must never be used, which makes it compatibility with a vulnerability. Given that the
operator count is small enough for a coordinated upgrade to be feasible, the cost of A's alternative is
lower than it appears and the benefit is largely illusory.

The choice between B and C is the same question ADR-005 faces for the packet construction, and it is
answered the same way, more strongly. Authenticated key exchange is the area of applied cryptography
where independent implementation most reliably produces subtle, exploitable errors, and where the
errors are least likely to be caught by testing because the protocol works correctly in the absence of
an adversary. The existing transcript-binding defect is direct evidence: the combination looks
reasonable, produces working sessions, and fails a property that matters. That defect was found by
review, not by the test suite, and the project has no standing review capacity.

C's decisive advantage is that it changes what review must establish. Under B, a reviewer must evaluate
a novel authenticated key exchange from first principles — expensive, requiring rare expertise, and
error-prone even when done well. Under C, a reviewer checks conformance to a known pattern, which is
cheaper, more reliable, and achievable by more people. For a project that must eventually commission an
external audit, this materially changes what that audit costs and what it can conclude.

C also makes R7 realistic rather than aspirational. Frameworks in this class are built to be
analysable, and machine-checked analyses of their patterns exist. A bespoke design would require
modelling from scratch, which is a large effort the project has not scheduled — and an unmodelled
bespoke handshake in a system claiming this level of security is not a defensible position.

C's adaptation risk is real and is the strongest argument against it. The anti-flooding mechanism in
particular is not typically part of such frameworks and must be layered on, and layering is where
adapted designs break. This is mitigated by keeping the layering strictly outside the key exchange —
the cheap check and source validation operate on messages before the exchange is entered, so they do
not alter the analysed construction. Where a framework pattern genuinely cannot express a requirement,
the correct response is to reconsider the requirement before modifying the pattern.

The anti-flooding decision is separable and independently justified. A node currently performs
substantial public-key work for any packet a stranger sends, from a source that may be spoofed. On the
modest hardware in use, a single attacker can saturate a node, and spoofing prevents blocklisting. A
cheap check that fails without expensive work reduces the attacker's leverage by orders of magnitude,
and source validation removes spoofing. That these mechanisms also provide the probing resistance
ADR-008 requires is a genuine architectural economy: one mechanism, two properties.

---

## Consequences

### Benefits

- Path construction becomes resistant to an active man-in-the-middle. This closes the system's most
  realistic complete compromise, which currently requires no cryptanalysis.
- The downgrade surface is eliminated, so the authentication cannot be bypassed by forcing a weaker
  option.
- The handshake ceases to be an anonymity partition.
- Handshake flooding becomes expensive for the attacker rather than for the node, and spoofed flooding
  becomes ineffective.
- One handshake path to fuzz, model, and audit rather than four.
- Formal analysis becomes achievable, and conformance review becomes cheap.
- Probing resistance is obtained from the same mechanism, benefiting ADR-008.

### Tradeoffs

- Nodes that cannot support the single handshake are excluded, requiring a coordinated upgrade across
  all operators.
- Framework conformance constrains future handshake changes to what the framework expresses.
- Adaptation for the anti-flooding layer is a novel element outside the analysed construction.
- Larger handshake messages from post-quantum material interact with flooding concerns.

### Risks

- **Adaptation risk.** The layered anti-flooding mechanism sits outside the analysed pattern, and its
  interaction with the exchange has not been modelled.
- **Authentication is only as good as the identity source.** Binding to an identity the client learned
  from a compromised directory achieves nothing, so this decision's value is contingent on ADR-009.
  This is the most important limitation and is easily overlooked.
- **Coordinated upgrade risk.** A single mandatory handshake means an operator who does not upgrade
  leaves the network, which at current size is a material reduction.
- **Framework selection is not yet made**, and an unsuitable choice would be expensive to reverse.

---

## Security Impact

Defeats the active man-in-the-middle at path construction, which is presently the most realistic route
to complete deanonymisation and requires no cryptanalysis. Eliminates the downgrade path by which
authentication would otherwise be bypassed.

Substantially raises the cost of handshake flooding and removes source spoofing as an amplifier.
Removes a single-packet node termination.

Makes the composite hybrid security argument sound by binding the transcript, so the derived key
depends on the exchange that produced it.

Leaves intact: everything downstream of correct identity. If the directory supplies the wrong identity,
this decision provides authenticated communication with the adversary. That is a genuine limitation and
is the reason ADR-009 is a dependency rather than a companion.

## Performance Impact

Per-handshake cost increases modestly from identity binding and full transcript derivation. Under
attack, cost falls dramatically, since the cheap check discards junk before any public-key operation —
the change of interest is not the nominal cost but the ratio between attacker and defender effort.

Handshake messages grow, affecting path-construction latency, which is already several seconds.

Retiring three handshake paths reduces code size and per-message dispatch work.

## Implementation Impact

Affects handshake construction and processing, key derivation, node identity management, and the
node's inbound dispatch path.

Requires new capabilities: identity-bound key derivation, framework-conformant construction,
pre-authentication filtering, and source validation under load.

Renders obsolete three handshake types, the negotiation and fallback logic, and the ad-hoc key
combination.

## Migration Impact

Wire-breaking and requiring coordinated upgrade, since a node supporting only the old handshakes cannot
participate. Not stageable: retaining old handshakes during a transition preserves the downgrade path
the decision exists to remove, so a transitional period is a period without the property.

This is the change with the strongest operator-coordination requirement in Version 2, and it should be
sequenced with that in mind under ADR-015.

---

## Related Findings

**Resolves:**
- `ZP-C-14` — the unauthenticated default handshake; the principal finding.
- `ZP-C-15` — the potential downgrade path, eliminated by having no alternative to downgrade to.
- `ZP-H-16` — the hybrid combination's missing transcript binding.
- `ZP-H-17` — handshake flooding, addressed by the pre-authentication check and source validation.
- `ZP-C-18` — abnormal termination on malformed input.
- `ZP-M-19` — incomplete transcript coverage.
- `ZP-M-23` — the unused forward-secrecy mechanism, resolved by consolidating on one construction.

**Substantially addresses:**
- `ZP-H-56` — hidden-service circuits using the unauthenticated handshake, resolved by there being no
  unauthenticated handshake.
- `ZP-C-37` — probing resistance, through silence on failure.

**Constrains but does not resolve:**
- `ZP-M-20`, `ZP-M-21` — post-quantum library maturity and key hygiene.
- `ZP-C-42`, `ZP-C-43` — directory trust, on which this decision's value depends entirely.
- `ZP-M-58` — the hidden-service key exchange, which should be reconsidered under the same reasoning.

## Related ADRs

- **Depends on:** ADR-009 (identity binding requires a trustworthy identity source).
- **Depended on by:** ADR-008 (probing resistance shares the pre-authentication mechanism), ADR-011
  (hidden-service circuits use this handshake), ADR-005 (consistent treatment of the
  bespoke-versus-adopted question).
- **Related:** ADR-015 (strongest operator-coordination requirement).

## Future Work

- Select the framework and the post-quantum extension pattern, and record the choice in an amending
  ADR.
- Produce a machine-checked model of the resulting handshake, including the layered anti-flooding
  mechanism.
- Determine source-validation activation thresholds under load.
- Reconsider the hidden-service key exchange under the same bespoke-versus-adopted reasoning
  (ADR-011).

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. |
