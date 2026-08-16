# ADR-019: Authority Governance

**Status:** Accepted
**Date:** 2026-07-29
**Deciders:** Chief Protocol Architect
**Authority:** ARB-008, ARB-019 · Freeze criterion F-07
**Version:** 1.0

---

## Context

### Problem Statement

ADR-009 established that network membership must be attested by a threshold of an authority set, and
reasoned — correctly — that threshold signing among authorities under common control is worse than an
honest single authority, because it produces the appearance of distributed trust without its substance.

It then required independence without specifying how authorities are selected, admitted, removed, or
held accountable. The Security Model classifies authenticity as Conditional on assumptions T4 and T5,
both recorded as currently false, with no documented path to making them true.

The gap is not technical. The threshold mechanism is straightforward; what is absent is the governance
that makes the threshold mean anything. An adversary who determines a client's membership view chooses
the client's entire path, so this is the decision on which every other protection is conditional.

### Requirements

- **R1.** Independence must be defined by criteria a third party can evaluate.
- **R2.** Admission and removal must follow a defined process, not ad-hoc judgement.
- **R3.** No single party may hold a blocking or controlling position.
- **R4.** Clients must be able to detect divergence between authorities.
- **R5.** The set must be able to change without a client update wherever possible.
- **R6.** The interim posture must be stated accurately wherever the trust model is described.

### Constraints

- Authority independence is unverifiable by clients; it depends on external transparency.
- Authority keys ship with the client (INV-AUTH-06), so key changes are release-coupled.
- The project currently operates one authority. Any process must describe a path from one to many.
- C19 (ARB-008) makes clients refuse to bootstrap below the threshold, so governance and threshold
  enforcement must be sequenced together or the network cannot operate.

---

## Alternatives Considered

### Alternative A — Founder-appointed authorities

The project selects authority operators by invitation, at its discretion.

**Advantages.** Fast, requires no process machinery, and permits careful vetting of early operators.
Appropriate to a project's early stage where trust is personal and the operator pool is small.

**Disadvantages.** Fails R3: the appointing party holds effective control regardless of the signature
threshold, because it chooses who signs. Fails R1: "selected by the project" is not an evaluable
independence criterion. Reproduces single-party control in a form that is harder to see, which ADR-009
identifies as worse than acknowledging it.

### Alternative B — Criteria-based admission with authority consent

Independence criteria are published. A candidate meeting them is admitted by assent of the existing
authorities above a threshold, with the project holding no special position once the set exceeds a
minimum.

**Advantages.** Satisfies R1 through published criteria and R2 through a defined process. Satisfies R3
once the set exceeds the founding minimum, since no party can admit or remove alone. Provides a
described path from one authority to many. Removal follows the same route, so a compromised or captured
authority can be excluded by its peers.

**Disadvantages.** Slower than appointment, and the founding period retains project control by
necessity. Assent-based admission can ossify — an established set may decline to admit newcomers.
Criteria require maintenance as circumstances change.

### Alternative C — Open participation with stake or proof of work

Any party meeting a mechanical qualification joins automatically.

**Advantages.** No gatekeeper, so R3 is satisfied absolutely. Fully mechanical and requires no judgement.

**Disadvantages.** Mechanical qualification is exactly what an adversary optimises for. It cannot
establish jurisdictional diversity or operational independence, which are the properties that matter —
an adversary can satisfy any mechanical test many times. Fails R1 in substance while appearing to
satisfy it. Introduces economic attackers the architecture has otherwise avoided (ADR-014 reasoning on
incentive layers).

---

## Decision

Zero Protocol adopts **Alternative B**.

1. **Independence criteria are published** and cover, at minimum: legal jurisdiction; corporate and
   beneficial ownership; infrastructure provider and physical location; operational personnel; and
   funding source. Two authorities MUST NOT share a jurisdiction, an owner, or an infrastructure
   provider.
2. **Minimum viable set is three**, consistent with C19. Below three, the network does not operate.
3. **Admission** requires a candidate to publish its independence attestation and to receive assent
   from a threshold of the existing set.
4. **Removal** follows the same threshold. Grounds are: loss of independence, failure to sign within a
   defined period, or signing membership information that diverges from the set without explanation.
5. **No party holds a permanent special position.** During the founding period, where the set is below
   the minimum, the project necessarily controls admission; that period ends at three authorities and
   the project's special position ends with it.
6. **Divergence is detectable.** Authorities publish what they sign. A client encountering
   below-threshold agreement fails closed (INV-TRUST-01) rather than selecting a majority view.
7. **The interim posture is stated accurately** wherever the trust model is described, not only in
   Specification §9.7. The system is not described as decentralised while operating below the minimum.

---

## Why This Decision Was Chosen

A was rejected because it recreates the problem ADR-009 diagnosed. If one party chooses the signers, the
threshold measures nothing about independence; it measures how many parties that one party selected.
ADR-009's central reasoning — that apparent distribution without real distribution is worse than
acknowledged concentration — applies directly to appointment, and the fact that appointment is the
natural early-stage arrangement does not make it a governance model.

C was rejected because mechanical qualification cannot establish the property that matters. Jurisdiction,
ownership, and operational independence are facts about the world, not about a protocol, and no
mechanical test evaluates them. An adversary satisfying a mechanical test repeatedly obtains multiple
authority positions, which is the exact failure the threshold exists to prevent. C also introduces
economic participation, which the architecture has deliberately avoided elsewhere.

B is chosen because it puts the evaluable criteria in public and the decision in the hands of parties
who have themselves met them. Its principal weakness — that an established set may decline to admit
newcomers — is real and is accepted, because the alternative failure modes are worse: A's gatekeeper
is a single point of capture, and C's openness admits the adversary by construction.

The founding-period concession is stated explicitly rather than elided. Below three authorities the
project controls admission; there is no way around this and pretending otherwise would be the
overstatement Version 2 exists to eliminate. What the decision does is bound the concession — it ends at
a defined point, by a defined mechanism, and the interim is disclosed.

Fail-closed on divergence rather than majority-view selection follows P2. Selecting a majority view
among disagreeing authorities is a fallback, and a fallback is an adversary's preferred path: an
adversary who compromises enough authorities to create disagreement should not thereby gain the power to
decide which view prevails.

---

## Consequences

**Benefits.** Independence becomes evaluable by third parties. No single party controls the set once
founded. Compromised authorities can be removed by peers. A described path from one authority to many
exists. Divergence fails closed.

**Tradeoffs.** Slower than appointment. Founding period retains project control. Criteria require
maintenance. Assent-based admission may ossify. The network cannot operate below three authorities,
which is a hard commitment.

**Risks.** **The set may never reach three.** This is the principal risk in Version 2 and it is not an
engineering risk — it depends on identifying parties willing to accept the exposure of operating an
authority in a distinct jurisdiction. Independence attestations are self-reported and unverifiable by
clients. Authority keys ship with clients, so set changes are release-coupled and slower than the
governance process permits.

---

## Impact

**Security.** Converts T4 and T5 from assumptions with no path to satisfaction into assumptions with a
defined process. Authenticity remains Conditional until the set reaches three — this decision does not
change the classification, it makes the condition reachable.

**Performance.** Verification cost scales with signature count; negligible relative to path
construction.

**Implementation.** Affects client trust configuration and membership verification. Requires
publication infrastructure for attestations and signed views.

**Migration.** Not wire-breaking. Client-side trust configuration. C19 enforcement must not precede the
set reaching three, or clients will refuse to bootstrap.

---

## Related

**Findings.** Resolves the governance gap in `ZP-M-86`'s dependency chain. Enables `ZP-C-42`, `ZP-C-43`
remediation to be meaningful. Constrained by `ZP-M-86`.
**ADRs.** Depends on ADR-009. Depended on by ADR-020. Related to ADR-015 (C19 sequencing).
**Specification.** §9.1 gains the governance process; §9.7 interim posture wording tightened. Adds
constraint C19 to §16.
**Invariants.** Adds INV-TRUST-06. INV-TRUST-01 ratified.

## Future Work

- Identify and approach candidate authority operators. This is the item most likely to determine the
  freeze date and is not an engineering task.
- Determine whether authority key rotation can be decoupled from client releases.
- Define the attestation format and its publication mechanism.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. |
