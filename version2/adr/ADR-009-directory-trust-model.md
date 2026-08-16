# ADR-009: Directory Trust Model

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Before a client can build a path it must learn which nodes exist and what their identity keys are.
Everything else in the system depends on that answer being right. An adversary who determines a
client's view of the network chooses the client's path, and choosing the path is equivalent to
compromising every hop in it — without breaking any cryptography.

Version 1's answer to this question has four weaknesses that compound into a single critical exposure.

The node list is served signed, but a client that receives an unsigned response accepts it with a
warning rather than rejecting it. An adversary who can answer the request therefore supplies any node
list they wish. Combined with the unauthenticated handshake (ADR-007), the client builds a path
composed entirely of the adversary.

The signing key is a single key, pinned on first contact. This is a single point of total compromise,
and the trust-on-first-use model means an adversary present at first launch establishes themselves
permanently — first launch being exactly the moment a user in a hostile network is most likely
observed.

There is no documented freshness or rollback protection, so a validly signed but outdated node list can
be replayed to reintroduce nodes since withdrawn or found malicious.

The peer-to-peer discovery layer intended to reduce dependence on the directory has its own problems:
contact eviction that favours new entries over established ones, node identifiers that can be generated
to target a chosen position, and unauthenticated sender identity. Together these make it inexpensive to
displace a client's honest contacts. Peer exchange is entirely unauthenticated. And beneath both, the
network's initial entry points are a small fixed set.

### Requirements

- **R1.** A client must never accept an unverified node list. There is no acceptable degraded mode.
- **R2.** Compromise of any single key must not permit an adversary to determine a client's view of the
  network.
- **R3.** A node list must carry a validity period and a monotonic version, and clients must reject
  stale, future-dated, or downgraded lists.
- **R4.** Trust-on-first-use must be eliminated; the root of trust ships with the client.
- **R5.** Peer discovery must not permit inexpensive displacement of honest contacts.
- **R6.** All discovery records must be authenticated and must support revocation.
- **R7.** The trust model must not depend on a single organisation or jurisdiction.

### Threat Model

- **The directory-substituting adversary**, who supplies a false node list and thereby chooses the
  client's entire path. This is the primary adversary and the most realistic complete compromise.
- **The key-compromise adversary**, who obtains the signing key by compromise, seizure, or legal
  compulsion.
- **The first-contact adversary**, who is present at first launch and establishes a false root of trust
  permanently.
- **The rollback adversary**, who replays an old but validly signed list.
- **The eclipse adversary**, who displaces a client's discovery contacts to control its view.
- **The Sybil adversary**, who creates many identities to occupy a disproportionate share of selection.

### Constraints

- **Decentralisation is not itself a security property.** The relevant question is who can lie to a
  client about the network. A design with no authority has no one who can lie authoritatively and also
  no one who can be believed, which is not obviously better.
- **Multiple independent authorities require multiple independent operators**, which is a governance
  problem the project has not solved and cannot solve in code.
- **Full node lists do not scale** beyond a certain network size, and a client's particular view is
  itself potentially identifying.
- **The network currently has one operator**, so any multi-party trust model is aspirational in the
  near term.

---

## Alternatives Considered

### Alternative A — Single authoritative directory, properly secured

Retain one directory, remove the unsigned fallback, add validity periods and version monotonicity,
ship the key with the client rather than pinning on first contact.

**Advantages.** Directly closes the critical exposure with a small change, and does so immediately —
this is achievable now, whereas multi-party alternatives require operators the project does not have.
It is simple to implement, reason about, and audit. Certificate systems and update systems routinely
operate on this model with acceptable results. It satisfies R1, R3, and R4 completely.

**Disadvantages.** Fails R2 and R7: the single key remains a single point of total compromise, and its
holder can deanonymise the entire network by publishing a malicious list. It concentrates that power in
one organisation and one jurisdiction, which for a system whose users may include people at risk from
states is a substantial weakness. Key rotation and revocation remain unsolved with a single key.

### Alternative B — Threshold-signed authority set

Multiple independent authorities jointly produce the node list, requiring agreement from a defined
fraction before clients accept it. Authority keys ship with the client.

**Advantages.** Satisfies R2 and R7: no single key or operator can determine a client's view, and
compromise of one authority is contained. It distributes the legal and political exposure across
jurisdictions, which is the actual protection against compulsion. It has extensive precedent in the
most successful system in this space, so its operational characteristics are known. It provides a
natural framework for rotation and revocation, since the set can change by agreement.

**Disadvantages.** Requires multiple genuinely independent operators, which is a governance problem the
project has not begun and cannot solve technically — and without genuine independence the model
provides the appearance of distributed trust without its substance, which is worse than A's honest
concentration. It is more complex to implement and operate, requires a mechanism for authorities to
reach agreement, and does not address scaling.

### Alternative C — Fully decentralised discovery with no authority

Abandon the authoritative list entirely. Clients learn about nodes exclusively through peer-to-peer
discovery, relying on self-authenticating records.

**Advantages.** No single point of compromise and no authority to compel, satisfying R2 and R7 in the
strongest form. No governance problem, since there is no privileged role to assign — which is a
genuine advantage for a project without an organisation behind it. It scales naturally and avoids the
full-list distribution problem entirely.

**Disadvantages.** Self-authenticating records establish that a node vouches for itself, not that it
should be trusted or that it is distinct from a thousand others created by the same adversary. Without
an authority there is no mechanism to establish which nodes genuinely exist and are independently
operated, so Sybil resistance collapses and eclipse becomes the primary attack. Different clients
develop different network views, which is both a fingerprint and an inconsistency that path-selection
weighting cannot work around. Revocation is very difficult without a party empowered to revoke.

---

## Decision

Zero Protocol Version 2 adopts **a threshold-signed authority set** — Alternative B — as the root of
trust for node identity and network membership, with **hardened peer-to-peer discovery used for
reachability and availability but never as a source of trust.**

Specific decisions:

- **Authority public keys ship with the client.** No trust-on-first-use for the root of trust.
- **A node list is accepted only with signatures from a defined fraction of the authority set.** There
  is no unsigned path, no warn-and-continue, and no fallback endpoint.
- **Node lists carry a validity period and a monotonic version**, and clients reject stale,
  future-dated, and downgraded lists.
- **Authorities must be operated by distinct parties in distinct jurisdictions.** This is a governance
  requirement without which the technical mechanism provides only the appearance of distributed trust.
- **Peer-to-peer discovery is hardened** — contact eviction favouring established contacts, identifiers
  that cost work to generate, authenticated sender identity, lookups over multiple independent paths,
  and diversity constraints on contacts.
- **Discovery records are authenticated and revocable**, and carry a nonce to prevent replay within
  their validity period.
- **Discovery informs reachability, never trust.** A node learned only through discovery may be
  contacted but does not enter path selection until it appears in a verified list.
- **Interim posture:** until the authority set exists, the system operates with a single authority and
  states this limitation explicitly rather than describing itself as decentralised.

---

## Why This Decision Was Chosen

The separation of *trust* from *reachability* is the central idea and resolves what otherwise appears
to be a conflict between B and C.

Alternative C's appeal is genuine, and for a project without an organisation behind it, the absence of a
governance requirement is a real advantage. It fails on a point that is easy to miss: self-authenticating
records prove authorship, not legitimacy. A record signed by a key proves the key holder created it, and
an adversary can create ten thousand keys. Without a party establishing which nodes genuinely exist and
are independently operated, there is no basis for believing a node list is a description of a network
rather than a description of an adversary. Decentralisation removes the party who can lie
authoritatively and simultaneously removes the party who can be believed — and a system where nothing
can be believed is not more secure than one with a trusted party, merely differently vulnerable. The
attacks it invites, Sybil and eclipse, are cheaper than compromising a well-run authority.

That said, C's mechanisms are valuable for what they are good at. Peer-to-peer discovery is an excellent
way to find reachable nodes, resist blocking, and operate when the directory is unavailable. It is a
poor way to decide who to trust. Version 1 conflates these, using discovery as a trust fallback, and
that conflation is what makes eclipse a path-selection attack rather than merely an availability
problem. Separating them retains C's benefits without its central weakness, and is the reason this ADR
does not choose between B and C so much as assign each to its proper role.

Alternative A is the honest near-term position and is not so much rejected as superseded by its own
success condition. It closes the critical exposure immediately and is achievable today, whereas B
requires operators the project does not have. But it leaves a single key whose holder can deanonymise
every user, and for a system whose users may face state adversaries, a single point of legal compulsion
is not an acceptable resting place. The decision therefore adopts B as the target and A as the interim,
with the explicit requirement that the interim be described accurately. Claiming decentralisation while
operating a single authority is precisely the class of overstatement Version 2 exists to eliminate.

The governance requirement is stated as a decision rather than as an aspiration because the technical
mechanism is worthless without it. Threshold signing across authorities all operated by one party, or
all in one jurisdiction, provides the appearance of distributed trust with none of the substance —
arguably worse than A, since it invites misplaced confidence. The property that matters is not the
signature threshold but the independence of the signers, and independence is not a technical property.

Rejecting stale and rolled-back lists closes an attack that survives every other measure: an adversary
who cannot forge a list can replay an old one, reinstating nodes since withdrawn. This is inexpensive
and is the natural next attack once signing is enforced.

---

## Consequences

### Benefits

- The most realistic complete compromise — path selection determined by an adversary — is closed.
- No single key or operator can determine a client's network view, once the authority set exists.
- Trust-on-first-use is eliminated; the root of trust ships with the client.
- Rollback and stale-list replay are closed.
- Eclipse ceases to be a path-selection attack, becoming at most an availability problem, because
  discovery no longer confers trust.
- Discovery records become authenticated and revocable.

### Tradeoffs

- Requires independent operators in distinct jurisdictions — a governance obligation with no technical
  substitute, and the hardest requirement in Version 2 to satisfy.
- More complex than a single directory, both to implement and to operate.
- Clients cannot use nodes learned only through discovery for path selection, reducing the effective
  node pool.
- Ships an interim posture weaker than the target, which must be described accurately rather than
  aspirationally.
- Does not address the scaling limits of distributing full node lists.

### Risks

- **The governance requirement may not be met.** If independent operators do not materialise, the
  system remains on the interim single-authority posture indefinitely, and the risk is that this is
  described as if it were the target.
- **Authority independence is unverifiable by clients.** A client cannot tell whether authorities are
  genuinely independent, so the property depends on external transparency.
- **Discovery hardening is unvalidated.** The identifier cost and diversity constraints are design
  assumptions whose adequacy has not been measured.
- **Full-list distribution does not scale**, and the design does not currently address what happens as
  the network grows.
- **Shipping keys with the client makes rotation a release problem**, and a compromised authority
  cannot be replaced faster than clients update.

---

## Security Impact

Closes the system's most realistic complete compromise. This is the highest-value security change in
Version 2, because every other protection is conditional on the client selecting a path the adversary
does not control — a condition currently obtainable by an adversary who can answer one request.

Eliminates trust-on-first-use, closing permanent compromise by a first-contact adversary. Closes
rollback replay. Reduces eclipse from a deanonymisation attack to an availability attack.

Leaves intact: compromise of a threshold of authorities; the interim single-authority exposure; and
Sybil resistance, which depends on selection weighting in ADR-010 as much as on the trust model.

Note the dependency direction: ADR-007's handshake authentication and this decision are mutually
reinforcing, and neither is sufficient alone. Authenticating to an identity supplied by a compromised
directory achieves nothing; a correct directory with an unauthenticated handshake achieves nothing.

## Performance Impact

Verification cost per node list increases with the number of signatures, which is negligible relative
to path construction.

List distribution grows with network size, which is a scaling concern rather than a present cost.

Discovery hardening adds cost: identifier generation becomes deliberately expensive, and multi-path
lookups multiply query traffic.

## Implementation Impact

Affects node-list retrieval and verification, client trust configuration, discovery contact management,
record validation, and path-selection eligibility.

Requires new capabilities: threshold verification, validity and version enforcement, expensive
identifier generation, multi-path lookup with agreement, and a separation between reachability
knowledge and trust knowledge.

Renders obsolete the unsigned fallback, the alternative unsigned endpoint, first-contact key pinning,
and the use of discovery as a trust source.

## Migration Impact

Not wire-breaking in the packet sense, but breaking for clients, which must ship with authority keys
and cannot operate without them. Clients cannot be partially migrated: one that accepts unsigned lists
retains the exposure.

The authority set can be introduced incrementally — beginning with one and adding as operators become
available — provided the threshold is enforced from the outset and the current posture is stated
accurately.

---

## Related Findings

**Resolves:**
- `ZP-C-42` — the unsigned node-list fallback; the finding of greatest practical severity.
- `ZP-C-43` — single trust-on-first-use key, absent freshness, and absent rollback protection.
- `ZP-C-44` — discovery contact displacement, targetable identifiers, and unauthenticated sender
  identity.
- `ZP-H-46` — unauthenticated peer exchange.
- `ZP-M-47` — discovery record replay and absent revocation.

**Substantially addresses:**
- `ZP-H-45` — discovery as an amplification vector, through authenticated sender identity and source
  validation.
- `ZP-M-48` — blockable entry points, partially; the distribution mechanism remains ADR-008's work.
- `ZP-H-38` — trust-on-first-use for node credentials, which now come from the verified list.

**Constrains but does not resolve:**
- `ZP-C-14` — handshake authentication, which depends on correct identity from this decision.
- `ZP-C-61` — path selection, which depends on a trustworthy node list.
- `ZP-M-86` — operator concentration, which is the governance precondition for this decision's value.

## Related ADRs

- **Depends on:** ADR-015 (the interim posture and its accurate description).
- **Depended on by:** ADR-007 (identity binding requires trustworthy identity), ADR-010 (selection
  requires a trustworthy list), ADR-008 (node credentials come from the list), ADR-011
  (hidden-service discovery relies on the hardened layer), ADR-005 (rotating key material is published
  through the directory).

## Future Work

- Establish the authority set: identify operators, define independence criteria, and define admission
  and removal processes. This is the largest non-technical dependency in Version 2.
- Address list distribution scaling, and the question of whether a client's particular network view is
  itself identifying.
- Determine identifier generation cost and diversity constraint parameters by measurement.
- Define authority key rotation and revocation, given that keys ship with the client.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Separation of trust from reachability is the central idea; governance requirement recorded as a decision, not an aspiration. |
