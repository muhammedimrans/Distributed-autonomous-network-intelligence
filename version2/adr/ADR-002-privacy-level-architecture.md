# ADR-002: Privacy Level Architecture (L1–L4)

**Status:** Draft
**Date:** 2026-07-28
**Deciders:** Principal Security Architect
**Version:** 0.1

---

## Context

### Problem Statement

Zero Protocol exposes four privacy levels to users. The mechanisms behind them — onion routing, Sphinx
packet formats, Poisson mixing, cover traffic, reply blocks — are not concepts a general user can
evaluate. A user cannot reasonably be asked whether they want single-use reply blocks. They can
reasonably be asked what they are trying to protect against.

An abstraction is therefore necessary. The question is what that abstraction should be, because the
current one has three defects.

First, the levels are presented as a numbered strength ladder, which communicates *the same thing,
more of it*. That is inaccurate. The lowest level routes through a single hop, where one node sees both
the user and their destination. It is not weak anonymity; it is no anonymity. A user selecting it under
the impression that they are getting a lesser version of the strongest level has been misled by the
presentation, not by any specific false statement.

Second, a numbered scale beginning at 1 anchors users at the bottom, and the bottom is faster. The
system's own default is the third level, but the presentation works against the default.

Third, and least obvious: the levels compete for population. In an anonymity network users are not only
consumers of protection but its supply — one user's anonymity is other users' traffic. A fast, weak
option does not merely serve a different segment; it drains population from the option that most needs
it, and it wins that competition because users prefer speed. The protective levels are therefore
weakened by the existence of the permissive ones.

A decision is needed on whether user-facing levels survive at all, and if so, what they should mean.

### Requirements

- **R1.** A non-technical user must be able to select correctly without understanding any protocol
  mechanism.
- **R2.** Each level must state honestly what it does not protect against, not only what it does.
- **R3.** The presentation must not encourage users toward weaker levels than their situation warrants.
- **R4.** No level may claim a property it does not deliver at its configured parameters.
- **R5.** Changing level must not itself create a correlation event.
- **R6.** Levels must not be selectable by software acting without the user's knowledge.
- **R7.** The level structure must not require protocol variation (per ADR-001).

### Threat Model

This decision concerns the **user's own decision-making** as much as any network adversary. The
relevant failure is a user selecting a level that does not protect against their actual adversary,
because the presentation did not let them tell.

It also concerns the **link observer**, in that level selection must not be observable (ADR-001), and
the **local software adversary** — malware or a hostile application on the user's machine that could
silently downgrade protection.

It does not address whether the underlying mechanisms are correctly implemented, which is the subject
of the other ADRs.

### Constraints

- **ADR-001 is binding:** levels may not differ in ways visible on the access link.
- **Meaningful mixing requires substantial latency.** A level claiming timing-correlation resistance
  cannot also be fast. This is physics, not a tuning problem, and the level structure must accommodate
  it rather than obscure it.
- **The mass-market use case is real and must be served.** The majority of prospective users want
  protection from their ISP and public wireless networks, not from a global adversary. A system that
  serves only the latter has a small population, and a small population is itself an anonymity failure.
- **The `.zero` service ecosystem is currently empty**, which bounds the near-term usefulness of any
  level restricted to it.

---

## Alternatives Considered

### Alternative A — A single operating mode

The system offers no choice. Every user receives the same protection, as Tor, Signal, and WireGuard
each do in their respective domains.

**Advantages.** The largest possible anonymity set, since there is only one configuration. No user can
choose incorrectly, which eliminates an entire class of failure and satisfies R1 trivially. No
presentation problem, no cannibalisation, no level-switching risk. It is the simplest thing to build,
document, and audit, and the precedent from mature systems is strong.

**Disadvantages.** A single operating point must be either slow or weak. If slow, it excludes the
mass-market user entirely, and the population shrinks — which harms the anonymity of the users who
remain, so the choice is self-defeating on its own terms. If fast, no mixnet claim is possible and the
project's central technical contribution is abandoned. It also offers nothing to the user whose threat
is genuinely just an ISP, forcing them to pay costs they do not need.

### Alternative B — Levels as a strength ladder

The current model retained: four numbered levels representing increasing protection, each configured
with whatever mechanisms suit it.

**Advantages.** Intuitive numbering that users grasp immediately without explanation. Genuine product
differentiation, allowing the system to serve both the casual and the high-risk user from one codebase.
Users retain agency over their own latency-protection trade-off, which is respectful of the fact that
they know their situation better than the software does. It is the status quo, so it carries no
migration or re-education cost.

**Disadvantages.** A numbered ladder implies the levels differ in degree when the lowest differs in
kind — a single-hop proxy is not a weaker mixnet. Numbered scales anchor users low, working against the
intended default. The levels compete for population and the weak ones win. And under the current
implementation the ladder is dishonest in a specific way: the default level claims
timing-correlation resistance at parameters that do not provide it.

### Alternative C — Levels as a trust ladder over one wire image

Four levels retained, but redefined so that each removes exactly one party from the set the user must
trust, expressed in those terms rather than as strength grades. All levels share one wire image, with
variation confined to the channels permitted by ADR-001.

**Advantages.** Gives every level a one-sentence explanation a user can evaluate without technical
vocabulary — *who can still deanonymise you* — satisfying R1 and R2 simultaneously. The ladder is
honest by construction, because each step names what remains trusted rather than implying that
everything is covered. It preserves the mass-market use case while removing its anonymity-set cost.
It permits loss-framed presentation, which counteracts the cannibalisation dynamic.

**Disadvantages.** Requires users to think in terms of adversaries, which is a heavier cognitive step
than picking a number, and some users will not engage with it. The lowest level must be visually and
verbally separated from the others, complicating the interface. It constrains what a level may be:
levels that do not correspond to removing a trusted party have no place in the scheme, which forecloses
some future product options.

---

## Decision

Zero Protocol Version 2 retains four user-facing levels, redefined as a **trust ladder**. Each level
removes exactly one party from the set the user must trust:

| Level | Removes trust in | Still trusted |
|---|---|---|
| **L1** | The local network — ISP, public wireless, employer | The first hop |
| **L2** | The first hop | Timing; a network-wide observer |
| **L3** | Timing correlation | The exit |
| **L4** | The exit | — no public-internet path exists |

Each level's user-facing description states, in one sentence, **who can still deanonymise the user at
that level.** That sentence is the primary interface element, not a strength grade or a number.

Supporting decisions:

- **L3 is the default.** Levels below it are presented as reductions in protection, not as the base
  from which one upgrades.
- **L1 is presented as a distinct category**, separated from the anonymity levels, because it differs
  in kind and not in degree.
- **The level never adapts automatically.** No condition — network quality, battery, throughput —
  causes the system to change protection level on the user's behalf.
- **Level changes are treated as security events**, requiring circuit teardown, a randomised delay
  before rebuild, and first-hop rotation on transitions into the mixing levels.
- **Level changes require human confirmation** and cannot be effected by local software.
- **Leak prevention and stream isolation are not level-dependent** and are applied at full strength
  everywhere.

---

## Why This Decision Was Chosen

Alternative A is the option with the strongest precedent, and it deserves more weight than it usually
receives. Every mature system in this space converged on a single mode, and they did so for good
reasons. It was rejected because of the population argument: a single operating point either excludes
the mass-market user or abandons the mixnet claim, and the first of those harms anonymity through
population loss just as surely as partitioning does. In a network with Zero Protocol's current size,
excluding the largest available user population is not a defensible trade. If the network were large
and established, A would be a stronger candidate.

Alternative B fails R2 and R4 rather than failing on structure. The defect is not that there are four
levels; it is that they are presented as degrees of a single quantity when the lowest is categorically
different, and that the default level currently claims a property it does not deliver. Both defects are
in the semantics of the ladder, not in its existence — which is what makes C available.

C was chosen because the trust framing solves the user-comprehension problem and the honesty problem
with the same mechanism. "The exit can still see which sites you visit" requires no knowledge of
Sphinx, mixing, or cover traffic, and it is a complete and accurate statement of the residual risk. A
user can compare that sentence against their own situation, which is exactly the evaluation R1
requires and the one a numbered scale prevents.

The ladder is also principled rather than arbitrary. Each step removes one party, so the sequence has
a reason for its order and a natural stopping point — L4 is the strongest level because there is no
further party to remove once the exit is gone. This is why L4 is defined as a functional restriction
rather than as more mixing: increasing the delay further would be more of the same quantity, whereas
removing the exit removes an adversary. The former is a slider; the latter is a decision.

C's cost is that L3, the default, must become substantially slower than at present in order to satisfy
R4. This is accepted deliberately. A level that claims timing-correlation resistance at parameters
that do not provide it is worse than one that makes no claim, because users make decisions on the
claim. If the resulting latency is unacceptable to a user, the correct outcome is that they choose L2
knowingly — not that L3 quietly under-delivers.

The prohibition on automatic adaptation deserves specific justification. An automatic downgrade is a
protection change triggered by network conditions, and network conditions can be influenced by an
adversary. A system that lowers protection when the network degrades hands the adversary a mechanism
for lowering protection. This is why R3 is stated as a requirement rather than a preference.

---

## Consequences

### Benefits

- Users can select correctly without understanding any protocol mechanism.
- Each level's claim is precise and defensible, and each level's limits are stated as prominently as
  its protections.
- The mass-market use case is served without draining the anonymity set, because L1 shares the access-
  link wire image with L4 (ADR-001).
- The default is the protective level, and the presentation reinforces rather than undermines it.
- The level structure requires no protocol variation, so future adjustment is a policy change.
- L4 offers something genuinely stronger than "more delay" — the removal of an adversary class.

### Tradeoffs

- L3 becomes substantially slower than the current default, which existing users will experience as a
  regression and which must be communicated as a correction rather than shipped quietly.
- L4 forgoes public-internet access entirely, so its usefulness is bounded by an ecosystem that does
  not yet exist.
- The trust framing asks more of users than a number does, and some will not engage with it.
- Level-change friction, introduced deliberately, will be experienced as inconvenience.

### Risks

- **Users may abandon L3 for L2 en masse** once the latency is honest, concentrating population in the
  level with weaker guarantees. This would be an unwelcome outcome but an informed one, which is
  preferable to the current uninformed alternative.
- **L4 may be unusable in practice** until the service ecosystem grows, making it an aspirational level
  that no one selects. Its value is real but deferred.
- **The trust ladder's honesty depends on the mechanisms actually working.** If ADR-013's cover traffic
  or ADR-004's delays do not deliver, the ladder becomes precisely the kind of false statement it was
  designed to prevent. The framing does not substitute for the mechanisms.
- **Level-switch mitigations are unvalidated.** The randomised rebuild delay is a design assumption
  whose adequacy has not been measured.

---

## Security Impact

Addresses a failure mode not usually treated as a security property: users selecting protection
inadequate for their adversary because the interface did not let them tell. For a privacy system this
is a first-order concern, since a correctly implemented protocol used at the wrong setting protects
no one.

Closes the level-switching correlation channel, in which a user's transition between levels — often
prompted by a specific concern — is observable to their first hop as a departure and arrival.

Closes the local-software downgrade path by requiring human confirmation.

Does not itself provide any network-level protection; every level's actual guarantee comes from the
mechanisms in the other ADRs. This decision governs which guarantees are claimed and how they are
presented.

## Performance Impact

L3's latency increases substantially — the largest user-visible performance change in Version 2, and a
deliberate correction rather than a regression. L1 and L2 gain latency and bandwidth overhead from
ADR-001's unification. L4 matches L3 in latency and differs in reachability rather than speed.

Level changes become slower by design, as the randomised rebuild delay is a security mechanism.

## Implementation Impact

Affects level definition and policy mapping, the level-change path, the interface presentation layer,
and the control interface's authorisation model.

Requires a new capability: level changes as a controlled security transition with teardown, delay, and
first-hop rotation, rather than a configuration write.

Renders obsolete any automatic level adaptation and any programmatic level-setting interface.

## Migration Impact

L4's semantics change from "more mixing" to "no public-internet egress", which is a functional change
users must be told about explicitly — an L4 user after migration cannot reach the sites they could
before. L3's latency change is user-visible and requires communication.

Neither is wire-breaking on its own; both are policy changes over the ADR-001 wire image. The
transition is therefore about user expectation management rather than protocol compatibility.

---

## Related Findings

**Resolves:**
- `ZP-H-30` — the default level's lack of client cover, corrected by requiring client cover at any
  level claiming timing resistance.
- `ZP-M-73` — programmatic control of privacy level, closed by the human-confirmation requirement.

**Substantially addresses:**
- `ZP-H-32` — inadequate mix delay at the default level; L3's parameters are corrected to match its
  claim.
- `ZP-H-11` — hidden-service traffic distinguishability, which L4's design assumes is fixed.

**Constrains but does not resolve:**
- `ZP-C-67` — stream isolation, placed in the invariant set rather than treated as a level property.
- `ZP-M-86` — network size, which bounds every claim any level makes and is stated in the interface.
- `ZP-C-54`, `ZP-C-55` — hidden-service weaknesses that bound L4's actual value.

## Related ADRs

- **Depends on:** ADR-001 (levels are expressed as policy over a single wire image), ADR-004 (the
  latency choice lives in the encrypted delay parameter).
- **Depended on by:** ADR-013 (cover traffic requirements per level), ADR-014 (L4's egress
  prohibition), ADR-011 (L4's dependence on the hidden-service subsystem).
- **Related:** ADR-015 (user communication of the L3 and L4 changes).

## Future Work

- Determine whether two delay classes across four levels is correct, or whether L2 and L3 should share
  parameters and be distinguished on another axis.
- Validate the level-change mitigations, particularly the rebuild delay distribution.
- Evaluate whether network size and operator diversity should be surfaced in the interface as a
  first-class risk indicator, given that every level's claim is bounded by it.
- Revisit L4's definition once the `.zero` ecosystem is non-empty; its current value is largely
  prospective.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Principal Security Architect | Initial draft. Retains four levels against the audit's original recommendation to collapse them; see ADR-001 for the underlying reasoning. |
