# ADR-018: Reply Path Supply and Exhaustion

**Status:** Accepted
**Date:** 2026-07-29
**Deciders:** Chief Protocol Architect
**Authority:** ARB-004 · Freeze criteria F-05, F-12
**Version:** 1.0

> **AMENDED — ADR-018-AM-01.** §Decision item 5 of this ADR is superseded by final ARB decision **E-01**.
> See [`ADR-018-AMENDMENT-01-stateless-reply-path.md`](ADR-018-AMENDMENT-01-stateless-reply-path.md). Historical content below is preserved unaltered; where the two
> differ, the amendment governs.

---

## Context

### Problem Statement

ADR-006 requires single-use reply blocks supplied in advance by the client, and identifies supply
management as the most likely source of user-visible failure in Version 2. Specification §7.4 describes
exhaustion as stalling the return direction — a description, not a requirement. No document specified
what an implementation must do when supply runs out.

The options are not equivalent. Signalling exhaustion upstream introduces a wire-visible event, and
§7.4 itself notes that supply correlates with expected return volume, so any signal is a candidate side
channel. Silent stalling is a usability failure that will be diagnosed as a network fault and
"corrected" in the field with an expedient signal — reintroducing the side channel through the back
door.

Phase 2.5 additionally confirmed `ZP-C-07` at its severe branch: relays currently forward reply bytes
verbatim, so the return direction has no unlinkability at all. Interim remediation is now required
ahead of the reply-block redesign, and this ADR governs both.

### Requirements

- **R1.** Exhaustion behaviour must be specified, not left to implementation.
- **R2.** No exhaustion signal may be attributable to a flow or correlate with return volume.
- **R3.** Supply level must not be inferable from observed traffic.
- **R4.** Exhaustion must not cause traffic to be emitted outside the tunnel (INV-IMPL-01).
- **R5.** Exhaustion must not trigger a fallback to a weaker return mechanism (P2).
- **R6.** The interim posture, pending reply blocks, must be specified rather than left as the confirmed
  defect.

### Threat Model

- **A-LINK** observing supply-correlated signalling to infer a client's expected receive volume.
- **A-NODE** at the exit, observing supply state to infer client behaviour.
- **A-DOS** inducing exhaustion to cause stalls or to force a fallback.
- **A-TWO**, against whom the interim posture currently offers nothing (RS-02).

---

## Alternatives Considered

### Alternative A — Silent stall

On exhaustion the return direction stops. No signal is generated. The client replenishes on its own
schedule and delivery resumes.

**Advantages.** No wire-visible event whatsoever, satisfying R2 and R3 by construction. Simplest
possible behaviour and trivially verifiable. No new mechanism.

**Disadvantages.** Indistinguishable from network failure to the user and to the application. Recovery
latency is bounded only by the replenishment schedule. Creates strong operational pressure to add
signalling later, which is how the side channel would eventually arrive.

### Alternative B — Explicit exhaustion signal

The far end signals when supply is low, prompting replenishment.

**Advantages.** Responsive and diagnosable; supply tracks demand closely. Prevents stalls in the
asymmetric-traffic case that ADR-006 identifies as demanding.

**Disadvantages.** The signal is a wire-visible event whose timing correlates with expected return
volume — exactly the correlation R2 forbids. It is also a new message type, and every message type is
an anonymity-set partition and an attack surface. Fails R2 and R3.

### Alternative C — Scheduled replenishment carried in the emission schedule

Reply blocks are supplied continuously as part of the client's normal scheduled emission, at a rate set
by the occupied rate ladder rung rather than by observed demand. No signal exists because supply does
not respond to demand.

**Advantages.** Satisfies R2 and R3 structurally: supply is a function of the ladder rung, which is
already public at the granularity the ladder exposes, and carries no additional information. No new
message type — blocks ride in scheduled emissions that occur regardless. Exhaustion becomes rare
because supply scales with the rung, and the rung already scales with traffic volume.

**Disadvantages.** Supply is not demand-responsive, so a burst of asymmetric traffic within a rung can
still exhaust. Consumes forward capacity continuously, including when the return direction is idle.
Couples reply-block supply to the ladder, so a ladder design error becomes a supply error.

---

## Decision

Zero Protocol adopts **Alternative C for supply and Alternative A for exhaustion.**

1. **Reply blocks are supplied continuously within the scheduled emission**, at a rate determined by the
   occupied rate ladder rung (ADR-021). Supply does not respond to observed demand.
2. **No exhaustion signal exists.** There is no message type, no flag, and no timing change by which
   exhaustion is communicated. On exhaustion the return direction stalls silently until replenishment.
3. **Stalling MUST NOT cause any fallback.** The client MUST NOT switch to an alternative return
   mechanism, reduce protection, or emit outside the tunnel.
4. **Supply level MUST NOT be inferable.** Reply blocks occupy scheduled emissions indistinguishable
   from any other, and the decision to carry a block rather than payload in a given emission MUST NOT
   be observable.
5. **Interim posture (F-12).** Until reply blocks are implemented, relays MUST apply a per-hop transform
   to return traffic so that bytes differ on every link. This does not deliver reply-block
   unlinkability and is not a substitute for it; it removes the total break confirmed by RS-02. The
   interim posture MUST be recorded in the Security Model as delivering per-hop return unlinkability
   only, with relay state still present.

---

## Why This Decision Was Chosen

The choice turns on the observation that supply and exhaustion are separable questions, and that the
best answer to each comes from a different alternative.

B was rejected outright. A demand-responsive signal is a supply-correlated signal, and supply correlates
with expected return volume. There is no way to make such a signal safe, because its information
content is precisely what makes it useful. Every argument for B is an argument for exposing the
quantity R2 protects.

Between A and C the reasoning is that A is correct about *exhaustion* and inadequate about *supply*.
A's silence is the right behaviour when supply runs out — any alternative introduces the signal B was
rejected for. But A leaves supply unspecified, and unspecified supply makes exhaustion frequent, and
frequent exhaustion produces the operational pressure that would eventually reintroduce B. Adopting A
alone would be choosing a correct behaviour and creating the conditions for its reversal.

C addresses that by making exhaustion rare without making supply responsive. Tying supply to the ladder
rung means supply scales with traffic volume — which is what demand-responsiveness was trying to
achieve — while carrying no information beyond what the rung already exposes. The ladder is already
coarse, already dwell-limited, and already public at that granularity, so no new observable is created.

The interim posture is specified because RS-02 confirmed a total break, and an architecture that knows
its implementation has no return unlinkability must say what the implementation does in the meantime.
Specifying a per-hop transform is not the redesign; it is the minimum that removes the property whereby
identical bytes traverse every return link. Recording it as insufficient is as important as requiring
it — the Security Model must not report the interim posture as if it were the target.

---

## Consequences

**Benefits.** Exhaustion behaviour is specified and carries no signal. Supply scales with volume without
demand-responsiveness. No new message type. The total return break has a specified interim remedy.

**Tradeoffs.** Supply consumes forward capacity continuously, including when the return direction is
idle. Bursts within a rung can still exhaust. Stalls are silent and therefore hard to diagnose. Supply
is coupled to the ladder.

**Risks.** Silent stalls will be reported as network faults, and the operational pressure to add
signalling persists — this decision must be defended over time, not merely made. The correct supply
rate per rung is unestablished; too low produces frequent stalls, too high wastes capacity. The interim
transform may be mistaken for the final design if the Security Model wording is not maintained.

---

## Impact

**Security.** Removes the exhaustion side channel before it can exist. Interim posture closes the
confirmed total break in the return direction (RS-02), reducing but not eliminating exposure — relay
state remains until reply blocks land.

**Performance.** Forward capacity permanently reduced by supply carriage. Return direction may stall
under asymmetric bursts.

**Implementation.** Affects client emission scheduling, supply tracking, and relay return handling
(interim). No new message type.

**Migration.** The interim transform is wire-breaking for the return direction and must precede reply
blocks. Reply blocks are a second wire-breaking change. This is the only subsystem in Version 2 that
migrates twice, as ADR-006 anticipated.

---

## Related

**Findings.** Resolves `ZP-C-07` (with ADR-005 Amendment 01), `ZP-H-08`. Interim posture addresses the
confirmed severe branch. Constrained by `ZP-H-09`, `ZP-M-10`.
**ADRs.** Depends on ADR-006, ADR-021, ADR-005 Amendment 01. Related to ADR-015 (two-stage migration).
**Specification.** §7.4 status changes to `[Ratified]`; exhaustion behaviour inserted. §6.5 gains the
interim posture note.
**Invariants.** Adds INV-ROUTE-06. INV-ROUTE-02 ratified.

## Future Work

- Establish supply rate per ladder rung against realistic asymmetric traffic.
- Determine whether burst exhaustion within a rung is frequent enough to require a bounded reserve.
- Retire the interim posture on reply-block deployment and update the Security Model in the same change.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. Interim posture added following RS-02 confirmation. |
