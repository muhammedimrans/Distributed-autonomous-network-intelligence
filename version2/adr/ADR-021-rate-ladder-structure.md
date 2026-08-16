# ADR-021: Rate Ladder Structure

**Status:** Accepted
**Date:** 2026-07-29
**Deciders:** Chief Protocol Architect
**Authority:** ARB-007 · Freeze criterion F-06
**Version:** 1.0

> **AMENDED — ADR-021-AM-01.** §Decision items 4 and 5 of this ADR is superseded by final ARB decision **E-02**.
> See [`ADR-021-AMENDMENT-01-decision-epochs.md`](ADR-021-AMENDMENT-01-decision-epochs.md). Historical content below is preserved unaltered; where the two
> differ, the amendment governs.

---

## Context

### Problem Statement

ADR-013 reconciles constant-rate emission with variable throughput by having a client occupy one rung of
a discrete rate ladder, with a minimum dwell time and rate-limited transitions. It left rung count,
spacing, dwell duration, and transition policy unset, and recorded that a poor choice produces either a
new fingerprint or unusable throughput.

The ARB separated two questions (ARB-007): ladder **structure** is architectural because it determines
whether INV-COVER-03 can be verified at all; exact **rates** are a measurement question and belong to
Engineering Design. This ADR settles structure only.

Phase 2.5 confirmed `ZP-C-28`: the current implementation emits on a fixed period, unconditionally,
additively. There is no ladder today. This ADR specifies what replaces that.

### Requirements

- **R1.** The rung a client occupies MUST be determined by traffic volume and never by protection level
  (INV-COVER-03).
- **R2.** The ladder, dwell times, and transition policy MUST be identical at every protection level.
- **R3.** Rung count must be small enough that rungs are populated and large enough that throughput is
  usable.
- **R4.** Transitions must not encode information beyond the volume change that caused them.
- **R5.** The structure must be verifiable — INV-COVER-03 must become testable.

### Threat Model

- **A-LINK** observing rung occupancy and transition timing. Rung occupancy is an accepted residual
  (Threat Model R8); the ladder must not add more than that.
- **A-TWO** correlating transition events at both ends. A transition is a discrete observable at a
  specific time, and simultaneous transitions at two vantages are a correlation signal.

### Constraints

- Emission remains memoryless within a rung (INV-COVER-02); the rung sets the rate parameter, not a
  period.
- The lowest rung determines whether constrained connections can participate; excluding them shrinks the
  anonymity set (Threat Model R14).
- Reply-block supply is carried within scheduled emission and scales with the rung (ADR-018).

---

## Alternatives Considered

### Alternative A — Few widely-spaced rungs

Three or four rungs, each a large multiple of the one below.

**Advantages.** Rungs are heavily populated, so occupancy discloses little. Transitions are rare, so the
transition signal is weak. Simple to specify and verify.

**Disadvantages.** Large steps mean a client just above a rung boundary emits far more than it needs,
wasting bandwidth, while a client just below is throttled far below its demand. The gap between adjacent
rungs is itself informative: a transition reveals a large volume change. Poor fit to real traffic, which
varies continuously.

### Alternative B — Many closely-spaced rungs

Eight or more rungs with modest ratios between them.

**Advantages.** Close fit to demand, so little waste and little throttling. Transitions are small, so
each discloses little.

**Disadvantages.** Approximates a continuous rate, which is what the ladder exists to prevent — with
enough rungs, occupancy tracks demand closely enough to reconstruct the traffic pattern. Rungs are
sparsely populated, so occupancy becomes identifying. Transitions are frequent, and frequent transitions
are themselves a rich signal even when each is small.

### Alternative C — Geometric ladder with a fixed ratio, bounded count, and asymmetric transitions

A small fixed number of rungs in geometric progression. Ascent is permitted promptly on sustained
demand; descent is delayed and requires a longer quiet period.

**Advantages.** Geometric spacing matches how traffic demand actually varies — by order of magnitude
rather than linearly — so a fixed ratio fits the whole range with few rungs. Bounded count keeps rungs
populated. Asymmetric transitions address the specific weakness of both A and B: prompt ascent avoids
throttling when demand is real, while delayed descent means the ladder does not track demand downward
closely, which is the direction in which tracking would reveal the traffic pattern's shape.

**Disadvantages.** Delayed descent wastes bandwidth after a burst ends. Asymmetry is more complex to
specify and verify than a symmetric rule. The ratio must be chosen without measurement at this stage.

---

## Decision

Zero Protocol adopts **Alternative C**. Structure only; values are Engineering Design.

1. **The ladder is geometric.** Each rung is a fixed multiple of the rung below. The multiple is
   identical between all adjacent pairs.
2. **The rung count is small and fixed**, bounded such that every rung is expected to be populated at
   realistic deployment scale. The count is a network-wide constant.
3. **Transitions are between adjacent rungs only.** A client MUST NOT skip rungs.
4. **Ascent is permitted on sustained demand** after a minimum observation period.
5. **Descent requires a longer quiet period than ascent requires demand.** The descent delay MUST exceed
   the ascent delay.
6. **Both directions observe a minimum dwell time** on the occupied rung.
7. **Transition timing MUST NOT be aligned to any network-wide clock.** Each client's transition
   decisions are made against its own timeline, so transitions do not cluster across clients.
8. **The ladder, its ratio, its count, and both delays are identical at every protection level** and are
   determined by traffic volume alone (R1, R2).

---

## Why This Decision Was Chosen

A and B fail in opposite directions and the failure is the same quantity: how closely rung occupancy
tracks demand. B tracks it too closely and reconstructs the traffic pattern the ladder exists to hide.
A tracks it too loosely and makes each transition a large, informative event while wasting bandwidth
throughout.

Geometric spacing resolves the range problem that drives B toward many rungs. Traffic demand varies by
orders of magnitude between idle and bulk transfer, and a geometric ladder covers that range with few
rungs precisely because the steps grow with the rate. A linear ladder needs many rungs to cover the same
range, which is how B arises.

Transition asymmetry is the substantive contribution and addresses something neither A nor B considers.
The two directions are not equally informative. Ascent follows a demand increase the adversary can
often infer anyway — the user started a transfer. Descent reveals that demand has *ceased*, and the
timing of cessation is closely tied to what the user was doing. Making descent slow means the ladder does
not report the end of activity promptly, which is the direction where prompt reporting is most
revealing. The cost is bandwidth wasted after a burst, and the architecture accepts that in exchange for
blunting the more informative edge.

Prohibiting rung-skipping and clock alignment addresses correlation rather than inference. A skip is a
larger, more distinctive event than a step. Clock-aligned transitions would cause clients to transition
together, creating a network-wide synchronised signal and, worse, giving A-TWO simultaneous events at
both vantages — the exact correlation the emission schedule exists to prevent.

Deferring the ratio, count, and delays is deliberate and follows ARB-007's separation. Those values
require measurement against real traffic, and choosing them here without data would substitute
confidence for evidence. What this decision fixes is everything a reviewer needs to verify
INV-COVER-03: that the ladder exists, that it is geometric, that occupancy depends on volume alone, and
that the parameters do not vary by level.

---

## Consequences

**Benefits.** INV-COVER-03 becomes testable — two clients at different levels with identical volume must
occupy identical rungs. Rung count is bounded, so occupancy remains coarse. Descent asymmetry blunts the
more informative transition direction. No network-wide synchronised transition signal.

**Tradeoffs.** Bandwidth is wasted after bursts end, by design. Clients just below a rung boundary are
throttled. Asymmetric rules are more complex to specify and verify than symmetric ones.

**Risks.** The ratio and count are unset, and a poor choice reintroduces the A or B failure modes — this
decision constrains the shape, not the outcome. Descent delay interacts with ADR-018's reply-block supply
and ADR-016's congestion response, both of which are rung-coupled; the combined behaviour is unvalidated.
The lowest rung's viability for constrained connections is unestablished and bears on Threat Model R14.

---

## Impact

**Security.** Makes the ladder verifiable against INV-COVER-03 and bounds the residual signal recorded as
Threat Model R8. Does not eliminate rung observability, which remains accepted residual.

**Performance.** Throughput is quantised. Post-burst bandwidth waste is inherent to the descent rule.

**Implementation.** Affects the client's emission scheduler and rung controller. Interacts with ADR-016
and ADR-018, both of which consume the rung as an input.

**Migration.** Not wire-breaking in packet terms, but it changes traffic behaviour substantially and is
user-visible in bandwidth consumption. Should not precede ADR-003 geometry, on which cover
indistinguishability depends.

---

## Related

**Findings.** Resolves the structural component of `ZP-C-28` (confirmed, RS-04) and `ZP-H-29`
(confirmed). Constrained by `ZP-H-30`, `ZP-M-72`, `ZP-M-86`.
**ADRs.** Depends on ADR-013, ADR-001, ADR-003. Depended on by ADR-016, ADR-018.
**Specification.** §12.3 status changes from `[Pending Decision]` to `[Ratified]`; structure inserted.
**Invariants.** INV-COVER-01, INV-COVER-02, INV-COVER-03 ratified.

## Future Work

- Determine ratio, rung count, and both delays by measurement against representative traffic.
- Establish the lowest viable rung for constrained connections; exclusion is self-defeating.
- Validate the combined behaviour of rung transitions, reply-block supply, and congestion descent.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-29 | Chief Protocol Architect | Initial. Structure fixed; values deferred per ARB-007. |
