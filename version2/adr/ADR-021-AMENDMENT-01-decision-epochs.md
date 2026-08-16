# ADR-021 Amendment 01: Decision Epochs and Emergency Descent (Final ARB Decision E-02)

**Amendment ID:** ADR-021-AM-01
**Status:** Accepted — Final
**Date:** 2026-07-30
**Amends:** ADR-021 (Rate Ladder Structure)
**Authority:** Architecture Review Board, final decision **E-02**
**Version:** 1.0

---

## 1. Reason for amendment

ADR-021 specified ascent on sustained demand and descent after a quiet period longer than the ascent
delay. ADR-016 permitted descent on loss. Engineering escalation **E-02** (EDS-004 §10) established that
a client under simultaneous demand and loss satisfies one rule and violates the other.

The Board's resolution places transition evaluation at decision epochs, which requires ADR-021's
transition triggers to be restated in terms of the separated architecture.

---

## 2. Previous wording (superseded)

ADR-021 §Decision items 4 and 5:

> 4. **Ascent is permitted on sustained demand** after a minimum observation period.
> 5. **Descent requires a longer quiet period than ascent requires demand.** The descent delay MUST
>    exceed the ascent delay.

These described transitions as directly triggered by observed conditions.

---

## 3. Final ARB decision

Transition evaluation is relocated to traffic-independent decision epochs. The structural properties of
the ladder are unchanged.

**Retained without alteration:**
- The ladder is geometric with a constant ratio between adjacent rungs.
- Rung count is small, fixed, and a network-wide constant.
- Transitions are between adjacent rungs only.
- Minimum dwell time on the occupied rung.
- Transition timing is not aligned to any network-wide clock.
- The occupied rung is determined by traffic volume, never by protection level.
- The ladder and all its parameters are identical at every protection level.

**Restated:**
- Ascent and descent are evaluated **only at decision epochs**, not at the moment a condition is
  observed.
- **Hysteresis is mandatory**, expressed as distinct ascent and descent thresholds evaluated against the
  internal estimate. The prior asymmetry — descent slower than ascent — is preserved as hysteresis
  rather than as a quiet-period trigger.
- Decision epochs are traffic-independent and unsynchronised across clients.

**Added:**
- **Emergency descent MAY exist** for severe sustained congestion threatening protocol usability. It
  MUST be rare, bounded, and MUST NOT introduce predictable transition behaviour.

---

## 4. Engineering impact

| Area | Effect |
|---|---|
| **EDS-006** | R08 and R09 restated as epoch-evaluated with mandatory hysteresis; emergency descent added |
| **EDS-004** | Supplies the estimate; no longer requests transitions directly |
| **Compliance tests** | Ascent/descent timing tests restated as epoch-boundary tests |
| **Parameter set** | Adds decision-epoch interval distribution and hysteresis thresholds to the deferred measurement set |

The deferred-parameter position of ADR-021 is unchanged: structure is normative, values are determined
by measurement in Engineering Design.

---

## 5. Security impact

**Improved.** Decoupling transitions from observed conditions removes an adversary's ability to time an
observable transition by inducing a condition. Under the superseded wording, an adversary inducing loss
could produce a transition; under the amendment they influence only an internal estimate.

**Preserved.** Rung occupancy remains determined by traffic volume alone (INV-COVER-03). Unsynchronised
epochs preserve the prohibition on network-wide clustering.

**New residual.** Emergency descent is an exception path and therefore potentially observable. Bounded
by the Board's requirement that it be rare, bounded, and unpredictable. Recorded as a Threat Model
residual.

---

## 6. Traceability updates

| Reference | Change |
|---|---|
| INV-COVER-04 | **New.** Transitions only at traffic-independent decision epochs |
| INV-COVER-02, INV-COVER-03 | Unchanged and preserved |
| Specification §12.3 | Transition trigger restated |
| Specification §5.4 | Timing invariants restated |
| EDS-006 | R08, R09 restated; emergency descent requirement added |

---

## 7. Superseded text

ADR-021 §Decision items 4 and 5 as written. All other decision items remain in force.

**Historical ADR-021 content is preserved unaltered.**

---

## 8. Effective architecture

A geometric ladder with fixed ratio and bounded rung count. Transitions are adjacent-rung only, subject
to minimum dwell, and evaluated exclusively at traffic-independent decision epochs that are not
synchronised across clients. Hysteresis is mandatory, with descent requiring a stronger estimate
excursion than ascent. Emergency descent is permitted for severe sustained congestion, and must be rare,
bounded, and unpredictable. Rung occupancy is determined by traffic volume alone and the ladder is
identical at every protection level.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Architecture Secretary | Records final ARB decision E-02. |
