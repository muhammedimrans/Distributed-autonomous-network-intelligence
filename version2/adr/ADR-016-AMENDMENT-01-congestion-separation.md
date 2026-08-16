# ADR-016 Amendment 01: Congestion Estimator Separation (Final ARB Decision E-02)

**Amendment ID:** ADR-016-AM-01
**Status:** Accepted — Final
**Date:** 2026-07-30
**Amends:** ADR-016 (Congestion Response)
**Authority:** Architecture Review Board, final decision **E-02** — *Congestion Estimation and
Traffic-Shaping Ladder*
**Version:** 1.0

---

## 1. Reason for amendment

Engineering escalated **E-02** during Phase 3 (EDS-004 §10): ADR-016 permitted a client experiencing
loss to descend the rate ladder, while ADR-021 required descent to follow a quiet period longer than the
ascent delay. A client under heavy demand *and* loss — the ordinary congestion case — satisfies one rule
and violates the other.

Engineering could not resolve the conflict locally: overriding the quiet period would erode ADR-021's
descent asymmetry, and honouring it would make ADR-016's congestion response unreachable in the case it
was written for. The matter was returned to the Board.

---

## 2. Previous wording (superseded)

ADR-016 §Decision item 3:

> **Client response is confined to the rate ladder.** A client experiencing loss may move down the
> ladder subject to the dwell time and transition limits of ADR-021. It has no other congestion response
> and MUST NOT alter emission outside those rules.

---

## 3. Final ARB decision

Congestion estimation and ladder transitions are **formally separated**.

1. Clients continuously estimate congestion using internal signals, including packet loss, delay trends,
   and other congestion indicators defined by the protocol.
2. Congestion estimation SHALL NOT immediately trigger ladder transitions. Congestion updates an
   **internal congestion estimate** only.
3. Clients evaluate ladder transitions only during **traffic-independent decision epochs**.
4. Decision epochs SHALL NOT be synchronised using any global clock.
5. Decision scheduling SHALL preserve indistinguishable client behaviour.
6. Adjacent-rung transitions remain mandatory.
7. Hysteresis remains mandatory.
8. Minimum dwell time remains mandatory.
9. **Emergency descent MAY exist** only for severe sustained congestion that threatens protocol
   usability. It MUST remain rare, bounded, and SHALL NOT introduce predictable transition behaviour.

The architecture therefore separates three concerns, and this separation is normative:

```
   ┌──────────────────────┐   estimate    ┌────────────────┐   transition   ┌──────────────────┐
   │ Congestion Estimator │──────────────►│ Decision Logic │───────────────►│ Ladder Transition│
   │  (continuous)        │               │ (epoch-gated)  │                │   Mechanism      │
   └──────────────────────┘               └────────────────┘                └──────────────────┘
        loss, delay trends              traffic-independent epochs        adjacent rung, hysteresis,
        other indicators                no global clock                    minimum dwell
```

---

## 4. Engineering impact

| Area | Effect |
|---|---|
| **E-02 escalation** | **Resolved.** Removed from EDS-004 |
| **EDS-004** | Restructured around the three-component separation; estimator is continuous, decision is epoch-gated |
| **EDS-006** | Ladder transition mechanism receives decisions only from decision logic, never directly from loss |
| **Dependency graph** | Blocked edge EDS-004 → EDS-006 removed |
| **Readiness** | EDS-004 moves from PARTIAL to READY |
| **New requirement class** | Decision-epoch scheduling must be traffic-independent and unsynchronised |

The separation removes the conflict without weakening either prior rule: ADR-021's descent asymmetry
applies to the transition mechanism, and congestion reaches that mechanism only through the estimate,
evaluated at an epoch.

---

## 5. Security impact

**Improved.** Under the superseded wording, loss could produce a transition, so an adversary able to
induce loss could induce an observable transition at a time of their choosing. Epoch-gating breaks that
control: the adversary influences the estimate, not the timing of the transition.

**Preserved.** INV-COVER-01 and INV-COVER-02 are unaffected — the estimator does not alter emission, and
only the transition mechanism changes the rung. Decision epochs being traffic-independent and
unsynchronised preserves INV-COVER-03 and prevents a network-wide synchronised transition signal.

**New residual.** Emergency descent is a permitted exception and is therefore a potential observable.
The Board bounds it: rare, bounded, and not predictable. The residual is recorded in the Threat Model.

---

## 6. Traceability updates

| Reference | Change |
|---|---|
| INV-COVER-04 | **New.** Ladder transitions occur only at traffic-independent decision epochs |
| INV-ROUTE-05 | Unchanged; relay-side behaviour is not affected |
| Specification §7.9 | Restated around the three-component separation |
| Specification §12.3 | Transition trigger restated |
| Threat Model A-DOS | Residual updated: loss influences the estimate, not transition timing |
| Threat Model R8 | Emergency descent added as a bounded residual |
| EDS-004, EDS-006 | Requirements and tests updated |

---

## 7. Superseded text

ADR-016 §Decision item 3 in its entirety, and the dependent passage in ADR-016 §3.2 (client ladder
response) describing a direct loss-to-descent transition.

**Historical ADR-016 content is preserved unaltered.** This amendment governs where the two differ.

---

## 8. Effective architecture

Congestion estimation is continuous and internal. Ladder transitions occur only at traffic-independent
decision epochs, unsynchronised across clients. Adjacent-rung movement, hysteresis, and minimum dwell
remain mandatory. Emergency descent is permitted only for severe sustained congestion, and must be rare,
bounded, and unpredictable.

Relay-side congestion behaviour from ADR-016 §Decision items 1, 2, 4, and 5 remains in force unchanged:
stateless queue management consulting no flow information, no congestion signal, capacity bounded by
configuration, and no load-dependent variation in delay or observable behaviour.

---

## Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Architecture Secretary | Records final ARB decision E-02. |
