# EDS-006 — Traffic Shaping

**Document type:** Engineering Design Specification
**Status:** Draft for Engineering Readiness Review
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §12, §5.4 · ADR-013, ADR-021, ADR-021 Am.01, ADR-018, ADR-018 Am.01, ADR-016, ADR-016 Am.01
**Implementation status:** Confirmed defect (RS-04) — emission is currently fixed-period, unconditional,
and additive

---

## 1. Scope

The emission schedule, rung occupancy, rung transitions, and traffic-category handling. Rung *values*
(ratio, count, delays) are deferred to measurement by ADR-021 and are **out of scope**; this document
specifies the structure and behaviour those values parameterise.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | Observed emission rate MUST be independent of real traffic rate. | INV-COVER-01 · ADR-013 |
| **R02** | Real traffic MUST NOT cause an emission outside the schedule. It is queued and carried by the next scheduled emission. | INV-COVER-01 · §12.2 |
| **R03** | Where no real traffic is queued at a scheduled emission, a dummy MUST be emitted. | §12.2 |
| **R04** | Inter-emission intervals MUST be drawn from a memoryless distribution. Emission MUST NOT be periodic. | INV-COVER-02 · ADR-013 |
| **R05** | The ladder MUST be geometric: each rung a fixed multiple of the rung below, identical between all adjacent pairs. | ADR-021 §Decision 1 |
| **R06** | Rung count MUST be small, fixed, and a network-wide constant. | ADR-021 §Decision 2 |
| **R07** | Transitions MUST be between adjacent rungs only. Rung skipping MUST NOT occur. | ADR-021 §Decision 3 |
| **R08** | Ascent MUST be evaluated only at a traffic-independent decision epoch, against the internal congestion and demand estimate. | INV-COVER-04 · ADR-021 Am.01 |
| **R09** | Descent MUST be evaluated only at a decision epoch, and hysteresis is mandatory: descent MUST require a stronger estimate excursion than ascent. | INV-COVER-04 · ADR-021 Am.01 |
| **R09a** | Emergency descent MAY exist only for severe sustained congestion. It MUST be rare, bounded, and MUST NOT introduce predictable transition behaviour. | ADR-021 Am.01 |
| **R10** | Both directions MUST observe a minimum dwell time on the occupied rung. | ADR-021 §Decision 6 |
| **R11** | Transition timing MUST NOT be aligned to any network-wide clock. | ADR-021 §Decision 7 |
| **R12** | The occupied rung MUST be determined by traffic volume and MUST NOT be determined by protection level. | INV-COVER-03 · ADR-021 |
| **R13** | The ladder, its ratio, its count, and both delays MUST be identical at every protection level. | INV-COVER-03 · INV-WIRE-03 |
| **R14** | Cover traffic MUST be indistinguishable from real traffic at every hop; category MUST be discernible only to the final recipient. | INV-PKT-04 · §12.4 |
| **R15** | Client-originated cover MUST be present at every protection level. | §12.4 · `ZP-H-30` |
| **R16** | At levels claiming correlation resistance, cover MUST return to its originator so suppression is detectable. | §12.5 |
| **R17** | Reply-block supply MUST be carried within scheduled emissions at a rate determined by the occupied rung. | INV-ROUTE-06 · ADR-018 |
| **R18** | Keepalive traffic MUST be folded into the emission schedule and MUST NOT be separately observable. | INV-WIRE-03 · `ZP-M-75` |

---

## 3. State machine

### 3.1 Emission

```
        ┌────────────────────────────────┐
        │          SCHEDULED             │◄──────────────┐
        │ (awaiting next emission point) │               │
        └───────────────┬────────────────┘               │
                        │ point reached                  │
                        ▼                                │
              ┌───────────────────┐                      │
              │ queue non-empty?  │                      │
              └───┬───────────┬───┘                      │
               yes│           │no                        │
                  ▼           ▼                          │
          ┌────────────┐ ┌────────────┐                  │
          │ EMIT REAL  │ │ EMIT DUMMY │                  │
          └──────┬─────┘ └──────┬─────┘                  │
                 └───────┬──────┘                        │
                         └───────────────────────────────┘
                          next interval drawn from Exp(rung rate)
```

**The forbidden transition is direct.** No edge may exist from *real traffic arrival* to *emit*. Arrival
enqueues and does nothing else (R02). This edge is the substance of confirmed finding `ZP-C-28`.

### 3.2 Rung occupancy

```
      decision epoch: estimate above ascent threshold (hysteresis), dwell satisfied
        ┌──────────────────────────────────────────────────────────┐
        │                                                          ▼
   ┌────┴─────┐                                              ┌──────────┐
   │ RUNG n   │                                              │ RUNG n+1 │
   └────┬─────┘                                              └────┬─────┘
        ▲                                                         │
        └──────────────────────────────────────────────────────────┘
       decision epoch: estimate below descent threshold (hysteresis), dwell satisfied
```

Adjacent transitions only (R07). Both directions evaluated **only at decision epochs** (R08, R09).
Hysteresis mandatory: descent requires a stronger excursion than ascent (R09). Both subject to dwell
(R10). Epochs are traffic-independent and never aligned to a shared clock (R11). Emergency descent is
the sole exception path (R09a).

**Determinism.** Rung occupancy is a deterministic function of queue history and elapsed time. It MUST
NOT be a function of protection level, path identity, destination, or activity context (R12).

---

## 4. Inputs

| Input | Source | Constraint |
|---|---|---|
| Real traffic | Application interface | Enqueued only; never triggers emission |
| Queue occupancy history | Local | The sole determinant of rung transitions |
| Ladder parameters | Network-wide constants | Identical at every level (R13) |
| Reply-block demand | EDS-003 | Consumes scheduled emissions; does not alter rate |
| Congestion estimate | EDS-004 | Read only at a decision epoch; never triggers a transition directly (INV-COVER-04) |

**Prohibited inputs to rung selection:** protection level, path identity, destination, activity context,
time of day, any network-wide clock.

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Scheduled emission (real, dummy, loop, or reply block) | Transport | Indistinguishable in size and structure |
| Rung state | EDS-003 (supply rate), EDS-004 (descent target) | Local only |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Queue overflow at the occupied rung | Queue bound reached | Drop from the queue. MUST NOT emit off-schedule to drain |
| Rung floor reached with sustained demand | At lowest rung, queue growing | Remain at floor. Throughput is capped by design |
| Rung ceiling reached | At highest rung | Remain at ceiling |
| Scheduler drift | Emission points diverge from the intended distribution | Correct by re-drawing, never by burst emission |
| Oscillation between adjacent rungs | Repeated transitions at dwell minimum | Dwell bounds frequency; persistent oscillation is an escalation (EDS-004 §10) |
| Cover suppression by an intermediate node | Returned cover fails to arrive | Detectable at levels implementing R16; response is path replacement (EDS-002) |

**Critical anti-pattern.** Any mechanism that emits early to drain a backlog violates R02 and destroys
R01. Backlog is handled by rung ascent, not by off-schedule emission.

## 7. Recovery

Scheduler recovery is re-drawing the next interval from the current rung's distribution. There is no
catch-up emission and no compensation for missed points — compensation would correlate emission with
history, defeating R01.

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Measure emission rate distribution under idle and under saturating demand at a fixed rung | R01 — MUST be statistically identical |
| **T02** | Trace the code path from traffic arrival to emission | R02 — no direct edge may exist |
| **T03** | Autocorrelate captured emission times | R04 — no significant periodicity |
| **T04** | Compute ratios between adjacent rungs | R05 — MUST be constant |
| **T05** | Force demand across the range; record transitions | R07 — no skips |
| **T06** | Drive the estimate across both thresholds; verify transitions occur only at epochs and that descent requires a stronger excursion | R08, R09 — hysteresis present, epoch-gated |
| **T07** | Run many clients; correlate transition times across them | R11 — MUST NOT cluster |
| **T08** | Two clients at different levels, identical traffic volume; compare occupied rungs | R12, R13 — MUST be identical |
| **T09** | Compare cover, loop, and real packets at each intermediate hop | R14 |
| **T10** | Capture the client access link at every level; confirm client-originated cover present | R15 |
| **T11** | Suppress cover at an intermediate node; observe originator detection | R16 |
| **T12** | Vary return demand at a fixed rung; measure supply rate | R17 — MUST be rung-determined |
| **T13** | Capture and search for separately-identifiable keepalive traffic | R18 |

**T01 and T08 are the primary regression anchors.** T01 currently fails (RS-04). T08 is the direct
verification of INV-COVER-03.

---

## 9. Security constraints

**ADRs:** ADR-013 (sending process), ADR-021 (ladder structure), ADR-018 (supply coupling), ADR-016
(congestion descent), ADR-001 (level indistinguishability).

**Threats:** A-TWO (correlation — the adversary this subsystem exists to defeat), A-LINK (rate and
periodicity inference, level classification), A-NODE (cover identification and suppression).

**Invariants:** INV-COVER-01, INV-COVER-02, INV-COVER-03, INV-PKT-04, INV-WIRE-03, INV-ROUTE-06,
INV-LEVEL-01.

**Security Model:** §10 (traffic-analysis resistance — **Conditional; currently not delivered per
RS-04**), §12 (website fingerprinting — explicitly not claimed).

---

## 10. Notes for implementation

This subsystem carries the protocol's flagship claim and currently delivers none of it. RS-04 established
that emission is a fixed-period unconditional timer with no queue reference — additive cover, which
provides no correlation resistance.

The work is a replacement, not a repair. T02 is the acceptance criterion: if a code path exists from
arrival to emission, the subsystem is non-conforming regardless of its other properties.
