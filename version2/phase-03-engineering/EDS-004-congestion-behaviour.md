# EDS-004 — Congestion Behaviour

**Document type:** Engineering Design Specification
**Status:** Ratified for implementation — E-02 resolved
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §7.9 · ADR-016, ADR-016 Am.01, ADR-021, ADR-021 Am.01, ADR-018, ADR-004, ADR-010

---

## 1. Scope

Node behaviour under queue pressure and client behaviour on observed loss. ADR-016 fixes the mechanism;
this document specifies decision points, observable behaviour, and the invariants that bound it.

**No algorithm is invented here.** ADR-016 requires stateless queue management with no congestion
signal; the discard rule's construction is an implementation choice bounded by R01–R03 below.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | A relay's queue-management rule MUST NOT consult any flow identifier, source, destination, or packet content beyond what routing already requires. | INV-ROUTE-05 · ADR-016 |
| **R02** | A relay MUST NOT generate a congestion signal — no notification, no mark, no explicit feedback. | INV-ROUTE-05 · ADR-016 |
| **R03** | Queue capacity MUST be bounded by configuration, independently of offered load. | ADR-016 · R6 |
| **R04** | A relay MUST NOT vary per-hop delay in response to load. | ADR-004 · ADR-016 |
| **R05** | A relay MUST NOT alter any behaviour observable in its traffic on the basis of load. | §3.5 · ADR-016 |
| **R06** | Congestion estimation MUST be continuous and MUST update an internal estimate only. It MUST NOT directly trigger a ladder transition. | INV-COVER-04 · ADR-016 Am.01 |
| **R06a** | Ladder transitions MUST be evaluated only at traffic-independent decision epochs. | INV-COVER-04 · ADR-016 Am.01 |
| **R06b** | Decision epochs MUST NOT be synchronised using any global clock and MUST preserve indistinguishable client behaviour. | INV-COVER-04 · ADR-021 Am.01 |
| **R06c** | Hysteresis, adjacent-rung movement, and minimum dwell remain mandatory. | ADR-021 Am.01 |
| **R06d** | Emergency descent MAY exist only for severe sustained congestion threatening protocol usability. It MUST be rare, bounded, and MUST NOT introduce predictable transition behaviour. | ADR-016 Am.01 · ADR-021 Am.01 |
| **R07** | Congestion MUST NOT cause a client to change protection level, path length, or diversity constraints. | INV-LEVEL-02 · §7.8 |
| **R08** | Congestion MUST NOT be an input to path selection at in-flight granularity. | ADR-010 · ADR-016 |
| **R09** | Sustained congestion is expressed only through advertised capacity affecting future selection via the directory. | ADR-016 · ADR-010 |
| **R10** | Discard MUST NOT produce a response distinguishable from that of a host not running the protocol. | INV-AUTH-05 |

---

## 3. State machine

### 3.1 Relay queue state

```
   ┌──────────┐  occupancy < threshold   ┌───────────┐
   │  NORMAL  │◄─────────────────────────│ PRESSURED │
   └────┬─────┘                          └─────┬─────┘
        │ occupancy ≥ threshold                │ occupancy ≥ capacity
        └─────────────────────────────────────►│
                                               ▼
                                        ┌──────────┐
                                        │ DISCARD  │ (rule consults no flow information)
                                        └──────────┘
```

| State | Behaviour | Observable difference |
|---|---|---|
| NORMAL | Enqueue and forward after the sender-specified delay | — |
| PRESSURED | Identical to NORMAL | **None.** R05 forbids any observable change |
| DISCARD | Apply the discard rule; the discarded packet produces nothing | Loss only, indistinguishable from any other loss |

**There is no transition that emits anything.** The machine's entire observable surface is the absence of
forwarded packets. This is the structural compliance property ADR-016 selected.

### 3.2 Client congestion architecture — three separated components

```
  ┌────────────────────────┐  estimate   ┌──────────────────┐  transition  ┌────────────────────┐
  │ CONGESTION ESTIMATOR   │────────────►│ DECISION LOGIC   │─────────────►│ LADDER TRANSITION  │
  │ continuous             │             │ epoch-gated only │              │ MECHANISM          │
  │ loss, delay trends,    │             │ hysteresis       │              │ adjacent rung only │
  │ other indicators       │             │ dwell check      │              │ minimum dwell      │
  └────────────────────────┘             └──────────────────┘              └────────────────────┘
        ▲                                        ▲                                   │
        │ observations                           │ decision epoch                    ▼
        │ (never emit, never transition)         │ (traffic-independent,          rung change
        └────────────────────────────────────────┘  no global clock)
```

| Component | Runs | May change emission? | May change rung? |
|---|---|---|---|
| Congestion estimator | Continuously | **No** | **No** |
| Decision logic | At decision epochs only | No | Requests transition |
| Ladder transition mechanism | On decision | Yes (rate parameter) | Yes |

**The forbidden edge is direct.** No path may exist from a congestion observation to a rung change. The
estimator writes an estimate; the estimate is read only at an epoch. This is the substance of E-02.

**Emergency descent** is the sole exception path, permitted only for severe sustained congestion. It MUST
be rare, bounded, and MUST NOT exhibit predictable timing.

## 4. Inputs

| Input | Source | Constraint |
|---|---|---|
| Queue occupancy | Node-local | The only permitted input to the discard decision besides capacity |
| Configured capacity | Node configuration | Fixed; not load-derived |
| Observed loss, delay trends | Client transport | Aggregate only; feeds the estimator, never a transition |
| Occupied rung | EDS-006 | Descent target is the adjacent lower rung |

**Prohibited inputs** to any congestion decision: flow identifier, source address, destination address,
packet content, protection level, path identity, per-peer counters.

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Discard | Nothing | No signal, no notification (R02) |
| Advertised capacity | Directory (EDS-005) | Sustained conditions only; long timescale |
| Transition decision | EDS-006 | Issued only at a decision epoch; subject to hysteresis, adjacency, dwell |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Sustained overload | Occupancy at capacity | Continue discarding. Node MUST NOT shed delay, alter processing, or emit |
| Queue capacity misconfigured low | Excessive discard | Operational alarm; no protocol behaviour change |
| Client at lowest rung and congestion persists | Rung floor reached | Remain at floor. MUST NOT reduce protection or alter path (R07) |
| Severe sustained congestion threatening usability | Estimator threshold | Emergency descent permitted; MUST remain rare, bounded, unpredictable (R06d) |
| Oscillation between rungs | Repeated ascent/descent | Dwell time bounds frequency; if it persists, escalate — see §10 E-02 |
| Congestion induced by an adversary | Not distinguishable from genuine congestion | Behaviour identical by design; path selection MUST NOT respond (R08) |

## 7. Recovery

Recovery is passive. Occupancy falls; forwarding resumes. Clients ascend the ladder only under ADR-021's
ascent rule, which requires sustained demand over the ascent observation period — not merely the absence
of loss.

No mechanism accelerates recovery, because any such mechanism would be a congestion signal.

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Enumerate every input consulted by the discard rule | R01 — none may distinguish flows |
| **T02** | Enumerate message types and header fields | R02 — no congestion notification may exist |
| **T03** | Drive a relay to capacity; measure memory | R03 — bounded |
| **T04** | Measure applied delay under NORMAL and at capacity | R04 — MUST be identical |
| **T05** | Capture relay output under NORMAL and PRESSURED at equal input rate | R05 — MUST be indistinguishable |
| **T06** | Induce loss; observe client protection level, path length, constraints | R07 — unchanged |
| **T07** | Induce loss at specific relays; observe subsequent path selection | R08 — MUST NOT shift toward the uncongested set |
| **T08** | Induce loss at arbitrary times; record transition timestamps | R06, R06a — transitions MUST occur only at epoch boundaries, never at the moment of loss |
| **T08a** | Correlate decision-epoch timing across many clients | R06b — MUST NOT cluster |
| **T08b** | Trace the path from a congestion observation to a rung change | R06 — no direct edge may exist |
| **T08c** | Drive severe sustained congestion; measure emergency-descent frequency and timing distribution | R06d — rare, bounded, unpredictable |
| **T09** | Probe a congested relay from an unrelated client | R10 |

**T07 is the route-capture guard.** An adversary who congests honest relays must not thereby steer
clients. This is the test that distinguishes ADR-016's design from the rejected Alternative C.

---

## 9. Security constraints

**ADRs:** ADR-016 (mechanism), ADR-021 (ladder rules), ADR-004 (delay immutability under load),
ADR-010 (selection integrity), ADR-018 (supply coupling).

**Threats:** A-DOS (congestion as route capture), A-NODE (queue observation for flow inference),
A-LINK (emission change correlated with congestion).

**Invariants:** INV-ROUTE-05, INV-ROUTE-02, INV-COVER-01, INV-COVER-02, INV-COVER-03, INV-LEVEL-02.

**Security Model:** §13 (availability — not guaranteed), §10 (traffic-analysis resistance — congestion
response must not undermine it).

---

## 10. Final ARB decision E-02 — applied

**Resolved.** Congestion estimation and ladder transitions are formally separated. The conflict between
ADR-016's loss-driven descent and ADR-021's quiet-period rule is dissolved rather than adjudicated in
favour of either: congestion no longer triggers transitions at all.

Congestion updates an internal estimate continuously. Transitions are evaluated only at
traffic-independent decision epochs, unsynchronised across clients. ADR-021's descent asymmetry is
preserved as **mandatory hysteresis** evaluated against the estimate, rather than as a quiet-period
trigger. Emergency descent is permitted for severe sustained congestion only, bounded to be rare and
unpredictable.

**Security effect.** An adversary who induces loss now influences only an internal estimate and cannot
time an observable transition.

**No blocker remains in this subsystem.** Both relay-side and client-side behaviour are specified.
