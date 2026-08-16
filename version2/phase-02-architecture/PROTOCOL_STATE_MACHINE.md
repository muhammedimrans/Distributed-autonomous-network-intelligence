# Zero Protocol Version 2 — Protocol State Machine

**Document type:** Normative conceptual state model
**Status:** **Provisional**
**Version:** 0.1
**Date:** 2026-07-28

---

## 1. Purpose and scope

This document describes the protocol's states and the permitted transitions between them, at the level
of what the protocol *is doing* rather than how it does it.

**Scope.** Conceptual states, entry and exit conditions, invariants holding in each state, and
permitted and forbidden transitions.

**Not in scope.** Data structures, concurrency, event handling, timers as implementation constructs,
error codes, or any organisation of the states into components. Two conforming implementations may
share no structural resemblance.

A state in this model is a condition of the protocol, not a location in a program.

---

## 2. Client state model

### 2.1 States

```
                    ┌──────────────┐
                    │  UNCONFIGURED│
                    └──────┬───────┘
                           │ trust root present
                           ▼
                    ┌──────────────┐
          ┌────────►│   ISOLATED   │◄──────────────┐
          │         └──────┬───────┘               │
          │                │ membership obtained    │ membership invalid
          │                ▼                        │ or expired
          │         ┌──────────────┐               │
          │         │    READY     ├───────────────┘
          │         └──────┬───────┘
          │                │ path constructed
          │                ▼
          │         ┌──────────────┐
          │         │  OPERATING   │◄────┐
          │         └──┬────────┬──┘     │ replacement path ready
          │            │        │        │
          │            │        └────────┘
          │            │ protection change / failure / shutdown
          └────────────┘
                       │
                       ▼
                 ┌──────────────┐
                 │  TERMINATED  │
                 └──────────────┘
```

### 2.2 UNCONFIGURED

**Meaning.** The client does not possess a usable trust root.

**Invariants.** The client MUST NOT emit protocol traffic. The client MUST NOT accept membership
information, since it cannot verify it.

**Exit.** To ISOLATED when authority keys are present. Authority keys MUST be supplied with the client;
they MUST NOT be acquired from the network (INV-AUTH-06).

**Note.** A client that cannot reach UNCONFIGURED's exit condition is non-functional by design. There
is no degraded mode in which it operates without a trust root.

### 2.3 ISOLATED

**Meaning.** The client holds a trust root but no valid current membership information.

**Invariants.** The client MUST NOT construct paths. The client MUST NOT emit user traffic. Traffic the
user's applications generate MUST be prevented from leaving by any other route (INV-IMPL-01) — this is
the state in which fail-closed behaviour is most consequential, because the tunnel does not yet exist.

**Transitions.**
- To READY on obtaining membership information carrying the required signature threshold, within its
  validity period, and at a version not lower than any previously accepted (INV-TRUST-01,
  INV-TRUST-02).
- Remains in ISOLATED on any verification failure. A client MUST NOT proceed on unverified information
  under any circumstance, including when no verified information is obtainable.

**Forbidden.** Any transition to READY or OPERATING without threshold verification. This is the most
important forbidden transition in the model: it is the one Version 1 permits, and permitting it makes
every subsequent state's guarantees void.

### 2.4 READY

**Meaning.** The client holds valid membership information and can construct paths, but has none
established.

**Invariants.** Selection weights in use MUST be those published in the verified membership information
(INV-TRUST-04). The client MUST NOT emit user traffic.

**Transitions.**
- To OPERATING when sufficient paths are established to satisfy activity isolation (INV-EXIT-02).
- To ISOLATED when membership information expires or is superseded by information the client cannot
  verify.

**Path construction.** Construction is not a distinct state because a client may be constructing paths
while in READY or OPERATING. Construction MUST fail rather than fall back if any hop cannot be
authenticated (INV-AUTH-01, INV-AUTH-02), and a failed construction MUST NOT be retried with relaxed
requirements.

### 2.5 OPERATING

**Meaning.** The client has established paths and is carrying traffic.

**Invariants.** All wire, packet, cover, and routing invariants apply. In particular: emission follows
the schedule and is independent of real traffic (INV-COVER-01); the occupied rate rung reflects traffic
volume and not protection level (INV-COVER-03); distinct activity contexts occupy distinct paths
(INV-EXIT-02).

**Internal activity not constituting state change.** Path rotation, replacement path construction,
membership refresh, key epoch rollover, and rate rung transitions all occur within OPERATING. None is a
distinct state, and none MUST be observable as a distinct event.

**Transitions.**
- To READY when all paths are lost and none can be replaced.
- To ISOLATED when membership information becomes invalid and cannot be refreshed.
- To TERMINATED on shutdown.
- Via the protection-change sequence (§2.7) on a level change.

### 2.6 TERMINATED

**Meaning.** The client is shutting down or has shut down.

**Invariants.** Circuit key material MUST be destroyed (INV-TIME-03). Protections preventing traffic
from leaving by other routes MUST be removed only after the client has ceased emitting, and only on
clean shutdown. On abnormal termination they MUST persist (INV-IMPL-01) — this is the entire mechanism,
and a design in which they are removed by the terminating process does not have it.

### 2.7 Protection change

A protection level change is a transition sequence, not a configuration write.

```
OPERATING ──► [tear down all paths] ──► [randomised wait] ──► [new entry position] ──► OPERATING
```

**Requirements.**
- All existing paths MUST be destroyed before any replacement is constructed.
- A randomised interval MUST elapse before reconstruction, so the transition is not a point event
  observable to the entry position (§4.4).
- Transitions into a level claiming timing resistance MUST select a new entry position.
- The change MUST be initiated by a person (INV-LEVEL-02).
- The client MUST NOT emit user traffic during the sequence, and fail-closed protections MUST remain in
  force throughout.

**Reason.** Without this sequence, a level change is a departure and an arrival from one address
seconds apart — a clean linking event, occurring precisely when the user has decided they need more
protection.

---

## 3. Node state model

### 3.1 States

```
┌──────────────┐  identity established   ┌──────────────┐
│ UNPROVISIONED├────────────────────────►│   ENROLLING  │
└──────────────┘                         └──────┬───────┘
                                                │ attested in membership
                                                ▼
       ┌──────────────┐  epoch material  ┌──────────────┐
       │  WITHDRAWING │◄─────────────────┤   SERVING    │
       └──────┬───────┘   withdrawn      └──────┬───────┘
              │                                 │ ▲
              ▼                                 └─┘ epoch rollover
       ┌──────────────┐
       │   RETIRED    │
       └──────────────┘
```

### 3.2 UNPROVISIONED

**Meaning.** No identity key exists.

**Invariants.** The node MUST NOT accept protocol traffic.

### 3.3 ENROLLING

**Meaning.** An identity exists; the node is not yet attested in verified membership information.

**Invariants.** The node MUST NOT be selectable for path construction. It MAY be contactable, but
discovery-level knowledge of a node MUST NOT make it selectable (INV-TRUST-03).

### 3.4 SERVING

**Meaning.** The node is attested in current membership information and processes traffic.

**Invariants.** All relay invariants apply: statelessness (INV-ROUTE-02); rejection of out-of-range
delay rather than clamping (INV-ROUTE-01); rejection of packets outside their validity period
(INV-TIME-01); indistinguishable rejection of unauthenticated initiations (INV-AUTH-05); no abnormal
termination on network input (INV-IMPL-02).

**Epoch rollover.** Occurs within SERVING and is not a state change. On rollover the node begins
accepting the new epoch, retains the previous epoch's material for the grace period, destroys it
thereafter, and discards replay detection state wholesale (INV-TIME-02, INV-TIME-03).

**A node MUST NOT alter its behaviour based on load in any way observable in its traffic.** Congestion
is expressed through capacity advertisement affecting future selection, never through reduced delay or
altered processing, because the latter trades a security property for a performance one silently.

### 3.5 WITHDRAWING

**Meaning.** The node is leaving service but retains material for in-flight traffic.

**Invariants.** The node MUST continue to honour existing traffic until its epoch material expires. It
MUST NOT accept new path construction.

### 3.6 RETIRED

**Meaning.** The node has left service. All key material is destroyed.

**Invariants.** Membership information MUST reflect the withdrawal, and revocation MUST be honoured by
clients for a period exceeding the maximum validity of any record the node published.

---

## 4. Packet processing states

Packet processing is stateless with respect to other packets. The states below describe the processing
of a single packet and MUST NOT be understood as retained across packets.

```
RECEIVED ──► VALIDATED ──► DECODED ──► HELD ──► FORWARDED
    │            │            │          │
    └────────────┴────────────┴──────────┴──────► DISCARDED
```

| State | Condition | Invariants |
|---|---|---|
| **RECEIVED** | A unit of the expected size has arrived | Size MUST match exactly; any other size is DISCARDED without further processing (INV-WIRE-01) |
| **VALIDATED** | Epoch is current or immediately previous; routing authentication verifies; not already seen | Failures produce DISCARDED with no distinguishable response (INV-TIME-01, INV-ROUTE-03) |
| **DECODED** | The node's own routing instruction has been recovered | Only this node's instruction is readable (INV-ROUTE-04) |
| **HELD** | The specified delay is elapsing | Delay is the sender's, not the node's (INV-ROUTE-01); out-of-range values cause DISCARDED, never clamping |
| **FORWARDED** | The packet has been re-randomised and sent onward | Output size equals input size (INV-PKT-02); no state associating input and output is retained (INV-ROUTE-02) |
| **DISCARDED** | The packet is dropped | No distinguishable response; a metric MAY be incremented; processing MUST NOT terminate abnormally (INV-IMPL-02) |

**Cover and loop traffic traverse identical states.** A node MUST NOT be able to determine which
category a packet carries (INV-PKT-04), so no state or transition may depend on category.

---

## 5. Emission states

Emission is governed by the schedule, not by traffic. This model applies at the client.

```
        ┌────────────────────────────────────┐
        │            SCHEDULED               │
        │  (awaiting next emission instant)  │
        └───────────────┬────────────────────┘
                        │ instant reached
                        ▼
              ┌───────────────────┐
              │  queue non-empty? │
              └────┬─────────┬────┘
                yes│         │no
                   ▼         ▼
            ┌──────────┐ ┌──────────┐
            │ EMIT REAL│ │EMIT DUMMY│
            └────┬─────┘ └────┬─────┘
                 └──────┬─────┘
                        ▼
                   SCHEDULED
```

**Invariants.**
- Arrival of real traffic MUST NOT cause an emission. It places traffic in the queue and nothing more
  (INV-COVER-01).
- The interval to the next instant MUST be drawn from a memoryless distribution (INV-COVER-02).
- Both branches MUST produce indistinguishable output (INV-PKT-04).
- Rung transitions change the schedule's rate parameter. They MUST observe a minimum dwell time, MUST
  be rate-limited, and MUST be driven by queue occupancy — never by protection level (INV-COVER-03).

**The forbidden transition is direct.** There MUST NOT be a path from real traffic arrival to emission.
That path is the difference between padding that provides correlation resistance and padding that does
not, and its presence is the substance of `ZP-C-28`.

---

## 6. Forbidden transitions

Transitions that MUST NOT exist in any conforming implementation. Each corresponds to a finding.

| # | Forbidden transition | Finding |
|---|---|---|
| F1 | ISOLATED → READY without threshold verification | `ZP-C-42` |
| F2 | Path construction → weaker handshake on failure | `ZP-C-15` |
| F3 | Any state → reduced protection level without human instruction | `ZP-M-73` |
| F4 | Real traffic arrival → emission | `ZP-C-28` |
| F5 | Path failure → path with relaxed diversity constraints | `ZP-C-61` |
| F6 | Client failure → traffic outside the tunnel | `ZP-C-68`, `ZP-C-69` |
| F7 | Network input → abnormal termination | `ZP-C-18` |
| F8 | Delay out of range → clamped delay | `ZP-H-03` |
| F9 | Discovery knowledge → path selection eligibility | `ZP-C-44` |
| F10 | Packet forwarding → retained predecessor-successor association | `ZP-H-09` |
| F11 | Node load → altered delay or processing observable in traffic | `ZP-H-03` |
| F13 | Congestion observation → immediate ladder transition | E-02 (ADR-016 Am.01) |
| F14 | Relay retains predecessor→successor state for reverse traffic | E-01 (ADR-018 Am.01) |
| F12 | Protection change → immediate reconstruction without randomised wait | `ZP-M-73` |

---

## 7. Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-28 | Chief Protocol Architect | Initial conceptual state model. |
