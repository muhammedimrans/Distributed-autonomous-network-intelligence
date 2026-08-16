# EDS-008 — Relay Behaviour

**Document type:** Engineering Design Specification
**Status:** Ratified for implementation — E-01 resolved
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §3.5, §6, §13 · ADR-006, ADR-004, ADR-012, ADR-016, ADR-007

---

## 1. Scope

Node behaviour when forwarding: validation sequence, routing, delay application, replay handling,
timeouts, and state discipline. Packet-level rules are EDS-001; congestion is EDS-004.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | A relay MUST process each packet without reference to any other packet. | §3.5 · INV-ROUTE-02 |
| **R02** | A relay MUST NOT retain state associating a predecessor with a successor, except the entry node at L1. This applies to reverse traffic identically. | INV-ROUTE-02 (scoped ADR-001 Am.01) |
| **R02a** | Operational state that cannot associate incoming with outgoing traffic remains permitted: replay caches, replay tags, sequence windows, metrics, rate counters. | INV-ROUTE-02 · ADR-018 Am.01 |
| **R03** | A relay MUST apply the delay the packet specifies and MUST reject a delay beyond the network-wide maximum rather than clamping. | ADR-004 · §3.5 |
| **R04** | A relay MUST reject packets outside their validity period. | INV-TIME-01 |
| **R05** | Replay detection state MUST be node-global. Per-session or per-circuit detection state MUST NOT be implemented. | INV-TIME-02 · `ZP-H-26` |
| **R06** | Detection state MUST be discarded wholesale at epoch rollover, not evicted incrementally. | §13.3 |
| **R07** | Detection MUST NOT depend on state surviving a restart. | §13.3 |
| **R08** | A relay MUST NOT respond distinguishably to an initiation it cannot authenticate. | INV-AUTH-05 |
| **R09** | A relay MUST be able to reject an unauthenticated initiation before performing any expensive cryptographic operation. | INV-AUTH-04 · `ZP-H-17` |
| **R10** | A relay MUST forward cover and real traffic identically and MUST NOT be able to distinguish them. | INV-PKT-04 |
| **R11** | No network input may cause abnormal termination. | INV-IMPL-02 · `ZP-C-18` |
| **R12** | A relay MUST NOT alter any behaviour observable in its traffic on the basis of load. | ADR-016 · §3.5 |
| **R13** | A relay MUST NOT advertise its own delay parameters. | ADR-004 · §3.5 |
| **R14** | Previous-epoch key material MUST be retained for a grace period then destroyed. | INV-TIME-03 · §5.7 |

---

## 3. State machine

### 3.1 Node lifecycle

```
  ┌───────────────┐ identity created ┌───────────┐ attested in membership ┌─────────┐
  │ UNPROVISIONED │─────────────────►│ ENROLLING │───────────────────────►│ SERVING │
  └───────────────┘                  └───────────┘                        └────┬────┘
                                                                               │ withdrawal
                                                                               ▼
                                                                        ┌─────────────┐
                                                                        │ WITHDRAWING │
                                                                        └──────┬──────┘
                                                                               │ epoch material expired
                                                                               ▼
                                                                        ┌──────────┐
                                                                        │ RETIRED  │
                                                                        └──────────┘
```

| State | Accepts traffic | Selectable | Notes |
|---|---|---|---|
| UNPROVISIONED | No | No | No identity |
| ENROLLING | May be contacted | **No** | Discovery knowledge does not confer selectability (INV-TRUST-03) |
| SERVING | Yes | Yes | All relay invariants apply |
| WITHDRAWING | Existing traffic only | No | Honours in-flight until epoch material expires |
| RETIRED | No | No | All key material destroyed; revocation honoured beyond max record validity |

**Epoch rollover occurs within SERVING and is not a state change.** On rollover: accept the new epoch,
retain previous-epoch material for the grace period, destroy thereafter, discard replay detection state
wholesale (R06, R14).

### 3.2 Per-packet processing

Defined in EDS-001 §3. The relay-specific constraint is that **no transition may consult node load**
(R12) and **no transition may create durable state** (R02).

---

## 4. Inputs

| Input | Source | Validation |
|---|---|---|
| Wire unit | Transport | Exact size; anything else discarded before processing |
| Epoch key material | Directory (EDS-005) | Current and previous epoch only |
| Network-wide maximum delay | Directory | Rejection threshold, not clamp |
| Node-global replay state | Local | MUST be global (R05) |
| Handshake initiation | Transport | Cheap pre-authentication check before any expensive work (R09) |

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Forwarded packet | Successor | Identical size to input |
| Advertised capacity | Directory | Sustained conditions only; never in-flight congestion signalling |
| Discard | Nothing | No distinguishable response (R08) |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Size mismatch | Length check | Discard before cryptographic work |
| Epoch outside window | Epoch check | Discard |
| Routing authentication failure | Constant-time comparison | Discard; timing invariant across failure position |
| Replay | Node-global detection | Discard |
| Delay beyond maximum | Threshold check | Discard, **not** clamp (R03) |
| Unauthenticated initiation | Cheap pre-check | Discard silently; no distinguishable response (R08, R09) |
| Malformed input | Structural parse | Discard; MUST NOT terminate (R11) |
| Low-order key agreement output | Output check | Return error; MUST NOT terminate (R11, `ZP-C-18`) |
| Queue at capacity | Occupancy | Discard per EDS-004; no signal, no delay change |
| Clock outside epoch tolerance | Epoch validation failures | Operational alarm; protocol behaviour unchanged |

## 7. Recovery

**Restart:** replay detection state is not restored (R07). Time-bounded validity limits the resulting
exposure and the epoch boundary closes it.

**Epoch rollover:** as §3.1. A node whose clock drifts beyond tolerance will reject valid traffic or
accept stale traffic; this is an operational condition requiring an alarm, not a protocol response.

**Withdrawal:** enter WITHDRAWING, honour in-flight traffic until epoch material expires, then RETIRED.

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Inspect node state for predecessor-successor associations at non-L1-entry positions | R02 — **fails today for the reply path (RS-02)** |
| **T02** | Submit a delay beyond maximum; observe | R03 — discard, not clamp |
| **T03** | Create many sessions; measure replay detection memory | R05 — MUST NOT scale with session count. **Fails today (RS-07)** |
| **T04** | Trigger epoch rollover; inspect detection state | R06 — wholesale discard |
| **T05** | Restart mid-operation; verify no detection state restored | R07 |
| **T06** | Probe from an unrelated client without credentials; compare to a control host | R08 |
| **T07** | Measure cost of rejecting an invalid initiation versus completing a valid one | R09 — orders of magnitude apart |
| **T08** | Compare cover and real packet handling at the relay | R10 — indistinguishable |
| **T09** | Fuzz every network-reachable parse path | R11 — zero terminations |
| **T10** | Capture relay output at low and high load, equal input rate | R12 — indistinguishable |
| **T11** | Inspect membership records for per-node delay parameters | R13 — none may exist |
| **T12** | Advance past the grace period; inspect key material | R14 — destroyed |

**T01 and T03 are regression anchors and both currently fail** (RS-02, RS-07).

---

## 9. Security constraints

**ADRs:** ADR-006 (statelessness), ADR-004 (delay), ADR-012 (replay), ADR-016 (congestion), ADR-007
(handshake, anti-flooding), ADR-005 (epochs).

**Threats:** A-NODE (linking oracle), A-ACTIVE (replay, manipulation), A-DOS (flooding, memory
exhaustion — `ZP-H-17` and `ZP-H-26` compose), A-CENSOR (active probing).

**Invariants:** INV-ROUTE-02, INV-ROUTE-05, INV-TIME-01, INV-TIME-02, INV-TIME-03, INV-AUTH-04,
INV-AUTH-05, INV-PKT-04, INV-IMPL-02.

**Security Model:** §4 (integrity), §6.1 (per-hop unlinkability), §13 (availability).

---

## 10. Final ARB decision E-01 — applied

**Resolved.** The Board preserved the stateless relay architecture without exception for reverse traffic
and permanently rejected the interim relay-state remediation.

**Relay reverse-route tables are removed outright**, not transformed. Reverse packets are processed using
the forward processing model, with reverse routing read from the packet itself.

**Permitted operational state is enumerated** in R02a, resolving the ambiguity that prompted the
escalation: the test is whether state can link an input to an output, not whether it is persistent.

**No blocker remains in this subsystem.** T01 and T03 remain regression anchors.
