# EDS-001 — Packet Construction

**Document type:** Engineering Design Specification
**Status:** Draft for Engineering Readiness Review
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §5, §6 · ADR-003, ADR-004, ADR-005, ADR-005 Am.01, ADR-012
**Implementation status of subsystem:** Forward path verified correct (RS-03); return path is a
confirmed total defect (RS-02) governed by EDS-003

---

## 1. Scope

Behaviour of packet construction, processing, and validation. Byte layouts, field offsets, algorithm
selection, and parameter values are **out of scope** — those are governed by architecture or deferred to
implementation. This document specifies *sequence*, *state*, *decision points*, and *observable
conformance*.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | Every packet MUST occupy an identical wire size on every link, for every path length, and for every traffic category. | INV-WIRE-01 · §5.2 · ADR-003 |
| **R02** | Routing information MUST be padded to the maximum supported path length. Actual path length MUST NOT be inferable by any party outside the trusted set of the level in use. | INV-WIRE-02 (scoped, ADR-001 Am.01) |
| **R03** | Exactly one packet construction MUST exist. No capability negotiation, no alternative format, no fallback path may be implemented. | INV-PKT-01 · ADR-005 Am.01 |
| **R04** | The per-hop payload transform MUST preserve length exactly. | INV-PKT-02 · ADR-003 |
| **R05** | Payload integrity MUST be verified only by the final recipient. Per-hop payload verification MUST NOT be implemented. | INV-PKT-03 · ADR-003 |
| **R06** | Routing information MUST be authenticated at each hop across its entire extent, including any filler region. | INV-ROUTE-03 · ADR-003 |
| **R07** | Each hop MUST be able to read only its own routing instruction. | INV-ROUTE-04 |
| **R08** | Each hop's routing instruction MUST carry the successor address, the delay to apply, and the key epoch. | ADR-004 · ADR-005 · §6.2 |
| **R09** | A node MUST reject a packet whose epoch is outside the current or immediately preceding epoch. | INV-TIME-01 · §6.6 |
| **R10** | A node MUST reject a packet already processed within its validity period. | §6.7 · ADR-012 |
| **R11** | Traffic category MUST be discernible only to the final recipient. | INV-PKT-04 · ADR-013 |
| **R12** | A node MUST reject a delay instruction outside the network-wide maximum. It MUST NOT clamp. | ADR-004 · §5.3 |
| **R13** | No input received from the network may cause abnormal termination. | INV-IMPL-02 |
| **R14** | Rejection MUST produce no response distinguishable from that of a host not running the protocol. | INV-AUTH-05 · §8.4 |
| **R15** | Post-quantum protection MUST apply to the routing layer and MUST NOT be negotiable. | §5.8 · ADR-005 |

---

## 3. State machine

Packet processing is stateless with respect to other packets. States describe one packet only.

```
                 ┌──────────┐
   inbound ─────►│ RECEIVED │
                 └────┬─────┘
                      │ size == expected
                      ▼
                 ┌───────────┐   epoch invalid │ auth fail │ already seen
                 │ VALIDATED │──────────────────────────────────────────┐
                 └────┬──────┘                                          │
                      │                                                 │
                      ▼                                                 │
                 ┌─────────┐   own instruction unreadable               │
                 │ DECODED │───────────────────────────────────────────►│
                 └────┬────┘                                            │
                      │ delay within maximum        delay out of range  │
                      ▼                                                 │
                 ┌────────┐                                             │
                 │  HELD  │                                             │
                 └────┬───┘                                             ▼
                      │ delay elapsed                            ┌───────────┐
                      ▼                                          │ DISCARDED │
                 ┌───────────┐   address slot empty              └───────────┘
                 │ FORWARDED │◄──── else ────► DELIVERED (final recipient)
                 └───────────┘
```

**Transition rules.**

| From | To | Condition | Notes |
|---|---|---|---|
| RECEIVED | VALIDATED | Size exactly equals expected; epoch current or previous; routing authentication verifies; not previously seen | All four MUST be checked before any transform |
| RECEIVED | DISCARDED | Any of the above fails | R13, R14 apply |
| VALIDATED | DECODED | Own routing instruction recovered | R07 |
| DECODED | HELD | Delay within maximum | R12 — out of range is DISCARDED, never clamped |
| HELD | FORWARDED | Delay elapsed; successor address present | Length preserved (R04) |
| HELD | DELIVERED | Delay elapsed; address slot indicates terminus | Payload integrity verified here only (R05) |
| any | DISCARDED | Any validation failure | No distinguishable response |

**Determinism.** Every transition is a function of the packet and node-local epoch state only. No
transition may depend on packet arrival order, on other packets, or on node load.

---

## 4. Inputs

| Input | Source | Validation |
|---|---|---|
| Wire unit | Transport (EDS-008) | Exact size match; any other size DISCARDED without further processing |
| Node key material for current and previous epoch | Directory (EDS-005) | Epoch must be current or previous |
| Replay detection state | Node-global (EDS-008) | Must be node-global, never per-circuit |
| Network-wide maximum delay | Directory | Applied as rejection threshold, not clamp |

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Forwarded packet | Successor node | Identical size to input (R01, R04) |
| Delivered payload | Final recipient handler | Integrity verified exactly once |
| Discard event | Node metrics only | MUST NOT produce a network-observable response |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Size mismatch | Length comparison at RECEIVED | DISCARD before any cryptographic work |
| Epoch outside window | Epoch comparison | DISCARD |
| Routing authentication failure | Constant-time comparison | DISCARD; timing MUST NOT vary with failure position |
| Replay detected | Node-global detection state | DISCARD |
| Delay out of range | Threshold comparison | DISCARD — **not** clamp (R12) |
| Payload integrity failure at terminus | Final verification | DISCARD; no upstream notification |
| Malformed or truncated input | Structural parse | DISCARD; MUST NOT terminate (R13) |
| Low-order key material | Key agreement output check | Return error, not abnormal termination (R13, `ZP-C-18`) |

**Common rule.** Every failure path terminates in DISCARDED with no distinguishable network response and
no abnormal termination. Failure counters are node-local.

## 7. Recovery

Packet processing has no recovery: a discarded packet is not recoverable and MUST NOT be signalled.
Recovery is a circuit-level concern (EDS-002) and a supply-level concern (EDS-003).

Node-level recovery on epoch rollover: previous-epoch material is retained for a grace period sufficient
for in-flight packets, then destroyed. Replay detection state is discarded wholesale at rollover.

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Capture at every hop for every supported path length; compare wire sizes | R01 — MUST be byte-identical throughout |
| **T02** | Construct packets for differing actual path lengths; compare structure and size | R02 |
| **T03** | Enumerate construction code paths | R03 — exactly one MUST exist |
| **T04** | Compare payload length before and after each hop transform | R04 |
| **T05** | Modify payload mid-path; observe where rejection occurs | R05 — MUST be at terminus only |
| **T06** | Modify each byte of routing information including filler; observe rejection | R06 — every byte MUST cause rejection |
| **T07** | At each hop attempt to recover any address other than the successor's | R07 |
| **T08** | Submit epochs outside the window | R09 |
| **T09** | Resubmit a previously processed packet within its validity period | R10 |
| **T10** | Compare real, cover, and loop packets at each intermediate hop | R11 — MUST be indistinguishable |
| **T11** | Submit delay beyond maximum; observe outcome | R12 — MUST discard, MUST NOT clamp |
| **T12** | Fuzz every parse path reachable from the network | R13 — zero abnormal terminations |
| **T13** | Probe a node with invalid input from an unrelated client; compare response to a control host | R14 |
| **T14** | Measure rejection timing across failure classes | Constant-time property of R06 |

**T01 and T06 are regression anchors.** T01 must fail against any construction that expands or contracts
per hop (`ZP-C-01`). T06 must pass — RS-03 established it currently does, and it must not regress.

---

## 9. Security constraints

**ADRs:** ADR-003 (geometry, integrity placement), ADR-004 (delay instruction), ADR-005 (construction,
epochs, rotation), ADR-005 Am.01 (forward retained / return adopted), ADR-012 (replay), ADR-001 Am.01
(invariant scoping).

**Threats:** A-LINK (size and position inference), A-NODE (input/output association, tagging oracle),
A-ACTIVE (routing manipulation, replay), A-QUANTUM (routing-layer recovery), A-DOS (`ZP-C-18` class).

**Invariants:** INV-WIRE-01, INV-WIRE-02, INV-PKT-01, INV-PKT-02, INV-PKT-03, INV-PKT-04, INV-ROUTE-03,
INV-ROUTE-04, INV-TIME-01, INV-IMPL-02.

**Security Model:** §3 (confidentiality), §4 (integrity — note the filler-coverage condition is now
satisfied per RS-03), §6.1 (per-hop unlinkability), §9 (post-quantum).

---

## 10. Notes for implementation

The forward construction is **verified correct** (RS-03): routing authentication covers the complete
block including filler, and filler is keystream-derived and sender-precomputable. Per ADR-005 Am.01 it is
retained. Implementation work in this subsystem is therefore **conformance preservation**, not
construction — T06 must continue to pass.

The confirmed defects touching this subsystem (`ZP-C-01` size variance, `ZP-C-28` category
distinguishability) are corrections, not new builds.
