# EDS-002 — Circuit Lifecycle

**Document type:** Engineering Design Specification
**Status:** Ratified for implementation — E-01 resolved
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §7 · ADR-006, ADR-010, ADR-004, ADR-016

---

## 1. Scope

Establishment, maintenance, rotation, destruction, and recovery of paths. Path *selection* criteria are
EDS-007; return routing is EDS-003; congestion response is EDS-004.

Terminology follows the Glossary: **path** is preferred over "circuit"; a path exists in client state and,
at each node, only as key material — never as an association between peers.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | A node MUST NOT retain state associating traffic received from one peer with traffic sent to another, except the entry node at L1. This applies to reverse traffic identically to forward traffic. Operational state that cannot link input to output remains permitted. | INV-ROUTE-02 (scoped ADR-001 Am.01; clarified ADR-018 Am.01) |
| **R02** | Path selection MUST precede establishment and MUST use network-wide weights identical across clients. | INV-TRUST-04 · ADR-010 |
| **R03** | Establishment MUST fail if any hop cannot be authenticated. No fallback to an unauthenticated exchange may exist. | INV-AUTH-01, INV-AUTH-02 · §7.3 |
| **R04** | A failed establishment MUST NOT be retried with relaxed requirements. | §7.3 · P2 |
| **R05** | A client MUST maintain sufficient paths to satisfy activity isolation. | INV-EXIT-02 · ADR-017 |
| **R06** | Liveness monitoring MUST be indistinguishable from other traffic and MUST be carried within the emission schedule. | §7.5 · INV-COVER-01 |
| **R07** | A client MUST NOT use its own observations of path performance to weight future selection. Observations MAY exclude only for unambiguous protocol violation. | INV-TRUST-04 · ADR-010 |
| **R08** | Paths MUST rotate on an interval and on a volume threshold, whichever occurs first. | §7.6 |
| **R09** | Rotation MUST NOT be observable as a distinct event; replacement establishment MUST be indistinguishable from any other. | §7.6 |
| **R10** | Path key material MUST be destroyed on rotation, on level change, and on shutdown. | §7.7 · INV-TIME-03 |
| **R11** | A path failure MUST NOT cause traffic to be emitted outside the tunnel. | INV-IMPL-01 · ADR-020 |
| **R12** | A client MUST NOT respond to failure by reducing protection level, shortening the path, or relaxing diversity constraints. | §7.8 · INV-LEVEL-02 |
| **R13** | Where a conforming path cannot be constructed, the condition MUST be surfaced, never silently relaxed. | INV-TRUST-05 · §9.4 |
| **R14** | Recovery MUST select a new path independently; a replacement MUST NOT reuse the failed path's node selection. | §7.8 |
| **R15** | The entry position MUST be pinned for a longer period than other positions and drawn from a sampled set. | ADR-010 · §9.4 |

---

## 3. State machine

```
        ┌──────────┐  selection complete   ┌──────────────┐
        │ SELECTED │──────────────────────►│ ESTABLISHING │
        └──────────┘                       └──────┬───────┘
              ▲                                   │ all hops authenticated
              │ independent re-selection          ▼
              │                            ┌────────────┐
              │                            │   ACTIVE   │◄──┐ rotation of
              │                            └──┬──────┬──┘   │ another path
              │        hop auth failure       │      │      │
              │        or liveness lost       │      └──────┘
              │◄──────────────────────────────┤
              │                               │ rotation trigger / level change / shutdown
        ┌─────┴──────┐                        ▼
        │  FAILED    │                 ┌─────────────┐
        └────────────┘                 │ DRAINING    │
                                       └──────┬──────┘
                                              │ in-flight complete or drain timeout
                                              ▼
                                       ┌─────────────┐
                                       │  DESTROYED  │
                                       └─────────────┘
```

| From | To | Trigger | Constraints |
|---|---|---|---|
| SELECTED | ESTABLISHING | Selection satisfies diversity constraints | If not satisfiable → surface (R13), do not relax |
| ESTABLISHING | ACTIVE | Every hop authenticated | Partial authentication is failure (R03) |
| ESTABLISHING | FAILED | Any hop unauthenticated or unreachable | No relaxed retry (R04) |
| ACTIVE | DRAINING | Rotation interval, volume threshold, level change, or shutdown | Rotation is not observable (R09) |
| ACTIVE | FAILED | Liveness lost | Fail closed (R11) |
| DRAINING | DESTROYED | In-flight traffic completed or drain period elapsed | Key material destroyed (R10) |
| FAILED | SELECTED | Recovery | New selection, no reuse (R14) |

**Determinism.** Rotation triggers are deterministic functions of elapsed time and transferred volume.
Failure transitions are deterministic functions of liveness state. No transition depends on measured
performance (R07).

---

## 4. Inputs

| Input | Source | Validation |
|---|---|---|
| Verified membership with selection weights | EDS-005 | Threshold-signed, within validity, non-regressing version |
| Diversity constraint parameters | Membership | Path rejected if unsatisfiable → surface |
| Activity context set | EDS-009 / ADR-017 | Determines required path count |
| Liveness observations | EDS-008 via emission schedule | May exclude, MUST NOT weight |
| Protection level | Client policy (EDS-007) | Change triggers full teardown sequence |

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Established path with per-hop key material | Packet construction (EDS-001) | Key material destroyed on DESTROYED |
| Path-unavailable condition | Client user-facing surface | MUST be surfaced (R13) |
| Exclusion record | Local selection filter | Exclusion only, never weighting (R07) |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Hop authentication failure | Establishment | FAILED. No fallback (R03, R04) |
| Hop unreachable | Establishment timeout | FAILED. Independent re-selection |
| Liveness lost | Missed liveness responses over a defined threshold | FAILED. Fail closed (R11) |
| Diversity constraints unsatisfiable | Selection | Surface; do not construct a non-conforming path (R13) |
| Insufficient paths for isolation | Context demand exceeds available paths | Surface; retire least-recently-used context (ADR-017), never merge |
| Repeated failure of the same selection | Recovery loop detection | Independent re-selection each time (R14) |
| Level change during establishment | Client policy | Abandon establishment; enter the level-change sequence (EDS-007) |

**Route-capture guard.** Repeated induced failure is a route-capture technique. Recovery MUST NOT
converge on a previously-failed selection, and failure counts MUST NOT influence selection weight.

## 7. Recovery

1. Mark the path FAILED and destroy key material.
2. Wait a randomised interval before re-selection, so recovery is not a point event.
3. Re-select independently using unchanged network-wide weights.
4. Establish. If establishment fails again, repeat — never with relaxed requirements.
5. Throughout, containment remains in force (R11, EDS-007).

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Inspect node state for any predecessor-successor association at non-L1-entry positions | R01 |
| **T02** | Two clients with different observation histories, identical membership; compare selection distributions | R02, R07 — MUST be identical |
| **T03** | Present an unauthenticatable hop; observe outcome | R03, R04 — MUST fail, MUST NOT retry weaker |
| **T04** | Capture liveness traffic; compare to data traffic | R06 — MUST be indistinguishable |
| **T05** | Observe rotation events on the wire | R09 — MUST NOT be distinguishable from any other establishment |
| **T06** | Inspect memory after DESTROYED | R10 |
| **T07** | Terminate the client mid-transfer; capture on the physical interface | R11 — zero egress |
| **T08** | Induce sustained failure; observe protection level, path length, and constraints | R12 — MUST be unchanged |
| **T09** | Constrain membership so diversity cannot be satisfied; observe client | R13 — MUST surface, MUST NOT construct |
| **T10** | Fail a path repeatedly; compare successive selections | R14 — MUST NOT reuse |
| **T11** | Observe entry position across rotations | R15 — pinned longer, drawn from sampled set |

---

## 9. Security constraints

**ADRs:** ADR-006 (statelessness, return routing), ADR-010 (selection, diversity, entry pinning),
ADR-004 (delay), ADR-016 (congestion — must not manifest as path change), ADR-001 Am.01 (L1 scoping),
ADR-020 (containment during failure).

**Threats:** A-NODE (linking oracle via retained state), A-DOS (induced rebuild as route capture),
A-DIR (selection influence), A-LINK (rotation observability).

**Invariants:** INV-ROUTE-02, INV-TRUST-04, INV-TRUST-05, INV-AUTH-01, INV-AUTH-02, INV-LEVEL-02,
INV-IMPL-01, INV-TIME-03.

**Security Model:** §5 (authenticity — Conditional on the authority set), §6.2 (end-to-end
unlinkability), §13 (availability — not guaranteed; induced failure is an accepted exposure).

---

## 10. Final ARB decision E-01 — applied

**Resolved.** The Board unanimously preserved the stateless relay architecture and **permanently
rejected** the interim relay-state remediation formerly required by ADR-018 §5. No temporary
implementation based on relay linkage state will exist.

The return direction proceeds directly to the **session-scoped duplex reply header**: reverse routing
travels inside the packet and relays process reverse packets with the same stateless model as forward
packets (ADR-018 Am.01).

**Effect on this specification.** R01 stands without qualification for reverse traffic. Permitted
operational state — replay caches, replay tags, sequence windows, metrics, rate counters — is
enumerated in INV-ROUTE-02 and is not affected. The two-stage migration formerly anticipated for this
subsystem is eliminated; the return direction migrates once.

**No blocker remains in this subsystem.**
