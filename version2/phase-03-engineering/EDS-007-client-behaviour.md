# EDS-007 — Client Behaviour

**Document type:** Engineering Design Specification
**Status:** Draft for Engineering Readiness Review
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §3.4, §4.4, §7, §9.4 · ADR-002, ADR-010, ADR-017, ADR-020

---

## 1. Scope

Client startup, bootstrap, session lifecycle, protection-level handling, path selection application,
failure recovery, and shutdown. Path mechanics are EDS-002; emission is EDS-006; trust is EDS-005.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | Containment MUST be established before the tunnel carries any traffic, and MUST persist across abnormal termination. | INV-IMPL-01 · ADR-020 |
| **R02** | If containment cannot be established, the tunnel MUST NOT operate. No warn-and-continue path. | ADR-020 §Decision 2 |
| **R03** | Containment MUST be removed only on clean shutdown, as an explicit final action. | ADR-020 §Decision 3 |
| **R04** | All address families MUST be contained. An uncontainable family MUST be disabled for the tunnel's lifetime. | ADR-020 §Decision 4 |
| **R05** | Network configuration changes MUST be reacted to on notification. Polling MUST NOT be the primary mechanism. | ADR-020 §Decision 5 · `ZP-M-70` |
| **R06** | Containment MUST be identical at every protection level. | INV-LEVEL-03 |
| **R07** | Protection level MUST NOT change automatically for any reason, including degraded conditions. | INV-LEVEL-02 · §4.4 |
| **R08** | A protection level change MUST require confirmation from a person. Software on the device MUST NOT effect one. | INV-LEVEL-02 · `ZP-M-73` |
| **R09** | A level change MUST tear down all paths, wait a randomised interval, then rebuild. | §4.4 |
| **R10** | Transitions into a level claiming timing resistance MUST select a new entry position. | §4.4 |
| **R11** | Selection MUST use network-wide weights identical across clients; local observation MAY exclude only for unambiguous protocol violation. | INV-TRUST-04 |
| **R12** | Distinct activity contexts MUST be carried on distinct paths. Contexts MUST NOT be merged on exhaustion; least-recently-used MUST be retired. | INV-EXIT-02 · ADR-017 |
| **R13** | Where a stated constraint cannot be met, the condition MUST be surfaced, not silently relaxed. | INV-TRUST-05 · §9.4 |
| **R14** | Discovery and membership fetch cadence MUST NOT vary by protection level or user activity. | INV-WIRE-03 |
| **R15** | A client without valid membership MUST NOT construct paths. | INV-TRUST-01 · EDS-005 |

---

## 3. State machine

```
   ┌──────────────┐  ≥3 trust roots       ┌──────────┐
   │ UNCONFIGURED │──────────────────────►│ ISOLATED │◄────────────────┐
   └──────┬───────┘                       └────┬─────┘                 │
          │ <3 roots                           │ membership verified   │ membership
          ▼                                    ▼                       │ expired/invalid
   REFUSE TO BOOTSTRAP                    ┌─────────┐                  │
                                          │  READY  │──────────────────┘
                                          └────┬────┘
                                               │ paths established for all contexts
                                               ▼
                                         ┌───────────┐
                                    ┌───►│ OPERATING │────┐
                                    │    └─────┬─────┘    │ level change
       replacement paths established │          │         ▼
                                    └──────────┤   ┌──────────────┐
                                               │   │ TRANSITIONING│
                                               │   └──────┬───────┘
                              all paths lost   │          │ teardown → randomised wait
                                               ▼          │ → new entry → rebuild
                                          ┌─────────┐     │
                                          │  READY  │◄────┘
                                          └─────────┘
                                               │ shutdown
                                               ▼
                                        ┌─────────────┐
                                        │ TERMINATING │ (containment removed last)
                                        └─────────────┘
```

| State | Containment | Traffic | Notes |
|---|---|---|---|
| UNCONFIGURED | Not established | None | No trust root; no protocol traffic |
| ISOLATED | **Established** | None | Containment holds even with no tunnel — this is where R01 matters most |
| READY | Established | None | Membership valid; paths not yet built |
| OPERATING | Established | Yes | All wire, packet, and cover invariants apply |
| TRANSITIONING | Established | **None** | Level change sequence; containment in force throughout |
| TERMINATING | Removed last | None | Removal is the final action, only on clean shutdown |

**Internal to OPERATING and not distinct states:** path rotation, replacement establishment, membership
refresh, epoch rollover, rung transitions. None may be observable as a distinct event.

---

## 4. Inputs

| Input | Source | Validation |
|---|---|---|
| Trust roots | Shipped with client | Count ≥ 3 (EDS-005 R06) |
| Membership | Directory | Threshold-verified before any use |
| Application traffic | Local interface | Mapped to activity context (ADR-017) |
| Level change instruction | **Human confirmation only** | Software-originated instructions MUST be rejected (R08) |
| Network configuration events | Platform notification | Event-driven (R05) |

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Scheduled emission | EDS-006 | Rate independent of application traffic |
| Injected return traffic | Local interface | Authenticated before injection |
| Surfaced conditions | User-facing | Constraint failure, scale, bootstrap refusal (R13) |
| Containment state | Platform | Established before traffic; removed only on clean shutdown |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Fewer than three trust roots | Startup | Refuse to bootstrap; surface |
| Containment cannot be established | Startup | Tunnel MUST NOT operate (R02) |
| Address family uncontainable | Startup | Disable that family for the tunnel's lifetime (R04) |
| Membership unobtainable | Fetch failure past expiry | ISOLATED. Containment holds. No paths |
| All paths lost | Liveness | READY. Re-establish. Containment holds |
| Diversity constraints unsatisfiable | Selection | Surface (R13). MUST NOT construct non-conforming path |
| Context capacity exhausted | Context count at bound | Retire least-recently-used (R12). MUST NOT merge |
| Abnormal termination | — | Containment persists (R01). Recovery path available without the software |
| Software attempts level change | Origin check | Reject (R08) |

## 7. Recovery

**From path loss:** randomised wait, independent re-selection, re-establish (EDS-002 §7).
**From membership expiry:** remain ISOLATED, retry on the standard cadence — cadence MUST NOT change in
response to failure (R14).
**From abnormal termination:** containment persists by construction. Restart re-establishes from
UNCONFIGURED. A recovery path to restore connectivity MUST exist that does not require the client
software (ADR-020 §Decision 7).

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Terminate the client abnormally mid-transfer; capture on the physical interface, all platforms | R01 — zero egress |
| **T02** | Prevent containment establishment; observe tunnel | R02 — MUST NOT operate |
| **T03** | Clean shutdown; verify containment removed only after traffic ceases | R03 |
| **T04** | Dual-stack network; capture all address families | R04 — no uncontained family |
| **T05** | Change network configuration mid-session; measure reaction latency and egress | R05 — event-driven, zero egress |
| **T06** | Compare containment behaviour across all levels | R06 — identical |
| **T07** | Degrade network conditions; observe protection level | R07 — unchanged |
| **T08** | Attempt a level change from a local process | R08 — MUST be rejected |
| **T09** | Perform a level change; observe teardown, wait, entry selection | R09, R10 |
| **T10** | Two clients, different histories, same membership; compare selections | R11 — identical |
| **T11** | Exceed context capacity; observe behaviour | R12 — retire, never merge |
| **T12** | Constrain membership so diversity fails; observe client | R13 — surfaced |
| **T13** | Compare fetch cadence across levels and activity states | R14 — invariant |
| **T14** | Withhold membership; observe path construction | R15 — MUST cease |

---

## 9. Security constraints

**ADRs:** ADR-002 (levels, transitions), ADR-010 (selection), ADR-017 (contexts), ADR-020 (containment),
ADR-009 (trust), ADR-001 Am.01 (L1 scoping).

**Threats:** A-LOCAL (level downgrade, state access), A-LINK (level classification, cadence
fingerprinting), A-DIR (selection influence), A-DOS (induced rebuild).

**Invariants:** INV-IMPL-01, INV-LEVEL-01, INV-LEVEL-02, INV-LEVEL-03, INV-TRUST-01, INV-TRUST-04,
INV-TRUST-05, INV-EXIT-02, INV-WIRE-03.

**Security Model:** §7 (anonymity — Conditional on scale), §15 (unmet conditions must be surfaced).
