# EDS-009 — Exit Behaviour

**Document type:** Engineering Design Specification
**Status:** Draft for Engineering Readiness Review
**Version:** 0.1 · **Date:** 2026-07-29
**Governing architecture:** Specification §3.6, §11 · ADR-014, ADR-017, ADR-010

---

## 1. Scope

Egress enforcement, activity isolation, flow attribute allocation, resource lifecycle, and name
resolution at the exit position.

---

## 2. Requirements

| ID | Requirement | Traces to |
|---|---|---|
| **R01** | Egress policy MUST be enforced at exactly one point that every path capable of reaching the public network traverses. | INV-EXIT-01 · ADR-014 |
| **R02** | Policy MUST NOT be implemented separately per datapath. | INV-IMPL-03 · `ZP-H-64` |
| **R03** | The enforcement point MUST fail closed. If it cannot evaluate, traffic MUST NOT egress. | ADR-014 §Decision |
| **R04** | Distinct activity contexts MUST be carried on distinct paths such that the exit cannot associate them. | INV-EXIT-02 · ADR-017 |
| **R05** | An activity context is the registrable domain of the destination; where no name is available, the destination address. An explicit isolation credential takes precedence. | ADR-017 §Decision |
| **R06** | Isolation MUST apply at every protection level. | INV-LEVEL-03 · §4.3 |
| **R07** | Exit resources MUST be allocated per client such that no client can exhaust them. | INV-EXIT-03 · `ZP-H-65` |
| **R08** | Flow attributes visible on the onward link MUST be allocated uniformly at random from a shared pool. Sequential allocation MUST NOT be implemented. | INV-EXIT-02 · `ZP-M-66` |
| **R09** | Name resolution MUST be performed at the exit, not at the client. | ADR-014 §Decision · `ZP-M-52` |
| **R10** | Resolution state MUST be isolated per activity context and MUST NOT be shared across contexts. | ADR-014 · `ZP-M-52` |
| **R11** | The exit MUST NOT learn the client's network address. | §11.1 |
| **R12** | Return traffic MUST be authenticated to the client. | §6.5 |
| **R13** | Egress policy MUST be enforced where operators are told it is enforced. | ADR-014 §Decision 6 |
| **R14** | At the level prohibiting egress, no path may reach the public network. | §4.2 (L4) · ADR-002 |

---

## 3. State machine

### 3.1 Flow lifecycle

```
   ┌───────────┐ policy pass, resources available  ┌────────┐
   │ REQUESTED │──────────────────────────────────►│ ACTIVE │
   └─────┬─────┘                                   └───┬────┘
         │ policy reject │ quota exhausted             │ idle timeout
         │ │ resolution failure                        │ │ client path lost
         ▼ ▼                                           ▼ ▼
   ┌──────────┐                                  ┌───────────┐
   │ REFUSED  │                                  │ RECLAIMED │
   └──────────┘                                  └───────────┘
```

| Transition | Condition | Constraint |
|---|---|---|
| REQUESTED → ACTIVE | Single enforcement point passes; per-client quota available; attribute allocated at random | R01, R07, R08 |
| REQUESTED → REFUSED | Policy rejects, quota exhausted, or resolution fails | Fail closed (R03) |
| ACTIVE → RECLAIMED | Idle timeout or client path lost | Attribute returned to the shared pool |

**Determinism.** The enforcement decision is a deterministic function of destination address, port,
protocol, and policy. It MUST NOT depend on protection level, path identity, or client identity.

### 3.2 Context-to-path binding

Contexts are established client-side (EDS-007) and are observable at the exit only as separate paths.
The exit holds **no** context state — it cannot, because it does not know the client. Isolation is a
property of client-side path assignment, not of exit bookkeeping.

---

## 4. Inputs

| Input | Source | Validation |
|---|---|---|
| Delivered payload | EDS-001 terminus | Integrity verified at delivery |
| Egress policy | Operator configuration | Single evaluation point |
| Per-client resource quota | Exit configuration | Enforced before allocation |
| Resolution requests | Client via path | Resolved at the exit; state isolated per context |

## 5. Outputs

| Output | Destination | Constraint |
|---|---|---|
| Egress traffic | Public network | Attribute allocated uniformly at random |
| Return traffic | Client via return path | Authenticated (R12) |
| Refusal | Client | MUST NOT disclose the reason in a form usable for policy probing |

---

## 6. Failure modes

| Mode | Detection | Behaviour |
|---|---|---|
| Policy rejects destination | Single enforcement point | REFUSED |
| Enforcement point cannot evaluate | Internal error | Fail closed — no egress (R03) |
| Per-client quota exhausted | Quota check | REFUSED for that client only; other clients unaffected (R07) |
| Global resources exhausted | Capacity | Fair-share reclamation; MUST NOT allow one client to dominate |
| Attribute pool exhausted | Allocation failure | REFUSED; MUST NOT fall back to sequential allocation (R08) |
| Resolution failure | Resolver | REFUSED; MUST NOT fall back to client-side resolution (R09) |
| Client path lost mid-flow | Return path failure | RECLAIMED after timeout |
| Egress attempted at the prohibiting level | Path construction | MUST NOT occur; if observed, it is a client defect (R14) |

**Anti-pattern.** Any per-datapath policy implementation reintroduces `ZP-H-64`. R02 is the structural
guard: one implementation, all paths traverse it.

## 7. Recovery

Flow-level: reclamation on idle timeout returns the attribute to the shared pool. Attributes MUST be
returned to the general pool, not to a per-client pool, or allocation becomes client-correlated.

Resource pressure: fair-share reclamation across clients. Reclamation order MUST NOT correlate with
client identity beyond fair-share position.

---

## 8. Compliance tests

| ID | Test | Proves |
|---|---|---|
| **T01** | Send blocked-destination traffic on every datapath capable of egress | R01, R02 — all MUST reject identically. **Fails today (`ZP-H-64`)** |
| **T02** | Disable the enforcement point; attempt egress | R03 — MUST NOT egress |
| **T03** | Contact multiple destinations across contexts; inspect exit-side association | R04, R05 |
| **T04** | Compare isolation behaviour across protection levels | R06 — identical |
| **T05** | Saturate resources from one client; observe others | R07 — unaffected |
| **T06** | Open flows in succession; analyse attribute distribution | R08 — uniform, not sequential. **Fails today (RS-08)** |
| **T07** | Inspect resolution origin | R09 — exit-side |
| **T08** | Resolve the same name in two contexts; probe for shared state | R10 — MUST be isolated |
| **T09** | Inspect exit state for client network addresses | R11 |
| **T10** | Present unauthenticated return traffic to a client | R12 |
| **T11** | Operate at the prohibiting level; attempt public egress | R14 — MUST NOT succeed |

**T01 and T06 are regression anchors and both currently fail.**

---

## 9. Security constraints

**ADRs:** ADR-014 (enforcement, isolation, resources, resolution), ADR-017 (context definition),
ADR-010 (path diversity supporting isolation), ADR-002 (level prohibiting egress).

**Threats:** A-NODE at the exit (activity profiling — requires no attack), A-LINK on the onward link
(attribute grouping), A-DOS (resource exhaustion), A-LEGAL (operator exposure).

**Invariants:** INV-EXIT-01, INV-EXIT-02, INV-EXIT-03, INV-LEVEL-03, INV-IMPL-03.

**Security Model:** §3 (confidentiality — the exit necessarily sees destinations), §6.2 (end-to-end
unlinkability), §13 (availability).

---

## 10. Notes for implementation

Two confirmed defects sit in this subsystem: policy divergence between datapaths (`ZP-H-64`) and
sequential attribute allocation (RS-08). Both are corrections.

Isolation (R04–R06) is a **new build** and depends on ADR-017's context definition, which was issued in
Phase 2.5. It is the largest single privacy improvement available at this position and has no
implementation today.

Operator exposure is a first-class requirement (R13), not a courtesy: the network's capacity depends on
people willing to run exits, and telling an operator that a policy is enforced when it is not is a breach
of that relationship.
