# Engineering Programme Update — EPIC-13 Operations & Observability

**Document type:** Programme amendment
**Version:** 1.0 · **Date:** 2026-07-31
**Amends:** `phase-05-engineering-program/` (programme-owned documents)
**Does not amend:** any architecture document. All remain read-only.

---

## 1. Purpose

Registers a thirteenth Epic covering operational engineering. This is **operational work only** — no
protocol behaviour, no architectural decision, no new invariant.

Operational work differs from EPIC-02…EPIC-10 in one respect that changes how it is traced: it does not
implement architectural requirements. It implements *operational capability under architectural
constraint*. The traceability model in §6 reflects that.

---

## 2. EPIC-13 — Operations & Observability

| Field | Value |
|---|---|
| **Epic** | EPIC-13 |
| **Title** | Operations & Observability |
| **Governing documents** | `phase-06-operations/` (5 documents) |
| **Complexity** | **21 points** |
| **Phases** | Spans 5.1 → 5.10 |
| **Dependencies** | EPIC-01 (environment). Installer and authority workflow depend on EPIC-06 |
| **Blocks** | Internal Beta and every later release stage |

**Revised programme totals**

| Metric | Before | After |
|---|---|---:|
| Epics | 12 | **13** |
| Features | 67 | **77** |
| Complexity points | 71 | **92** |
| Compliance tests | 108 | **125** |
| Critical path points | 37 | 37 (unchanged) |

EPIC-13 is **not on the critical path** — it parallels it. It does gate release, so it must not be
deferred to the end.

---

## 3. Features

| Feature | Title | Phase | Points | Depends on |
|---|---|---|---:|---|
| **F-13-01** | Structured logging standard | 5.1 | 2 | EPIC-01 |
| **F-13-02** | Metrics and health endpoints | 5.1 | 2 | EPIC-01 |
| **F-13-03** | Dashboards (Prometheus, Grafana, OpenObserve) | 5.3 | 2 | F-13-02 |
| **F-13-04** | Alerting and incident response workflow | 5.3 | 2 | F-13-03 |
| **F-13-05** | Local test network and developer platform | **5.1** | 3 | EPIC-01 |
| **F-13-06** | Deployment topologies — Docker, VPS, cloud | 5.4 | 2 | F-13-05 |
| **F-13-07** | Node installer (`zpctl setup`) | 5.8 | 4 | EPIC-06 |
| **F-13-08** | Authority registration workflow | 5.8 | 2 | EPIC-06 |
| **F-13-09** | Probation and promotion engine | 5.8 | 1 | F-13-08 |
| **F-13-10** | Upgrade and rollback tooling | 5.9 | 1 | F-13-07 |

**F-13-05 is scheduled at Phase 5.1 and is a precondition for most other work.** Without a local test
network of three authorities plus four relay-role nodes, no subsystem can be integration-tested. It is
listed fifth but should be built first alongside EPIC-01.

---

## 4. Stories

### F-13-01 Structured logging standard · 2 pts

| Story | Constraint verified |
|---|---|
| S-13-01-1 Structured record format with mandatory fields | OBS §2 |
| S-13-01-2 Closed event vocabulary | OBS §2 |
| S-13-01-3 Node-local `op_id` generation, never transmitted | **OBS-C1** |
| S-13-01-4 Prohibited-field enforcement — compile-time where possible | **OBS-C1, OBS-C5** |
| S-13-01-5 Level policy; `TRACE` absent from release builds | OBS §2.2 |
| S-13-01-6 Retention policy per level | **OBS-C4** |

### F-13-02 Metrics and health endpoints · 2 pts

| Story | Constraint verified |
|---|---|
| S-13-02-1 Aggregate counter and gauge set (§4.1 of OBS plan) | OBS-C1 |
| S-13-02-2 Label allowlist — no peer, circuit, or destination labels | **OBS-C1** |
| S-13-02-3 `/health`, `/ready`, `/metrics` bound to loopback only | **OBS-C3, INV-AUTH-05** |
| S-13-02-4 `replay_state_bytes` gauge for INV-TIME-02 observability | **INV-TIME-02** |
| S-13-02-5 Telemetry emission decoupled from protocol traffic events | **OBS-C2, INV-COVER-01** |

### F-13-03 Dashboards · 2 pts
Node Health · Throughput · Conformance · Exit Operations · Authority. Log aggregation limited to
`ERROR`/`WARN`/`INFO`; `DEBUG` never leaves the node.

### F-13-04 Alerting and incident response · 2 pts
Alert set per OBS §7 · three-class incident routing (operational / conformance / security) ·
key-compromise procedure · evidence-handling rules inheriting OBS-C4/C5.

### F-13-05 Local test network and developer platform · 3 pts

| Story | Note |
|---|---|
| S-13-05-1 Eight-process topology bring-up | **Three authorities mandatory** (C19) |
| S-13-05-2 Ephemeral identity generation and reset | Never reusable on a real network |
| S-13-05-3 Exit-to-sink isolation | No public egress from dev |
| S-13-05-4 Adversarial peer harness images | Feeds `TESTING_STRATEGY.md` §5 |
| S-13-05-5 Client containment active locally | Exercises the fail-closed path |
| S-13-05-6 Authority divergence simulation | Verifies INV-TRUST-06 fail-closed |

### F-13-06 Deployment topologies · 2 pts
Docker compose topologies · VPS deployment with wrapped keys and loopback endpoints · cloud deployment
with provider-diversity constraints for authorities · auto-scaling prohibited for relays.

### F-13-07 Node installer · 4 pts

| Story | Constraint verified |
|---|---|
| S-13-07-1 Consent step with role risk statement | **INST-C7** |
| S-13-07-2 Prerequisite detection incl. mandatory time sync | **INST-C5** |
| S-13-07-3 Binary acquisition with signature verification, no override | **INST-C4** |
| S-13-07-4 Local identity generation, wrapped at rest | **INST-C2, INST-C3** |
| S-13-07-5 Configuration with non-overridable loopback binding | **INST-C1** |
| S-13-07-6 Service installation, unprivileged account | — |
| S-13-07-7 Local health self-check gating registration | INST §5 step 6 |
| S-13-07-8 Idempotent, resumable step execution | INST §3 |
| S-13-07-9 Approval progress display with per-criterion status | INST §5 step 8 |

### F-13-08 Authority registration workflow · 2 pts
Submission with proof of key possession · configuration verification against observed reality · health
verification from the authority vantage · lifecycle state machine.

### F-13-09 Probation and promotion engine · 1 pt

| Story | Note |
|---|---|
| S-13-09-1 Nine-criterion continuous measurement | P-1…P-9 |
| S-13-09-2 **Criteria-based promotion, no time gate** | Explicit: no duration threshold exists |
| S-13-09-3 Regression to Probation on criterion failure | With remediation guidance |

### F-13-10 Upgrade and rollback tooling · 1 pt
Rolling upgrade with drain · coordinated cutover support · artefact and configuration rollback ·
**identity and protocol version are never rolled back**.

---

## 5. Testing requirements

### 5.1 New conformance tests — 17

| Suite | Tests | Source |
|---|---|---|
| Observability | OBS-T01 … OBS-T07 | `OBSERVABILITY_AND_DIAGNOSTICS_PLAN.md` §10 |
| Installer | INST-T01 … INST-T10 | `OPERATOR_INSTALLER_SPECIFICATION.md` §8 |

**Total programme compliance tests: 125.**

### 5.2 Operational anchor

**OBS-T01 is designated an operational anchor.** It collects logs from every node in a test topology and
attempts to join any two records across nodes on any field. It MUST yield no correlation.

If it ever passes-by-correlation, the observability layer has reconstructed the predecessor→successor
association INV-ROUTE-02 removes — in a persisted, searchable, seizable form. It is treated with the
same non-waivable status as the ten protocol regression anchors.

### 5.3 Test classes engaged

| Class | EPIC-13 application |
|---|---|
| Integration | Local topology bring-up; installer end-to-end |
| System | Full lifecycle: install → register → probation → production → retire |
| Protocol compliance | OBS and INST suites |
| Fault injection | Clock drift, authority unreachable, divergence, criterion regression |
| Security | Endpoint exposure probing; prohibited-field scanning |
| Interoperability | Installer across supported platforms |

---

## 6. Traceability model for operational work

Operational work does not implement EDS requirements. It is traced by **constraint**, not by
requirement:

```
Architectural invariant  →  Operational constraint  →  Feature  →  Conformance test
   (what must hold)          (OPS-C / OBS-C / INST-C)               (how we know)
```

| Invariant | Operational constraint | Feature | Test |
|---|---|---|---|
| INV-ROUTE-02 | OPS-C1, OBS-C1 | F-13-01, F-13-02 | **OBS-T01**, OBS-T02, OBS-T06 |
| INV-AUTH-05 | OPS-C3, OBS-C3, INST-C1 | F-13-02, F-13-07 | OBS-T03, INST-T01, INST-T06 |
| INV-COVER-01 | OBS-C2 | F-13-02 | OBS-T04 |
| INV-ROUTE-05 | OPS-C4 | F-13-02 | OBS-T04 |
| INV-TIME-01 | INST-C5 | F-13-07 | INST-T04 |
| INV-TIME-02 | — | F-13-02 | OBS-T07 |
| INV-TIME-03 | OPS-C8, INST-C3 | F-13-07 | INST-T02 |
| INV-TRUST-03 | OPS-C6, INST-C6 | F-13-08 | INST-T08 |
| INV-TRUST-06 | OPS-C5 | F-13-05 | S-13-05-6 |
| INV-EXIT-01 | — | F-13-09 (P-8) | S-13-09-1 |
| `ZP-M-63` | OPS-C7, OBS-C4 | F-13-01 | OBS-T06 |

**Every EPIC-13 Feature names at least one invariant it must not violate.** A Feature that names none has
misidentified itself as operational when it is not.

---

## 7. Definition of Done — EPIC-13 addendum

The project-wide eleven-point DoD (`DEFINITION_OF_DONE.md`) applies in full. Three conditions are
interpreted specifically for operational work:

| DoD # | Operational interpretation |
|---|---|
| **4 Compliance tests** | The OBS and INST suites are compliance tests, verdict issued by the Compliance Engineer |
| **7 Security review** | SR-3 (network) and SR-6 (architecture conformance) are **mandatory** for every EPIC-13 Feature. Telemetry and installers are network-facing and constraint-bearing |
| **9 Architecture conformance** | Verified by demonstrating the named invariant is not violated — including **OBS-T01 yielding no cross-node correlation** |

**Two additional conditions specific to EPIC-13:**

| # | Condition |
|---|---|
| **13-A** | No operational capability may create a signal, record, or endpoint that the protocol layer forbids. Verified by OBS-T01–T07 and INST-T01–T10 |
| **13-B** | Operator-facing text states risk honestly — exit legal exposure, network scale, breaking-upgrade exclusion. Verified by Release Manager review |

---

## 8. CI integration

New gates added to `CICD_DESIGN.md`:

| Stage | New gate | Failure action |
|---|---|---|
| **1 Hygiene** | Prohibited-field static scan on logging call sites | Block |
| **3 Conformance** | OBS-T02 label allowlist; OBS-T05 no `TRACE` in release build | Block |
| **3 Conformance** | **OBS-T01 cross-node correlation** (topology tests) | **Block — non-waivable** |
| **4 Assurance** | OBS-T03/T04/T06/T07; INST-T01…T10 | Block phase gate |
| **5 Artefact** | Installer packaging and signature verification | Block |

**OBS-T01 joins the non-waivable set.** It is the only operational test with that status, because it is
the only one whose failure means the operations layer has undone a protocol property.

---

## 9. Release gating

| Release stage | EPIC-13 requirement |
|---|---|
| Alpha | F-13-01, F-13-02, F-13-05 complete |
| Internal Beta | F-13-03, F-13-04, F-13-06 complete; OBS suite passing |
| **Closed Beta** | F-13-07, F-13-08, F-13-09 complete; INST suite passing; **plus the governance dependency** |
| Open Beta | F-13-10 complete |

**Closed Beta cannot be reached on engineering completion alone.** It requires three independent
authorities, which no EPIC-13 work produces.

---

## 10. Risk register additions

| ID | Risk | L | I | Score | Mitigation |
|---|---|---|---|---|---|
| **ER-16** | **Observability reconstructs the association the protocol removes.** A well-intentioned cross-hop identifier added for debugging creates a linking oracle in a persisted, seizable store | M | **H** | **High** | OBS-T01 as a non-waivable CI gate; prohibited-field static scan; cross-node tracing architecturally excluded rather than discouraged |
| **ER-17** | **Health endpoints exposed publicly**, identifying nodes to a censor in one request | M | H | **High** | Loopback binding non-overridable in the installer; INST-T01 and INST-T06 |
| **ER-18** | **`DEBUG` enabled on a production node** carrying real traffic | M | M | Medium | Not settable via installer; `TRACE` absent from release builds; operator guidance |
| **ER-19** | **Operators declare attributes falsely**, silently defeating path diversity | M | M | Medium | Configuration verification against observed reality (P-9); purpose stated at point of entry |
| **ER-20** | **Promotion becomes time-based in practice** — criteria relaxed to clear a backlog | L | M | Low | Criteria are the gate; no duration threshold exists in the engine; relaxation requires programme approval |

---

## 11. Amendments to Phase 5 documents

| Document | Change |
|---|---|
| `GITHUB_PROJECT_PLAN.md` | EPIC-13 added to §2; feature count 67→77; `operations` and `observability` labels added |
| `WORK_BREAKDOWN_STRUCTURE.md` | EPIC-13 section added; totals updated |
| `ENGINEERING_RISK_REGISTER.md` | ER-16 … ER-20 added |
| `README.md` | Totals updated; Phase 6 package referenced |

`ENGINEERING_MASTER_PLAN.md`, `DEFINITION_OF_DONE.md`, `TESTING_STRATEGY.md`, `CICD_DESIGN.md`,
`SECURITY_REVIEW_PLAN.md`, and `RELEASE_MANAGEMENT_PLAN.md` are extended by this document rather than
edited, so their baselines remain intact.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-31 | Technical Programme Manager | EPIC-13 registered. |
