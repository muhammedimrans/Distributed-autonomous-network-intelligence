# Engineering Roadmap

**Version:** 1.0 · **Date:** 2026-07-30 · **Baseline:** Zero Protocol V1.0

---

## Phase 5.1 — Engineering Environment and Client Containment

**Objectives.** Stand up the engineering apparatus every later phase depends on, and deliver client
containment, which has no protocol dependencies and reduces the most immediate user harm.

**Dependencies.** None.

**Deliverables.**
- CI pipeline with lint, format, static analysis, dependency audit gates
- Fuzzing harness with persistent corpus for all wire parsers
- Compliance-test harness capable of executing all 108 tests and reporting per-test verdicts
- Regression-anchor suite wired as a first-class CI job, expected-fail at entry
- Benchmark harness with baseline capture against the current implementation
- Multi-platform test environment (three client platforms)
- **EDS-007 containment R01–R06** on all three platforms

**Risks.** Benchmark baselines taken against a defective implementation may mislead later comparison;
capture them as *reference points*, not targets. Platform containment mechanisms differ substantially
and one platform may prove unable to satisfy R01.

**Exit criteria.**
- All 108 compliance tests executable and reporting verdicts
- 10 regression anchors present and failing (proving they detect the defects)
- CI gates enforced on every merge
- EDS-007·T01 passes on all three platforms
- Baseline benchmarks captured and recorded

---

## Phase 5.2 — Packet Layer

**Objectives.** Constant wire size across hops; preserve the verified forward construction.

**Dependencies.** 5.1.

**Deliverables.** Length-preserving payload transform; path-length padding to maximum; epoch carriage
and validation; delay rejection without clamping; panic-free parsing on all packet paths.

**Risks.** The forward construction is verified correct (RS-03) — **the principal risk is regression**,
not defect. T06 must continue to pass. Payload size selection interacts with post-quantum key material
size and with EDS-006 overhead.

**Exit criteria.** EDS-001 R01–R15 met; T01 passes; T06 unchanged; fuzzing clean on packet parsers;
security review (cryptography, side-channel) signed off.

---

## Phase 5.3 — Relay Layer

**Objectives.** Remove relay linkage state; node-global replay; cheap unauthenticated rejection.

**Dependencies.** 5.2.

**Deliverables.** Reverse-route table removal; node-global replay with wholesale epoch rollover;
pre-authentication rejection; indistinguishable rejection behaviour; epoch grace and key destruction.

**Risks.** Removing reverse-route tables breaks the current reply path before EDS-003 replaces it —
sequencing must ensure the network remains testable in between. Replay memory restructuring touches a
hot path.

**Exit criteria.** EDS-008 R01–R14 met; T01 and T03 pass; replay memory independent of session count
demonstrated under load; rejection cost ratio benchmarked.

---

## Phase 5.4 — Circuit Layer

**Objectives.** Threshold-verified membership and conforming path lifecycle.

**Dependencies.** 5.2, 5.3.

**Deliverables.** EDS-005 threshold verification, freshness and rollback rejection, C19 bootstrap gate,
fail-closed divergence handling, discovery/trust separation. EDS-002 establishment with mandatory
authentication, rotation, destruction, fail-closed recovery.

**Risks.** **EDS-005 cannot be validated against a real authority set** — synthetic testing may miss
governance-driven failure modes. Removing the handshake fallback may expose nodes that cannot complete
the authenticated exchange.

**Exit criteria.** EDS-005 R01–R13 and EDS-002 R01–R15 met; EDS-002·T03 passes; client refuses to
bootstrap below three roots; synthetic three-authority set exercised end to end.

---

## Phase 5.5 — Traffic Shaping

**Objectives.** Replace additive fixed-period cover with scheduled emission over a geometric ladder;
implement the separated congestion architecture.

**Dependencies.** 5.2, 5.4.

**Deliverables.** Memoryless emission schedule; slot substitution; geometric ladder with epoch-gated
transitions and hysteresis; client-originated cover; returned cover with suppression detection;
congestion estimator, decision logic, and transition mechanism as three separated components;
**measured ladder parameters**.

**Risks.** Ladder parameters are unmeasured and a poor choice reintroduces a fingerprint or renders
throughput unusable. Bandwidth cost may exclude constrained connections, which is self-defeating.
Three rung-coupled mechanisms interact and have never been validated together.

**Exit criteria.** EDS-006 R01–R18 and EDS-004 R01–R10 met; T01 and T02 pass; no code path from traffic
arrival to emission; ladder parameters fixed with measurement evidence; mobile viability assessed.

---

## Phase 5.6 — Reply Path

**Objectives.** Session-scoped duplex reply header; stateless reverse processing.

**Dependencies.** 5.3, 5.4, 5.5.

**Deliverables.** Duplex reply header construction and processing; rung-coupled supply; silent
exhaustion; O(1) key selection; reverse replay rejection.

**Risks.** Highest-complexity subsystem. Construction adopted from an external specification — adaptation
is where such designs acquire defects. Supply rate for asymmetric traffic is unestablished; under-supply
produces silent stalls that will be misdiagnosed as network faults, creating pressure to add a
demand-responsive signal, which would be a side channel.

**Exit criteria.** EDS-003 R01–R12 met; T01 passes — reply bytes differ on every link; inbound
processing cost is O(1); no exhaustion signal exists in any message type; full security review signed off.

---

## Phase 5.7 — Exit Layer

**Objectives.** Single egress enforcement point; activity isolation; randomised flow attributes.

**Dependencies.** 5.4, 5.6.

**Deliverables.** Unified fail-closed egress enforcement; activity isolation by registrable domain;
per-client resource quotas; uniformly random attribute allocation; exit-side resolution with per-context
isolation.

**Risks.** Isolation multiplies concurrent path demand and may be unsatisfiable under ADR-010 diversity
constraints at current network size — the surfaced-condition path may become the common case rather than
the exception. The registrable-domain rule set is external data with no decided distribution mechanism.

**Exit criteria.** EDS-009 R01–R14 met; T01 and T06 pass; one egress enforcement point verified by code
inspection; context/diversity interaction quantified.

---

## Phase 5.8 — Integration

**Objectives.** Complete EDS-007 beyond containment; bring all nine subsystems into a working whole.

**Dependencies.** 5.1–5.7.

**Deliverables.** Level transition sequence; activity context mapping; surfaced conditions; end-to-end
datapath across all four protection levels; cross-subsystem fault handling.

**Risks.** Three rung-coupled mechanisms (supply, estimate, transitions) first exercised together here.
Level transitions interact with path rotation, containment, and context mapping simultaneously.

**Exit criteria.** All 132 requirements met; end-to-end traffic at every protection level; level
transitions conform to the specified sequence; no cross-subsystem contradiction observed.

---

## Phase 5.9 — Verification

**Objectives.** Prove conformance to the frozen architecture.

**Dependencies.** 5.8.

**Deliverables.** All 108 compliance tests passing; all 10 regression anchors passing; fuzzing clean
across every wire parser; adversarial-peer harness results; all eight security review types signed off;
full benchmark suite against targets; architecture conformance verdict.

**Risks.** A conformance failure discovered here may trace to an architectural ambiguity requiring ARB
escalation, which would stall the phase. Performance targets may prove unachievable at conforming
parameters.

**Exit criteria.** 108/108 compliance, 10/10 anchors, zero fuzzing crashes, eight security reviews
signed, benchmarks within gates, conformance verdict issued.

---

## Phase 5.10 — Beta Readiness

**Objectives.** Establish the system is fit for external users under stated conditions.

**Dependencies.** 5.9.

**Deliverables.** Release artefacts with reproducible builds; signed release manifest; operator
documentation; user-facing accurate claims; incident and disclosure process; beta entry gate evaluation.

**Risks.** **The governance dependency may not clear.** Beta with real users requires deployment, and
deployment requires three independent authorities. This risk is outside engineering's control.

**Exit criteria.** See `RELEASE_MANAGEMENT_PLAN.md`. Note that **Closed Beta and beyond are gated on the
governance dependency**, not on engineering completion.

---

## Phase gate rule

A phase may not be declared complete while any of its exit criteria is unmet. Exit criteria are not
negotiable at the gate; changing one requires the change-control procedure in
`ENGINEERING_GOVERNANCE_GUIDE.md` §4.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial roadmap. |
