# Engineering Readiness Report

**Document type:** Phase 3 gate evaluation
**Prepared by:** Chief Systems Engineer
**Version:** 1.0 · **Date:** 2026-07-30
**Baseline:** Zero Protocol V1.0 architecture (post final ARB decisions E-01, E-02)
**Authority:** ARB-011 (Engineering Readiness Review)

---

## 1. Recommendation

> ## READY FOR IMPLEMENTATION
>
> **All nine subsystems are ratified.** Both ARB escalations are resolved. No engineering blocker
> remains.

One subsystem (EDS-005) is **operationally contingent**: it may be built and tested against a synthetic
authority set, and cannot be *deployed* until three independent authorities exist. That is a governance
precondition, not an engineering blocker.

Implementation may commence across all nine subsystems in the sequence given in §5.

## 2. Subsystem readiness

| EDS | Subject | Readiness | Constraint |
|---|---|---|---|
| **EDS-001** | Packet Construction | ✅ **READY** | Forward path verified correct (RS-03); work is conformance preservation plus size-invariance correction |
| **EDS-002** | Circuit Lifecycle | ✅ **READY** | E-01 resolved. Interim element permanently rejected; no transitional posture exists |
| **EDS-003** | Reply Path | ✅ **READY** | E-01 resolved. Session-scoped duplex reply header; single-stage migration |
| **EDS-004** | Congestion Behaviour | ✅ **READY** | E-02 resolved. Estimator / decision logic / transition mechanism separated |
| **EDS-005** | Authority System | ✅ **READY TO BUILD** · ⛔ **NOT DEPLOYABLE** | Governance dependency: three independent authorities do not exist |
| **EDS-006** | Traffic Shaping | ✅ **READY** | Full replacement of a confirmed defect (RS-04). Ladder values deferred to measurement |
| **EDS-007** | Client Behaviour | ✅ **READY** | Containment is the highest-value user-facing work |
| **EDS-008** | Relay Behaviour | ✅ **READY** | E-01 resolved. Reverse-route tables removed outright; permitted operational state enumerated |
| **EDS-009** | Exit Behaviour | ✅ **READY** | Two corrections plus isolation as a new build |

---

## 3. Remaining implementation risks

| # | Risk | Severity | Mitigation |
|---|---|---|---|
| **IR-01** | **The return-path defect persists until the duplex reply header ships.** RS-02 established the return direction has no unlinkability. The Board permanently rejected the interim relay-state remediation, so no transitional mitigation exists by design. | **Critical** | Prioritise EDS-003. The exposure is now a single-stage remediation with no intermediate step |
| **IR-02** | **Ladder parameters are unmeasured.** ADR-021 and its amendment fix structure; ratio, rung count, hysteresis thresholds, and decision-epoch interval distribution are deferred. A poor choice reintroduces a fingerprint or renders throughput unusable. | High | Measure against representative traffic before EDS-006 is considered complete. Treat parameters as a gated deliverable |
| **IR-03** | **Three rung-coupled mechanisms interact and none is validated together.** EDS-003 supply, EDS-004 estimate, and EDS-006 transitions all relate to the rung. Decision-epoch gating (E-02) simplifies the coupling but does not remove it. | High | Integration test wave 4 before any is declared complete |
| **IR-04** | **Context count versus diversity constraints is unquantified.** ADR-017 bounds context count; ADR-010 constrains path composition. At current network scale the constraints may be unsatisfiable for ordinary browsing. | High | Quantify before EDS-009 isolation is deployed. The surfaced-condition path (R13) may be the common case, not the exception |
| **IR-05** | **Reply-block supply rate is unestablished.** ADR-018 ties supply to rung; the correct rate for asymmetric traffic is unknown. Under-supply produces silent stalls diagnosed as network faults. | Medium | Establish empirically. Resist any demand-responsive fix — it is a side channel |
| **IR-06** | **Queue capacity bound is unset.** ADR-016 requires configured capacity; occupancy is arrival rate × requested delay, and no joint bound exists (ARB-023). | Medium | Determine jointly with ADR-004's maximum delay |
| **IR-07** | **Ten regression anchors currently fail.** The implementation diverges from the architecture in ten independently testable ways. | Medium | Anchors are the acceptance criteria; none may be waived |
| **IR-08** | **EDS-005 cannot be validated against a real authority set.** Synthetic testing may miss governance-driven failure modes. | Medium | Build synthetic; re-validate when the real set exists |

---

## 4. External dependencies

| Dependency | Nature | Blocks | Owner |
|---|---|---|---|
| **Three independent authority operators** | Governance — jurisdictional and organisational diversity | EDS-005 deployment; freeze criterion F-07 | Project governance, **not engineering** |
| ~~ARB decision on E-01~~ | ~~Architectural~~ | **Resolved 2026-07-30** — ADR-018 Am.01 | — |
| ~~ARB decision on E-02~~ | ~~Architectural~~ | **Resolved 2026-07-30** — ADR-016 Am.01, ADR-021 Am.01 | — |
| **Registrable-domain rule set** | External data | EDS-009 activity context determination | Engineering; distribution mechanism undecided (ADR-017 future work) |
| **Ladder parameter measurement** | Empirical | EDS-006 completion | Engineering |

**Only one dependency is outside the project's control** — the authority set — and it is on the critical
path's first node. No engineering action advances it. All architectural dependencies are now discharged.

---

## 5. Recommended implementation order

| Order | Subsystem | Rationale |
|---|---|---|
| **1** | EDS-007 containment (R01–R06) | Highest user-facing value. Addresses `ZP-C-68`/`ZP-C-69` — the failure that causes concrete harm. No dependencies. Deployable independently |
| **2** | EDS-001 size invariance | Corrects `ZP-C-01`. Unblocks the packet-level regression anchor. Forward construction already verified |
| **3** | EDS-005 against a synthetic authority set | First node of the critical path. Build now so the governance dependency is the only remaining obstacle |
| **4** | EDS-008 relay side (excluding interim return) | Corrects `ZP-H-26` replay memory and `ZP-C-15` handshake fallback |
| **5** | EDS-006 traffic shaping | Replaces the confirmed additive-cover defect. Requires parameter measurement in parallel |
| **6** | EDS-002 circuit lifecycle | Depends on 2 and 3 |
| **7** | EDS-009 exit corrections and isolation | Depends on 6 for path availability |
| **8** | EDS-003 reply blocks | Depends on 5 and 6. The architectural target for the most severe defect |
| **9** | EDS-004 client congestion (estimator, decision logic) | Unblocked by E-02. Relay side may land earlier in wave 2 |

**Sequencing rationale.** Order 1 is placed first despite not being on the critical path because it is
the only item that reduces concrete user harm immediately and independently. Orders 2–5 correct
confirmed defects. Orders 6–8 build the architecture's new capabilities.

## 6. Critical path

```
EDS-005 ──► EDS-001 ──► EDS-002 ──► EDS-003 ──► EDS-009
```

Five subsystems, sequentially dependent, gated at the first node by a governance dependency that
engineering cannot advance.

## 7. Engineering complexity

Relative, not absolute. No effort estimate is given — that is a planning artefact, not an engineering
design one.

| Subsystem | Complexity | Driver |
|---|---|---|
| EDS-003 Reply Path | **Highest** | New construction adopted from an external specification; supply management; two-stage migration |
| EDS-006 Traffic Shaping | High | Full replacement; three coupled consumers; unmeasured parameters |
| EDS-005 Authority System | High | Threshold verification, governance workflow, synthetic-set testing |
| EDS-009 Exit Behaviour | Moderate–High | Isolation is a new build; two corrections |
| EDS-002 Circuit Lifecycle | Moderate | Mostly restructuring around statelessness |
| EDS-007 Client Behaviour | Moderate | Platform-specific containment on three platforms |
| EDS-008 Relay Behaviour | Moderate | Corrections plus state removal |
| EDS-004 Congestion | Low–Moderate | Deliberately minimal by ADR-016; relay side is a discard rule |
| EDS-001 Packet Construction | **Lowest** | Forward path verified correct; work is size invariance and conformance preservation |

**The lowest-complexity subsystem sits on the critical path and the highest does not.** EDS-003's
position at order 8 is therefore appropriate: it is the hardest work and depends on the most.

---

## 8. Validation performed

| Check | Result |
|---|---|
| Architectural decisions changed | **0** — two conflicts escalated in Phase 3, both resolved by the ARB and applied editorially |
| Implementation assumptions introduced | 0 — no language tied to any platform, library, or language |
| Security guarantees weakened | 0 |
| Requirements without traceability | 0 of 132 |
| State transitions non-deterministic | 0 |
| Failure modes unspecified | 0 |
| Dangling references | 0 |

Every requirement traces to at least one invariant, ADR decision item, or specification section. Every
state machine transition is a deterministic function of stated inputs. Every failure mode has a
specified behaviour.

---

## 9. Conditions for full readiness

| # | Condition | Owner |
|---|---|---|
| 1 | ~~ARB resolves E-01~~ | **Discharged 2026-07-30** |
| 2 | ~~ARB resolves E-02~~ | **Discharged 2026-07-30** |
| 3 | Ladder parameters measured and fixed | Engineering |
| 4 | Context/diversity interaction quantified at target scale | Engineering |
| 5 | Three independent authorities established | Governance |

Conditions 3 and 4 are attainable by the project during implementation. Condition 5 is the binding
constraint on deployment and remains outside engineering's control.

---

## Document history

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-07-29 | Chief Systems Engineer | Initial. Five subsystems ready; two ARB escalations raised. |
| 1.0 | 2026-07-30 | Architecture Secretary | E-01 and E-02 applied. All nine subsystems ready. |
