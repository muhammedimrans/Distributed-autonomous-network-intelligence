# Engineering Risk Register

**Version:** 1.0 · **Date:** 2026-07-30
**Scope:** Implementation risks. Architectural and residual security risks are held in the frozen
baseline (`THREAT_MODEL.md` §4) and are not restated here.

Scored Likelihood × Impact.

---

| ID | Risk | L | I | Score | Owner | Mitigation |
|---|---|---|---|---|---|---|
| **ER-01** | **Authority set never reaches three.** Deployment and all beta beyond internal are blocked indefinitely; engineering completes with no route to users. | H | H | **High** | Governance | Start recruitment at W0 as a long-lead item. Track as a programme-level gate, not an engineering task. Report status at every milestone |
| **ER-02** | **Ladder parameters prove unachievable.** No parameter set simultaneously satisfies indistinguishability, usable throughput, and mobile viability. | M | H | **High** | Performance | Measurement starts W0, not at Phase 5.5. If no viable set exists, escalate to ARB — this is an architectural question, not a tuning failure |
| **ER-03** | **EDS-003 adaptation introduces defects.** The reply construction is adopted from an external specification; adaptation is where such designs fail, and this subsystem carries the most severe confirmed defect. | M | H | **High** | Security | Full security review mandatory. External reviewer required. Treat T01 as necessary but not sufficient |
| **ER-04** | **Isolation unsatisfiable at network scale.** Context count × diversity constraints may exceed available paths, making the surfaced-condition path the common case. | M | H | **High** | Compliance | Quantify at W0 as a long-lead study. If confirmed, the outcome is a documented operating limit, not a relaxation of constraints |
| **ER-05** | **Removing the reply path before replacing it leaves the network untestable** between Phase 5.3 and Phase 5.6. | M | M | Medium | Systems | Maintain a test-only harness path for intermediate phases. It MUST NOT ship and MUST be gated out of release builds |
| **ER-06** | **Three rung-coupled mechanisms first exercised together at Phase 5.8.** Supply, estimate, and transitions interact in ways not validated earlier. | M | M | Medium | Systems | Integration test wave dedicated to rung coupling before Phase 5.8 exit |
| **ER-07** | **Silent reply-path stalls misdiagnosed as network faults**, creating pressure to add a demand-responsive signal — which would be a side channel. | M | M | Medium | Systems | Document the failure signature for operators. Any proposal for exhaustion signalling is an ARB escalation, not an engineering fix |
| **ER-08** | **Platform containment unachievable on one platform.** R01 requires enforcement surviving process death; a platform may not permit it. | L | H | Medium | Implementation | Assess all three platforms in Phase 5.1. If one cannot satisfy R01, the outcome is dropping support for it, not weakening containment |
| **ER-09** | **Performance targets unachievable at conforming parameters.** Conformance and usable performance may conflict. | M | M | Medium | Performance | Benchmark continuously from W0. Conformance wins; a performance shortfall is documented, not resolved by relaxing an invariant |
| **ER-10** | **Regression anchors waived under delivery pressure.** Ten currently-failing tests are the acceptance bar and are the most likely thing to be negotiated away. | M | H | **High** | Programme | Anchors are labelled `P1-anchor` and cannot be closed without a Compliance Engineer verdict. Waiver requires programme approval recorded in writing |
| **ER-11** | **Single-person review separation breaks down.** Implementation and security verdicts converge on one engineer. | M | H | **High** | Programme | External reviewer mandatory for security and compliance verdicts on all five critical-path subsystems |
| **ER-12** | **Architecture drift via workaround.** An engineer resolves an architectural ambiguity locally rather than escalating. | M | H | **High** | Architecture Liaison | `read-only-violation` label; architecture files protected in CI; escalation procedure trained and used — two Phase 3 escalations set the precedent |
| **ER-13** | **Fuzzing finds a defect class late.** Parsers reachable from the network harbour panics not found until Phase 5.9. | M | M | Medium | Implementation | Fuzzing is a Phase 5.1 deliverable and a per-merge CI gate, not a verification-phase activity |
| **ER-14** | **Registrable-domain rule set distribution undecided**, blocking EDS-009 completion. | M | L | Low | Engineering | Decide in Phase 5.1; the mechanism must not itself become a fingerprinting vector |
| **ER-15** | **Benchmark baselines taken against a defective implementation** mislead later comparison. | H | L | Low | Performance | Record baselines as reference points, never as targets. Targets derive from the architecture, not from current behaviour |

| **ER-16** | **Observability reconstructs the association the protocol removes.** A cross-hop identifier added for debugging becomes a linking oracle in a persisted, seizable store. | M | H | **High** | Operations | OBS-T01 as a non-waivable CI gate; prohibited-field static scan; cross-node tracing architecturally excluded rather than discouraged |
| **ER-17** | **Health endpoints exposed publicly**, identifying a node to a censor in one request. | M | H | **High** | Operations | Loopback binding non-overridable in the installer; INST-T01, INST-T06 |
| **ER-18** | **`DEBUG` enabled on a production node** carrying real traffic. | M | M | Medium | Operations | Not settable via installer; `TRACE` absent from release builds |
| **ER-19** | **Operators declare attributes falsely**, silently defeating path diversity. | M | M | Medium | Authority | Configuration verification against observed reality (P-9) |
| **ER-20** | **Promotion becomes time-based in practice** — criteria relaxed to clear a backlog. | L | M | Low | Authority | No duration threshold exists in the engine; relaxation requires programme approval |

---

## Risk themes

**Governance (ER-01)** is the only risk engineering cannot influence and the one most likely to
determine whether the programme reaches users.

**Discipline risks (ER-10, ER-11, ER-12)** all score High and share a cause: pressure to complete.
Each is mitigated procedurally rather than technically, which means each depends on the procedure being
enforced when it is inconvenient.

**Measurement risks (ER-02, ER-04, ER-09)** are front-loaded to W0 as long-lead items. Discovering any
of them at its natural phase would stall that phase entirely.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Technical Programme Manager | Initial risk register. |
| 1.1 | 2026-07-31 | Technical Programme Manager | ER-16 … ER-20 added with EPIC-13. |
