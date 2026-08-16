# Definition of Done

**Version:** 1.0 · **Date:** 2026-07-30
**Applies to:** every Story and Feature in the programme

---

## 1. Project-wide Definition of Done

A work item is Done only when **all eleven** conditions hold. There is no partial Done.

| # | Condition | Evidence | Verified by |
|---|---|---|---|
| **1** | **Code complete** — every named requirement implemented as written | Requirement IDs closed in the issue | Implementer |
| **2** | **Unit tests** — new behaviour covered; all passing | CI Stage 2 green | CI |
| **3** | **Integration tests** — cross-component behaviour covered; all passing | CI Stage 2 green | CI |
| **4** | **Compliance tests** — every named test passing | Per-test verdict in the conformance report | **Compliance Engineer** |
| **5** | **Regression tests** — no anchor regressed; any anchor owned by this item now passes | CI Stage 3 green | **Compliance Engineer** |
| **6** | **Performance targets** — applicable benchmarks within gates, or shortfall documented and accepted | Benchmark report attached | Performance Engineer |
| **7** | **Security review** — every applicable review type signed | Verdict recorded | **Security Reviewer (not the implementer)** |
| **8** | **Documentation** — operator and user-facing text updated; no claim exceeds the Security Model | Diff reviewed | Release Manager |
| **9** | **Architecture conformance** — every listed invariant asserted by an executing test; no architecture document modified | Invariant coverage report; CI architecture guard green | **Architecture Liaison** |
| **10** | **Peer review** — approved by an engineer who did not author the change | PR approval | Peer |
| **11** | **CI/CD passed** — all applicable stage gates green | Pipeline status | CI |

---

## 2. Conditions that cannot be waived

| # | Condition | Why |
|---|---|---|
| 4 | Compliance tests | They are the conformance evidence. Waiving one means the requirement is unverified |
| 5 | Regression anchors | Each encodes a confirmed defect. A waived anchor is a shipped defect |
| 7 | Security review | The separation between implementer and reviewer is the control |
| 9 | Architecture conformance | Waiving it is architectural drift, which the programme exists to prevent |

Conditions 6 and 8 may be satisfied by documented acceptance where the shortfall is recorded and
approved at programme level. Conditions 1, 2, 3, 10, 11 are mechanical and are never waived.

---

## 3. Definition of Done — Feature

A Feature is Done when all its Stories are Done **and**:

- [ ] Every requirement in its scope is closed
- [ ] Every compliance test in its scope passes
- [ ] Its security review types are signed
- [ ] No `arb-escalation` remains open against it

## 4. Definition of Done — Epic

An Epic is Done when all Features are Done **and** the EDS completion criteria in `ENGINEERING_MASTER_PLAN.md` §4
are met for that subsystem.

## 5. Definition of Done — Phase

A phase is Done when every exit criterion in `ENGINEERING_ROADMAP.md` is met. Exit criteria are not
negotiable at the gate; changing one requires change control
(`ENGINEERING_GOVERNANCE_GUIDE.md` §4).

---

## 6. Anti-patterns

Explicitly not Done:

- Compliance test modified so it passes
- Anchor disabled, skipped, or relabelled
- Security verdict issued by the implementer
- Invariant satisfied by inspection rather than by an executing assertion
- Architectural ambiguity resolved locally instead of escalated
- Documentation claiming a property the Security Model classifies as Conditional, without the condition
- Performance shortfall resolved by weakening an invariant

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial DoD. |
