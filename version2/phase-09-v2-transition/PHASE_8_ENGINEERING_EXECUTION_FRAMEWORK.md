# Phase 8 — Engineering Execution Framework

**Date:** 2026-08-01 · **Applies to:** all work on `v2`

Extends `version2/phase-05-engineering-program/` with repository-level engineering
standards. Adds no architectural requirement.

---

## 1. Coding standards

### 1.1 Rust guidelines

| # | Rule | Rationale |
|---|---|---|
| R-01 | Edition 2021, toolchain pinned to 1.85.0 | Reproducible builds (EPIC-12 F-12-01) |
| R-02 | `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` **per module as cleaned** | 318 `unwrap()` exist; a global deny fails the build today |
| R-03 | No `unwrap`/`expect`/`panic!`/`assert!` on any network-reachable path | INV-IMPL-02 |
| R-04 | `expect()` permitted only where failure is impossible by construction, with the reason in the message | Precedent: `sphinx.rs` uses this correctly for fixed BLAKE2b sizes |
| R-05 | Errors returned, not logged-and-swallowed | Diagnosability |
| R-06 | Secret material zeroised on drop | INV-TIME-03 |
| R-07 | Constant-time comparison for all secret-dependent equality | INV-AUTH-05, side-channel review |
| R-08 | No `unsafe` without a `// SAFETY:` comment and a security review | — |

### 1.2 Module size

| Limit | Value | Source |
|---|---|---|
| Target | ≤ 800 lines | `clippy.toml` `too-many-lines-threshold` |
| Hard ceiling for **new** modules | 1,000 lines | — |
| Existing over-limit | `daemon.rs` 4,676 · `node.rs` 2,961 | TD-05 |

**New code must not enlarge an over-limit module.** A change to `daemon.rs` that adds net
lines requires either extracting a module or an explicit programme waiver. Splitting is
scheduled (TD-05) and should precede commissioning external review — 17% of production code
in two files raises audit cost and lowers its yield.

### 1.3 Documentation standards

| Item | Requirement |
|---|---|
| Every module | `//!` doc comment: purpose, invariants it upholds, owning EDS |
| Every public item | `///` doc comment |
| Security-relevant functions | State the invariant and the finding, as `src/obs.rs` does |
| Non-obvious decisions | Explain **why**, not what |

Four modules currently lack a module doc: `crypto.rs`, `replay.rs`, `url_validation.rs`,
`lib.rs` (TD-15).

---

## 2. Definition of Ready

An issue is workable only when:

- [ ] Full traceability: Requirement → EDS → ADR → Invariant → Compliance Test
- [ ] Acceptance criteria stated and testable
- [ ] Named compliance test exists in the registry
- [ ] Dependencies resolved or explicitly waived
- [ ] Sized in points
- [ ] Not labelled `blocked`, `needs-traceability`, or `arb-escalation`

**An issue naming no invariant is rejected at grooming.** Every EDS requirement traces to at
least one; an issue that cannot name one has misread its source.

## 3. Definition of Done

The eleven-point DoD in `version2/phase-05-engineering-program/DEFINITION_OF_DONE.md` applies
unchanged. Repository-level additions:

- [ ] Branch named per `BRANCHING_AND_RELEASE_STRATEGY.md` §3
- [ ] Squash-merged into `v2` with a message referencing the Story
- [ ] No frozen architecture path touched (`architecture-guard` green)
- [ ] `cargo fmt --check`, `cargo clippy -D warnings` clean
- [ ] Module size limits respected or waiver recorded

**Non-waivable:** compliance verdicts, regression anchors, security review, architecture
conformance.

---

## 4. Review process

| Change type | Approvals | Required reviewer |
|---|---:|---|
| Documentation only | 1 | Any |
| Test-only | 1 | Compliance Engineer |
| Implementation, non-critical path | 1 | Peer (not the author) |
| **Critical path** (EDS-001, 002, 003, 005, 009) | 2 | **External security reviewer** |
| Cryptographic | 2 | **External security reviewer** |
| Observability | 1 | Security Reviewer (OBS-C1 field discipline) |
| CI/CD | 1 | DevOps |

**The author never approves their own work, and never issues its security or compliance
verdict.** Where the team is one person, an external reviewer is mandatory on critical-path
subsystems.

### 4.1 Review checklist

- [ ] Traceability chain complete and correct
- [ ] Named invariant asserted by an executing test — not by inspection
- [ ] No architectural decision made locally; ambiguity escalated
- [ ] No prohibited log field (no peer pairing, no `cid` with a peer)
- [ ] No new `unwrap`/`panic` on a network path
- [ ] Module size respected
- [ ] Anchors not weakened, disabled, or relabelled

---

## 5. Testing requirements

| Change | Required |
|---|---|
| New behaviour | Unit tests |
| Cross-component | Integration tests |
| EDS requirement | **The named compliance test, with a verdict** |
| Defect fix | Regression test, permanently |
| Parser change | Fuzz target coverage |
| Statistical invariant | Statistical test with sample size and confidence bounds |
| Performance-sensitive | Benchmark before and after |

**Coverage is measured by invariant assertion, not by line count.** The Phase 1 audit
established that a 2,294-case suite missed the three most severe defects because no test
asserted the invariant each violated.

## 6. Security review

Eight review types (`SECURITY_REVIEW_PLAN.md` §2): memory safety, cryptography, network,
protocol compliance, threat-model validation, architecture conformance, side channel,
performance. Applicability per subsystem is defined there.

Verdicts: **Pass** · **Pass with observations** · **Fail** · **Escalate**.

## 7. Architecture compliance

| Rule | Enforcement |
|---|---|
| Frozen paths are read-only | `architecture-guard` CI job (**pending activation**) |
| No architectural decision made in implementation | Review checklist + Architecture Liaison verdict |
| Ambiguity is escalated, never resolved locally | `arb-escalation` label blocks the parent Feature |

**Precedent:** two Phase 3 escalations (E-01, E-02) were raised rather than worked around.
Both produced better outcomes than a local fix — E-01 eliminated a two-stage migration
entirely. Escalation is the mechanism working, not friction.

## 8. Performance review

Required for EDS-003, EDS-006, EDS-008, EDS-009. **Conformance outranks performance:** where
a benchmark can only be met by weakening an invariant, the benchmark is not met and the
shortfall is documented.

Baselines are reference points, not targets. Several current figures are good *because* the
defects exist — additive cover is cheap, verbatim reply forwarding is fast. Conforming
performance will be worse in several dimensions, and that is expected.

## 9. Observability requirements

Every change touching logging or metrics must satisfy:

- [ ] No identifier crosses a hop boundary (**Rule O-1**)
- [ ] No log record pairs two peer references
- [ ] No metric carries a peer, circuit, or destination label
- [ ] Endpoints remain loopback-bound
- [ ] `OBS-T01` still passes

## 10. Contribution workflow

```
Issue (DoR met) → feature/* branch → implement + tests → self-review checklist
   → PR to v2 → CI green → peer review → security review if required
   → compliance verdict → squash merge → issue closed
```

## 11. Engineering governance

Escalation, change control, and conformance verdicts are defined in
`ENGINEERING_GOVERNANCE_GUIDE.md` (this directory, repository scope) and
`version2/phase-05-engineering-program/ENGINEERING_GOVERNANCE_GUIDE.md` (programme scope).
Where they overlap, the programme document governs process and this one governs repository
mechanics.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial framework. |
