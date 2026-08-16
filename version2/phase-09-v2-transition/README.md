# Phase 9 — V2 Engineering Transition

**Status:** Complete · **Date:** 2026-08-01
**Branches:** `windows-native` (historical) → **`v2`** (official development)

---

## Purpose

Transitions the repository from the historical implementation to the official V2 engineering
branch. **Documentation, governance and planning only** — no protocol source was modified, no
architecture document was touched, and no file was moved.

## Documents

| # | Document | Answers |
|---|---|---|
| 1 | [`V2_ENGINEERING_TRANSITION_REPORT.md`](V2_ENGINEERING_TRANSITION_REPORT.md) | Where the repository stands and what blocks clean V2 development |
| 2 | [`REPOSITORY_REORGANIZATION_PLAN.md`](REPOSITORY_REORGANIZATION_PLAN.md) | 12 migrations, current → recommended → reason → priority |
| 3 | [`DEVELOPMENT_ENVIRONMENT_STANDARD.md`](DEVELOPMENT_ENVIRONMENT_STANDARD.md) | Toolchain pin, tool config, platforms, prerequisites |
| 4 | [`PHASE_8_ENGINEERING_EXECUTION_FRAMEWORK.md`](PHASE_8_ENGINEERING_EXECUTION_FRAMEWORK.md) | Coding standards, DoR/DoD, review, testing |
| 5 | [`BRANCHING_AND_RELEASE_STRATEGY.md`](BRANCHING_AND_RELEASE_STRATEGY.md) | Branch model, merge strategy, versioning, tagging |
| 6 | [`CI_CD_READINESS_REVIEW.md`](CI_CD_READINESS_REVIEW.md) | 22 gates assessed: 7 implemented, 5 blocked, 10 absent |
| 7 | [`IMPLEMENTATION_READINESS_CHECKLIST.md`](IMPLEMENTATION_READINESS_CHECKLIST.md) | Per-item status across 10 capability areas |
| 8 | [`ENGINEERING_GOVERNANCE_GUIDE.md`](ENGINEERING_GOVERNANCE_GUIDE.md) | Branch protection, CODEOWNERS, labels, escalation |
| 9 | [`DEVELOPER_ONBOARDING_GUIDE.md`](DEVELOPER_ONBOARDING_GUIDE.md) | First contribution, and what will surprise you |
| 10 | [`V2_MIGRATION_PLAN.md`](V2_MIGRATION_PLAN.md) | Six stages, rollback, success criteria |

## The two actions that matter

Everything else waits on these, and both are minutes of work.

| # | Action | Why |
|---|---|---|
| **1** | Add `rust-toolchain.toml` pinning **1.85.0** | There is no toolchain pin anywhere. Deps transitively require `edition2024` (rustc ≥ 1.85) and nothing says so. Diagnosing this cost a full session |
| **2** | Apply `version2/phase-08-wave0/CI_ADDITIONS.yml` | Contains `architecture-guard` — the **only technical control** against drift into the frozen architecture. Blocked solely on a `workflow`-scoped token |

## Architecture conformance

Checked against the Architecture Specification, all 21 ADRs and 5 amendments, EDS-001…009,
Threat Model, Security Model, Operations, Governance, Engineering Programme, and the Phase 7
audit.

**No conflict found. No architectural drift introduced.**

One observation: reproducible builds are already an architectural requirement
(`ARCHITECTURE_FREEZE_REPORT_V1.0.md` §6), and reproducible builds require a pinned
toolchain. Recommendation 1 therefore serves an existing requirement rather than adding one.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial transition package. |
