# V2 Engineering Transition Report

**Document type:** Engineering transition record
**Date:** 2026-08-01
**Architecture baseline:** Zero Protocol **V1.0** — frozen, read-only
**Branches:** `windows-native` (historical) → `v2` (official development)

---

## 1. Purpose

This report records the transition of Zero Protocol from its historical implementation to
the official V2 engineering branch. It changes no protocol behaviour, no ADR, no EDS, and no
architecture document.

It answers one question: **what has to be true for V2 implementation to proceed on a clean
footing, and what is true today?**

---

## 2. Repository state at transition

| Measure | Value |
|---|---:|
| Production Rust (`src/`) | 68 files |
| Tests (`tests/`) | 87 files |
| Fuzz targets (`fuzz/`) | 7 files |
| Local test network (`testnet/`) | 5 files |
| Deployment (`deploy/`) | 3 files |
| Documentation (`docs/`) | 298 files |
| Architecture & programme (`version2/`) | 109 files |
| Research (`paper/`) | 4 files |
| CI workflows | 2 |
| Root-level markdown | 10 |

**Branch divergence:** `windows-native` is **189 commits ahead** of `main`; `main` carries
nothing `windows-native` lacks. `main` is therefore a stale pointer, not a parallel line of
work.

---

## 3. What is already in place

Wave 0 delivered the measurement apparatus the Phase 7 audit identified as the precondition
for all other work.

| Artefact | State |
|---|---|
| `src/obs.rs` — argument-free observability counters | Present, 3/3 tests pass |
| `tests/conformance/` — all 125 compliance tests registered | Present, 8/8 registry tests pass |
| `tests/regression_anchors.rs` — 11 anchors | Present, 1 passing (OBS-T01), 10 correctly failing |
| `fuzz/` — 5 targets, separate workspace | Scaffold present; `*_fuzz_entry` shims not yet written |
| `testnet/` — 8-process topology, 3 authorities | Present |
| Frozen architecture (`version2/`) | Complete, read-only |

---

## 4. The five gaps that block clean V2 development

Each is an engineering-environment gap, not an architectural one.

### 4.1 No toolchain pin — **the highest-priority gap**

There is no `rust-toolchain.toml` and no `rust-version` in `Cargo.toml`.

The dependency graph transitively requires **`edition2024`, i.e. rustc ≥ 1.85**
(`cpufeatures 0.3.0`, `base64ct 1.8.3`, `crypto-common 0.2.2`, `time 0.3.47` and others).
Nothing in the repository states this.

**Consequence, observed directly:** an engineer on rustc 1.75 cannot build the project and
gets a cascade of manifest-parse failures naming crates they have never heard of, with no
indication that the real problem is their toolchain version. This cost a full working
session to diagnose during Wave 1 preparation.

**A one-line file removes the entire class of failure.**

### 4.2 No shared tool configuration

`rustfmt.toml`, `clippy.toml`, `.cargo/config.toml`, and `.editorconfig` are all absent. CI
runs `fmt` and `clippy`, so formatting and lint standards are enforced without being
declared — contributors discover them by failing CI.

### 4.3 CI additions blocked on a credential

`version2/phase-08-wave0/CI_ADDITIONS.yml` contains five gates — `architecture-guard`,
`conformance`, `regression-anchors`, `log-field-scan`, `fuzz-scaffold` — that could not be
committed because the token in use lacks `workflow` scope. **The architecture guard is the
technical control preventing architecture drift, and it is not yet active.**

### 4.4 No repository governance artefacts

No `CODEOWNERS`, no branch protection documented, no issue or PR templates, no label
taxonomy. Review requirements exist in the programme documents but are not enforced by the
repository.

### 4.5 Root directory is unstructured

Twenty root-level files including two investor `.pptx` decks, a committed `wintun.dll`
binary, two READMEs (`README.md` and `README1.md`), and four superseded audit documents that
predate and contradict the frozen `version2/` baseline.

**Contradictory documentation is how the original specification/code divergence arose.** It
is worth correcting for that reason rather than for tidiness.

---

## 5. Conformance with the frozen architecture

Every recommendation in this transition package was checked against the frozen baseline.

| Source | Conflict found |
|---|---|
| Architecture Specification | None |
| ADRs (21 + 5 amendments) | None |
| EDS-001 … EDS-009 | None |
| Threat Model / Security Model | None |
| Operations & Governance | None |
| Engineering Programme | None |
| Phase 7 Implementation Audit | None |

**No architectural drift is introduced.** This package proposes toolchain pins, repository
layout, branch policy, and process. None of it touches protocol behaviour.

One item is worth recording as an **observation, not a conflict**: the frozen architecture
requires reproducible builds (`ARCHITECTURE_FREEZE_REPORT_V1.0.md` §6, EPIC-12), and
reproducible builds require a pinned toolchain. §4.1 therefore serves an existing
architectural requirement rather than adding one.

---

## 6. Recommended sequence

| # | Action | Effort | Blocks |
|---|---|---|---|
| 1 | Add `rust-toolchain.toml` pinning ≥ 1.85 | Minutes | Everyone's ability to build |
| 2 | Apply `CI_ADDITIONS.yml` with a `workflow`-scoped token | Minutes | Architecture guard, anchors in CI |
| 3 | Add `rustfmt.toml`, `clippy.toml`, `.cargo/config.toml`, `.editorconfig` | Hours | Consistent contribution |
| 4 | Configure branch protection on `v2` and `windows-native` | Hours | Governance |
| 5 | Add `CODEOWNERS`, issue/PR templates, label taxonomy | Hours | Review discipline |
| 6 | Execute repository reorganisation, priority P0–P1 only | Days | Documentation clarity |
| 7 | Begin Wave 1 remediation | — | — |

Items 1 and 2 are the whole difference between "V2 development can start" and "V2 development
starts by rediscovering the same problems."

---

## 7. Deliverables

| # | Document |
|---|---|
| 1 | `V2_ENGINEERING_TRANSITION_REPORT.md` — this document |
| 2 | `REPOSITORY_REORGANIZATION_PLAN.md` |
| 3 | `DEVELOPMENT_ENVIRONMENT_STANDARD.md` |
| 4 | `PHASE_8_ENGINEERING_EXECUTION_FRAMEWORK.md` |
| 5 | `BRANCHING_AND_RELEASE_STRATEGY.md` |
| 6 | `CI_CD_READINESS_REVIEW.md` |
| 7 | `IMPLEMENTATION_READINESS_CHECKLIST.md` |
| 8 | `ENGINEERING_GOVERNANCE_GUIDE.md` |
| 9 | `DEVELOPER_ONBOARDING_GUIDE.md` |
| 10 | `V2_MIGRATION_PLAN.md` |

**No file was moved and no implementation code was modified by this package.** The
reorganisation is a plan, per instruction.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial report. |
