# CI/CD Readiness Review

**Date:** 2026-08-01 · **Pipeline reviewed:** `.github/workflows/ci.yml` on `windows-native`

---

## 1. Current state

Seven jobs are live: `fmt`, `clippy`, `build`, `test-linux`, `test-windows`, `audit`, `deny`.

Five more exist in `version2/phase-08-wave0/CI_ADDITIONS.yml` and are **not applied** — the
token used in Wave 0 lacked `workflow` scope, and GitHub refuses PAT-driven updates to
`.github/workflows/**`.

---

## 2. Gate-by-gate assessment

| Gate | Required by | Status | Notes |
|---|---|---|---|
| **Formatting** | `CICD_DESIGN.md` S1 | ✅ Implemented | `fmt` job |
| **Linting** | S1 | ✅ Implemented | `clippy` job. **No `-D warnings`** enforced at workspace level |
| **Dependency audit** | S1 | ✅ Implemented | `audit` + `deny` |
| **Rust version validation** | S1 | ❌ **Not implemented** | No toolchain pin exists to validate against |
| **Architecture guard** | S1 | ⚠️ **Blocked** | Written, not applied. **This is the drift control** |
| **Build** | S2 | ✅ Implemented | |
| **Unit + integration tests** | S2 | ✅ Implemented | Linux + Windows |
| **Coverage reporting** | S2 | ❌ Not implemented | Informational only per strategy — not a gate |
| **Compliance tests** | S3 | ⚠️ Blocked | `conformance` job written, not applied |
| **Regression anchors** | S3 | ⚠️ Blocked | `regression-anchors` job written, not applied |
| **Log field scan** | S3 | ⚠️ Blocked | `log-field-scan` job written, not applied |
| **Invariant coverage** | S3 | ❌ Not implemented | Requires compliance test bodies |
| **Fuzzing** | S4 | ⚠️ Partial | `fuzz-scaffold` written, not applied. **Execution blocked** — `*_fuzz_entry` shims do not exist |
| **Adversarial harness** | S4 | ❌ Not implemented | |
| **Statistical invariant tests** | S4 | ❌ Not implemented | |
| **Benchmarks** | S4 | ❌ Not implemented | No `benches/`, no `criterion` |
| **Security review status** | S4 | ❌ Not implemented | Process gate, no automation |
| **Reproducible build** | S5 | ❌ Not implemented | **Requires the toolchain pin first** |
| **Release signing** | S5 | ⚠️ Partial | `release_signing.rs` exists; CI integration absent |
| **SBOM** | S5 | ❌ Not implemented | |
| **Documentation gate** | — | ❌ Not implemented | |

**Implemented 7 · Blocked 5 · Not implemented 10.**

---

## 3. The three findings that matter

### 3.1 The architecture guard is written and inactive

`architecture-guard` fails any PR touching `version2/adr/**`, `phase-02-*`, `phase-04-freeze/**`,
or `phase-03-engineering/EDS-*.md`.

It is the **only technical control** against risk ER-12 (architecture drift via workaround).
Until applied, the frozen architecture is protected by convention alone. Every engineering
document in the programme asserts those paths are read-only; nothing enforces it.

**Remedy:** apply `CI_ADDITIONS.yml` with a `workflow`-scoped token. Minutes of work.

### 3.2 No toolchain validation, and nothing to validate against

CI uses `dtolnay/rust-toolchain@stable`. "Stable" is whatever GitHub's runner resolves on the
day. That means:

- CI may be building with a different compiler than any contributor.
- A stable release that changes lint behaviour breaks the build with no repository change.
- **Reproducible builds are impossible**, and reproducibility is an architectural requirement
  (`ARCHITECTURE_FREEZE_REPORT_V1.0.md` §6, EPIC-12 F-12-01).

**Remedy:** add `rust-toolchain.toml` (see `DEVELOPMENT_ENVIRONMENT_STANDARD.md` §2), then
change CI to `dtolnay/rust-toolchain@1.85.0` or let the toolchain file drive it.

### 3.3 Fuzzing cannot run

The `fuzz/` targets call `*_fuzz_entry` shims that do not exist in the corresponding modules.
`fuzz/README.md` states this. The `fuzz-scaffold` job checks only that target files are
present.

Against **318 `unwrap()` calls**, fuzzing is the highest-yield security testing available and
it has never executed.

**Remedy:** write the five shims as thin wrappers over the real parse paths — not
reimplementations, or the fuzzer tests nothing.

---

## 4. Recommended additions

| # | Addition | Priority | Effort |
|---|---|---|---|
| 1 | Apply `CI_ADDITIONS.yml` (5 jobs) | **P0** | Minutes |
| 2 | Pin toolchain; validate in CI | **P0** | Minutes |
| 3 | `-D warnings` at workspace level | P1 | Small |
| 4 | Fuzz entry shims; enable nightly fuzz job | P1 | Medium |
| 5 | Benchmark harness + baseline capture | P1 | Medium |
| 6 | Coverage reporting (informational) | P2 | Small |
| 7 | macOS runner for `test-macos` | P1 | Small — **required for EDS-007·T01** |
| 8 | Adversarial peer harness job | P2 | Large |
| 9 | Statistical invariant job | P2 | Medium |
| 10 | SBOM generation | P2 | Small |
| 11 | Reproducible build verification | P2 | Medium — **needs #2 first** |
| 12 | Documentation gate: fail if root docs contradict `version2/` | P3 | Small |

---

## 5. Concurrency and cost

The pipeline runs every job on every push. With twelve jobs and two OS matrices this becomes
slow enough that contributors will be tempted to bypass it.

Recommended structure — the security-relevant gates stay on every push:

| Trigger | Jobs |
|---|---|
| Every push | `fmt`, `clippy`, `architecture-guard`, `log-field-scan`, `build`, unit tests |
| Every PR | Above + `conformance`, `regression-anchors`, `test-linux`, `test-windows`, `audit`, `deny` |
| Nightly | Fuzzing, adversarial, statistical, benchmarks |
| Release branches | All of the above + reproducible build, signing, SBOM |

`architecture-guard` and `log-field-scan` are cheap greps and belong on every push precisely
because they are cheap and prevent classes of error that are expensive to unwind later.

---

## 6. Readiness verdict

> **CI is adequate for building and testing. It is not yet adequate for governing V2
> development.**

Seven working jobs cover compilation and correctness. **Zero conformance gates are active**,
and the architecture guard — the one control preventing drift into the frozen baseline — is
written but not applied.

Two P0 actions, both measured in minutes, close the most consequential part of that gap.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | DevOps | Initial review. |
