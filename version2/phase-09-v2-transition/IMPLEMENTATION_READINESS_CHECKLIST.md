# Implementation Readiness Checklist

**Date:** 2026-08-01

Status values: **Implemented** · **Partial** · **Not implemented** · **Blocked** · **Ready**

---

## 1. Summary

| Item | Status |
|---|---|
| Compliance Harness | **Ready** — registry complete, bodies not written |
| Regression Anchors | **Implemented** — 11 present, 1 passing, 10 correctly failing |
| CI | **Partial** — 7 of 22 gates; 5 written but blocked |
| Fuzzing | **Blocked** — targets present, entry shims missing |
| Benchmarking | **Not implemented** |
| Docker | **Implemented** — `testnet/Dockerfile` + compose |
| Local Test Network | **Implemented** — 8-process topology |
| Observability | **Partial** — counters and loopback endpoints present; structured logging absent |
| Installer | **Partial** — framework present; interactive UX absent |
| Developer tooling | **Not implemented** — no toolchain pin, no shared config |

---

## 2. Detail

### Compliance Harness — **Ready**

| | |
|---|---|
| Registry of all 125 tests | ✅ `tests/conformance/mod.rs` |
| Per-test verdict model | ✅ Never reports an unwritten test as passing |
| Anchor reclassification | ✅ A passing anchor becomes `AnchorUnexpectedPass` |
| Registry self-tests | ✅ 8/8 pass |
| **Test bodies** | ❌ **0 of 125 written** |
| CI integration | ⚠️ Written, blocked on `workflow` scope |

**Ready** means the apparatus works and work can land in it. Current coverage is 0.0%, which
is accurate rather than pessimistic.

### Regression Anchors — **Implemented**

| Anchor | State |
|---|---|
| OBS-T01 | **PASS** — D-09 remediated in Wave 0 |
| EDS-001-T01, 002-T03, 003-T01, 006-T01, 006-T02, 007-T01, 008-T01, 008-T03, 009-T01, 009-T06 | **FAIL — correct** |

Verified by execution, not inspection. `anchor_suite_is_currently_failing` guards against the
anchors silently stopping to detect the defects.

### CI — **Partial**
See `CI_CD_READINESS_REVIEW.md`. 7 implemented, 5 blocked, 10 absent.

### Fuzzing — **Blocked**

| | |
|---|---|
| Separate workspace | ✅ `fuzz/` outside the parent workspace |
| 5 targets | ✅ Present |
| Documentation | ✅ `fuzz/README.md` states the limitation |
| **`*_fuzz_entry` shims** | ❌ **Do not exist** — targets cannot compile |
| CI job | ⚠️ Scaffold check written, blocked |

**Blocked, not partial.** Nothing can be fuzzed until the shims exist.

### Benchmarking — **Not implemented**

No `benches/`, no `criterion`, no baseline. Zero of nine benchmark families exist.

Two consequences: performance regression is undetectable, and the **rate ladder parameters
cannot be measured** — which gates Phase 5.5 and is a long-lead item.

### Docker — **Implemented**
`testnet/Dockerfile` (multi-stage, non-root, no baked keys) and an 8-service compose
topology with `internal: true`. **Not built or run in this environment** — no Docker daemon.

### Local Test Network — **Implemented**
Three authorities (C19), guard, relay, mix, exit, sink, client. `up.sh`/`down.sh` syntax
verified. Documented limitations: cannot establish containment conformance, authority
independence, or path diversity.

### Observability — **Partial**

| | |
|---|---|
| `src/obs.rs` argument-free counters | ✅ 3/3 tests pass |
| Prometheus rendering, no prohibited labels | ✅ Asserted by test |
| **Loopback-bound endpoints** | ✅ `metrics.rs:269`, `node_monitor.rs:323` — **OBS-C3 satisfied** |
| D-09 log linkage removed | ✅ Three sites |
| Datapath diagnostics removed | ✅ 30 statements |
| **Structured logging** | ❌ 1,916 `println!`/`eprintln!`, no framework |
| `replay_state_bytes` metric | ❌ Absent |
| Dashboards, alerting | ❌ Absent |
| OBS-T02…T07 | ❌ Absent |

### Installer — **Partial**
`node_install.rs` (518 LoC) provides identity generation, config write, systemd unit.
Interactive `zpctl setup` / `npx` experience: **0 source references**. Authority registration
workflow and promotion engine absent.

### Developer tooling — **Not implemented**

| | |
|---|---|
| `rust-toolchain.toml` | ❌ **Absent — highest-priority gap** |
| `rust-version` in `Cargo.toml` | ❌ Absent |
| `rustfmt.toml`, `clippy.toml` | ❌ Absent |
| `.cargo/config.toml`, `.editorconfig` | ❌ Absent |
| `CODEOWNERS`, PR/issue templates | ❌ Absent |
| Dev container, VS Code config | ❌ Absent |

---

## 3. Blockers on V2 implementation

| # | Blocker | Type | Effort |
|---|---|---|---|
| **B-1** | No toolchain pin — engineers cannot reliably build | Environment | Minutes |
| **B-2** | `CI_ADDITIONS.yml` not applied — no architecture guard, no conformance gates | Credential | Minutes |
| **B-3** | Fuzz entry shims missing | Code | Small |
| **B-4** | No benchmark baseline | Tooling | Medium |
| **B-5** | No macOS CI — EDS-007·T01 cannot be fully verified | Infrastructure | Small |

B-1 and B-2 are minutes of work and gate everything else.

---

## 4. Verdict

> **Ready to begin V2 implementation once B-1 and B-2 are closed.**

The measurement apparatus exists and works. What is missing is the environment discipline
that lets more than one engineer use it reliably — a pinned toolchain and the CI gates that
are already written.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial checklist. |
