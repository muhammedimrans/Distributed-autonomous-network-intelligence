# CI/CD Design

**Version:** 1.0 · **Date:** 2026-07-30

---

## 1. Pipeline

```
  ┌──────────┐  ┌────────────┐  ┌───────────┐  ┌──────────────┐  ┌──────────┐
  │ Stage 1  │─►│  Stage 2   │─►│  Stage 3  │─►│   Stage 4    │─►│ Stage 5  │
  │ Hygiene  │  │ Correctness│  │ Conformance│ │  Assurance   │  │ Artefact │
  └──────────┘  └────────────┘  └───────────┘  └──────────────┘  └──────────┘
   lint          unit            compliance      fuzz             build
   format        integration     anchors         adversarial      sign
   static an.    coverage rpt    invariants      benchmarks       reproduce
   dep audit                                     security gates
   arch guard
```

## 2. Stage gates

### Stage 1 — Hygiene (every push)
| Gate | Failure action |
|---|---|
| Formatting check | Block |
| Linting, warnings-as-errors | Block |
| Static analysis | Block |
| Dependency vulnerability audit | Block |
| License and duplicate-dependency policy | Block |
| **Architecture guard** — any change under `version2/adr/`, `phase-02-*`, `phase-03-*` | **Block, label `read-only-violation`, close PR** |

### Stage 2 — Correctness (every push)
| Gate | Failure action |
|---|---|
| Unit tests | Block |
| Integration tests | Block |
| Panic-freedom lints on network-reachable modules | Block |
| Coverage report generated | Informational — not gated (see `TESTING_STRATEGY.md` §8) |

### Stage 3 — Conformance (every push)
| Gate | Failure action |
|---|---|
| Compliance tests for touched subsystems | Block |
| **Regression anchors** (all ten, once their phase opens) | **Block — non-waivable** |
| Invariant assertion coverage did not decrease | Block |
| Wire-invariant assertions (size, path length, category) | Block |

### Stage 4 — Assurance (nightly + per phase gate)
| Gate | Failure action |
|---|---|
| Fuzzing, all parsers, persistent corpus | Block on any crash |
| Adversarial peer harness | Block |
| Statistical invariant tests | Block |
| Benchmarks against gates | Block on regression beyond threshold |
| Security review status for the phase | Block phase gate |

### Stage 5 — Artefact (release branches)
| Gate | Failure action |
|---|---|
| Reproducible build verification | Block |
| Release manifest signing under a real trust root | Block |
| SBOM generation | Block |
| Multi-platform build matrix | Block |

## 3. Branch policy

| Branch | Gates | Merge requires |
|---|---|---|
| Feature branches | Stages 1–3 | CI green, peer review |
| Integration branch | Stages 1–4 | CI green, peer review, compliance verdict |
| Release branches | Stages 1–5 | All above + security sign-off + release manager approval |

**No direct pushes to the integration or release branches.** No merge with a failing anchor, under any
circumstance, including a documented waiver — waivers do not apply to Stage 3 anchors.

## 4. The architecture guard

A CI job that fails any pull request modifying a frozen architecture document. This is a technical
control for risk ER-12 (architecture drift via workaround).

Protected paths: `version2/adr/**`, `version2/phase-02-architecture/**`,
`version2/phase-02-arb/**`, `version2/phase-03-engineering/EDS-*.md`,
`version2/phase-04-freeze/**`.

Bypass requires an ARB-ratified superseding ADR referenced in the PR body, verified by the Architecture
Liaison. There is no self-service override.

## 5. Reporting

Each run emits a machine-readable conformance report: per-test verdicts, invariant assertion coverage,
anchor status, benchmark deltas. Reports are retained per commit and form the evidence trail for phase
gates and for the eventual external audit.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-07-30 | Chief Systems Engineer | Initial CI/CD design. |
