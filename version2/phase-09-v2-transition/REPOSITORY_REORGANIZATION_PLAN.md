# Repository Reorganization Plan

**Date:** 2026-08-01
**Status:** **Plan only — no file has been moved.** Execution is a separate, reviewed change.

---

## 1. Why reorganise at all

Not tidiness. Two concrete reasons:

1. **Contradictory documentation is how the original divergence arose.** The repository root
   carries four audit and knowledge documents that predate and contradict the frozen
   `version2/` baseline. A contributor reading `ZERO_PROTOCOL_KNOWLEDGE.md` gets superseded
   constants presented as fact.
2. **Provenance must survive.** Moving files breaks `git blame` continuity and invalidates
   line references in the Verified Findings Register. Every move below is judged against
   that cost.

Where the cost of moving exceeds the benefit, the recommendation is **leave in place**.

---

## 2. Category assignment

| Category | Current location | Assessment |
|---|---|---|
| **Architecture** | `version2/adr/`, `version2/phase-02-*`, `version2/phase-04-freeze/` | Correct. Frozen, read-only |
| **Engineering** | `version2/phase-03-engineering/`, `phase-05-*`, `phase-07-*`, `phase-08-*` | Correct |
| **Operations** | `version2/phase-06-operations/`, `deploy/` | Split — see M-06 |
| **Governance** | `version2/phase-02-arb/`, `CONTRIBUTING.md`, `SECURITY.md` | Split — acceptable |
| **Documentation** | `docs/` (298 files), 10 root `.md` | **Disordered** — see M-01…M-04 |
| **Research** | `paper/`, `visualization/` | Correct |
| **CI/CD** | `.github/workflows/` | Correct |
| **Security** | `SECURITY.md`, `SECURITY_AUDIT_LOG.md`, `deny.toml` | Acceptable |
| **Test Infrastructure** | `tests/`, `fuzz/` | Correct |
| **Local Test Network** | `testnet/` | Correct |
| **Scripts** | `scripts/`, `deploy_nodes.sh`, `deploy/*.sh` | Split — see M-06 |
| **Source** | `src/` | Correct, but see M-08 |

---

## 3. Migration table

Priority: **P0** blocks V2 development · **P1** correctness/clarity · **P2** hygiene ·
**P3** optional.

| # | Current | Recommended | Reason | Pri |
|---|---|---|---|---|
| **M-01** | `ZERO_PROTOCOL_KNOWLEDGE.md` (root) | `docs/historical/` + banner | Predates V1.0 and states superseded constants as fact. A contributor treats it as current | **P0** |
| **M-02** | `Zero_Protocol_Adversarial_Audit.md`, `ZERO_PROTOCOL_PROTOCOL_AUDIT_V2_20260727.md` (root) | `docs/historical/audits/` | Superseded by `version2/phase-02-review/` and `phase-07-implementation/`. Two audit documents at root outrank the authoritative one by visibility | **P0** |
| **M-03** | `README1.md` (root) | Merge into `README.md`, delete | Two READMEs; neither states which is authoritative | **P1** |
| **M-04** | `README.md` (root) | Rewrite to point at `version2/` as the source of truth | Currently describes the pre-V1.0 system | **P1** |
| **M-05** | `wintun.dll` (root, binary) | Remove from tree; fetch at build | Committed binary. Flagged in the original findings register. Cannot be reviewed, bloats clones, licence provenance unclear | **P1** |
| **M-06** | `deploy_nodes.sh` (root) | `deploy/` | Three deployment scripts already live in `deploy/`; this one is orphaned at root | **P2** |
| **M-07** | `ZeroProtocol_InvestorPitch.pptx`, `ZeroProtocol_Investor_Deck_2026.pptx` | Out of the source repository | Binary business artefacts in a protocol source tree. Not reviewable, not versioned meaningfully | **P2** |
| **M-08** | `src/deep_tests.rs` (1,451), `src/level_tests.rs` (432), `src/alpha_validation.rs` (919), `src/network_validation.rs` (668) | `tests/` or feature-gate | **3,470 LoC of test scaffold inside `src/`** — 7.7% of production code. Ships in the production build unless gated; gating is unverified (TD-06) | **P1** |
| **M-09** | `docs/` (298 files, flat) | `docs/{historical,operations,development,research}/` | Unstructured; contains both current and superseded material with no distinction | **P2** |
| **M-10** | `CLAUDE.md` (root) | `docs/development/` | Tooling-assistant configuration, not protocol documentation | **P3** |
| **M-11** | `visualization/` (1 file) | `docs/research/` or delete | Single file; unclear ownership | **P3** |
| **M-12** | `TEST_RESULTS.md` (on `main`) | Delete or `docs/historical/` | Point-in-time output committed as documentation | **P3** |

---

## 4. Explicitly NOT moved

Recorded so the omissions are visible as decisions.

| Item | Why it stays |
|---|---|
| `version2/**` | Frozen and read-only. Moving it would break every cross-reference in the architecture and invalidate the traceability matrices |
| `src/*.rs` (production modules) | Moving source breaks `git blame` and invalidates the line references the Verified Findings Register depends on. The module-splitting work (TD-05) is a **separate, reviewed refactor**, not a reorganisation |
| `tests/*.rs` (84 files) | Renaming to EDS-oriented names is desirable but is part of building the compliance test bodies, not of moving files |
| `Cargo.toml`, `Cargo.lock`, `deny.toml` | Must remain at root |
| `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` | Root is the correct, conventional location |
| `fuzz/`, `testnet/`, `paper/`, `.github/` | Already correct |

---

## 5. Target layout

```
/
├── Cargo.toml, Cargo.lock, deny.toml
├── rust-toolchain.toml          ← NEW (DEVELOPMENT_ENVIRONMENT_STANDARD.md)
├── rustfmt.toml, clippy.toml    ← NEW
├── .editorconfig, CODEOWNERS    ← NEW
├── README.md                    ← rewritten, points to version2/
├── LICENSE, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md
│
├── src/                         production only, after M-08
├── tests/                       integration + conformance + anchors
├── fuzz/                        fuzz targets
├── testnet/                     local test network
├── deploy/                      all deployment scripts, after M-06
├── scripts/                     developer tooling
│
├── docs/
│   ├── historical/              superseded material, bannered
│   │   └── audits/
│   ├── operations/
│   ├── development/
│   └── research/
│
├── paper/                       research
├── version2/                    FROZEN architecture + programme (read-only)
└── .github/                     workflows, templates, CODEOWNERS
```

---

## 6. Execution guidance

**Use `git mv`, never delete-and-add.** `git mv` preserves rename detection so `git log
--follow` and `git blame` continue to work across the move. A delete-and-add loses the
history of every moved file.

**Before executing M-01, M-02, M-09:** add a banner to each relocated document:

```markdown
> **SUPERSEDED.** This document predates the frozen Zero Protocol V1.0 architecture and is
> retained for historical reference only. The authoritative source is `version2/`.
> Statements here may contradict the current architecture.
```

**Before executing M-08:** verify whether the four scaffold modules are feature-gated. If
they are, the move is cosmetic and drops to P3. If they are not, they ship in production
builds and the move is genuinely P1. This has not been verified.

**Sequence:** P0 first (M-01, M-02) — they are pure additions of clarity with no build
impact. P1 next, each as a separate reviewed PR. P2 and P3 opportunistically.

**Do not batch the reorganisation into one commit.** A single 300-file move is unreviewable,
and the point of the exercise is reviewability.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial plan. No files moved. |
