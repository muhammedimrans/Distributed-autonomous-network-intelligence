# Branching and Release Strategy

**Date:** 2026-08-01 · **Applies from:** V2 transition

---

## 1. Branch model

```
main                  Stable pointer. Protected. Release tags only.
│
├── windows-native    HISTORICAL. Frozen reference. Critical fixes only.
│
├── v2                OFFICIAL V2 DEVELOPMENT. Default target for all work.
│   │
│   ├── feature/*     Individual implementation work
│   ├── docs/*        Documentation-only work
│   └── release/v2.0  Release stabilisation, cut from v2
│
└── hotfix/*          Production fixes, cut from a release tag
```

## 2. Branch definitions

| Branch | Purpose | Accepts | Protection |
|---|---|---|---|
| `main` | Stable released state | Merges from `release/*` and `hotfix/*` only | Highest |
| `windows-native` | **Historical implementation.** The V1 reference the Phase 7 audit was conducted against | **Critical fixes only.** No feature work, no V2 work | High |
| `v2` | **Official V2 development.** All Wave 1+ remediation lands here | Merges from `feature/*`, `docs/*` | High |
| `release/v2.0` | Stabilisation for the 2.0 release | Cherry-picks and fixes only; no new features | High |
| `feature/*` | One Story or Feature from the backlog | Direct commits by the author | None |
| `hotfix/*` | Urgent production fix | Direct commits; merges to `main` **and** `v2` | None |
| `docs/*` | Documentation-only | Direct commits | None |

### 2.1 Why `windows-native` is preserved rather than deleted

It is the exact tree the Phase 7 implementation audit was performed against, and the tree the
eleven regression anchors were calibrated on. Every finding in the Verified Findings Register
cites line numbers in it. Deleting or rebasing it would invalidate the audit's evidence base.

It is **not** a maintenance branch. It receives critical fixes only, meaning: a defect that
causes active harm to current users with no available upgrade path.

## 3. Naming

| Pattern | Example |
|---|---|
| `feature/<epic>-<short-description>` | `feature/eds-009-random-port-allocation` |
| `docs/<short-description>` | `docs/toolchain-standard` |
| `hotfix/<issue>-<short-description>` | `hotfix/412-containment-restart` |
| `release/v<major>.<minor>` | `release/v2.0` |

Branch names reference the Epic or issue so the board link is derivable from the branch.

## 4. Merge strategy

| Into | Strategy | Rationale |
|---|---|---|
| `feature/*` → `v2` | **Squash merge** | One Story becomes one commit; keeps `v2` history readable and bisectable |
| `docs/*` → `v2` | Squash merge | As above |
| `release/*` → `main` | **Merge commit** | Preserves the release branch's history |
| `hotfix/*` → `main` | Merge commit | As above |
| `hotfix/*` → `v2` | **Cherry-pick** | Avoids dragging `main` history into `v2` |

**No rebase merges onto protected branches.** Rebasing rewrites commit identity, which breaks
the audit trail linking a commit to the review that approved it.

## 5. Required checks

A merge into `v2`, `main`, or `release/*` requires all of:

| Check | Source |
|---|---|
| `fmt` | Existing CI |
| `clippy` | Existing CI |
| `build` | Existing CI |
| `test-linux`, `test-windows` | Existing CI |
| `audit`, `deny` | Existing CI |
| **`architecture-guard`** | `CI_ADDITIONS.yml` — **not yet active** |
| **`conformance`** | `CI_ADDITIONS.yml` — not yet active |
| **`regression-anchors`** | `CI_ADDITIONS.yml` — not yet active |
| **`log-field-scan`** | `CI_ADDITIONS.yml` — not yet active |
| **`fuzz-scaffold`** | `CI_ADDITIONS.yml` — not yet active |

Five of twelve required checks do not exist yet. See `CI_CD_READINESS_REVIEW.md`.

## 6. Review requirements

| Branch | Approvals | Additional |
|---|---:|---|
| `v2` | 1 | Author may not approve |
| `release/*` | 2 | One must be Release Manager |
| `main` | 2 | One must be Release Manager |
| `windows-native` | 2 | Must justify why the fix is critical |

**Changes touching frozen architecture paths require an ARB-ratified superseding ADR
referenced in the PR body**, verified by the Architecture Liaison. The `architecture-guard`
check enforces this mechanically once active.

## 7. Versioning

Semantic versioning, with one protocol-specific rule.

| Component | Rule |
|---|---|
| Crate version | `MAJOR.MINOR.PATCH` |
| **Protocol version** | Single identifier for the whole protocol. **No negotiation, hard version floor** (ADR-015) |
| Pre-release | `-alpha.N`, `-beta.N`, `-rc.N` |

**The protocol version is not the crate version.** A crate patch release may ship with an
unchanged protocol version; a protocol version increment is a coordinated cutover event
(ADR-015) and is never routine.

## 8. Tagging

| Tag | Meaning |
|---|---|
| `v2.0.0-alpha.N` | Alpha milestone |
| `v2.0.0-beta.N` | Beta milestone |
| `v2.0.0-rc.N` | Release candidate |
| `v2.0.0` | Production release |
| `protocol-v1.0` | Protocol version marker, moved only on coordinated cutover |
| `audit/phase-07` | Immutable audit reference points |

Tags on `main` are signed. Release artefacts are reproducible and signed under a real trust
root (`RELEASE_MANAGEMENT_PLAN.md`).

## 9. Release flow

```
v2 ──cut──> release/v2.0 ──stabilise──> tag v2.0.0-rc.N ──> tag v2.0.0 ──merge──> main
                  │                                                                  │
                  └── fixes cherry-picked back to v2                                 │
                                                                                     │
hotfix/* ──from tag──> tag v2.0.1 ──> main, cherry-pick ──> v2 <──────────────────────┘
```

Release stages, entry and exit criteria are defined in
`version2/phase-05-engineering-program/RELEASE_MANAGEMENT_PLAN.md` and are not restated here.

**Closed Beta and every later stage require three independent authorities.** That gate is
governance, not engineering, and no branch strategy changes it.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Release Manager | Initial strategy. |
