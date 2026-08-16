# V2 Migration Plan

**Date:** 2026-08-01 · **Scope:** repository and process migration. **Not protocol migration**
— that is ADR-015 and is unaffected.

---

## 1. What is migrating

| | From | To |
|---|---|---|
| Development branch | `windows-native` | **`v2`** |
| Historical reference | — | `windows-native`, frozen |
| Stable pointer | `main` (189 commits stale) | `main`, fed from `release/*` |

**No protocol behaviour, no architecture, no ADR, no EDS changes.**

## 2. Stages

### Stage 0 — Branch creation ✅ **complete**

`v2` created from `windows-native` at `ea95d52`, preserving full history. No divergence
between the two at creation.

### Stage 1 — Environment (P0)

| # | Action | Effort |
|---|---|---|
| 1.1 | Add `rust-toolchain.toml` pinning 1.85.0 | Minutes |
| 1.2 | Add `rust-version = "1.85"` to `Cargo.toml` | Minutes |
| 1.3 | Add `rustfmt.toml`, `clippy.toml`, `.cargo/config.toml`, `.editorconfig` | Hours |
| 1.4 | Add `.gitattributes` with `eol=lf` | Minutes |

**Exit:** a fresh clone builds on Linux, Windows and macOS without local toolchain fiddling.

### Stage 2 — CI activation (P0)

| # | Action | Blocker |
|---|---|---|
| 2.1 | Apply `version2/phase-08-wave0/CI_ADDITIONS.yml` | **Needs a `workflow`-scoped token** |
| 2.2 | Pin CI toolchain to 1.85.0 | 1.1 |
| 2.3 | Add macOS runner | — |

**Exit:** 12 CI jobs green; `architecture-guard` active.

**This stage is blocked on a credential, not on engineering.** The jobs are written and their
merged YAML was verified valid.

### Stage 3 — Governance (P1)

| # | Action |
|---|---|
| 3.1 | Branch protection on `main`, `v2`, `windows-native` |
| 3.2 | Add `CODEOWNERS` |
| 3.3 | Issue and PR templates with the traceability block |
| 3.4 | Label taxonomy and milestones M1–M10 |
| 3.5 | Mark `v2` the default branch |

**Do 3.1 after Stage 2.** Protection cannot require checks that do not exist.

### Stage 4 — Repository reorganisation (P1–P2)

Per `REPOSITORY_REORGANIZATION_PLAN.md`. P0 items (M-01, M-02) first — pure clarity, no build
impact. **One PR per migration item.** A single 300-file move is unreviewable, which defeats
the purpose.

### Stage 5 — Wave 1 remediation

Begins once Stages 1–3 are complete. Order from
`version2/phase-07-implementation/10_PHASE7_READINESS_REPORT.md` §6.

## 3. What `windows-native` retains

| | |
|---|---|
| Purpose | The exact tree the Phase 7 audit was conducted against |
| Why preserved | Every Verified Findings Register entry cites line numbers in it; the 11 anchors were calibrated against it |
| Accepts | **Critical fixes only** — a defect causing active harm with no upgrade path |
| Does not accept | Feature work, V2 work, refactors, reorganisation |

Deleting or rebasing it would invalidate the audit's evidence base.

## 4. Divergence management

While both branches live:

| Change | Applies to |
|---|---|
| Critical fix | `windows-native`, then cherry-pick to `v2` |
| Everything else | `v2` only |

Cherry-pick direction is **one-way**: `windows-native` → `v2`, never the reverse. `v2` will
diverge substantially and back-porting V2 work would defeat the point of freezing the
historical reference.

## 5. Retiring `main`'s staleness

`main` is 189 commits behind with nothing unique. Two options:

| Option | Effect |
|---|---|
| **A — fast-forward `main` to `v2`** | Simple; makes `main` the V2 line immediately |
| **B — leave `main`; feed it from `release/v2.0`** | `main` means "released", which is the conventional and more useful meaning |

**Recommend B.** It gives `main` a meaning that survives contact with a release process. `main`
stays stale until the first release, and that is correct rather than untidy.

## 6. Rollback

| Stage | Rollback |
|---|---|
| 0 Branch creation | Delete `v2`; nothing lost |
| 1 Environment | Revert config files |
| 2 CI | Revert workflow |
| 3 Governance | Reconfigure settings |
| 4 Reorganisation | `git revert` per PR — the reason for one PR per item |
| 5 Wave 1 | Per-change revert; anchors detect regression |

**Nothing in this migration is irreversible.** That is deliberate: the protocol migration
(ADR-015) is explicitly irreversible, so the repository migration should not add risk of the
same kind.

## 7. Success criteria

- [ ] `v2` exists with full history from `windows-native`
- [ ] Fresh clone builds on all three platforms with no manual toolchain work
- [ ] 12 CI jobs active, `architecture-guard` enforcing
- [ ] Branch protection on all protected branches
- [ ] `CODEOWNERS`, templates, labels, milestones in place
- [ ] P0 reorganisation complete; no root document contradicts `version2/`
- [ ] `windows-native` frozen and documented as historical
- [ ] Wave 1 can begin

**Current: 1 of 8.** Stage 0 is complete; Stages 1–2 are minutes of work each and unblock the
rest.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial migration plan. |
