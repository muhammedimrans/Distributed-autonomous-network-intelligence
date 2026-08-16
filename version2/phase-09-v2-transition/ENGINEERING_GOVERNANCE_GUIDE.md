# Engineering Governance Guide — Repository Scope

**Date:** 2026-08-01

> **Scope note.** `version2/phase-05-engineering-program/ENGINEERING_GOVERNANCE_GUIDE.md`
> governs the **programme**: escalation, change control, conformance verdicts. This document
> governs the **repository**: branch protection, review enforcement, labels, ownership. It
> does not supersede the programme document; where they overlap, the programme document
> governs.

---

## 1. Branch protection

| Branch | Force push | Deletion | Linear history | Required approvals | Required checks |
|---|---|---|---|---:|---|
| `main` | ❌ | ❌ | ✅ | 2 | All 12 |
| `v2` | ❌ | ❌ | ✅ | 1 | All 12 |
| `windows-native` | ❌ | ❌ | ✅ | 2 | All 12 |
| `release/*` | ❌ | ❌ | ✅ | 2 | All 12 + release gates |

Additional on all protected branches: dismiss stale approvals on new commits; require
conversation resolution; require branches up to date before merge; **include administrators**.

**Include administrators is not ceremony.** The architecture guard exists to prevent drift
into the frozen baseline; an administrator bypass is exactly the path by which that drift
would occur under deadline pressure.

## 2. Required status checks

| Check | Active |
|---|---|
| `fmt`, `clippy`, `build`, `test-linux`, `test-windows`, `audit`, `deny` | ✅ |
| `architecture-guard`, `conformance`, `regression-anchors`, `log-field-scan`, `fuzz-scaffold` | ⚠️ **Pending** — `CI_ADDITIONS.yml` |

Protection cannot require a check that does not exist. **Apply `CI_ADDITIONS.yml` before
configuring protection**, or five of twelve requirements are silently unenforced.

## 3. CODEOWNERS

```
# Frozen architecture — read-only. Any PR touching these is closed, not reviewed.
/version2/adr/                      @architecture-liaison
/version2/phase-02-architecture/    @architecture-liaison
/version2/phase-02-arb/             @architecture-liaison
/version2/phase-04-freeze/          @architecture-liaison
/version2/phase-03-engineering/EDS-* @architecture-liaison

# Cryptographic and protocol core — external security review required
/src/sphinx.rs        @security-reviewer @crypto-reviewer
/src/pq_sphinx.rs     @security-reviewer @crypto-reviewer
/src/packet.rs        @security-reviewer @crypto-reviewer
/src/crypto.rs        @security-reviewer @crypto-reviewer
/src/directory.rs     @security-reviewer
/src/node.rs          @security-reviewer
/src/daemon.rs        @security-reviewer
/src/forwarder.rs     @security-reviewer

# Observability — OBS-C1 field discipline
/src/obs.rs           @security-reviewer
/src/metrics.rs       @security-reviewer

# Conformance apparatus — Compliance Engineer
/tests/conformance/           @compliance-engineer
/tests/regression_anchors.rs  @compliance-engineer

# Build and CI
/.github/       @devops
/Cargo.toml     @devops
/deny.toml      @devops
/rust-toolchain.toml @devops
```

## 4. Merge strategy

Per `BRANCHING_AND_RELEASE_STRATEGY.md` §4. **Squash for `feature/*` and `docs/*`; merge
commit for releases and hotfixes; never rebase onto a protected branch** — rebasing rewrites
commit identity and breaks the link between a commit and the review that approved it.

## 5. Label taxonomy

**Type:** `epic` `feature` `story` `task` `bug` `chore` `docs`

**Epic:** `epic-01-environment` … `epic-13-operations`

**Subsystem:** `eds-001` … `eds-009` `infra` `observability` `installer`

**Priority:** `P0-critical-path` `P1-anchor` `P2-standard` `P3-deferred`

**Status:** `blocked` `needs-traceability` `needs-security-review` `needs-compliance-verdict` `ready`

**Security:** `security` `security-critical` `crypto-review-required` `side-channel`

**Roadmap:** `wave-0` `wave-1` `wave-2` `beta-blocker` `governance-dependency` `long-lead`

**Special:** `regression-anchor` `operational-anchor` `arb-escalation` `read-only-violation`

### 5.1 Enforced label rules

| Label | Rule |
|---|---|
| `regression-anchor`, `operational-anchor` | **Cannot be closed** without a Compliance Engineer verdict. Cannot be relabelled to lower priority |
| `arb-escalation` | Blocks the parent Feature. Closable only by the Architecture Liaison |
| `needs-traceability` | Blocks sprint entry |
| `read-only-violation` | PR is closed, not reviewed |
| `governance-dependency` | Reported at every milestone. Cannot be silently deferred |

`governance-dependency` currently applies to one item: **three independent authorities**.
It is the binding constraint on Closed Beta and no engineering work discharges it.

## 6. Milestones

`M1 Environment Ready` … `M10 Beta Gate`, per `GITHUB_PROJECT_PLAN.md` §6.
**M9 (Architecture Conformance)** is the substantive completion gate: 125/125 compliance,
11/11 anchors, eight security reviews signed.

## 7. Issue and PR templates

**Issue** must carry the traceability block (`GITHUB_PROJECT_PLAN.md` §5), objective,
acceptance criteria, and explicit out-of-scope.

**PR** must carry: linked issue, traceability, compliance tests run with verdicts, anchor
status, security review status, self-review checklist, and confirmation that no frozen
architecture path was touched.

## 8. Escalation

Unchanged from the programme guide:

1. Stop work. Do not implement a workaround.
2. Open an issue labelled `arb-escalation`, blocking the parent Feature.
3. Record the conflict, evidence, governing ADR, and why implementation cannot proceed.
4. State what would have to be *decided* to proceed — that is what makes it architectural.
5. Route to the Architecture Liaison.

**Test:** if resolving it would change *what the protocol is* rather than *how it is built*,
it is architectural. If two conforming implementations could differ because of it, it is
architectural.

## 9. Decision log

Every decision altering scope, sequence, or a gate is recorded with date, decider, rationale,
and affected documents. This is the evidence trail for the external audit.

---

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-08-01 | Engineering Transition | Initial repository governance. |
