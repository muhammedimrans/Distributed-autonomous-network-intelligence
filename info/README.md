# info/ — Repository Context Pack

Derived from the code and git history of this repository, not from assumptions.

- **Derived at commit:** `6b715ef318467bad1e344d9f7cb012c5c56224b3`
- **Branch:** `claude/zero-protocol-v3-audit-8kxac9`
- **Repo state at derivation:** 74 non-merge commits spanning 2026-08-16 → 2026-09-19; 18 pull requests (all closed); 0 issues (open or closed)

Every status claim in this pack traces to a file path, line, commit SHA, or CI run.
Where evidence was unavailable, the text says `UNKNOWN — needs human input` rather
than guessing.

---

## Architecture document

**There is no file named `ARCHITECTURE.md` in this repository.** The canonical
architecture document is:

**[`../document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`](../document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md)**

Note that `CLAUDE.md` (lines 10-13) refers to this file as
`docs/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md` — that path does not exist.
See [MEMORY.md § Doc/code drift](./MEMORY.md#dockode-drift) for the full list of
stale path references.

This pack does not duplicate, replace, or modify the architecture document. It
describes the repository's *current state*; the architecture document describes
intended design.

---

## The documents

| Document | What it answers |
|---|---|
| [PRD.md](./PRD.md) | What is this system, what problem does it solve, and what is explicitly out of scope? |
| [RULES.md](./RULES.md) | What coding standards does this repo actually enforce — and where are the gaps? |
| [TASKS.md](./TASKS.md) | What is partially built or not started, prioritised, with evidence for each? |
| [TEST_PLAN.md](./TEST_PLAN.md) | What is tested, by which command, and what is the untested surface? |
| [SECURITY.md](./SECURITY.md) | What are the assets, trust boundaries, crypto primitives, and unmitigated risks? |
| [DECISIONS.md](./DECISIONS.md) | Which decisions were made, why, and which remain open? |
| [MEMORY.md](./MEMORY.md) | Where is work right now, what are the gotchas, what happens next? |

---

## Read order

**If you are new to the repository:**

1. **PRD.md** — what the system is, and the non-goals. Start here; it is short.
2. **[`../document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md`](../document/architecture/ZERO_PROTOCOL_V3_ARCHITECTURE.md)** — the intended design.
3. **RULES.md** — how to write code that fits here, and which CI gates will judge it.
4. **TEST_PLAN.md** — critically: three different test commands cover three different
   subsets of this repo, and CI runs the smallest one.

**If you are about to change code:**

1. **RULES.md** — the enforced gates and the hot-path rules.
2. **SECURITY.md** — the cryptographic invariants and trust boundaries you must not break.
3. **MEMORY.md** — current state, gotchas, and in-flight work.
4. **TASKS.md** — whether what you are about to do is already a known task.

**If you are picking up abandoned work:**

1. **MEMORY.md** — what stopped, and exactly where.
2. **TASKS.md** — the prioritised backlog with evidence.
3. **DECISIONS.md** — whether the approach you are considering was already decided or rejected.

---

## Other authoritative sources in this repository

These are not part of this pack but outrank it where they overlap:

| Source | Role |
|---|---|
| [`../spec/`](../spec/) | **Normative.** Wire format (`wire.md`), handshake (`handshake.md`), and 24 test-vector JSON files under `spec/vectors/`. Per `CLAUDE.md`: if `spec/` and any other document disagree, `spec/` wins. |
| [`../CLAUDE.md`](../CLAUDE.md) | Operating rules, cryptographic invariants, frozen wire constants, forbidden log fields. |
| [`../document/decisions/`](../document/decisions/) | 34 ADRs (`0001`–`0034`), append-only. The live decision record. |
| [`../README.md`](../README.md) | User-facing project overview. Accurate as of 2026-09-18. |
| [`../SECURITY_AUDIT_LOG.md`](../SECURITY_AUDIT_LOG.md) | Tracked advisories and audit findings. |
| [`../document/migration/INVENTORY.md`](../document/migration/INVENTORY.md) | Generated module-state inventory; do not hand-edit. |
